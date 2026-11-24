//! Suspended runs (APP-006; data.md, "Storage"; rulings 3, 4 and 8 on
//! #218). A code-mode run that asks a person is stored before its request
//! goes out: one row of the store's `suspended` table, holding what a
//! replay needs to start the same run, sealed under the result key with the
//! run and its user as associated data, so a row moved to another run or
//! user does not open.
//!
//! A row is claimed once ([`SuspendedStore::take_suspended`]): by the live
//! run when its answer comes within the short wait, or by the one resume
//! that replays it, on any replica. A claimed row stays, and gets the run's
//! final answer, sealed the same way ([`SuspendedStore::put_answer`]), so
//! every later `resume_run` of the run, on any replica, gets that answer
//! and starts nothing (ruling 8). The run's next ask stores a new row in
//! its place.

use std::collections::HashMap;

use async_trait::async_trait;
use chacha20poly1305::XNonce;
use chacha20poly1305::aead::{Aead, Payload};
use sqlx::Row as _;

use crate::results::{NONCE_BYTES, ResultError, ResultKey};
use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

/// The domain tag of a suspended run's state, the first part of its
/// associated data (a call's result row has its own).
const STATE_TAG: &[u8] = b"callgate.suspended.v1";

/// The domain tag of a suspended run's final answer.
const ANSWER_TAG: &[u8] = b"callgate.suspended.answer.v1";

/// The most bytes a suspended run's sealed state may hold: its code, stubs
/// and names are each bounded well below this.
pub const MAX_STATE_BYTES: usize = 16 * 1024 * 1024;

/// The `suspended` table: one row per run that asked a person.
pub(crate) const SCHEMA: &[&str] = &["CREATE TABLE IF NOT EXISTS suspended (
        run_id      TEXT    NOT NULL PRIMARY KEY,
        user        TEXT    NOT NULL,
        approval_id TEXT    NOT NULL,
        sequence    INTEGER NOT NULL,
        taken       INTEGER NOT NULL,
        sealed      BLOB    NOT NULL,
        answer      BLOB
    )"];

/// One row of the `suspended` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspendedRow {
    /// The run.
    pub run_id: String,
    /// The user it acts for: only that user's resume opens it.
    pub user: String,
    /// The request it waits for.
    pub approval_id: String,
    /// The sequence of the call that asked.
    pub sequence: u64,
    /// Whether it was claimed, by the live run or a resume.
    pub taken: bool,
    /// Its state, sealed by [`ResultKey::seal_state`].
    pub sealed: Vec<u8>,
    /// The run's final answer, once it ended, sealed by
    /// [`ResultKey::seal_answer`].
    pub answer: Option<Vec<u8>>,
}

/// Where suspended runs are kept.
#[async_trait]
pub trait SuspendedStore: Send + Sync {
    /// Stores `row` for its run, in place of an earlier row of the run (a
    /// later ask of a resumed run). The row is stored unclaimed.
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError>;

    /// Run `run_id`'s row, claimed or not, without claiming it.
    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError>;

    /// Claims run `run_id`'s row for request `approval_id`, by
    /// compare-and-set: the row as stored the first time, `None` when it is
    /// claimed already, waits for another request, or is not stored. At
    /// most one caller, in any process, gets it.
    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError>;

    /// Keeps run `run_id`'s final answer, `sealed`, in its row: what every
    /// later `resume_run` of the run gets. A run with no row keeps none.
    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError>;
}

impl ResultKey {
    /// `state`, what run `run_id` of `user` needs to resume, sealed: a fresh
    /// nonce, then the ciphertext and its tag.
    pub fn seal_state(
        &self,
        run_id: &str,
        user: &str,
        state: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.seal_tagged(STATE_TAG, run_id, user, state)
    }

    /// The state `row` holds, if it is the one sealed for run `run_id` of
    /// `user` under this key.
    pub fn open_state(&self, run_id: &str, user: &str, row: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.open_tagged(STATE_TAG, run_id, user, row)
    }

    /// `answer`, the final answer of run `run_id` of `user`, sealed as a
    /// state is, under its own domain tag.
    pub fn seal_answer(
        &self,
        run_id: &str,
        user: &str,
        answer: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.seal_tagged(ANSWER_TAG, run_id, user, answer)
    }

    /// The answer `sealed` holds, if it is the one sealed for run `run_id`
    /// of `user` under this key.
    pub fn open_answer(
        &self,
        run_id: &str,
        user: &str,
        sealed: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        self.open_tagged(ANSWER_TAG, run_id, user, sealed)
    }

    fn seal_tagged(
        &self,
        tag: &[u8],
        run_id: &str,
        user: &str,
        state: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        let too_large = || ResultError::TooLarge {
            run_id: run_id.to_owned(),
            sequence: 0,
            bytes: state.len(),
        };
        if state.len() > MAX_STATE_BYTES {
            return Err(too_large());
        }
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|e| ResultError::Randomness(e.to_string()))?;
        let aad = state_data(tag, run_id, user);
        let sealed = self
            .cipher()
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: state,
                    aad: &aad,
                },
            )
            .map_err(|_| too_large())?;
        let mut row = Vec::with_capacity(NONCE_BYTES + sealed.len());
        row.extend_from_slice(&nonce);
        row.extend_from_slice(&sealed);
        Ok(row)
    }

    fn open_tagged(
        &self,
        tag: &[u8],
        run_id: &str,
        user: &str,
        row: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        let does_not_open = || ResultError::DoesNotOpen {
            run_id: run_id.to_owned(),
            sequence: 0,
        };
        let (nonce, sealed) = row
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or_else(does_not_open)?;
        let aad = state_data(tag, run_id, user);
        self.cipher()
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| does_not_open())
    }
}

/// The associated data of a state or an answer: its domain tag, then the
/// run id and the user, each after its length, so no two (run, user) give
/// the same bytes.
fn state_data(tag: &[u8], run_id: &str, user: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(tag.len() + 1 + 16 + run_id.len() + user.len());
    aad.extend_from_slice(tag);
    aad.push(0);
    for part in [run_id, user] {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part.as_bytes());
    }
    aad
}

/// The suspended rows of a [`MemoryStore`], by run.
pub(crate) type MemorySuspended = HashMap<String, SuspendedRow>;

#[async_trait]
impl SuspendedStore for MemoryStore {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError> {
        let row = SuspendedRow {
            taken: false,
            answer: None,
            ..row.clone()
        };
        self.suspended_rows().insert(row.run_id.clone(), row);
        Ok(())
    }

    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError> {
        if let Some(row) = self.suspended_rows().get_mut(run_id) {
            row.answer = Some(sealed.to_vec());
        }
        Ok(())
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        Ok(self.suspended_rows().get(run_id).cloned())
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        let mut rows = self.suspended_rows();
        Ok(rows.get_mut(run_id).and_then(|row| {
            (!row.taken && row.approval_id == approval_id).then(|| {
                row.taken = true;
                SuspendedRow {
                    taken: false,
                    ..row.clone()
                }
            })
        }))
    }
}

fn sequence_of(sequence: u64) -> Result<i64, StoreError> {
    i64::try_from(sequence).map_err(|_| StoreError::new("a sequence past what SQLite holds"))
}

fn row_of(row: &sqlx::sqlite::SqliteRow) -> Result<SuspendedRow, StoreError> {
    let sequence: i64 = row.try_get("sequence").map_err(sql)?;
    let taken: i64 = row.try_get("taken").map_err(sql)?;
    Ok(SuspendedRow {
        run_id: row.try_get("run_id").map_err(sql)?,
        user: row.try_get("user").map_err(sql)?,
        approval_id: row.try_get("approval_id").map_err(sql)?,
        sequence: u64::try_from(sequence).map_err(|_| StoreError::new("a negative sequence"))?,
        taken: taken != 0,
        sealed: row.try_get("sealed").map_err(sql)?,
        answer: row.try_get("answer").map_err(sql)?,
    })
}

#[async_trait]
impl SuspendedStore for SqliteStore {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO suspended (run_id, user, approval_id, sequence, taken, sealed)
             VALUES (?1, ?2, ?3, ?4, 0, ?5)
             ON CONFLICT (run_id) DO UPDATE SET
                 user = excluded.user, approval_id = excluded.approval_id,
                 sequence = excluded.sequence, taken = 0, sealed = excluded.sealed,
                 answer = NULL",
        )
        .bind(&row.run_id)
        .bind(&row.user)
        .bind(&row.approval_id)
        .bind(sequence_of(row.sequence)?)
        .bind(&row.sealed)
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(())
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        let row = sqlx::query(
            "SELECT run_id, user, approval_id, sequence, taken, sealed, answer
             FROM suspended WHERE run_id = ?1",
        )
        .bind(run_id)
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        row.as_ref().map(row_of).transpose()
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        // One statement: only the first claim finds the row unclaimed.
        let row = sqlx::query(
            "UPDATE suspended SET taken = 1
             WHERE run_id = ?1 AND approval_id = ?2 AND taken = 0
             RETURNING run_id, user, approval_id, sequence, 0 AS taken, sealed, answer",
        )
        .bind(run_id)
        .bind(approval_id)
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        row.as_ref().map(row_of).transpose()
    }

    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError> {
        sqlx::query("UPDATE suspended SET answer = ?1 WHERE run_id = ?2")
            .bind(sealed)
            .bind(run_id)
            .execute(self.pool())
            .await
            .map_err(sql)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = *b"app-006-state-key-for-the-tests!";

    fn row(run_id: &str, approval_id: &str) -> SuspendedRow {
        SuspendedRow {
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            approval_id: approval_id.to_owned(),
            sequence: 2,
            taken: false,
            sealed: vec![1, 2, 3],
            answer: None,
        }
    }

    #[test]
    fn app_006_a_sealed_state_opens_only_for_its_run_and_user() {
        let key = ResultKey::new(KEY);
        let sealed = key
            .seal_state("run_1", "local", b"STATE-CANARY")
            .expect("seals");
        assert!(!sealed.windows(12).any(|w| w == b"STATE-CANARY"));
        assert_eq!(
            key.open_state("run_1", "local", &sealed).expect("opens"),
            b"STATE-CANARY"
        );
        assert!(key.open_state("run_2", "local", &sealed).is_err());
        assert!(key.open_state("run_1", "other", &sealed).is_err());
        let mut flipped = sealed.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(key.open_state("run_1", "local", &flipped).is_err());
        assert!(
            key.open_state("run_1", "local", &sealed[..sealed.len() - 1])
                .is_err()
        );
        // An answer is not a state, nor a state an answer.
        let answer = key
            .seal_answer("run_1", "local", b"STATE-CANARY")
            .expect("seals");
        assert!(key.open_state("run_1", "local", &answer).is_err());
        assert!(key.open_answer("run_1", "local", &sealed).is_err());
        assert_eq!(
            key.open_answer("run_1", "local", &answer).expect("opens"),
            b"STATE-CANARY"
        );
        // A call's result row of the same run does not open as a state.
        let result = key.seal("run_1", 0, b"STATE-CANARY").expect("seals");
        assert!(key.open_state("run_1", "local", &result).is_err());
        assert!(
            ResultKey::new([9; 32])
                .open_state("run_1", "local", &sealed)
                .is_err()
        );
    }

    async fn claims_once(store: &dyn SuspendedStore) {
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        assert_eq!(
            store.suspended("run_1").await.expect("peek"),
            Some(row("run_1", "apr_1"))
        );
        assert_eq!(
            store.take_suspended("run_1", "apr_9").await.expect("take"),
            None
        );
        assert_eq!(
            store.take_suspended("run_1", "apr_1").await.expect("take"),
            Some(row("run_1", "apr_1"))
        );
        assert_eq!(
            store.take_suspended("run_1", "apr_1").await.expect("take"),
            None
        );
        assert!(
            store
                .suspended("run_1")
                .await
                .expect("peek")
                .expect("kept")
                .taken
        );
        // The run's next ask stores a new row, unclaimed.
        store
            .put_suspended(&row("run_1", "apr_2"))
            .await
            .expect("put");
        assert_eq!(
            store.take_suspended("run_1", "apr_2").await.expect("take"),
            Some(row("run_1", "apr_2"))
        );
        assert_eq!(store.suspended("run_9").await.expect("peek"), None);
        assert_eq!(
            store.take_suspended("run_9", "apr_1").await.expect("take"),
            None
        );
        // The run's answer stays with its row, for every later resume; a
        // new ask clears it.
        store.put_answer("run_1", b"ANSWER").await.expect("answer");
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        store
            .put_suspended(&row("run_1", "apr_3"))
            .await
            .expect("put");
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert_eq!(kept.answer, None);
        // A run with no row keeps none.
        store.put_answer("run_9", b"ANSWER").await.expect("answer");
        assert_eq!(store.suspended("run_9").await.expect("peek"), None);
    }

    #[tokio::test]
    async fn app_006_a_suspended_run_is_claimed_once_in_memory() {
        claims_once(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_006_a_suspended_run_is_claimed_once_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        claims_once(&store).await;
    }

    /// Q4 on #280: `doctor` counts the runs a `resume_run` could still
    /// continue, read-only: stored and not claimed.
    #[tokio::test]
    async fn app_006_a_reader_counts_the_runs_still_suspended() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("store");
        let reader = crate::JournalReader::open(&path).await.expect("reader");
        assert_eq!(reader.suspended_runs().await.expect("count"), 0);
        for run_id in ["run_1", "run_2", "run_3"] {
            store
                .put_suspended(&row(run_id, "apr_1"))
                .await
                .expect("put");
        }
        assert!(
            store
                .take_suspended("run_2", "apr_1")
                .await
                .expect("take")
                .is_some()
        );
        assert_eq!(reader.suspended_runs().await.expect("count"), 2);
    }

    /// A journal written before the store of suspended runs has no such
    /// table, and so no suspended run.
    #[tokio::test]
    async fn app_006_a_journal_without_the_table_has_no_suspended_runs() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("old.db");
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(options).await.expect("db");
        sqlx::query("CREATE TABLE journal_entries (run_id TEXT)")
            .execute(&pool)
            .await
            .expect("table");
        pool.close().await;
        let reader = crate::JournalReader::open(&path).await.expect("reader");
        assert_eq!(reader.suspended_runs().await.expect("count"), 0);
    }
}
