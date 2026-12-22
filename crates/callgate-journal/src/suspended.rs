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

/// The `suspended` table: one row per run that asked a person; and
/// `suspended_requests`: the other requests of a run whose batch asked
/// about several calls, one row each (EXE-006, K4 of the review of #285).
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS suspended (
        run_id      TEXT    NOT NULL PRIMARY KEY,
        user        TEXT    NOT NULL,
        approval_id TEXT    NOT NULL,
        sequence    INTEGER NOT NULL,
        taken       INTEGER NOT NULL,
        sealed      BLOB    NOT NULL,
        answer      BLOB,
        wall_ms     INTEGER NOT NULL DEFAULT 0,
        claimer     TEXT,
        lease_until_ms INTEGER NOT NULL DEFAULT 0,
        live_until_ms  INTEGER NOT NULL DEFAULT 0
    )",
    "CREATE TABLE IF NOT EXISTS suspended_requests (
        run_id      TEXT    NOT NULL,
        approval_id TEXT    NOT NULL,
        sequence    INTEGER NOT NULL,
        PRIMARY KEY (run_id, approval_id)
    )",
];

/// The columns added to `suspended` since it was made, each with the
/// statement that adds it to a table made before them: a row from then is
/// run by no process (N2 of the re-check of #291).
pub(crate) const ADDED: &[(&str, &str)] = &[(
    "live_until_ms",
    "ALTER TABLE suspended ADD COLUMN live_until_ms INTEGER NOT NULL DEFAULT 0",
)];

/// What a claim's lease adds to the run's wall-time limit (A2 of the review
/// of #280): past it, the claimer's replay is over, since the wall-time
/// kill ends it, so the run may be claimed again.
pub const LEASE_GRACE_MS: u64 = 30_000;

/// Who claims a stored run, and until when (A2 of the review of #280).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// The claiming process, as it names itself.
    pub claimer: String,
    /// Now, by `serve`'s clock, in milliseconds since 1970.
    pub now_ms: u64,
}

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
    /// The run's wall-time limit, which a claim's lease is measured by.
    pub wall_ms: u64,
    /// Who claimed it last, when it is claimed.
    pub claimer: Option<String>,
    /// Until when the last claim holds, in milliseconds since 1970: its
    /// time, plus `wall_ms`, plus [`LEASE_GRACE_MS`]; 0 unclaimed. A row
    /// claimed with no answer kept and past its lease is claimed again.
    pub lease_until_ms: u64,
    /// Until when the process that stored it may still be running its run,
    /// in milliseconds since 1970: the run's wall-time deadline plus
    /// [`LEASE_GRACE_MS`] for its own end, set when it is stored, and 0
    /// once the run suspended or ended. No sweep ends a
    /// run before it (N2 of the re-check of #291), so a process that died
    /// running one frees it by then.
    pub live_until_ms: u64,
    /// Its state, sealed by [`ResultKey::seal_state`].
    pub sealed: Vec<u8>,
    /// The run's final answer, once it ended, sealed by
    /// [`ResultKey::seal_answer`].
    pub answer: Option<Vec<u8>>,
    /// The other requests it waits for, by sequence, after its own: a
    /// batch's other asking calls (EXE-006, K4 of the review of #285).
    /// Empty for a run that asked about one call.
    pub also: Vec<AlsoWaits>,
}

/// One more request a stored run waits for: another asking call of its
/// batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsoWaits {
    /// The request.
    pub approval_id: String,
    /// The sequence of the call that asked.
    pub sequence: u64,
}

/// Where suspended runs are kept.
#[async_trait]
pub trait SuspendedStore: Send + Sync {
    /// Stores `row` for its run, in place of an earlier row of the run (a
    /// later ask of a resumed run). The row is stored unclaimed.
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError>;

    /// Run `run_id`'s row, claimed or not, without claiming it.
    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError>;

    /// The rows not claimed yet and with no answer whose run id sorts after
    /// `after` (`""` for the first), at most `limit`, by run id: the runs
    /// that wait for a request, a page at a time, for a sweep of those
    /// whose request was refused (A8 of the review of #280; N3 of the
    /// re-check of #291). A row with an answer is an ended run (F1 of the
    /// re-check of #291 at `fc0021d5`): no sweep reads it.
    async fn unclaimed(&self, after: &str, limit: u32) -> Result<Vec<SuspendedRow>, StoreError>;

    /// Claims run `run_id`'s row for request `approval_id` with `claim`,
    /// by compare-and-set: the row as stored, `None` when it waits for
    /// another request, is not stored, is claimed under a lease that holds
    /// at `claim.now_ms`, or has its answer, claimed or not: a row with an
    /// answer is an ended run, never claimed (F1 of the re-check of #291 at
    /// `fc0021d5`). A claim whose lease passed with no answer kept (the
    /// claimer stopped mid-way) is taken again: never two replays at once
    /// (A2 of the review of #280).
    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<SuspendedRow>, StoreError>;

    /// Keeps run `run_id`'s final answer, `sealed`, in its row: what every
    /// later `resume_run` of the run gets. A run with no row keeps none.
    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError>;

    /// Removes run `run_id`'s row: a run that ended on its request's
    /// refusal, which the journal records (A8 of the review of #280).
    async fn delete_suspended(&self, run_id: &str) -> Result<(), StoreError>;

    /// Marks run `run_id`'s row as run by no process: its run suspended or
    /// ended, so a sweep may end it at once ([`SuspendedRow::live_until_ms`]).
    async fn not_running(&self, run_id: &str) -> Result<(), StoreError>;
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
            claimer: None,
            lease_until_ms: 0,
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

    async fn delete_suspended(&self, run_id: &str) -> Result<(), StoreError> {
        self.suspended_rows().remove(run_id);
        Ok(())
    }

    async fn not_running(&self, run_id: &str) -> Result<(), StoreError> {
        if let Some(row) = self.suspended_rows().get_mut(run_id) {
            row.live_until_ms = 0;
        }
        Ok(())
    }

    async fn unclaimed(&self, after: &str, limit: u32) -> Result<Vec<SuspendedRow>, StoreError> {
        let mut rows: Vec<SuspendedRow> = self
            .suspended_rows()
            .values()
            .filter(|row| !row.taken && row.answer.is_none() && row.run_id.as_str() > after)
            .cloned()
            .collect();
        rows.sort_by(|a, b| a.run_id.cmp(&b.run_id));
        rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        Ok(rows)
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        let mut rows = self.suspended_rows();
        Ok(rows.get_mut(run_id).and_then(|row| {
            let free = row.answer.is_none() && (!row.taken || row.lease_until_ms <= claim.now_ms);
            (free && row.approval_id == approval_id).then(|| {
                row.taken = true;
                row.claimer = Some(claim.claimer.clone());
                row.lease_until_ms = lease_until(claim.now_ms, row.wall_ms);
                row.clone()
            })
        }))
    }
}

/// When a claim made at `now_ms` of a run with wall-time limit `wall_ms`
/// stops holding.
fn lease_until(now_ms: u64, wall_ms: u64) -> u64 {
    now_ms
        .saturating_add(wall_ms)
        .saturating_add(LEASE_GRACE_MS)
}

fn int(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

fn sequence_of(sequence: u64) -> Result<i64, StoreError> {
    i64::try_from(sequence).map_err(|_| StoreError::new("a sequence past what SQLite holds"))
}

fn row_of(row: &sqlx::sqlite::SqliteRow) -> Result<SuspendedRow, StoreError> {
    let sequence: i64 = row.try_get("sequence").map_err(sql)?;
    let taken: i64 = row.try_get("taken").map_err(sql)?;
    let wall_ms: i64 = row.try_get("wall_ms").map_err(sql)?;
    let lease: i64 = row.try_get("lease_until_ms").map_err(sql)?;
    let live: i64 = row.try_get("live_until_ms").map_err(sql)?;
    Ok(SuspendedRow {
        run_id: row.try_get("run_id").map_err(sql)?,
        user: row.try_get("user").map_err(sql)?,
        approval_id: row.try_get("approval_id").map_err(sql)?,
        sequence: u64::try_from(sequence).map_err(|_| StoreError::new("a negative sequence"))?,
        taken: taken != 0,
        wall_ms: u64::try_from(wall_ms).unwrap_or(0),
        claimer: row.try_get("claimer").map_err(sql)?,
        lease_until_ms: u64::try_from(lease).unwrap_or(0),
        live_until_ms: u64::try_from(live).unwrap_or(0),
        sealed: row.try_get("sealed").map_err(sql)?,
        answer: row.try_get("answer").map_err(sql)?,
        also: Vec::new(),
    })
}

/// Run `run_id`'s other requests, by sequence.
async fn also_of<'c>(
    executor: impl sqlx::SqliteExecutor<'c>,
    run_id: &str,
) -> Result<Vec<AlsoWaits>, StoreError> {
    let rows = sqlx::query(
        "SELECT approval_id, sequence FROM suspended_requests
         WHERE run_id = ?1 ORDER BY sequence",
    )
    .bind(run_id)
    .fetch_all(executor)
    .await
    .map_err(sql)?;
    rows.iter()
        .map(|row| {
            let sequence: i64 = row.try_get("sequence").map_err(sql)?;
            Ok(AlsoWaits {
                approval_id: row.try_get("approval_id").map_err(sql)?,
                sequence: u64::try_from(sequence)
                    .map_err(|_| StoreError::new("a negative sequence"))?,
            })
        })
        .collect()
}

impl SqliteStore {
    /// `row`, its other requests read in.
    async fn with_also(&self, mut row: SuspendedRow) -> Result<SuspendedRow, StoreError> {
        row.also = also_of(self.pool(), &row.run_id).await?;
        Ok(row)
    }
}

#[async_trait]
impl SuspendedStore for SqliteStore {
    async fn put_suspended(&self, row: &SuspendedRow) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        // The row and its other requests together, in place of the run's
        // earlier ones.
        let mut transaction = self.pool().begin().await.map_err(sql)?;
        sqlx::query(
            "INSERT INTO suspended
                 (run_id, user, approval_id, sequence, taken, sealed, wall_ms, lease_until_ms,
                  live_until_ms)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, 0, ?7)
             ON CONFLICT (run_id) DO UPDATE SET
                 user = excluded.user, approval_id = excluded.approval_id,
                 sequence = excluded.sequence, taken = 0, sealed = excluded.sealed,
                 answer = NULL, wall_ms = excluded.wall_ms, claimer = NULL,
                 lease_until_ms = 0, live_until_ms = excluded.live_until_ms",
        )
        .bind(&row.run_id)
        .bind(&row.user)
        .bind(&row.approval_id)
        .bind(sequence_of(row.sequence)?)
        .bind(&row.sealed)
        .bind(int(row.wall_ms))
        .bind(int(row.live_until_ms))
        .execute(&mut *transaction)
        .await
        .map_err(sql)?;
        sqlx::query("DELETE FROM suspended_requests WHERE run_id = ?1")
            .bind(&row.run_id)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        for also in &row.also {
            sqlx::query(
                "INSERT INTO suspended_requests (run_id, approval_id, sequence)
                 VALUES (?1, ?2, ?3)",
            )
            .bind(&row.run_id)
            .bind(&also.approval_id)
            .bind(sequence_of(also.sequence)?)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(())
    }

    async fn suspended(&self, run_id: &str) -> Result<Option<SuspendedRow>, StoreError> {
        let row = sqlx::query(
            "SELECT run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                    claimer, lease_until_ms, live_until_ms
             FROM suspended WHERE run_id = ?1",
        )
        .bind(run_id)
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        match row.as_ref().map(row_of).transpose()? {
            Some(row) => Ok(Some(self.with_also(row).await?)),
            None => Ok(None),
        }
    }

    async fn unclaimed(&self, after: &str, limit: u32) -> Result<Vec<SuspendedRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                    claimer, lease_until_ms, live_until_ms
             FROM suspended WHERE taken = 0 AND answer IS NULL AND run_id > ?2
             ORDER BY run_id LIMIT ?1",
        )
        .bind(i64::from(limit))
        .bind(after)
        .fetch_all(self.pool())
        .await
        .map_err(sql)?;
        let mut unclaimed = Vec::with_capacity(rows.len());
        for row in &rows {
            unclaimed.push(self.with_also(row_of(row)?).await?);
        }
        Ok(unclaimed)
    }

    async fn take_suspended(
        &self,
        run_id: &str,
        approval_id: &str,
        claim: &Claim,
    ) -> Result<Option<SuspendedRow>, StoreError> {
        let _turn = self.write_turn().await?;
        // One statement: only one claim finds the row free, with no answer,
        // and unclaimed or past its lease.
        let row = sqlx::query(
            "UPDATE suspended SET taken = 1, claimer = ?3,
                 lease_until_ms = ?4 + wall_ms + ?5
             WHERE run_id = ?1 AND approval_id = ?2
                 AND answer IS NULL AND (taken = 0 OR lease_until_ms <= ?4)
             RETURNING run_id, user, approval_id, sequence, taken, sealed, answer, wall_ms,
                 claimer, lease_until_ms, live_until_ms",
        )
        .bind(run_id)
        .bind(approval_id)
        .bind(&claim.claimer)
        .bind(int(claim.now_ms))
        .bind(int(LEASE_GRACE_MS))
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        match row.as_ref().map(row_of).transpose()? {
            Some(row) => Ok(Some(self.with_also(row).await?)),
            None => Ok(None),
        }
    }

    async fn delete_suspended(&self, run_id: &str) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        let mut transaction = self.pool().begin().await.map_err(sql)?;
        for statement in [
            "DELETE FROM suspended_requests WHERE run_id = ?1",
            "DELETE FROM suspended WHERE run_id = ?1",
        ] {
            sqlx::query(statement)
                .bind(run_id)
                .execute(&mut *transaction)
                .await
                .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)?;
        Ok(())
    }

    async fn not_running(&self, run_id: &str) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        sqlx::query("UPDATE suspended SET live_until_ms = 0 WHERE run_id = ?1")
            .bind(run_id)
            .execute(self.pool())
            .await
            .map_err(sql)?;
        Ok(())
    }

    async fn put_answer(&self, run_id: &str, sealed: &[u8]) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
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
            wall_ms: 1_000,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: 0,
            sealed: vec![1, 2, 3],
            answer: None,
            also: Vec::new(),
        }
    }

    /// A claim by `who` at `now_ms`.
    fn claim(who: &str, now_ms: u64) -> Claim {
        Claim {
            claimer: who.to_owned(),
            now_ms,
        }
    }

    /// `row` as claimed by `who` at `now_ms`.
    fn claimed(row: SuspendedRow, who: &str, now_ms: u64) -> SuspendedRow {
        SuspendedRow {
            taken: true,
            claimer: Some(who.to_owned()),
            lease_until_ms: now_ms + row.wall_ms + LEASE_GRACE_MS,
            ..row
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
        let at = |now_ms| claim("srv_a", now_ms);
        assert_eq!(
            store
                .take_suspended("run_1", "apr_9", &at(10))
                .await
                .expect("take"),
            None
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &at(10))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_1"), "srv_a", 10))
        );
        // Under its lease, nobody claims it again.
        let lease = 10 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &claim("srv_b", lease - 1))
                .await
                .expect("take"),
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
            store
                .take_suspended("run_1", "apr_2", &at(20))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_2"), "srv_a", 20))
        );
        assert_eq!(store.suspended("run_9").await.expect("peek"), None);
        assert_eq!(
            store
                .take_suspended("run_9", "apr_1", &at(20))
                .await
                .expect("take"),
            None
        );
        // Past its lease with no answer kept, the claimer stopped mid-way:
        // the run is claimed again, by one caller (A2 of the review of
        // #280).
        let lease = 20 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &claim("srv_b", lease))
                .await
                .expect("take"),
            Some(claimed(row("run_1", "apr_2"), "srv_b", lease))
        );
        assert_eq!(
            store
                .take_suspended("run_1", "apr_2", &claim("srv_c", lease))
                .await
                .expect("take"),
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

    /// F1 of the re-check of #291 at `fc0021d5`: a stored row with an
    /// answer is an ended run. `take_suspended` never claims it, whether it
    /// was never claimed or was claimed and its lease passed; `unclaimed`
    /// does not list it. The row and its answer stay.
    async fn never_claims_an_answered_row(store: &dyn SuspendedStore) {
        let at = |now_ms| claim("srv_a", now_ms);
        // Never claimed, its answer kept.
        store
            .put_suspended(&row("run_1", "apr_1"))
            .await
            .expect("put");
        store.put_answer("run_1", b"ANSWER").await.expect("answer");
        assert_eq!(
            store
                .take_suspended("run_1", "apr_1", &at(10))
                .await
                .expect("take"),
            None
        );
        let kept = store.suspended("run_1").await.expect("peek").expect("kept");
        assert!(!kept.taken);
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        // Claimed, its answer kept, its lease passed.
        store
            .put_suspended(&row("run_2", "apr_2"))
            .await
            .expect("put");
        assert!(
            store
                .take_suspended("run_2", "apr_2", &at(10))
                .await
                .expect("take")
                .is_some()
        );
        store.put_answer("run_2", b"ANSWER").await.expect("answer");
        let past = claim("srv_b", 10 + 1_000 + LEASE_GRACE_MS + 1);
        assert_eq!(
            store
                .take_suspended("run_2", "apr_2", &past)
                .await
                .expect("take"),
            None
        );
        let kept = store.suspended("run_2").await.expect("peek").expect("kept");
        assert_eq!(kept.claimer.as_deref(), Some("srv_a"));
        assert_eq!(kept.answer.as_deref(), Some(&b"ANSWER"[..]));
        // A sweep lists only the row with no answer.
        store
            .put_suspended(&row("run_3", "apr_3"))
            .await
            .expect("put");
        let listed: Vec<String> = store
            .unclaimed("", 100)
            .await
            .expect("unclaimed")
            .into_iter()
            .map(|r| r.run_id)
            .collect();
        assert_eq!(listed, ["run_3"]);
    }

    #[tokio::test]
    async fn app_008_a_row_with_an_answer_is_never_claimed_in_memory() {
        never_claims_an_answered_row(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_008_a_row_with_an_answer_is_never_claimed_in_sqlite() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("store");
        never_claims_an_answered_row(&store).await;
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
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 0);
        for run_id in ["run_1", "run_2", "run_3"] {
            store
                .put_suspended(&row(run_id, "apr_1"))
                .await
                .expect("put");
        }
        assert!(
            store
                .take_suspended("run_2", "apr_1", &claim("srv_a", 10))
                .await
                .expect("take")
                .is_some()
        );
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 2);
        // A2 of the review of #280: a claim past its lease with no answer is
        // an interrupted run, which `resume_run` continues.
        let lease = 10 + 1_000 + LEASE_GRACE_MS;
        assert_eq!(reader.interrupted_runs(lease - 1).await.expect("count"), 0);
        assert_eq!(reader.interrupted_runs(lease).await.expect("count"), 1);
        store.put_answer("run_2", b"ANSWER").await.expect("answer");
        assert_eq!(reader.interrupted_runs(lease).await.expect("count"), 0);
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
        // Private, as every store file must be (#299, ruling B).
        #[cfg(unix)]
        std::fs::set_permissions(
            &path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("chmod");
        let reader = crate::JournalReader::open(&path).await.expect("reader");
        assert_eq!(reader.suspended_runs(0).await.expect("count"), 0);
    }

    /// #376 x #291 (the architect's read of the merge of main into #291):
    /// marking a run's row as run by no process is a write, so it takes
    /// the store's write turn. While the store's writer holds the turn, it
    /// fails as a busy store does, within the bound, and the row keeps its
    /// `live_until_ms`. #368 brings the same test for the suspended runs'
    /// other writes; whichever of the two merges second puts this one with
    /// it.
    #[tokio::test]
    async fn app_006_marking_a_run_free_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open_busy(
            &dir.path().join("journal.db"),
            crate::Durability::Process,
            std::time::Duration::from_millis(250),
        )
        .await
        .expect("open");
        let live = SuspendedRow {
            live_until_ms: 5_000,
            ..row("run_1", "apr_1")
        };
        store.put_suspended(&live).await.expect("put");
        {
            let _held = store.write_turn().await.expect("the turn");
            let begun = std::time::Instant::now();
            assert!(
                store.not_running("run_1").await.is_err(),
                "the row was marked while the store's writer held the turn"
            );
            let took = begun.elapsed();
            assert!(
                took < crate::store::REFUSED_WITHIN,
                "the mark waited past {:?}: {took:?}",
                crate::store::REFUSED_WITHIN
            );
        }
        let row = store.suspended("run_1").await.expect("peek");
        assert_eq!(row, Some(live.clone()), "the refused mark wrote");
        store.not_running("run_1").await.expect("the turn is free");
        let row = store.suspended("run_1").await.expect("peek");
        assert_eq!(row.map(|row| row.live_until_ms), Some(0));
    }
}
