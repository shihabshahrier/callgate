//! Conversation taint (GAT-005; gate.md, "Taint tracking"; data.md,
//! "Storage"): for each conversation, the source labels that reached the
//! model in it, and when it was last active.
//!
//! - **Kept in the store,** so it survives a restart and every replica on
//!   the same store sees it (criteria 3 and 4).
//! - **It expires** after `ttl_ms` with no activity (`[taint]
//!   conversation_ttl`, criterion 6), and the touch margin
//!   ([`touch_margin_ms`]): a conversation is alive while
//!   `now < active + ttl + margin`, and an expired one has no taint. Every
//!   MCP request in the conversation is activity (the decision on #134), and
//!   so is taint joining it. The host stores activity
//!   ([`Conversations::touch_conversation`]) only once the stored one is
//!   more than a margin old (#373), so a conversation lives at least
//!   `ttl` after its last activity, and at most the margin more.
//! - **The caller's clock:** each method takes `now_ms` from the host's
//!   clock; nothing here reads one, and the gate reads neither the store nor
//!   a clock (criterion 11). A clock that went back never shortens a
//!   conversation: its activity only moves forward.
//! - **The key** is the conversation id as the host keys it (the client's
//!   id, `mac:<hex>`, or a minted `conv_…`); it is stored as it is.
//!
//! A conversation with no taint has no row: touching it changes nothing,
//! so a stream of fresh conversations that read nothing stores nothing.
//! Expired rows are deleted a few at a time as taint is added.

use std::collections::BTreeSet;

use async_trait::async_trait;
use sqlx::Row;

use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

pub(crate) const SCHEMA: &[&str] = &[
    // GAT-005: one row per conversation that has taint. `taint` is a JSON
    // array of labels, sorted, one of each.
    "CREATE TABLE IF NOT EXISTS conversations (
        key       TEXT    NOT NULL PRIMARY KEY,
        taint     TEXT    NOT NULL,
        active_ms INTEGER NOT NULL
    )",
    "CREATE INDEX IF NOT EXISTS conversations_active ON conversations (active_ms)",
];

/// Expired rows deleted at most each time taint is added, so the work per
/// call stays bounded however many conversations expired.
const SWEEP: i64 = 32;

/// How old a conversation's stored activity may be before activity in it is
/// written again: `min(60 s, ttl / 10)` (#373). A conversation lives this
/// much past `ttl` after its stored activity, so one whose last activity
/// was not written still lives `ttl` after it.
pub fn touch_margin_ms(ttl_ms: i64) -> i64 {
    (ttl_ms / 10).clamp(0, 60_000)
}

/// A conversation's row as read: its taint and its stored activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationRead {
    /// Its labels, sorted, one of each.
    pub taint: Vec<String>,
    /// Its last stored activity, in ms on the host's clock.
    pub active_ms: i64,
}

/// Conversation taint, kept per conversation key (GAT-005).
#[async_trait]
pub trait Conversations: Send + Sync {
    /// Activity in conversation `key` at `now_ms`: an alive conversation's
    /// expiry restarts. An expired one, or one with no taint, is left as it
    /// is. `true` when a row moved, its stored activity now `now_ms` or
    /// later; `false` when no alive row was there, so a caller never takes
    /// a touch that stored nothing for activity in the store (S1 of the
    /// design review of #376).
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError>;

    /// Conversation `key` at `now_ms`, its taint and stored activity, in one
    /// read: `None` when it expired or has no taint. Reading is not
    /// activity.
    async fn conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Option<ConversationRead>, StoreError>;

    /// The taint of conversation `key` at `now_ms`, sorted: none when it
    /// expired or has none ([`conversation`](Self::conversation)).
    async fn conversation_taint(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Vec<String>, StoreError> {
        Ok(self
            .conversation(key, now_ms, ttl_ms)
            .await?
            .map(|read| read.taint)
            .unwrap_or_default())
    }

    /// Adds `labels` to conversation `key`'s taint at `now_ms` (an expired
    /// conversation starts again from none), and records the activity. All
    /// in one transaction, so concurrent writers, in this process or
    /// another on the same store, lose no label.
    async fn add_conversation_taint(
        &self,
        key: &str,
        labels: &[String],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError>;
}

/// The latest stored activity at which a conversation is expired at
/// `now_ms`: it is alive while its activity is after this, so for `ttl_ms`
/// and the touch margin past it. Every read, touch, add and sweep uses it,
/// and so does the host when it decides that a row it read cannot have
/// died since (the ruling on criterion 8 of #376).
pub fn alive_after(now_ms: i64, ttl_ms: i64) -> i64 {
    now_ms
        .saturating_sub(ttl_ms)
        .saturating_sub(touch_margin_ms(ttl_ms))
}

/// `labels` joined to `had`, sorted, one of each.
fn joined(had: &[String], labels: &[String]) -> Vec<String> {
    had.iter()
        .chain(labels)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// A conversation's row: its taint and last activity.
pub(crate) type ConversationRow = (Vec<String>, i64);

#[async_trait]
impl Conversations for MemoryStore {
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        let mut rows = self.conversations();
        if let Some((_, active)) = rows.get_mut(key)
            && *active > alive_after(now_ms, ttl_ms)
        {
            *active = (*active).max(now_ms);
            return Ok(true);
        }
        Ok(false)
    }

    async fn conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Option<ConversationRead>, StoreError> {
        Ok(self
            .conversations()
            .get(key)
            .filter(|(_, active)| *active > alive_after(now_ms, ttl_ms))
            .map(|(taint, active)| ConversationRead {
                taint: taint.clone(),
                active_ms: *active,
            }))
    }

    async fn add_conversation_taint(
        &self,
        key: &str,
        labels: &[String],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        let after = alive_after(now_ms, ttl_ms);
        let mut rows = self.conversations();
        let row = match rows.get(key) {
            Some((taint, active)) if *active > after => {
                (joined(taint, labels), (*active).max(now_ms))
            }
            _ => (joined(&[], labels), now_ms),
        };
        rows.insert(key.to_owned(), row);
        rows.retain(|_, (_, active)| *active > after);
        Ok(())
    }
}

#[async_trait]
impl Conversations for SqliteStore {
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        // One statement, so no transaction: only an alive row moves.
        let done = sqlx::query(
            "UPDATE conversations SET active_ms = MAX(active_ms, ?)
             WHERE key = ? AND active_ms > ?",
        )
        .bind(now_ms)
        .bind(key)
        .bind(alive_after(now_ms, ttl_ms))
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(done.rows_affected() > 0)
    }

    async fn conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<Option<ConversationRead>, StoreError> {
        let row = sqlx::query(
            "SELECT taint, active_ms FROM conversations WHERE key = ? AND active_ms > ?",
        )
        .bind(key)
        .bind(alive_after(now_ms, ttl_ms))
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        match row {
            None => Ok(None),
            Some(row) => Ok(Some(ConversationRead {
                taint: labels_of(&row.try_get::<String, _>("taint").map_err(sql)?)?,
                active_ms: row.try_get("active_ms").map_err(sql)?,
            })),
        }
    }

    async fn add_conversation_taint(
        &self,
        key: &str,
        labels: &[String],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        let after = alive_after(now_ms, ttl_ms);
        // `BEGIN IMMEDIATE` takes the write lock before the read, so two
        // writers (two replicas included) never both read the old taint
        // and each store their own labels over the other's.
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        let row = sqlx::query("SELECT taint, active_ms FROM conversations WHERE key = ?")
            .bind(key)
            .fetch_optional(&mut *tx)
            .await
            .map_err(sql)?;
        let (had, active) = match row {
            Some(row) => {
                let active: i64 = row.try_get("active_ms").map_err(sql)?;
                if active > after {
                    let taint: String = row.try_get("taint").map_err(sql)?;
                    (labels_of(&taint)?, active.max(now_ms))
                } else {
                    (Vec::new(), now_ms)
                }
            }
            None => (Vec::new(), now_ms),
        };
        let taint = serde_json::to_string(&joined(&had, labels))
            .map_err(|error| StoreError::new(error.to_string()))?;
        sqlx::query(
            "INSERT INTO conversations (key, taint, active_ms) VALUES (?, ?, ?)
             ON CONFLICT (key) DO UPDATE
             SET taint = excluded.taint, active_ms = excluded.active_ms",
        )
        .bind(key)
        .bind(taint)
        .bind(active)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
        sqlx::query(
            "DELETE FROM conversations WHERE key IN
             (SELECT key FROM conversations WHERE active_ms <= ? LIMIT ?)",
        )
        .bind(after)
        .bind(SWEEP)
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
        tx.commit().await.map_err(sql)?;
        Ok(())
    }
}

/// A stored taint: a JSON array of labels.
fn labels_of(text: &str) -> Result<Vec<String>, StoreError> {
    serde_json::from_str(text).map_err(|error| {
        StoreError::new(format!(
            "a conversation's stored taint is not a list of labels: {error}"
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: i64 = 60_000;

    fn labels(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    /// What every backend does, by GAT-005's criteria 6 and 7.
    async fn keeps_taint_as_ruled(store: &dyn Conversations) {
        let ttl = MINUTE;
        // No row: no taint, and touching stores nothing.
        store.touch_conversation("c", 0, ttl).await.expect("touch");
        assert!(
            store
                .conversation_taint("c", 0, ttl)
                .await
                .expect("read")
                .is_empty()
        );

        // Labels join, sorted, one of each; another key is unaffected.
        store
            .add_conversation_taint("c", &labels(&["untrusted", "finance"]), 0, ttl)
            .await
            .expect("add");
        store
            .add_conversation_taint("c", &labels(&["untrusted", "private"]), 1_000, ttl)
            .await
            .expect("add");
        assert_eq!(
            store
                .conversation_taint("c", 1_000, ttl)
                .await
                .expect("read"),
            ["finance", "private", "untrusted"]
        );
        assert!(
            store
                .conversation_taint("d", 1_000, ttl)
                .await
                .expect("read")
                .is_empty()
        );

        // Alive until a full TTL and the touch margin pass with no activity
        // (the last at 1 s; the margin of a minute's TTL is 6 s, #373).
        assert_eq!(
            store
                .conversation_taint("c", 66_999, ttl)
                .await
                .expect("read")
                .len(),
            3
        );
        assert!(
            store
                .conversation_taint("c", 67_000, ttl)
                .await
                .expect("read")
                .is_empty()
        );

        // Touching within the TTL keeps it alive past the first expiry;
        // reading is not activity.
        store
            .touch_conversation("c", 60_000, ttl)
            .await
            .expect("touch");
        assert_eq!(
            store
                .conversation_taint("c", 125_999, ttl)
                .await
                .expect("read")
                .len(),
            3
        );
        assert!(
            store
                .conversation_taint("c", 126_000, ttl)
                .await
                .expect("read")
                .is_empty()
        );

        // Touching an expired conversation does not bring it back, and taint
        // added after expiry starts from none.
        store
            .touch_conversation("c", 130_000, ttl)
            .await
            .expect("touch");
        assert!(
            store
                .conversation_taint("c", 130_000, ttl)
                .await
                .expect("read")
                .is_empty()
        );
        store
            .add_conversation_taint("c", &labels(&["egress-only"]), 130_000, ttl)
            .await
            .expect("add");
        assert_eq!(
            store
                .conversation_taint("c", 130_000, ttl)
                .await
                .expect("read"),
            ["egress-only"]
        );

        // A clock that went back neither shortens a conversation nor revives
        // an expired one.
        store
            .touch_conversation("c", 100_000, ttl)
            .await
            .expect("touch");
        assert_eq!(
            store
                .conversation_taint("c", 189_999, ttl)
                .await
                .expect("read")
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn gat_005_memory_conversations_keep_taint_as_ruled() {
        keeps_taint_as_ruled(&MemoryStore::new()).await;
    }

    /// Criterion 5 of #373: the read gives a conversation's stored activity
    /// with its taint, and a conversation lives `conversation_ttl` after its
    /// activity and at most the touch margin more, `min(60 s, ttl / 10)`.
    /// So one whose activity was stored at most a margin before its last
    /// call never ends before `conversation_ttl` after that call.
    async fn lives_its_ttl_and_at_most_the_margin_more(store: &dyn Conversations) {
        assert_eq!(touch_margin_ms(MINUTE), 6_000);
        assert_eq!(touch_margin_ms(10 * MINUTE), MINUTE);
        assert_eq!(touch_margin_ms(24 * 60 * MINUTE), MINUTE);
        let ttl = 10 * MINUTE;
        let margin = touch_margin_ms(ttl);
        assert!(
            store
                .conversation("c", 0, ttl)
                .await
                .expect("read")
                .is_none()
        );
        store
            .add_conversation_taint("c", &labels(&["untrusted"]), 0, ttl)
            .await
            .expect("add");
        let read = store
            .conversation("c", 1_000, ttl)
            .await
            .expect("read")
            .expect("alive");
        assert_eq!(read.taint, ["untrusted"]);
        assert_eq!(read.active_ms, 0, "reading is not activity");
        // The last call came a margin after the stored activity, and
        // touched nothing: the conversation lives `ttl` after it.
        let last_call = margin;
        for now in [ttl - 1_000, last_call + ttl - 1] {
            assert!(
                store
                    .conversation("c", now, ttl)
                    .await
                    .expect("read")
                    .is_some(),
                "ended at {now} ms, before conversation_ttl"
            );
            assert_eq!(
                store.conversation_taint("c", now, ttl).await.expect("read"),
                ["untrusted"]
            );
        }
        assert!(
            store
                .conversation("c", ttl + margin + 1_000, ttl)
                .await
                .expect("read")
                .is_none(),
            "alive past conversation_ttl and the margin"
        );
        // Taint added then starts from none, and a sweep removes the row.
        store
            .add_conversation_taint("d", &labels(&["finance"]), ttl + margin + 1_000, ttl)
            .await
            .expect("add");
        assert!(
            store
                .conversation("c", 0, ttl)
                .await
                .expect("read")
                .is_none(),
            "the expired row was not swept"
        );
    }

    #[tokio::test]
    async fn gat_005_memory_conversations_live_their_ttl_and_at_most_the_margin_more() {
        lives_its_ttl_and_at_most_the_margin_more(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn gat_005_sqlite_conversations_live_their_ttl_and_at_most_the_margin_more() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(&dir.path().join("journal.db"))
            .await
            .expect("open");
        lives_its_ttl_and_at_most_the_margin_more(&store).await;
    }

    #[tokio::test]
    async fn gat_005_sqlite_conversations_keep_taint_as_ruled_and_persist() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("open");
        keeps_taint_as_ruled(&store).await;
        store
            .add_conversation_taint("kept", &labels(&["untrusted"]), 0, MINUTE)
            .await
            .expect("add");
        crate::Store::close(&store).await;
        // Another process on the same file (a restart, or a replica).
        let reopened = SqliteStore::open(&path).await.expect("reopen");
        assert_eq!(
            reopened
                .conversation_taint("kept", 1_000, MINUTE)
                .await
                .expect("read"),
            ["untrusted"]
        );
    }

    #[tokio::test]
    async fn gat_005_concurrent_writers_lose_no_label() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let one = std::sync::Arc::new(SqliteStore::open(&path).await.expect("open"));
        let two = std::sync::Arc::new(SqliteStore::open(&path).await.expect("open"));
        let mut tasks = Vec::new();
        for i in 0..40 {
            let store = if i % 2 == 0 { one.clone() } else { two.clone() };
            tasks.push(tokio::spawn(async move {
                store
                    .add_conversation_taint("shared", &[format!("l{i:02}")], 0, MINUTE)
                    .await
            }));
        }
        for task in tasks {
            task.await.expect("joined").expect("added");
        }
        assert_eq!(
            one.conversation_taint("shared", 0, MINUTE)
                .await
                .expect("read")
                .len(),
            40
        );
    }

    /// The design review of #376: a direct call may skip its delivery read
    /// because nothing but the expiry sweep removes a conversation's row,
    /// by the rule a read uses. So the sweep in `add_conversation_taint` is
    /// the only SQL in the crates' code that deletes rows of that table, or
    /// drops it, and it deletes only rows past `alive_after`. Tests, which
    /// damage stores on purpose, are left out: `tests` and `benches`
    /// directories, `tests.rs` files, and each file's `#[cfg(test)] mod`.
    #[test]
    fn gat_005_the_expiry_sweep_is_the_only_delete_of_a_conversation_row() {
        let table = "conversations";
        let patterns = [
            format!("delete from {table}"),
            format!("drop table {table}"),
            format!("drop table if exists {table}"),
        ];
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut found = Vec::new();
        let mut dirs = vec![crates.clone()];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).expect("a directory").flatten() {
                let path = entry.path();
                let name = entry.file_name();
                if path.is_dir() {
                    if !["target", "tests", "benches"].iter().any(|n| name == *n) {
                        dirs.push(path);
                    }
                    continue;
                }
                if name == "tests.rs"
                    || !matches!(
                        path.extension().and_then(|e| e.to_str()),
                        Some("rs" | "sql")
                    )
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("a source file");
                let mut flat = text
                    .to_lowercase()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if let Some(at) = flat.find("#[cfg(test)] mod ") {
                    flat.truncate(at);
                }
                for pattern in &patterns {
                    for (at, _) in flat.match_indices(pattern.as_str()) {
                        let shown = path.strip_prefix(&crates).unwrap_or(&path);
                        found.push((
                            shown.display().to_string(),
                            flat[at..].chars().take(160).collect::<String>(),
                        ));
                    }
                }
            }
        }
        assert_eq!(found.len(), 1, "{found:#?}");
        let (file, statement) = &found[0];
        assert_eq!(file, "callgate-journal/src/conversations.rs", "{found:#?}");
        assert!(
            statement.contains("where active_ms <= ? limit ?)")
                && statement.contains(".bind(after)"),
            "{statement}"
        );
    }

    #[tokio::test]
    async fn gat_005_expired_conversations_are_swept_a_few_at_a_time() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("open");
        for i in 0..(SWEEP * 2 + 5) {
            store
                .add_conversation_taint(&format!("old-{i}"), &labels(&["untrusted"]), 0, MINUTE)
                .await
                .expect("add");
        }
        let count = |store: &SqliteStore| {
            let pool = store.pool().clone();
            async move {
                sqlx::query("SELECT COUNT(*) AS n FROM conversations")
                    .fetch_one(&pool)
                    .await
                    .expect("count")
                    .get::<i64, _>("n")
            }
        };
        assert_eq!(count(&store).await, SWEEP * 2 + 5);
        // Each later add deletes at most `SWEEP` expired rows.
        store
            .add_conversation_taint("new-1", &labels(&["private"]), 2 * MINUTE, MINUTE)
            .await
            .expect("add");
        assert_eq!(count(&store).await, SWEEP + 5 + 1);
        store
            .add_conversation_taint("new-2", &labels(&["private"]), 2 * MINUTE, MINUTE)
            .await
            .expect("add");
        store
            .add_conversation_taint("new-3", &labels(&["private"]), 2 * MINUTE, MINUTE)
            .await
            .expect("add");
        assert_eq!(count(&store).await, 3);
    }

    /// S1 of the design review of #376: a touch says whether a row moved,
    /// so the host notes activity only the store holds. No row, an expired
    /// row, and an alive row, on each backend.
    async fn a_touch_says_whether_a_row_moved(store: &dyn Conversations) {
        let ttl = MINUTE;
        let margin = touch_margin_ms(ttl);
        assert!(
            !store.touch_conversation("c", 0, ttl).await.expect("touch"),
            "no row moved"
        );
        store
            .add_conversation_taint("c", &labels(&["untrusted"]), 0, ttl)
            .await
            .expect("add");
        assert!(
            store
                .touch_conversation("c", 1_000, ttl)
                .await
                .expect("touch"),
            "an alive row did not move"
        );
        let read = store
            .conversation("c", 1_000, ttl)
            .await
            .expect("read")
            .expect("alive");
        assert!(read.active_ms >= 1_000, "{}", read.active_ms);
        let expired = 1_000 + ttl + margin;
        assert!(
            !store
                .touch_conversation("c", expired, ttl)
                .await
                .expect("touch"),
            "an expired row moved"
        );
        assert_eq!(
            store.conversation("c", expired, ttl).await.expect("read"),
            None
        );
    }

    #[tokio::test]
    async fn gat_005_memory_touch_says_whether_a_row_moved() {
        a_touch_says_whether_a_row_moved(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn gat_005_sqlite_touch_says_whether_a_row_moved() {
        let dir = tempfile::tempdir().expect("dir");
        let store = SqliteStore::open(&dir.path().join("journal.db"))
            .await
            .expect("open");
        a_touch_says_whether_a_row_moved(&store).await;
    }
}
