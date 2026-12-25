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
//! A conversation with no taint and no denials has no row: touching it
//! changes nothing, so a stream of fresh conversations that read nothing
//! stores nothing. Expired rows are deleted a few at a time as taint or a
//! denial is added.
//!
//! **Denials** (APP-008; gate.md, "Escalation and fatigue"): the same row
//! counts the conversation's denials since its last approved request, and
//! keeps the tools they refused, so the count lives, expires and is shared
//! exactly as the taint is (ruling 5 on #219). A conversation with denials
//! has a row, taint or not.

use std::collections::BTreeSet;

use async_trait::async_trait;
use sqlx::Row;

use crate::store::{MemoryStore, SqliteStore, StoreError, sql};

pub(crate) const SCHEMA: &[&str] = &[
    // GAT-005: one row per conversation that has taint or, since APP-008,
    // denials. `taint` is a JSON array of labels, sorted, one of each.
    // `denials` counts the denials since the last approved request, and
    // `refused` is a JSON array of the tools they refused, in order, one of
    // each, at most `KEPT_REFUSED`.
    "CREATE TABLE IF NOT EXISTS conversations (
        key       TEXT    NOT NULL PRIMARY KEY,
        taint     TEXT    NOT NULL,
        active_ms INTEGER NOT NULL,
        denials   INTEGER NOT NULL DEFAULT 0,
        refused   TEXT    NOT NULL DEFAULT '[]'
    )",
    "CREATE INDEX IF NOT EXISTS conversations_active ON conversations (active_ms)",
];

/// The columns APP-008 added to `conversations`, each with the statement
/// that adds it to a table made before them: a row from then has no
/// denials.
pub(crate) const ADDED: &[(&str, &str)] = &[
    (
        "denials",
        "ALTER TABLE conversations ADD COLUMN denials INTEGER NOT NULL DEFAULT 0",
    ),
    (
        "refused",
        "ALTER TABLE conversations ADD COLUMN refused TEXT NOT NULL DEFAULT '[]'",
    ),
];

/// Adds `added`'s columns to a `table` made before them, each with its
/// statement. The check is repeated under the write lock, so two processes
/// opening the store at once add each column once.
pub(crate) async fn add_columns(
    pool: &sqlx::SqlitePool,
    table: &str,
    added: &[(&str, &'static str)],
) -> Result<(), StoreError> {
    async fn missing<'e>(
        executor: impl sqlx::SqliteExecutor<'e>,
        table: &str,
        column: &str,
    ) -> Result<bool, StoreError> {
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM pragma_table_info(?) WHERE name = ?")
                .bind(table)
                .bind(column)
                .fetch_optional(executor)
                .await
                .map_err(sql)?;
        Ok(found.is_none())
    }
    let mut any = false;
    for (column, _) in added {
        any |= missing(pool, table, column).await?;
    }
    if !any {
        return Ok(());
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(sql)?;
    for (column, statement) in added {
        if missing(&mut *tx, table, column).await? {
            sqlx::query(*statement)
                .execute(&mut *tx)
                .await
                .map_err(sql)?;
        }
    }
    tx.commit().await.map_err(sql)?;
    Ok(())
}

/// The refused tools a conversation keeps (APP-008): ten to name, and one
/// more to say there were others.
pub const KEPT_REFUSED: usize = 11;

/// A conversation's denials (APP-008): how many since its last approved
/// request, and the tools they refused, in order, one of each, at most
/// [`KEPT_REFUSED`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConversationDenials {
    /// The denials counted.
    pub count: u32,
    /// The tools they refused, each a listed tool's `server.tool`.
    pub refused: Vec<String>,
}

impl ConversationDenials {
    /// These, and one more denial, of `tool`.
    fn and(mut self, tool: &str) -> Self {
        self.count = self.count.saturating_add(1);
        if self.refused.len() < KEPT_REFUSED && !self.refused.iter().any(|had| had == tool) {
            self.refused.push(tool.to_owned());
        }
        self
    }
}

/// Expired rows deleted at most each time a row changes
/// (`change_conversation`: taint or a denial added), so the work per call
/// stays bounded however many conversations expired.
const SWEEP: i64 = 32;

/// How old a conversation's stored activity may be before activity in it is
/// written again: `min(60 s, ttl / 10)` (#373). A conversation lives this
/// much past `ttl` after its stored activity, so one whose last activity
/// was not written still lives `ttl` after it.
pub fn touch_margin_ms(ttl_ms: i64) -> i64 {
    (ttl_ms / 10).clamp(0, 60_000)
}

/// A conversation's row as read: its taint, its stored activity and its
/// denials, in one statement (the ruling on the merge of main into #291).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversationRead {
    /// Its labels, sorted, one of each.
    pub taint: Vec<String>,
    /// Its last stored activity, in ms on the host's clock.
    pub active_ms: i64,
    /// Its denials since its last approved request (APP-008).
    pub denials: ConversationDenials,
}

/// Conversation taint, kept per conversation key (GAT-005).
#[async_trait]
pub trait Conversations: Send + Sync {
    /// Activity in conversation `key` at `now_ms`: any alive row's expiry
    /// restarts, whether it holds taint, denials or both. An expired row,
    /// or a key with no row, is left as it is. `true` when a row moved, its
    /// stored activity now `now_ms` or later; `false` when no alive row was
    /// there, so a caller never takes a touch that stored nothing for
    /// activity in the store (S1 of the design review of #376).
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError>;

    /// Conversation `key` at `now_ms`, its taint, stored activity and
    /// denials, in one read: `None` when it expired or has no row (no taint
    /// and, since APP-008, no denials; a row with denials only reads with
    /// no taint). Reading is not activity.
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

    /// Conversation `key`'s denials at `now_ms` (APP-008): none when it
    /// expired or has none. Reading is not activity.
    ///
    /// For the fallback only: a request decides on the denials that
    /// [`conversation`](Self::conversation) gave its start read, with the
    /// taint, in one statement. This reads them alone when that read
    /// failed, or for a request that made none (the ruling on the merge of
    /// main into #291).
    async fn conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<ConversationDenials, StoreError>;

    /// Counts a denial of `tool` in conversation `key` at `now_ms` (an
    /// expired conversation starts again from none, its taint too), and
    /// records the activity. All in one transaction, as taint is added, so
    /// concurrent writers lose no denial.
    async fn add_conversation_denial(
        &self,
        key: &str,
        tool: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError>;

    /// A request in conversation `key` was approved at `now_ms` (APP-008):
    /// an alive conversation's count goes back to none, and that is
    /// activity. An expired one, or one with no row, is left as it is.
    async fn reset_conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError>;

    /// Sets the `counted` mark of approval request `approval_id`, decided,
    /// by compare-and-set, and only when this call set it, applies `count`
    /// to conversation `key` at `now_ms` (none: no conversation counts),
    /// as [`add_conversation_denial`](Self::add_conversation_denial) and
    /// [`reset_conversation_denials`](Self::reset_conversation_denials) do,
    /// all in one transaction (APP-008; the rule of the delta read of #444,
    /// 8032492977). The mark is set once, ever, so a plan's answer counts
    /// once, by whoever set it, and a stop between the mark and the count
    /// cannot lose it. `true` when this call set the mark. A request that
    /// is pending, or that this store does not hold, is not marked:
    /// `false`. The request's row is in this store: `serve` keeps the
    /// approvals and the conversations in the journal's one store.
    async fn count_plan_answer(
        &self,
        approval_id: &str,
        key: Option<&str>,
        count: &PlanCount,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError>;
}

/// What a plan's answer does to the conversation its run started in
/// (APP-008; [`Conversations::count_plan_answer`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanCount {
    /// A denial, the person's or the request's expiry: one denial of this
    /// tool, the plan's first site that asks.
    Denial(String),
    /// An approval: the count goes back to none.
    Reset,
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

/// A conversation's row: its taint, last activity and denials.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConversationRow {
    taint: Vec<String>,
    active: i64,
    denials: ConversationDenials,
}

impl MemoryStore {
    /// Conversation `key`'s row while alive at `now_ms`, made (from none)
    /// when it has none or expired, after `change`; the activity moves to
    /// `now_ms`, and expired rows are dropped.
    fn change_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
        change: impl FnOnce(&mut ConversationRow),
    ) {
        let after = alive_after(now_ms, ttl_ms);
        let mut rows = self.conversations();
        let mut row = match rows.get(key) {
            Some(row) if row.active > after => row.clone(),
            _ => ConversationRow {
                active: now_ms,
                ..ConversationRow::default()
            },
        };
        row.active = row.active.max(now_ms);
        change(&mut row);
        rows.insert(key.to_owned(), row);
        rows.retain(|_, row| row.active > after);
    }
}

#[async_trait]
impl Conversations for MemoryStore {
    async fn touch_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        let mut rows = self.conversations();
        if let Some(row) = rows.get_mut(key)
            && row.active > alive_after(now_ms, ttl_ms)
        {
            row.active = row.active.max(now_ms);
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
            .filter(|row| row.active > alive_after(now_ms, ttl_ms))
            .map(|row| ConversationRead {
                taint: row.taint.clone(),
                active_ms: row.active,
                denials: row.denials.clone(),
            }))
    }

    async fn add_conversation_taint(
        &self,
        key: &str,
        labels: &[String],
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        self.change_conversation(key, now_ms, ttl_ms, |row| {
            row.taint = joined(&row.taint, labels);
        });
        Ok(())
    }

    async fn conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<ConversationDenials, StoreError> {
        Ok(self
            .conversations()
            .get(key)
            .filter(|row| row.active > alive_after(now_ms, ttl_ms))
            .map(|row| row.denials.clone())
            .unwrap_or_default())
    }

    async fn add_conversation_denial(
        &self,
        key: &str,
        tool: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        self.change_conversation(key, now_ms, ttl_ms, |row| {
            row.denials = std::mem::take(&mut row.denials).and(tool);
        });
        Ok(())
    }

    async fn reset_conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        let mut rows = self.conversations();
        if let Some(row) = rows.get_mut(key)
            && row.active > alive_after(now_ms, ttl_ms)
        {
            row.active = row.active.max(now_ms);
            row.denials = ConversationDenials::default();
        }
        Ok(())
    }

    async fn count_plan_answer(
        &self,
        approval_id: &str,
        key: Option<&str>,
        count: &PlanCount,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        // The approvals' lock is held over the count: the mark and the
        // count are one change, as SQLite's transaction makes them.
        let mut approvals = self.approvals();
        if !approvals.mark_counted(approval_id) {
            return Ok(false);
        }
        if let Some(key) = key {
            match count {
                PlanCount::Denial(tool) => self.change_conversation(key, now_ms, ttl_ms, |row| {
                    row.denials = std::mem::take(&mut row.denials).and(tool);
                }),
                PlanCount::Reset => {
                    let mut rows = self.conversations();
                    if let Some(row) = rows.get_mut(key)
                        && row.active > alive_after(now_ms, ttl_ms)
                    {
                        row.active = row.active.max(now_ms);
                        row.denials = ConversationDenials::default();
                    }
                }
            }
        }
        drop(approvals);
        Ok(true)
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
            "SELECT taint, active_ms, denials, refused FROM conversations
             WHERE key = ? AND active_ms > ?",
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
                denials: denials_of(&row)?,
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
        self.change_conversation(key, now_ms, ttl_ms, |taint, _| {
            *taint = joined(taint, labels);
        })
        .await
    }

    async fn conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<ConversationDenials, StoreError> {
        let row = sqlx::query(
            "SELECT denials, refused FROM conversations WHERE key = ? AND active_ms > ?",
        )
        .bind(key)
        .bind(alive_after(now_ms, ttl_ms))
        .fetch_optional(self.pool())
        .await
        .map_err(sql)?;
        match row {
            None => Ok(ConversationDenials::default()),
            Some(row) => denials_of(&row),
        }
    }

    async fn add_conversation_denial(
        &self,
        key: &str,
        tool: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        self.change_conversation(key, now_ms, ttl_ms, |_, denials| {
            *denials = std::mem::take(denials).and(tool);
        })
        .await
    }

    async fn reset_conversation_denials(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        // One statement, so no transaction: only an alive row changes.
        sqlx::query(
            "UPDATE conversations SET denials = 0, refused = '[]',
                                      active_ms = MAX(active_ms, ?)
             WHERE key = ? AND active_ms > ?",
        )
        .bind(now_ms)
        .bind(key)
        .bind(alive_after(now_ms, ttl_ms))
        .execute(self.pool())
        .await
        .map_err(sql)?;
        Ok(())
    }

    async fn count_plan_answer(
        &self,
        approval_id: &str,
        key: Option<&str>,
        count: &PlanCount,
        now_ms: i64,
        ttl_ms: i64,
    ) -> Result<bool, StoreError> {
        let _turn = self.write_turn().await?;
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        if !crate::approvals::mark_counted_on(&mut tx, approval_id).await? {
            // Nothing was written: the transaction is rolled back.
            tx.rollback().await.map_err(sql)?;
            return Ok(false);
        }
        if let Some(key) = key {
            match count {
                PlanCount::Denial(tool) => {
                    change_conversation_in(&mut tx, key, now_ms, ttl_ms, |_, denials| {
                        *denials = std::mem::take(denials).and(tool);
                    })
                    .await?;
                }
                PlanCount::Reset => {
                    sqlx::query(
                        "UPDATE conversations SET denials = 0, refused = '[]',
                                                  active_ms = MAX(active_ms, ?)
                         WHERE key = ? AND active_ms > ?",
                    )
                    .bind(now_ms)
                    .bind(key)
                    .bind(alive_after(now_ms, ttl_ms))
                    .execute(&mut *tx)
                    .await
                    .map_err(sql)?;
                }
            }
        }
        tx.commit().await.map_err(sql)?;
        Ok(true)
    }
}

impl SqliteStore {
    /// Conversation `key`'s taint and denials at `now_ms`, after `change`,
    /// stored with the activity (an expired conversation starts again from
    /// none); expired rows are deleted a few at a time.
    async fn change_conversation(
        &self,
        key: &str,
        now_ms: i64,
        ttl_ms: i64,
        change: impl FnOnce(&mut Vec<String>, &mut ConversationDenials) + Send,
    ) -> Result<(), StoreError> {
        let _turn = self.write_turn().await?;
        // `BEGIN IMMEDIATE` takes the write lock before the read, so two
        // writers (two replicas included) never both read the old row and
        // each store their own change over the other's.
        let mut tx = self
            .pool()
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(sql)?;
        change_conversation_in(&mut tx, key, now_ms, ttl_ms, change).await?;
        tx.commit().await.map_err(sql)?;
        Ok(())
    }
}

/// [`SqliteStore::change_conversation`]'s change, in transaction `tx`,
/// which the caller began with `BEGIN IMMEDIATE` and commits: the plan
/// count's ([`Conversations::count_plan_answer`]) is in the same one as its
/// mark.
async fn change_conversation_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    key: &str,
    now_ms: i64,
    ttl_ms: i64,
    change: impl FnOnce(&mut Vec<String>, &mut ConversationDenials) + Send,
) -> Result<(), StoreError> {
    let after = alive_after(now_ms, ttl_ms);
    let row =
        sqlx::query("SELECT taint, active_ms, denials, refused FROM conversations WHERE key = ?")
            .bind(key)
            .fetch_optional(&mut **tx)
            .await
            .map_err(sql)?;
    let (mut taint, mut denials, active) = match row {
        Some(row) => {
            let active: i64 = row.try_get("active_ms").map_err(sql)?;
            if active > after {
                let taint: String = row.try_get("taint").map_err(sql)?;
                (labels_of(&taint)?, denials_of(&row)?, active.max(now_ms))
            } else {
                (Vec::new(), ConversationDenials::default(), now_ms)
            }
        }
        None => (Vec::new(), ConversationDenials::default(), now_ms),
    };
    change(&mut taint, &mut denials);
    let taint =
        serde_json::to_string(&taint).map_err(|error| StoreError::new(error.to_string()))?;
    let refused = serde_json::to_string(&denials.refused)
        .map_err(|error| StoreError::new(error.to_string()))?;
    sqlx::query(
        "INSERT INTO conversations (key, taint, active_ms, denials, refused)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (key) DO UPDATE
         SET taint = excluded.taint, active_ms = excluded.active_ms,
             denials = excluded.denials, refused = excluded.refused",
    )
    .bind(key)
    .bind(taint)
    .bind(active)
    .bind(i64::from(denials.count))
    .bind(refused)
    .execute(&mut **tx)
    .await
    .map_err(sql)?;
    sqlx::query(
        "DELETE FROM conversations WHERE key IN
         (SELECT key FROM conversations WHERE active_ms <= ? LIMIT ?)",
    )
    .bind(after)
    .bind(SWEEP)
    .execute(&mut **tx)
    .await
    .map_err(sql)?;
    Ok(())
}

/// A stored row's denials.
fn denials_of(row: &sqlx::sqlite::SqliteRow) -> Result<ConversationDenials, StoreError> {
    let count: i64 = row.try_get("denials").map_err(sql)?;
    let refused: String = row.try_get("refused").map_err(sql)?;
    let refused: Vec<String> = serde_json::from_str(&refused).map_err(|error| {
        StoreError::new(format!(
            "a conversation's stored refused tools are not a list of names: {error}"
        ))
    })?;
    Ok(ConversationDenials {
        count: u32::try_from(count.max(0)).unwrap_or(u32::MAX),
        refused,
    })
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
    /// by the rule a read uses. So the sweep in `change_conversation`, which
    /// every add of taint or of a denial runs, is the only SQL in the
    /// crates' code that deletes rows of that table, or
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

    /// A conversation store whose writer can hold its write turn, with a
    /// busy timeout short enough for a test (#376).
    async fn turned(dir: &tempfile::TempDir) -> SqliteStore {
        SqliteStore::open_busy(
            &dir.path().join("journal.db"),
            crate::Durability::Process,
            std::time::Duration::from_millis(250),
        )
        .await
        .expect("open")
    }

    /// #376 x #291 (the architect's read of the merge of main into #291):
    /// adding taint or a denial goes through `change_conversation`, a
    /// write, so it takes the store's write turn. While the store's writer
    /// holds the turn, each add fails as a busy store does, within the
    /// bound, and writes nothing.
    #[tokio::test]
    async fn gat_005_adding_taint_or_a_denial_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let store = turned(&dir).await;
        {
            let _held = store.write_turn().await.expect("the turn");
            let begun = std::time::Instant::now();
            assert!(
                store
                    .add_conversation_taint("c", &labels(&["untrusted"]), 0, MINUTE)
                    .await
                    .is_err(),
                "taint was added while the store's writer held the turn"
            );
            assert!(
                store
                    .add_conversation_denial("c", "svc.t", 0, MINUTE)
                    .await
                    .is_err(),
                "a denial was added while the store's writer held the turn"
            );
            let took = begun.elapsed();
            assert!(
                took < crate::store::REFUSED_WITHIN,
                "the adds waited past {:?}: {took:?}",
                crate::store::REFUSED_WITHIN
            );
        }
        assert_eq!(
            store.conversation("c", 0, MINUTE).await.expect("read"),
            None,
            "a refused add wrote a row"
        );
        store
            .add_conversation_denial("c", "svc.t", 0, MINUTE)
            .await
            .expect("the turn is free");
        assert_eq!(
            store
                .conversation_denials("c", 0, MINUTE)
                .await
                .expect("read")
                .count,
            1
        );
    }

    /// #376 x #291 (the architect's read of the merge of main into #291):
    /// an approved request's reset of the conversation's denials is a
    /// write, so it takes the store's write turn. While the store's writer
    /// holds the turn, the reset fails as a busy store does, within the
    /// bound, and the count stays.
    #[tokio::test]
    async fn app_008_resetting_a_conversations_denials_takes_the_stores_write_turn() {
        let dir = tempfile::tempdir().expect("dir");
        let store = turned(&dir).await;
        store
            .add_conversation_denial("c", "svc.t", 0, MINUTE)
            .await
            .expect("a denial");
        {
            let _held = store.write_turn().await.expect("the turn");
            let begun = std::time::Instant::now();
            assert!(
                store
                    .reset_conversation_denials("c", 1, MINUTE)
                    .await
                    .is_err(),
                "a reset went on while the store's writer held the turn"
            );
            let took = begun.elapsed();
            assert!(
                took < crate::store::REFUSED_WITHIN,
                "the reset waited past {:?}: {took:?}",
                crate::store::REFUSED_WITHIN
            );
        }
        let read = store
            .conversation_denials("c", 1, MINUTE)
            .await
            .expect("read");
        assert_eq!(read.count, 1, "the refused reset changed the count");
        store
            .reset_conversation_denials("c", 1, MINUTE)
            .await
            .expect("the turn is free");
        let read = store
            .conversation_denials("c", 1, MINUTE)
            .await
            .expect("read");
        assert_eq!(read.count, 0);
    }

    /// What every backend does with denials, by APP-008's criteria and
    /// ruling 5 on #219: the count lives in the taint's row, as long.
    async fn keeps_denials_as_ruled(store: &dyn Conversations) {
        let ttl = MINUTE;
        let read = |key: &'static str, now: i64| async move {
            store
                .conversation_denials(key, now, ttl)
                .await
                .expect("read")
        };
        assert_eq!(read("c", 0).await, ConversationDenials::default());

        // Each denial counts; a tool is kept once, in order.
        for (at, tool) in [(0, "svc.a"), (1_000, "svc.b"), (2_000, "svc.a")] {
            store
                .add_conversation_denial("c", tool, at, ttl)
                .await
                .expect("add");
        }
        assert_eq!(
            read("c", 2_000).await,
            ConversationDenials {
                count: 3,
                refused: vec!["svc.a".to_owned(), "svc.b".to_owned()],
            }
        );
        assert_eq!(read("d", 2_000).await.count, 0, "another conversation");

        // Taint added later keeps the count, and the count keeps the taint.
        store
            .add_conversation_taint("c", &labels(&["untrusted"]), 3_000, ttl)
            .await
            .expect("taint");
        assert_eq!(read("c", 3_000).await.count, 3);
        store
            .add_conversation_denial("c", "svc.b", 4_000, ttl)
            .await
            .expect("add");
        assert_eq!(
            store
                .conversation_taint("c", 4_000, ttl)
                .await
                .expect("taint"),
            ["untrusted"]
        );
        assert_eq!(read("c", 4_000).await.count, 4);

        // An approval resets the count, not the taint; it is activity.
        store
            .reset_conversation_denials("c", 30_000, ttl)
            .await
            .expect("reset");
        assert_eq!(read("c", 30_000).await, ConversationDenials::default());
        assert_eq!(
            store
                .conversation_taint("c", 89_999, ttl)
                .await
                .expect("taint")
                .len(),
            1,
            "the reset kept the conversation alive"
        );

        // A denial is activity; the count expires with the conversation
        // (a TTL and the touch margin, 6 s for a minute's TTL, after it;
        // #373), and a denial after that starts again from none, taint too.
        store
            .add_conversation_denial("c", "svc.c", 89_000, ttl)
            .await
            .expect("add");
        assert_eq!(read("c", 154_999).await.count, 1);
        assert_eq!(read("c", 155_000).await, ConversationDenials::default());
        store
            .add_conversation_denial("c", "svc.d", 156_000, ttl)
            .await
            .expect("add");
        assert_eq!(
            read("c", 156_000).await,
            ConversationDenials {
                count: 1,
                refused: vec!["svc.d".to_owned()],
            }
        );
        assert!(
            store
                .conversation_taint("c", 156_000, ttl)
                .await
                .expect("taint")
                .is_empty()
        );
        // Taint added to an expired conversation starts its count again too.
        store
            .add_conversation_taint("c", &labels(&["private"]), 300_000, ttl)
            .await
            .expect("taint");
        assert_eq!(read("c", 300_000).await.count, 0);

        // A reset of an expired or unknown conversation makes no row.
        store
            .reset_conversation_denials("e", 300_000, ttl)
            .await
            .expect("reset");
        assert_eq!(read("e", 300_000).await, ConversationDenials::default());

        // At most `KEPT_REFUSED` tools are kept; the count goes on.
        for n in 0..20 {
            store
                .add_conversation_denial("f", &format!("svc.t{n}"), 300_000, ttl)
                .await
                .expect("add");
        }
        let many = read("f", 300_000).await;
        assert_eq!(many.count, 20);
        assert_eq!(many.refused.len(), KEPT_REFUSED);
        assert_eq!(many.refused[0], "svc.t0");
    }

    #[tokio::test]
    async fn app_008_memory_conversations_keep_denials_as_ruled() {
        keeps_denials_as_ruled(&MemoryStore::new()).await;
    }

    #[tokio::test]
    async fn app_008_sqlite_conversations_keep_denials_as_ruled_and_persist() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = SqliteStore::open(&path).await.expect("open");
        keeps_denials_as_ruled(&store).await;
        store
            .add_conversation_denial("kept", "svc.a", 0, MINUTE)
            .await
            .expect("add");
        crate::Store::close(&store).await;
        let reopened = SqliteStore::open(&path).await.expect("reopen");
        assert_eq!(
            reopened
                .conversation_denials("kept", 1_000, MINUTE)
                .await
                .expect("read")
                .count,
            1
        );
    }

    /// A store whose `conversations` table was made before APP-008 gets
    /// its columns when opened, its rows with no denials, and keeps its
    /// taint.
    #[tokio::test]
    async fn app_008_a_store_from_before_gets_the_denial_columns() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        {
            // The table as GAT-005 made it, in a file of its own.
            let options = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true);
            let mut old = <sqlx::SqliteConnection as sqlx::Connection>::connect_with(&options)
                .await
                .expect("connect");
            for statement in [
                "CREATE TABLE conversations (
                    key       TEXT    NOT NULL PRIMARY KEY,
                    taint     TEXT    NOT NULL,
                    active_ms INTEGER NOT NULL
                )",
                "INSERT INTO conversations VALUES ('old', '[\"untrusted\"]', 0)",
            ] {
                sqlx::query(statement).execute(&mut old).await.expect("old");
            }
            sqlx::Connection::close(old).await.expect("close");
            #[cfg(unix)]
            std::fs::set_permissions(
                &path,
                <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
            )
            .expect("chmod");
        }
        let store = SqliteStore::open(&path).await.expect("reopen");
        assert_eq!(
            store
                .conversation_taint("old", 1_000, MINUTE)
                .await
                .expect("taint"),
            ["untrusted"]
        );
        assert_eq!(
            store
                .conversation_denials("old", 1_000, MINUTE)
                .await
                .expect("read"),
            ConversationDenials::default()
        );
        store
            .add_conversation_denial("old", "svc.a", 1_000, MINUTE)
            .await
            .expect("add");
        assert_eq!(
            store
                .conversation_denials("old", 1_000, MINUTE)
                .await
                .expect("read")
                .count,
            1
        );
        // Opening again adds nothing twice.
        crate::Store::close(&store).await;
        SqliteStore::open(&path).await.expect("open again");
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
