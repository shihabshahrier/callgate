//! Where journal entries are kept (docs/architecture/data.md, "Storage").

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::str::FromStr;
use std::sync::Mutex;

use async_trait::async_trait;
use sqlx::Row;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::{Entry, EntryKind};

/// A store of journal entries, kept per run in index order. Append-only: an
/// entry, once stored, is never changed or removed.
#[async_trait]
pub trait Store: Send + Sync {
    /// Stores `entries` (all of one run, in order), all or none.
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError>;
    /// Every entry of `run_id`, in index order.
    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError>;
}

/// A store failed to read or write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreError {
    message: String,
}

impl StoreError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "journal store: {}", self.message)
    }
}

impl std::error::Error for StoreError {}

/// Entries in memory, for tests.
#[derive(Debug, Default)]
pub struct MemoryStore {
    runs: Mutex<HashMap<String, Vec<Entry>>>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl Store for MemoryStore {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        let mut runs = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        for entry in entries {
            runs.entry(entry.run_id.clone())
                .or_default()
                .push(entry.clone());
        }
        Ok(())
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        let runs = self.runs.lock().unwrap_or_else(|p| p.into_inner());
        Ok(runs.get(run_id).cloned().unwrap_or_default())
    }
}

/// Entries in a SQLite database (WAL, full sync): the default store for
/// laptops and single nodes. Triggers refuse any update or delete, so the
/// table stays append-only even for other clients of the file.
#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS journal_entries (
        run_id    TEXT    NOT NULL,
        idx       INTEGER NOT NULL,
        kind      TEXT    NOT NULL,
        data      TEXT    NOT NULL,
        prev_hash TEXT,
        hash      TEXT    NOT NULL,
        PRIMARY KEY (run_id, idx)
    )",
    "CREATE TRIGGER IF NOT EXISTS journal_entries_no_update
        BEFORE UPDATE ON journal_entries
        BEGIN SELECT RAISE(ABORT, 'journal entries are append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS journal_entries_no_delete
        BEFORE DELETE ON journal_entries
        BEGIN SELECT RAISE(ABORT, 'journal entries are append-only'); END",
];

impl SqliteStore {
    /// Opens (or creates) the database at `path`.
    pub async fn open(path: impl AsRef<Path>) -> Result<SqliteStore, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            // An audit record that is acknowledged must survive a power loss.
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true);
        // All four connections are opened at once and kept, so the store's
        // descriptors do not grow with load (a count that grows is a leak).
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .min_connections(4)
            .connect_with(options)
            .await
            .map_err(sql)?;
        for &statement in SCHEMA {
            sqlx::query(statement).execute(&pool).await.map_err(sql)?;
        }
        Ok(SqliteStore { pool })
    }
}

fn sql(error: sqlx::Error) -> StoreError {
    StoreError::new(error.to_string())
}

#[async_trait]
impl Store for SqliteStore {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        let mut transaction = self.pool.begin().await.map_err(sql)?;
        for entry in entries {
            let index = i64::try_from(entry.index)
                .map_err(|_| StoreError::new("entry index out of range"))?;
            sqlx::query(
                "INSERT INTO journal_entries (run_id, idx, kind, data, prev_hash, hash)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(&entry.run_id)
            .bind(index)
            .bind(entry.kind.as_str())
            .bind(entry.data.to_string())
            .bind(entry.prev_hash.as_deref())
            .bind(&entry.hash)
            .execute(&mut *transaction)
            .await
            .map_err(sql)?;
        }
        transaction.commit().await.map_err(sql)
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        let rows = sqlx::query(
            "SELECT run_id, idx, kind, data, prev_hash, hash FROM journal_entries
             WHERE run_id = ? ORDER BY idx",
        )
        .bind(run_id)
        .fetch_all(&self.pool)
        .await
        .map_err(sql)?;
        rows.iter()
            .map(|row| {
                let index: i64 = row.try_get("idx").map_err(sql)?;
                let kind: String = row.try_get("kind").map_err(sql)?;
                let data: String = row.try_get("data").map_err(sql)?;
                Ok(Entry {
                    run_id: row.try_get("run_id").map_err(sql)?,
                    index: u64::try_from(index)
                        .map_err(|_| StoreError::new("negative entry index"))?,
                    kind: EntryKind::from_str(&kind).map_err(StoreError::new)?,
                    data: serde_json::from_str(&data)
                        .map_err(|e| StoreError::new(e.to_string()))?,
                    prev_hash: row.try_get("prev_hash").map_err(sql)?,
                    hash: row.try_get("hash").map_err(sql)?,
                })
            })
            .collect()
    }
}
