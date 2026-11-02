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

/// How durable a stored entry is once the store acknowledges it
/// (`[journal] durability`; data.md, "Journal").
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Durability {
    /// WAL with `synchronous = NORMAL`: an acknowledged entry survives any
    /// crash of callgate itself, `SIGKILL` included, but a power loss or OS
    /// crash can lose the most recent ones.
    #[default]
    Process,
    /// WAL with `synchronous = FULL`, and `fullfsync` on macOS: an
    /// acknowledged entry is on stable storage, at the cost of a disk sync
    /// per write.
    Fsync,
}

impl Durability {
    /// Every value, as `[journal] durability` names them.
    pub const ALL: &[Durability] = &[Durability::Process, Durability::Fsync];

    /// `process` or `fsync`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Fsync => "fsync",
        }
    }

    /// The value `name` names, if any.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|d| d.as_str() == name)
    }
}

impl SqliteStore {
    /// Opens (or creates) the database at `path`, with the default
    /// durability ([`Durability::Process`]).
    pub async fn open(path: impl AsRef<Path>) -> Result<SqliteStore, StoreError> {
        Self::open_with(path, Durability::default()).await
    }

    /// Opens (or creates) the database at `path`, its writes as durable as
    /// `durability`.
    pub async fn open_with(
        path: impl AsRef<Path>,
        durability: Durability,
    ) -> Result<SqliteStore, StoreError> {
        let options = SqliteConnectOptions::new()
            .filename(path.as_ref())
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true);
        let options = match durability {
            // Each commit is written to the WAL before it is acknowledged,
            // so it outlives the process; the WAL is synced at checkpoints.
            Durability::Process => options.synchronous(SqliteSynchronous::Normal),
            // Each commit is synced before it is acknowledged; macOS needs
            // F_FULLFSYNC for that to reach the platter.
            Durability::Fsync => {
                let options = options.synchronous(SqliteSynchronous::Full);
                if cfg!(target_os = "macos") {
                    options
                        .pragma("fullfsync", "ON")
                        .pragma("checkpoint_fullfsync", "ON")
                } else {
                    options
                }
            }
        };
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

#[cfg(test)]
mod tests {
    use super::*;

    /// `PRAGMA synchronous` on one of the store's connections.
    async fn synchronous(store: &SqliteStore) -> i64 {
        sqlx::query_scalar("PRAGMA synchronous")
            .fetch_one(&store.pool)
            .await
            .expect("the pragma")
    }

    #[tokio::test]
    async fn jrn_001_durability_sets_how_sqlite_syncs() {
        let dir = tempfile::tempdir().expect("dir");
        // SQLite's values: 1 is NORMAL, 2 is FULL.
        let process = SqliteStore::open(dir.path().join("process.db"))
            .await
            .expect("open");
        assert_eq!(synchronous(&process).await, 1, "the default is `process`");
        let fsync = SqliteStore::open_with(dir.path().join("fsync.db"), Durability::Fsync)
            .await
            .expect("open");
        assert_eq!(synchronous(&fsync).await, 2);
        assert_eq!(Durability::parse("fsync"), Some(Durability::Fsync));
        assert_eq!(Durability::parse("process"), Some(Durability::Process));
        assert_eq!(Durability::parse("full"), None);
    }
}
