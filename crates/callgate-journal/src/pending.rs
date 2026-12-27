//! Pending tool definitions (CON-004; ruling 3 on #224). Whatever lists a
//! server (`serve`, or `callgate tools`) records, for each tool its listing
//! does not match against `callgate.lock`, what an operator would accept: the
//! new definition (redacted) and its pin, or that a pinned tool is gone.
//! `callgate tools diff` prints the records and `callgate tools accept` pins
//! one, so what gets pinned is what was reviewed, never a fresh listing.
//!
//! The records live in the store's `pending_tools` table, beside the
//! journal: one row per tool, and each listing of a server replaces that
//! server's rows. They are not journal entries: they hold no call and are
//! replaced, not appended.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Mutex;

use serde_json::{Map, Value};
use sqlx::Row;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions};

use crate::StoreError;

const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS pending_tools (
    server     TEXT NOT NULL,
    tool       TEXT NOT NULL,
    kind       TEXT NOT NULL,
    pin        TEXT,
    definition TEXT,
    fields     TEXT NOT NULL,
    secret     INTEGER NOT NULL,
    PRIMARY KEY (server, tool)
)";

/// What a listing found for a tool it did not match against the lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingKind {
    /// The lock pins the tool with other values.
    Changed,
    /// The lock does not pin the tool.
    New,
    /// The lock pins a tool the server no longer lists.
    Removed,
}

impl PendingKind {
    /// The kind's name in the store and in `callgate tools diff --json`.
    pub fn as_str(self) -> &'static str {
        match self {
            PendingKind::Changed => "changed",
            PendingKind::New => "new",
            PendingKind::Removed => "removed",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [PendingKind::Changed, PendingKind::New, PendingKind::Removed]
            .into_iter()
            .find(|kind| kind.as_str() == name)
    }
}

/// One pending tool: what `callgate tools accept` would pin, or drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTool {
    /// The server.
    pub server: String,
    /// The tool's downstream name.
    pub tool: String,
    /// Changed, new or removed.
    pub kind: PendingKind,
    /// The pin of the listed definition; `None` for a removed tool.
    pub pin: Option<String>,
    /// The listed definition's pinned keys, redacted; `None` for a removed
    /// tool.
    pub definition: Option<Map<String, Value>>,
    /// The pinned keys that changed, for a changed tool.
    pub fields: Vec<String>,
    /// Whether redaction changed the definition: it holds a loaded secret's
    /// value, so the recorded definition is not what the pin covers.
    pub holds_secret: bool,
}

impl PendingTool {
    /// The tool's `server.tool` name.
    pub fn key(&self) -> String {
        format!("{}.{}", self.server, self.tool)
    }
}

/// The pending tools of every server: in the store, or in memory for tests.
#[derive(Debug)]
pub struct PendingTools {
    inner: Inner,
    /// The write turn of the store on the same file, when `serve` shares
    /// it ([`taking_turns`](Self::taking_turns)).
    turn: Option<crate::store::WriteTurn>,
}

#[derive(Debug)]
enum Inner {
    Memory(Mutex<BTreeMap<(String, String), PendingTool>>),
    Sqlite(SqlitePool),
}

fn sql(error: sqlx::Error) -> StoreError {
    StoreError::new(error.to_string())
}

impl PendingTools {
    /// Pending tools kept in memory only.
    pub fn memory() -> Self {
        PendingTools {
            inner: Inner::Memory(Mutex::new(BTreeMap::new())),
            turn: None,
        }
    }

    /// The pending tools in the store at `path`, which is created if it does
    /// not exist (its directory must).
    pub async fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_as(path.as_ref(), false).await
    }

    /// The pending tools in the store at `path` that `serve` opened as
    /// `store` ([`SqliteStore::open_serving`](crate::SqliteStore::open_serving)):
    /// their connection is set as the store's are, so it never checkpoints
    /// in its own commit (#378), and their writes take the store's write
    /// turn ([`taking_turns`](Self::taking_turns)).
    pub async fn open_serving(
        path: impl AsRef<Path>,
        store: &crate::SqliteStore,
    ) -> Result<Self, StoreError> {
        Ok(Self::open_as(path.as_ref(), true)
            .await?
            .taking_turns(store))
    }

    async fn open_as(path: &Path, serving: bool) -> Result<Self, StoreError> {
        crate::store::private_store(path)?;
        crate::store::create_private(path)?;
        // Before `journal_mode` and the schema, as the store's own open
        // (#531).
        crate::format::check(path, crate::store::BUSY_TIMEOUT).await?;
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
        let options = if serving {
            crate::store::serving_options(options)
        } else {
            options
        };
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(sql)?;
        crate::format::stamp(&pool, path).await?;
        #[cfg(test)]
        crate::format::between_the_version_and_the_schema().await;
        sqlx::query(SCHEMA).execute(&pool).await.map_err(sql)?;
        Ok(PendingTools {
            inner: Inner::Sqlite(pool),
            turn: None,
        })
    }

    /// These pending tools, their writes taking `store`'s write turn (#373;
    /// S4 of the design review of #376): `store` is open on the same file,
    /// so the process's writers take turns there, not in SQLite's busy
    /// handler.
    #[must_use]
    pub fn taking_turns(mut self, store: &crate::SqliteStore) -> Self {
        self.turn = Some(store.turn());
        self
    }

    /// The write turn, when one is shared.
    async fn write_turn(&self) -> Result<Option<crate::store::Turn<'_>>, StoreError> {
        match &self.turn {
            Some(turn) => Ok(Some(turn.take().await?)),
            None => Ok(None),
        }
    }

    /// Replaces `server`'s pending tools with `tools`, as its latest listing
    /// found them.
    pub async fn replace(&self, server: &str, tools: &[PendingTool]) -> Result<(), StoreError> {
        match &self.inner {
            Inner::Memory(memory) => {
                let mut memory = memory.lock().unwrap_or_else(|p| p.into_inner());
                memory.retain(|(of, _), _| of != server);
                for tool in tools {
                    memory.insert((server.to_owned(), tool.tool.clone()), tool.clone());
                }
                Ok(())
            }
            Inner::Sqlite(pool) => {
                let _turn = self.write_turn().await?;
                let mut transaction = pool.begin().await.map_err(sql)?;
                sqlx::query("DELETE FROM pending_tools WHERE server = ?")
                    .bind(server)
                    .execute(&mut *transaction)
                    .await
                    .map_err(sql)?;
                for tool in tools {
                    let definition = tool
                        .definition
                        .as_ref()
                        .map(|d| Value::Object(d.clone()).to_string());
                    let fields = Value::from(tool.fields.clone()).to_string();
                    sqlx::query(
                        "INSERT INTO pending_tools \
                         (server, tool, kind, pin, definition, fields, secret) \
                         VALUES (?, ?, ?, ?, ?, ?, ?)",
                    )
                    .bind(server)
                    .bind(&tool.tool)
                    .bind(tool.kind.as_str())
                    .bind(&tool.pin)
                    .bind(definition)
                    .bind(fields)
                    .bind(i64::from(tool.holds_secret))
                    .execute(&mut *transaction)
                    .await
                    .map_err(sql)?;
                }
                transaction.commit().await.map_err(sql)
            }
        }
    }

    /// Every pending tool, sorted by server, then tool.
    pub async fn all(&self) -> Result<Vec<PendingTool>, StoreError> {
        match &self.inner {
            Inner::Memory(memory) => Ok(memory
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .values()
                .cloned()
                .collect()),
            Inner::Sqlite(pool) => {
                let rows = sqlx::query(
                    "SELECT server, tool, kind, pin, definition, fields, secret \
                     FROM pending_tools ORDER BY server, tool",
                )
                .fetch_all(pool)
                .await
                .map_err(sql)?;
                rows.iter().map(pending_of).collect()
            }
        }
    }

    /// Drops the pending record of `server`'s `tool`, once it is accepted.
    pub async fn remove(&self, server: &str, tool: &str) -> Result<(), StoreError> {
        match &self.inner {
            Inner::Memory(memory) => {
                memory
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove(&(server.to_owned(), tool.to_owned()));
                Ok(())
            }
            Inner::Sqlite(pool) => {
                let _turn = self.write_turn().await?;
                sqlx::query("DELETE FROM pending_tools WHERE server = ? AND tool = ?")
                    .bind(server)
                    .bind(tool)
                    .execute(pool)
                    .await
                    .map_err(sql)?;
                Ok(())
            }
        }
    }

    /// Closes the store's connection.
    pub async fn close(&self) {
        if let Inner::Sqlite(pool) = &self.inner {
            pool.close().await;
        }
    }
}

fn pending_of(row: &sqlx::sqlite::SqliteRow) -> Result<PendingTool, StoreError> {
    let broken = |what: &str| StoreError::new(format!("a pending tool row with {what}"));
    let kind: String = row.try_get("kind").map_err(sql)?;
    let definition: Option<String> = row.try_get("definition").map_err(sql)?;
    let definition = match definition {
        Some(text) => match serde_json::from_str(&text) {
            Ok(Value::Object(map)) => Some(map),
            _ => return Err(broken("a definition that is not an object")),
        },
        None => None,
    };
    let fields: String = row.try_get("fields").map_err(sql)?;
    let fields: Vec<String> =
        serde_json::from_str(&fields).map_err(|_| broken("malformed fields"))?;
    let secret: i64 = row.try_get("secret").map_err(sql)?;
    Ok(PendingTool {
        server: row.try_get("server").map_err(sql)?,
        tool: row.try_get("tool").map_err(sql)?,
        kind: PendingKind::parse(&kind).ok_or_else(|| broken("an unknown kind"))?,
        pin: row.try_get("pin").map_err(sql)?,
        definition,
        fields,
        holds_secret: secret != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn changed(server: &str, tool: &str) -> PendingTool {
        PendingTool {
            server: server.to_owned(),
            tool: tool.to_owned(),
            kind: PendingKind::Changed,
            pin: Some("a".repeat(64)),
            definition: json!({"name": tool, "description": "new"})
                .as_object()
                .cloned(),
            fields: vec!["description".to_owned()],
            holds_secret: false,
        }
    }

    fn removed(server: &str, tool: &str) -> PendingTool {
        PendingTool {
            server: server.to_owned(),
            tool: tool.to_owned(),
            kind: PendingKind::Removed,
            pin: None,
            definition: None,
            fields: Vec::new(),
            holds_secret: true,
        }
    }

    async fn each_store(check: impl AsyncFn(PendingTools)) {
        check(PendingTools::memory()).await;
        let dir = tempfile::tempdir().expect("dir");
        let store = PendingTools::open(dir.path().join("journal.db"))
            .await
            .expect("opens");
        check(store).await;
    }

    #[tokio::test]
    async fn con_004_a_listing_replaces_its_servers_pending_tools() {
        each_store(async |store: PendingTools| {
            store
                .replace("a", &[changed("a", "t"), removed("a", "gone")])
                .await
                .expect("records");
            store
                .replace("b", &[changed("b", "u")])
                .await
                .expect("records");
            let all = store.all().await.expect("reads");
            assert_eq!(
                all.iter().map(PendingTool::key).collect::<Vec<_>>(),
                ["a.gone", "a.t", "b.u"]
            );
            assert_eq!(all[0], removed("a", "gone"));
            assert_eq!(all[1], changed("a", "t"));

            store.replace("a", &[]).await.expect("records");
            assert_eq!(store.all().await.expect("reads"), [changed("b", "u")]);
            store.remove("b", "u").await.expect("removes");
            assert!(store.all().await.expect("reads").is_empty());
            store.close().await;
        })
        .await;
    }

    #[tokio::test]
    async fn con_004_pending_tools_outlive_the_process() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let first = PendingTools::open(&path).await.expect("opens");
        first
            .replace("a", &[changed("a", "t")])
            .await
            .expect("records");
        first.close().await;
        let second = PendingTools::open(&path).await.expect("opens");
        assert_eq!(second.all().await.expect("reads"), [changed("a", "t")]);
    }

    /// `PRAGMA wal_autocheckpoint` on a connection of `pool`'s.
    async fn autocheckpoint(connection: &mut sqlx::SqliteConnection) -> i64 {
        sqlx::query_scalar("PRAGMA wal_autocheckpoint")
            .fetch_one(connection)
            .await
            .expect("the pragma")
    }

    /// #378, criterion 7: the pending tools `serve` opens on its store
    /// (taking the store's turns) run no checkpoint in a commit either: its
    /// connection reports `wal_autocheckpoint = 0`, and so does one its
    /// pool opens again. `callgate tools` opens them alone, and keeps
    /// SQLite's default.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_001_the_pending_tools_serve_holds_never_checkpoint_in_a_commit() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = crate::SqliteStore::open_serving(&path, crate::Durability::Process)
            .await
            .expect("open as serve does");
        let pending = PendingTools::open_serving(&path, &store)
            .await
            .expect("opens as serve does");
        let Inner::Sqlite(pool) = &pending.inner else {
            panic!("pending tools in a store")
        };
        let mut first = pool.acquire().await.expect("a connection");
        assert_eq!(autocheckpoint(&mut first).await, 0, "serve's pending tools");
        drop(first.detach());
        let mut again = pool.acquire().await.expect("a reopened connection");
        assert_eq!(
            autocheckpoint(&mut again).await,
            0,
            "a connection serve's pending tools opened again"
        );
        drop(again);

        let alone = PendingTools::open(&path).await.expect("opens");
        let Inner::Sqlite(pool) = &alone.inner else {
            panic!("pending tools in a store")
        };
        let mut connection = pool.acquire().await.expect("a connection");
        assert_eq!(
            autocheckpoint(&mut connection).await,
            1000,
            "`callgate tools` keeps SQLite's default"
        );
        drop(connection);
        crate::Store::close(&store).await;
    }
}
