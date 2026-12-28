//! The store's format version (#531; data.md, "Storage"): SQLite's
//! `PRAGMA user_version`, 0 there read as 1. A build refuses a store whose
//! format is newer than [`STORE_FORMAT`] at every open: the read-write open
//! of [`SqliteStore`](crate::SqliteStore), the pending tools' and the
//! reader's.
//!
//! A read-write open calls [`check`] first, on a connection that can only
//! read, so nothing is made or changed in a store it refuses: no pragma, no
//! table. It then calls [`prepare`] on its own connections, which reads the
//! version again and makes the schema in one transaction.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqlitePool};
use sqlx::{ConnectOptions as _, Connection as _};

use crate::StoreError;
use crate::checkpoint::is_busy;
use crate::store::sql;

/// The store format this build writes, and the highest it reads: kept in
/// the store's `PRAGMA user_version`, 0 there read as 1 (#531). It is raised
/// by a change an older build would misread, and by no other (data.md,
/// "Builds of different versions on one store").
pub const STORE_FORMAT: u32 = 1;

/// SQLITE_READONLY_ROLLBACK: a read-only connection found a rollback
/// journal it would have to play back first.
const READONLY_ROLLBACK: &str = "776";

/// What a store's `user_version` says to this build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Format {
    /// 0: made before stores had a format, and read as format 1.
    Unstamped,
    /// A format this build reads.
    Known,
}

/// `version`, the `user_version` of the store at `path`. An error
/// ([`StoreError::is_newer`]) for one past [`STORE_FORMAT`], and another for
/// a negative one, which no callgate writes.
fn admit(path: &Path, version: i64) -> Result<Format, StoreError> {
    match version {
        0 => Ok(Format::Unstamped),
        1.. if version <= i64::from(STORE_FORMAT) => Ok(Format::Known),
        1.. => Err(StoreError::newer(path, version)),
        _ => Err(StoreError::new(format!(
            "the store {} has format {version}, which no callgate writes: the file is damaged, \
             or is not a callgate store",
            path.display()
        ))),
    }
}

/// The store's `user_version`, as `conn` reads it.
async fn version(conn: &mut SqliteConnection) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(conn)
        .await
}

/// Refuses the store at `path` when its format is newer than this build
/// reads, before a read-write open makes or changes anything in it. Its
/// connection can only read, sets no `journal_mode`, and is closed before
/// this returns. A store whose last writer was killed in the middle of a
/// rollback-journal write (one killed as it made the store) cannot be read
/// so; it is read with a connection that plays the journal back, which any
/// open does. A store that does not exist passes, and is not made.
pub(crate) async fn check(path: &Path, busy: Duration) -> Result<(), StoreError> {
    // Where `create_private` makes no file, the pool does, after this.
    if matches!(path.try_exists(), Ok(false)) {
        return Ok(());
    }
    let options = SqliteConnectOptions::new()
        .filename(path)
        .busy_timeout(busy);
    let found = match read(&options.clone().read_only(true)).await {
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(READONLY_ROLLBACK) => {
            read(&options).await
        }
        found => found,
    };
    admit(path, found.map_err(sql)?).map(|_| ())
}

/// The `user_version` read on a connection of its own.
async fn read(options: &SqliteConnectOptions) -> Result<i64, sqlx::Error> {
    let mut conn = options.connect().await?;
    let found = version(&mut conn).await;
    conn.close().await?;
    found
}

/// Refuses the store at `path`, open on `pool`, as [`check`] does. It
/// changes nothing: the reader's check, and the last step of [`prepare`].
pub(crate) async fn check_open(pool: &SqlitePool, path: &Path) -> Result<(), StoreError> {
    let mut conn = pool.acquire().await.map_err(sql)?;
    admit(path, version(&mut conn).await.map_err(sql)?).map(|_| ())
}

/// What a read-write open makes in a store that does not have it.
pub(crate) struct Schema<'a> {
    /// Each a `CREATE … IF NOT EXISTS`.
    pub(crate) create: &'a [&'static str],
    /// The columns added to a table since it was first made, each with its
    /// statement.
    pub(crate) added: &'a [(&'a str, &'a [(&'a str, &'static str)])],
}

/// Makes the store at `path`, open on `pool`, this build's: its format when
/// it says none, and what `schema` has and it does not.
///
/// The version and the schema are read in one transaction, so a newer build
/// that raises the format meanwhile is seen whole, and its store refused, or
/// not at all; then the old tables are there and nothing is made again
/// beside the new ones. Such a store is refused by the version's last read.
///
/// A store that has it all is only read: a `CREATE … IF NOT EXISTS` that
/// makes nothing takes no write lock. One that does not is made ready under
/// the write lock from the start, since a transaction that has read cannot
/// wait for the lock.
pub(crate) async fn prepare(
    pool: &SqlitePool,
    path: &Path,
    schema: &Schema<'_>,
) -> Result<(), StoreError> {
    if !only_read(pool, path, schema).await? {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(sql)?;
        if admit(path, version(&mut tx).await.map_err(sql)?)? == Format::Unstamped {
            // A pragma takes no bound value; this one is a constant number.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "PRAGMA user_version = {STORE_FORMAT}"
            )))
            .execute(&mut *tx)
            .await
            .map_err(sql)?;
        }
        make(&mut tx, schema).await.map_err(sql)?;
        tx.commit().await.map_err(sql)?;
    }
    check_open(pool, path).await
}

/// [`prepare`] for a store that says its format, in a transaction that takes
/// no write lock before it has something to make. `false` when the store
/// says no format, or when the lock was needed and another connection held it
/// or had written since this one's read.
async fn only_read(
    pool: &SqlitePool,
    path: &Path,
    schema: &Schema<'_>,
) -> Result<bool, StoreError> {
    let mut tx = pool.begin().await.map_err(sql)?;
    let format = admit(path, version(&mut tx).await.map_err(sql)?)?;
    #[cfg(test)]
    between_the_version_and_the_schema().await;
    if format == Format::Unstamped {
        return Ok(false);
    }
    match make(&mut tx, schema).await {
        Ok(()) => tx.commit().await.map_err(sql).map(|()| true),
        Err(error) if is_busy(&error) => Ok(false),
        Err(error) => Err(sql(error)),
    }
}

/// Makes what `schema` has and the store on `conn` does not.
async fn make(conn: &mut SqliteConnection, schema: &Schema<'_>) -> Result<(), sqlx::Error> {
    for statement in schema.create {
        sqlx::query(*statement).execute(&mut *conn).await?;
    }
    // A table made before a column was added gets it (APP-008).
    for (table, columns) in schema.added {
        for (column, statement) in *columns {
            let found: Option<i64> =
                sqlx::query_scalar("SELECT 1 FROM pragma_table_info(?) WHERE name = ?")
                    .bind(*table)
                    .bind(*column)
                    .fetch_optional(&mut *conn)
                    .await?;
            if found.is_none() {
                sqlx::query(*statement).execute(&mut *conn).await?;
            }
        }
    }
    Ok(())
}

/// In tests, the point of a read-write open where its version is read and
/// its schema has not run: [`GAP`]'s future runs here, once.
#[cfg(test)]
pub(crate) async fn between_the_version_and_the_schema() {
    if let Ok(Some(act)) = GAP.try_with(std::cell::Cell::take) {
        act.await;
    }
}

#[cfg(test)]
type Act = std::pin::Pin<Box<dyn Future<Output = ()> + Send>>;

#[cfg(test)]
tokio::task_local! {
    /// What another build does in that gap.
    static GAP: std::cell::Cell<Option<Act>>;
}

#[cfg(test)]
mod tests {
    use sqlx::sqlite::SqliteJournalMode;

    use super::*;

    const BUSY: Duration = Duration::from_secs(5);

    fn newer() -> i64 {
        i64::from(STORE_FORMAT) + 1
    }

    /// The database at `path`, made if it is not there, its version set to
    /// `found`, on a pool as the store's own.
    async fn at_version(path: &Path, found: i64) -> SqlitePool {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(path)
                    .create_if_missing(true)
                    .journal_mode(SqliteJournalMode::Wal),
            )
            .await
            .expect("connect");
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA user_version = {found}"
        )))
        .execute(&pool)
        .await
        .expect("set the version");
        pool
    }

    async fn version_of(pool: &SqlitePool) -> i64 {
        version(&mut pool.acquire().await.expect("a connection"))
            .await
            .expect("the version")
    }

    #[test]
    fn jrn_001_a_store_is_admitted_up_to_this_builds_format() {
        let path = Path::new("journal.db");
        assert_eq!(admit(path, 0), Ok(Format::Unstamped));
        assert_eq!(admit(path, 1), Ok(Format::Known));
        assert_eq!(admit(path, i64::from(STORE_FORMAT)), Ok(Format::Known));
        for refused in [newer(), i64::from(i32::MAX)] {
            let error = admit(path, refused).expect_err("refused");
            assert!(error.is_newer(), "{refused}: {error}");
        }
        // No callgate writes one, so none is the "newer one" to use.
        for refused in [-1, i64::from(i32::MIN)] {
            let error = admit(path, refused).expect_err("refused");
            assert!(!error.is_newer(), "{refused}: {error}");
        }
    }

    /// The reviewer's finding on `09a1285f`: where `create_private` makes no
    /// file (Windows), the check comes before the pool that makes it. A
    /// store that does not exist says no format, and the check makes none.
    #[tokio::test]
    async fn jrn_001_a_store_that_does_not_exist_yet_passes_the_check() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        assert_eq!(check(&path, BUSY).await, Ok(()));
        assert!(!path.exists(), "the check made the store");
    }

    /// Ruling 2 of 8128668759: a newer build raises the format, and renames
    /// a table, after an older build's open read the version and before its
    /// schema ran. The open ends refused, and does not make the table again:
    /// it would journal there, beside the newer build.
    #[tokio::test]
    async fn jrn_001_a_format_raised_between_an_opens_check_and_its_schema_splits_no_store() {
        for (table, opens_pending) in [("journal_entries", false), ("pending_tools", true)] {
            // From the format this build writes, and from a store made
            // before formats.
            for found in [i64::from(STORE_FORMAT), 0] {
                let what = format!("{table}, from {found}");
                let dir = tempfile::tempdir().expect("dir");
                let path = dir.path().join("journal.db");
                let store = crate::SqliteStore::open(&path).await.expect("a store");
                crate::Store::close(&store).await;
                let pending = crate::PendingTools::open(&path).await.expect("its tools");
                pending.close().await;
                let other = at_version(&path, found).await;
                let raise = other.clone();
                let act: Act = Box::pin(async move {
                    for statement in [
                        "BEGIN IMMEDIATE".to_owned(),
                        format!("ALTER TABLE {table} RENAME TO {table}_newer"),
                        format!("PRAGMA user_version = {}", newer()),
                        "COMMIT".to_owned(),
                    ] {
                        sqlx::query(sqlx::AssertSqlSafe(statement.clone()))
                            .execute(&raise)
                            .await
                            .expect(&statement);
                    }
                });
                let refused = GAP
                    .scope(std::cell::Cell::new(Some(act)), async {
                        if opens_pending {
                            crate::PendingTools::open(&path).await.err()
                        } else {
                            crate::SqliteStore::open(&path).await.err()
                        }
                    })
                    .await;
                let made: i64 =
                    sqlx::query_scalar("SELECT count(*) FROM sqlite_master WHERE name = ?1")
                        .bind(table)
                        .fetch_one(&other)
                        .await
                        .expect("the tables");
                assert_eq!(made, 0, "{what}: made again");
                assert_eq!(version_of(&other).await, newer(), "{what}: the version");
                let error = refused.unwrap_or_else(|| panic!("{what}: it opened"));
                assert!(error.is_newer(), "{what}: {error}");
            }
        }
    }

    /// A store that says its format lacks a column, and another process
    /// writes after the open read the version and before the open adds it.
    /// SQLite then refuses the open's write as busy, at once: the open
    /// starts again under the write lock, and is not refused.
    #[tokio::test]
    async fn jrn_001_an_open_that_adds_a_column_starts_again_after_anothers_write() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let store = crate::SqliteStore::open(&path).await.expect("a store");
        crate::Store::close(&store).await;
        let other = at_version(&path, i64::from(STORE_FORMAT)).await;
        sqlx::query("ALTER TABLE wal_restart DROP COLUMN restart_writes")
            .execute(&other)
            .await
            .expect("the table as it was");
        let writer = other.clone();
        let act: Act = Box::pin(async move {
            sqlx::query("CREATE TABLE anothers (id INTEGER)")
                .execute(&writer)
                .await
                .expect("another's write");
        });
        let opened = GAP
            .scope(
                std::cell::Cell::new(Some(act)),
                crate::SqliteStore::open(&path),
            )
            .await;
        let store = opened.expect("it opens");
        let held: i64 = sqlx::query_scalar(
            "SELECT (SELECT count(*) FROM pragma_table_info('wal_restart')
                      WHERE name = 'restart_writes')
                  + (SELECT count(*) FROM sqlite_master WHERE name = 'anothers')",
        )
        .fetch_one(&other)
        .await
        .expect("the tables");
        assert_eq!(held, 2, "the column added, and the other's write kept");
        crate::Store::close(&store).await;
    }

    /// A newer build raises the version after an older build's first check
    /// and before its schema: the read in that transaction refuses the store
    /// and leaves the version as it is.
    #[tokio::test]
    async fn jrn_001_the_stamp_never_lowers_a_version_raised_since_the_check() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let pool = at_version(&path, newer()).await;
        let schema = Schema {
            create: &["CREATE TABLE IF NOT EXISTS made (x)"],
            added: &[],
        };
        let error = prepare(&pool, &path, &schema).await.expect_err("refused");
        assert!(error.is_newer(), "{error}");
        assert_eq!(version_of(&pool).await, newer());
        // The refused transaction is over: another writer is not held up.
        sqlx::query("CREATE TABLE after (x)")
            .execute(&pool)
            .await
            .expect("the write lock is free");
    }

    /// A process killed in the middle of a write with a rollback journal
    /// leaves a journal that must be played back before the store can be
    /// read, which a read-only connection cannot do. The check plays it
    /// back, as any open did before there was a check.
    #[tokio::test]
    async fn jrn_001_a_store_whose_maker_was_killed_mid_write_still_opens() {
        let dir = tempfile::tempdir().expect("dir");
        let (made, path) = (dir.path().join("made.db"), dir.path().join("journal.db"));
        let mut conn = SqliteConnectOptions::new()
            .filename(&made)
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Delete)
            .pragma("cache_size", "1")
            .connect()
            .await
            .expect("connect");
        for statement in [
            "CREATE TABLE t (x BLOB)",
            "INSERT INTO t VALUES (zeroblob(100000))",
            "BEGIN IMMEDIATE",
            // Past the one page of cache, so the file is written before the
            // commit, with the old pages in the journal.
            "UPDATE t SET x = randomblob(100000)",
            "INSERT INTO t VALUES (randomblob(400000))",
        ] {
            sqlx::query(statement)
                .execute(&mut conn)
                .await
                .expect(statement);
        }
        // What a kill here leaves.
        for suffix in ["", "-journal"] {
            std::fs::copy(
                format!("{}{suffix}", made.display()),
                format!("{}{suffix}", path.display()),
            )
            .expect("copy");
        }
        #[cfg(unix)]
        for suffix in ["", "-journal"] {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(
                format!("{}{suffix}", path.display()),
                std::fs::Permissions::from_mode(0o600),
            )
            .expect("chmod");
        }
        let readonly = SqliteConnectOptions::new().filename(&path).read_only(true);
        match read(&readonly).await {
            Err(sqlx::Error::Database(error)) => {
                assert_eq!(error.code().as_deref(), Some(READONLY_ROLLBACK), "{error}");
            }
            other => panic!("the journal is not one to play back: {other:?}"),
        }
        assert_eq!(check(&path, BUSY).await, Ok(()));
        crate::SqliteStore::open(&path).await.expect("it opens");
    }
}
