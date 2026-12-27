//! The store's format version (#531; data.md, "Storage"): SQLite's
//! `PRAGMA user_version`, 0 there read as 1. A build refuses a store whose
//! format is newer than [`STORE_FORMAT`] at every open: the read-write open
//! of [`SqliteStore`](crate::SqliteStore), the pending tools' and the
//! reader's.
//!
//! A read-write open calls [`check`] first, on a connection that can only
//! read, so nothing is made or changed in a store it refuses: no pragma, no
//! table. It then calls [`stamp`] on its own connections, before its
//! schema.

use std::path::Path;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqlitePool};
use sqlx::{ConnectOptions as _, Connection as _};

use crate::StoreError;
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
/// ([`StoreError::is_newer`]) for one past [`STORE_FORMAT`], and for a
/// negative one, which no build so far writes.
fn admit(path: &Path, version: i64) -> Result<Format, StoreError> {
    match version {
        0 => Ok(Format::Unstamped),
        1.. if version <= i64::from(STORE_FORMAT) => Ok(Format::Known),
        _ => Err(StoreError::newer(path, version)),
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
/// open does.
pub(crate) async fn check(path: &Path, busy: Duration) -> Result<(), StoreError> {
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

/// Refuses the store at `path`, open on `pool`, as [`check`] does, and says
/// what its version was. It changes nothing: the reader's check, and the
/// first step of [`stamp`].
pub(crate) async fn check_open(pool: &SqlitePool, path: &Path) -> Result<Format, StoreError> {
    let mut conn = pool.acquire().await.map_err(sql)?;
    admit(path, version(&mut conn).await.map_err(sql)?)
}

/// Gives a store that says no format this build's, before the open's schema
/// runs. A store that says one is not written.
pub(crate) async fn stamp(pool: &SqlitePool, path: &Path) -> Result<(), StoreError> {
    match check_open(pool, path).await? {
        Format::Known => Ok(()),
        Format::Unstamped => claim(pool, path).await,
    }
}

/// The stamp, a compare-and-set in one write transaction: the version is
/// read again under the write lock, and only 0 becomes [`STORE_FORMAT`]. A
/// newer build that raised it since the first read is not undone: its store
/// is refused.
async fn claim(pool: &SqlitePool, path: &Path) -> Result<(), StoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.map_err(sql)?;
    let found = version(&mut tx).await.map_err(sql)?;
    if admit(path, found)? == Format::Unstamped {
        // A pragma takes no bound value; this one is a constant number.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA user_version = {STORE_FORMAT}"
        )))
        .execute(&mut *tx)
        .await
        .map_err(sql)?;
    }
    tx.commit().await.map_err(sql)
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

    /// A newer build raises the version after an older build's first check
    /// and before its stamp: the stamp's own read, under the write lock,
    /// refuses the store and leaves the version as it is.
    #[tokio::test]
    async fn jrn_001_the_stamp_never_lowers_a_version_raised_since_the_check() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("journal.db");
        let pool = at_version(&path, newer()).await;
        let error = claim(&pool, &path).await.expect_err("refused");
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
