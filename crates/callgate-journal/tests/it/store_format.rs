//! #531: a store says which format it has, in SQLite's `PRAGMA
//! user_version`, and a build refuses a store newer than the formats it
//! reads. The check is at both ways in: the read-write open, which every
//! `SqliteStore::open*` goes through, and `JournalReader::open`. It runs
//! before anything is read or written, so a refused store's file is left as
//! it was (the architect's rulings on #531, points 2 to 4). A store made
//! before this has 0 there: it is read as format 1, and only a writer
//! stamps it.
//!
//! The stores are in WAL mode: a write lands in `journal.db-wal`, and the
//! main file changes only at a checkpoint. So "left as it was" is asserted
//! on both, the WAL first: it is absent or empty, then the main file has
//! its bytes. A close may checkpoint between the two reads; with the WAL
//! read first, one of them always shows a write (the architect's read
//! 8117023122, point 1). A third way in is `PendingTools::open`, which
//! opens the same file read-write and makes its own table (point 3).

use std::path::Path;
use std::sync::Arc;

use callgate_journal::{
    Journal, JournalConfig, JournalReader, PendingTools, RunQuery, STORE_FORMAT, SqliteStore,
    Store, StoreError,
};
use sqlx::ConnectOptions as _;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use crate::support::sample_run;

/// A real store at `path`: one sample run journaled, then closed.
async fn real_store(path: &Path) {
    let store = Arc::new(SqliteStore::open(path).await.expect("open"));
    let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
    sample_run(&journal, "run_1").await;
    drop(journal);
    store.close().await;
}

/// A connection to `path` of the test's own, outside callgate.
async fn connect(path: &Path) -> sqlx::SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(path))
        .await
        .expect("connect")
}

/// The store's `user_version`.
async fn user_version(path: &Path) -> i64 {
    let pool = connect(path).await;
    let (version,): (i64,) = sqlx::query_as("PRAGMA user_version")
        .fetch_one(&pool)
        .await
        .expect("user_version");
    pool.close().await;
    version
}

/// Sets the store's `user_version` to `version` and checkpoints the WAL
/// into the file, so the file's bytes are the whole store.
async fn set_user_version(path: &Path, version: i64) {
    let pool = connect(path).await;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "PRAGMA user_version = {version}"
    )))
    .execute(&pool)
    .await
    .expect("set user_version");
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&pool)
        .await
        .expect("checkpoint");
    pool.close().await;
}

fn newer() -> i64 {
    i64::from(STORE_FORMAT) + 1
}

/// The store's WAL file.
fn wal(path: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}-wal", path.display()))
}

/// Asserts that the store's WAL is absent or empty: nothing was written
/// that a checkpoint has not yet put in the main file (point 1).
fn assert_wal_empty(path: &Path) {
    match std::fs::metadata(wal(path)) {
        Ok(meta) => assert_eq!(meta.len(), 0, "the refused store's WAL was written"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => panic!("the WAL cannot be read: {error}"),
    }
}

/// A newer store that does not look like this build's (point 2): a real
/// store, with the pending tools' table too, switched to `journal_mode =
/// DELETE`, its `table` renamed, and its format one past this build's. A
/// build that ran a pragma or its schema before the check would make the
/// WAL, change the file or make `table` again.
async fn newer_store_not_like_this_builds(path: &Path, table: &str) {
    real_store(path).await;
    let pending = PendingTools::open(path)
        .await
        .expect("the pending tools' table");
    pending.close().await;
    drop(pending);
    let pool = connect(path).await;
    let (mode,): (String,) = sqlx::query_as("PRAGMA journal_mode = DELETE")
        .fetch_one(&pool)
        .await
        .expect("journal_mode");
    assert_eq!(mode, "delete");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {table} RENAME TO {table}_newer"
    )))
    .execute(&pool)
    .await
    .expect("rename the table");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "PRAGMA user_version = {}",
        newer()
    )))
    .execute(&pool)
    .await
    .expect("set user_version");
    pool.close().await;
    assert!(!wal(path).exists(), "a DELETE-mode store has a WAL");
}

/// The store's table names. Read with a connection that sets no
/// `journal_mode`, so a DELETE-mode store stays one.
async fn tables(path: &Path) -> Vec<String> {
    let pool = connect(path).await;
    let names: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .fetch_all(&pool)
            .await
            .expect("the tables");
    pool.close().await;
    names.into_iter().map(|(name,)| name).collect()
}

/// After a refusal of the store made by
/// [`newer_store_not_like_this_builds`]: no WAL was made, the file has its
/// bytes, and `table` is still absent under its old name.
async fn assert_untouched(path: &Path, before: &[u8], table: &str) {
    assert!(!wal(path).exists(), "the refused store got a WAL");
    let after = std::fs::read(path).expect("the store's bytes");
    assert!(after == before, "the refused store's file changed");
    let names = tables(path).await;
    assert!(
        !names.iter().any(|name| name == table),
        "{table} was made again: {names:?}"
    );
    assert!(
        names.iter().any(|name| *name == format!("{table}_newer")),
        "{table}_newer is gone: {names:?}"
    );
}

/// Whether `text` holds `n` as a number of its own, not as part of a
/// longer one.
fn names_number(text: &str, n: i64) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .any(|token| token == n.to_string())
}

/// What a refusal of `path`'s newer store must say: its path, its format
/// and the highest format this build reads (ruling 2).
fn assert_names_both_formats(message: &str, path: &Path) {
    assert!(
        message.contains(&path.display().to_string()),
        "the store's path is not named: {message}"
    );
    // The numbers are looked for with the store's directory taken out: a
    // temporary directory's name can hold a lone digit (point 5).
    let dir = path.parent().expect("the store's directory");
    let message = &message.replace(&dir.display().to_string(), "");
    assert!(
        names_number(message, newer()),
        "the store's format, {}, is not named: {message}",
        newer()
    );
    assert!(
        names_number(message, i64::from(STORE_FORMAT)),
        "the build's format, {STORE_FORMAT}, is not named: {message}"
    );
}

#[tokio::test]
async fn jrn_001_a_new_store_records_the_builds_format() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    assert_eq!(user_version(&path).await, i64::from(STORE_FORMAT));
}

#[tokio::test]
async fn jrn_001_the_read_write_open_refuses_a_newer_store_and_leaves_its_file_as_it_was() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    set_user_version(&path, newer()).await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let opened = SqliteStore::open(&path).await;
    let serving = SqliteStore::open_serving(&path, callgate_journal::Durability::default()).await;

    assert_wal_empty(&path);
    let after = std::fs::read(&path).expect("the store's bytes");
    match opened {
        Ok(_) => panic!("a store of format {} was opened", newer()),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
    match serving {
        Ok(_) => panic!("a store of format {} was opened to serve", newer()),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
    assert!(after == before, "the refused store's file changed");
    assert_eq!(user_version(&path).await, newer());
}

#[tokio::test]
async fn jrn_001_the_reader_refuses_a_newer_store_and_leaves_its_file_as_it_was() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    set_user_version(&path, newer()).await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let opened = JournalReader::open(&path).await;

    assert_wal_empty(&path);
    let after = std::fs::read(&path).expect("the store's bytes");
    match opened {
        Ok(_) => panic!("a store of format {} was opened to read", newer()),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
    assert!(after == before, "the refused store's file changed");
}

#[tokio::test]
async fn jrn_001_an_unversioned_store_is_read_as_the_first_format_and_only_a_writer_stamps_it() {
    // A store made before #531 has 0 in `user_version`. The reader opens it
    // and reads its runs without stamping it; the read-write open opens it
    // and stamps it 1.
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    set_user_version(&path, 0).await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let reader = JournalReader::open(&path)
        .await
        .expect("the reader opens it");
    let runs = reader
        .runs(&RunQuery {
            now_ms: 0,
            since_ms: None,
            status: None,
            run_id: None,
            limit: 10,
        })
        .await
        .expect("its runs");
    drop(reader);
    assert_wal_empty(&path);
    let after_reading = std::fs::read(&path).expect("the store's bytes");
    let read_version = user_version(&path).await;

    let store = SqliteStore::open(&path).await.expect("the writer opens it");
    store.close().await;

    assert_eq!(runs.len(), 1, "{runs:?}");
    assert!(
        after_reading == before,
        "the reader changed the store's file"
    );
    assert_eq!(read_version, 0, "the reader stamped the store");
    assert_eq!(
        user_version(&path).await,
        1,
        "the writer did not stamp it 1"
    );
}

#[tokio::test]
async fn jrn_001_the_read_write_open_runs_nothing_before_the_check() {
    // Point 2 of 8117023122: a newer store in `journal_mode = DELETE`, with
    // `journal_entries` renamed. Refused by both read-write opens, it keeps
    // its bytes, gets no WAL, and has no `journal_entries` made again: the
    // check is the first statement, before any pragma and any schema.
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    newer_store_not_like_this_builds(&path, "journal_entries").await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let opened = SqliteStore::open(&path).await;
    let serving = SqliteStore::open_serving(&path, callgate_journal::Durability::default()).await;

    assert_untouched(&path, &before, "journal_entries").await;
    match opened {
        Ok(_) => panic!("a store of format {} was opened", newer()),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
    match serving {
        Ok(_) => panic!("a store of format {} was opened to serve", newer()),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
}

#[tokio::test]
async fn jrn_001_the_pending_tools_open_refuses_a_newer_store_and_leaves_its_file_as_it_was() {
    // Point 3 of 8117023122: `PendingTools::open` is a third way in, for
    // `callgate tools`. It refuses a newer store as the other two do.
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    let pending = PendingTools::open(&path)
        .await
        .expect("the pending tools' table");
    pending.close().await;
    drop(pending);
    set_user_version(&path, newer()).await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let opened = PendingTools::open(&path).await;

    assert_wal_empty(&path);
    let after = std::fs::read(&path).expect("the store's bytes");
    match opened {
        Ok(_) => panic!(
            "a store of format {} was opened for its pending tools",
            newer()
        ),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
    assert!(after == before, "the refused store's file changed");
    assert_eq!(user_version(&path).await, newer());
}

#[tokio::test]
async fn jrn_001_the_pending_tools_open_runs_nothing_before_the_check() {
    // Points 2 and 3: the pending tools' open, on a newer DELETE-mode store
    // whose `pending_tools` is renamed, makes no WAL, changes no byte and
    // does not make `pending_tools` again.
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    newer_store_not_like_this_builds(&path, "pending_tools").await;
    let before = std::fs::read(&path).expect("the store's bytes");

    let opened = PendingTools::open(&path).await;

    assert_untouched(&path, &before, "pending_tools").await;
    match opened {
        Ok(_) => panic!(
            "a store of format {} was opened for its pending tools",
            newer()
        ),
        Err(error) => assert_names_both_formats(&error.to_string(), &path),
    }
}

#[tokio::test]
async fn jrn_001_a_store_only_the_pending_tools_made_records_the_builds_format() {
    // Point 3: `PendingTools::open` is a writer, so a store it alone made
    // records this build's format, as any new store does.
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    let pending = PendingTools::open(&path).await.expect("a new store");
    pending.close().await;
    drop(pending);
    assert_eq!(user_version(&path).await, i64::from(STORE_FORMAT));
}

/// The three opens of the store at `path`, each by its name and the error
/// it ended with.
async fn every_open(path: &Path) -> Vec<(&'static str, Option<StoreError>)> {
    let store = SqliteStore::open(path).await;
    let serving = SqliteStore::open_serving(path, callgate_journal::Durability::default()).await;
    let pending = PendingTools::open(path).await;
    let reader = JournalReader::open(path).await;
    vec![
        ("the store's", store.err()),
        ("serve's", serving.err()),
        ("the pending tools'", pending.err()),
        ("the reader's", reader.err()),
    ]
}

/// Ruling 1 of 8128668759: a newer store whose last writer was killed in
/// the middle of a rollback-journal write is read by playing the journal
/// back, which is SQLite's own undo of a write that never committed. It is
/// then refused, and holds what it held before that write.
#[tokio::test]
async fn jrn_001_a_newer_store_with_a_journal_to_play_back_is_refused_as_it_was_before_the_write() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let made = dir.path().join("made.db");
    newer_store_not_like_this_builds(&made, "journal_entries").await;
    let before = std::fs::read(&made).expect("the store's bytes");
    let mut conn = SqliteConnectOptions::new()
        .filename(&made)
        .pragma("cache_size", "1")
        .connect()
        .await
        .expect("connect");
    for statement in [
        "BEGIN IMMEDIATE",
        "DROP TRIGGER journal_entries_no_update",
        "UPDATE journal_entries_newer SET data = data || ' '",
        "CREATE TABLE half (x BLOB)",
        // Past the one page of cache, so the file is written before the
        // commit, with the old pages in the journal.
        "INSERT INTO half VALUES (randomblob(400000))",
    ] {
        sqlx::query(statement)
            .execute(&mut conn)
            .await
            .expect(statement);
    }
    for (name, pending) in [("store.db", false), ("tools.db", true)] {
        let path = dir.path().join(name);
        // What a kill here leaves.
        for suffix in ["", "-journal"] {
            let copy = format!("{}{suffix}", path.display());
            std::fs::copy(format!("{}{suffix}", made.display()), &copy).expect("copy");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o600))
                    .expect("chmod");
            }
        }
        assert!(
            std::fs::read(&path).expect("the store's bytes") != before,
            "{name}: the write did not reach the file"
        );
        let refused = if pending {
            PendingTools::open(&path).await.err()
        } else {
            SqliteStore::open(&path).await.err()
        };
        let error = refused.unwrap_or_else(|| panic!("{name}: it opened"));
        assert!(error.is_newer(), "{name}: {error}");
        assert_names_both_formats(&error.to_string(), &path);
        assert_untouched(&path, &before, "journal_entries").await;
    }
}

/// Ruling 3 of 8128668759: a negative format is not a newer one. No
/// callgate writes it, so every open refuses the store as damaged or not
/// callgate's, and does not send its user to look for a newer callgate.
#[tokio::test]
async fn jrn_001_a_store_that_says_a_negative_format_is_refused_and_not_as_newer() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    set_user_version(&path, -1).await;
    let before = std::fs::read(&path).expect("the store's bytes");
    let ends = every_open(&path).await;
    assert_wal_empty(&path);
    assert!(
        std::fs::read(&path).expect("the store's bytes") == before,
        "the refused store's file changed"
    );
    let mut wrong = Vec::new();
    for (open, end) in ends {
        let Some(error) = end else {
            wrong.push(format!("{open} open took it"));
            continue;
        };
        let said = error.to_string();
        if error.is_newer() || said.contains("newer") {
            wrong.push(format!("{open} open says it is newer: {said}"));
        }
        for part in ["-1", "damaged", &path.display().to_string()] {
            if !said.contains(part) {
                wrong.push(format!("{open} open does not say {part}: {said}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Ruling 2 of 8128668759: an open of a store that is up to date takes no
/// write lock, so it does not wait for another process's write.
#[tokio::test]
async fn jrn_001_a_store_that_is_up_to_date_opens_while_another_connection_writes() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    real_store(&path).await;
    let pending = PendingTools::open(&path).await.expect("its tools");
    pending.close().await;
    let writer = connect(&path).await;
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&writer)
        .await
        .expect("take the write lock");
    let store = SqliteStore::open(&path).await;
    let pending = PendingTools::open(&path).await;
    sqlx::query("ROLLBACK")
        .execute(&writer)
        .await
        .expect("give it back");
    assert_eq!(store.err(), None, "the store's open");
    assert_eq!(pending.err(), None, "the pending tools' open");
}

/// Two builds open one store that says no format at once. The other holds
/// the write lock, has stamped it and has not committed: this open waits
/// for it, and then opens the stamped store.
#[tokio::test]
async fn jrn_001_an_open_waits_for_another_builds_stamp() {
    for pending in [false, true] {
        let dir = tempfile::tempdir().expect("temporary directory");
        let path = dir.path().join("journal.db");
        real_store(&path).await;
        let tools = PendingTools::open(&path).await.expect("its tools");
        tools.close().await;
        set_user_version(&path, 0).await;
        let other = connect(&path).await;
        for statement in ["BEGIN IMMEDIATE", "PRAGMA user_version = 1"] {
            sqlx::query(statement)
                .execute(&other)
                .await
                .expect(statement);
        }
        let committing = std::cell::Cell::new(false);
        let open = async {
            let refused = if pending {
                PendingTools::open(&path).await.err()
            } else {
                SqliteStore::open(&path).await.err()
            };
            (refused, committing.get())
        };
        let commit = async {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            committing.set(true);
            sqlx::query("COMMIT").execute(&other).await.expect("commit");
        };
        let ((refused, waited), ()) = tokio::join!(open, commit);
        assert_eq!(refused, None, "pending tools: {pending}");
        assert!(waited, "pending tools: {pending}: it did not wait");
        assert_eq!(user_version(&path).await, 1, "pending tools: {pending}");
    }
}
