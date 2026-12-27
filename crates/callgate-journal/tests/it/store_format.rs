//! #531: a store says which format it has, in SQLite's `PRAGMA
//! user_version`, and a build refuses a store newer than the formats it
//! reads. The check is at both ways in: the read-write open, which every
//! `SqliteStore::open*` goes through, and `JournalReader::open`. It runs
//! before anything is read or written, so a refused store's file is left as
//! it was (the architect's rulings on #531, points 2 to 4). A store made
//! before this has 0 there: it is read as format 1, and only a writer
//! stamps it.

use std::path::Path;
use std::sync::Arc;

use callgate_journal::{
    Journal, JournalConfig, JournalReader, RunQuery, STORE_FORMAT, SqliteStore, Store,
};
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
