//! JRN-001: the SQLite store (the default for laptops and single nodes)
//! keeps the journal across restarts.

use std::sync::Arc;

use callgate_journal::{Journal, JournalConfig, SqliteStore, verify_chain};

use crate::support::sample_run;

#[tokio::test]
async fn jrn_001_sqlite_journal_survives_a_restart() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");

    let before = {
        let store = Arc::new(SqliteStore::open(&path).await.expect("open"));
        let journal = Arc::new(Journal::new(store, JournalConfig::default()));
        sample_run(&journal, "run_1").await;
        journal.entries("run_1").await.expect("entries")
    };

    let store = Arc::new(SqliteStore::open(&path).await.expect("reopen"));
    let journal = Journal::new(store, JournalConfig::default());
    let after = journal.entries("run_1").await.expect("entries");

    assert_eq!(after, before);
    assert!(verify_chain(&after).is_ok());
}

#[tokio::test]
async fn jrn_001_sqlite_journal_appends_after_a_restart() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("journal.db");
    {
        let store = Arc::new(SqliteStore::open(&path).await.expect("open"));
        let journal = Arc::new(Journal::new(store, JournalConfig::default()));
        sample_run(&journal, "run_1").await;
    }

    let store = Arc::new(SqliteStore::open(&path).await.expect("reopen"));
    let journal = Arc::new(Journal::new(store, JournalConfig::default()));
    sample_run(&journal, "run_2").await;

    for run in ["run_1", "run_2"] {
        let entries = journal.entries(run).await.expect("entries");
        assert_eq!(entries.len(), 5, "{run}");
        assert!(verify_chain(&entries).is_ok(), "{run}");
    }
}
