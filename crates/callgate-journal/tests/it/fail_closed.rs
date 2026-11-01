//! JRN-001, answer 6 on #35: no audit, no action. A store error marks the run
//! `journal_error`; the run manager checks the journal before each dispatch.

use std::sync::Arc;

use async_trait::async_trait;
use callgate_gate::{Call, Gate, Outcome, RunState};
use callgate_journal::{CallRecord, Entry, Journal, JournalConfig, MemoryStore, Store, StoreError};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;

/// A store that fails every write.
struct BrokenStore;

#[async_trait]
impl Store for BrokenStore {
    async fn append(&self, _entries: &[Entry]) -> Result<(), StoreError> {
        Err(StoreError::new("disk full"))
    }

    async fn entries(&self, _run_id: &str) -> Result<Vec<Entry>, StoreError> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn jrn_001_a_store_error_fails_the_run_closed() {
    let journal = Journal::new(Arc::new(BrokenStore), JournalConfig::default());

    journal.call(CallRecord::new("run_1", 1, "a.b", json!({})));
    let flushed = journal.flush().await;

    assert!(flushed.is_err(), "flush reports the store error");
    let error = journal
        .ensure_writable("run_1")
        .expect_err("the run must not dispatch more calls");
    assert_eq!(error.code(), "journal_error");
}

#[tokio::test]
async fn jrn_001_a_run_without_store_errors_stays_writable() {
    let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());

    journal.call(CallRecord::new("run_1", 1, "a.b", json!({})));
    journal.flush().await.expect("flush");

    assert!(journal.ensure_writable("run_1").is_ok());
}

#[tokio::test]
async fn jrn_001_no_permit_when_the_decision_cannot_be_stored() {
    let journal = Arc::new(Journal::new(
        Arc::new(BrokenStore),
        JournalConfig::default(),
    ));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let gate = Gate::new(policy, journal.clone());

    let outcome = gate
        .check(&Call::new("a.b", json!({})), &RunState::new("run_1"))
        .await;

    assert!(
        !matches!(outcome, Outcome::Allowed(_)),
        "a call was allowed without an audit record"
    );
    assert!(journal.ensure_writable("run_1").is_err());
}

/// A store whose writes never finish (a stuck disk, a lost database
/// connection): it neither succeeds nor fails.
struct HangingStore;

#[async_trait]
impl Store for HangingStore {
    async fn append(&self, _entries: &[Entry]) -> Result<(), StoreError> {
        std::future::pending().await
    }

    async fn entries(&self, _run_id: &str) -> Result<Vec<Entry>, StoreError> {
        Ok(Vec::new())
    }
}

/// data.md (#60): a write that does not complete within `[journal]
/// write_timeout` counts as a store error.
#[tokio::test]
async fn jrn_001_a_store_that_hangs_fails_the_run_closed_after_write_timeout() {
    let limit = std::time::Duration::from_millis(500);
    let journal = Journal::new(
        Arc::new(HangingStore),
        JournalConfig::default().write_timeout(limit),
    );

    let started = std::time::Instant::now();
    journal.call(CallRecord::new("run_1", 1, "a.b", json!({})));
    let flushed = tokio::time::timeout(std::time::Duration::from_secs(10), journal.flush())
        .await
        .expect("flush gives up after write_timeout");

    assert!(flushed.is_err(), "flush reports the timed-out write");
    assert!(
        started.elapsed() >= limit,
        "gave up early: {:?}",
        started.elapsed()
    );
    let error = journal
        .ensure_writable("run_1")
        .expect_err("the run must not dispatch more calls");
    assert_eq!(error.code(), "journal_error");
}

#[tokio::test]
async fn jrn_001_no_permit_when_the_decision_write_times_out() {
    let journal = Arc::new(Journal::new(
        Arc::new(HangingStore),
        JournalConfig::default().write_timeout(std::time::Duration::from_millis(500)),
    ));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let gate = Gate::new(policy, journal.clone());

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        gate.check(&Call::new("a.b", json!({})), &RunState::new("run_1")),
    )
    .await
    .expect("the gate does not wait past write_timeout");

    assert!(
        !matches!(outcome, Outcome::Allowed(_)),
        "a call was allowed without an audit record"
    );
    assert!(journal.ensure_writable("run_1").is_err());
}
