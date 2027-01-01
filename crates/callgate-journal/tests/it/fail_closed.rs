//! JRN-001, answer 6 on #35: no audit, no action. A store error marks the run
//! `journal_error`; the run manager checks the journal before each dispatch.

use std::sync::Arc;

use async_trait::async_trait;
use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
use callgate_journal::{CallRecord, Entry, Journal, JournalConfig, MemoryStore, Store, StoreError};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;

use crate::support::FixedState as _;

/// A store that fails every write.
struct BrokenStore;

#[async_trait]
impl Store for BrokenStore {
    /// It keeps no suspended runs.
    async fn append_held(
        &self,
        _run_id: &str,
        _entries: &[callgate_journal::Entry],
        _results: &[callgate_journal::SealedResult],
        _own: &callgate_journal::OwnRow,
    ) -> Result<bool, callgate_journal::StoreError> {
        Err(callgate_journal::StoreError::new(
            "this store keeps no suspended runs",
        ))
    }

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

    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;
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

    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;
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
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());
    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;

    let outcome = gate
        .check_fixed(
            &in_force,
            &Call::new("a.b", json!({})).sequence(1),
            &RunState::new("run_1"),
        )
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
    /// It keeps no suspended runs.
    async fn append_held(
        &self,
        _run_id: &str,
        _entries: &[callgate_journal::Entry],
        _results: &[callgate_journal::SealedResult],
        _own: &callgate_journal::OwnRow,
    ) -> Result<bool, callgate_journal::StoreError> {
        Err(callgate_journal::StoreError::new(
            "this store keeps no suspended runs",
        ))
    }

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
    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;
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
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());
    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        gate.check_fixed(
            &in_force,
            &Call::new("a.b", json!({})).sequence(1),
            &RunState::new("run_1"),
        ),
    )
    .await
    .expect("the gate does not wait past write_timeout");

    assert!(
        !matches!(outcome, Outcome::Allowed(_)),
        "a call was allowed without an audit record"
    );
    assert!(journal.ensure_writable("run_1").is_err());
}

/// #58 (architect): per call the order is call record, decision, permit,
/// dispatch, result record. A decision with no call record before it in the
/// same run is a bug, and the journal refuses it: no permit, and the run
/// fails closed.
#[tokio::test]
async fn jrn_001_a_decision_without_its_call_record_fails_closed() {
    let journal = Arc::new(Journal::new(
        Arc::new(MemoryStore::new()),
        JournalConfig::default(),
    ));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());
    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({"n": 1})))
        .await;

    // A call record exists in run_1, but for other arguments; run_2 has none.
    let other_args = gate
        .check_fixed(
            &in_force,
            &Call::new("a.b", json!({"n": 2})).sequence(1),
            &RunState::new("run_1"),
        )
        .await;
    let other_run = gate
        .check_fixed(
            &in_force,
            &Call::new("a.b", json!({"n": 1})).sequence(1),
            &RunState::new("run_2"),
        )
        .await;

    assert!(
        !matches!(other_args, Outcome::Allowed(_)),
        "allowed without its call record"
    );
    assert!(
        !matches!(other_run, Outcome::Allowed(_)),
        "allowed without its call record"
    );
    for run in ["run_1", "run_2"] {
        let error = journal
            .ensure_writable(run)
            .expect_err("the run fails closed");
        assert_eq!(error.code(), "journal_error");
    }
}

/// Finding 1 of the review of #242: a decision is about the call record at
/// its own sequence, never another that looks the same. A decision with no
/// sequence names no call, and one at a sequence where no call waits names
/// none either, even when a call with its tool and arguments waits at
/// another sequence. Both are refused, and the run fails closed.
#[tokio::test]
async fn jrn_001_a_decision_with_no_sequence_or_another_fails_closed() {
    let journal = Arc::new(Journal::new(
        Arc::new(MemoryStore::new()),
        JournalConfig::default(),
    ));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());
    for run in ["run_1", "run_2"] {
        journal
            .call(CallRecord::new(run, 1, "a.b", json!({"n": 1})))
            .await;
    }

    let no_sequence = gate
        .check_fixed(
            &in_force,
            &Call::new("a.b", json!({"n": 1})),
            &RunState::new("run_1"),
        )
        .await;
    let another = gate
        .check_fixed(
            &in_force,
            &Call::new("a.b", json!({"n": 1})).sequence(2),
            &RunState::new("run_2"),
        )
        .await;

    assert!(
        !matches!(no_sequence, Outcome::Allowed(_)),
        "a decision with no sequence was allowed"
    );
    assert!(
        !matches!(another, Outcome::Allowed(_)),
        "a decision at #2 took the call at #1"
    );
    for run in ["run_1", "run_2"] {
        let error = journal
            .ensure_writable(run)
            .expect_err("the run fails closed");
        assert_eq!(error.code(), "journal_error");
    }
}

#[tokio::test]
async fn jrn_001_a_decision_after_its_call_record_is_allowed() {
    let journal = Arc::new(Journal::new(
        Arc::new(MemoryStore::new()),
        JournalConfig::default(),
    ));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(journal.clone());

    let mut allowed = 0;
    for seq in 1..=3 {
        // The same call three times: each decision has its own call record.
        journal
            .call(CallRecord::new("run_1", seq, "a.b", json!({"n": 1})))
            .await;
        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("a.b", json!({"n": 1})).sequence(seq),
                &RunState::new("run_1"),
            )
            .await;
        allowed += usize::from(matches!(outcome, Outcome::Allowed(_)));
    }

    assert_eq!(allowed, 3);
    assert!(journal.ensure_writable("run_1").is_ok());
}
