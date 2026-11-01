//! JRN-001 acceptance: journal writes never block the call path for more than
//! 1 ms p99 (data.md: hot-path writes go through a bounded channel to a
//! batching writer; only the decision record is synchronous).

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::{Call, Gate, Outcome, RunState};
use callgate_journal::{
    CallRecord, Entry, Journal, JournalConfig, MemoryStore, RunRecord, Store, StoreError,
};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};

/// A store whose writes wait until the test releases them.
struct HeldStore {
    inner: MemoryStore,
    gate: Semaphore,
    entered: Notify,
}

impl HeldStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(),
            gate: Semaphore::new(0),
            entered: Notify::new(),
        }
    }

    fn release(&self) {
        self.gate.add_permits(Semaphore::MAX_PERMITS / 2);
    }
}

#[async_trait]
impl Store for HeldStore {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        self.entered.notify_one();
        let _permit = self.gate.acquire().await.expect("semaphore");
        self.inner.append(entries).await
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        self.inner.entries(run_id).await
    }
}

#[tokio::test]
async fn jrn_001_hot_path_does_not_wait_for_a_slow_store() {
    let store = Arc::new(HeldStore::new());
    let journal = Journal::new(store.clone(), JournalConfig::default());

    let started = Instant::now();
    journal.run_started(RunRecord::new("run_1", "python"));
    for seq in 1..=50 {
        journal.call(CallRecord::new("run_1", seq, "a.b", json!({"n": seq})));
    }
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "51 hot-path writes took {elapsed:?} while the store was blocked"
    );
    store.release();
    tokio::time::timeout(Duration::from_secs(10), journal.flush())
        .await
        .expect("flush finishes once the store accepts writes")
        .expect("flush");
    assert_eq!(journal.entries("run_1").await.expect("entries").len(), 51);
}

#[tokio::test]
async fn jrn_001_a_decision_is_stored_before_the_gate_returns() {
    let store = Arc::new(HeldStore::new());
    let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let gate = Arc::new(Gate::new(policy, journal.clone()));

    let checking = tokio::spawn({
        let gate = gate.clone();
        async move {
            gate.check(&Call::new("a.b", json!({})), &RunState::new("run_1"))
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(10), store.entered.notified())
        .await
        .expect("the decision reaches the store");
    tokio::task::yield_now().await;
    assert!(
        !checking.is_finished(),
        "the gate returned before its decision was stored"
    );

    store.release();
    let outcome = tokio::time::timeout(Duration::from_secs(10), checking)
        .await
        .expect("check finishes")
        .expect("task");
    assert!(matches!(outcome, Outcome::Allowed(_)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_hot_path_write_p99_is_under_1_ms() {
    let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
    let mut samples = Vec::with_capacity(10_000);

    for seq in 0..10_000u64 {
        let record = CallRecord::new(
            "run_1",
            seq,
            "a.b",
            json!({"n": seq, "body": "x".repeat(200)}),
        );
        let started = Instant::now();
        journal.call(record);
        samples.push(started.elapsed());
    }
    journal.flush().await.expect("flush");

    samples.sort();
    let p99 = samples[samples.len() * 99 / 100];
    assert!(
        p99 < Duration::from_millis(1),
        "p99 of a hot-path write is {p99:?}"
    );
}
