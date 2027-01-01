//! JRN-001 acceptance: journal writes never block the call path for more than
//! 1 ms p99 (data.md: hot-path writes go through a bounded channel to a
//! batching writer; only the decision record is synchronous).

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
use callgate_journal::{
    CallRecord, Entry, Journal, JournalConfig, MemoryStore, RunRecord, Store, StoreError,
};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};

use crate::support::FixedState as _;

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
    journal.run_started(RunRecord::new("run_1", "python")).await;
    for seq in 1..=50 {
        journal
            .call(CallRecord::new("run_1", seq, "a.b", json!({"n": seq})))
            .await;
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
    let in_force = InForce::of(policy);
    let gate = Arc::new(Gate::new(journal.clone()));

    // The call record comes first (#58: call, decision, permit, dispatch, result).
    journal
        .call(CallRecord::new("run_1", 1, "a.b", json!({})))
        .await;
    let checking = tokio::spawn({
        let gate = gate.clone();
        async move {
            gate.check_fixed(
                &in_force,
                &Call::new("a.b", json!({})).sequence(1),
                &RunState::new("run_1"),
            )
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

/// A budget test (#415; testing.md, "Budget tests"): five batches of
/// 10,000 writes, each on an empty queue and 100 ms after the last, and the
/// best batch's p99 is held to the budget. Slower code is slower in every batch; a busy box slows some
/// batches, not the best one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_hot_path_write_p99_is_under_1_ms() {
    let journal = Journal::new(Arc::new(MemoryStore::new()), JournalConfig::default());
    let mut p99s = Vec::with_capacity(5);
    let mut seq = 0u64;

    for _ in 0..5 {
        // Each batch starts on an empty queue, as the test's one batch did
        // before #415.
        journal.flush().await.expect("flush");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut samples = Vec::with_capacity(10_000);
        for _ in 0..10_000 {
            let record = CallRecord::new(
                "run_1",
                seq,
                "a.b",
                json!({"n": seq, "body": "x".repeat(200)}),
            );
            seq += 1;
            let started = Instant::now();
            journal.call(record).await;
            samples.push(started.elapsed());
        }
        samples.sort();
        p99s.push(samples[samples.len() * 99 / 100]);
    }
    journal.flush().await.expect("flush");

    p99s.sort();
    // Shown with `--success-output`, for the numbers a run had.
    eprintln!("batch p99s, best first: {p99s:?}");
    assert!(
        p99s[0] < Duration::from_millis(1),
        "p99 of a hot-path write is {:?} in the best of five batches ({p99s:?})",
        p99s[0]
    );
}

#[test]
fn jrn_001_a_full_queue_blocks_and_never_drops() {
    // queue_capacity 100: with the store held, a writer of 20,000 records
    // cannot finish; once the store accepts writes, every record is stored.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let store = Arc::new(HeldStore::new());
    let journal = Arc::new(runtime.block_on(async {
        Journal::new(store.clone(), JournalConfig::default().queue_capacity(100))
    }));

    // The writer is a task on the runtime, as calls are in the server: a full
    // queue makes it wait without holding a worker thread.
    let (progress_tx, progress_rx) = std::sync::mpsc::channel::<u64>();
    let writer = runtime.spawn({
        let journal = journal.clone();
        async move {
            for seq in 0..20_000u64 {
                journal
                    .call(CallRecord::new("run_1", seq, "a.b", json!({"n": seq})))
                    .await;
                let _ = progress_tx.send(seq);
            }
        }
    });

    // The writer stalls well before 20,000 while the store is held.
    let mut last = 0;
    while let Ok(seq) = progress_rx.recv_timeout(Duration::from_millis(500)) {
        last = seq;
    }
    assert!(
        last < 19_999,
        "20,000 writes went through while the store accepted nothing"
    );
    assert!(!writer.is_finished());

    store.release();
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(60), writer)
            .await
            .expect("the writer finishes once the store accepts writes")
            .expect("writer task");
        tokio::time::timeout(Duration::from_secs(60), journal.flush())
            .await
            .expect("flush finishes")
            .expect("flush");
        assert_eq!(
            journal.entries("run_1").await.expect("entries").len(),
            20_000,
            "no record was dropped"
        );
    });
}

/// A store that takes a millisecond per batch, as a disk does.
struct SlowStore {
    inner: MemoryStore,
}

#[async_trait]
impl Store for SlowStore {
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

    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        tokio::time::sleep(Duration::from_millis(1)).await;
        self.inner.append(entries).await
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        self.inner.entries(run_id).await
    }
}

#[test]
fn jrn_001_a_full_queue_does_not_stall_the_runtime() {
    // In the server, calls run as tasks on the runtime, not on threads of
    // their own. With more writing tasks than worker threads and a small
    // queue, waiting for room must not keep the journal's own writer from
    // running: every record is stored, and nothing deadlocks.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime");
    let journal = Arc::new(runtime.block_on(async {
        Journal::new(
            Arc::new(SlowStore {
                inner: MemoryStore::new(),
            }),
            JournalConfig::default().queue_capacity(100),
        )
    }));
    let (done_tx, done_rx) = std::sync::mpsc::channel::<usize>();
    // The runtime runs on a thread of its own, so this thread can notice a
    // deadlock instead of joining it.
    std::thread::spawn(move || {
        runtime.block_on(async {
            let tasks: Vec<_> = (0..8u64)
                .map(|task| {
                    let journal = journal.clone();
                    tokio::spawn(async move {
                        for seq in 0..1_000u64 {
                            journal
                                .call(CallRecord::new(
                                    format!("run_{task}"),
                                    seq,
                                    "a.b",
                                    json!({"n": seq}),
                                ))
                                .await;
                        }
                    })
                })
                .collect();
            for task in tasks {
                task.await.expect("writing task");
            }
            journal.flush().await.expect("flush");
            let mut total = 0;
            for task in 0..8u64 {
                total += journal
                    .entries(&format!("run_{task}"))
                    .await
                    .expect("entries")
                    .len();
            }
            let _ = done_tx.send(total);
        });
    });

    let total = done_rx.recv_timeout(Duration::from_secs(30)).expect(
        "no progress in 30 s: hot-path writers waiting for room blocked every worker thread, \
         so the journal's writer could not run",
    );
    assert_eq!(total, 8_000, "records were dropped");
}
