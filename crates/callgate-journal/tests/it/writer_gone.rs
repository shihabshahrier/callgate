//! JRN-001 (#385, row 6): once the journal's writer has ended, by a panic
//! here, nobody waits for it: each waiter gets the journal's error at once,
//! no permit is minted, and no run is written to again.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
use callgate_journal::{
    CallRecord, Entry, Held, Journal, JournalConfig, JournalError, LetGo, Store, StoreError,
};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::support::FixedState as _;

/// Far past what an answer needs, and under every limit of the journal's
/// own (`write_timeout` is 30 s).
const LIMIT: Duration = Duration::from_secs(5);

/// The records that fill the queue: the least a journal takes.
const CAPACITY: usize = 100;

/// A store whose first write waits for the test, then panics.
struct PanicStore {
    entered: Notify,
    gate: Semaphore,
}

#[async_trait]
impl Store for PanicStore {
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
        self.entered.notify_one();
        let _permit = self.gate.acquire().await;
        panic!("the test's store panics");
    }

    async fn entries(&self, _run_id: &str) -> Result<Vec<Entry>, StoreError> {
        Ok(Vec::new())
    }
}

/// A journal whose writer is inside the write of `run_1`'s first record.
async fn journal() -> (Arc<PanicStore>, Arc<Journal>) {
    let store = Arc::new(PanicStore {
        entered: Notify::new(),
        gate: Semaphore::new(0),
    });
    let config = JournalConfig::default().queue_capacity(CAPACITY);
    let journal = Arc::new(Journal::new(store.clone(), config));
    journal.call(call("run_1", 1)).await;
    within("the writer's first write", store.entered.notified()).await;
    (store, journal)
}

fn call(run_id: &str, sequence: u64) -> CallRecord {
    CallRecord::new(run_id, sequence, "svc.refund", json!({}))
}

/// Whether the gate permits call `sequence` of `run_id`, its decision
/// recorded in `journal`.
async fn permitted(journal: Arc<Journal>, run_id: &'static str, sequence: u64) -> bool {
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let outcome = Gate::new(journal)
        .check_fixed(
            &in_force,
            &Call::new("svc.refund", json!({})).sequence(sequence),
            &RunState::new(run_id),
        )
        .await;
    matches!(outcome, Outcome::Allowed(_))
}

async fn within<T>(what: &str, wait: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, wait)
        .await
        .unwrap_or_else(|_| panic!("{what} still waits for a writer that is gone"))
}

/// Starts `wait` and lets it reach its wait.
async fn waiting<T: Send + 'static>(
    wait: impl Future<Output = T> + Send + 'static,
) -> JoinHandle<T> {
    let task = tokio::spawn(wait);
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(!task.is_finished(), "it did not wait");
    task
}

fn is_the_journals(what: &str, result: Result<(), JournalError>) {
    let error = result.expect_err(what);
    assert_eq!(error.code(), "journal_error", "{what}");
    assert!(
        error.to_string().contains("the journal writer stopped"),
        "{what}: {error}"
    );
}

/// Ends the writer and waits until its task is gone.
async fn end_writer(store: &PanicStore, journal: &Arc<Journal>) {
    store.gate.add_permits(1);
    // The decision of a batch the writer has not taken.
    let permitted = within("a decision", permitted(journal.clone(), "run_9", 1)).await;
    assert!(!permitted, "a call was permitted with no decision stored");
}

/// Each kind of waiter, waiting when the writer panics.
#[tokio::test]
async fn jrn_001_a_writer_that_panics_leaves_no_waiter_waiting() {
    let (store, journal) = journal().await;
    let j = || journal.clone();
    let record = waiting(permitted(j(), "run_1", 1)).await;
    let flush = waiting({
        let journal = j();
        async move { journal.flush().await }
    })
    .await;
    let flush_run = waiting({
        let journal = j();
        async move { journal.flush_run("run_2").await }
    })
    .await;
    let flush_leaving = waiting({
        let journal = j();
        async move { journal.flush_leaving("run_2").await }
    })
    .await;
    let wait_stored = waiting({
        let journal = j();
        async move { journal.wait_stored().await }
    })
    .await;
    let close = waiting({
        let journal = j();
        async move { journal.close().await }
    })
    .await;
    // The queue is full, so one more record waits for a slot.
    for sequence in 1..=CAPACITY as u64 {
        within("a record", journal.call(call("run_3", sequence))).await;
    }
    let slot = waiting({
        let journal = j();
        async move { journal.call(call("run_4", 1)).await }
    })
    .await;

    store.gate.add_permits(1);

    let permitted = within("a decision", record).await.expect("record");
    assert!(!permitted, "a call was permitted with no decision stored");
    is_the_journals("flush", within("flush", flush).await.expect("flush"));
    is_the_journals(
        "flush_run",
        within("flush_run", flush_run).await.expect("run"),
    );
    is_the_journals(
        "flush_leaving",
        within("flush_leaving", flush_leaving)
            .await
            .expect("leaving"),
    );
    within("wait_stored", wait_stored).await.expect("stored");
    is_the_journals("close", within("close", close).await.expect("close"));
    within("a record's slot", slot).await.expect("slot");
    for run_id in ["run_1", "run_3", "run_4", "run_never_seen"] {
        is_the_journals(run_id, journal.ensure_writable(run_id));
    }
}

/// Each kind of waiter that comes once the writer is gone, past the
/// queue's capacity too. A record pushed without a wait goes nowhere, so
/// its run gets no permit.
#[tokio::test]
async fn jrn_001_a_writer_that_is_gone_is_waited_for_by_nobody() {
    let (store, journal) = journal().await;
    end_writer(&store, &journal).await;
    for sequence in 1..=2 * CAPACITY as u64 {
        within("a record", journal.call(call("run_5", sequence))).await;
    }
    for sequence in 1..=2 {
        let permitted = permitted(journal.clone(), "run_5", sequence);
        assert!(
            !within("a decision", permitted).await,
            "a call was permitted with no decision stored"
        );
    }
    is_the_journals("run_5", journal.ensure_writable("run_5"));
    is_the_journals("flush", within("flush", journal.flush()).await);
    // It is not reported once and forgotten: the writer does not come back.
    is_the_journals("flush again", within("flush", journal.flush()).await);
    is_the_journals(
        "flush_run",
        within("flush_run", journal.flush_run("run_6")).await,
    );
    is_the_journals(
        "flush_leaving",
        within("flush_leaving", journal.flush_leaving("run_6")).await,
    );
    within("wait_stored", journal.wait_stored()).await;
    is_the_journals("close", within("close", journal.close()).await);
}

/// What is held for a claimer that has not let go of its run goes too: a
/// decision and a flush queued behind it wait for the claimer, which may
/// itself wait. What comes after is not held either, and the claimer that
/// lets go then writes nothing.
#[tokio::test]
async fn jrn_001_a_writer_that_is_gone_frees_what_waits_for_a_claimer() {
    let (store, journal) = journal().await;
    let claimer = journal.claimer("run_2");
    let held = Held {
        claimer: "a".to_owned(),
        lease_until_ms: 1,
    };
    journal.under_claim(&claimer, &held);
    assert!(journal.leave_claim("run_2", &held));
    journal
        .as_runner(&claimer, journal.call(call("run_2", 1)))
        .await;
    let record = waiting({
        let (journal, claimer) = (journal.clone(), claimer.clone());
        async move {
            let decided = permitted(journal.clone(), "run_2", 1);
            journal.as_runner(&claimer, decided).await
        }
    })
    .await;
    let flush_run = waiting({
        let journal = journal.clone();
        async move { journal.flush_run("run_2").await }
    })
    .await;

    store.gate.add_permits(1);

    let first = within("a held decision", record).await.expect("record");
    assert!(!first, "a call was permitted with no decision stored");
    is_the_journals(
        "a held flush",
        within("a held flush", flush_run).await.expect("flush"),
    );
    let record = journal.as_runner(&claimer, journal.call(call("run_2", 2)));
    within("a record", record).await;
    let later = journal.as_runner(&claimer, permitted(journal.clone(), "run_2", 2));
    assert!(
        !within("a later held decision", later).await,
        "a call was permitted with no decision stored"
    );
    is_the_journals(
        "a later held flush",
        within("a later held flush", journal.flush_run("run_2")).await,
    );
    journal.settle_claim("run_2", &held, LetGo::Removed);
    is_the_journals("after", within("after", journal.flush_run("run_2")).await);
}

/// The end of `journal`'s task `name`: whether it panicked.
fn end_of(journal: &Journal, name: &str) -> callgate_journal::TaskEnd {
    let mut tasks = journal.tasks();
    let names: Vec<_> = tasks.iter().map(|(name, _)| *name).collect();
    let at = names.iter().position(|named| *named == name);
    tasks
        .remove(at.unwrap_or_else(|| panic!("no task {name}: {names:?}")))
        .1
}

const WRITER: &str = "journal writer";

/// `Journal::tasks` says that the writer panicked, to one that waited and
/// to one that comes after.
#[tokio::test]
async fn jrn_001_the_writers_end_says_that_it_panicked() {
    let (store, journal) = journal().await;
    let before = waiting(end_of(&journal, WRITER)).await;
    end_writer(&store, &journal).await;
    assert!(within("the end", before).await.expect("the end"));
    assert!(within("the end", end_of(&journal, WRITER)).await);
}

/// A writer that was cancelled, here with its runtime, did not panic; its
/// waiters are answered all the same.
#[test]
fn jrn_001_a_cancelled_writer_did_not_panic() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    };
    let first = runtime();
    let (_store, journal) = first.block_on(journal());
    let end = end_of(&journal, WRITER);
    drop(first);
    runtime().block_on(async {
        assert!(!within("the end", end).await, "cancelled, not panicked");
        is_the_journals("flush", within("flush", journal.flush()).await);
        let permitted = permitted(journal.clone(), "run_1", 1);
        assert!(!within("a decision", permitted).await);
    });
}

/// A writer that ends because its journal was dropped did not panic, and
/// stored what was queued.
#[tokio::test]
async fn jrn_001_an_orderly_end_of_the_writer_is_no_panic() {
    let store = Arc::new(callgate_journal::MemoryStore::new());
    let journal = Journal::new(store.clone(), JournalConfig::default());
    assert_eq!(journal.tasks().len(), 1, "a memory store has no task");
    let end = end_of(&journal, WRITER);
    journal.call(call("run_1", 1)).await;
    drop(journal);
    assert!(!within("the end", end).await);
    assert_eq!(store.entries("run_1").await.expect("entries").len(), 1);
}

/// The checkpoints' supervisor is a task of a store `serve` opened, and
/// its orderly end, at the store's close, is no panic.
#[tokio::test]
async fn jrn_001_an_orderly_end_of_the_checkpoints_is_no_panic() {
    let dir = tempfile::tempdir().expect("dir");
    let store = callgate_journal::SqliteStore::open_serving(
        dir.path().join("journal.db"),
        callgate_journal::Durability::default(),
    )
    .await
    .expect("open");
    let journal = Journal::new(Arc::new(store), JournalConfig::default());
    let names: Vec<_> = journal.tasks().iter().map(|(name, _)| *name).collect();
    assert_eq!(names, [WRITER, "journal checkpoints"]);
    let end = end_of(&journal, "journal checkpoints");
    within("close", journal.close()).await.expect("close");
    assert!(!within("the end", end).await);
}
