//! JRN-001 with two writers of one run (#393): two `serve` processes on one
//! store, each with its own journal, append to one run's chain. A journal
//! here stands for a process: each opens the store file on its own pool, as
//! a second process would. Criterion 3 runs real child processes.
//!
//! Also APP-006 (a stored run resumed by another replica, EXP-001).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use callgate_journal::{
    CallRecord, CallStatus, DeliveryFailed, Entry, EntryKind, Journal, JournalConfig, ResultRecord,
    RunEnd, RunFinished, RunRecord, RunStateKind, SqliteStore, Store, StoreError, verify_chain,
};
use serde_json::json;

const RUN: &str = "run_393";

/// A journal of its own over the store file at `path`, as one process has.
async fn journal_at(path: &Path) -> Journal {
    let store = SqliteStore::open(path).await.expect("open the store");
    Journal::new(Arc::new(store), JournalConfig::default())
}

/// The run's entries as the store holds them, read on a pool of its own.
async fn stored(path: &Path, run_id: &str) -> Vec<Entry> {
    SqliteStore::open(path)
        .await
        .expect("open the store")
        .entries(run_id)
        .await
        .expect("the run's entries")
}

fn kinds(entries: &[Entry]) -> Vec<EntryKind> {
    entries.iter().map(|entry| entry.kind).collect()
}

/// `run_id`'s chain is whole: indices 0, 1, 2 and so on, each entry linked
/// to the stored entry before it.
fn assert_whole(entries: &[Entry], what: &str) {
    for (position, entry) in entries.iter().enumerate() {
        assert_eq!(
            entry.index, position as u64,
            "{what}: index {} at position {position}",
            entry.index
        );
    }
    verify_chain(entries).unwrap_or_else(|error| panic!("{what}: {error:?}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_a_record_from_another_process_fails_neither_writer_of_the_run() {
    // #393, criterion 2. Process A stores the run and suspends it. B
    // resumes it and appends. While B runs it, A writes a stray record of
    // the run (a callback delivery that failed). B goes on and suspends the
    // run; A resumes it later and ends it. No append is refused, the run
    // stays writable in both, and the chain holds every record, in order.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let a = journal_at(&path).await;
    let b = journal_at(&path).await;

    a.run_started(RunRecord::new(RUN, "python")).await;
    a.call(CallRecord::new(
        RUN,
        1,
        "svc.refund",
        json!({"order": "o-1"}),
    ))
    .await;
    a.run_state(RUN, RunStateKind::Suspended).await;
    a.flush().await.expect("A stores the run");

    b.run_state(RUN, RunStateKind::Running).await;
    b.result(ResultRecord::new(RUN, 1, CallStatus::Ok, json!("refunded")))
        .await;
    b.call(CallRecord::new(RUN, 2, "svc.fetch", json!({})))
        .await;
    b.flush().await.expect("B resumes the run");

    a.approval_delivery_failed(DeliveryFailed {
        run_id: RUN.into(),
        approval_id: "apr_393".into(),
        channel: "callback".into(),
        error: "status 500".into(),
        capped: false,
    })
    .await;
    let stray = a.flush().await;
    assert!(
        stray.is_ok(),
        "A's record of the run, written while B runs it, was refused: {stray:?}"
    );

    b.result(ResultRecord::new(RUN, 2, CallStatus::Ok, json!("fetched")))
        .await;
    b.run_state(RUN, RunStateKind::Suspended).await;
    let b_on = b.flush().await;
    assert!(b_on.is_ok(), "B's records after A's: {b_on:?}");
    assert!(
        b.ensure_writable(RUN).is_ok(),
        "the run failed in B after A's record"
    );

    a.run_state(RUN, RunStateKind::Running).await;
    a.call(CallRecord::new(
        RUN,
        3,
        "svc.refund",
        json!({"order": "o-2"}),
    ))
    .await;
    a.result(ResultRecord::new(RUN, 3, CallStatus::Ok, json!("refunded")))
        .await;
    a.run_finished(RunFinished::new(RUN, RunEnd::Done)).await;
    let resumed = a.flush().await;
    assert!(resumed.is_ok(), "A's later resume: {resumed:?}");
    assert!(
        a.ensure_writable(RUN).is_ok(),
        "the run failed in A, which resumed it after B"
    );

    let entries = stored(&path, RUN).await;
    use EntryKind as K;
    assert_eq!(
        kinds(&entries),
        [
            K::RunStarted,
            K::Call,
            K::RunState,
            K::RunState,
            K::Result,
            K::Call,
            K::ApprovalDeliveryFailed,
            K::Result,
            K::RunState,
            K::RunState,
            K::Call,
            K::Result,
            K::RunFinished,
        ],
        "every record, in the order the two processes wrote them"
    );
    assert_whole(&entries, "the run's chain");
}

/// A store that refuses, every time, an append holding a call to
/// `svc.lost`: a real store failure, not an index conflict, so reading the
/// chain's head again does not resolve it.
struct Refusing(SqliteStore);

fn refused(entries: &[Entry]) -> bool {
    entries
        .iter()
        .any(|entry| entry.kind == EntryKind::Call && entry.data["tool"] == "svc.lost")
}

#[async_trait]
impl Store for Refusing {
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
        if refused(entries) {
            return Err(StoreError::new("disk I/O error"));
        }
        self.0.append(entries).await
    }

    async fn append_with_results(
        &self,
        entries: &[Entry],
        results: &[callgate_journal::SealedResult],
    ) -> Result<(), StoreError> {
        if refused(entries) {
            return Err(StoreError::new("disk I/O error"));
        }
        self.0.append_with_results(entries, results).await
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        self.0.entries(run_id).await
    }

    async fn close(&self) {
        self.0.close().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_a_record_the_store_refuses_still_fails_the_run() {
    // #393, criterion 5: no audit, no action, as before. A's index is stale
    // (B appended after it), and then the store refuses A's record for
    // another reason. The run fails in A, and stays failed after A's next
    // record (a call record) is stored. The refused record is not in the chain, which
    // verifies.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let refusing = Refusing(SqliteStore::open(&path).await.expect("open"));
    let a = Journal::new(Arc::new(refusing), JournalConfig::default());
    let b = journal_at(&path).await;

    a.run_started(RunRecord::new(RUN, "python")).await;
    a.run_state(RUN, RunStateKind::Suspended).await;
    a.flush().await.expect("A stores the run");
    b.run_state(RUN, RunStateKind::Running).await;
    b.run_state(RUN, RunStateKind::Suspended).await;
    b.flush().await.expect("B resumes the run");

    a.run_state(RUN, RunStateKind::Running).await;
    a.call(CallRecord::new(RUN, 1, "svc.lost", json!({}))).await;
    assert!(
        a.flush().await.is_err(),
        "the store refused A's record, and flush did not say so"
    );
    let error = a
        .ensure_writable(RUN)
        .expect_err("a run whose record was not stored dispatches no more calls");
    assert_eq!(error.code(), "journal_error");

    // A's next record, stored. Not `run_finished`: once this process
    // stores that, it drops the run's failure mark (criterion 4 as ruled in
    // point 3 of the architect's conditions on #393).
    a.call(CallRecord::new(RUN, 2, "svc.next", json!({}))).await;
    let _ = a.flush().await;
    assert!(
        stored(&path, RUN)
            .await
            .iter()
            .any(|entry| entry.kind == EntryKind::Call && entry.data["tool"] == "svc.next"),
        "A's next record was not stored"
    );
    assert!(
        a.ensure_writable(RUN).is_err(),
        "a later record that was stored made the run writable again"
    );
    a.run_finished(RunFinished::new(RUN, RunEnd::Failed)).await;
    let _ = a.flush().await;
    let entries = stored(&path, RUN).await;
    assert!(
        !entries
            .iter()
            .any(|entry| entry.kind == EntryKind::Call && entry.data["tool"] == "svc.lost"),
        "the refused record is in the store"
    );
    assert_whole(&entries, "the run's chain");
}

// --- criterion 3: two processes at once --------------------------------------------------------

/// Records each child appends, one append each.
const APPENDS: u64 = 150;

/// The child's environment: the store file, its writer's name, and the
/// directory where the two children meet before they start.
const CHILD_DB: &str = "CALLGATE_TEST_393_DB";
const CHILD_NAME: &str = "CALLGATE_TEST_393_WRITER";
const CHILD_MEET: &str = "CALLGATE_TEST_393_MEET";

/// Appends [`APPENDS`] call records of [`RUN`] to the store, one append each,
/// once the other child is ready. Whether an append was stored is not this
/// child's business: the parent reads the store. Run only by
/// `jrn_001_two_processes_appending_to_one_run_never_fork_its_chain`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "a child process of jrn_001_two_processes_appending_to_one_run_never_fork_its_chain"]
async fn two_writers_child() {
    let (Some(db), Some(name), Some(meet)) = (
        std::env::var_os(CHILD_DB),
        std::env::var(CHILD_NAME).ok(),
        std::env::var_os(CHILD_MEET),
    ) else {
        return;
    };
    let journal = journal_at(Path::new(&db)).await;
    let meet = PathBuf::from(meet);
    std::fs::write(meet.join(&name), b"ready").expect("say ready");
    let deadline = Instant::now() + Duration::from_secs(30);
    while std::fs::read_dir(&meet).expect("meet").count() < 2 {
        assert!(Instant::now() < deadline, "the other child did not start");
        std::thread::sleep(Duration::from_millis(2));
    }
    let tool = format!("svc.{name}");
    for n in 1..=APPENDS {
        journal
            .call(CallRecord::new(RUN, n, tool.clone(), json!({"n": n})))
            .await;
        let _ = journal.flush().await;
    }
    let _ = journal.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn jrn_001_two_processes_appending_to_one_run_never_fork_its_chain() {
    // #393, criterion 3, the store's rule today: two processes that append
    // to one run at the same time never store two entries with one index,
    // and never an entry whose `prev_hash` is not the stored entry before
    // it. Each child process appends 150 records of the run, one append
    // each, from its own journal.
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let meet = dir.path().join("meet");
    std::fs::create_dir(&meet).expect("meet");
    // The store exists, with its tables, before the children open it.
    drop(SqliteStore::open(&path).await.expect("create the store"));
    let exe = std::env::current_exe().expect("the test executable");
    let children: Vec<_> = ["a", "b"]
        .into_iter()
        .map(|name| {
            std::process::Command::new(&exe)
                .args([
                    "--exact",
                    "two_writers::two_writers_child",
                    "--ignored",
                    "--test-threads=1",
                ])
                .env(CHILD_DB, &path)
                .env(CHILD_NAME, name)
                .env(CHILD_MEET, &meet)
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("start a child")
        })
        .collect();
    for mut child in children {
        let status = tokio::task::spawn_blocking(move || child.wait())
            .await
            .expect("join")
            .expect("wait");
        assert!(status.success(), "a child failed: {status:?}");
    }

    let entries = stored(&path, RUN).await;
    assert_whole(&entries, "the chain two processes appended to");
    for tool in ["svc.a", "svc.b"] {
        assert!(
            entries.iter().any(|entry| entry.data["tool"] == tool),
            "no record of {tool} was stored: the children did not both write"
        );
    }
}

/// The entries of `entries` after the first `run_finished`.
fn after_the_end(entries: &[Entry]) -> Vec<EntryKind> {
    let end = entries
        .iter()
        .position(|entry| entry.kind == EntryKind::RunFinished)
        .expect("the run has its end");
    kinds(&entries[end + 1..])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_state_rebuilt_after_another_process_ended_the_run_is_dropped() {
    // The architect on #368 (the merge `2577da3d`): no `run_state` follows
    // a run's `run_finished`, also when another process stored the end.
    // B has the run's chain cached; A ends the run; B's `suspended`, built
    // on its cached head, meets the taken index, and the rebuild reads the
    // stored chain, which now ends the run: the state is dropped, and the
    // run stays whole and writable in B.
    const R: &str = "run_368_end";
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let a = journal_at(&path).await;
    let b = journal_at(&path).await;

    b.run_started(RunRecord::new(R, "python")).await;
    b.call(CallRecord::new(R, 1, "svc.refund", json!({"order": "o-1"})))
        .await;
    b.flush().await.expect("B stores the run");

    a.run_finished(RunFinished::new(R, RunEnd::Done)).await;
    a.flush().await.expect("A ends the run");

    b.run_state(R, RunStateKind::Suspended).await;
    let flushed = b.flush().await;
    assert!(flushed.is_ok(), "B's state after A's end: {flushed:?}");
    let entries = stored(&path, R).await;
    assert_eq!(
        kinds(&entries).last(),
        Some(&EntryKind::RunFinished),
        "a state was stored after the run's end: {:?}",
        kinds(&entries)
    );
    assert_whole(&entries, R);
    assert!(b.ensure_writable(R).is_ok(), "the run failed in B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_006_a_group_rebuilt_after_another_process_ended_the_run_keeps_its_other_records() {
    // The mixed case (the architect on #368): B's group holds a `call`
    // record and a `run_state` when A's end arrives. The state is dropped;
    // the call is built on the head after the end, as #394 rules for a
    // record of another process; the chain is whole.
    const R: &str = "run_368_mixed";
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("journal.db");
    let a = journal_at(&path).await;
    let b = journal_at(&path).await;

    b.run_started(RunRecord::new(R, "python")).await;
    b.call(CallRecord::new(R, 1, "svc.refund", json!({"order": "o-1"})))
        .await;
    b.flush().await.expect("B stores the run");

    a.run_finished(RunFinished::new(R, RunEnd::Done)).await;
    a.flush().await.expect("A ends the run");

    b.call(CallRecord::new(R, 2, "svc.fetch", json!({}))).await;
    b.run_state(R, RunStateKind::Suspended).await;
    let flushed = b.flush().await;
    assert!(flushed.is_ok(), "B's group after A's end: {flushed:?}");
    let entries = stored(&path, R).await;
    assert_eq!(
        after_the_end(&entries),
        vec![EntryKind::Call],
        "after the end: the call, and no state"
    );
    assert_whole(&entries, R);
    assert!(b.ensure_writable(R).is_ok(), "the run failed in B");
}
