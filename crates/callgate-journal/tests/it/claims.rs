//! APP-006 (#435, part 3): every record of a claimed run is stored only
//! while its claim holds the run's row, checked in the write's own
//! transaction. Each journal here stands for a process; the row is claimed
//! through the store, as `Suspensions` claims it.

use std::sync::Arc;

use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
use callgate_journal::{
    CallRecord, CallStatus, Claim, Claimer, EntryKind, Held, Journal, JournalConfig,
    LEASE_GRACE_MS, LetGo, MemoryStore, ResultRecord, RunEnd, RunFinished, RunRecord, RunStateKind,
    SqliteStore, Store, SuspendedRow, SuspendedStore, verify_chain,
};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::json;

use crate::support::kinds;

const WALL_MS: u64 = 1_000;

trait Both: Store + SuspendedStore + 'static {}
impl<T: Store + SuspendedStore + 'static> Both for T {}

fn row(run_id: &str) -> SuspendedRow {
    SuspendedRow {
        run_id: run_id.to_owned(),
        user: "local".to_owned(),
        approval_id: "apr_1".to_owned(),
        sequence: 1,
        taken: false,
        wall_ms: WALL_MS,
        claimer: None,
        lease_until_ms: 0,
        live_until_ms: 0,
        holder: None,
        sealed: vec![1, 2, 3],
        answer: None,
        also: Vec::new(),
    }
}

/// `claimer` takes `run_id`'s row at `now_ms`, and its journal writes under
/// that claim while the [`Claimer`] is kept.
async fn claim(
    store: &impl Both,
    journal: &Journal,
    run_id: &str,
    claimer: &str,
    now_ms: u64,
) -> (SuspendedRow, Claimer) {
    let at_work = journal.claimer(run_id);
    let claim = Claim {
        claimer: claimer.to_owned(),
        now_ms,
        ..Default::default()
    };
    let taken = store
        .take_suspended(run_id, "apr_1", &claim)
        .await
        .expect("claim")
        .expect("the row is free");
    journal.under_claim(&at_work, &taken.held());
    (taken, at_work)
}

fn journal(store: &Arc<impl Both>) -> Arc<Journal> {
    Arc::new(Journal::new(store.clone(), JournalConfig::default()))
}

/// A run's row, stored, and its `run_started` in the chain.
async fn stored_run(store: &impl Both, journal: &Journal, run_id: &str) {
    journal.run_started(RunRecord::new(run_id, "python")).await;
    journal.run_state(run_id, RunStateKind::Suspended).await;
    journal.flush().await.expect("the run");
    assert!(store.put_suspended(&row(run_id)).await.expect("row"));
}

/// When a claim made at 0 is over.
const AFTER: u64 = WALL_MS + LEASE_GRACE_MS + 1;

/// A stale claimer's `call`, decision, `result` and `run_finished` are
/// dropped, the holder's records follow the chain as if they were never
/// written, and the drop is nobody else's error.
async fn drops_a_lost_claims_records(store: Arc<impl Both>) {
    let (a, b) = (journal(&store), journal(&store));
    stored_run(&*store, &a, "run_1").await;
    let _a_claimed = claim(&*store, &a, "run_1", "a", 0).await;
    a.run_state("run_1", RunStateKind::Running).await;
    a.flush().await.expect("A holds the run");
    // B takes the run over, and has journaled nothing yet.
    let (held, _held_claimer) = claim(&*store, &b, "run_1", "b", AFTER).await;
    let held = held.held();
    let args = json!({"order": "o-1"});
    a.call(CallRecord::new("run_1", 1, "svc.refund", args.clone()))
        .await;
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let decided = Gate::new(a.clone())
        .check(
            &in_force,
            &Call::new("svc.refund", args).sequence(1),
            &RunState::new("run_1"),
        )
        .await;
    assert!(
        !matches!(decided, Outcome::Allowed(_)),
        "a call was allowed with its `allow` not stored"
    );
    a.result(ResultRecord::new(
        "run_1",
        1,
        CallStatus::Ok,
        json!("refunded"),
    ))
    .await;
    a.run_finished(RunFinished::new("run_1", RunEnd::Done))
        .await;
    a.flush().await.expect("a lost claim is no store failure");
    assert!(a.claim_lost("run_1"));
    assert!(a.ensure_writable("run_1").is_err());
    // What B writes next is linked to what the store holds.
    b.run_state("run_1", RunStateKind::Running).await;
    b.run_finished(RunFinished::new("run_1", RunEnd::Failed))
        .await;
    b.flush_run("run_1").await.expect("B holds the run");
    assert!(!b.claim_lost("run_1"));
    // The stale claimer stays refused after the holder's end.
    a.run_finished(RunFinished::new("run_1", RunEnd::Done))
        .await;
    a.flush().await.expect("no store failure");
    let entries = store.entries("run_1").await.expect("entries");
    assert_eq!(
        kinds(&entries),
        [
            EntryKind::RunStarted,
            EntryKind::RunState,
            EntryKind::RunState,
            EntryKind::RunState,
            EntryKind::RunFinished,
        ]
    );
    assert_eq!(entries[4].data["state"], "failed", "the end is not B's");
    verify_chain(&entries).expect("the chain verifies");
    assert!(
        store
            .put_answer("run_1", b"ANSWER", &held)
            .await
            .expect("answer")
    );
}

#[tokio::test]
async fn app_006_a_lost_claims_records_are_dropped_and_the_chain_verifies_in_memory() {
    drops_a_lost_claims_records(Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn app_006_a_lost_claims_records_are_dropped_and_the_chain_verifies_in_sqlite() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(&dir.path().join("journal.db"))
        .await
        .expect("open");
    drops_a_lost_claims_records(Arc::new(store)).await;
}

/// Records of three runs queued together, then one flush: the lost run's
/// are dropped, and those of a run still held and of a run with no row are
/// stored.
async fn drops_one_runs_records(store: Arc<impl Both>) {
    let (a, b) = (journal(&store), journal(&store));
    let mut claimers = Vec::new();
    for run in ["run_lost", "run_held"] {
        stored_run(&*store, &a, run).await;
        claimers.push(claim(&*store, &a, run, "a", 0).await);
    }
    let _b_claimed = claim(&*store, &b, "run_lost", "b", AFTER).await;
    a.run_started(RunRecord::new("run_live", "python")).await;
    for sequence in 1..=2 {
        for run in ["run_lost", "run_held", "run_live"] {
            a.call(CallRecord::new(run, sequence, "svc.ping", json!({})))
                .await;
        }
    }
    a.flush().await.expect("a lost claim is no store failure");
    for (run, calls) in [("run_lost", 0), ("run_held", 2), ("run_live", 2)] {
        let entries = store.entries(run).await.expect("entries");
        let found = kinds(&entries)
            .into_iter()
            .filter(|kind| *kind == EntryKind::Call)
            .count();
        assert_eq!(found, calls, "{run}");
        verify_chain(&entries).expect(run);
        assert_eq!(a.claim_lost(run), run == "run_lost", "{run}");
        assert_eq!(a.ensure_writable(run).is_err(), run == "run_lost", "{run}");
    }
}

#[tokio::test]
async fn app_006_a_lost_claim_drops_no_other_runs_records_in_memory() {
    drops_one_runs_records(Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn app_006_a_lost_claim_drops_no_other_runs_records_in_sqlite() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(&dir.path().join("journal.db"))
        .await
        .expect("open");
    drops_one_runs_records(Arc::new(store)).await;
}

/// A claimer that let go of its run itself loses no record: one queued
/// before it let go, and one after, are stored, whether the run was stored
/// again, ended with its answer kept, or had its row removed.
async fn keeps_its_own_records(store: Arc<impl Both>) {
    let a = journal(&store);
    let stray = |sequence| CallRecord::new("run_1", sequence, "svc.ping", json!({}));
    let let_go = async |held: &Held, sequence| {
        a.call(stray(sequence)).await;
        a.leave_claim("run_1", held);
        a.flush_leaving("run_1").await.expect("under its claim");
    };
    stored_run(&*store, &a, "run_1").await;
    // Stored again.
    let (taken, _taken_claimer) = claim(&*store, &a, "run_1", "a", 0).await;
    let_go(&taken.held(), 1).await;
    assert!(store.put_suspended(&taken).await.expect("again"));
    a.settle_claim("run_1", &taken.held(), LetGo::Released);
    a.call(stray(2)).await;
    // Its answer kept.
    let (taken, _taken_claimer) = claim(&*store, &a, "run_1", "a", 0).await;
    let_go(&taken.held(), 3).await;
    let held = taken.held();
    assert!(
        store
            .put_answer("run_1", b"ANSWER", &held)
            .await
            .expect("answer")
    );
    a.settle_claim("run_1", &held, LetGo::Released);
    a.call(stray(4)).await;
    a.flush_run("run_1").await.expect("after its answer");
    // Its row removed.
    assert!(store.take_kept("run_1", b"ANSWER").await.expect("delete"));
    a.call(stray(5)).await;
    a.flush_run("run_1").await.expect("after its row went");
    let entries = store.entries("run_1").await.expect("entries");
    let calls: Vec<_> = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Call)
        .map(|entry| entry.data["sequence"].clone())
        .collect();
    assert_eq!(calls, [1, 2, 3, 4, 5]);
    verify_chain(&entries).expect("the chain verifies");
}

#[tokio::test]
async fn app_006_a_claimer_that_let_go_loses_no_record_in_memory() {
    keeps_its_own_records(Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn app_006_a_claimer_that_let_go_loses_no_record_in_sqlite() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(&dir.path().join("journal.db"))
        .await
        .expect("open");
    keeps_its_own_records(Arc::new(store)).await;
}

/// A claimed run whose row is gone has no claim that holds: its claimer's
/// records are dropped, as when another claim has the row.
async fn drops_records_of_a_row_that_is_gone(store: Arc<impl Both>) {
    let a = journal(&store);
    stored_run(&*store, &a, "run_1").await;
    let (held, _held_claimer) = claim(&*store, &a, "run_1", "a", 0).await;
    let held = held.held();
    let removed = store.delete_suspended("run_1", &held).await;
    assert!(removed.expect("delete"), "the row stayed");
    let before = store.entries("run_1").await.expect("entries");
    a.call(CallRecord::new("run_1", 1, "svc.ping", json!({})))
        .await;
    a.flush().await.expect("a lost claim is no store failure");
    assert!(a.claim_lost("run_1"));
    let entries = store.entries("run_1").await.expect("entries");
    assert_eq!(entries, before, "stored with no row");
}

#[tokio::test]
async fn app_006_a_claim_whose_row_is_gone_stores_nothing_in_memory() {
    drops_records_of_a_row_that_is_gone(Arc::new(MemoryStore::new())).await;
}

#[tokio::test]
async fn app_006_a_claim_whose_row_is_gone_stores_nothing_in_sqlite() {
    let dir = tempfile::tempdir().expect("dir");
    let store = SqliteStore::open(&dir.path().join("journal.db"))
        .await
        .expect("open");
    drops_records_of_a_row_that_is_gone(Arc::new(store)).await;
}

/// A new claimer forgets what an older one of its process kept for the run
/// right after its claim ([`Journal::forget`]): its records are still
/// written under the claim it just took.
#[tokio::test]
async fn app_006_a_claimer_that_forgets_the_run_still_writes_under_its_claim() {
    let store = Arc::new(MemoryStore::new());
    let (a, b) = (journal(&store), journal(&store));
    stored_run(&*store, &a, "run_1").await;
    let _a_claimed = claim(&*store, &a, "run_1", "a", 0).await;
    a.forget("run_1");
    let _b_claimed = claim(&*store, &b, "run_1", "b", AFTER).await;
    a.run_finished(RunFinished::new("run_1", RunEnd::Done))
        .await;
    a.flush().await.expect("a lost claim is no store failure");
    assert!(a.claim_lost("run_1"));
    let entries = store.entries("run_1").await.expect("entries");
    assert!(!kinds(&entries).contains(&EntryKind::RunFinished));
}

/// Two claimers of one run in one process: the older one, out of time,
/// tries to give its claim up and cannot. The run's records stay under the
/// newer one's claim.
#[tokio::test]
async fn app_006_an_older_claimer_does_not_put_its_claim_over_a_newer_ones() {
    let store = Arc::new(MemoryStore::new());
    let a = journal(&store);
    stored_run(&*store, &a, "run_1").await;
    let (old, _old_claimer) = claim(&*store, &a, "run_1", "a", 0).await;
    let old = old.held();
    let (new, _new_claimer) = claim(&*store, &a, "run_1", "a", AFTER).await;
    let new = new.held();
    assert!(!a.leave_claim("run_1", &old), "the older claim was in use");
    a.settle_claim("run_1", &old, LetGo::Lost);
    a.call(CallRecord::new("run_1", 1, "svc.ping", json!({})))
        .await;
    a.flush_run("run_1").await.expect("under the newer claim");
    assert!(
        a.leave_claim("run_1", &new),
        "the newer claim was not in use"
    );
}
