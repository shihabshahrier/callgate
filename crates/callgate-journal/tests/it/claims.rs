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

use crate::support::{FixedState as _, kinds};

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
    let (_, a_runner) = claim(&*store, &a, "run_1", "a", 0).await;
    a.as_runner(&a_runner, a.run_state("run_1", RunStateKind::Running))
        .await;
    a.flush().await.expect("A holds the run");
    // B takes the run over, and has journaled nothing yet.
    let (held, b_runner) = claim(&*store, &b, "run_1", "b", AFTER).await;
    let held = held.held();
    let args = json!({"order": "o-1"});
    let call = CallRecord::new("run_1", 1, "svc.refund", args.clone());
    a.as_runner(&a_runner, a.call(call)).await;
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let gate = Gate::new(a.clone());
    let (call, state) = (
        Call::new("svc.refund", args).sequence(1),
        RunState::new("run_1"),
    );
    let decided = a
        .as_runner(&a_runner, gate.check_fixed(&in_force, &call, &state))
        .await;
    assert!(
        !matches!(decided, Outcome::Allowed(_)),
        "a call was allowed with its `allow` not stored"
    );
    let result = ResultRecord::new("run_1", 1, CallStatus::Ok, json!("refunded"));
    a.as_runner(&a_runner, a.result(result)).await;
    let end = RunFinished::new("run_1", RunEnd::Done);
    a.as_runner(&a_runner, a.run_finished(end)).await;
    a.flush().await.expect("a lost claim is no store failure");
    assert!(a.claim_lost("run_1"));
    assert!(a.ensure_writable("run_1").is_err());
    // What B writes next is linked to what the store holds.
    b.as_runner(&b_runner, b.run_state("run_1", RunStateKind::Running))
        .await;
    let end = RunFinished::new("run_1", RunEnd::Failed);
    b.as_runner(&b_runner, b.run_finished(end)).await;
    b.flush_run("run_1").await.expect("B holds the run");
    assert!(!b.claim_lost("run_1"));
    // The stale claimer stays refused after the holder's end.
    let end = RunFinished::new("run_1", RunEnd::Done);
    a.as_runner(&a_runner, a.run_finished(end)).await;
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
            let call = a.call(CallRecord::new(run, sequence, "svc.ping", json!({})));
            // `run_live` has no row, and no claimer.
            match ["run_lost", "run_held"].iter().position(|at| *at == run) {
                Some(at) => a.as_runner(&claimers[at].1, call).await,
                None => call.await,
            }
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
/// again or had its row removed. One whose row stays in the store writes
/// nothing more (the row below).
async fn keeps_its_own_records(store: Arc<impl Both>) {
    let a = journal(&store);
    let stray = |sequence| CallRecord::new("run_1", sequence, "svc.ping", json!({}));
    let let_go = async |runner: &Claimer, held: &Held, sequence| {
        a.as_runner(runner, a.call(stray(sequence))).await;
        a.leave_claim("run_1", held);
        a.flush_leaving("run_1").await.expect("under its claim");
    };
    stored_run(&*store, &a, "run_1").await;
    // Stored again.
    let (mut taken, runner) = claim(&*store, &a, "run_1", "a", 0).await;
    let_go(&runner, &taken.held(), 1).await;
    taken.live_until_ms = AFTER;
    assert!(store.put_suspended(&taken).await.expect("again"));
    a.row_stored(&runner, &taken);
    a.settle_claim("run_1", &taken.held(), LetGo::Left);
    a.as_runner(&runner, a.call(stray(2))).await;
    a.flush_run("run_1").await.expect("under its own row");
    // Its row removed.
    let (taken, runner) = claim(&*store, &a, "run_1", "a", AFTER).await;
    let held = taken.held();
    let_go(&runner, &held, 3).await;
    assert!(store.delete_suspended("run_1", &held).await.expect("gone"));
    a.settle_claim("run_1", &held, LetGo::Removed);
    a.as_runner(&runner, a.call(stray(4))).await;
    a.flush_run("run_1").await.expect("after its row went");
    let entries = store.entries("run_1").await.expect("entries");
    let calls: Vec<_> = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Call)
        .map(|entry| entry.data["sequence"].clone())
        .collect();
    assert_eq!(calls, [1, 2, 3, 4]);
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
    let (held, runner) = claim(&*store, &a, "run_1", "a", 0).await;
    let held = held.held();
    let removed = store.delete_suspended("run_1", &held).await;
    assert!(removed.expect("delete"), "the row stayed");
    let before = store.entries("run_1").await.expect("entries");
    let call = CallRecord::new("run_1", 1, "svc.ping", json!({}));
    a.as_runner(&runner, a.call(call)).await;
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
    let (_, runner) = claim(&*store, &a, "run_1", "a", 0).await;
    a.forget("run_1");
    let _b_claimed = claim(&*store, &b, "run_1", "b", AFTER).await;
    let end = RunFinished::new("run_1", RunEnd::Done);
    a.as_runner(&runner, a.run_finished(end)).await;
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
    let (new, new_runner) = claim(&*store, &a, "run_1", "a", AFTER).await;
    let new = new.held();
    assert!(!a.leave_claim("run_1", &old), "the older claim was in use");
    a.settle_claim("run_1", &old, LetGo::Lost);
    let call = CallRecord::new("run_1", 1, "svc.ping", json!({}));
    a.as_runner(&new_runner, a.call(call)).await;
    a.flush_run("run_1").await.expect("under the newer claim");
    assert!(
        a.leave_claim("run_1", &new),
        "the newer claim was not in use"
    );
}

/// The gate over `journal`.
fn gate(journal: &Arc<Journal>) -> Gate {
    Gate::new(journal.clone())
}

/// Whether `gate` allows call `sequence` of `run_1`, whose record it has,
/// under a policy that allows every call.
async fn allowed(gate: &Gate, sequence: u64) -> bool {
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    let in_force = InForce::of(policy);
    let call = Call::new("svc.refund", json!({"n": 1})).sequence(sequence);
    let decided = gate
        .check_fixed(&in_force, &call, &RunState::new("run_1"))
        .await;
    matches!(decided, Outcome::Allowed(_))
}

fn refund(sequence: u64) -> CallRecord {
    CallRecord::new("run_1", sequence, "svc.refund", json!({"n": 1}))
}

/// The states and the calls' records of `run_1`, after its start and its
/// first `suspended`.
async fn since_stored(store: &impl Store) -> Vec<EntryKind> {
    let entries = store.entries("run_1").await.expect("entries");
    verify_chain(&entries).expect("the chain verifies");
    kinds(&entries)[2..].to_vec()
}

/// #544, rule 5 of 8245311384. Two runners of one run in one process, C1
/// and the newer C2, make the same call, as a replay does. C1's call goes
/// to the queue, then C2's, then C1's decision: it finds no call of its own
/// runner's that the store takes, so it is an error, and it takes nothing
/// from C2, whose decision is stored.
///
/// - Before C2 forgets what this process kept for the run, and after, when
///   C1's call is not open any more.
/// - C1 also ends the run, or suspends it, between C2's call and C2's
///   decision: the store refuses that record, and C2's call stays open.
#[tokio::test]
async fn app_006_a_decision_is_matched_to_a_call_of_its_own_runner() {
    for (forgets, ends) in [
        (false, None),
        (true, None),
        (false, Some(false)),
        (false, Some(true)),
    ] {
        let what = format!("C2 forgets: {forgets}, C1 ends: {ends:?}");
        let store = Arc::new(MemoryStore::new());
        let journal = journal(&store);
        stored_run(&*store, &journal, "run_1").await;
        let gate = gate(&journal);
        let (_, c1) = claim(&*store, &journal, "run_1", "a", 0).await;
        let (_, c2) = claim(&*store, &journal, "run_1", "a", AFTER).await;
        journal.as_runner(&c1, journal.call(refund(1))).await;
        if forgets {
            journal.forget("run_1");
        }
        journal.as_runner(&c2, journal.call(refund(1))).await;
        if let Some(suspends) = ends {
            let end = async {
                if suspends {
                    journal.run_state("run_1", RunStateKind::Suspended).await;
                } else {
                    let end = RunFinished::new("run_1", RunEnd::Done);
                    journal.run_finished(end).await;
                }
            };
            journal.as_runner(&c1, end).await;
        }
        assert!(
            !journal.as_runner(&c1, allowed(&gate, 1)).await,
            "{what}: C1's call was allowed"
        );
        assert!(
            journal.as_runner(&c2, allowed(&gate, 1)).await,
            "{what}: C2's call was refused"
        );
        let c2_goes_on = async {
            assert_eq!(journal.flush_run("run_1").await, Ok(()), "{what}");
            assert!(!journal.claim_lost("run_1"), "{what}: C2's claim");
        };
        journal.as_runner(&c2, c2_goes_on).await;
        let c1_is_told = async { journal.claim_lost("run_1") };
        assert!(journal.as_runner(&c1, c1_is_told).await, "{what}: C1's");
        assert_eq!(
            since_stored(&*store).await,
            [EntryKind::Call, EntryKind::Decision],
            "{what}: C2's call and its decision, and nothing of C1's"
        );
    }
}

/// How a record is made with no runner of its run named (#544).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unnamed {
    /// Outside any scope.
    Outside,
    /// By a task started inside the runner's scope (rule 4).
    Spawned,
    /// Inside another run's scope.
    OtherRun,
    /// Inside a scope of a second runner of the run, inside the first's
    /// (rule 6).
    Nested,
}

/// #544, rules 2, 4 and 6 of 8245311384: a record of a run that has a row
/// here, stored by a live run or claimed, is refused when it does not say
/// whose it is. A decision is an error, so its call is not sent; nothing of
/// it is stored; and the run is not writable any more. Never is it written
/// under the claim the run has at that moment.
#[tokio::test]
async fn app_006_a_record_that_names_no_runner_is_refused_for_a_run_with_a_row() {
    for claimed in [false, true] {
        for how in [
            Unnamed::Outside,
            Unnamed::Spawned,
            Unnamed::OtherRun,
            Unnamed::Nested,
        ] {
            let what = format!("{how:?}, claimed: {claimed}");
            let store = Arc::new(MemoryStore::new());
            let journal = journal(&store);
            let live = SuspendedRow {
                live_until_ms: 5_000,
                ..row("run_1")
            };
            journal.run_started(RunRecord::new("run_1", "python")).await;
            journal.run_state("run_1", RunStateKind::Suspended).await;
            journal.flush().await.expect("stored");
            assert!(store.put_suspended(&live).await.expect("put"));
            let runner = if claimed {
                claim(&*store, &journal, "run_1", "a", AFTER).await.1
            } else {
                let runner = journal.claimer("run_1");
                journal.row_stored(&runner, &live);
                runner
            };
            let gate = Arc::new(gate(&journal));
            // The control: the runner's own call.
            let own = async {
                journal.call(refund(1)).await;
                allowed(&gate, 1).await
            };
            assert!(journal.as_runner(&runner, own).await, "{what}: the control");

            let unnamed = {
                let (journal, gate) = (journal.clone(), gate.clone());
                async move {
                    journal.call(refund(2)).await;
                    allowed(&gate, 2).await
                }
            };
            let other = match how {
                Unnamed::OtherRun => journal.claimer("run_2"),
                _ => journal.claimer("run_1"),
            };
            let allowed = match how {
                Unnamed::Outside => unnamed.await,
                Unnamed::Spawned => {
                    let started = async { tokio::spawn(unnamed).await.expect("the task") };
                    journal.as_runner(&runner, started).await
                }
                Unnamed::OtherRun => journal.as_runner(&other, unnamed).await,
                Unnamed::Nested => {
                    let inner = journal.as_runner(&other, unnamed);
                    journal.as_runner(&runner, inner).await
                }
            };
            assert!(!allowed, "{what}: a call was allowed");
            assert!(
                journal.flush_run("run_1").await.is_err(),
                "{what}: the run is still writable"
            );
            assert_eq!(
                since_stored(&*store).await,
                [EntryKind::Call, EntryKind::Decision],
                "{what}: only the control's"
            );
        }
    }
}

/// #544: what the rule above leaves alone. A run with no row here is
/// journaled outside any scope as before, and the same runner's scope
/// inside itself is that runner's.
#[tokio::test]
async fn app_006_a_run_with_no_row_and_a_scope_entered_twice_are_journaled() {
    let store = Arc::new(MemoryStore::new());
    let journal = journal(&store);
    let gate = gate(&journal);
    journal.run_started(RunRecord::new("run_1", "python")).await;
    journal.run_state("run_1", RunStateKind::Running).await;
    let live = journal.claimer("run_1");
    journal.call(refund(1)).await;
    assert!(allowed(&gate, 1).await, "a run with no row");
    let twice = async {
        journal.call(refund(2)).await;
        allowed(&gate, 2).await
    };
    let twice = journal.as_runner(&live, journal.as_runner(&live, twice));
    assert!(twice.await, "one scope entered twice");
    assert_eq!(journal.flush_run("run_1").await, Ok(()));
    let (call, decision) = (EntryKind::Call, EntryKind::Decision);
    assert_eq!(
        since_stored(&*store).await,
        [call, decision, call, decision]
    );
}

/// A way a claimer lets go of its run's row.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Way {
    /// It gives the row back, untaken.
    GivenBack,
    /// It ends its claim's lease, the row still taken.
    LeaseEnded,
    /// It keeps its run's answer on the row.
    AnswerKept,
    /// Its run's end is stored; the row is there until it is removed.
    EndStored,
    /// It lets go of what the process keeps for the run, with its row.
    LetGo,
    /// A live run does, with the row it stored.
    LiveLetGo,
    /// It removes the row.
    Removed,
    /// It lets go of what the process keeps, then removes the row, as an end
    /// does.
    LetGoThenRemoved,
    /// The run never had a row.
    NoRow,
}

/// 8246666209 on #781, rule 1: a runner that let go of its row writes under
/// no condition only when the store has no row of the run by its own doing.
/// While the row is there another claim can take it, so a record the runner
/// makes then is refused: nothing is stored, its call is not allowed, and
/// the run is not writable. That holds with the row still free, and once a
/// newer runner of this process holds it, whose claim it is never written
/// under (the reviewer's case).
#[tokio::test]
async fn app_006_a_runner_that_let_go_of_a_row_still_stored_writes_nothing_more() {
    for (way, writes, newer) in [
        (Way::GivenBack, false, false),
        (Way::GivenBack, false, true),
        (Way::LeaseEnded, false, false),
        (Way::LeaseEnded, false, true),
        (Way::AnswerKept, false, false),
        (Way::EndStored, false, false),
        (Way::LetGo, false, false),
        (Way::LetGo, false, true),
        (Way::LiveLetGo, false, false),
        (Way::LiveLetGo, false, true),
        (Way::Removed, true, false),
        (Way::LetGoThenRemoved, true, false),
        (Way::NoRow, true, false),
    ] {
        let what = format!("{way:?}, a newer runner: {newer}");
        let store = Arc::new(MemoryStore::new());
        let a = journal(&store);
        let gate = gate(&a);
        let live = SuspendedRow {
            live_until_ms: AFTER,
            ..row("run_1")
        };
        a.run_started(RunRecord::new("run_1", "python")).await;
        a.run_state("run_1", RunStateKind::Suspended).await;
        a.flush().await.expect("stored");
        let runner = if matches!(way, Way::NoRow | Way::LiveLetGo) {
            let runner = a.claimer("run_1");
            if way == Way::LiveLetGo {
                assert!(store.put_suspended(&live).await.expect("put"));
                a.row_stored(&runner, &live);
            }
            runner
        } else {
            assert!(store.put_suspended(&row("run_1")).await.expect("put"));
            claim(&*store, &a, "run_1", "a", 0).await.1
        };
        let held = Held {
            claimer: "a".to_owned(),
            lease_until_ms: AFTER - 1,
        };
        let leaves = async |how: LetGo| {
            let left = a.leave_claim("run_1", &held);
            a.wait_leaving().await;
            assert!(match how {
                LetGo::Removed => store.delete_suspended("run_1", &held).await.expect("gone"),
                _ if way == Way::GivenBack => store.give_back("run_1", &held).await.expect("back"),
                _ => store.end_lease("run_1", &held).await.expect("ended"),
            });
            a.settle_claim("run_1", &held, how);
            left
        };
        let lets_go = async {
            match way {
                Way::GivenBack | Way::LeaseEnded => assert!(leaves(LetGo::Left).await, "{what}"),
                Way::Removed => assert!(leaves(LetGo::Removed).await, "{what}"),
                Way::LetGoThenRemoved => {
                    a.let_go("run_1");
                    assert!(!leaves(LetGo::Removed).await, "{what}");
                }
                Way::AnswerKept => {
                    let kept = store.put_answer("run_1", b"ANSWER", &held).await;
                    assert!(kept.expect("answer"), "{what}");
                    a.end_claim("run_1", &held);
                }
                Way::EndStored => {
                    a.run_finished(RunFinished::new("run_1", RunEnd::Done))
                        .await;
                    a.flush_run("run_1").await.expect("the end");
                }
                Way::LetGo | Way::LiveLetGo | Way::NoRow => a.let_go("run_1"),
            }
        };
        a.as_runner(&runner, lets_go).await;
        let before = store.entries("run_1").await.expect("entries").len();
        let newer = if newer {
            Some(claim(&*store, &a, "run_1", "b", 10 * AFTER).await)
        } else {
            None
        };
        let late = async {
            a.call(refund(1)).await;
            allowed(&gate, 1).await
        };
        assert_eq!(a.as_runner(&runner, late).await, writes, "{what}: allowed");
        assert_eq!(a.flush_run("run_1").await.is_ok(), writes, "{what}");
        let entries = store.entries("run_1").await.expect("entries");
        let more = if writes { 2 } else { 0 };
        assert_eq!(entries.len() - before, more, "{what}: {entries:?}");
        drop(newer);
    }
}
