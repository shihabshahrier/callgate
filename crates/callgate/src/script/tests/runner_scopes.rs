//! APP-006 (#544), rule 3 of the ruling 8245311384: the closed list of
//! where a runner's scope begins, a row for each kind of runner. Each runs
//! the runner itself, whole, over a store that keeps what every group of
//! records was written under, and checks that each record from the run's row
//! on was written under that runner's own row.
//!
//! A kind whose work is outside its scope fails here twice over: its
//! records are refused, since the run has a row, and the run does not end
//! as it should.

use std::sync::Arc;

use callgate_journal::{
    Claim, Entry, EntryKind, MemoryStore, OwnRow, SealedResult, StoreError, SuspendedStore as _,
};
use callgate_policy::{Policy, Rule, Verdict};
use callgate_testkit::{MockServer, MockTool, Response};

use super::*;

/// What a group of records was written under.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Written {
    run_id: String,
    kinds: Vec<EntryKind>,
    /// The row; `None` for a run with none, or a record no runner makes.
    own: Option<OwnRow>,
}

/// A store in memory that keeps what each group was written under.
#[derive(Default)]
struct Under {
    rows: Arc<MemoryStore>,
    written: std::sync::Mutex<Vec<Written>>,
    /// Set by a test: another `serve` takes a run at its call's `allow`.
    takes: std::sync::Mutex<Option<TakesAtAllow>>,
}

/// Another `serve`, its clock ahead of the runner's, takes the run's row
/// around the write of its call's `allow`, once.
struct TakesAtAllow {
    approval_id: String,
    /// Takes it right before the write, which the store then refuses.
    /// Otherwise right after, and the runner's journal is told so before the
    /// write is answered.
    before: bool,
    journal: Arc<callgate_journal::Journal>,
}

impl Under {
    /// `srv_other` takes the row of `own`, a claim whose lease still has
    /// time by this process's clock.
    async fn taken(&self, run_id: &str, own: &OwnRow, takes: &TakesAtAllow) {
        let OwnRow::Held(held) = own else {
            panic!("the call is not decided under a claim: {own:?}");
        };
        assert!(
            crate::clock::now_ms(&crate::clock::SystemClock) < held.lease_until_ms,
            "the lease passed"
        );
        let other = Claim {
            claimer: "srv_other".to_owned(),
            now_ms: held.lease_until_ms,
            ..Claim::default()
        };
        let rows = &self.rows;
        let taken = rows.take_suspended(run_id, &takes.approval_id, &other);
        taken.await.expect("claim").expect("the lease passed there");
        if !takes.before {
            let lost = callgate_journal::LetGo::Lost;
            takes.journal.settle_claim(run_id, held, lost);
        }
    }

    fn note(&self, entries: &[Entry], own: Option<&OwnRow>) {
        for entry in entries {
            let mut written = self.written.lock().expect("written");
            match written.last_mut() {
                Some(last) if last.run_id == entry.run_id && last.own.as_ref() == own => {
                    last.kinds.push(entry.kind);
                }
                _ => written.push(Written {
                    run_id: entry.run_id.clone(),
                    kinds: vec![entry.kind],
                    own: own.cloned(),
                }),
            }
        }
    }

    /// What run `run_id`'s records were written under, in order, each row
    /// once for the records in a row under it. Emptied by this.
    fn of(&self, run_id: &str) -> Vec<Written> {
        let mut written = std::mem::take(&mut *self.written.lock().expect("written"));
        written.retain(|group| group.run_id == run_id);
        written
    }
}

#[async_trait::async_trait]
impl callgate_journal::Store for Under {
    async fn append(&self, entries: &[Entry]) -> Result<(), StoreError> {
        self.append_with_results(entries, &[]).await
    }

    async fn append_with_results(
        &self,
        entries: &[Entry],
        results: &[SealedResult],
    ) -> Result<(), StoreError> {
        self.rows.append_with_results(entries, results).await?;
        self.note(entries, None);
        Ok(())
    }

    async fn append_held(
        &self,
        run_id: &str,
        entries: &[Entry],
        results: &[SealedResult],
        own: &OwnRow,
    ) -> Result<bool, StoreError> {
        let allows =
            |entry: &Entry| entry.kind == EntryKind::Decision && entry.data["verdict"] == "allow";
        let takes = if entries.iter().any(allows) {
            self.takes.lock().expect("takes").take()
        } else {
            None
        };
        if let Some(takes) = takes.as_ref().filter(|takes| takes.before) {
            self.taken(run_id, own, takes).await;
        }
        let stored = self.rows.append_held(run_id, entries, results, own).await?;
        if let Some(takes) = takes.as_ref().filter(|takes| !takes.before) {
            self.taken(run_id, own, takes).await;
        }
        if stored {
            self.note(entries, Some(own));
        }
        Ok(stored)
    }

    async fn entries(&self, run_id: &str) -> Result<Vec<Entry>, StoreError> {
        self.rows.entries(run_id).await
    }

    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        self.rows.sealed_result(run_id, sequence).await
    }
}

/// `svc`, with `order`, which the policy allows, and `refund`, which it asks
/// about; and the stores that every `serve` of a test shares.
struct Shop {
    mock: MockServer,
    http: callgate_testkit::HttpServer,
    dir: tempfile::TempDir,
    store: Arc<Under>,
}

/// One `serve` of a [`Shop`].
struct Till {
    calls: Arc<Calls>,
    scripts: Arc<Scripts>,
    suspensions: Arc<Suspensions>,
}

/// A script whose refund's arguments its plan cannot say: it asks for its
/// plan, then for the refund at run time, after a call that was sent.
const AT_RUN_TIME: &str = "o = svc.order()\nprint(svc.refund(order=o))\n";
/// A script whose refund its plan holds.
const PLANNED: &str = "print(svc.refund(order='o-1'))\n";
/// The live wait of a run that is answered while it waits.
const WAITS: Duration = Duration::from_secs(30);

impl Shop {
    async fn open() -> Self {
        let order = json!({"type": "object", "properties": {"order": {"type": "string"}}});
        let mock = MockServer::builder("svc")
            .tool(
                MockTool::new("order")
                    .input_schema(json!({"type": "object"}))
                    .respond(Response::text("o-1")),
            )
            .tool(
                MockTool::new("refund")
                    .input_schema(order)
                    .respond(Response::text("refunded")),
            )
            .build();
        let http = mock.serve_http().await.expect("svc on loopback");
        let dir = tempfile::tempdir().expect("dir");
        let config = format!("version = 1\n\n[server.svc]\nurl = {:?}\n", http.url());
        callgate_testkit::home::write_lock(
            &dir.path().join("callgate.toml"),
            &config,
            &[("svc", &mock)],
        );
        Self {
            mock,
            http,
            dir,
            store: Arc::default(),
        }
    }

    /// A `serve` whose live runs wait `short_wait` for a person.
    fn serve(&self, short_wait: Duration) -> Till {
        self.serve_reading(short_wait, self.store.rows.clone())
    }

    /// A `serve` whose first claim of a row finds that another took it.
    fn serve_too_late(&self, approvals: Arc<MemoryStore>) -> Till {
        let rows = FailsOnce(self.store.rows.clone(), FailOnce::Claim, false.into());
        self.serve_over(Duration::ZERO, approvals, Arc::new(rows))
    }

    /// [`serve`](Self::serve), its requests read from `approvals`.
    fn serve_reading(&self, short_wait: Duration, approvals: Arc<MemoryStore>) -> Till {
        self.serve_over(short_wait, approvals, self.store.rows.clone())
    }

    fn serve_over(
        &self,
        short_wait: Duration,
        approvals: Arc<MemoryStore>,
        rows: Arc<dyn callgate_journal::SuspendedStore>,
    ) -> Till {
        use base64::Engine as _;

        let key = callgate_journal::ResultKey::new([3; 32]);
        let config = callgate_journal::JournalConfig::default()
            .result_key(callgate_journal::ResultKey::new([3; 32]));
        let journal = Arc::new(callgate_journal::Journal::new(self.store.clone(), config));
        let policy = Policy::new(vec![
            Rule::new("orders", Verdict::Allow).tools(["svc.order"]),
            Rule::new("refunds", Verdict::Ask).tools(["svc.refund"]),
        ])
        .expect("policy");
        let server = callgate_mcp::ServerConfig::http("svc", self.http.url().to_owned());
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = Approvals::new(
            Arc::new(ring),
            approvals,
            journal.clone(),
            Duration::from_secs(600),
        );
        let calls = Calls::new(
            Arc::new(callgate_mcp::Dispatcher::new(vec![server]).expect("dispatcher")),
            callgate_gate::Gate::new(journal.clone()).approvals(true),
            journal.clone(),
            vec!["svc".to_owned()],
            crate::calls::RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
            Arc::new(crate::redaction::LoadedSecrets::default()),
            Arc::new(
                crate::pins::Pins::load(
                    self.dir.path().join(callgate_testkit::home::LOCK_FILE),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("the lock"),
            ),
            Arc::new(callgate_schema::InProcess::new()),
        )
        .in_force(callgate_gate::InForce::of(policy));
        let suspensions = Arc::new(
            Suspensions::new(rows, Arc::new(key), journal.clone(), short_wait)
                .scripts_keyed(Some([5; 32])),
        );
        let calls = calls
            .conversations(self.store.rows.clone(), Duration::from_secs(3_600), None)
            .with_approver(Arc::new(Approver::new(Arc::new(engine), journal)))
            .recording(true)
            .storing(suspensions.clone());
        let scripts = Scripts::new(
            worker_path(),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());
        Till {
            calls: Arc::new(calls),
            scripts: Arc::new(scripts),
            suspensions,
        }
    }

    /// Answers the one request that waits, once there is one, and gives its
    /// run's id and its own.
    async fn answers(&self, till: &Till, answer: crate::approvals::Answer) -> (String, String) {
        let (run_id, approval_id) = self.waiting().await;
        let engine = till.calls.approver().expect("an approver").engine();
        engine
            .answer(&approval_id, answer, "local", "terminal", engine.now_ms())
            .await
            .expect("answered");
        (run_id, approval_id)
    }

    /// A person approves the one request that waits: its run.
    async fn approves(&self, till: &Till) -> String {
        let approve = crate::approvals::Answer::Approve;
        self.answers(till, approve).await.0
    }

    /// The run and the id of the one request that waits, once there is one.
    async fn waiting(&self) -> (String, String) {
        use callgate_journal::ApprovalStore as _;

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let rows = &self.store.rows;
            let pending = rows.pending_approvals(0).await.expect("pending");
            if let [row] = pending.as_slice() {
                return (row.run_id.clone(), row.approval_id.clone());
            }
            assert!(Instant::now() < deadline, "nothing asked: {pending:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn refunds(&self) -> usize {
        self.mock.recorder().calls_to("refund").len()
    }
}

impl Till {
    async fn script(&self, code: &str) -> CallToolResult {
        let from = CallContext::new();
        self.scripts.run(&self.calls, code, &from, &Unshaped).await
    }

    async fn call(&self, mode: &str) -> CallToolResult {
        let crate::listing::Lookup::Offered(tool, _) =
            self.calls.lookup("svc", "refund").await.expect("a listing")
        else {
            panic!("svc offers refund");
        };
        self.calls
            .run(
                mode,
                "svc.refund",
                "svc",
                (&tool, None),
                json!({"order": "o-1"}),
                &CallContext::new(),
                None,
                &Unshaped,
            )
            .await
    }

    async fn resume(&self, run_id: &str) -> CallToolResult {
        let from = CallContext::new();
        self.scripts
            .resume(&self.calls, run_id, &from, &Unshaped)
            .await
    }

    async fn flush(&self) {
        self.calls.journal().flush().await.expect("flushed");
    }

    /// Claims run `run_id`'s row as a claimer of this `serve` that did
    /// nothing with it yet, to say what its claim is.
    fn holds(&self, own: &OwnRow) -> bool {
        matches!(own, OwnRow::Held(held) if held.claimer == self.suspensions.claimer_name())
    }
}

/// Checks a live run's records: with no row, under none; then under its own
/// claim of the row it stored for its plan, when `planned`; then, for its
/// call that asks at run time, when `asks`, under the row it stored,
/// untaken, and under its own claim of it. A plan's wait has no record
/// between the two. The last claim holds the call it asked about, decided
/// and answered, and its end.
fn a_live_runs(till: &Till, written: &[Written], (planned, asks): (bool, bool), what: &str) {
    let mut under = vec!["none"];
    under.extend(planned.then_some("claimed"));
    under.extend(asks.then_some(["untaken", "claimed"]).into_iter().flatten());
    let was: Vec<_> = written
        .iter()
        .map(|group| match &group.own {
            None => "none",
            Some(OwnRow::Untaken { .. }) => "untaken",
            Some(own) if till.holds(own) => "claimed",
            Some(_) => "another's claim",
        })
        .collect();
    assert_eq!(was, under, "{what}: {written:#?}");
    the_claims(till, &written[written.len() - 1..], what);
}

/// Checks a claimer's records: each one under its one claim, among them the
/// decision and the result of the call that waited, a run state, and its
/// end.
fn the_claims(till: &Till, written: &[Written], what: &str) {
    let [claimed] = written else {
        panic!("{what}: not all under one claim: {written:#?}");
    };
    let own = claimed.own.as_ref().expect("a row");
    assert!(till.holds(own), "{what}: {own:?}");
    for kind in [
        EntryKind::RunState,
        EntryKind::Decision,
        EntryKind::Result,
        EntryKind::RunFinished,
    ] {
        assert!(
            claimed.kinds.contains(&kind),
            "{what}, {kind:?}: {claimed:?}"
        );
    }
}

/// A live one-call run, `direct` and `passthrough`, answered while it waits.
#[tokio::test]
async fn app_006_a_live_one_call_runs_records_are_under_its_own_row() {
    for mode in ["direct", "passthrough"] {
        let shop = Shop::open().await;
        let till = shop.serve(WAITS);
        let approve = shop.answers(&till, crate::approvals::Answer::Approve);
        let (answer, (run_id, _)) = tokio::join!(till.call(mode), approve);
        assert_ne!(answer.is_error, Some(true), "{mode}: {answer:?}");
        till.flush().await;
        assert_eq!(shop.refunds(), 1, "{mode}");
        a_live_runs(&till, &shop.store.of(&run_id), (false, true), mode);
    }
}

/// A live script's run: one that waits for its plan, before any worker runs
/// it, and one that asks at run time too.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn app_006_a_live_scripts_records_are_under_its_own_row() {
    for (code, asks, what) in [
        (PLANNED, false, "for its plan"),
        (AT_RUN_TIME, true, "at run time too"),
    ] {
        let shop = Shop::open().await;
        let till = shop.serve(WAITS);
        let approve = async {
            let mut run_id = String::new();
            for _ in 0..=usize::from(asks) {
                run_id = shop.approves(&till).await;
            }
            run_id
        };
        let (answer, run_id) = tokio::join!(till.script(code), approve);
        assert_ne!(answer.is_error, Some(true), "{what}: {answer:?}");
        till.flush().await;
        assert_eq!(shop.refunds(), 1, "{what}");
        a_live_runs(&till, &shop.store.of(&run_id), (true, asks), what);
    }
}

/// A run stored waiting, answered, and resumed by another `serve`: a
/// one-call run sent again, a script replayed, and a script that goes on
/// under its plan.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn app_006_a_resumes_records_are_under_its_own_claim() {
    for how in ["a one-call run", "a script's replay", "a plan's script"] {
        let shop = Shop::open().await;
        let first = shop.serve(Duration::ZERO);
        let waits = match how {
            "a one-call run" => first.call("direct").await,
            "a script's replay" => first.script(AT_RUN_TIME).await,
            _ => first.script(PLANNED).await,
        };
        assert_eq!(code_of(&waits), "approval_pending", "{how}: {waits:?}");
        let run_id = shop.approves(&first).await;
        first.flush().await;
        if how == "a script's replay" {
            // Its plan is approved: it goes on, and asks at run time.
            let second = shop.serve(Duration::ZERO);
            let waits = second.resume(&run_id).await;
            assert_eq!(code_of(&waits), "approval_pending", "{how}: {waits:?}");
            shop.approves(&second).await;
            second.flush().await;
        }
        let _ = shop.store.of(&run_id);

        let next = shop.serve(Duration::ZERO);
        let answer = next.resume(&run_id).await;
        assert_ne!(answer.is_error, Some(true), "{how}: {answer:?}");
        next.flush().await;
        assert_eq!(shop.refunds(), 1, "{how}");
        the_claims(&next, &shop.store.of(&run_id), how);
    }
}

/// A plan's retry on another `serve`, of a run that has no row: it is under
/// none until the script asks for a call its plan does not hold, then under
/// the row it stores and the claim it takes, as a live run's.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn app_006_a_plans_retrys_records_are_under_its_own_row() {
    const BOTH: &str = "svc.refund(order='o-1')\no = svc.order()\nprint(svc.refund(order=o))\n";

    let shop = Shop::open().await;
    let first = shop.serve(WAITS);
    // Its client goes while the plan waits, and its row with it.
    let (run_id, approval_id) = tokio::select! {
        answer = first.script(BOTH) => panic!("the plan was not asked about: {answer:?}"),
        waiting = shop.waiting() => waiting,
    };
    let engine = first.calls.approver().expect("an approver").engine();
    let approve = crate::approvals::Answer::Approve;
    engine
        .answer(&approval_id, approve, "local", "terminal", engine.now_ms())
        .await
        .expect("answered");
    first.flush().await;
    let row = shop.store.rows.suspended(&run_id).await.expect("read");
    let gone = Claim {
        claimer: "srv_gone".to_owned(),
        now_ms: row.expect("the row").live_until_ms,
        ..Claim::default()
    };
    let taken = shop.store.rows.take_suspended(&run_id, &approval_id, &gone);
    let held = taken.await.expect("claim").expect("the row is free").held();
    let gone = shop.store.rows.delete_suspended(&run_id, &held).await;
    assert!(gone.expect("deleted"));
    let _ = shop.store.of(&run_id);

    let next = shop.serve(WAITS);
    let from = CallContext::new();
    let pool = next.scripts.pool().await.expect("a pool");
    let retry = next
        .scripts
        .run_planned(&next.calls, pool, &run_id, &approval_id, BOTH, &from);
    let approve = shop.answers(&next, crate::approvals::Answer::Approve);
    let (answer, _) = tokio::join!(retry, approve);
    assert_ne!(answer.is_error, Some(true), "{answer:?}");
    next.flush().await;
    assert_eq!(shop.refunds(), 2);
    a_live_runs(
        &next,
        &shop.store.of(&run_id),
        (false, true),
        "a plan's retry",
    );
}

/// What ends a stored run with nothing sent, each by a runner of its own:
/// the sweep of a refused run, a resume of one, the sweep of a run whose
/// request is gone, and a run a resubmission found that does not decode.
#[tokio::test]
async fn app_006_an_enders_records_are_under_its_own_claim() {
    for how in [
        "refused, swept",
        "refused, resumed",
        "request gone",
        "undecoded",
    ] {
        let shop = Shop::open().await;
        let first = shop.serve(Duration::ZERO);
        let waits = first.call("direct").await;
        assert_eq!(code_of(&waits), "approval_pending", "{how}: {waits:?}");
        let (run_id, _) = if how.starts_with("refused") {
            shop.answers(&first, crate::approvals::Answer::Deny).await
        } else {
            shop.waiting().await
        };
        first.flush().await;
        let _ = shop.store.of(&run_id);

        let next = if how == "request gone" {
            shop.serve_reading(Duration::ZERO, Arc::default())
        } else {
            shop.serve(Duration::ZERO)
        };
        match how {
            "refused, resumed" => {
                let answer = next.resume(&run_id).await;
                assert_eq!(code_of(&answer), "approval_denied", "{answer:?}");
            }
            "undecoded" => {
                let calls = &next.calls;
                let _ = unjoinable(calls, &next.suspensions, &run_id, &"does not open", true).await;
            }
            _ => next.scripts.end_refused_runs(&next.calls).await,
        }
        next.flush().await;
        let written = shop.store.of(&run_id);
        let [ended] = written.as_slice() else {
            panic!("{how}: not all under one claim: {written:#?}");
        };
        assert!(
            next.holds(ended.own.as_ref().expect("a row")),
            "{how}: {ended:?}"
        );
        assert!(
            ended.kinds.contains(&EntryKind::RunFinished),
            "{how}: {ended:?}"
        );
        assert_eq!(shop.refunds(), 0, "{how}");
    }
}

/// 8247893215 on #781: a runner that has no row of its own is not checked
/// against the store, so the rule is its caller's. It journals nothing
/// before its claim, and nothing once the store refused it: another `serve`
/// took the row between the caller's read and its claim. So the chain is as
/// it was, and the writer was given nothing for the run: whatever it is
/// given, it stores or it fails the run's flush.
#[tokio::test]
async fn app_006_a_claimer_refused_its_claim_journals_nothing() {
    for how in [
        "a resume",
        "a requestState retry",
        "a refused run's resume",
        "a refused run's sweep",
        "a sweep, its request gone",
        "a resubmission, undecoded",
    ] {
        let shop = Shop::open().await;
        let first = shop.serve(Duration::ZERO);
        let waits = first.call("direct").await;
        assert_eq!(code_of(&waits), "approval_pending", "{how}: {waits:?}");
        let (run_id, approval_id) = if how.contains("refused") {
            shop.answers(&first, crate::approvals::Answer::Deny).await
        } else if how.contains("gone") {
            shop.waiting().await
        } else {
            shop.answers(&first, crate::approvals::Answer::Approve)
                .await
        };
        first.flush().await;
        let _ = shop.store.of(&run_id);
        let entries = || callgate_journal::Store::entries(&*shop.store, &run_id);
        let before = entries().await.expect("entries");

        let requests = if how.contains("gone") {
            Arc::default()
        } else {
            shop.store.rows.clone()
        };
        let late = shop.serve_too_late(requests);
        let calls = &late.calls;
        let answer = match how {
            "a resume" | "a refused run's resume" => Some(late.resume(&run_id).await),
            "a requestState retry" => {
                let claimed = calls
                    .claim_call(&late.suspensions, &run_id, &approval_id, false)
                    .await;
                let refused = claimed.expect("a one-call run").map(|_| ());
                Some(refused.expect_err("another has it"))
            }
            "a resubmission, undecoded" => {
                Some(unjoinable(calls, &late.suspensions, &run_id, &"does not open", true).await)
            }
            _ => {
                late.scripts.end_refused_runs(calls).await;
                None
            }
        };
        if let Some(answer) = answer {
            assert_eq!(answer.is_error, Some(true), "{how}: {answer:?}");
        }
        let row = shop.store.rows.suspended(&run_id).await.expect("read");
        let row = row.expect("the row");
        assert_eq!(row.claimer.as_deref(), Some("srv_other"), "{how}");
        let flushed = calls.journal().flush_run(&run_id).await;
        flushed.unwrap_or_else(|error| panic!("{how}: {error}"));
        assert_eq!(shop.store.of(&run_id), [], "{how}");
        assert_eq!(entries().await.expect("entries"), before, "{how}");
        assert_eq!(shop.refunds(), 0, "{how}");
    }
}

/// 8250216435 on #781: a one-call run's claimer that loses its row while
/// its own clock still gives it time to send sends nothing, answers as a
/// lost claim does, and stores nothing more under that claim. The row goes
/// to a `serve` whose clock runs ahead, approved and claimed here:
///
/// - right before the call's `allow` is written: the store refuses the
///   record, so the gate gives no permit;
/// - right after it, with the loss known here by the time the call goes on:
///   the journal is asked once more before the send (`ensure_writable`),
///   and only that stops it, since the permit is given and time is left.
#[tokio::test]
async fn app_006_a_claimer_that_lost_its_row_sends_nothing_with_time_left() {
    for (before, what) in [(true, "before its allow"), (false, "after its allow")] {
        let shop = Shop::open().await;
        let first = shop.serve(Duration::ZERO);
        let waits = first.call("direct").await;
        assert_eq!(code_of(&waits), "approval_pending", "{what}: {waits:?}");
        let approve = crate::approvals::Answer::Approve;
        let (run_id, approval_id) = shop.answers(&first, approve).await;
        first.flush().await;
        let _ = shop.store.of(&run_id);

        let next = shop.serve(Duration::ZERO);
        *shop.store.takes.lock().expect("takes") = Some(TakesAtAllow {
            approval_id,
            before,
            journal: next.calls.journal().clone(),
        });
        let answer = next.resume(&run_id).await;
        assert!(
            shop.store.takes.lock().expect("takes").is_none(),
            "{what}: the row was not taken"
        );
        assert_eq!(shop.refunds(), 0, "{what}: the call was sent");
        assert_eq!(code_of(&answer), "run_resuming", "{what}: {answer:?}");
        let row = shop.store.rows.suspended(&run_id).await.expect("read");
        let row = row.expect("the row");
        assert_eq!(row.claimer.as_deref(), Some("srv_other"), "{what}");

        // Whether the run's flush fails is not this row's: a refused record
        // may be told there.
        let _ = next.calls.journal().flush_run(&run_id).await;
        let entries = callgate_journal::Store::entries(&*shop.store, &run_id).await;
        let last = entries.expect("entries").pop().expect("an entry");
        let decided = if before { "ask" } else { "allow" };
        assert_eq!(last.data["verdict"], decided, "{what}: {last:?}");
    }
}
