//! #630 (APP-006, #397's criterion 7): a plan's stored run belongs to the
//! process whose call waits for it. While the wait is live no sweep, here
//! or in another `serve`, ends the run, and no `resume_run` elsewhere takes
//! it, so the call that waits answers with what happened to its own plan.
//!
//! `serve` runs with its real clock, except where a bound passes. The call
//! is held at `sent_out` (its row stored, its request out, its wait
//! registered and not yet read), so a sweep has the time it needs to take
//! the run first, every time.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use callgate_journal::{Entry, EntryKind};
use callgate_testkit::model::Answer;
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use serde_json::{Value, json};
use tokio::process::Child;
use tokio::task::JoinHandle;

use crate::approval_flows::{
    Setup, answer, callback_setup, free_port, id_of, receiver, script_in_background, stop, text,
    tool_in_background,
};
use crate::approval_mcp::{
    answering_client, approve, code, complete, input_required, object, once, retry, the_request,
};
use crate::support::{callgate_with_env, journal_entries, until_let_go};

const SCRIPT: &str = "print(svc.refund(order='o-1'))\n";

/// Past a sweep's pass on its timer (every 10 s).
const PAST_A_SWEEP: Duration = Duration::from_secs(12);

/// Where `serve` holds a stage, and the test releases it.
struct Holds(PathBuf);

impl Holds {
    fn new(setup: &Setup) -> Holds {
        let dir = setup.path().join("holds");
        std::fs::create_dir(&dir).expect("the holds directory");
        Holds(dir)
    }

    /// The value of `CALLGATE_TEST_STORE` that holds a wait at `sent_out`.
    fn hook(&self) -> String {
        self.at("sent_out")
    }

    /// The value that holds a call at `stage`.
    fn at(&self, stage: &str) -> String {
        format!("hold:{stage}:{}", self.0.display())
    }

    async fn held(&self, waiting: &JoinHandle<Answer>) {
        self.held_at("sent_out", || waiting.is_finished()).await;
    }

    /// Waits until a call is held at `stage`; `finished` says whether it
    /// ended before that.
    async fn held_at(&self, stage: &str, finished: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        while !self.file(stage, "held").exists() {
            assert!(!finished(), "the call answered without waiting");
            assert!(Instant::now() < deadline, "the wait was never held");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn release(&self) {
        self.release_at("sent_out");
    }

    fn release_at(&self, stage: &str) {
        std::fs::write(self.file(stage, "release"), b"").expect("release");
    }

    /// The file `what` of `stage`: `end_refused`'s have no prefix.
    fn file(&self, stage: &str, what: &str) -> PathBuf {
        self.0.join(match stage {
            "end_refused" => what.to_owned(),
            _ => format!("{stage}-{what}"),
        })
    }
}

/// `serve`'s clock, which the test moves (`CALLGATE_TEST_CLOCK`).
struct Clock(PathBuf);

impl Clock {
    /// Stands at 07:08:09.
    fn new(setup: &Setup) -> Clock {
        let clock = Clock(setup.path().join("clock"));
        clock.at("07:08:09");
        clock
    }

    fn at(&self, time: &str) {
        // Whole at any moment: `serve` reads it all the time.
        let next = self.0.with_extension("next");
        std::fs::write(&next, format!("2031-05-06T{time}Z")).expect("the clock");
        std::fs::rename(&next, &self.0).expect("the clock");
    }

    fn env(&self) -> (&str, &str) {
        (
            "CALLGATE_TEST_CLOCK",
            self.0.to_str().expect("a UTF-8 path"),
        )
    }
}

/// `callgate approvals <verdict> <id>`, on `clock`.
fn decide_at(setup: &Setup, clock: &Clock, verdict: &str, id: &str) {
    let mut envs = Setup::env();
    envs.push(clock.env());
    let run = callgate_with_env(
        setup.path(),
        setup.path(),
        &envs,
        &["approvals", verdict, id],
    );
    assert_eq!(run.code, Some(0), "{verdict}: {}", run.stderr);
}

/// A script's call that waits for its plan, held at `sent_out`.
struct Waiting {
    child: Child,
    client: Client,
    holds: Holds,
    call: JoinHandle<Answer>,
    /// The plan's request.
    id: String,
    run: String,
}

impl Waiting {
    async fn start(setup: &Setup, envs: &[(&str, &str)]) -> Waiting {
        let holds = Holds::new(setup);
        let hook = holds.hook();
        let mut all = vec![("CALLGATE_TEST_STORE", hook.as_str())];
        all.extend(envs);
        let (child, client) = setup.serve_env((), Revision::V2026_07_28, &all).await;
        let call = script_in_background(&client, SCRIPT);
        holds.held(&call).await;
        let pending = setup.one_pending().await;
        let run = pending["run_id"].as_str().expect("a run id").to_owned();
        Waiting {
            child,
            client,
            holds,
            call,
            id: id_of(&pending),
            run,
        }
    }

    /// Lets the wait go on: the call's answer.
    async fn answered(self) -> Answer {
        self.holds.release();
        let answer = self.call.await.expect("the call's task");
        stop(self.child, self.client).await;
        answer
    }
}

fn decide(setup: &Setup, verdict: &str, id: &str) {
    let run = setup.callgate(&["approvals", verdict, id]);
    assert_eq!(run.code, Some(0), "{verdict}: {}", run.stderr);
}

/// The journal's records of `kind` for run `run`.
async fn records(dir: &Path, run: &str, kind: EntryKind) -> Vec<Value> {
    let entries: Vec<Entry> = journal_entries(dir).await;
    entries
        .into_iter()
        .filter(|entry| entry.run_id == run && entry.kind == kind)
        .map(|entry| entry.data)
        .collect()
}

/// Waits until run `run` has ended: its ends.
async fn ended(dir: &Path, run: &str, within: Duration) -> Vec<Value> {
    let deadline = Instant::now() + within;
    loop {
        let ends = records(dir, run, EntryKind::RunFinished).await;
        if !ends.is_empty() {
            return ends;
        }
        assert!(Instant::now() < deadline, "not ended within {within:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// How a plan is refused while its call waits.
#[derive(Debug, Clone, Copy)]
enum Refused {
    /// Denied on the callback, in the process that waits: its sweep is woken
    /// at once.
    Callback,
    /// Denied on the terminal, by another process: the sweep finds it on its
    /// timer.
    Terminal,
    /// Nobody answers in time: the clock moves past the request's 20 s, and
    /// stays under the bound of the run's hold (the short wait, 30 s, and
    /// 30 s).
    Expiry,
}

/// Criteria 1 and 2: the waiting call answers with its own plan's refusal,
/// whatever the sweeps did meanwhile, its own process's and that of another
/// `serve` which started then. The run is ended once and the refusal is
/// journaled once.
#[rstest::rstest]
#[case::denied_on_the_callback(Refused::Callback)]
#[case::denied_on_the_terminal(Refused::Terminal)]
#[case::expired(Refused::Expiry)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_refused_while_its_call_waits_is_that_calls_answer(
    #[case] refused: Refused,
    #[values(false, true)] another_serve: bool,
) {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let timeout = match refused {
        Refused::Expiry => "20s",
        Refused::Callback | Refused::Terminal => "5m",
    };
    let setup = match refused {
        Refused::Callback => callback_setup(&receiver, &listen, "[\"callback\"]", timeout),
        _ => Setup::new(
            &format!("channels = [\"terminal\"]\ntimeout = {timeout:?}"),
            "",
        ),
    };
    let clock = matches!(refused, Refused::Expiry).then(|| Clock::new(&setup));
    let envs: Vec<(&str, &str)> = clock.iter().map(Clock::env).collect();
    let waiting = Waiting::start(&setup, &envs).await;
    let (id, run) = (waiting.id.clone(), waiting.run.clone());
    match refused {
        Refused::Callback => {
            let denial = json!({"id": id, "answer": "deny"});
            let (status, body) = answer(&listen, &id, &denial).await;
            assert_eq!(status, 204, "{body}");
        }
        Refused::Terminal => decide(&setup, "deny", &id),
        Refused::Expiry => clock.as_ref().expect("a clock").at("07:08:30"),
    }
    // The other `serve` cannot listen where this one does, so its callback
    // listens on another port. Its first sweep is at its start.
    let other = if another_serve {
        if matches!(refused, Refused::Callback) {
            let config = setup.path().join("callgate.toml");
            let written = std::fs::read_to_string(&config).expect("the config");
            let other = written.replace(&listen, &format!("127.0.0.1:{}", free_port()));
            callgate_testkit::home::write_config(&config, &other);
        }
        Some(setup.serve_env((), Revision::V2026_07_28, &envs).await)
    } else {
        None
    };
    tokio::time::sleep(PAST_A_SWEEP).await;
    let while_held = records(setup.path(), &run, EntryKind::RunFinished).await;
    let answer = waiting.answered().await;
    if let Some((child, client)) = other {
        stop(child, client).await;
    }
    let (code, response) = match refused {
        Refused::Callback | Refused::Terminal => ("approval_denied", "denied"),
        Refused::Expiry => ("approval_expired", "expired"),
    };
    assert_eq!(
        answer.error_code().as_deref(),
        Some(code),
        "{refused:?}, another serve {another_serve}, ended while it waited: {while_held:?}: {}",
        text(&answer)
    );
    assert!(
        while_held.is_empty(),
        "ended while it waited: {while_held:?}"
    );
    let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], code, "{ends:?}");
    let approvals = records(setup.path(), &run, EntryKind::Approval).await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["response"], response, "{approvals:?}");
    assert_eq!(setup.received("refund"), 0);
}

/// Criteria 4 and 6: a plan approved while its call waits goes on in that
/// call. Another `serve`'s `resume_run` meanwhile answers `run_resuming` and
/// sends nothing. Once the hold's bound has passed, that `resume_run` takes
/// the run, and then the waiting call is told, truly, that its run went on
/// in another call.
#[rstest::rstest]
#[case::while_it_is_held(false)]
#[case::past_its_bound(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_an_approved_plans_run_goes_on_in_one_call(#[case] past_the_bound: bool) {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"1h\"", "");
    let clock = Clock::new(&setup);
    let waiting = Waiting::start(&setup, &[clock.env()]).await;
    let run = waiting.run.clone();
    decide_at(&setup, &clock, "approve", &waiting.id);
    if past_the_bound {
        clock.at("07:28:09");
    }
    let (child, client) = setup
        .serve_env((), Revision::V2026_07_28, &[clock.env()])
        .await;
    let other = tool_in_background(&client, "resume_run", json!({"run_id": run}))
        .await
        .expect("resume_run's task");
    let sent_meanwhile = setup.received("refund");
    let own = waiting.answered().await;
    stop(child, client).await;
    let outcome = |answer: &Answer| answer.error_code().unwrap_or_else(|| "ran".to_owned());
    let expected = if past_the_bound {
        ("ran", "approval_decided", 1)
    } else {
        ("run_resuming", "ran", 0)
    };
    assert_eq!(
        (
            outcome(&other).as_str(),
            outcome(&own).as_str(),
            sent_meanwhile
        ),
        expected,
        "resume_run: {}\nthe waiting call: {}",
        text(&other),
        text(&own)
    );
    assert_eq!(setup.received("refund"), 1, "the script ran once");
    let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
}

/// Criteria 3 and 5: the process that waits dies. The next `serve` takes the
/// run at once, since the dead process is proven gone: it ends a denied one
/// by its sweep, and `resume_run` runs an approved one.
#[rstest::rstest]
#[case::denied("deny")]
#[case::approved("approve")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_wait_whose_process_died_is_the_next_serves(#[case] verdict: &str) {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"5m\"", "");
    let mut waiting = Waiting::start(&setup, &[]).await;
    decide(&setup, verdict, &waiting.id);
    waiting.child.start_kill().expect("kill serve");
    let _ = waiting.child.wait().await;
    let run = waiting.run.clone();
    until_let_go(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    if verdict == "deny" {
        let ends = ended(setup.path(), &run, PAST_A_SWEEP).await;
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0]["code"], "approval_denied", "{ends:?}");
    } else {
        let resumed = tool_in_background(&client, "resume_run", json!({"run_id": run}))
            .await
            .expect("resume_run's task");
        assert!(!resumed.failed(), "{}", text(&resumed));
    }
    stop(child, client).await;
    let sent = usize::from(verdict == "approve");
    assert_eq!(setup.received("refund"), sent);
}

/// Criterion 3's other half: a process that is gone with nothing to prove it
/// (its lock file is not there) keeps the run until its bound, and no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_wait_nothing_proves_gone_is_free_at_its_bound() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"1h\"", "");
    let clock = Clock::new(&setup);
    let mut waiting = Waiting::start(&setup, &[clock.env()]).await;
    let run = waiting.run.clone();
    decide_at(&setup, &clock, "deny", &waiting.id);
    waiting.child.start_kill().expect("kill serve");
    let _ = waiting.child.wait().await;
    let _ = std::fs::remove_dir_all(setup.path().join("held"));
    let (child, client) = setup
        .serve_env((), Revision::V2026_07_28, &[clock.env()])
        .await;
    // The bound is the short wait (30 s) and the grace (30 s) from the
    // store, at 07:08:09. A run's wall time is no part of it.
    clock.at("07:09:08");
    tokio::time::sleep(PAST_A_SWEEP).await;
    let before = records(setup.path(), &run, EntryKind::RunFinished).await;
    clock.at("07:09:10");
    let ends = ended(setup.path(), &run, PAST_A_SWEEP * 2).await;
    stop(child, client).await;
    assert!(before.is_empty(), "ended before its bound: {before:?}");
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], "approval_denied", "{ends:?}");
}

/// Criterion 5, with no answer yet: the process that waits dies while the
/// plan is pending. On the next `serve`, `resume_run` with the run's id says
/// so. Once the plan is approved, it runs the script, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_pending_plan_whose_process_died_is_resumed_by_its_run_id() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"5m\"", "");
    let mut waiting = Waiting::start(&setup, &[]).await;
    waiting.child.start_kill().expect("kill serve");
    let _ = waiting.child.wait().await;
    let run = waiting.run.clone();
    until_let_go(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let resume = || tool_in_background(&client, "resume_run", json!({"run_id": run}));
    let pending = resume().await.expect("resume_run's task");
    assert_eq!(
        pending.error_code().as_deref(),
        Some("approval_pending"),
        "{}",
        text(&pending)
    );
    decide(&setup, "approve", &waiting.id);
    let resumed = resume().await.expect("resume_run's task");
    stop(child, client).await;
    assert!(!resumed.failed(), "{}", text(&resumed));
    ran_once(&setup, &run).await;
}

/// Condition 7 of the ruling 8133303012, the process's own part: the clock
/// jumps past the bound the wait stored, and no other `serve` runs. The
/// process still waits, so its own sweep leaves the run to the call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_wait_past_its_bound_is_not_its_own_sweeps() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"1h\"", "");
    let clock = Clock::new(&setup);
    let waiting = Waiting::start(&setup, &[clock.env()]).await;
    let run = waiting.run.clone();
    decide_at(&setup, &clock, "deny", &waiting.id);
    clock.at("07:28:09");
    tokio::time::sleep(PAST_A_SWEEP).await;
    let while_held = records(setup.path(), &run, EntryKind::RunFinished).await;
    let answer = waiting.answered().await;
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "ended while it waited: {while_held:?}: {}",
        text(&answer)
    );
    assert!(
        while_held.is_empty(),
        "ended while it waited: {while_held:?}"
    );
    let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    let approvals = records(setup.path(), &run, EntryKind::Approval).await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
}

/// Condition 7, the wait's part: its end is counted from when the run was
/// stored, as its bound is. What passes before the wait starts is not added
/// to it, so it never outlives the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_wait_is_counted_from_when_its_run_was_stored() {
    let setup = Setup::new(
        "channels = [\"terminal\"]\ntimeout = \"5m\"\nshort_wait = \"10s\"",
        "",
    );
    let Waiting {
        child,
        client,
        holds,
        call,
        ..
    } = Waiting::start(&setup, &[]).await;
    // Past its short wait, while it is held.
    tokio::time::sleep(Duration::from_secs(11)).await;
    holds.release();
    let released = Instant::now();
    let answer = call.await.expect("the call's task");
    let took = released.elapsed();
    stop(child, client).await;
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_pending"),
        "{}",
        text(&answer)
    );
    assert!(
        took < Duration::from_secs(6),
        "it waited {took:?} more, past its 10 s"
    );
}

/// Criterion 7: the race as it is met in use, with nothing held: denied on
/// the callback as soon as the request arrives. Run many times, it says how
/// often the sweep comes first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plan_denied_at_once_on_the_callback_is_approval_denied() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "5m");
    let (child, client) = setup.serve().await;
    let call = script_in_background(&client, SCRIPT);
    let delivered = receiver.delivery(1).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    let id = id_of(&request);
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    assert_eq!(status, 204, "{body}");
    let answer = call.await.expect("the call's task");
    stop(child, client).await;
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
}

// --- a retry that carries the answer -------------------------------------------------------

/// A 2026-07-28 client's script that waits for its plan on `serve` A, with
/// both channels, and what its retry sends.
async fn asked<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    response: Value,
) -> CallToolRequestParams {
    let execute =
        CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": SCRIPT})));
    let plan = input_required(once(client, execute.clone()).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    retry(execute, &state, response)
}

const WITH_MCP: &str = "channels = [\"mcp\", \"terminal\"]\ntimeout = \"5m\"";

/// [`WITH_MCP`]'s setup with `timeout` as the journal's write timeout.
fn with_write_timeout(timeout: Duration) -> Setup {
    let setup = Setup::new(WITH_MCP, "");
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("the config");
    let journal = format!("[journal]\nwrite_timeout = \"{}s\"\n", timeout.as_secs());
    let shorter = config.replace("[journal]\n", &journal);
    assert_ne!(shorter, config);
    std::fs::write(&path, shorter).expect("the config");
    setup
}

/// The script ran once, whoever ran it: one send, one approval record, one
/// end.
async fn ran_once(setup: &Setup, run: &str) {
    assert_eq!(setup.received("refund"), 1, "the script ran once");
    let approvals = records(setup.path(), run, EntryKind::Approval).await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    let ends = records(setup.path(), run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
}

/// Condition 3 of the ruling 8133303012: the wait on A has not yet seen the
/// answer a retry brought to B, so A still holds the run, and B's bounded
/// wait passes. The retry is answered `run_resuming`, runs nothing and has
/// used nothing up: sent again once A let the run go, it gets the result.
/// The first wait is `suspending_wait` long, and no longer (condition 2):
/// the journal's write timeout, as this row's config sets it, and 5 s.
/// Sent once more, it is `approval_decided`, since the run did go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_retry_that_finds_the_run_held_can_be_sent_again() {
    const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
    let wait = WRITE_TIMEOUT + Duration::from_secs(5);
    let setup = with_write_timeout(WRITE_TIMEOUT);
    let holds = Holds::new(&setup);
    let hook = holds.hook();
    let (child_a, client_a) = setup
        .serve_env(
            answering_client(),
            Revision::V2026_07_28,
            &[("CALLGATE_TEST_STORE", &hook)],
        )
        .await;
    let again = asked(&client_a, approve()).await;
    let run = setup.one_pending().await["run_id"]
        .as_str()
        .expect("a run id")
        .to_owned();
    let (child_b, client_b) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let sent = Instant::now();
    let first = complete(once(&client_b, again.clone()).await);
    let took = sent.elapsed();
    assert_eq!(code(&first).as_deref(), Some("run_resuming"), "{first:?}");
    // The edges `retry_past_wait.rs` has for the same wait.
    assert!(
        took + Duration::from_secs(2) >= wait && took < wait + Duration::from_secs(4),
        "it waited {took:?}, not {wait:?}"
    );
    assert_eq!(setup.received("refund"), 0, "it ran while A held the run");
    holds.release();
    let deadline = Instant::now() + Duration::from_secs(20);
    let ran = loop {
        let answer = complete(once(&client_b, again.clone()).await);
        if code(&answer).as_deref() != Some("run_resuming") {
            break answer;
        }
        assert!(Instant::now() < deadline, "A never let the run go");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    assert_ne!(ran.is_error, Some(true), "{ran:?}");
    let late = complete(once(&client_b, again).await);
    assert_eq!(code(&late).as_deref(), Some("approval_decided"), "{late:?}");
    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    ran_once(&setup, &run).await;
}

/// Where a retry with the plan's answer lands.
#[derive(Debug, Clone, Copy)]
enum Lands {
    /// On the `serve` whose call waits.
    Here,
    /// On another, while that one waits.
    Elsewhere,
    /// On another, once that one was killed.
    AfterAKill,
}

/// Conditions 1, 2, 4 and 5: the retry that carries the answer gets the
/// result, wherever it lands, and does not sit out its bound: the wait gives
/// the run back as soon as it reads the answer, a holder proven gone is not
/// waited for, and in one process the wait itself goes on with it.
#[rstest::rstest]
#[case::here(Lands::Here)]
#[case::elsewhere(Lands::Elsewhere)]
#[case::after_a_kill(Lands::AfterAKill)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_retry_gets_the_result_at_once(#[case] lands: Lands) {
    // `suspending_wait` is 35 s, the default: well past this.
    const AT_ONCE: Duration = Duration::from_secs(8);
    let setup = Setup::new(WITH_MCP, "");
    let (mut child_a, client_a) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let again = asked(&client_a, approve()).await;
    let run = setup.one_pending().await["run_id"]
        .as_str()
        .expect("a run id")
        .to_owned();
    if matches!(lands, Lands::AfterAKill) {
        child_a.start_kill().expect("kill serve");
        let _ = child_a.wait().await;
        until_let_go(setup.path(), &run).await;
    }
    let (child_b, client_b) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let to = if matches!(lands, Lands::Here) {
        &client_a
    } else {
        &client_b
    };
    let sent = Instant::now();
    let ran = complete(once(to, again).await);
    let took = sent.elapsed();
    assert_ne!(ran.is_error, Some(true), "{lands:?}: {ran:?}");
    assert!(took < AT_ONCE, "{lands:?}: it took {took:?}");
    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    ran_once(&setup, &run).await;
}

/// Two retries that carry the same answer, at once, to the `serve` whose
/// call waits (the architect's note in 8141920227): the script runs once. One
/// gets its result; the other gets it too, or is told that the run goes on or
/// went on in another call, and does not wait on past the first one's end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_two_retries_at_once_run_a_plans_script_once() {
    let setup = Setup::new(WITH_MCP, "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let again = asked(&client, approve()).await;
    let run = setup.one_pending().await["run_id"]
        .as_str()
        .expect("a run id")
        .to_owned();
    let ended = |params| async {
        let answer = complete(once(&client, params).await);
        (answer, Instant::now())
    };
    let ((one, one_at), (two, two_at)) = tokio::join!(ended(again.clone()), ended(again));
    // A read is every 100 ms; the wait's bound is 35 s.
    let apart = one_at.max(two_at) - one_at.min(two_at);
    assert!(apart < Duration::from_secs(3), "one waited on: {apart:?}");
    let answers = [one, two];
    let ran = answers.iter().filter(|a| a.is_error != Some(true)).count();
    assert!(ran >= 1, "neither got the result: {answers:?}");
    for answer in answers.iter().filter(|a| a.is_error == Some(true)) {
        let code = code(answer);
        assert!(
            matches!(code.as_deref(), Some("run_resuming" | "approval_decided")),
            "{answer:?}"
        );
    }
    stop(child, client).await;
    ran_once(&setup, &run).await;
}

/// Conditions 1 and 4: an answer from another channel is the waiting call's
/// own, which claims its run and goes on. A retry elsewhere that comes after
/// gets `approval_decided` and sends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_retry_after_the_terminals_answer_is_too_late() {
    let setup = Setup::new(WITH_MCP, "");
    let (child_a, client_a) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let again = asked(&client_a, approve()).await;
    let pending = setup.one_pending().await;
    let run = pending["run_id"].as_str().expect("a run id").to_owned();
    decide(&setup, "approve", &id_of(&pending));
    let ends = ended(setup.path(), &run, Duration::from_secs(30)).await;
    assert_eq!(ends[0]["state"], "done", "{ends:?}");
    let (child_b, client_b) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let late = complete(once(&client_b, again).await);
    assert_eq!(code(&late).as_deref(), Some("approval_decided"), "{late:?}");
    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    ran_once(&setup, &run).await;
}

/// Conditions 1, 2 and 4 for a decline (finding 3 of 8136214374): the retry
/// that carries it is told `approval_denied`, on the `serve` that waits and
/// on another. With the answer stored and the first wait's row given back,
/// a sweep may end the run before the retry claims it: held there past a
/// sweep's pass, the retry gives the same answer. The run is refused once,
/// ends once, and sends nothing.
#[rstest::rstest]
#[case::here(Lands::Here, false)]
#[case::elsewhere(Lands::Elsewhere, false)]
#[case::elsewhere_after_a_sweep(Lands::Elsewhere, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_declining_retry_is_approval_denied(
    #[case] lands: Lands,
    #[case] past_a_sweep: bool,
) {
    let setup = Setup::new(WITH_MCP, "");
    let holds = Holds::new(&setup);
    let hook = holds.at("claim");
    let (child_a, client_a) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let again = asked(&client_a, json!({"action": "decline"})).await;
    let run = setup.one_pending().await["run_id"]
        .as_str()
        .expect("a run id")
        .to_owned();
    let envs = [("CALLGATE_TEST_STORE", hook.as_str())];
    let envs = if past_a_sweep { &envs[..] } else { &[] };
    let (child_b, client_b) = setup
        .serve_env(answering_client(), Revision::V2026_07_28, envs)
        .await;
    let to = if matches!(lands, Lands::Here) {
        &client_a
    } else {
        &client_b
    };
    let release = async {
        if past_a_sweep {
            holds.held_at("claim", || false).await;
            tokio::time::sleep(PAST_A_SWEEP).await;
            // A sweep ended the run first, so this case is not `elsewhere`.
            let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
            assert_eq!(ends.len(), 1, "not ended by a sweep: {ends:?}");
            holds.release_at("claim");
        }
    };
    let (declined, ()) = tokio::join!(once(to, again), release);
    let declined = complete(declined);
    assert_eq!(
        code(&declined).as_deref(),
        Some("approval_denied"),
        "{lands:?}: {declined:?}"
    );
    let ends = ended(setup.path(), &run, Duration::from_secs(30)).await;
    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    assert_eq!(ends[0]["code"], "approval_denied", "{ends:?}");
    let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    let approvals = records(setup.path(), &run, EntryKind::Approval).await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["response"], "denied", "{approvals:?}");
    assert_eq!(setup.received("refund"), 0);
}

/// The third order of `a_plans_declining_retry_is_approval_denied`'s
/// `elsewhere` (the ruling 8145181558): the retry stores the decline on B,
/// A's wait gives the run back, and A's sweep claims it before B reads it.
/// A is held there, between its claim and its end, so B finds the run
/// claimed by another process with no answer. The run can only end refused.
/// B waits for that end and gives it, as soon as it is there; an end that
/// does not come is waited for `suspending_wait`, and the retry is then told
/// that the run is being resumed, which is true. B's own sweep ends nothing
/// (`sweep_held`), so the claimer is A.
#[rstest::rstest]
#[case::which_comes(true)]
#[case::which_does_not_come_in_time(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_declining_retry_waits_for_the_end_another_serve_began(#[case] it_comes: bool) {
    const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
    let wait = WRITE_TIMEOUT + Duration::from_secs(5);
    let setup = with_write_timeout(WRITE_TIMEOUT);
    let holds = Holds::new(&setup);
    let hook_a = holds.at("end_refused");
    let hook_b = holds.at("claim,sweep_held");
    let (child_a, client_a) = setup
        .serve_env(
            answering_client(),
            Revision::V2026_07_28,
            &[("CALLGATE_TEST_STORE", &hook_a)],
        )
        .await;
    let again = asked(&client_a, json!({"action": "decline"})).await;
    let run = setup.one_pending().await["run_id"]
        .as_str()
        .expect("a run id")
        .to_owned();
    let (child_b, client_b) = setup
        .serve_env(
            answering_client(),
            Revision::V2026_07_28,
            &[("CALLGATE_TEST_STORE", &hook_b)],
        )
        .await;
    let order = async {
        // B stored the decline, and has not read the run yet.
        holds.held_at("claim", || false).await;
        // A's sweep claimed the run, and has journaled nothing of its end.
        holds.held_at("end_refused", || false).await;
        holds.release_at("claim");
        let reads = Instant::now();
        if it_comes {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
            assert!(ends.is_empty(), "A was not held: {ends:?}");
            holds.release_at("end_refused");
        }
        reads
    };
    let (answer, reads) = tokio::join!(
        async { (once(&client_b, again).await, Instant::now()) },
        order
    );
    let (declined, at) = answer;
    let (declined, took) = (complete(declined), at - reads);
    // Before any assertion: a held A would not stop.
    holds.release_at("end_refused");
    let ends = ended(setup.path(), &run, Duration::from_secs(30)).await;
    stop(child_b, client_b).await;
    stop(child_a, client_a).await;
    if it_comes {
        assert_eq!(
            code(&declined).as_deref(),
            Some("approval_denied"),
            "after {took:?}: {declined:?}"
        );
        assert!(took < Duration::from_secs(5), "it waited on: {took:?}");
    } else {
        assert_eq!(
            code(&declined).as_deref(),
            Some("run_resuming"),
            "after {took:?}: {declined:?}"
        );
        // The edges `retry_past_wait.rs` has for the same wait.
        assert!(
            took + Duration::from_secs(2) >= wait && took < wait + Duration::from_secs(4),
            "it waited {took:?}, not {wait:?}"
        );
    }
    assert_eq!(ends[0]["code"], "approval_denied", "{ends:?}");
    let ends = records(setup.path(), &run, EntryKind::RunFinished).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    let approvals = records(setup.path(), &run, EntryKind::Approval).await;
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["response"], "denied", "{approvals:?}");
    assert_eq!(setup.received("refund"), 0);
}
