//! APP-005, #431: a 2026-07-28 client's `requestState` retry that comes as
//! the call that asked gives up its short wait.
//!
//! The call hands the client its `input_required` before it waits, so the
//! client can answer at once. A call whose short wait is over stores its
//! run and ends with `approval_pending`, but it is kept for the client's
//! retry while it ends. A retry that comes in that window found the call
//! still running, took its answer and was given the call's result:
//! `approval_pending`, for a request it had just answered, and it was not
//! asked about the run's next request. These tests place the retry there
//! with two `test-hooks` stages:
//!
//! - `wait_over`: the wait found its short wait over, before it gives up:
//!   an answer taken now reaches it, and the call goes on with it.
//! - `past_wait`: the wait has given up, before the call stores its run or
//!   answers: the retry goes on with the stored run, as a stored run's
//!   retry does once the call has ended.
//! - `answer_taken`: the MCP channel has taken a retry's answer and woken
//!   the wait registered for its request, before the retry goes on. A
//!   `wait_over` test releases its wait only once the retry holds here,
//!   so the wait finds the answer taken in this process and reads its
//!   request again (item 6 of the review of #431's fix, 7991328303), and
//!   cannot pass through the fallback, the stored run's retry.
//!
//! Each for a plan's wait, a single call's and a batch's.
//!
//! The windows are met with a live short wait, [`LIVE_WAIT`] (#405): with
//! one of 0 s, the call hands the client its `input_required` only once it
//! has ended and its run's row is free, so no retry can come while the
//! call is held in a window. With a live one, the client is handed its
//! request at once, and the windows open when the short wait ends.
//!
//! #429 (criterion 4, and the architect's ruling there): the retry's wait
//! for the call it took the answer of is bounded by `suspending_wait`,
//! `[journal] write_timeout` + 5 s; past it, `run_resuming`. Its stage is
//! `past_wait`.
//!
//! The review of #469 (8031831718): past the request's expiry the retry
//! is bounded too and never answers with the call's own result (item 1,
//! on the test clock); the bound runs from the call's mark (item 2); and
//! the next retry, `resume_run`, a direct call, a deny, a request found
//! decided, retries at once and a dropped retry, each on the bounded path.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResponse, ClientConfig};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::json;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::approval_flows::Setup as Keys;
use crate::approval_mcp::{approve, code, input_required, once, retry, texts, the_request};

const LIMIT: Duration = Duration::from_secs(60);

/// The short wait of the tests that meet a call in a window: live, so the
/// client is handed its request at once (#405; the architect's answer on
/// #405, 8076976674). 2 s by the rule of #488: what a test needs before
/// the short wait ends, the client's retry of a later request, comes
/// within 1 s under a batch's load, and what it needs after it is held at a
/// stage, not timed.
const LIVE_WAIT: &str = "2s";

/// A refund under the plan preview (APP-001) that asks again when it runs:
/// in a loop of one, the approved plan does not bind it.
const PLANNED: &str = "for _ in range(1):\n    print(svc.refund(n=1))\n";

/// A refund through an alias, an unresolved reference to the plan preview:
/// no plan is asked, and the call asks when it runs.
const ONE_CALL: &str = "refund = svc.refund\nprint(refund(n=1))\n";

/// Two refunds through an alias in one gather: a batch that asks once for
/// each call (K4 of the review of #285), and no plan.
const BATCH: &str = "import asyncio\n\
                     refund = svc.refund\n\
                     print(await asyncio.gather(refund(n=1), refund(n=2)))\n";

/// `refund` asked about, `ping` allowed.
const POLICY: &str = r#"
[[rule]]
id      = "reads"
tools   = ["svc.ping"]
verdict = "allow"

[[rule]]
id      = "refunds"
tools   = ["svc.refund"]
verdict = "ask"
"#;

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}})
    };
    Scenario::from_json(
        &json!({"name": "svc", "tools": [tool("ping"), tool("refund")],
                "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"}}})
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, asking through the MCP channel alone (APP-005)
    /// with `short_wait`, so its runs are stored when they wait past it.
    fn new(short_wait: &str) -> Setup {
        Setup::with(&format!("short_wait = {short_wait:?}\n"), "[\"mcp\"]")
    }

    /// `svc` as [`Setup::new`] has it, with `short_wait` (a line, or none
    /// for the default) and the approval `channels` given.
    fn with(short_wait: &str, channels: &str) -> Setup {
        Setup::exposed("code", short_wait, channels)
    }

    /// [`Setup::with`], with `journal` (lines) in `[journal]`.
    fn with_journal(short_wait: &str, channels: &str, journal: &str) -> Setup {
        Setup::exposed_with("code", short_wait, channels, journal)
    }

    /// `svc` on passthrough, asking through the MCP channel alone with
    /// `short_wait`, so a direct call's run is stored when it waits past
    /// it (the passthrough twin, the architect on #396, 8003341331).
    fn passthrough(short_wait: &str) -> Setup {
        Setup::exposed(
            "passthrough",
            &format!("short_wait = {short_wait:?}\n"),
            "[\"mcp\"]",
        )
    }

    /// `svc` exposed as `mode`, with `short_wait` (a line, or none for the
    /// default) and the approval `channels` given.
    fn exposed(mode: &str, short_wait: &str, channels: &str) -> Setup {
        Setup::exposed_with(mode, short_wait, channels, "")
    }

    /// [`Setup::exposed`], with `journal` (lines) in `[journal]`.
    fn exposed_with(mode: &str, short_wait: &str, channels: &str, journal: &str) -> Setup {
        Setup::exposed_timed(mode, short_wait, channels, journal, "60s")
    }

    /// [`Setup::exposed_with`], each request expiring `timeout` after it
    /// is asked (`[approvals] timeout`).
    fn exposed_timed(
        mode: &str,
        short_wait: &str,
        channels: &str,
        journal: &str,
        timeout: &str,
    ) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let scenario = svc();
        let mock = StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\n{journal}store = {store:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = {channels}\n\
             timeout = {timeout:?}\n{short_wait}\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}",
            store = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = mock.program().display().to_string(),
            args = mock.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        let pinned = scenario.server().expect("svc").listed_tools();
        std::fs::write(
            dir.path().join(callgate_testkit::home::LOCK_FILE),
            callgate_testkit::home::lock_text(&[("svc".to_owned(), pinned)]),
        )
        .expect("write the lock");
        std::fs::create_dir(dir.path().join("hold")).expect("the hold's dir");
        Setup { dir, svc: mock }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Where the stages hold.
    fn hold(&self) -> PathBuf {
        self.path().join("hold")
    }

    /// `callgate serve --stdio` holding at `stage`, for a 2026-07-28 client
    /// that answers `input_required`.
    async fn serve(&self, stage: &str) -> (Child, RunningService<RoleClient, ClientConfig>) {
        let hook = format!("hold:{stage}:{}", self.hold().display());
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .env("CALLGATE_TEST_STORE", hook)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env() {
            command.env(key, value);
        }
        // A test that wrote the test clock's file ([`Setup::clock`]) runs
        // `serve` on it.
        if self.clock_file().exists() {
            command.env("CALLGATE_TEST_CLOCK", self.clock_file());
        }
        let mut child = command.spawn().expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                crate::approval_mcp::answering_client(),
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// The test clock's file.
    fn clock_file(&self) -> PathBuf {
        self.path().join("clock")
    }

    /// Writes the test clock's file at [`set_clock`]'s start, so `serve`
    /// started after it reads "now" from it; the file's path.
    fn clock(&self) -> PathBuf {
        let file = self.clock_file();
        set_clock(&file, 0);
        file
    }

    /// Waits until `stage` holds.
    async fn held(&self, stage: &str, what: &str) {
        self.held_within(stage, what, Duration::from_secs(20)).await;
    }

    /// Waits until `stage` holds, `within` at most.
    async fn held_within(&self, stage: &str, what: &str, within: Duration) {
        let held = self.hold().join(format!("{stage}-held"));
        let deadline = std::time::Instant::now() + within;
        while !held.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} was not reached in {within:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Lets `stage` go on; it holds no more.
    fn release(&self, stage: &str) {
        std::fs::write(self.hold().join(format!("{stage}-release")), b"").expect("release");
    }

    /// Waits up to 20 s until `n` requests are decided in the store: a
    /// retry's answer is taken.
    async fn decided(&self, n: i64, what: &str) {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(self.path().join("journal.db"))
                    .read_only(true),
            )
            .await
            .expect("open the store read-only");
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM approvals WHERE state <> 'pending'")
                    .fetch_one(&pool)
                    .await
                    .expect("read the requests");
            if count >= n {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: {count} requests decided, not {n}, in 20 s"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        pool.close().await;
    }

    /// The `tools/call` requests the mock got for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// `callgate <args>` on this setup (the terminal channel's commands).
    fn callgate(&self, args: &[&str]) -> crate::support::Run {
        crate::support::callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    /// The store, read-only.
    async fn store(&self) -> sqlx::SqlitePool {
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(self.path().join("journal.db"))
                    .read_only(true),
            )
            .await
            .expect("open the store read-only")
    }

    /// `SELECT` `query`'s one number.
    async fn number(&self, query: &'static str) -> i64 {
        let pool = self.store().await;
        let n: i64 = sqlx::query_scalar(query)
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|e| panic!("{query}: {e}"));
        pool.close().await;
        n
    }

    /// The requests still pending.
    async fn pending(&self) -> i64 {
        self.number("SELECT COUNT(*) FROM approvals WHERE state = 'pending'")
            .await
    }

    /// The denials counted, in every conversation (APP-008).
    async fn denials(&self) -> i64 {
        self.number("SELECT COALESCE(SUM(denials), 0) FROM conversations")
            .await
    }

    /// The stored runs' rows.
    async fn stored(&self) -> i64 {
        self.number("SELECT COUNT(*) FROM suspended").await
    }

    /// Waits until no stored row is left without an answer, `within` at
    /// most: a run that ended leaves none that a claim or a sweep could
    /// take. Its row may stay with its final answer, for every later
    /// `resume_run` (data.md, "The answer"), or be gone.
    async fn none_open_within(&self, within: Duration, what: &str) {
        let deadline = std::time::Instant::now() + within;
        loop {
            let open = self
                .number("SELECT COUNT(*) FROM suspended WHERE answer IS NULL")
                .await;
            if open == 0 {
                return;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: {open} stored row(s) with no answer still kept {within:?} after the run \
                 ended"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Every journal entry, run by run.
    async fn journal(&self) -> Vec<callgate_journal::Entry> {
        use callgate_journal::Store as _;
        let path = self.path().join("journal.db");
        let pool = self.store().await;
        let ids: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries ORDER BY run_id")
                .fetch_all(&pool)
                .await
                .expect("the run ids");
        pool.close().await;
        let store = callgate_journal::SqliteStore::open(&path)
            .await
            .expect("the journal store");
        let mut entries = Vec::new();
        for id in ids {
            entries.extend(store.entries(&id).await.expect("a run's entries"));
        }
        entries
    }

    /// The one script run's journal once its `run_finished` is in (20 s).
    async fn finished_run(&self, what: &str) -> Vec<callgate_journal::Entry> {
        use callgate_journal::EntryKind;
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let entries = self.journal().await;
            let runs: Vec<String> = entries
                .iter()
                .filter(|e| e.kind == EntryKind::RunStarted && e.data["mode"] == "code")
                .map(|e| e.run_id.clone())
                .collect();
            assert!(
                runs.len() <= 1,
                "{what}: more than one script run: {runs:?}"
            );
            if let Some(run) = runs.first() {
                let run: Vec<_> = entries.into_iter().filter(|e| &e.run_id == run).collect();
                if run.iter().any(|e| e.kind == EntryKind::RunFinished) {
                    return run;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: the script run did not finish in 20 s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Item 5 of the review of #431's fix (7991328303): each refund went
    /// out once. The mock got `refunds` refund calls; the journal has
    /// `refunds` call records for `svc.refund`, and one `approval` record
    /// for each of the `decided` requests, none twice. The run, finished,
    /// leaves no stored row without an answer.
    async fn exactly_once(&self, refunds: usize, decided: usize, what: &str) {
        use callgate_journal::EntryKind;
        assert_eq!(
            self.received("refund"),
            refunds,
            "{what}: refunds the mock got"
        );
        let entries = self.journal().await;
        let calls = entries
            .iter()
            .filter(|e| {
                e.kind == EntryKind::Call
                    && e.data["tool"]
                        .as_str()
                        .is_some_and(|t| t.ends_with("refund"))
            })
            .count();
        assert_eq!(calls, refunds, "{what}: refund call records");
        let mut approvals: Vec<String> = entries
            .iter()
            .filter(|e| e.kind == EntryKind::Approval)
            .map(|e| e.data["approval_id"].as_str().unwrap_or("").to_owned())
            .collect();
        let records = approvals.len();
        approvals.sort();
        approvals.dedup();
        assert_eq!(
            (records, approvals.len()),
            (decided, decided),
            "{what}: approval records, and the requests they are of"
        );
        self.none_open_within(Duration::from_secs(5), what).await;
    }

    /// The `run_state` records of the one script run with `state`.
    async fn run_states(&self, state: &str) -> usize {
        self.finished_run(state)
            .await
            .iter()
            .filter(|e| e.kind == callgate_journal::EntryKind::RunState && e.data["state"] == state)
            .count()
    }
}

/// `execute_code` with `code`, as a 2026-07-28 client sends it.
fn execute(code: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("execute_code")
        .with_arguments(crate::approval_mcp::object(json!({"code": code})))
}

/// `params` from `client`, on a task of its own.
fn sent(
    client: &RunningService<RoleClient, ClientConfig>,
    params: CallToolRequestParams,
) -> JoinHandle<CallToolResponse> {
    let peer = client.peer().clone();
    tokio::spawn(async move {
        tokio::time::timeout(LIMIT, peer.call_tool_once(params))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    })
}

/// The `input_required` of a call's request, not a plan's, that `what`
/// answered: its `requestState`. A complete answer in its place fails the
/// test with that answer, `approval_pending` before #431's fix.
fn asked_the_call(answer: CallToolResponse, what: &str) -> String {
    let asked = match answer {
        CallToolResponse::InputRequired(asked) => asked,
        CallToolResponse::Complete(result) => panic!(
            "{what} was answered {:?}, not asked about the run's call: {}",
            code(&result),
            texts(&result)
        ),
        other => panic!("{what}: not input_required: {other:?}"),
    };
    let (message, state) = the_request(&asked);
    assert!(!message.contains("Plan approval needed"), "{message}");
    assert!(message.contains("svc.refund"), "{message}");
    state
}

/// The complete answer `what` got: the run's output, with no error.
fn finished(answer: CallToolResponse, what: &str) -> String {
    let result = match answer {
        CallToolResponse::Complete(result) => result,
        other => panic!("{what}: not a complete result: {other:?}"),
    };
    assert_eq!(code(&result), None, "{what}: {}", texts(&result));
    texts(&result)
}

async fn stop(mut child: Child, client: RunningService<RoleClient, ClientConfig>) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

// --- a plan's wait ------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_plan_approved_once_its_wait_gave_up_goes_on_and_asks_the_call() {
    // The plan's input request is handed to the first call, which answers
    // `input_required` at once; its wait gives up past its live short wait
    // and holds there (`past_wait`), the run stored, the call not yet
    // ended. The client's approving retry comes now: it is asked about the
    // run's call, the refund, once the plan's call has ended.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("past_wait").await;
    let plan = input_required(once(&client, execute(PLANNED)).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    setup.held("past_wait", "the plan's wait, given up").await;
    let approving = sent(&client, retry(execute(PLANNED), &state, approve()));
    setup.decided(1, "the plan's approval").await;
    setup.release("past_wait");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the plan's retry that came as its call ended",
    );
    let done = finished(
        once(&client, retry(execute(PLANNED), &state, approve())).await,
        "the call's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            2,
            "app_005_a_plan_approved_once_its_wait_gave_up_goes_on_and_asks_the_call",
        )
        .await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_plan_approved_as_its_wait_found_it_over_is_taken_by_that_wait() {
    // The same, one step earlier: the plan's wait has found its short wait
    // over and holds before it gives up (`wait_over`), still waiting. The
    // approving retry's answer is taken, and the retry holds
    // (`answer_taken`), before the wait is let go: the answer reaches that
    // wait, and the call goes on with it. The retry is asked about the
    // run's call. (Were the wait to give up, the stored plan's retry would
    // reach the same answers and the same journal: for a plan, the tester
    // found no difference to assert, 7991328303 item 6.)
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("wait_over,answer_taken").await;
    let plan = input_required(once(&client, execute(PLANNED)).await);
    let (_, state) = the_request(&plan);
    setup
        .held("wait_over", "the plan's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(PLANNED), &state, approve()));
    setup.held("answer_taken", "the plan's approval").await;
    setup.release("wait_over");
    setup.release("answer_taken");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the plan's retry that came as its wait gave up",
    );
    let done = finished(
        once(&client, retry(execute(PLANNED), &state, approve())).await,
        "the call's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            2,
            "app_005_a_plan_approved_as_its_wait_found_it_over_is_taken_by_that_wait",
        )
        .await;
    stop(child, client).await;
}

// --- a single call's wait (criterion 2) ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_approved_once_its_wait_gave_up_resumes_its_run() {
    // A script with no plan: its refund asks when it runs. The call's wait
    // gives up past its live short wait and holds (`past_wait`), the client
    // already asked. Its approving retry gets the run's result, the refund
    // made once, never `approval_pending`.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("past_wait").await;
    let asked = once(&client, execute(ONE_CALL)).await;
    let state = asked_the_call(asked, "the script's first call");
    setup.held("past_wait", "the call's wait, given up").await;
    let approving = sent(&client, retry(execute(ONE_CALL), &state, approve()));
    setup.decided(1, "the call's approval").await;
    setup.release("past_wait");
    let done = finished(
        approving.await.expect("task"),
        "the call's retry that came as the call ended",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            1,
            "app_005_a_call_approved_once_its_wait_gave_up_resumes_its_run",
        )
        .await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_approved_as_its_wait_found_it_over_is_taken_by_that_wait() {
    // The call's wait holds with its short wait over (`wait_over`); the
    // approving retry's answer is taken and the retry holds
    // (`answer_taken`) before the wait is let go. The wait reads its
    // request again and the call goes on with its run: the run is never
    // stored and resumed, so it has no `suspended` record. Without that
    // read, the call stores its run and the retry resumes it, with the
    // same output.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("wait_over,answer_taken").await;
    let asked = once(&client, execute(ONE_CALL)).await;
    let state = asked_the_call(asked, "the script's first call");
    setup
        .held("wait_over", "the call's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(ONE_CALL), &state, approve()));
    setup.held("answer_taken", "the call's approval").await;
    setup.release("wait_over");
    setup.release("answer_taken");
    let done = finished(
        approving.await.expect("task"),
        "the call's retry that came as its wait gave up",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            1,
            "app_005_a_call_approved_as_its_wait_found_it_over_is_taken_by_that_wait",
        )
        .await;
    assert_eq!(
        setup.run_states("suspended").await,
        0,
        "the call stored its run, and the retry resumed it, rather than the call going on with \
         the answer taken as its wait found its short wait over"
    );
    stop(child, client).await;
}

// --- a wait that reads a retry's stored answer before its mark (#851) ----------------------

/// #851's order, forced: the approving retry's answer is stored and the
/// retry holds before it marks it as taken here (`answer_stored`); the
/// wait reads its request, gives up its registration and holds
/// (`wait_closed`); then the retry marks, and then the wait goes on. A
/// wait that does not give up its registration while a store is in
/// flight here (as a fix may have it) is given 2 s, then the mark comes
/// anyway.
async fn read_before_the_mark(setup: &Setup, what: &str) {
    setup
        .held("answer_stored", &format!("{what}: the answer, stored"))
        .await;
    let closed = setup.hold().join("wait_closed-held");
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !closed.exists() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    setup.release("answer_stored");
    setup
        .held("wait_closed", &format!("{what}: the wait, closed"))
        .await;
    setup.release("wait_closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_851_a_stored_plan_whose_wait_reads_a_stored_answer_before_its_mark_runs_once() {
    // #851, row b: a plan whose run is stored (a live short wait), approved
    // by a retry in this process in #851's order: the answer stored, the
    // plan's wait reads the request and gives up its registration, then
    // the mark. The wait finds no mark, so it ends as claimed elsewhere and
    // notes its run stored; the retry then goes on as a stored run's retry
    // does. The right end, as when the answer reaches the wait: the script
    // runs under the plan once, the retry is asked about the run's call,
    // and that call's retry gets the run's output; one refund, and one
    // record of each decided request.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("answer_stored,wait_closed").await;
    let plan = input_required(once(&client, execute(PLANNED)).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    let approving = sent(&client, retry(execute(PLANNED), &state, approve()));
    read_before_the_mark(&setup, "the plan's approval").await;
    let state = asked_the_call(
        approving.await.expect("task"),
        "the plan's retry whose answer the wait read before its mark",
    );
    let done = finished(
        once(&client, retry(execute(PLANNED), &state, approve())).await,
        "the call's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            2,
            "app_005_851_a_stored_plan_whose_wait_reads_a_stored_answer_before_its_mark_runs_once",
        )
        .await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_851_a_direct_calls_wait_that_reads_a_stored_answer_before_its_mark_goes_on_once() {
    // #851, row c: a direct call (`call_tool`) asks, and a retry in this
    // process approves it in #851's order: the answer stored, the call's
    // wait reads the request and gives up its registration, then the mark.
    // A direct call's wait acts on a decided request without asking
    // whether it was answered here, so the call goes on with the answer:
    // the retry gets its result, the refund made once, and one record of
    // the decided request.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("answer_stored,wait_closed").await;
    let state = asked_the_call(once(&client, call_tool_refund()).await, "the direct call");
    let approving = sent(&client, retry(call_tool_refund(), &state, approve()));
    read_before_the_mark(&setup, "the direct call's approval").await;
    let done = finished(
        approving.await.expect("task"),
        "the direct call's retry whose answer the wait read before its mark",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            1,
            1,
            "app_005_851_a_direct_calls_wait_that_reads_a_stored_answer_before_its_mark_goes_on_once",
        )
        .await;
    stop(child, client).await;
}

// --- a batch's waits (criterion 2) ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_batch_answered_once_its_wait_gave_up_asks_its_next_request() {
    // A gather of two refunds asks once for each (K4 of the review of
    // #285); the client is handed the first. Its wait gives up past the
    // live short wait and holds (`past_wait`); the second's wait, once it
    // is released, gives up at once, and the batch is stored waiting on
    // both. The retry that approved the first meanwhile is asked the
    // second, as a stored batch's retry is; approving that one runs the
    // batch.
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("past_wait").await;
    let asked = once(&client, execute(BATCH)).await;
    let state = asked_the_call(asked, "the batch's first call");
    setup
        .held("past_wait", "the first request's wait, given up")
        .await;
    let approving = sent(&client, retry(execute(BATCH), &state, approve()));
    setup.decided(1, "the first request's approval").await;
    setup.release("past_wait");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the first request's retry that came as the batch ended",
    );
    let done = finished(
        once(&client, retry(execute(BATCH), &state, approve())).await,
        "the second request's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            2,
            2,
            "app_005_a_batch_answered_once_its_wait_gave_up_asks_its_next_request",
        )
        .await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_batch_answered_as_its_wait_found_it_over_is_taken_by_that_wait() {
    // The batch's first wait holds with its short wait over (`wait_over`);
    // the first request's approval is taken, and the retry holds
    // (`answer_taken`), before the wait is let go. The approval reaches it,
    // and the batch goes on: the second request is handed to the retry.
    // (As for a plan, a wait that gave up instead reaches the same answers
    // and journal through the stored batch's retry.)
    let setup = Setup::new(LIVE_WAIT);
    let (child, client) = setup.serve("wait_over,answer_taken").await;
    let asked = once(&client, execute(BATCH)).await;
    let state = asked_the_call(asked, "the batch's first call");
    setup
        .held("wait_over", "the first request's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(BATCH), &state, approve()));
    setup
        .held("answer_taken", "the first request's approval")
        .await;
    setup.release("wait_over");
    setup.release("answer_taken");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the first request's retry that came as its wait gave up",
    );
    let done = finished(
        once(&client, retry(execute(BATCH), &state, approve())).await,
        "the second request's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    setup
        .exactly_once(
            2,
            2,
            "app_005_a_batch_answered_as_its_wait_found_it_over_is_taken_by_that_wait",
        )
        .await;
    stop(child, client).await;
}

// --- the review of #431's fix (7991328303): the tester's list ----------------------------
//
// Each window a retry can meet its call in: `sent_out` (the request is out,
// its wait has not read it), `wait_over` (the wait found its short wait
// over, before it gives up) and `past_wait` (the wait gave up, before the
// call stores its run or answers); each for a plan's wait, a single
// call's and a batch's.

/// What a script asks first, and what it does once every request is
/// approved.
#[derive(Clone, Copy, Debug)]
enum Asks {
    Plan,
    Call,
    Batch,
}

impl Asks {
    fn code(self) -> &'static str {
        match self {
            Asks::Plan => PLANNED,
            Asks::Call => ONE_CALL,
            Asks::Batch => BATCH,
        }
    }

    /// The refunds the script makes once every request is approved.
    fn refunds(self) -> usize {
        match self {
            Asks::Batch => 2,
            _ => 1,
        }
    }

    /// The requests a run of it decides once every one is approved.
    fn requests(self) -> usize {
        match self {
            Asks::Call => 1,
            Asks::Plan | Asks::Batch => 2,
        }
    }

    /// The requests pending while its first waits.
    fn pending_first(self) -> i64 {
        match self {
            Asks::Batch => 2,
            _ => 1,
        }
    }
}

/// The approval answer `verdict` (`approve`, `deny`, `decline`, `cancel`)
/// as a 2026-07-28 client sends it.
fn response(verdict: &str) -> serde_json::Value {
    match verdict {
        "approve" => approve(),
        "deny" => json!({"action": "accept", "content": {"answer": "deny"}}),
        "decline" | "cancel" => json!({"action": verdict}),
        other => panic!("no such answer: {other}"),
    }
}

/// `asks`'s script on a `serve` that holds at `window`, once its first
/// request was handed to the client and its wait holds there: the
/// `requestState` and the request's message.
async fn at_window(
    setup: &Setup,
    window: &str,
    asks: Asks,
) -> (
    Child,
    RunningService<RoleClient, ClientConfig>,
    String,
    String,
) {
    let (child, client) = setup.serve(window).await;
    let first = input_required(once(&client, execute(asks.code())).await);
    let (message, state) = the_request(&first);
    match asks {
        Asks::Plan => assert!(message.contains("Plan approval needed"), "{message}"),
        Asks::Call | Asks::Batch => assert!(message.contains("svc.refund"), "{message}"),
    }
    setup
        .held(window, &format!("{asks:?}'s first wait at {window}"))
        .await;
    (child, client, state, message)
}

/// Answers every further request `answer` asks with `approve`, until the
/// run's complete answer, which must be its output with the refunds.
async fn approved_to_the_end(
    client: &RunningService<RoleClient, ClientConfig>,
    asks: Asks,
    mut answer: CallToolResponse,
    what: &str,
) {
    for _ in 0..4 {
        match answer {
            CallToolResponse::InputRequired(asked) => {
                let (message, state) = the_request(&asked);
                assert!(message.contains("svc.refund"), "{what}: {message}");
                // `run_resuming` is right while a call let go is still ending.
                let again = || retry(execute(asks.code()), &state, approve());
                answer = settled(client, again, what).await;
            }
            other => {
                let done = finished(other, what);
                assert!(done.contains("refunded"), "{what}: {done}");
                return;
            }
        }
    }
    panic!("{what}: still asked after four approvals");
}

/// The complete answer `answer` is, with its code.
fn complete_with(answer: CallToolResponse, want: &str, what: &str) -> String {
    let result = match answer {
        CallToolResponse::Complete(result) => result,
        other => panic!("{what}: not a complete answer: {other:?}"),
    };
    assert_eq!(
        code(&result).as_deref(),
        Some(want),
        "{what}: {}",
        texts(&result)
    );
    texts(&result)
}

/// The refusal a run's end gives: `approval_denied` from a stored run's
/// end, or, from a call that went on live with the refusal, the script's
/// failure at the refused call (`PermissionError: approval_denied`, as a
/// live wait gives). Its code.
fn refusal(answer: CallToolResponse, what: &str) -> String {
    let result = match answer {
        CallToolResponse::Complete(result) => result,
        other => panic!("{what}: not a complete answer: {other:?}"),
    };
    let (code, text) = (code(&result), texts(&result));
    match code.as_deref() {
        Some("approval_denied") => {}
        Some("script_error") if text.contains("PermissionError: approval_denied") => {}
        _ => panic!("{what}: not the run's refusal: {code:?}: {text}"),
    }
    code.expect("a code")
}

/// Answers every request `answer` asks with `verdict`, a refusal, until
/// the run's complete answer, which must be its refusal: the refusals
/// sent, the first included, and the end's code.
async fn refused_to_the_end(
    client: &RunningService<RoleClient, ClientConfig>,
    asks: Asks,
    verdict: &str,
    mut answer: CallToolResponse,
    what: &str,
) -> (i64, String) {
    let mut sent = 1;
    for _ in 0..4 {
        match answer {
            CallToolResponse::InputRequired(asked) => {
                let (message, state) = the_request(&asked);
                assert!(message.contains("svc.refund"), "{what}: {message}");
                answer = once(
                    client,
                    retry(execute(asks.code()), &state, response(verdict)),
                )
                .await;
                sent += 1;
            }
            other => return (sent, refusal(other, what)),
        }
    }
    panic!("{what}: still asked after four refusals");
}

/// That the run ended once with `code`, unreplayed: one `run_finished`,
/// the last record, with that code; no `replayed` record, no refund sent,
/// no row left that a claim or a sweep could take, and `refusals` denials
/// counted.
async fn refused_once(setup: &Setup, code: &str, refusals: i64, what: &str) {
    use callgate_journal::EntryKind;
    let run = setup.finished_run(what).await;
    let finished: Vec<_> = run
        .iter()
        .filter(|e| e.kind == EntryKind::RunFinished)
        .collect();
    assert_eq!(finished.len(), 1, "{what}: {finished:#?}");
    let ended = &finished[0].data;
    if code == "approval_denied" {
        assert_eq!(ended["code"], code, "{what}: {ended}");
    } else {
        // The script failed at the refused call.
        assert_eq!(
            (ended["state"].as_str(), ended["failure"].as_str()),
            (Some("failed"), Some("runtime")),
            "{what}: {ended}"
        );
    }
    let last = run.last().expect("records");
    assert_eq!(
        last.kind,
        EntryKind::RunFinished,
        "{what}: a record after run_finished: {:?} {}",
        last.kind,
        last.data
    );
    assert!(
        !run.iter().any(|e| e.kind == EntryKind::Replayed),
        "{what}: the run was replayed"
    );
    assert_eq!(setup.received("refund"), 0, "{what}: a refund was sent");
    setup.none_open_within(Duration::from_secs(5), what).await;
    assert_eq!(setup.denials().await, refusals, "{what}: denials counted");
}

/// The request a `requestState` is for, from its claims (base64url, then
/// a dot and their token).
fn request_of(state: &str) -> String {
    use base64::Engine as _;
    let claims = state.split('.').next().expect("claims");
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(claims)
        .expect("base64url claims");
    let claims = String::from_utf8(claims).expect("UTF-8 claims");
    let start = claims
        .find("apr_")
        .unwrap_or_else(|| panic!("no request in the claims: {claims}"));
    claims[start..]
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect()
}

/// Item 1: a `deny` or a `decline` in each window, for a plan, a call and
/// a batch. The retry gets the run's refusal (a batch asks its other
/// request first, refused the same way); the run ends once, unreplayed,
/// no row kept for anyone else, and each refusal counted once.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_refusal_in_the_window_ends_the_run_once_unreplayed(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
    #[values("deny", "decline")] verdict: &str,
) {
    let what = format!("{verdict} at {window}, {asks:?}");
    let setup = Setup::new(LIVE_WAIT);
    let (child, client, state, _) = at_window(&setup, window, asks).await;
    let refusing = sent(
        &client,
        retry(execute(asks.code()), &state, response(verdict)),
    );
    setup.decided(1, &what).await;
    setup.release(window);
    let (refusals, code) =
        refused_to_the_end(&client, asks, verdict, refusing.await.expect("task"), &what).await;
    refused_once(&setup, &code, refusals, &what).await;
    stop(child, client).await;
}

/// Item 2: another channel (the terminal) decides the first request in the
/// window, then the client's retry comes (`Took::Decided`), with the same
/// verdict or the opposite. The store's verdict stands: approved, every
/// refund goes out once and the client gets the run's output; denied, none
/// does and the client gets the run's refusal.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_another_channels_verdict_in_the_window_stands_over_the_retrys(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
    #[values(
        ("approve", "approve"),
        ("approve", "deny"),
        ("deny", "deny"),
        ("deny", "approve")
    )]
    verdicts: (&str, &str),
) {
    let (terminal, client_verdict) = verdicts;
    let what = format!("terminal {terminal}, retry {client_verdict}, at {window}, {asks:?}");
    let setup = Setup::with(
        &format!("short_wait = {LIVE_WAIT:?}\n"),
        "[\"mcp\", \"terminal\"]",
    );
    let (child, client, state, _) = at_window(&setup, window, asks).await;
    let id = request_of(&state);
    let decided = setup.callgate(&["approvals", terminal, &id]);
    assert_eq!(decided.code, Some(0), "{what}: {}", decided.stderr);
    let retrying = sent(
        &client,
        retry(execute(asks.code()), &state, response(client_verdict)),
    );
    setup.release(window);
    let answer = retrying.await.expect("task");
    if terminal == "approve" {
        approved_to_the_end(&client, asks, answer, &what).await;
        setup
            .exactly_once(asks.refunds(), asks.requests(), &what)
            .await;
    } else {
        // A batch's other request is the client's to answer: it is refused
        // too, so only refusals are counted.
        let (refusals, code) = refused_to_the_end(&client, asks, "deny", answer, &what).await;
        refused_once(&setup, &code, refusals, &what).await;
    }
    stop(child, client).await;
}

/// One retry's answer, for a failure's text.
fn shown(answer: &CallToolResponse) -> String {
    match answer {
        CallToolResponse::Complete(result) => {
            format!("complete {:?}: {}", code(result), texts(result))
        }
        CallToolResponse::InputRequired(asked) => {
            format!("asked: {}", the_request(asked).0)
        }
        other => format!("{other:?}"),
    }
}

/// Item 3: the same `requestState` and answer twice while the call is
/// held in a window (`sent_out`, `wait_over`, or its teardown,
/// `past_wait`), and a third time once the run has finished. One of the
/// two in the window carries the run, and nothing replays. The other is
/// told the run still runs (`run_resuming`), or how the request was
/// decided (`approval_decided`): the architect's ruling on #291 of
/// 2026-12-23 accepts both. A batch's may instead be asked its other
/// request, which is no replay. The third is `approval_decided`. Each
/// refund goes out once.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_same_state_again_in_the_window_and_after_replays_nothing(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    let what = format!("the same state again at {window}, {asks:?}");
    let setup = Setup::new(LIVE_WAIT);
    let (child, client, state, _) = at_window(&setup, window, asks).await;
    let first = sent(&client, retry(execute(asks.code()), &state, approve()));
    setup.decided(1, &what).await;
    let again = sent(&client, retry(execute(asks.code()), &state, approve()));
    // The repeat is given time to reach `serve` while the call is held.
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release(window);
    let answers = [first.await.expect("task"), again.await.expect("task")];
    let seen = format!(
        "{what}: the first retry: {}; the repeat: {}",
        shown(&answers[0]),
        shown(&answers[1])
    );
    // What a repeat that does not carry the run may be told.
    let decided = |answer: &CallToolResponse| {
        matches!(answer, CallToolResponse::Complete(result)
                 if matches!(code(result).as_deref(),
                             Some("approval_decided" | "run_resuming")))
    };
    let asked = |answer: &CallToolResponse| matches!(answer, CallToolResponse::InputRequired(_));
    let carrier = match (decided(&answers[0]), decided(&answers[1])) {
        (false, true) => 0,
        (true, false) => 1,
        // A batch's two retries may both be asked its other request.
        (false, false) if matches!(asks, Asks::Batch) && answers.iter().all(asked) => 0,
        _ => panic!("{seen}"),
    };
    let [a, b] = answers;
    let (carried, other) = if carrier == 0 { (a, b) } else { (b, a) };
    // No text names a wait of 0 seconds (the architect on #396,
    // 8006709357): with a 0 s short wait, a run that still ran answered
    // `retry_after_ms` 0. Since #405 a client with a 0 s short wait is
    // told only once its run is free, so the window is met with
    // `LIVE_WAIT`; the check stays.
    if let CallToolResponse::Complete(result) = &other {
        let text = texts(result);
        assert!(!text.contains("in 0 seconds"), "{seen}");
    }
    approved_to_the_end(&client, asks, carried, &seen).await;
    complete_with(
        once(&client, retry(execute(asks.code()), &state, approve())).await,
        "approval_decided",
        &format!("{what}: after the run"),
    );
    setup
        .exactly_once(asks.refunds(), asks.requests(), &seen)
        .await;
    stop(child, client).await;
}

/// Item 4: a `cancel` in each window decides nothing: the run is stored,
/// its requests still pending, and the retry gets `approval_pending`. The
/// same request approved afterwards runs the script once.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_cancel_in_the_window_leaves_the_run_stored_and_pending(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    let what = format!("cancel at {window}, {asks:?}");
    let setup = Setup::new(LIVE_WAIT);
    let (child, client, state, _) = at_window(&setup, window, asks).await;
    let cancelling = sent(
        &client,
        retry(execute(asks.code()), &state, response("cancel")),
    );
    // A cancel takes nothing, so no store change says it arrived: it is
    // given time to reach `serve` while the call is held.
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release(window);
    complete_with(cancelling.await.expect("task"), "approval_pending", &what);
    assert_eq!(
        setup.pending().await,
        asks.pending_first(),
        "{what}: pending"
    );
    assert_eq!(setup.stored().await, 1, "{what}: the run's row");
    assert_eq!(setup.received("refund"), 0, "{what}: a refund was sent");
    let approved = once(&client, retry(execute(asks.code()), &state, approve())).await;
    approved_to_the_end(&client, asks, approved, &format!("{what}: approved after")).await;
    setup
        .exactly_once(asks.refunds(), asks.requests(), &what)
        .await;
    stop(child, client).await;
}

/// Item 7: the default short wait (30 s), once: a single call's request
/// approved by its retry once its wait gave up gets the run's result, its
/// refund made once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_approved_once_its_default_short_wait_gave_up_resumes_its_run() {
    let setup = Setup::with("", "[\"mcp\"]");
    let (child, client) = setup.serve("past_wait").await;
    let state = asked_the_call(
        once(&client, execute(ONE_CALL)).await,
        "the script's first call",
    );
    setup
        .held_within(
            "past_wait",
            "the call's wait, given up past the default short wait",
            Duration::from_secs(60),
        )
        .await;
    let approving = sent(&client, retry(execute(ONE_CALL), &state, approve()));
    setup.decided(1, "the call's approval").await;
    setup.release("past_wait");
    let done = finished(
        approving.await.expect("task"),
        "the call's retry past the default short wait",
    );
    assert!(done.contains("refunded"), "{done}");
    setup.exactly_once(1, 1, "the default short wait").await;
    stop(child, client).await;
}

// --- #429: the retry's wait for the call is bounded ----------------------------------------

/// How long any one retry in these tests may take before the test calls
/// its wait for the call unbounded.
const BOUNDED: Duration = Duration::from_secs(30);

/// How long a call let go from `past_wait` is given to store its run and
/// end: each of its journal writes is bounded by `write_timeout`, 1 s here.
const ENDS: Duration = Duration::from_secs(3);

/// `[journal]` lines that make `suspending_wait` 6 s: `write_timeout` 1 s
/// plus the 5 s margin.
const ONE_SECOND_WRITES: &str = "write_timeout = \"1s\"\n";

/// `suspending_wait` with [`ONE_SECOND_WRITES`], in milliseconds.
const SUSPENDING_WAIT_MS: u64 = 6_000;

/// `svc` in code mode, asking through the MCP channel alone, with a live
/// short wait ([`LIVE_WAIT`]) and [`ONE_SECOND_WRITES`].
fn bounded() -> Setup {
    Setup::with_journal(
        &format!("short_wait = {LIVE_WAIT:?}\n"),
        "[\"mcp\"]",
        ONE_SECOND_WRITES,
    )
}

/// A complete answer's code, `details` and text.
struct Told {
    code: Option<String>,
    details: serde_json::Value,
    text: String,
}

/// What a complete `answer` says; `None` for any other answer.
fn told(answer: &CallToolResponse) -> Option<Told> {
    match answer {
        CallToolResponse::Complete(result) => Some(Told {
            code: code(result),
            details: result
                .structured_content
                .as_ref()
                .map(|s| s["details"].clone())
                .unwrap_or_default(),
            text: texts(result),
        }),
        _ => None,
    }
}

/// Whether `answer` is `run_resuming`.
fn is_resuming(answer: &CallToolResponse) -> bool {
    told(answer).is_some_and(|told| told.code.as_deref() == Some("run_resuming"))
}

/// `params` from `client`, [`BOUNDED`] at most: the answer (`None` when
/// none came in time) and how long it took.
async fn timed(
    client: &RunningService<RoleClient, ClientConfig>,
    params: CallToolRequestParams,
) -> (Option<CallToolResponse>, Duration) {
    let peer = client.peer().clone();
    let began = std::time::Instant::now();
    let answer = tokio::time::timeout(BOUNDED, peer.call_tool_once(params)).await;
    (
        answer
            .ok()
            .map(|answer| answer.expect("a tools/call answer")),
        began.elapsed(),
    )
}

/// That `answer`, which took `took`, is `run_resuming` for a run, with
/// `retry_after_ms` equal to `wait_ms`: what it says.
fn resuming(answer: Option<CallToolResponse>, took: Duration, wait_ms: u64, what: &str) -> Told {
    let Some(answer) = answer else {
        panic!("{what}: no answer in {BOUNDED:?}: the retry's wait for the call has no bound");
    };
    let seen = shown(&answer);
    let told = told(&answer).unwrap_or_else(|| panic!("{what}: not a complete answer: {seen}"));
    assert_eq!(
        told.code.as_deref(),
        Some("run_resuming"),
        "{what}: after {took:?}: {seen}"
    );
    assert_eq!(
        told.details["retry_after_ms"].as_u64(),
        Some(wait_ms),
        "{what}: retry_after_ms is not suspending_wait: {seen} {}",
        told.details
    );
    assert!(
        told.details["run_id"].as_str().is_some(),
        "{what}: no run_id: {seen} {}",
        told.details
    );
    told
}

/// The first answer to `params()` from `client` that is not
/// `run_resuming`, trying up to 10 times 1 s apart: a call let go from
/// `past_wait` may still be ending.
async fn settled(
    client: &RunningService<RoleClient, ClientConfig>,
    params: impl Fn() -> CallToolRequestParams,
    what: &str,
) -> CallToolResponse {
    for _ in 0..10 {
        let (answer, _) = timed(client, params()).await;
        let answer = answer.unwrap_or_else(|| {
            panic!("{what}: no answer in {BOUNDED:?}: the retry's wait for the call has no bound")
        });
        if !is_resuming(&answer) {
            return answer;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("{what}: still run_resuming after 10 retries, the call long let go")
}

/// `resume_run` for `run`.
fn resume_run(run: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("resume_run")
        .with_arguments(crate::approval_mcp::object(json!({"run_id": run})))
}

/// `svc.refund(n=1)` through `call_tool`, in code mode.
fn call_tool_refund() -> CallToolRequestParams {
    CallToolRequestParams::new("call_tool").with_arguments(crate::approval_mcp::object(
        json!({"tool": "svc.refund", "arguments": {"n": 1}}),
    ))
}

/// The test clock's file, set to 2031-05-06T07:08:09Z plus `seconds`.
fn set_clock(file: &Path, seconds: u64) {
    let total = 7 * 3600 + 8 * 60 + 9 + seconds;
    let at = format!(
        "2031-05-06T{:02}:{:02}:{:02}Z",
        total / 3600,
        total % 3600 / 60,
        total % 60
    );
    std::fs::write(file, at).expect("write the clock");
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_waits_for_a_call_past_its_wait_at_most_the_suspending_wait(
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
    #[values(("1s", 6_000), ("2s", 7_000))] writes: (&str, u64),
) {
    // #429, criterion 4, and the architect's ruling there: a retry that
    // took the answer of a call that gave up its wait waits for that call
    // to end at most `suspending_wait`, `[journal] write_timeout` + 5 s,
    // read from the config in effect. A call that does not end within it
    // (held at `past_wait`, never let go while the retry waits) gets
    // `run_resuming` for its run, never `approval_pending`. For a plan's
    // wait, a call's and a batch's.
    //
    // The review of #469 (8031831718): `retry_after_ms` is that wait
    // exactly, the retry takes about that long (under it plus 4 s, so a
    // fixed 5 to 30 s bound fails), for two values of `write_timeout`, and
    // no refund is sent before the call is let go. The low bound is the
    // wait less 2 s: `took` runs from the retry's send, the bound from the
    // call's mark, which comes first (item D of the review of `e7dcec2a`;
    // the rule of #488).
    let (write_timeout, wait_ms) = writes;
    let what = format!("{asks:?}, write_timeout {write_timeout}");
    let setup = Setup::with_journal(
        &format!("short_wait = {LIVE_WAIT:?}\n"),
        "[\"mcp\"]",
        &format!("write_timeout = {write_timeout:?}\n"),
    );
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let (answer, took) = timed(&client, retry(execute(asks.code()), &state, approve())).await;
    let refunds = setup.received("refund");
    setup.release("past_wait");
    resuming(answer, took, wait_ms, &what);
    let wait = Duration::from_millis(wait_ms);
    assert!(
        took + Duration::from_secs(2) >= wait && took < wait + Duration::from_secs(4),
        "{what}: run_resuming after {took:?}, not about {wait:?}"
    );
    assert_eq!(
        refunds, 0,
        "{what}: refunds sent before the call was let go"
    );
    stop(child, client).await;
}

/// What the client did before its request's expiry passed.
#[derive(Clone, Copy, Debug)]
enum Before {
    /// It approved in time, and its retry got `run_resuming`.
    Approved,
    /// It never answered.
    NeverAnswered,
}

/// Where the call is when the retry past the request's expiry comes.
#[derive(Clone, Copy, Debug)]
enum Late {
    /// It has ended and is still kept: it ended 50 s in, so it is kept to
    /// 110 s, past the request's expiry at 60 s.
    Ended,
    /// It is still held at `past_wait`, suspending.
    Held,
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_past_the_requests_expiry_never_gets_the_calls_own_answer(
    #[values(Before::Approved, Before::NeverAnswered)] before: Before,
    #[values(Late::Ended, Late::Held)] late: Late,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // Item 1 of the architect's review of #469 (8031831718), and the
    // ruling on #12 that both cases end `approval_expired` through
    // `stored_retry`: past the request's expiry (`[approvals] timeout`,
    // 60 s on the test clock), a retry with the state of a call that gave
    // up its wait never answers with the call's own result
    // (`approval_pending`, for a request the client may have approved).
    // While the call is suspending, the retry is bounded as before the
    // expiry and answers `run_resuming`; once the call has ended, the
    // retry goes the stored run's way and the store decides:
    // `approval_expired`, whether the request was approved in time or
    // never answered. No refund is sent.
    let what = format!("{asks:?}, {before:?}, the call {late:?} past the expiry");
    let setup = bounded();
    let clock = setup.clock();
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let again = || retry(execute(asks.code()), &state, approve());
    if matches!(before, Before::Approved) {
        let (answer, took) = timed(&client, again()).await;
        resuming(
            answer,
            took,
            SUSPENDING_WAIT_MS,
            &format!("{what}: the retry in time"),
        );
    }
    if matches!(late, Late::Ended) {
        set_clock(&clock, 50);
        setup.release("past_wait");
        tokio::time::sleep(ENDS).await;
    }
    set_clock(&clock, 61);
    if matches!(late, Late::Held) {
        let (answer, took) = timed(&client, again()).await;
        resuming(
            answer,
            took,
            SUSPENDING_WAIT_MS,
            &format!("{what}: the retry past the expiry, the call still held"),
        );
        setup.release("past_wait");
        tokio::time::sleep(ENDS).await;
    }
    let answer = settled(&client, again, &what).await;
    let seen = shown(&answer);
    let told = told(&answer).unwrap_or_else(|| panic!("{what}: not a complete answer: {seen}"));
    assert_eq!(
        told.code.as_deref(),
        Some("approval_expired"),
        "{what}: {seen}"
    );
    assert_eq!(setup.received("refund"), 0, "{what}: a refund was sent");
    stop(child, client).await;
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retrys_bound_runs_from_the_calls_mark_not_from_the_retry(
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // Item 2 of the architect's review of #469 (8031831718): the call
    // marks itself suspending before it holds at `past_wait`, and a
    // retry's bound is the mark plus `suspending_wait` (6 s here), not
    // its own start plus it. A retry 3 s after the mark waits about 3 s
    // more, not 6; the next retry, past the mark's bound, answers
    // `run_resuming` at once, with `retry_after_ms` as before.
    let what = format!("{asks:?}");
    let setup = bounded();
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    // The mark came before the stage held, so `since` and `took` both
    // count from after it: the retry waits under 3 s more, by however long
    // the stage took to hold, and the low bound below is 1 s (item D of
    // the review of `e7dcec2a`; the rule of #488). A bound from the retry
    // (about 6 s) still fails the upper one.
    let marked = std::time::Instant::now();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (answer, took) = timed(&client, retry(execute(asks.code()), &state, approve())).await;
    let since = marked.elapsed();
    resuming(
        answer,
        took,
        SUSPENDING_WAIT_MS,
        &format!("{what}: 3 s after the mark"),
    );
    assert!(
        took >= Duration::from_secs(1) && took < Duration::from_millis(4_500),
        "{what}: the retry 3 s after the mark took {took:?} ({since:?} after the mark), not \
         about 3 s: its bound runs from the retry, not from the mark"
    );
    let (answer, took) = timed(&client, retry(execute(asks.code()), &state, approve())).await;
    resuming(
        answer,
        took,
        SUSPENDING_WAIT_MS,
        &format!("{what}: past the mark's bound"),
    );
    assert!(
        took < Duration::from_millis(1_500),
        "{what}: a retry past the mark's bound waited {took:?}, not answered at once"
    );
    assert_eq!(
        setup.received("refund"),
        0,
        "{what}: refunds sent before the call was let go"
    );
    setup.release("past_wait");
    stop(child, client).await;
}

/// How the client goes on after `run_resuming`.
#[derive(Clone, Copy, Debug)]
enum Next {
    /// The same `requestState` and answer again.
    SameState,
    /// `resume_run` with the run's id.
    ResumeRun,
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_the_next_retry_after_run_resuming_completes_the_run_once(
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
    #[values(Next::SameState, Next::ResumeRun)] next: Next,
) {
    // The review of #469 (8031831718): once the bounded retry answered
    // `run_resuming` and the call has ended, the next retry with the same
    // state, or `resume_run` with the run's id, completes the run once:
    // each refund sent once, one `approval` record for each request, no
    // row left open. `resume_run` answers `approval_pending` while a
    // request of the run is open (a batch's other one): it is approved
    // through the terminal, as that answer says, and `resume_run` again
    // goes on. A request the resumed run asks is answered by the script's
    // retry, as every other.
    let what = format!("{asks:?}, then {next:?}");
    let setup = Setup::with_journal(
        &format!("short_wait = {LIVE_WAIT:?}\n"),
        "[\"mcp\", \"terminal\"]",
        ONE_SECOND_WRITES,
    );
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let (answer, took) = timed(&client, retry(execute(asks.code()), &state, approve())).await;
    let run = resuming(answer, took, SUSPENDING_WAIT_MS, &what).details["run_id"]
        .as_str()
        .expect("a run_id")
        .to_owned();
    setup.release("past_wait");
    tokio::time::sleep(ENDS).await;
    let answer = match next {
        Next::SameState => {
            settled(
                &client,
                || retry(execute(asks.code()), &state, approve()),
                &what,
            )
            .await
        }
        Next::ResumeRun => {
            let mut answer = settled(&client, || resume_run(&run), &what).await;
            for _ in 0..3 {
                let Some(open) = told(&answer)
                    .filter(|told| told.code.as_deref() == Some("approval_pending"))
                    .and_then(|told| told.details["approval_id"].as_str().map(str::to_owned))
                else {
                    break;
                };
                let approved = setup.callgate(&["approvals", "approve", &open]);
                assert_eq!(approved.code, Some(0), "{what}: {}", approved.stderr);
                answer = once(&client, resume_run(&run)).await;
            }
            answer
        }
    };
    approved_to_the_end(&client, asks, answer, &what).await;
    setup
        .exactly_once(asks.refunds(), asks.requests(), &what)
        .await;
    stop(child, client).await;
}

/// How a direct tool is called.
#[derive(Clone, Copy, Debug)]
enum Direct {
    /// Through `call_tool`, in code mode.
    CallTool,
    /// As passthrough exposes it, `svc__refund`.
    Passthrough,
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_direct_calls_retry_waits_at_most_the_suspending_wait(
    #[values(Direct::CallTool, Direct::Passthrough)] how: Direct,
) {
    // The review of #469 (8031831718), the case already owed: a direct
    // tool's one-call run, its call held at `past_wait`. The approving
    // retry gets `still_runs_call`'s `run_resuming` (the same call again,
    // never `resume_run`) with `retry_after_ms` 6000, after about 6 s.
    // Nothing is sent before the call is let go; the same call again then
    // gets the refund's result, sent once.
    let what = format!("{how:?}");
    let (setup, call): (Setup, fn() -> CallToolRequestParams) = match how {
        Direct::CallTool => (bounded(), call_tool_refund),
        Direct::Passthrough => (
            Setup::exposed_with(
                "passthrough",
                &format!("short_wait = {LIVE_WAIT:?}\n"),
                "[\"mcp\"]",
                ONE_SECOND_WRITES,
            ),
            direct,
        ),
    };
    let (child, client) = setup.serve("past_wait").await;
    let state = asked_the_call(once(&client, call()).await, &what);
    setup.held("past_wait", &what).await;
    let (answer, took) = timed(&client, retry(call(), &state, approve())).await;
    let refunds = setup.received("refund");
    setup.release("past_wait");
    let told = resuming(answer, took, SUSPENDING_WAIT_MS, &what);
    // From the retry's send, against a bound from the call's mark, which
    // comes first: at least 6 s less 2 (item D of the review of
    // `e7dcec2a`; the rule of #488).
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(10),
        "{what}: run_resuming after {took:?}, not about 6 s"
    );
    assert!(
        told.text.contains("Make the same call again"),
        "{what}: not still_runs_call's text: {}",
        told.text
    );
    assert!(!told.text.contains("resume_run"), "{what}: {}", told.text);
    assert_eq!(
        refunds, 0,
        "{what}: refunds sent before the call was let go"
    );
    tokio::time::sleep(ENDS).await;
    let done = finished(
        settled(&client, || retry(call(), &state, approve()), &what).await,
        &what,
    );
    assert!(done.contains("refunded"), "{what}: {done}");
    setup.exactly_once(1, 1, &what).await;
    stop(child, client).await;
}

/// Who decides the request on the bounded path.
#[derive(Clone, Copy, Debug)]
enum Decides {
    /// The retry's own `deny`.
    RetryDenies,
    /// The terminal, with this verdict, before the retry comes: the retry
    /// finds the request decided.
    Terminal(&'static str),
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_deny_or_a_request_found_decided_is_bounded_too(
    #[values(
        Decides::RetryDenies,
        Decides::Terminal("approve"),
        Decides::Terminal("deny")
    )]
    decides: Decides,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // The review of #469 (8031831718): a retry that denies, and one that
    // finds its request decided by another channel (the terminal), are
    // bounded as an approving retry is: `run_resuming` after about 6 s,
    // nothing sent. Once the call has ended, the next retry gets the
    // run's end: its output, each refund sent once, when the request was
    // approved; its refusal, nothing sent, the run ended once, when it
    // was denied.
    let what = format!("{asks:?}, {decides:?}");
    let setup = Setup::with_journal(
        &format!("short_wait = {LIVE_WAIT:?}\n"),
        "[\"mcp\", \"terminal\"]",
        ONE_SECOND_WRITES,
    );
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let verdict = match decides {
        Decides::RetryDenies => "deny",
        Decides::Terminal(terminal) => {
            let decided = setup.callgate(&["approvals", terminal, &request_of(&state)]);
            assert_eq!(decided.code, Some(0), "{what}: {}", decided.stderr);
            "approve"
        }
    };
    let again = || retry(execute(asks.code()), &state, response(verdict));
    let (answer, took) = timed(&client, again()).await;
    let refunds = setup.received("refund");
    setup.release("past_wait");
    resuming(answer, took, SUSPENDING_WAIT_MS, &what);
    assert!(
        took < Duration::from_secs(10),
        "{what}: run_resuming after {took:?}"
    );
    assert_eq!(
        refunds, 0,
        "{what}: refunds sent before the call was let go"
    );
    tokio::time::sleep(ENDS).await;
    let answer = settled(&client, again, &what).await;
    if matches!(decides, Decides::Terminal("approve")) {
        approved_to_the_end(&client, asks, answer, &what).await;
        setup
            .exactly_once(asks.refunds(), asks.requests(), &what)
            .await;
    } else {
        // A batch's other request is the client's to answer: it is refused
        // too, so only refusals are counted.
        let (refusals, code) = refused_to_the_end(&client, asks, "deny", answer, &what).await;
        refused_once(&setup, &code, refusals, &what).await;
    }
    stop(child, client).await;
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_retries_at_once_across_the_bound_and_the_put_back_drive_the_run_once(
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // The review of #469 (8031831718): retries with the same state while
    // the call is suspending, one as it holds and three sent 5.8, 6.0 and
    // 6.2 s after it. The first one's bound (6 s) runs from the call's
    // mark, which comes before the first is sent, so the three land near
    // that bound and the put-back it makes, on either side of it or all
    // past it (item D of the review of `e7dcec2a`): the case shows that
    // retries at once around the bound and the put-back drive the run
    // once, not that one lands on each side. Each is answered, none with
    // `approval_pending`; at most one gets the run's output (a batch's
    // other request, open all along, may be asked of more than one); the
    // run then completes once, each refund sent once, one `approval`
    // record for each request.
    let what = format!("{asks:?}");
    let setup = bounded();
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let again = || retry(execute(asks.code()), &state, approve());
    let began = std::time::Instant::now();
    let mut retries = vec![sent(&client, again())];
    for at in [5_800, 6_000, 6_200] {
        let at = began + Duration::from_millis(at);
        tokio::time::sleep(at.saturating_duration_since(std::time::Instant::now())).await;
        retries.push(sent(&client, again()));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release("past_wait");
    let mut answers = Vec::new();
    for retrying in retries {
        answers.push(retrying.await.expect("a retry's task"));
    }
    let seen = answers.iter().map(shown).collect::<Vec<_>>().join("; ");
    let mut output = None;
    let mut asked = None;
    for answer in answers {
        if let CallToolResponse::InputRequired(result) = &answer {
            let (message, _) = the_request(result);
            assert!(message.contains("svc.refund"), "{what}: {seen}");
            asked.get_or_insert(answer);
        } else if told(&answer).is_some_and(|told| told.code.is_none()) {
            assert!(
                output.is_none(),
                "{what}: two retries got the run's output: {seen}"
            );
            output = Some(answer);
        } else {
            let code = told(&answer).and_then(|told| told.code);
            assert!(
                matches!(code.as_deref(), Some("run_resuming" | "approval_decided")),
                "{what}: a retry got {code:?}: {seen}"
            );
        }
    }
    // The call let go may still be ending, and `run_resuming` is then the
    // right answer to a retry for the batch's other request too.
    tokio::time::sleep(ENDS).await;
    let answer = match output.or(asked) {
        Some(answer) => answer,
        None => settled(&client, again, &what).await,
    };
    approved_to_the_end(&client, asks, answer, &what).await;
    setup
        .exactly_once(asks.refunds(), asks.requests(), &what)
        .await;
    stop(child, client).await;
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_dropped_inside_the_bound_leaves_the_run_to_the_next(
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // The review of #469 (8031831718): a client drops its approving retry
    // while the retry waits for the suspending call (rmcp sends
    // `notifications/cancelled` for it). Nothing is lost: once the call
    // has ended, the next retry with the same state completes the run
    // once, each refund sent once, one `approval` record for each request.
    let what = format!("{asks:?}");
    let setup = bounded();
    let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
    let again = || retry(execute(asks.code()), &state, approve());
    dropped_retry(&setup, &client, again(), 1, &what).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release("past_wait");
    tokio::time::sleep(ENDS).await;
    let answer = settled(&client, again, &what).await;
    let what = format!(
        "{what} (refunds sent by the next retry's answer: {}, stored rows open: {})",
        setup.received("refund"),
        setup
            .number("SELECT COUNT(*) FROM suspended WHERE answer IS NULL")
            .await
    );
    approved_to_the_end(&client, asks, answer, &what).await;
    setup
        .exactly_once(asks.refunds(), asks.requests(), &what)
        .await;
    stop(child, client).await;
}

/// A retry `client` sends with `params` and drops 1 s after `setup` has
/// `decided` requests decided: rmcp's `call_tool_once` sends
/// `notifications/cancelled` for it.
async fn dropped_retry(
    setup: &Setup,
    client: &RunningService<RoleClient, ClientConfig>,
    params: CallToolRequestParams,
    decided: i64,
    what: &str,
) {
    let dropped = sent(client, params);
    setup.decided(decided, what).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    if dropped.is_finished() {
        let answer = dropped.await.expect("a retry's task");
        panic!(
            "{what}: the retry was answered within 1 s, before it was dropped, though the call \
             is held: {}",
            shown(&answer)
        );
    }
    dropped.abort();
    assert!(
        dropped.await.is_err_and(|error| error.is_cancelled()),
        "{what}: the retry was answered as it was dropped"
    );
}

/// How the retries of item 6 are dropped.
#[derive(Clone, Copy, Debug)]
enum Dropped {
    /// One, while the call is held at `sent_out`: its short wait not
    /// given up, the call not suspending.
    BeforeSuspending,
    /// Two in a row, each inside the bound, the call held at `past_wait`.
    Twice,
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_dropped_before_the_call_suspends_or_twice_leaves_the_run_to_the_next(
    #[values(Dropped::BeforeSuspending, Dropped::Twice)] dropped: Dropped,
    #[values(Asks::Plan, Asks::Call, Asks::Batch)] asks: Asks,
) {
    // Item 6 of the review of #469 (the architect's ruling on the
    // tester's finding: a retry's dropped future puts its call back), its
    // two further cases. A retry dropped while the call is held before it
    // is suspending (`sent_out`), whose call then goes on with the answer
    // the retry gave; and two retries dropped in a row inside the bound.
    // Either way the next retry with the same state gets the run: its
    // output or its next request, and the run completes once, each refund
    // sent once, one `approval` record for each request.
    let what = format!("{asks:?}, {dropped:?}");
    let setup = bounded();
    let window = match dropped {
        Dropped::BeforeSuspending => "sent_out",
        Dropped::Twice => "past_wait",
    };
    let (child, client, state, _) = at_window(&setup, window, asks).await;
    let again = || retry(execute(asks.code()), &state, approve());
    dropped_retry(&setup, &client, again(), 1, &format!("{what}: the first")).await;
    if matches!(dropped, Dropped::Twice) {
        dropped_retry(&setup, &client, again(), 1, &format!("{what}: the second")).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release(window);
    tokio::time::sleep(ENDS).await;
    let answer = settled(&client, again, &what).await;
    let what = format!(
        "{what} (refunds sent by the next retry's answer: {}, stored rows open: {})",
        setup.received("refund"),
        setup
            .number("SELECT COUNT(*) FROM suspended WHERE answer IS NULL")
            .await
    );
    approved_to_the_end(&client, asks, answer, &what).await;
    setup
        .exactly_once(asks.refunds(), asks.requests(), &what)
        .await;
    stop(child, client).await;
}

#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_replay_put_back_and_ended_keeps_the_runs_result_to_the_requests_expiry(
    #[values(30, 61)] seconds: u64,
) {
    // Item A of the architect's review of `e7dcec2a` on #469 (8071934645):
    // a call a retry starts is kept to the later of its request's expiry
    // and one minute after it ends (interface.md), as any call is. The run
    // is stored; a retry claims it and replays; its client drops that
    // retry while the replay holds before its refund (`script_call`), so
    // the replay goes back under the request. Let go, it ends. The same state 61 s later, after a sweep (a new call's
    // request adds a call, which sweeps), gets the run's result: the
    // request expires 10 minutes after it was asked. When the replay is
    // kept only one minute after it ends, the sweep drops it, the stored
    // run has finished, and the retry is told `approval_decided`, that the
    // call went on with its decision. At 30 s, within the minute, the
    // replay is kept either way: the case that shows the call was put back
    // and only the sweep past the minute drops it.
    let what = &format!("a replay put back and ended, the same state {seconds} s later");
    let setup = Setup::exposed_timed(
        "code",
        "short_wait = \"0s\"\n",
        "[\"mcp\"]",
        ONE_SECOND_WRITES,
        "10m",
    );
    let clock = setup.clock();
    let (child, client) = setup.serve("script_call").await;
    // The live run's call passes `script_call` once; the hold's files are
    // then removed, so the replay's call holds there again.
    let first = sent(&client, execute(ONE_CALL));
    setup
        .held("script_call", &format!("{what}: the live run's call"))
        .await;
    setup.release("script_call");
    let state = asked_the_call(first.await.expect("task"), what);
    for file in ["script_call-held", "script_call-release"] {
        std::fs::remove_file(setup.hold().join(file)).expect("the hold's file");
    }
    // The call gives up its 0 s wait, stores its run and ends.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while setup.stored().await == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: the run was not stored in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(ENDS).await;
    // A retry approves, claims the stored run and replays it; the replay
    // holds before it sends the refund. Its client drops the retry there
    // (rmcp's `call_tool_once` sends `notifications/cancelled`), so the
    // replay goes back under the request.
    let replay = sent(&client, retry(execute(ONE_CALL), &state, approve()));
    setup
        .held("script_call", &format!("{what}: the replay's refund"))
        .await;
    assert_eq!(
        setup.received("refund"),
        0,
        "{what}: a refund sent before the replay was let go"
    );
    replay.abort();
    assert!(
        replay.await.is_err_and(|error| error.is_cancelled()),
        "{what}: the retry was answered as it was dropped"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The replay goes on, sends the refund and ends.
    setup.release("script_call");
    setup.finished_run(what).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        setup.received("refund"),
        1,
        "{what}: the replay did not send its refund once"
    );
    // On the test clock: 61 s is past one minute after the replay ended,
    // and both are well before the request's expiry. A new call's request
    // sweeps.
    set_clock(&clock, seconds);
    asked_the_call(
        once(
            &client,
            execute("refund = svc.refund\nprint(refund(n=2))\n"),
        )
        .await,
        &format!("{what}: a new call, which sweeps"),
    );
    let answer = once(&client, retry(execute(ONE_CALL), &state, approve())).await;
    let seen = shown(&answer);
    let told = told(&answer).unwrap_or_else(|| panic!("{what}: not a complete answer: {seen}"));
    assert_eq!(
        told.code.as_deref(),
        None,
        "{what}: the retry got {:?}, not the run's result: {seen}",
        told.code
    );
    assert!(told.text.contains("refunded"), "{what}: {seen}");
    assert_eq!(
        setup.received("refund"),
        1,
        "{what}: the refund was sent again"
    );
    stop(child, client).await;
}

// --- the passthrough twin: a direct call's windows (the architect on #396, 8003341331) ----

/// `svc.refund(n=1)` as passthrough exposes it: `svc__refund`.
fn direct() -> CallToolRequestParams {
    CallToolRequestParams::new("svc__refund")
        .with_arguments(crate::approval_mcp::object(json!({"n": 1})))
}

/// The stages a direct call's window holds at, and how the test lets its
/// approving retry in: at `sent_out` (the request handed out, before the
/// short wait ends) and `past_wait` the retry's answer is taken first; at
/// `wait_over` the retry holds at `answer_taken` before the wait goes on,
/// as the code-mode tests do it (item 6 of the review of #431's fix).
fn stages(window: &str) -> &'static str {
    match window {
        "sent_out" => "sent_out",
        "wait_over" => "wait_over,answer_taken",
        "past_wait" => "past_wait",
        other => panic!("no such window: {other}"),
    }
}

/// A direct call on passthrough whose approving retry comes in `window`,
/// the call held there: the call is asked of the client once, its retry
/// gets the refund's result, and the refund is sent once, never
/// `approval_pending` for a request the client had just answered (#431's
/// criteria, on passthrough).
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_direct_call_approved_in_each_window_is_sent_once(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
) {
    let what = format!("a direct call approved at {window}");
    let setup = Setup::passthrough(LIVE_WAIT);
    let (child, client) = setup.serve(stages(window)).await;
    let state = asked_the_call(once(&client, direct()).await, &what);
    setup.held(window, &what).await;
    let approving = sent(&client, retry(direct(), &state, approve()));
    if window == "wait_over" {
        setup.held("answer_taken", &what).await;
        setup.release("answer_taken");
    } else {
        setup.decided(1, &what).await;
    }
    setup.release(window);
    let done = finished(approving.await.expect("task"), &what);
    assert!(done.contains("refunded"), "{what}: {done}");
    setup.exactly_once(1, 1, &what).await;
    stop(child, client).await;
}

/// Item 3's twin on passthrough: the same `requestState` and answer twice
/// while the direct call is held in `window`, and a third time once its
/// run has ended. One of the two in the window carries the run; the other
/// is told the run still runs (`run_resuming`) or how the request was
/// decided (`approval_decided`). The third is `approval_decided`. The
/// refund is sent once. Passthrough has no `resume_run`: a `run_resuming`
/// text tells the client to make the same call again, and no text names
/// `resume_run` or a wait of 0 seconds (the architect on #396, 8006709357).
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_direct_calls_same_state_again_in_the_window_and_after_sends_once(
    #[values("sent_out", "wait_over", "past_wait")] window: &str,
) {
    let what = format!("a direct call's state again at {window}");
    let setup = Setup::passthrough(LIVE_WAIT);
    let (child, client) = setup.serve(window).await;
    let state = asked_the_call(once(&client, direct()).await, &what);
    setup.held(window, &what).await;
    let first = sent(&client, retry(direct(), &state, approve()));
    setup.decided(1, &what).await;
    let again = sent(&client, retry(direct(), &state, approve()));
    // The repeat is given time to reach `serve` while the call is held.
    tokio::time::sleep(Duration::from_millis(500)).await;
    setup.release(window);
    let answers = [first.await.expect("task"), again.await.expect("task")];
    let seen = format!(
        "{what}: the first retry: {}; the repeat: {}",
        shown(&answers[0]),
        shown(&answers[1])
    );
    let told = |answer: &CallToolResponse| match answer {
        CallToolResponse::Complete(result)
            if matches!(
                code(result).as_deref(),
                Some("approval_decided" | "run_resuming")
            ) =>
        {
            Some((code(result), texts(result)))
        }
        _ => None,
    };
    let (carried, other) = match (told(&answers[0]), told(&answers[1])) {
        (None, Some(told)) => (answers.into_iter().next().expect("two"), told),
        (Some(told), None) => (answers.into_iter().nth(1).expect("two"), told),
        _ => panic!("{seen}"),
    };
    let done = finished(carried, &seen);
    assert!(done.contains("refunded"), "{seen}");
    let after = complete_with(
        once(&client, retry(direct(), &state, approve())).await,
        "approval_decided",
        &format!("{what}: after the run"),
    );
    // The architect's rule on #396 (8006709357): a one-call run's
    // `run_resuming` names the same call again; no text names `resume_run`,
    // which passthrough does not offer, or a wait of 0 seconds;
    // `approval_decided` stays as the channel writes it.
    let (other_code, other) = other;
    if other_code.as_deref() == Some("run_resuming") {
        assert!(other.contains("Make the same call again"), "{seen}");
    }
    for text in [&other, &after] {
        assert!(!text.contains("resume_run"), "{seen}: {text}");
        assert!(!text.contains("in 0 seconds"), "{seen}: {text}");
    }
    setup.exactly_once(1, 1, &seen).await;
    stop(child, client).await;
}
