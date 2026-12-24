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
//! #429 (criterion 4, and the architect's ruling there): the retry's wait
//! for the call it took the answer of is bounded by `suspending_wait`,
//! `[journal] write_timeout` + 5 s; past it, `run_resuming`. Its stage is
//! `past_wait`.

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
        let dir = tempfile::tempdir().expect("dir");
        let scenario = svc();
        let mock = StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\n{journal}store = {store:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = {channels}\n\
             timeout = \"60s\"\n{short_wait}\n\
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
    // `input_required` at once; its wait gives up past the 0 s short wait
    // and holds there (`past_wait`), the run stored, the call not yet
    // ended. The client's approving retry comes now: it is asked about the
    // run's call, the refund, once the plan's call has ended.
    let setup = Setup::new("0s");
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
    let setup = Setup::new("0s");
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
    // gives up past the 0 s short wait and holds (`past_wait`), the client
    // already asked. Its approving retry gets the run's result, the refund
    // made once, never `approval_pending`.
    let setup = Setup::new("0s");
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
    let setup = Setup::new("0s");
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

// --- a batch's waits (criterion 2) ---------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_batch_answered_once_its_wait_gave_up_asks_its_next_request() {
    // A gather of two refunds asks once for each (K4 of the review of
    // #285); the client is handed the first. Its wait gives up past the
    // 0 s short wait and holds (`past_wait`); the second's wait, once it
    // is released, gives up at once, and the batch is stored waiting on
    // both. The retry that approved the first meanwhile is asked the
    // second, as a stored batch's retry is; approving that one runs the
    // batch.
    let setup = Setup::new("0s");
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
    let setup = Setup::new("0s");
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
                answer = once(client, retry(execute(asks.code()), &state, approve())).await;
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
    let setup = Setup::new("0s");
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
    let setup = Setup::with("short_wait = \"0s\"\n", "[\"mcp\", \"terminal\"]");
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
    let setup = Setup::new("0s");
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
    // 8006709357): with a 0 s short wait, a run that still runs answers
    // `retry_after_ms` 0.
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
    let setup = Setup::new("0s");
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

/// How long criterion 4's retry may take at most: well under the 35 s a
/// fixed bound with the default `write_timeout` would give.
const BOUNDED: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_waits_for_a_call_past_its_wait_at_most_the_suspending_wait() {
    // #429, criterion 4, and the architect's ruling there: a retry that
    // took the answer of a call that gave up its wait waits for that call
    // to end at most `suspending_wait`, `[journal] write_timeout` + 5 s
    // (here 1 s + 5 s), read from the config in effect. A call that does
    // not end within it (held at `past_wait`, never released while the
    // retry waits) gets `run_resuming` for its run, with `retry_after_ms`,
    // never `approval_pending`. For a plan's wait, a call's and a batch's.
    // Nothing is sent twice.
    let mut wrong = Vec::new();
    for asks in [Asks::Plan, Asks::Call, Asks::Batch] {
        let setup = Setup::with_journal(
            "short_wait = \"0s\"\n",
            "[\"mcp\"]",
            "write_timeout = \"1s\"\n",
        );
        let (child, client, state, _) = at_window(&setup, "past_wait", asks).await;
        let peer = client.peer().clone();
        let params = retry(execute(asks.code()), &state, approve());
        let began = std::time::Instant::now();
        let answer = tokio::time::timeout(BOUNDED, peer.call_tool_once(params)).await;
        let took = began.elapsed();
        setup.release("past_wait");
        match answer {
            Err(_) => wrong.push(format!(
                "{asks:?}: the retry was still held after {BOUNDED:?}: its wait for the call has no bound"
            )),
            Ok(answer) => match answer.expect("a tools/call answer") {
                CallToolResponse::Complete(result) => {
                    let details = result
                        .structured_content
                        .as_ref()
                        .map(|s| s["details"].clone())
                        .unwrap_or_default();
                    if code(&result).as_deref() != Some("run_resuming")
                        || !details["retry_after_ms"].is_u64()
                        || details["run_id"].as_str().is_none()
                    {
                        wrong.push(format!(
                            "{asks:?}: {:?} after {took:?}, not run_resuming with retry_after_ms: {} {details}",
                            code(&result),
                            texts(&result)
                        ));
                    } else if took < Duration::from_secs(5) {
                        wrong.push(format!(
                            "{asks:?}: run_resuming after {took:?}, before the 6 s bound"
                        ));
                    }
                }
                other => wrong.push(format!("{asks:?}: not a complete answer: {other:?}")),
            },
        }
        stop(child, client).await;
        let refunds = setup
            .svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("refund"))
            .count();
        if refunds > asks.pending_first() as usize {
            wrong.push(format!("{asks:?}: {refunds} refunds sent"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
    let setup = Setup::passthrough("0s");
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
    let setup = Setup::passthrough("0s");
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
