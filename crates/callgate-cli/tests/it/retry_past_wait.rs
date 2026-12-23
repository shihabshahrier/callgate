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
//!
//! Each for a plan's wait, a single call's and a batch's.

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
    _svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, asking through the MCP channel alone (APP-005)
    /// with `short_wait`, so its runs are stored when they wait past it.
    fn new(short_wait: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let scenario = svc();
        let mock = StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"mcp\"]\n\
             timeout = \"60s\"\nshort_wait = {short_wait:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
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
        Setup { dir, _svc: mock }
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
        let held = self.hold().join(format!("{stage}-held"));
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !held.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "{what} was not reached in 20 s"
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
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_plan_approved_as_its_wait_found_it_over_is_taken_by_that_wait() {
    // The same, one step earlier: the plan's wait has found its short wait
    // over and holds before it gives up (`wait_over`), still waiting. The
    // approving retry's answer reaches that wait, and the call goes on
    // with it: the retry is asked about the run's call.
    let setup = Setup::new("0s");
    let (child, client) = setup.serve("wait_over").await;
    let plan = input_required(once(&client, execute(PLANNED)).await);
    let (_, state) = the_request(&plan);
    setup
        .held("wait_over", "the plan's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(PLANNED), &state, approve()));
    setup.decided(1, "the plan's approval").await;
    setup.release("wait_over");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the plan's retry that came as its wait gave up",
    );
    let done = finished(
        once(&client, retry(execute(PLANNED), &state, approve())).await,
        "the call's retry",
    );
    assert!(done.contains("refunded"), "{done}");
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
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_approved_as_its_wait_found_it_over_is_taken_by_that_wait() {
    let setup = Setup::new("0s");
    let (child, client) = setup.serve("wait_over").await;
    let asked = once(&client, execute(ONE_CALL)).await;
    let state = asked_the_call(asked, "the script's first call");
    setup
        .held("wait_over", "the call's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(ONE_CALL), &state, approve()));
    setup.decided(1, "the call's approval").await;
    setup.release("wait_over");
    let done = finished(
        approving.await.expect("task"),
        "the call's retry that came as its wait gave up",
    );
    assert!(done.contains("refunded"), "{done}");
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
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_batch_answered_as_its_wait_found_it_over_is_taken_by_that_wait() {
    // The batch's first wait holds with its short wait over (`wait_over`);
    // the first request's approval reaches it, and the batch goes on: the
    // second request is handed to the retry.
    let setup = Setup::new("0s");
    let (child, client) = setup.serve("wait_over").await;
    let asked = once(&client, execute(BATCH)).await;
    let state = asked_the_call(asked, "the batch's first call");
    setup
        .held("wait_over", "the first request's wait, its short wait over")
        .await;
    let approving = sent(&client, retry(execute(BATCH), &state, approve()));
    setup.decided(1, "the first request's approval").await;
    setup.release("wait_over");
    let state = asked_the_call(
        approving.await.expect("task"),
        "the first request's retry that came as its wait gave up",
    );
    let done = finished(
        once(&client, retry(execute(BATCH), &state, approve())).await,
        "the second request's retry",
    );
    assert!(done.contains("refunded"), "{done}");
    stop(child, client).await;
}
