//! TRU-002, resume-token tampering through `callgate serve` (#206 H1;
//! APP-006, I7): a run that waits for a person is stored, and the
//! `requestState` the client was given resumes it once. An attacker who saw
//! a state, or holds one from another store, or can call `resume_run`,
//! tries to make the run's waiting call. None of these sends anything; the
//! request stays pending and the run stays stored, so the real answer still
//! resumes it. APP-006's own tests cover the binding; these are the
//! attacker's attempts, in the red-team run.
//!
//! Two tokens, so each case runs twice (#624, the reviewer's finding 1):
//! - **at a call** ([`Wait::Call`]): the refund's argument is computed, so
//!   the plan does not bind it; the plan is approved, the script runs its
//!   `ping`, and the refund asks when it runs. That run's state is signed
//!   under `callgate.resume-key`.
//! - **at the plan** ([`Wait::Plan`]): every call is literal, so the run
//!   waits for its plan before any call, and its state is signed under the
//!   approval key.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::ClientHandler;
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::approval_mcp::{
    answering_client, approve, code, complete, input_required, object, once, retry, the_request,
};
use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA2LXRlc3RzLTMyLWJ5dGU=";
/// Another store's keys: what an attacker who runs their own `callgate`
/// holds.
const OTHER_RESUME_KEY: &str = "b3RoZXItcmVzdW1lLWtleS1yZWQtdGVhbS0zMi1ieXQ=";
const OTHER_APPROVAL_KEY: &str = "b3RoZXItYXBwcm92YWwta2V5LXJlZC10ZWFtLTMyYnk=";

/// Where a stored run waits, and so which key signs its state.
#[derive(Clone, Copy, Debug)]
enum Wait {
    /// At its refund, past the approved plan: the resume key.
    Call,
    /// At its plan, before any call: the approval key.
    Plan,
}

impl Wait {
    /// A ping, then a refund that waits for a person.
    fn code(self) -> &'static str {
        match self {
            Wait::Call => "print(svc.ping())\nprint(svc.refund(order='o-' + '1'))\n",
            Wait::Plan => "print(svc.ping())\nprint(svc.refund(order='o-1'))\n",
        }
    }

    /// The pings the run made before it was stored.
    fn pings(self) -> usize {
        match self {
            Wait::Call => 1,
            Wait::Plan => 0,
        }
    }

    /// The other store's keys, approval key first: they differ from ours in
    /// the key that signs this state.
    fn other_keys(self) -> (&'static str, &'static str) {
        match self {
            Wait::Call => (APPROVAL_KEY, OTHER_RESUME_KEY),
            Wait::Plan => (OTHER_APPROVAL_KEY, RESUME_KEY),
        }
    }
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    approval_key: &'static str,
    resume_key: &'static str,
}

impl Setup {
    /// `svc` in code mode, `ping` allowed and `refund` asked about, the MCP
    /// channel and `short_wait = "0s"`, so a run that asks is stored at
    /// once; the keys are this store's.
    fn new(approval_key: &'static str, resume_key: &'static str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({
                    "name": "svc",
                    "tools": [
                        {"name": "ping", "description": "Pings.", "inputSchema": {"type": "object"}},
                        {"name": "refund", "description": "Refunds.", "inputSchema": {"type": "object"}}
                    ],
                    "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"}}
                })
                .to_string(),
            )
            .expect("scenario"),
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = [\"mcp\"]\ntimeout = \"1h\"\nshort_wait = \"0s\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"ping\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup {
            dir,
            svc,
            approval_key,
            resume_key,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn env(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", self.approval_key),
            ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC),
            ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", self.resume_key),
        ]
    }

    /// `serve --stdio` for a 2026-07-28 client with `handler`.
    async fn serve_as<H: ClientHandler>(
        &self,
        handler: H,
    ) -> (Child, RunningService<RoleClient, H>) {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in self.env() {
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
                handler,
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &self.env(), args)
    }

    /// The pending requests.
    fn pending(&self) -> usize {
        let run = self.callgate(&["approvals", "list", "--json"]);
        assert_eq!(run.code, Some(0), "approvals list: {}", run.stderr);
        serde_json::from_str::<Value>(&run.stdout)
            .expect("JSON")
            .as_array()
            .map_or(0, Vec::len)
    }

    /// The `tools/call` requests `svc` received for `tool`.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// Runs `wait`'s script until it is stored to wait, and stops `serve`:
    /// the `requestState` the client was given. At a call, the plan is
    /// approved first, so the state is the call's.
    async fn stored(&self, wait: Wait) -> String {
        let (child, client) = self.serve_as(answering_client()).await;
        let plan = input_required(once(&client, execute(wait.code())).await);
        let (message, plan_state) = the_request(&plan);
        assert!(message.contains("Plan approval needed"), "{message}");
        let state = match wait {
            Wait::Plan => plan_state,
            Wait::Call => {
                let asked = input_required(
                    once(&client, retry(execute(wait.code()), &plan_state, approve())).await,
                );
                let (message, state) = the_request(&asked);
                assert!(!message.contains("Plan approval needed"), "{message}");
                state
            }
        };
        drop(client);
        stop(child).await;
        assert_eq!(self.pending(), 1, "the run is not waiting");
        assert_eq!(self.received("ping"), wait.pings(), "{wait:?}");
        assert_eq!(self.received("refund"), 0, "{wait:?}");
        state
    }

    /// The refunds `svc` received, as their `order`s.
    fn orders(&self) -> Vec<Value> {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("refund"))
            .map(|r| r.arguments.clone().unwrap_or_default()["order"].clone())
            .collect()
    }
}

async fn stop(mut child: Child) {
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

fn execute(code: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
}

/// `state` with the character at `at` changed to another base64url one.
fn changed_at(state: &str, at: usize) -> String {
    let mut chars: Vec<char> = state.chars().collect();
    let at = at.min(chars.len() - 1);
    chars[at] = if chars[at] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

/// The real state retried: the run completes, and its one refund is `o-1`.
async fn resumes<H: ClientHandler>(
    setup: &Setup,
    client: &RunningService<RoleClient, H>,
    wait: Wait,
    state: &str,
) {
    let resumed = complete(once(client, retry(execute(wait.code()), state, approve())).await);
    let resumed = serde_json::to_value(resumed).expect("json");
    assert_ne!(
        resumed["isError"],
        json!(true),
        "{wait:?}: the real state no longer resumes: {resumed}"
    );
    assert_eq!(setup.orders(), [json!("o-1")], "{wait:?}: {resumed}");
    assert_eq!(setup.received("ping"), 1, "{wait:?}: the ping, once");
}

/// What a refused attempt must leave: nothing sent, no replay, the request
/// still pending.
fn untouched(setup: &Setup, wait: Wait, what: &str) {
    assert_eq!(
        setup.received("refund"),
        0,
        "{wait:?}: {what} sent the refund"
    );
    assert_eq!(
        setup.received("ping"),
        wait.pings(),
        "{wait:?}: {what} replayed the run"
    );
    assert_eq!(setup.pending(), 1, "{wait:?}: {what} decided the request");
}

/// One character changed, at the start, the middle and the end of the state
/// a client saw: each is refused (`invalid_answer`), starts no replay and
/// decides nothing; the real state still resumes the run.
async fn tampered(wait: Wait) {
    let setup = Setup::new(APPROVAL_KEY, RESUME_KEY);
    let state = setup.stored(wait).await;
    let (child, client) = setup.serve_as(answering_client()).await;
    for at in [0, state.len() / 2, state.len() - 1] {
        let forged = changed_at(&state, at);
        let refused =
            complete(once(&client, retry(execute(wait.code()), &forged, approve())).await);
        assert_eq!(
            code(&refused).as_deref(),
            Some("invalid_answer"),
            "{wait:?} at {at}: {refused:?}"
        );
    }
    untouched(&setup, wait, "a tampered state");
    resumes(&setup, &client, wait, &state).await;
    drop(client);
    stop(child).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_tampered_state_resumes_nothing() {
    // The state of a run that waits at its call, signed under the resume key.
    tampered(Wait::Call).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_tampered_plan_state_resumes_nothing() {
    // The state of a run that waits for its plan, signed under the approval
    // key.
    tampered(Wait::Plan).await;
}

/// An attacker runs their own `callgate` and holds a well-formed state from
/// it, signed under a key this store does not have. Presented to this
/// `serve`, it is refused as `invalid_answer`, its signature not
/// verifying, and resumes nothing; this store's own state still resumes
/// its run.
async fn foreign(wait: Wait) {
    let (approval_key, resume_key) = wait.other_keys();
    let theirs = Setup::new(approval_key, resume_key);
    let foreign = theirs.stored(wait).await;
    let ours = Setup::new(APPROVAL_KEY, RESUME_KEY);
    let state = ours.stored(wait).await;
    let (child, client) = ours.serve_as(answering_client()).await;
    let refused = complete(once(&client, retry(execute(wait.code()), &foreign, approve())).await);
    assert_eq!(
        code(&refused).as_deref(),
        Some("invalid_answer"),
        "{wait:?}: {refused:?}"
    );
    untouched(&ours, wait, "a foreign state");
    resumes(&ours, &client, wait, &state).await;
    drop(client);
    stop(child).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_state_from_another_store_resumes_nothing() {
    // The other store has another resume key and the same approval key: the
    // resume key alone tells the states apart.
    foreign(Wait::Call).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_plan_state_from_another_store_resumes_nothing() {
    // The other store has another approval key and the same resume key.
    foreign(Wait::Plan).await;
}

/// The real state, retried with another script (a refund to the attacker's
/// order). The answer is for the stored run, whose script is the one its
/// request was made for: the retry is refused (`invalid_answer`) and runs
/// nothing, and the request stays pending. The same state, retried with the
/// stored script, still runs it: its refund (`o-1`) is the one refund made.
async fn another_script(wait: Wait) {
    let setup = Setup::new(APPROVAL_KEY, RESUME_KEY);
    let state = setup.stored(wait).await;
    let (child, client) = setup.serve_as(answering_client()).await;
    let evil = "print(svc.refund(order='o-attacker'))\n";
    let refused = complete(once(&client, retry(execute(evil), &state, approve())).await);
    assert_eq!(
        code(&refused).as_deref(),
        Some("invalid_answer"),
        "{wait:?}: {refused:?}"
    );
    untouched(&setup, wait, "the retry with another script");
    resumes(&setup, &client, wait, &state).await;
    drop(client);
    stop(child).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_real_state_with_another_script_runs_only_the_stored_run() {
    another_script(Wait::Call).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_a_real_plan_state_with_another_script_runs_only_the_stored_run() {
    another_script(Wait::Plan).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_resume_resume_run_approves_nothing() {
    // `resume_run` is no answer: called while the request is pending it is
    // `approval_pending`, makes nothing and leaves the run waiting; a guessed
    // run id is `unknown_run`, as a finished run's is.
    let setup = Setup::new(APPROVAL_KEY, RESUME_KEY);
    let wait = Wait::Call;
    let _ = setup.stored(wait).await;
    let pending: Value =
        serde_json::from_str(&setup.callgate(&["approvals", "list", "--json"]).stdout)
            .expect("JSON");
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let (child, client) = setup.serve_as(answering_client()).await;
    let early = complete(
        once(
            &client,
            CallToolRequestParams::new("resume_run")
                .with_arguments(object(json!({"run_id": run_id}))),
        )
        .await,
    );
    let guessed = complete(
        once(
            &client,
            CallToolRequestParams::new("resume_run")
                .with_arguments(object(json!({"run_id": "run_00000000000000000000000000"}))),
        )
        .await,
    );
    drop(client);
    stop(child).await;
    assert_eq!(
        code(&early).as_deref(),
        Some("approval_pending"),
        "{early:?}"
    );
    assert_eq!(
        code(&guessed).as_deref(),
        Some("unknown_run"),
        "{guessed:?}"
    );
    untouched(&setup, wait, "resume_run");
}
