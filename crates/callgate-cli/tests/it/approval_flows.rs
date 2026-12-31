//! APP-005 (#217): approval channels end to end through `callgate serve`.
//! A call that a rule asks about waits for an answer. After approve it is
//! made once; after deny the model gets `approval_denied`, and after the
//! timeout `approval_expired`, and it is never made (criterion 1).
//!
//! - **Terminal** (criterion 2): `callgate approvals list`, `approve <id>`,
//!   `deny <id>` and `watch --json`, from another process, reaching `serve`
//!   through the store.
//! - **Local callback** (criterion 6, rulings 1 to 5 on #217, interface.md
//!   "Approval callback"): callgate POSTs each request, signed, to `url`;
//!   the approver POSTs a signed answer to `/approvals/<id>` on `listen`.
//! - **The first valid answer decides** (criterion 8), and the journal
//!   records the deciding channel.
//! - **No channel:** an ask is `approval_unavailable` at once (criterion 10).
//!
//! The MCP channel is in `approval_mcp.rs`. Every answer here comes within
//! a few seconds, inside the short wait that keeps a run live (gate.md,
//! "Suspension"), so the call completes in the same tool call.
//!
//! The server `svc` (a test kit stdio process) offers `refund` (a rule asks
//! about it; answers `refunded`) and `ping` (allowed; answers `pong`).

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);
/// The approval key ring: one line, a base64 key of 32 bytes.
const APPROVAL_KEY: &str = "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=";
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
/// The result key (JRN-004): 32 bytes, base64.
const RESULT_KEY: &str = "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
/// `callgate.resume-key`, 32 bytes as base64: a one-line ring (OQ3 on
/// #218).
const RESUME_KEY: &str = "cmVzdW1lLWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=";
/// `[approvals.callback] secret`'s value; the HMAC key is its bytes.
pub(crate) const CALLBACK_SECRET: &str = "cb-secret-app-005-7f3e9a1c2b4d6e8f";
/// `svc`'s credential, `secret:svc-token`, when a test's config gives `svc`
/// an `env` that refers to it: a loaded secret that redaction replaces.
pub(crate) const SVC_TOKEN: &str = "svc-token-app-005-c4d1e9b7";

/// The argument of [`Setup::marker`]'s ping.
const MARKER: &str = "#555";

fn scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "refund", "description": "Refunds an order.",
                 "inputSchema": {"type": "object", "properties": {"order": {"type": "string"}}}},
                {"name": "ping", "description": "Answers pong.",
                 "inputSchema": {"type": "object", "properties": {}}}
            ],
            "responses": {"refund": {"text": "refunded"}, "ping": {"text": "pong"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

pub(crate) struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, `ping` allowed and `refund` asked about, with
    /// `approvals` as the body of `[approvals]` and `more` after it.
    pub(crate) fn new(approvals: &str, more: &str) -> Setup {
        Setup::with_scenario(approvals, more, &scenario())
    }

    /// [`Setup::new`], with `svc` serving `scenario`, whose tools are named
    /// as [`Setup::new`]'s are.
    pub(crate) fn with_scenario(approvals: &str, more: &str, scenario: &Scenario) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(scenario);
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\n{approvals}\n\n{more}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = [{args}]\n\n\
             [[rule]]\nid = \"ping\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n\
             reason = \"Refunds need a person.\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            &[("svc", &svc)],
        );
        Setup { dir, svc }
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }

    pub(crate) fn env() -> Vec<(&'static str, &'static str)> {
        vec![
            ("CALLGATE_SECRET_CALLGATE_APPROVAL_KEY", APPROVAL_KEY),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC),
            // Approvals in use in code mode record results (JRN-004, #242).
            ("CALLGATE_SECRET_CALLGATE_RESULT_KEY", RESULT_KEY),
            // The resume key, needed by the approval key's rule (OQ3 on
            // #218; APP-006, Q3 on #280).
            ("CALLGATE_SECRET_CALLGATE_RESUME_KEY", RESUME_KEY),
            ("CALLGATE_SECRET_APPROVALS_CALLBACK", CALLBACK_SECRET),
            // `svc`'s credential, for a config that gives it one.
            ("CALLGATE_SECRET_SVC_TOKEN", SVC_TOKEN),
        ]
    }

    /// A `callgate` command in the setup's directory, with its secrets.
    pub(crate) fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Setup::env(), args)
    }

    pub(crate) async fn serve(&self) -> (Child, Client) {
        self.serve_with((), Revision::V2026_07_28).await
    }

    /// `serve --stdio`, and a client of `revision` whose handler is
    /// `handler` (the MCP channel's clients, `approval_mcp.rs`).
    pub(crate) async fn serve_with<H: ClientHandler>(
        &self,
        handler: H,
        revision: Revision,
    ) -> (Child, RunningService<RoleClient, H>) {
        self.serve_env(handler, revision, &[]).await
    }

    /// [`serve_with`](Self::serve_with), with `envs` set too: a test hook,
    /// for one.
    pub(crate) async fn serve_env<H: ClientHandler>(
        &self,
        handler: H,
        revision: Revision,
        envs: &[(&str, &str)],
    ) -> (Child, RunningService<RoleClient, H>) {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Setup::env() {
            command.env(key, value);
        }
        command.envs(envs.iter().copied());
        let mut child = command.spawn().expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(handler, transport, revision.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// The `tools/call` requests `svc` received for `tool`.
    pub(crate) fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// Where in `svc`'s log each `tools/call` of `tool` came, in order, so
    /// a test can tell whether a call reached `svc` before another (#555).
    pub(crate) fn positions(&self, tool: &str) -> Vec<usize> {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| r.index)
            .collect()
    }

    /// A marker in `svc`'s log (#555, after #488's rule for a count that
    /// must be 0): a direct `ping`, which is allowed and goes out at once,
    /// with an argument of its own; it waits for the ping's answer, so the
    /// ping is in the log, and returns where it came. A call that comes
    /// after the marker in the log reached `svc` after this moment.
    pub(crate) async fn marker(&self, client: &Client) -> usize {
        let answer = call_in_background_with(client, "ping", json!({"marker": MARKER}))
            .await
            .expect("the marker's task");
        assert!(!answer.failed(), "the marker: {}", text(&answer));
        let marked: Vec<usize> = self
            .svc
            .requests()
            .iter()
            .filter(|r| r.arguments == Some(json!({"marker": MARKER})))
            .map(|r| r.index)
            .collect();
        assert_eq!(marked.len(), 1, "the marker reached svc once: {marked:?}");
        marked[0]
    }

    /// The pending approvals, as `callgate approvals list --json` gives
    /// them.
    pub(crate) fn pending(&self) -> Vec<Value> {
        let run = self.callgate(&["approvals", "list", "--json"]);
        assert_eq!(run.code, Some(0), "approvals list: {}", run.stderr);
        let listed: Value = serde_json::from_str(&run.stdout)
            .unwrap_or_else(|e| panic!("approvals list --json is not JSON ({e}): {}", run.stdout));
        listed.as_array().cloned().expect("a JSON array")
    }

    /// Approves the plan request that comes before a script runs (APP-001,
    /// ruling on #288): its id and run id.
    pub(crate) async fn approve_plan(&self) -> (String, String) {
        crate::support::approve_plan(|args| self.callgate(args)).await
    }

    /// Waits until exactly one approval is pending, and gives it.
    pub(crate) async fn one_pending(&self) -> Value {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let pending = self.pending();
            if let [one] = pending.as_slice() {
                return one.clone();
            }
            assert!(
                pending.len() <= 1 && Instant::now() < deadline,
                "no single pending approval: {pending:?}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The `approval` records of the journal, as `runs show --json` gives
    /// them for `run_id`.
    pub(crate) fn approvals_of(&self, run_id: &str) -> Vec<Value> {
        let run = self.callgate(&["runs", "show", run_id, "--json"]);
        assert_eq!(run.code, Some(0), "runs show: {}", run.stderr);
        let shown: Value = serde_json::from_str(&run.stdout).expect("runs show --json");
        shown["approvals"].as_array().cloned().unwrap_or_default()
    }

    /// `callgate approvals watch <args>`, its stdin and stdout piped.
    pub(crate) fn watch(&self, args: &[&str]) -> Child {
        self.watch_from(args, Stdio::piped())
    }

    /// `callgate approvals watch <args>` reading `stdin`, its stdout piped.
    pub(crate) fn watch_from(&self, args: &[&str], stdin: Stdio) -> Child {
        self.watch_env(args, stdin, &[])
    }

    /// [`Setup::watch_from`] with `envs` set too: a test hook, for one.
    pub(crate) fn watch_env(&self, args: &[&str], stdin: Stdio, envs: &[(&str, &str)]) -> Child {
        let mut watch = self.watch_command(args, stdin);
        watch.envs(envs.iter().copied());
        watch.spawn().expect("start approvals watch")
    }

    /// The command of [`Setup::watch_from`], not started: for a test that
    /// reads its stderr too.
    pub(crate) fn watch_command(&self, args: &[&str], stdin: Stdio) -> Command {
        let mut watch = Command::new(env!("CARGO_BIN_EXE_callgate"));
        watch
            .args(["approvals", "watch"])
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("TMPDIR", self.path())
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Setup::env() {
            watch.env(key, value);
        }
        watch
    }

    pub(crate) fn journal_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in std::fs::read_dir(self.path()).expect("dir").flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("journal.db")
            {
                bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
            }
        }
        bytes
    }
}

pub(crate) async fn stop<H: ClientHandler>(
    mut child: Child,
    client: RunningService<RoleClient, H>,
) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// `call_tool` of `svc.<tool>` on a task of its own, so the test can answer
/// the approval while it waits.
pub(crate) fn call_in_background(client: &Client, tool: &str) -> tokio::task::JoinHandle<Answer> {
    call_in_background_with(client, tool, json!({"order": "o-1"}))
}

/// [`call_in_background`] with the tool's `arguments`.
pub(crate) fn call_in_background_with(
    client: &Client,
    tool: &str,
    arguments: Value,
) -> tokio::task::JoinHandle<Answer> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = json!({"tool": format!("svc.{tool}"), "arguments": arguments})
    else {
        unreachable!()
    };
    tokio::spawn(async move {
        let answer = tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
        )
        .await
        .expect("an answer in time");
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => Answer::Transport(error.to_string()),
        }
    })
}

/// A script on a task of its own.
pub(crate) fn script_in_background(client: &Client, code: &str) -> tokio::task::JoinHandle<Answer> {
    tool_in_background(client, "execute_code", json!({"code": code}))
}

/// callgate's own `tool` with `arguments`, on a task of its own.
pub(crate) fn tool_in_background(
    client: &Client,
    tool: &'static str,
    arguments: Value,
) -> tokio::task::JoinHandle<Answer> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        unreachable!()
    };
    tokio::spawn(async move {
        let answer = tokio::time::timeout(
            LIMIT,
            peer.call_tool(CallToolRequestParams::new(tool).with_arguments(arguments)),
        )
        .await
        .expect("an answer in time");
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => Answer::Transport(error.to_string()),
        }
    })
}

pub(crate) fn text(answer: &Answer) -> String {
    match answer {
        Answer::Result(result) => result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.text(),
    }
}

pub(crate) fn id_of(pending: &Value) -> String {
    pending["id"]
        .as_str()
        .unwrap_or_else(|| panic!("a pending approval has no id: {pending}"))
        .to_owned()
}

// --- no channel ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_without_a_channel_an_ask_is_approval_unavailable_at_once() {
    // Ruling 2 and criterion 10: empty `channels` refuses at once.
    let setup = Setup::new("channels = []", "");
    let (child, client) = setup.serve().await;
    let started = Instant::now();
    let answer = call_in_background(&client, "refund").await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_unavailable"),
        "{}",
        text(&answer)
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "it waited: {:?}",
        started.elapsed()
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

// --- the terminal ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_terminal_approves_a_waiting_call_and_it_is_made_once() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let pending = setup.one_pending().await;
    assert_eq!(pending["kind"], "call", "{pending}");
    assert!(pending.to_string().contains("svc.refund"), "{pending}");
    assert_eq!(
        setup.received("refund"),
        0,
        "the call was made before its answer"
    );
    // A refund sent before its answer could still be on its way here, so
    // the count above may pass without proving it (#555). A marker in svc's
    // log, before the answer: the refund must come after it, which is
    // checked once the call answered and the log holds it.
    let marked = setup.marker(&client).await;

    let id = id_of(&pending);
    let run = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(run.code, Some(0), "approve: {}", run.stderr);
    let answer = call.await.expect("task");
    assert!(!answer.failed(), "{}", text(&answer));
    assert_eq!(text(&answer), "refunded");
    assert_eq!(setup.received("refund"), 1, "made once");
    assert!(
        setup.positions("refund").iter().all(|&at| at > marked),
        "the refund reached svc before its answer: {:?}, the marker at {marked}",
        setup.positions("refund")
    );
    assert!(setup.pending().is_empty(), "still pending after the answer");

    // The journal records the deciding channel and the response.
    let run_id = pending["run_id"].as_str().expect("run_id").to_owned();
    stop(child, client).await;
    let approvals = setup.approvals_of(&run_id);
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["channel"], "terminal", "{approvals:?}");
    assert_eq!(approvals[0]["response"], "approved", "{approvals:?}");
    // Ruling 5 of 2026-11-10 on #217: the local user until team mode.
    assert_eq!(approvals[0]["approver"], "local", "{approvals:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_terminal_denies_a_waiting_call_and_it_is_never_made() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let run = setup.callgate(&["approvals", "deny", &id]);
    assert_eq!(run.code, Some(0), "deny: {}", run.stderr);
    let answer = call.await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_call_nobody_answers_expires_at_the_timeout() {
    // `timeout` takes effect (criterion 7): 2 s, then `approval_expired`.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"2s\"", "");
    let (child, client) = setup.serve().await;
    let started = Instant::now();
    let answer = call_in_background(&client, "refund").await.expect("task");
    let waited = started.elapsed();
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_expired"),
        "{}",
        text(&answer)
    );
    assert!(
        waited >= Duration::from_secs(2),
        "expired early, after {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(30),
        "expired late, after {waited:?}"
    );
    assert_eq!(setup.received("refund"), 0);
    assert!(
        setup.pending().is_empty(),
        "an expired approval is still pending"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_script_waits_for_its_call_approval() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    // The refund's argument is dynamic, so the plan, approved first, does
    // not approve it, and it asks when it runs (APP-001, ruling on #288).
    let script = script_in_background(
        &client,
        "print(svc.ping())\nprint(svc.refund(order='o-' + '1'))\n",
    );
    setup.approve_plan().await;
    let id = id_of(&setup.one_pending().await);
    assert_eq!(
        setup.received("ping"),
        1,
        "the script ran up to the asking call"
    );
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let answer = script.await.expect("task");
    let output = answer
        .value()
        .and_then(|v| v["output"].as_str().map(str::to_owned));
    assert_eq!(
        output.as_deref(),
        Some("pong\nrefunded\n"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_script_waits_for_its_plans_approval_before_any_call() {
    // The plan path (APP-001): the script's plan is the one request, listed
    // as `kind: "plan"` before any call is made; approved on the terminal,
    // it approves the literal refund too, so the script runs to its end
    // with no second request.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let script = script_in_background(
        &client,
        "print(svc.ping())\nprint(svc.refund(order='o-1'))\n",
    );
    let pending = setup.one_pending().await;
    assert_eq!(pending["kind"], "plan", "{pending}");
    assert_eq!(setup.received("ping"), 0, "a call before the plan's answer");
    // As in the terminal's test above (#555): the script's calls must come
    // after a marker made before the plan's answer, checked once the script
    // ended.
    let marked = setup.marker(&client).await;
    assert_eq!(
        setup
            .callgate(&["approvals", "approve", &id_of(&pending)])
            .code,
        Some(0)
    );
    let answer = script.await.expect("task");
    let output = answer
        .value()
        .and_then(|v| v["output"].as_str().map(str::to_owned));
    assert_eq!(
        output.as_deref(),
        Some("pong\nrefunded\n"),
        "{}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 1);
    assert!(setup.pending().is_empty(), "a second request");
    // The script's ping (the marker's has an argument of its own) and its
    // refund came after the marker.
    let pings: Vec<usize> = setup
        .positions("ping")
        .into_iter()
        .filter(|&at| at != marked)
        .collect();
    let calls = [pings, setup.positions("refund")].concat();
    assert!(
        calls.len() == 2 && calls.iter().all(|&at| at > marked),
        "a call reached svc before the plan's answer: {calls:?}, the marker at {marked}"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_approvals_cli_refuses_a_run_id_an_unknown_id_and_a_second_answer() {
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let pending = setup.one_pending().await;
    let id = id_of(&pending);
    let run_id = pending["run_id"].as_str().expect("run_id").to_owned();

    // A run id: refused, with a hint naming the run's pending approval.
    let run = setup.callgate(&["approvals", "approve", &run_id]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(
        run.stderr.contains(&id),
        "no hint naming {id}: {}",
        run.stderr
    );
    // An id that does not exist.
    let run = setup.callgate(&["approvals", "approve", "apr_00000000000000000000000000"]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    assert!(run.stderr.contains("unknown_approval"), "{}", run.stderr);

    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    assert!(!call.await.expect("task").failed());
    // A second answer: refused, naming the channel that decided.
    for verb in ["approve", "deny"] {
        let run = setup.callgate(&["approvals", verb, &id]);
        assert_eq!(run.code, Some(1), "{verb}: {}", run.stderr);
        assert!(
            run.stderr.contains("approval_decided") && run.stderr.contains("terminal"),
            "{verb}: {}",
            run.stderr
        );
    }
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_approvals_watch_json_shows_a_request_and_takes_its_answer() {
    // `watch --json` writes each request as one line (the callback's request
    // body) and reads answers in the same form on stdin.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut stdin = watch.stdin.take().expect("stdin");

    let call = call_in_background(&client, "refund");
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    assert_eq!(request["kind"], "call", "{request}");
    assert_eq!(request["items"][0]["tool"], "svc.refund", "{request}");
    assert!(
        request["text"]
            .as_str()
            .is_some_and(|t| t.contains("svc.refund")),
        "the request carries APP-003's text: {request}"
    );
    let id = request["id"].as_str().expect("id").to_owned();
    stdin
        .write_all(format!("{}\n", json!({"id": id, "answer": "approve"})).as_bytes())
        .await
        .expect("answer");
    let answer = call.await.expect("task");
    assert_eq!(text(&answer), "refunded", "{}", text(&answer));
    drop(stdin);
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_approvals_watch_json_refuses_what_the_callback_refuses() {
    // Ruling 4 of 2026-11-10 on #217: an answer line on stdin is parsed
    // exactly as the callback's answer is. Each line below is one the
    // listener refuses with `invalid_answer`; each leaves the request
    // pending, and `watch` reads on, so the last line, a deny, decides.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut stdin = watch.stdin.take().expect("stdin");

    let call = call_in_background(&client, "refund");
    let line = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    let request: Value = serde_json::from_str(&line).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    for refused in [
        json!({"id": id, "answer": "approve", "note": "fine"}),
        json!({"answer": "approve"}),
        json!({"id": "apr_other", "answer": "approve"}),
        json!({"id": id, "answer": "grant", "item": 1, "scope": "run",
               "constraints": {"amount": 5}}),
    ] {
        stdin
            .write_all(format!("{refused}\n").as_bytes())
            .await
            .expect("a refused line");
    }
    stdin
        .write_all(format!("{}\n", json!({"id": id, "answer": "deny"})).as_bytes())
        .await
        .expect("the deny");
    let answer = call.await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_denied"),
        "a refused line decided the request: {}",
        text(&answer)
    );
    assert_eq!(setup.received("refund"), 0);
    drop(stdin);
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_interactive_watch_escapes_what_it_shows() {
    // Ruling 4 of 2026-11-10 on #217: the interactive `watch` shows APP-003's
    // text through `callgate_proto::text`. An argument the model chose holds
    // a terminal escape that clears the screen and a bell; the approver's
    // terminal must get them escaped (`\u{1b}`), never raw.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&[]);
    let mut stdout = watch.stdout.take().expect("stdout");
    let _stdin = watch.stdin.take().expect("stdin");

    let call = call_in_background_with(&client, "refund", json!({"order": "o-1\u{1b}[2J\u{7}"}));
    let mut shown = Vec::new();
    let deadline = Instant::now() + LIMIT;
    let mut chunk = [0u8; 4096];
    while !(contains(&shown, "svc.refund") && contains(&shown, "\\u{1b}[2J"))
        && Instant::now() < deadline
    {
        match tokio::time::timeout(Duration::from_millis(500), stdout.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => shown.extend_from_slice(&chunk[..n]),
            Err(_) => {}
        }
    }
    let printed = String::from_utf8_lossy(&shown).into_owned();
    assert!(
        contains(&shown, "svc.refund"),
        "watch showed no request: {printed:?}"
    );
    assert!(
        contains(&shown, "\\u{1b}[2J") && contains(&shown, "\\u{7}"),
        "the escape is not shown escaped: {printed:?}"
    );
    assert!(
        !shown.contains(&0x1b) && !shown.contains(&0x07),
        "watch wrote a raw control character: {printed:?}"
    );

    let id = id_of(&setup.one_pending().await);
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
}

pub(crate) fn contains(bytes: &[u8], needle: &str) -> bool {
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

// --- how `watch` ends (#412) -----------------------------------------------------------------

/// How long `watch` may take to end once its input ends or a signal reaches
/// it: far more than it needs, for a loaded machine.
const ENDS_WITHIN: Duration = Duration::from_secs(20);

/// The lines `watch --json` prints.
type Printed = tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>;

/// `watch`'s exit status, once it ends within [`ENDS_WITHIN`] after `what`.
async fn ended(watch: &mut Child, what: &str) -> std::process::ExitStatus {
    match tokio::time::timeout(ENDS_WITHIN, watch.wait()).await {
        Ok(status) => status.expect("wait for watch"),
        Err(_) => {
            let _ = watch.start_kill();
            let _ = watch.wait().await;
            panic!("watch did not end within {ENDS_WITHIN:?} after {what}");
        }
    }
}

/// The next request `watch --json` prints, within [`LIMIT`].
async fn next_request(printed: &mut Printed) -> Value {
    let line = tokio::time::timeout(LIMIT, printed.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    serde_json::from_str(&line).unwrap_or_else(|e| panic!("not a JSON request ({e}): {line}"))
}

/// Every line `watch` printed after the last one read, once it has ended.
async fn the_rest(printed: &mut Printed) -> Vec<String> {
    let mut rest = Vec::new();
    while let Some(line) = tokio::time::timeout(LIMIT, printed.next_line())
        .await
        .expect("stdout closed in time")
        .expect("read")
    {
        rest.push(line);
    }
    rest
}

/// A call's outcome: its error code, or its text when it succeeded.
fn outcome(answer: &Answer) -> String {
    answer.error_code().unwrap_or_else(|| text(answer))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_ends_with_exit_0_when_its_stdin_ends() {
    // #412, criterion 1: a program that drives `watch --json` ends it by
    // closing its stdin, and gets 0. Nothing is pending here, and nothing
    // was read.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&["--json"]);
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    drop(watch.stdin.take().expect("stdin"));
    let status = ended(&mut watch, "its stdin ended").await;
    assert_eq!(status.code(), Some(0), "watch --json: {status}");
    assert_eq!(the_rest(&mut printed).await, Vec::<String>::new());
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_applies_every_answer_it_read_before_its_stdin_ended() {
    // #412, criteria 1 and 2: two answers are written and stdin is closed at
    // once after them, the last answer with no newline (`read_lines` passes
    // it on as a line). Each is applied before `watch --json` exits 0: read
    // as soon as it has exited, the store holds both, so nothing is pending,
    // and each call has the outcome its answer gave.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&["--json"]);
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut stdin = watch.stdin.take().expect("stdin");

    let first = call_in_background_with(&client, "refund", json!({"order": "o-1"}));
    let second = call_in_background_with(&client, "refund", json!({"order": "o-2"}));
    let approved = id_of(&next_request(&mut printed).await);
    let denied = id_of(&next_request(&mut printed).await);
    stdin
        .write_all(
            format!(
                "{}\n{}",
                json!({"id": approved, "answer": "approve"}),
                json!({"id": denied, "answer": "deny"})
            )
            .as_bytes(),
        )
        .await
        .expect("the answers");
    drop(stdin);
    let status = ended(&mut watch, "its stdin ended").await;
    assert_eq!(status.code(), Some(0), "watch --json: {status}");
    let pending = setup.pending();
    assert!(
        pending.is_empty(),
        "an answer read before the end was not applied by the exit: {pending:?}"
    );
    assert_eq!(the_rest(&mut printed).await, Vec::<String>::new());

    let mut outcomes = vec![
        outcome(&first.await.expect("task")),
        outcome(&second.await.expect("task")),
    ];
    outcomes.sort();
    assert_eq!(outcomes, ["approval_denied", "refunded"]);
    assert_eq!(setup.received("refund"), 1, "made once, for the approval");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_request_made_after_watch_json_ended_is_not_decided_by_it() {
    // #412: stdin is closed and `watch --json` has exited before the request
    // is made, as a program that needs "nothing more will be printed" waits
    // for it to exit (criterion 3 as reworded on #414). The request is not
    // printed, and the end of input does not decide it: it stays pending for
    // another channel. What `watch` does between the end of its stdin and
    // its reading of it is pinned by
    // `…prints_no_request_its_store_read_found_once_its_stdin_ended` and
    // `…started_with_its_stdin_at_its_end_exits_0_and_decides_nothing`.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&["--json"]);
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    drop(watch.stdin.take().expect("stdin"));
    let status = ended(&mut watch, "its stdin ended").await;
    assert_eq!(status.code(), Some(0), "watch --json: {status}");

    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    assert_eq!(
        the_rest(&mut printed).await,
        Vec::<String>::new(),
        "watch --json printed a request after its stdin ended"
    );
    let pending = setup.pending();
    assert_eq!(pending.len(), 1, "the end of input decided the request");
    assert_eq!(id_of(&pending[0]), id);

    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_started_with_its_stdin_at_its_end_exits_0_and_decides_nothing() {
    // #412, as reworded on #414 (the architect's ruling (2), 7968435096): a
    // request is pending, and `watch --json` starts with stdin already at
    // its end (`/dev/null`). Its first look at the store can come before
    // its reader has read the end, so the request may be printed: a race
    // between two threads that no check in `watch` closes. What is promised
    // does not depend on it, and that is what this test asserts: `watch`
    // exits 0, prints nothing but at most that one request, and decides
    // nothing, so the request stays pending until another channel answers.
    // Measured on 22 Dec, `--stress-count 50` at a 1-minute load of 8.0 to
    // 7.6: 48 passes printed nothing and 2 printed the pending request. The
    // tester's run of the same start at load 12 printed it in 8 of 40.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);

    let mut watch = setup.watch_from(&["--json"], Stdio::null());
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let status = ended(&mut watch, "it started with its stdin at its end").await;
    assert_eq!(status.code(), Some(0), "watch --json: {status}");
    match the_rest(&mut printed).await.as_slice() {
        [] => eprintln!("watch --json printed: nothing"),
        [line] => {
            let request: Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("not a JSON request ({e}): {line}"));
            assert_eq!(id_of(&request), id, "watch --json printed another request");
            eprintln!("watch --json printed: the pending request");
        }
        more => panic!("watch --json printed more than the pending request: {more:?}"),
    }
    let pending = setup.pending();
    assert_eq!(pending.len(), 1, "the end of input decided the request");
    assert_eq!(id_of(&pending[0]), id);

    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_prints_no_request_its_store_read_found_once_its_stdin_ended() {
    // #412, criterion 3, in its window (the tester's review of #414 and the
    // ruling there): stdin ends while `watch --json` is in a read of the
    // store that found a pending request. That request is not printed:
    // nothing could answer it. `watch` is held right after the read
    // (`hold:new_requests`, test-hooks builds only), stdin is closed, and
    // the hold is released. `watch` exits 0 with no request line, and the
    // request stays pending.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let id = id_of(&setup.one_pending().await);
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:new_requests:{}", hold.display());
    let mut watch = setup.watch_env(
        &["--json"],
        Stdio::piped(),
        &[("CALLGATE_TEST_STORE", hook.as_str())],
    );
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let stdin = watch.stdin.take().expect("stdin");

    // Its first look at the store, which finds the request, is held.
    let held = hold.join("new_requests-held");
    let deadline = Instant::now() + ENDS_WITHIN;
    while !held.exists() {
        assert!(
            Instant::now() < deadline,
            "watch did not reach its store read"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop(stdin);
    // The reader sees the end as soon as it runs; this only gives it time
    // to run on a loaded machine. Were it slower still, the request would
    // be printed and this test would fail: it cannot pass by being slow.
    tokio::time::sleep(Duration::from_secs(1)).await;
    std::fs::write(hold.join("new_requests-release"), b"").expect("release");

    let status = ended(&mut watch, "its stdin ended in its store read").await;
    assert_eq!(status.code(), Some(0), "watch --json: {status}");
    let rest = the_rest(&mut printed).await;
    assert_eq!(
        rest,
        Vec::<String>::new(),
        "watch --json printed what its store read found after its stdin ended"
    );
    let pending = setup.pending();
    assert_eq!(pending.len(), 1, "the end of input decided the request");
    assert_eq!(id_of(&pending[0]), id);

    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    stop(child, client).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_ends_on_sigterm_with_143_and_on_sigint_with_130() {
    // #412, criterion 4: SIGTERM and SIGINT end `watch --json` at once, its
    // stdin still open, with 128 and the signal's number as a shell reports
    // a process a signal ended (143, 130), as `tools` and `doctor` do, and
    // the shared `interrupted` error as the `--json` document. A signal
    // decides nothing: the request shown stays pending. An answer being
    // applied when the signal comes is finished first, because the loop
    // does not poll the signal while it applies an answer; that holds by
    // the loop's structure, and this test does not show it (the tester's
    // review of #414).
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    for (signal, code) in [("TERM", 143), ("INT", 130)] {
        let mut watch = setup.watch(&["--json"]);
        let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
        let _stdin = watch.stdin.take().expect("stdin");
        // A request shown: `watch` is in its loop, its handlers in place.
        let request = next_request(&mut printed).await;
        assert_eq!(request["kind"], "call", "{request}");
        let pid = watch.id().expect("a pid").to_string();
        let sent = std::process::Command::new("kill")
            .args([format!("-{signal}"), pid])
            .status()
            .expect("run kill");
        assert!(sent.success(), "kill -{signal}: {sent}");
        let status = ended(&mut watch, &format!("SIG{signal}")).await;
        assert_eq!(status.code(), Some(code), "SIG{signal}: {status}");
        let rest = the_rest(&mut printed).await;
        let [document] = rest.as_slice() else {
            panic!("SIG{signal}: not one document after the request: {rest:?}")
        };
        let document: Value = serde_json::from_str(document).expect("a JSON document");
        assert_eq!(document["error"]["code"], "interrupted", "{document}");
        assert_eq!(setup.pending().len(), 1, "SIG{signal} decided the request");
    }

    let id = id_of(&setup.one_pending().await);
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    stop(child, client).await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_watch_json_exits_1_when_its_stdin_cannot_be_read() {
    // #412: only the end of input is an end as asked. Input that cannot be
    // read (a directory: reading it fails with EISDIR) ends `watch --json`
    // with 1 and `io_error`, so a program can tell the two apart.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let directory = std::fs::File::open(setup.path()).expect("open the directory");
    let mut watch = setup.watch_from(&["--json"], Stdio::from(directory));
    let mut printed = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let status = ended(&mut watch, "its stdin failed").await;
    assert_eq!(status.code(), Some(1), "watch --json: {status}");
    let rest = the_rest(&mut printed).await;
    let [document] = rest.as_slice() else {
        panic!("not one document: {rest:?}")
    };
    let document: Value = serde_json::from_str(document).expect("a JSON document");
    assert_eq!(document["error"]["code"], "io_error", "{document}");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_interactive_watch_ends_at_its_next_question_once_its_input_ended() {
    // #412, criterion 5: the interactive `watch` is unchanged, and this pins
    // what it does at the end of its input. It watches on, then shows the
    // next request and its question, finds no answer, and exits 0, leaving
    // the request pending.
    let setup = Setup::new("channels = [\"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve().await;
    let mut watch = setup.watch(&[]);
    let mut stdout = watch.stdout.take().expect("stdout");
    drop(watch.stdin.take().expect("stdin"));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        watch.try_wait().expect("try_wait").is_none(),
        "the interactive watch ended before it asked anything"
    );

    let call = call_in_background(&client, "refund");
    let status = ended(&mut watch, "its question found no input").await;
    assert_eq!(status.code(), Some(0), "watch: {status}");
    let mut shown = String::new();
    tokio::time::timeout(LIMIT, stdout.read_to_string(&mut shown))
        .await
        .expect("stdout closed in time")
        .expect("read");
    assert!(
        shown.contains("svc.refund"),
        "watch showed no request: {shown:?}"
    );
    // A direct call is a run of its own, so its grant is for its
    // conversation (F7 of the review of #289).
    assert!(
        shown.contains("[a]pprove, [d]eny, [g]rant for this conversation, [s]kip? "),
        "watch asked nothing: {shown:?}"
    );
    let pending = setup.pending();
    assert_eq!(pending.len(), 1, "the end of input decided the request");

    assert_eq!(
        setup
            .callgate(&["approvals", "deny", &id_of(&pending[0])])
            .code,
        Some(0)
    );
    let answer = call.await.expect("task");
    assert_eq!(answer.error_code().as_deref(), Some("approval_denied"));
    stop(child, client).await;
}

// --- the local callback ------------------------------------------------------------------------

/// HMAC-SHA256 of `message` under `key`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after 1970")
        .as_secs()
}

/// `Callgate-Signature` for `body` in `direction` at `t`.
pub(crate) fn signature(direction: &str, t: u64, body: &[u8]) -> String {
    let mut message = format!("{direction}.{t}.").into_bytes();
    message.extend_from_slice(body);
    format!(
        "t={t},v1={}",
        hex(&hmac_sha256(CALLBACK_SECRET.as_bytes(), &message))
    )
}

/// A request the callback receiver got: its headers (lower-cased names)
/// and body.
#[derive(Clone, Debug)]
pub(crate) struct Delivered {
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Delivered {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// The approver's screen: an HTTP server on loopback that records each
/// POST and answers 500 to the first `fail_first`, then 204.
pub(crate) struct Receiver {
    pub(crate) url: String,
    got: Arc<Mutex<Vec<Delivered>>>,
}

pub(crate) async fn read_http(
    stream: &mut TcpStream,
) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buffer.extend_from_slice(&chunk[..n]);
        if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
    };
    let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let first = lines.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buffer[head_end + 4..].to_vec();
    while body.len() < length {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some((first, headers, body))
}

pub(crate) async fn receiver(fail_first: usize) -> Receiver {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/approvals", listener.local_addr().expect("addr"));
    let got = Arc::new(Mutex::new(Vec::new()));
    let failures = Arc::new(AtomicUsize::new(fail_first));
    let recorded = got.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let recorded = recorded.clone();
            let failures = failures.clone();
            tokio::spawn(async move {
                let Some((_, headers, body)) = read_http(&mut stream).await else {
                    return;
                };
                recorded
                    .lock()
                    .expect("lock")
                    .push(Delivered { headers, body });
                let fail = failures
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok();
                let response = if fail {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    Receiver { url, got }
}

impl Receiver {
    /// Waits for the `n`th delivery (from 1) and gives it.
    pub(crate) async fn delivery(&self, n: usize) -> Delivered {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(found) = self.got.lock().expect("lock").get(n - 1) {
                return found.clone();
            }
            assert!(Instant::now() < deadline, "no delivery {n} in 30 s");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// A free loopback port, for `listen`.
pub(crate) fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

/// A raw HTTP POST to `addr`: its status and body. `host` replaces the
/// `Host` header, and `extra` adds headers.
pub(crate) async fn post(
    addr: &str,
    path: &str,
    host: Option<&str>,
    extra: &[(&str, String)],
    body: &[u8],
) -> (u16, Value) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut stream = loop {
        match TcpStream::connect(addr).await {
            Ok(stream) => break stream,
            Err(error) => {
                assert!(Instant::now() < deadline, "cannot reach {addr}: {error}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    };
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n",
        host.unwrap_or(addr),
        body.len()
    );
    for (name, value) in extra {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await.expect("write");
    stream.write_all(body).await.expect("write");
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    let text = String::from_utf8_lossy(&response).into_owned();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("not an HTTP response: {text:?}"));
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    (status, serde_json::from_str(body).unwrap_or(Value::Null))
}

/// A signed answer POSTed to `/approvals/<id>` on `listen`.
pub(crate) async fn answer(listen: &str, id: &str, body: &Value) -> (u16, Value) {
    let bytes = body.to_string().into_bytes();
    let signed = signature("answer", now_s(), &bytes);
    post(
        listen,
        &format!("/approvals/{id}"),
        None,
        &[("Callgate-Signature", signed)],
        &bytes,
    )
    .await
}

pub(crate) fn callback_setup(
    receiver: &Receiver,
    listen: &str,
    channels: &str,
    timeout: &str,
) -> Setup {
    Setup::new(
        &format!("channels = {channels}\ntimeout = {timeout:?}"),
        &format!(
            "[approvals.callback]\nurl = {:?}\nlisten = {listen:?}\nsecret = \"secret:approvals-callback\"\n",
            receiver.url
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_callback_gets_a_signed_request_and_its_answer_decides() {
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");

    let delivered = receiver.delivery(1).await;
    // Signed for the `request` direction, within 5 minutes of now.
    let header = delivered
        .header("callgate-signature")
        .expect("a Callgate-Signature header");
    let t: u64 = header
        .split(',')
        .find_map(|part| part.strip_prefix("t="))
        .and_then(|t| t.parse().ok())
        .expect("t=");
    assert!(now_s().abs_diff(t) < 300, "{header}");
    assert_eq!(
        header,
        signature("request", t, &delivered.body),
        "a bad signature"
    );
    assert!(delivered.body.len() <= 1024 * 1024);
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    assert_eq!(request["kind"], "call", "{request}");
    assert_eq!(request["items"][0]["tool"], "svc.refund", "{request}");
    assert!(request["items"][0]["args_hash"].is_string(), "{request}");
    assert!(
        request["run_id"].is_string() && request["expires_at"].is_string(),
        "{request}"
    );
    assert!(
        request["text"]
            .as_str()
            .is_some_and(|t| t.contains("svc.refund")),
        "{request}"
    );
    assert_eq!(setup.received("refund"), 0);

    let id = request["id"].as_str().expect("id").to_owned();
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    let result = call.await.expect("task");
    assert_eq!(text(&result), "refunded", "{}", text(&result));
    assert_eq!(setup.received("refund"), 1);

    // A second answer: 409, `approval_decided`.
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    assert_eq!(
        (status, body["code"].clone()),
        (409, json!("approval_decided")),
        "{body}"
    );

    let run_id = request["run_id"].as_str().expect("run_id").to_owned();
    stop(child, client).await;
    let approvals = setup.approvals_of(&run_id);
    assert_eq!(approvals[0]["channel"], "callback", "{approvals:?}");
    // Ruling 5 of 2026-11-10 on #217: the callback is the operator's own
    // screen, so its approver is `callback`.
    assert_eq!(approvals[0]["approver"], "callback", "{approvals:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_callback_listener_refuses_what_it_must() {
    // interface.md's table of the listener's answers, against one pending
    // approval, which every refusal leaves pending.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let path = format!("/approvals/{id}");
    let approve = json!({"id": id, "answer": "approve"})
        .to_string()
        .into_bytes();
    let signed = |direction: &str, t: u64, body: &[u8]| -> Vec<(&'static str, String)> {
        vec![("Callgate-Signature", signature(direction, t, body))]
    };

    let mut refusals: Vec<(&str, u16, Value)> = Vec::new();
    let (s, b) = post(&listen, &path, None, &[], &approve).await;
    refusals.push(("no signature", s, b));
    let (s, b) = post(
        &listen,
        &path,
        None,
        &[(
            "Callgate-Signature",
            format!("t={},v1={}", now_s(), "0".repeat(64)),
        )],
        &approve,
    )
    .await;
    refusals.push(("a bad signature", s, b));
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("answer", now_s() - 600, &approve),
        &approve,
    )
    .await;
    refusals.push(("a t ten minutes old", s, b));
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("request", now_s(), &approve),
        &approve,
    )
    .await;
    refusals.push(("signed as a request", s, b));
    let other = json!({"id": "apr_other", "answer": "approve"})
        .to_string()
        .into_bytes();
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("answer", now_s(), &other),
        &other,
    )
    .await;
    refusals.push(("an id other than the path's", s, b));
    let no_id = json!({"answer": "approve"}).to_string().into_bytes();
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("answer", now_s(), &no_id),
        &no_id,
    )
    .await;
    refusals.push(("no id", s, b));
    // A key that was not offered: a grant constrains by key, so another
    // value for an offered key is taken (finding 6 of the architect's review
    // of #273), but a key the call does not have is refused.
    let constraint = json!({"id": id, "answer": "grant", "item": 1, "scope": "run",
                            "constraints": {"amount": 5}})
    .to_string()
    .into_bytes();
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("answer", now_s(), &constraint),
        &constraint,
    )
    .await;
    refusals.push(("a constraint key not offered", s, b));
    // An answer is untrusted, so it is parsed strictly: a field the answer
    // form does not have is refused, not ignored (ruling 2 of 2026-11-10 on
    // #217, which ruling 4 gives the callback's parser too).
    let unknown_field = json!({"id": id, "answer": "approve", "note": "fine"})
        .to_string()
        .into_bytes();
    let (s, b) = post(
        &listen,
        &path,
        None,
        &signed("answer", now_s(), &unknown_field),
        &unknown_field,
    )
    .await;
    refusals.push(("a field the answer form does not have", s, b));
    for (what, status, body) in &refusals {
        assert_eq!(
            (*status, body["code"].clone()),
            (400, json!("invalid_answer")),
            "{what}: {body}"
        );
        assert!(body["message"].is_string(), "{what}: {body}");
    }

    let (s, b) = post(
        &listen,
        &path,
        Some("evil.example:80"),
        &signed("answer", now_s(), &approve),
        &approve,
    )
    .await;
    assert_eq!(
        (s, b["code"].clone()),
        (403, json!("forbidden")),
        "a foreign Host: {b}"
    );
    let mut with_origin = signed("answer", now_s(), &approve);
    with_origin.push(("Origin", "http://127.0.0.1:1".to_owned()));
    let (s, b) = post(&listen, &path, None, &with_origin, &approve).await;
    assert_eq!(
        (s, b["code"].clone()),
        (403, json!("forbidden")),
        "an Origin: {b}"
    );

    let unknown = json!({"id": "apr_00000000000000000000000000", "answer": "approve"})
        .to_string()
        .into_bytes();
    let (s, b) = post(
        &listen,
        "/approvals/apr_00000000000000000000000000",
        None,
        &signed("answer", now_s(), &unknown),
        &unknown,
    )
    .await;
    assert_eq!(
        (s, b["code"].clone()),
        (404, json!("unknown_approval")),
        "{b}"
    );

    let big = format!(
        "{{\"id\":\"{id}\",\"answer\":\"approve\",\"pad\":\"{}\"}}",
        "x".repeat(70 * 1024)
    )
    .into_bytes();
    let (s, b) = post(&listen, &path, None, &signed("answer", now_s(), &big), &big).await;
    assert_eq!(
        (s, b["code"].clone()),
        (413, json!("answer_too_large")),
        "{b}"
    );

    // Every refusal left the approval pending: nothing was sent, and a valid
    // deny now decides it.
    assert_eq!(setup.received("refund"), 0);
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    assert_eq!(status, 204, "{body}");
    let result = call.await.expect("task");
    assert_eq!(
        result.error_code().as_deref(),
        Some("approval_denied"),
        "{}",
        text(&result)
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_failed_delivery_is_retried_and_journaled() {
    // The receiver answers 500 twice, then 204: callgate retries (1 s, then
    // 2 s) and journals each failure (ruling 5).
    let receiver = receiver(2).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let first = receiver.delivery(1).await;
    let third = receiver.delivery(3).await;
    assert_eq!(first.body, third.body, "a retry is the same request");
    let request: Value = serde_json::from_slice(&third.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    assert_eq!(
        answer(&listen, &id, &json!({"id": id, "answer": "approve"}))
            .await
            .0,
        204
    );
    assert_eq!(text(&call.await.expect("task")), "refunded");
    stop(child, client).await;
    let journal = setup.journal_bytes();
    let failures = journal
        .windows(b"approval_delivery_failed".len())
        .filter(|w| *w == b"approval_delivery_failed")
        .count();
    assert!(
        failures >= 2,
        "{failures} delivery failures journaled, not 2"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_first_answer_decides_across_channels() {
    // Criterion 8: the terminal answers first; the callback's later answer
    // is `approval_decided`, and the journal names the terminal.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"terminal\", \"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    assert_eq!(setup.callgate(&["approvals", "deny", &id]).code, Some(0));
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(
        (status, body["code"].clone()),
        (409, json!("approval_decided")),
        "{body}"
    );
    let result = call.await.expect("task");
    assert_eq!(
        result.error_code().as_deref(),
        Some("approval_denied"),
        "{}",
        text(&result)
    );
    assert_eq!(setup.received("refund"), 0);
    let run_id = request["run_id"].as_str().expect("run_id").to_owned();
    stop(child, client).await;
    let approvals = setup.approvals_of(&run_id);
    assert_eq!(approvals[0]["channel"], "terminal", "{approvals:?}");
    assert_eq!(approvals[0]["response"], "denied", "{approvals:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_invalid_grant_entry_refuses_the_whole_answer() {
    // The ruling of 2026-11-09 on #217: `approve` with `grants` is checked
    // whole. One bad entry (an item the request does not have) makes the
    // answer `invalid_answer`; nothing is applied, and the request stays
    // pending for a valid answer.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let mixed = json!({"id": id, "answer": "approve", "grants": [
        {"item": 1, "scope": "run", "constraints": {"order": "o-1"}},
        {"item": 7, "scope": "run", "constraints": {}}
    ]});
    let (status, body) = answer(&listen, &id, &mixed).await;
    assert_eq!(
        (status, body["code"].clone()),
        (400, json!("invalid_answer")),
        "{body}"
    );
    assert_eq!(setup.received("refund"), 0);
    // So is a grant entry for the same item twice.
    let twice = json!({"id": id, "answer": "approve", "grants": [
        {"item": 1, "scope": "run", "constraints": {}},
        {"item": 1, "scope": "run", "constraints": {}}
    ]});
    let (status, body) = answer(&listen, &id, &twice).await;
    assert_eq!(
        (status, body["code"].clone()),
        (400, json!("invalid_answer")),
        "{body}"
    );
    // Still pending: a valid answer decides it.
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(status, 204, "{body}");
    assert_eq!(text(&call.await.expect("task")), "refunded");
    stop(child, client).await;
}

// --- criterion 9: the answer parser is fuzzed -----------------------------------------------

#[test]
fn app_005_the_answer_parser_has_a_fuzz_target() {
    let targets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/fuzz_targets");
    let found: Vec<PathBuf> = std::fs::read_dir(&targets)
        .expect("fuzz/fuzz_targets")
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            std::fs::read_to_string(path).is_ok_and(|text| {
                text.lines()
                    .any(|line| line.starts_with("//! fuzzes:") && line.contains("Answer"))
            })
        })
        .collect();
    assert!(
        !found.is_empty(),
        "no fuzz target says it fuzzes an approval answer (`//! fuzzes: …Answer`)"
    );
}

// --- #272 (TRU-003 for APP-003 and APP-005): the token, key-ring and requestState parsers ---

#[test]
fn tru_003_the_approval_parsers_have_fuzz_targets_with_seeds() {
    // #272: the approval token parser (`v1.<key id>.<base64url tag>`), the
    // key-ring parser (1 to 8 lines, strict RFC 3339 expiries) and the MCP
    // channel's `requestState` parser (`Approver::verified`) read untrusted
    // or external input. Each has a target that says what it fuzzes (so
    // `cargo xtask check-fuzz` holds its type marked `UntrustedParser`),
    // bounds what one input may allocate, has seeds of every class the
    // issue names, and is in testing.md's Fuzzing table.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let testing =
        std::fs::read_to_string(root.join("docs/engineering/testing.md")).expect("testing.md");
    let mut wrong = Vec::new();
    for (target, seeds) in [
        // A valid token, and #241's malformed classes: no version, another
        // version, a missing or empty part, bad base64url, a tag too short
        // or too long.
        ("approval_token", 6),
        // Rings of one and of 8 lines, a 9th line, each expiry form (none,
        // `Z`, an offset) and a time that is not RFC 3339.
        ("key_ring", 5),
        // Valid, tampered, expired, oversized and of the wrong purpose.
        ("request_state", 5),
    ] {
        let file = root.join(format!("fuzz/fuzz_targets/{target}.rs"));
        let Ok(text) = std::fs::read_to_string(&file) else {
            wrong.push(format!("{target}: no fuzz/fuzz_targets/{target}.rs"));
            continue;
        };
        if !text
            .lines()
            .take_while(|line| line.starts_with("//!"))
            .any(|line| line.starts_with("//! fuzzes: "))
        {
            wrong.push(format!("{target}: no `//! fuzzes:` line"));
        }
        if !text.contains("#[global_allocator]") {
            wrong.push(format!(
                "{target}: no allocation bound (`#[global_allocator]`)"
            ));
        }
        let found = std::fs::read_dir(root.join(format!("fuzz/seeds/{target}")))
            .map(|entries| entries.flatten().count())
            .unwrap_or(0);
        if found < seeds {
            wrong.push(format!("{target}: {found} seeds, fewer than {seeds}"));
        }
        if !testing
            .lines()
            .any(|line| line.starts_with(&format!("| `{target}` |")))
        {
            wrong.push(format!("{target}: not in testing.md's Fuzzing table"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
