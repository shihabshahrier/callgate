//! #390 (APP-002): a direct call that outlasts the short wait is stored as
//! a one-call run and answers `approval_pending`; the identical call
//! resumes it. Owed by the ruling of 2026-11-09 on #214 (`approval_pending`
//! on every path) and the Q3 answer on #280 ("the identical direct call
//! that resumes a one-call run").
//!
//! - **Criterion 1:** past `[approvals] short_wait`, a `call_tool` or
//!   passthrough call answers `approval_pending` in the standard error
//!   shape, `details` `{approval_id, run_id, expires_at}`; `next` names
//!   `resume_run` on the code-mode surface and the identical call on the
//!   passthrough surface (which offers no `resume_run`). An answer within
//!   the short wait continues the call live.
//! - **Criterion 2:** the same tool, the same canonical arguments and the
//!   same user, in the same conversation, joins the stored run by #368's
//!   rules for a resubmitted script. Phase 2 has one local principal, so
//!   "the same user" is not varied here.
//! - **Criterion 3:** a retry with no conversation id joins nothing. Tested
//!   with a stateless 2026-07-28 HTTP request, whose minted id no earlier
//!   request had. A stdio session's minted conversation is asked about on
//!   #390.
//! - **Criterion 4:** `resume_run(run_id)` of a `call_tool` run.
//! - **Criterion 5:** `app_002_approval_pending_details_on_every_path`.
//! - **Criterion 6:** the call's key is a keyed MAC, and its arguments are
//!   sealed: with `[journal] redact = ["args.order"]` the store holds
//!   neither the value nor an unkeyed hash of it, and the key differs
//!   between stores with different keys.
//! - **Criterion 7:** a retry and `resume_run` racing on two `serve`
//!   processes send the call once.
//! - **Criterion 8:** listed as a waiting run; its result taints its
//!   conversation as a live call's does; it takes its budget once. Since
//!   the merge of main: a refused stored call is ended by the sweep (on its
//!   timer, and at start) and counts once (APP-008); no sweep ends a call
//!   its process still runs (`live_until_ms`, `may_run`, #291); a call
//!   waiting live is released by a graceful stop (#383). Items 2 and 4 of
//!   the architect's read of #396 at `e838de3c`: a resume of a one-call
//!   run that lands once the stop began claims nothing (#383, criterion
//!   7), and a claimer whose call the stop refused ends nothing (ruling
//!   8016361679); the sweep journals a given-back call's answer once.
//!   Items 1 and 2 of the read at `0507dcb3`: so does a claimer the stop
//!   meets where its call begins, and a live call approved after the stop
//!   began, which also gives its spend back.
//! - **Criterion 9:** gate.md no longer says a direct call waits live.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ClientConfig, MetaObject, RequestMetaObject};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};

use crate::approval_flows::stop as stop_answering;
use crate::approval_mcp::{
    answering_client, approve, complete, input_required, object, once, retry, texts, the_request,
};
use crate::support::journal_entries;

const LIMIT: Duration = Duration::from_secs(60);
/// A call past a `0s` short wait answers at once once it is stored; today
/// it waits live for `[approvals] timeout` (an hour), so it misses this.
const PAST_THE_SHORT_WAIT: Duration = Duration::from_secs(20);
const META_KEY: &str = "io.callgate/conversation";

/// A script that asks before its refund. The refund sits in a loop of one,
/// so the plan the preview asks for first does not cover it and it asks
/// when it runs (APP-001, ruling on #288, as `durable_resume` does).
const SCRIPT: &str = "svc.ping()\nfor _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n";

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("ping"), tool("refund"), tool("send"), tool("transfer")],
            "responses": {
                "ping": {"text": "pong"},
                "refund": {"text": "refunded"},
                "send": {"text": "sent"},
                "transfer": {"delayed": {"delay_ms": 5000, "then": {"text": "transferred"}}}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `mode` (`code` or `passthrough`), the terminal channel with
    /// `short_wait` and an hour's timeout, `svc.refund` asked about,
    /// everything else allowed.
    fn new(mode: &str, short_wait: &str) -> Setup {
        Setup::with(mode, short_wait, "")
    }

    /// As [`Setup::new`], with `more` at the end of the config.
    fn with(mode: &str, short_wait: &str, more: &str) -> Setup {
        Setup::serving(&svc(), mode, short_wait, more)
    }

    /// As [`Setup::with`], in front of the server `scenario`.
    fn serving(scenario: &Scenario, mode: &str, short_wait: &str, more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = [\"terminal\"]\nshort_wait = {short_wait:?}\ntimeout = \"1h\"\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[label]]\ntools = [\"svc.*\"]\nadd = []\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n\n{more}\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command(&self, args: &[&str]) -> Command {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(crate::approval_flows::Setup::env())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        command
    }

    async fn serve(&self) -> (Child, Client) {
        self.serve_with(&[]).await
    }

    /// As [`Setup::serve`], with `env` over the setup's.
    async fn serve_with(&self, env: &[(&str, &str)]) -> (Child, Client) {
        let mut child = self
            .command(&["serve", "--stdio"])
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// `serve --http` on a free port: the process and its URL.
    async fn serve_http(&self) -> (Child, String) {
        let mut child = self
            .command(&["serve", "--http", "127.0.0.1:0"])
            .stdin(Stdio::null())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let first = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("callgate serve announces its address in time")
            .expect("read stdout")
            .expect("callgate serve --http announced its address");
        let url = first
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("the first stdout line is `listening <url>`: {first:?}"))
            .to_owned();
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        (child, url)
    }

    /// Writes `redact` paths into the config's `[journal]` table.
    fn redact(&self, paths: &str) {
        let config = self.path().join("callgate.toml");
        let text = std::fs::read_to_string(&config).expect("config");
        std::fs::write(
            &config,
            text.replacen("[journal]\n", &format!("[journal]\nredact = {paths}\n"), 1),
        )
        .expect("write the config");
    }

    /// `callgate <args> --json`, parsed.
    async fn json(&self, args: &[&str]) -> Value {
        let mut all = args.to_vec();
        all.push("--json");
        let run = self
            .command(&all)
            .stdin(Stdio::null())
            .output()
            .await
            .expect("callgate");
        serde_json::from_slice(&run.stdout).unwrap_or_else(|_| {
            panic!(
                "{args:?}: not JSON: {}",
                String::from_utf8_lossy(&run.stdout)
            )
        })
    }

    async fn pending(&self) -> Vec<Value> {
        self.json(&["approvals", "list"])
            .await
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// Waits for `n` pending requests, and returns them.
    async fn wait_pending(&self, n: usize) -> Vec<Value> {
        for _ in 0..300 {
            let pending = self.pending().await;
            if pending.len() == n {
                return pending;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("not {n} pending requests: {:?}", self.pending().await);
    }

    async fn answer(&self, verb: &str, id: &str) {
        let run = self
            .command(&["approvals", verb, id])
            .stdin(Stdio::null())
            .output()
            .await
            .expect("callgate approvals");
        assert!(run.status.success(), "{verb} {id}");
    }

    async fn approve(&self, id: &str) {
        self.answer("approve", id).await;
    }

    /// [`approve`](Self::approve), with the CLI on the test clock `clock`:
    /// a plan's sites answer for its `timeout` after the answer time the
    /// CLI seals, so a plan approved on the real clock is already past
    /// that on a test clock years ahead.
    async fn approve_at(&self, id: &str, clock: &Path) {
        let run = self
            .command(&["approvals", "approve", id])
            .env("CALLGATE_TEST_CLOCK", clock)
            .stdin(Stdio::null())
            .output()
            .await
            .expect("callgate approvals");
        assert!(run.status.success(), "approve {id}");
    }

    async fn deny(&self, id: &str) {
        self.answer("deny", id).await;
    }

    /// `execute_code` of `code` in `conversation_id`, each plan request it
    /// raises approved (APP-001): its answer. A plan wait stored past the
    /// short wait (#397) is gone past by `resume_run` once approved.
    async fn past_plans(&self, client: &Client, conversation_id: &str, code: &str) -> Value {
        let peer = client.peer().clone();
        let arguments = json!({"code": code});
        let conversation = conversation_id.to_owned();
        let run = tokio::spawn(async move {
            tokio::time::timeout(
                PAST_THE_SHORT_WAIT,
                peer.call_tool(params("execute_code", arguments, Some(&conversation))),
            )
            .await
        });
        let mut answered = std::collections::BTreeSet::new();
        while !run.is_finished() {
            for request in self.pending().await {
                if request["kind"] == "plan"
                    && let Some(id) = request["id"].as_str()
                    && answered.insert(id.to_owned())
                {
                    self.approve(id).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let answer = run
            .await
            .expect("task")
            .unwrap_or_else(|_| panic!("execute_code: no answer within {PAST_THE_SHORT_WAIT:?}"))
            .expect("execute_code");
        let mut answer = serde_json::to_value(answer).expect("json");
        // A plan not answered within the short wait is stored (#397): the
        // script gets its `approval_pending`, and `resume_run` runs it
        // under the plan once the plan is approved. Each plan is gone past
        // once.
        let mut resumed = std::collections::BTreeSet::new();
        while code_of(&answer) == "approval_pending" {
            let details = &answer["structuredContent"]["details"];
            let (Some(id), Some(run)) = (
                details["approval_id"].as_str().map(str::to_owned),
                details["run_id"].as_str().map(str::to_owned),
            ) else {
                break;
            };
            let pending_plan = self
                .pending()
                .await
                .iter()
                .any(|request| request["kind"] == "plan" && request["id"] == id.as_str());
            if pending_plan && answered.insert(id.clone()) {
                self.approve(&id).await;
            }
            if !answered.contains(&id) || !resumed.insert(id) {
                break;
            }
            answer = resume_run(client, Some(conversation_id), &run).await;
        }
        answer
    }

    /// `runs list --json`'s runs.
    async fn runs(&self) -> Vec<Value> {
        self.json(&["runs", "list"])
            .await
            .get("runs")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    }

    /// How many times the server was called for `tool`.
    /// As [`Setup::new`], with the MCP channel alone (APP-005): a
    /// 2026-07-28 client answers in the protocol itself. In `hybrid`,
    /// `svc.refund` is a direct tool.
    fn mcp(mode: &str, short_wait: &str) -> Setup {
        let setup = Setup::new(mode, short_wait);
        let config = setup.path().join("callgate.toml");
        let text = std::fs::read_to_string(&config)
            .expect("config")
            .replacen("channels = [\"terminal\"]", "channels = [\"mcp\"]", 1)
            .replacen(
                "mode = \"hybrid\"\n",
                "mode = \"hybrid\"\ndirect = [\"svc.refund\"]\n",
                1,
            );
        std::fs::write(&config, text).expect("write the config");
        setup
    }

    /// `serve --stdio` for a 2026-07-28 client that answers
    /// `input_required` (APP-005).
    async fn serve_answering(&self) -> (Child, RunningService<RoleClient, ClientConfig>) {
        self.serve_answering_with(&[]).await
    }

    /// As [`Setup::serve_answering`], with `env` over the setup's.
    async fn serve_answering_with(
        &self,
        env: &[(&str, &str)],
    ) -> (Child, RunningService<RoleClient, ClientConfig>) {
        let mut child = self
            .command(&["serve", "--stdio"])
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                answering_client(),
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// `serve --stdio` for a client with `handler`, with `env` over the
    /// setup's, and `serve`'s stderr written to `log`.
    async fn serve_logged<H: rmcp::ClientHandler>(
        &self,
        handler: H,
        env: &[(&str, &str)],
        log: &Path,
    ) -> (Child, RunningService<RoleClient, H>) {
        let file = std::fs::File::create(log).expect("the log file");
        let mut child = self
            .command(&["serve", "--stdio"])
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stderr(Stdio::from(file))
            .spawn()
            .expect("start callgate serve");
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

    /// Waits until run `run_id` is journaled `suspended`: its call no longer
    /// waits live, and a retry finds it stored.
    async fn suspended(&self, run_id: &str) {
        let deadline = Instant::now() + LIMIT;
        loop {
            let entries = journal_entries(self.path()).await;
            if entries.iter().any(|e| {
                e.run_id == run_id
                    && e.kind == callgate_journal::EntryKind::RunState
                    && e.data["state"] == "suspended"
            }) {
                return;
            }
            assert!(Instant::now() < deadline, "run {run_id} was not suspended");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn called(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

fn params(tool: &str, arguments: Value, conversation: Option<&str>) -> CallToolRequestParams {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    if let Some(id) = conversation {
        let mut meta = serde_json::Map::new();
        meta.insert(META_KEY.to_owned(), json!(id));
        params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    }
    params
}

async fn call_within(
    limit: Duration,
    client: &Client,
    conversation: Option<&str>,
    tool: &str,
    arguments: Value,
) -> Value {
    let answer = tokio::time::timeout(
        limit,
        client.call_tool(params(tool, arguments, conversation)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer within {limit:?}"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// A direct call on the code-mode surface: `call_tool` of `tool`.
async fn call_tool(
    client: &Client,
    conversation: Option<&str>,
    tool: &str,
    arguments: Value,
) -> Value {
    call_within(
        PAST_THE_SHORT_WAIT,
        client,
        conversation,
        "call_tool",
        json!({"tool": tool, "arguments": arguments}),
    )
    .await
}

/// `svc.refund` of order `order` by `call_tool`.
async fn refund(client: &Client, conversation: Option<&str>, order: &str) -> Value {
    call_tool(client, conversation, "svc.refund", json!({"order": order})).await
}

async fn resume_run(client: &Client, conversation: Option<&str>, run: &str) -> Value {
    call_within(
        LIMIT,
        client,
        conversation,
        "resume_run",
        json!({"run_id": run}),
    )
    .await
}

fn code_of(answer: &Value) -> &str {
    answer["structuredContent"]["code"]
        .as_str()
        .unwrap_or_default()
}

fn next_of(answer: &Value) -> &str {
    answer["structuredContent"]["next"]
        .as_str()
        .unwrap_or_default()
}

/// The run and request of an `approval_pending` answer, once it is an error
/// in the standard shape whose `details` are exactly `approval_id`,
/// `run_id` and `expires_at`.
fn waiting(answer: &Value) -> (String, String) {
    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(code_of(answer), "approval_pending", "{answer}");
    let details = answer["structuredContent"]["details"]
        .as_object()
        .unwrap_or_else(|| panic!("no details: {answer}"));
    let mut keys: Vec<&str> = details.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["approval_id", "expires_at", "run_id"], "{answer}");
    let text = |key: &str| {
        details[key]
            .as_str()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| panic!("{key} is not a string: {answer}"))
            .to_owned()
    };
    (text("run_id"), text("approval_id"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_589_a_killed_serves_one_call_run_resumes_at_the_first_resume_run() {
    // #589, criteria 2 and 4, for a one-call run (#390): `serve` A is
    // killed (SIGKILL) while the refund waits live for its approval, inside
    // the short wait, and the request is approved. A's lock ended with it,
    // so the next `serve` resumes the run at the first `resume_run` after
    // the answer, the clock not moved, once the operating system has let go
    // of A's lock (`until_let_go`). The refund is sent once.
    let setup = Setup::new("code", "5m");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (mut child, client) = setup.serve_with(&[clock_env]).await;
    let pending = {
        let waiting = refund(&client, Some("c1"), "o-1");
        tokio::pin!(waiting);
        tokio::select! {
            answer = &mut waiting => panic!("answered within the short wait: {answer}"),
            pending = setup.wait_pending(1) => pending,
        }
    };
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    drop(client);
    assert_eq!(setup.called("refund"), 0, "sent before its approval");
    crate::support::until_let_go(setup.path(), &run).await;

    setup.approve_at(&id, &clock).await;
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert!(refunded(&resumed), "{resumed}");
    assert_eq!(setup.called("refund"), 1, "the refund");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_589_a_one_call_run_killed_under_its_claim_is_taken_over_at_once() {
    // #589, criterion 4's second bullet for a one-call run (finding 2 of the
    // tester's read 8113584578): a one-call run, stored past its short wait
    // and approved, is resumed by `serve` A, which is killed (SIGKILL) while
    // the transfer is sent and not answered (it answers after 5 s). A's
    // claim's lease is in force. The next `resume_run`, the clock not moved,
    // takes the run at once: `unknown_outcome`, the transfer sent once.
    let setup = Setup::with("code", "0s", TRANSFERS_ASK);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let (child, client) = setup.serve_with(&env).await;
    let (run, id) = waiting(&call_tool(&client, Some("c1"), "svc.transfer", json!({})).await);
    stop(child, client).await;
    setup.approve_at(&id, &clock).await;
    let (mut child, client) = setup.serve_with(&env).await;
    {
        let resumed = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resumed);
        let deadline = Instant::now() + Duration::from_secs(60);
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = resumed.as_mut() => panic!("the resume answered before its transfer was out: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(Instant::now() < deadline, "the transfer was never sent");
        }
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    drop(client);
    crate::support::until_let_go(setup.path(), &run).await;

    let (child, client) = setup.serve_with(&env).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "unknown_outcome", "{next}");
    assert_eq!(setup.called("transfer"), 1, "the transfer was sent again");
}

/// Whether `answer` is the refund's result, not an error.
fn refunded(answer: &Value) -> bool {
    answer["isError"] != json!(true) && answer.to_string().contains("refunded")
}

/// The one pending request with id `id`.
fn request<'a>(pending: &'a [Value], id: &str) -> &'a Value {
    pending
        .iter()
        .find(|p| p["id"] == json!(id))
        .unwrap_or_else(|| panic!("no pending request {id}: {pending:?}"))
}

// --- criterion 1: stored past the short wait ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_call_tool_call_past_the_short_wait_is_stored_and_answers_approval_pending() {
    // The details are the request's: its id, its run and its expiry. `next`
    // names `resume_run` with the run. Nothing was sent, and the run is
    // listed.
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let answer = refund(&client, Some("c1"), "o-1").await;
    let pending = setup.wait_pending(1).await;
    let runs = setup.runs().await;
    stop(child, client).await;

    let (run, id) = waiting(&answer);
    let asked = request(&pending, &id);
    assert_eq!(asked["run_id"], json!(run), "{asked}");
    assert_eq!(
        answer["structuredContent"]["details"]["expires_at"], asked["expires_at"],
        "{answer} {asked}"
    );
    let next = next_of(&answer);
    assert!(next.contains("resume_run") && next.contains(&run), "{next}");
    assert_eq!(setup.called("refund"), 0);
    assert!(
        runs.iter().any(|r| r["id"] == json!(run)),
        "the stored run is not listed: {runs:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_passthrough_call_past_the_short_wait_names_the_identical_call() {
    // The passthrough surface offers no `resume_run`: `next` names the call
    // to send again.
    let setup = Setup::new("passthrough", "0s");
    let (child, client) = setup.serve().await;
    let answer = call_within(
        PAST_THE_SHORT_WAIT,
        &client,
        Some("c1"),
        "svc__refund",
        json!({"order": "o-1"}),
    )
    .await;
    stop(child, client).await;
    waiting(&answer);
    let next = next_of(&answer);
    assert!(next.contains("svc__refund"), "{next}");
    assert!(
        !next.contains("resume_run"),
        "a tool this surface does not offer: {next}"
    );
    assert_eq!(setup.called("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_answer_within_the_short_wait_continues_the_call_live() {
    let setup = Setup::new("code", "30s");
    let (child, client) = setup.serve().await;
    let peer = client.peer().clone();
    let live = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    let pending = setup.wait_pending(1).await;
    setup
        .approve(pending[0]["id"].as_str().expect("an id"))
        .await;
    let answer = tokio::time::timeout(LIMIT, live)
        .await
        .expect("the live call answered in time")
        .expect("join")
        .expect("call_tool");
    let answer = serde_json::to_value(answer).expect("json");
    let listed = call_within(LIMIT, &client, Some("c1"), "resume_run", json!({})).await;
    stop(child, client).await;
    assert!(refunded(&answer), "{answer}");
    assert_eq!(setup.called("refund"), 1);
    let waiting_runs = listed["structuredContent"]["runs"]
        .as_array()
        .map(|runs| runs.iter().filter(|r| r["state"] == "waiting").count());
    assert_eq!(waiting_runs, Some(0), "a run was stored: {listed}");
}

/// The ruling 8253056035 on #791: what moved the listing epoch while a call
/// waited does not matter. Its tool is checked again and is what the person
/// was asked about, so the call is made, once, on that approval.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_approved_call_is_made_when_its_server_restarted_or_listed_again(
    #[values(true, false)] restarted: bool,
) {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    let scenario = json!({
        "name": "svc",
        "revision": "2025-11-25",
        "tools": [tool("ping"), tool("refund")],
        "responses": {
            "ping": {"notify": {"notices": ["list_changed"], "then": {"text": "pong"}}},
            "refund": {"text": "refunded"}
        }
    });
    let scenario = Scenario::from_json(&scenario.to_string()).expect("a valid scenario");
    let setup = Setup::serving(&scenario, "code", "50s", "");
    let (child, client) = setup.serve().await;
    let peer = client.peer().clone();
    let live = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    let pending = setup.wait_pending(1).await;
    if restarted {
        let pids = setup.svc.pids();
        setup.svc.kill(*pids.last().expect("svc's process"));
        // Lets callgate's transport see the process end.
        tokio::time::sleep(Duration::from_millis(800)).await;
    } else {
        call_tool(&client, Some("c2"), "svc.ping", json!({})).await;
    }
    setup
        .approve(pending[0]["id"].as_str().expect("an id"))
        .await;
    let answer = tokio::time::timeout(LIMIT, live)
        .await
        .expect("the live call answered in time")
        .expect("join")
        .expect("call_tool");
    stop(child, client).await;
    let answer = serde_json::to_value(answer).expect("json");
    assert!(refunded(&answer), "{answer}");
    assert_eq!(setup.called("refund"), 1);
}

/// The identical call in `conversation`, sent while the test answers its
/// request: what the live call answered, and the request's id.
async fn live_refund(setup: &Setup, client: &Client, answer: &str) -> (Value, String) {
    let peer = client.peer().clone();
    let live = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    let pending = setup.wait_pending(1).await;
    let id = pending[0]["id"].as_str().expect("an id").to_owned();
    setup.answer(answer, &id).await;
    let answered = tokio::time::timeout(LIMIT, live)
        .await
        .expect("the live call answered in time")
        .expect("join")
        .expect("call_tool");
    (serde_json::to_value(answered).expect("json"), id)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_after_an_answer_within_the_short_wait_the_identical_call_is_a_new_call() {
    // Criterion 2's last case on the live path: the run was stored before
    // its request went out, and its result was delivered live, so the next
    // identical call in the conversation is a new call. It asks again, and
    // is neither the first call's result nor a second send.
    let setup = Setup::new("code", "30s");
    let (child, client) = setup.serve().await;
    let (first, first_id) = live_refund(&setup, &client, "approve").await;
    let (second, second_id) = live_refund(&setup, &client, "deny").await;
    stop(child, client).await;
    assert!(refunded(&first), "{first}");
    assert_ne!(second_id, first_id, "no new request");
    assert_eq!(code_of(&second), "approval_denied", "{second}");
    assert_eq!(setup.called("refund"), 1);
}

// --- criterion 2: the identical call resumes it ---------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_the_identical_call_joins_its_stored_run_while_the_request_is_open() {
    // The same `approval_pending`, for the same request and run: no second
    // request, no second run, nothing sent.
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let first = waiting(&refund(&client, Some("c1"), "o-1").await);
    let again = waiting(&refund(&client, Some("c1"), "o-1").await);
    let pending = setup.pending().await;
    let runs = setup.runs().await;
    stop(child, client).await;
    assert_eq!(again, first);
    assert_eq!(pending.len(), 1, "a second request: {pending:?}");
    assert_eq!(runs.len(), 1, "a second run: {runs:?}");
    assert_eq!(setup.called("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_once_approved_the_identical_call_is_sent_once_and_answers_the_retry() {
    // The retry gets the call's result. The run ended with that result
    // delivered, so the next identical call is a new call: it asks again
    // (an approval permits once, I3).
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let retry = refund(&client, Some("c1"), "o-1").await;
    let sent = setup.called("refund");
    let next = refund(&client, Some("c1"), "o-1").await;
    stop(child, client).await;
    assert!(refunded(&retry), "{retry}");
    assert_eq!(sent, 1);
    let (new_run, new_id) = waiting(&next);
    assert_ne!(new_run, run, "{next}");
    assert_ne!(new_id, id, "{next}");
    assert_eq!(setup.called("refund"), 1, "the approval was used twice");
}

/// Stores `svc.refund` of o-1 in c1 on the test clock, lets `refuse` refuse
/// its request, then sends the identical call twice: the first answers
/// `code` and sends nothing; the second is a new call and asks again.
async fn refused_then_new_call(setup: &Setup, code: &str, refuse: impl AsyncFnOnce(&str, &Path)) {
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let (child, client) = setup
        .serve_with(&[("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    refuse(&id, &clock).await;
    let refused = refund(&client, Some("c1"), "o-1").await;
    let again = refund(&client, Some("c1"), "o-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&refused), code, "{refused}");
    let (new_run, new_id) = waiting(&again);
    assert_ne!(new_run, run, "{again}");
    assert_ne!(new_id, id, "{again}");
    assert_eq!(setup.called("refund"), 0);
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

/// The test clock [`set_clock`] wrote, for a journal the test itself writes
/// to, so its entries are dated as `serve`'s are.
#[derive(Debug)]
struct ClockFile(std::path::PathBuf);

impl callgate::clock::Clock for ClockFile {
    fn now(&self) -> Result<std::time::SystemTime, String> {
        let text = std::fs::read_to_string(&self.0).map_err(|error| error.to_string())?;
        let time = text
            .split_once('T')
            .and_then(|(day, time)| (day == "2031-05-06").then_some(time))
            .ok_or("not a time `set_clock` writes")?;
        let parts: Vec<u64> = time
            .trim()
            .trim_end_matches('Z')
            .split(':')
            .map(|part| part.parse().map_err(|_| "not a time".to_owned()))
            .collect::<Result<_, String>>()?;
        let [hours, minutes, seconds] = parts[..] else {
            return Err("not a time".to_owned());
        };
        // 2031-05-06T00:00:00Z.
        let day = std::time::Duration::from_secs(1_935_792_000);
        let time = std::time::Duration::from_secs(hours * 3600 + minutes * 60 + seconds);
        Ok(std::time::SystemTime::UNIX_EPOCH + day + time)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_denied_call_answers_the_first_identical_call_then_is_gone() {
    let setup = Setup::new("code", "0s");
    refused_then_new_call(&setup, "approval_denied", async |id, _| {
        setup.deny(id).await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_an_expired_call_answers_the_first_identical_call_then_is_gone() {
    let setup = Setup::new("code", "0s");
    refused_then_new_call(&setup, "approval_expired", async |_, clock| {
        set_clock(clock, 2 * 3600);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_the_call_is_its_tool_and_its_canonical_arguments() {
    // Sent raw, so the wire differs: the same arguments in another key
    // order, with other spacing and an escaped character are the same
    // call; another argument value is another call.
    let setup = Setup::new("code", "0s");
    let mut child = setup
        .command(&["serve", "--stdio"])
        .stdin(Stdio::piped())
        .spawn()
        .expect("serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let call = |id: u32, arguments: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"call_tool","arguments":{{"tool":"svc.refund","arguments":{arguments}}},"_meta":{{"io.callgate/conversation":"c1"}}}}}}"#
        )
    };
    let messages = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#.to_owned(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
        call(2, r#"{"order":"o-1","note":"n"}"#),
        call(3, r#"{ "note" : "n", "order" : "o-1" }"#),
        call(4, r#"{"order":"o-2","note":"n"}"#),
    ];
    let mut answers = Vec::new();
    for message in &messages {
        stdin.write_all(message.as_bytes()).await.expect("write");
        stdin.write_all(b"\n").await.expect("write");
        stdin.flush().await.expect("flush");
        if message.contains("\"id\":") {
            let deadline = Instant::now() + PAST_THE_SHORT_WAIT;
            loop {
                assert!(Instant::now() < deadline, "no answer to {message}");
                let Ok(Ok(Some(line))) =
                    tokio::time::timeout(Duration::from_secs(1), lines.next_line()).await
                else {
                    continue;
                };
                let answer: Value = serde_json::from_str(&line).expect("JSON");
                if answer.get("id").is_some() && answer.get("method").is_none() {
                    answers.push(answer["result"].clone());
                    break;
                }
            }
        }
    }
    let pending = setup.pending().await;
    let _ = child.start_kill();
    let _ = child.wait().await;
    let first = waiting(&answers[1]);
    assert_eq!(waiting(&answers[2]), first, "{}", answers[2]);
    let other = waiting(&answers[3]);
    assert_ne!(other.0, first.0, "{}", answers[3]);
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert_eq!(setup.called("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_the_identical_call_in_another_conversation_is_a_new_call() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let first = waiting(&refund(&client, Some("c1"), "o-1").await);
    let elsewhere = waiting(&refund(&client, Some("c2"), "o-1").await);
    let pending = setup.pending().await;
    stop(child, client).await;
    assert_ne!(elsewhere.0, first.0);
    assert_ne!(elsewhere.1, first.1);
    assert_eq!(pending.len(), 2, "{pending:?}");
}

// --- criterion 3: no conversation id, no join -----------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_with_no_conversation_id_asks_again() {
    // A stateless 2026-07-28 HTTP client that names no conversation: each
    // request has an id minted for it, which no earlier request had, so the
    // retry matches no stored run.
    let setup = Setup::new("code", "0s");
    let (mut child, url) = setup.serve_http().await;
    let client = callgate_testkit::connect_http(&url, Revision::V2026_07_28)
        .await
        .expect("a stateless client");
    let first = waiting(&refund(&client, None, "o-1").await);
    let retry = waiting(&refund(&client, None, "o-1").await);
    let pending = setup.pending().await;
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    assert_ne!(retry.0, first.0);
    assert_ne!(retry.1, first.1);
    assert_eq!(pending.len(), 2, "{pending:?}");
    assert_eq!(setup.called("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_stdio_retry_with_no_conversation_id_joins_its_sessions_run() {
    // Q1 on #390 (22 Dec): a stdio session's minted conversation joins, as
    // it does for a script. Criterion 3 is about a request with no
    // conversation of any kind. While the request is open the retry gets the
    // same `approval_pending`; once approved, the call is sent once and its
    // result answers the retry.
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, None, "o-1").await);
    let open = refund(&client, None, "o-1").await;
    let pending = setup.pending().await;
    setup.approve(&id).await;
    let retry = refund(&client, None, "o-1").await;
    stop(child, client).await;
    assert_eq!(waiting(&open), (run, id), "{open}");
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(refunded(&retry), "{retry}");
    assert_eq!(setup.called("refund"), 1);
}

// --- criterion 4: resume_run of a call_tool run ---------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_resume_run_resumes_a_call_tool_run() {
    // While the request is open, the same `approval_pending`; once
    // approved, the call's result, sent once. A later `resume_run` of the
    // run, after that result was delivered, gets the kept result again and
    // sends nothing (Q3 on #390, 22 Dec, as #281's criterion 8 has it for a
    // script).
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    let open = resume_run(&client, Some("c1"), &run).await;
    let pending = setup.pending().await;
    setup.approve(&id).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    let sent = setup.called("refund");
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(waiting(&open), (run.clone(), id.clone()), "{open}");
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(refunded(&resumed), "{resumed}");
    assert_eq!(sent, 1);
    assert!(
        refunded(&again),
        "a later resume_run, not the kept result: {again}"
    );
    assert_eq!(
        setup.called("refund"),
        1,
        "a later resume_run sent the call again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_resume_run_of_a_denied_call_tool_run_answers_the_denial() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.deny(&id).await;
    let denied = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&denied), "approval_denied", "{denied}");
    assert_eq!(setup.called("refund"), 0);
}

/// N1 of the architect's review of #396 at `7f02e192`: a resumed one-call
/// run whose claim's time to send runs out after its call is decided and
/// allowed (here, held at `call_allowed` while the test clock passes the
/// claim's 60 s) does not send the call: it ends `server_unavailable`, cause
/// `not_sent_in_time`. Before, only a time left set the dispatcher's bound,
/// so a time that ran out left the wait unbounded and the call was sent,
/// possibly after the claim's lease, once another claimer had journaled
/// `unknown_outcome`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n1_a_call_whose_time_to_send_ran_out_after_its_allow_is_not_sent() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_allowed:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let resumed = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        let held = holds.join("call_allowed-held");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            tokio::select! {
                answer = &mut resume => panic!("the call was not held at call_allowed: {answer}"),
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            if held.exists() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "call_allowed was never reached"
            );
        }
        // The claim was taken at 0 s: its time to send ends at 60 s.
        set_clock(&clock, 61);
        std::fs::write(holds.join("call_allowed-release"), b"").expect("release");
        resume.await
    };
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "server_unavailable", "{resumed}");
    assert_eq!(
        resumed["structuredContent"]["details"]["cause"], "not_sent_in_time",
        "{resumed}"
    );
    assert_eq!(setup.called("refund"), 0, "the call was sent past its time");
}

/// N4 of the architect's review of #396 at `7f02e192`: a claimer whose
/// time to send ran out before it decided its call (held at `call_claimed`
/// while the test clock passes the claim's 60 s) answers `run_resuming`
/// and gives its row back by compare-and-set: the next `resume_run`, at
/// once and on the same clock, claims the run and sends the call. Before,
/// the row stayed taken for the whole lease (60 s, the server's timeout
/// and 30 s), and every resume meanwhile got `run_resuming`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n4_a_claimer_out_of_time_gives_its_row_back() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let unheld = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        let held = holds.join("call_claimed-held");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            tokio::select! {
                answer = &mut resume => panic!("the claimer was not held at call_claimed: {answer}"),
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            if held.exists() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "call_claimed was never reached"
            );
        }
        set_clock(&clock, 61);
        // The stage holds every claimer from now on: the next one goes at
        // once.
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        resume.await
    };
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        unheld["structuredContent"]["details"]["retry_after_ms"], 0,
        "the row was not given back: {unheld}"
    );
    assert!(
        refunded(&resumed),
        "the next claimer did not send it: {resumed}"
    );
    assert_eq!(setup.called("refund"), 1);
}

/// N5 of the architect's review of #396 at `7f02e192`: a resumed one-call
/// run's call is decided on its conversation's taint as it is right before
/// the decision, not as the resume read it when it joined, before the
/// tool's lookup. Here the resume holds at `call_claimed` (after its join,
/// before the lookup) while another call in the same conversation reads
/// `untrusted` data, and refunds are denied once the conversation has seen
/// it: the resumed refund is denied and not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n5_a_resumed_call_is_decided_on_its_conversations_taint_now() {
    let setup = Setup::with("code", "0s", NO_REFUND_AFTER_UNTRUSTED);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed:{}", holds.display());
    let (child, client) = setup.serve_with(&[("CALLGATE_TEST_STORE", &hook)]).await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let resumed = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        let held = holds.join("call_claimed-held");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            tokio::select! {
                answer = &mut resume => panic!("the claimer was not held at call_claimed: {answer}"),
                () = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
            if held.exists() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "call_claimed was never reached"
            );
        }
        // Meanwhile the conversation reads untrusted data.
        let pinged = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
        assert!(code_of(&pinged).is_empty(), "the ping failed: {pinged}");
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        resume.await
    };
    stop(child, client).await;
    assert_eq!(setup.called("ping"), 1);
    assert_eq!(
        setup.called("refund"),
        0,
        "the refund was decided on the taint read before its lookup: {resumed}"
    );
    assert!(!refunded(&resumed), "{resumed}");
    assert_eq!(code_of(&resumed), "denied", "{resumed}");
}

/// Polls `pending`, a claimer's call, until the test stage `stage` holds
/// it (`<stage>-held` in `holds`): it must not answer first.
async fn until_held<F: std::future::Future<Output = Value>>(
    pending: &mut std::pin::Pin<&mut F>,
    holds: &Path,
    stage: &str,
) {
    let held = holds.join(format!("{stage}-held"));
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        tokio::select! {
            answer = pending.as_mut() => panic!("the claimer was not held at {stage}: {answer}"),
            () = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
        if held.exists() {
            return;
        }
        assert!(Instant::now() < deadline, "{stage} was never reached");
    }
}

/// The config of N5's and B1's tests: `svc.ping` returns `untrusted`
/// data, and a refund is denied once its conversation has seen it.
const NO_REFUND_AFTER_UNTRUSTED: &str = "[[label]]\ntools = [\"svc.ping\"]\nadd = [\"untrusted\"]\n\n\
     [[rule]]\nid = \"no-refund-after-untrusted\"\ntools = [\"svc.refund\"]\n\
     when = 'conv.seen(\"untrusted\")'\nverdict = \"deny\"\n";

/// B1 of the architect's review of #396 at `34b9457c`: two claimers of one
/// run in one `serve`. Claimer A holds after its lookup (`call_looked_up`)
/// while its whole lease passes; claimer B then takes the run and holds
/// after its join (`call_claimed`), its conversation's `untrusted` taint
/// in hand. A goes on: out of time, it answers `run_resuming`, and its
/// row is not its own to give back. Before, A dropped what this process
/// keeps for the run first, B's conversations with it, so B decided its
/// refund with no conversation taint and sent it. Now A drops nothing a
/// claim of this process holds, and B's refund is denied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_b1_a_stale_claimer_drops_nothing_a_newer_claimer_here_holds() {
    let setup = Setup::with("code", "0s", NO_REFUND_AFTER_UNTRUSTED);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed,call_looked_up:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    // The conversation reads untrusted data before either claim.
    let pinged = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
    assert!(code_of(&pinged).is_empty(), "the ping failed: {pinged}");
    let (unheld, resumed) = {
        // A claims, passes `call_claimed`, and holds after its lookup.
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        until_held(&mut a, &holds, "call_looked_up").await;
        // `call_claimed` holds the next claimer again.
        std::fs::remove_file(holds.join("call_claimed-release")).expect("re-arm");
        std::fs::remove_file(holds.join("call_claimed-held")).expect("re-arm");
        // A's whole lease passes: its 60 s to send, the server's 60 s and
        // the 30 s grace.
        set_clock(&clock, 151);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_looked_up-release"), b"").expect("release");
        let unheld = a.await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        (unheld, b.await)
    };
    stop(child, client).await;
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        setup.called("refund"),
        0,
        "B decided its refund with no conversation taint: {resumed}"
    );
    assert_eq!(code_of(&resumed), "denied", "{resumed}");
}

/// N2 of the architect's review of #396 at `34b9457c`: the check before a
/// resume's ask. The claimer passes `begin`'s check, decides its call (an
/// `ask`), and holds right before it would take the request's answer
/// (`call_asking`) while its 60 s pass. It takes nothing: it answers
/// `run_resuming` with its row given back, the approval is not spent, and
/// the next `resume_run` sends the call once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n2_a_resume_out_of_time_before_its_ask_spends_nothing() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_asking:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let unheld = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "call_asking").await;
        set_clock(&clock, 61);
        std::fs::write(holds.join("call_asking-release"), b"").expect("release");
        resume.await
    };
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        unheld["structuredContent"]["details"]["retry_after_ms"], 0,
        "the row was not given back: {unheld}"
    );
    assert!(
        refunded(&resumed),
        "the approval was spent by the claimer out of time: {resumed}"
    );
    assert_eq!(setup.called("refund"), 1);
}

/// N9 of the architect's review of #396 at `34b9457c` (the reversal): a
/// resumed one-call run's send is bounded by the smaller of the server's
/// timeout stored at the ask, which its claim's lease is measured by, and
/// the server's timeout now. Here `svc.transfer` asks with a 3 s timeout
/// (time for the server to start and list its tools), `serve` restarts
/// with 30 s, and the server answers after 5 s: the resumed call ends by
/// the 3 s bound with `timeout`, where a 30 s bound would have let the
/// answer through, its run has one `run_finished`, and nothing is
/// journaled for it after that, even once the server's answer could have
/// come.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n9_a_resumed_send_is_bounded_by_the_timeout_its_lease_was_measured_by() {
    let setup = Setup::with(
        "code",
        "0s",
        "[[rule]]\nid = \"transfers\"\ntools = [\"svc.transfer\"]\nverdict = \"ask\"\n",
    );
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("the config");
    assert_eq!(text.matches("[server.svc]\n").count(), 1, "{text}");
    let timeout = |seconds: u64| {
        let with = text.replace(
            "[server.svc]\n",
            &format!("[server.svc]\ntimeout = \"{seconds}s\"\n"),
        );
        std::fs::write(&config, with).expect("write the config");
    };
    timeout(3);
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&call_tool(&client, Some("c1"), "svc.transfer", json!({})).await);
    stop(child, client).await;
    setup.approve(&id).await;
    timeout(30);
    let (child, client) = setup.serve().await;
    let started = Instant::now();
    let resumed = resume_run(&client, Some("c1"), &run).await;
    // Past the server's 5 s: an answer it sent would have been journaled.
    tokio::time::sleep(Duration::from_secs(6).saturating_sub(started.elapsed())).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "timeout", "{resumed}");
    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run)
        .collect();
    let finished: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == callgate_journal::EntryKind::RunFinished)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(finished.len(), 1, "{entries:#?}");
    assert_eq!(
        finished[0],
        entries.len() - 1,
        "a record follows the run's end: {entries:#?}"
    );
}

/// W of the architect's review of #396 at `d3c445c1`: a one-call run's
/// claimer that no longer holds its claim journals nothing more for the
/// run, its call's result included. Claimer A sends the refund, the server
/// answers, and A holds right after its send returns (`call_answered`)
/// while its whole lease passes. Claimer B, in the same `serve` or in
/// another, then claims the run, finds its `allow` with no outcome,
/// answers `unknown_outcome` and ends the run. A goes on: its claim is
/// gone, so it journals no result and no end, and answers as a claimer
/// that lost its claim does, with the run's end as B kept it. The run's
/// chain has one result, B's, and one `run_finished`, its last entry.
/// Before, A's result landed after B's end from another `serve`, and was
/// dropped by the journal writer's rule within one.
#[rstest::rstest]
#[case::one_serve(false)]
#[case::two_serves(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_w_a_claimer_that_lost_its_claim_journals_no_result(#[case] two_serves: bool) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_answered:{}", holds.display());
    let env = [
        ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
        ("CALLGATE_TEST_STORE", hook.as_str()),
    ];
    let (child, client) = setup.serve_with(&env).await;
    let other = if two_serves {
        Some(setup.serve_with(&env[..1]).await)
    } else {
        None
    };
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let (lost, ended) = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_answered").await;
        // A's whole lease passes: its 60 s to send, the server's 60 s and
        // the 30 s grace.
        set_clock(&clock, 151);
        let b = other.as_ref().map_or(&client, |(_, client)| client);
        let ended = resume_run(b, Some("c1"), &run).await;
        std::fs::write(holds.join("call_answered-release"), b"").expect("release");
        (a.await, ended)
    };
    if let Some((child, client)) = other {
        stop(child, client).await;
    }
    stop(child, client).await;
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(code_of(&ended), "unknown_outcome", "{ended}");
    assert!(!refunded(&lost), "A answered with a result it lost: {lost}");
    assert_eq!(code_of(&lost), "unknown_outcome", "{lost}");
    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run)
        .collect();
    let results: Vec<&Value> = entries
        .iter()
        .filter(|entry| entry.kind == callgate_journal::EntryKind::Result)
        .map(|entry| &entry.data)
        .collect();
    assert_eq!(results.len(), 1, "{entries:#?}");
    assert_eq!(results[0]["error_code"], "unknown_outcome", "{entries:#?}");
    let finished: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == callgate_journal::EntryKind::RunFinished)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(finished, [entries.len() - 1], "{entries:#?}");
}

// --- C of the review at `d3c445c1`: what this process keeps for a run is its claim's ---------

/// `[telemetry]` exporting to `collector`, so a run's span is open while
/// its run is live here.
fn telemetry_to(collector: &callgate_testkit::otlp::Collector) -> String {
    format!("[telemetry]\notlp_endpoint = {:?}\n", collector.endpoint())
}

/// What a `serve` with the hold hook in `holds` keeps for run `run`, as it
/// wrote it last (`<holds>/held.json`, test-hooks builds only), before it
/// returned its latest `tools/call`: the parts named (`conversation`,
/// `resumed`, `claim`, `taint`, `plan`, `span`, `writer`); empty when it
/// keeps nothing.
pub(crate) fn held_for(holds: &Path, run: &str) -> Vec<String> {
    let path = holds.join("held.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e}: the hook wrote nothing", path.display()));
    let held: Value = serde_json::from_str(&text).expect("held.json is JSON");
    held.get(run)
        .and_then(Value::as_array)
        .map(|parts| {
            parts
                .iter()
                .filter_map(|part| part.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// (ii), window (b): a stale claimer's `conclude` after its check said its
/// claim still held the row. Script run S asks for a refund, then reads
/// `untrusted` data. Claimer A replays it, sends both calls and is held right
/// after that check (`claim_held`), before it concludes. Its whole lease
/// passes (the 60 s to start the run, the script's 30 s and the 30 s grace);
/// claimer B, in the same `serve`, claims the run, joins its conversations,
/// serves the calls A journaled, and is held before its own check
/// (`run_ending`). A goes on: its claim is not the current one here, so its
/// conclude removes nothing, its answer is withheld and it journals no end. It
/// is answered as a claimer that lost its claim (`run_resuming`), as one of
/// another process is: the journal knows that its row is B's (#544). B goes on
/// with its own entry: its answer is delivered, the run's one end is B's, and
/// the conversation has the `untrusted` its answer carried, so the refund it
/// asks for next is denied. Before, A's conclude took B's entry and mark with
/// it, and A delivered. (B decides nothing here: every call it meets was
/// journaled by A. A one-call claimer cannot conclude before a newer one
/// decides, since only a claimer that decided nothing ends without a decision
/// on record.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c_ii_a_stale_claimers_conclude_removes_nothing_and_is_withheld() {
    let setup = Setup::with("code", "0s", NO_REFUND_AFTER_UNTRUSTED);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending,claim_held:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let script = "for _ in range(1):\n    svc.refund(order='o-1')\nsvc.ping()\nprint('done')\n";
    let (run, id) = waiting(&setup.past_plans(&client, "c1", script).await);
    setup.approve(&id).await;
    let (stale, current) = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "run_ending").await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        until_held(&mut a, &holds, "claim_held").await;
        // `run_ending` holds the next claimer again.
        std::fs::remove_file(holds.join("run_ending-release")).expect("re-arm");
        std::fs::remove_file(holds.join("run_ending-held")).expect("re-arm");
        set_clock(&clock, 120);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "run_ending").await;
        std::fs::write(holds.join("claim_held-release"), b"").expect("release");
        let stale = a.await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        (stale, b.await)
    };
    let next = refund(&client, Some("c1"), "o-2").await;
    stop(child, client).await;
    assert_eq!(code_of(&stale), "run_resuming", "{stale}");
    assert!(
        current["isError"] != json!(true) && current.to_string().contains("done"),
        "{current}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(code_of(&next), "denied", "{next}");
    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run)
        .collect();
    let finished: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.kind == callgate_journal::EntryKind::RunFinished)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(finished, [entries.len() - 1], "{entries:#?}");
}

/// (iii): three claimers of one run in one `serve`. A is held after its
/// lookup; its lease passes, and B claims and is held after its join; B's
/// lease passes too, and C claims and is held after its join, with its
/// conversation's `untrusted` taint in hand. A and B go on, each out of
/// time: `run_resuming`, and neither removes what C keeps. C goes on and
/// decides its refund with the conversation's taint: denied, nothing
/// sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c_iii_two_stale_claimers_drop_nothing_the_third_holds() {
    let setup = Setup::with("code", "0s", NO_REFUND_AFTER_UNTRUSTED);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed,call_looked_up:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let pinged = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
    assert!(code_of(&pinged).is_empty(), "the ping failed: {pinged}");
    let rearm = |stage: &str| {
        std::fs::remove_file(holds.join(format!("{stage}-release"))).expect("re-arm");
        std::fs::remove_file(holds.join(format!("{stage}-held"))).expect("re-arm");
    };
    let (a_answer, b_answer, c_answer) = {
        // A claims and holds after its lookup.
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        until_held(&mut a, &holds, "call_looked_up").await;
        rearm("call_claimed");
        // B claims past A's lease, and goes on to wait with A.
        set_clock(&clock, 151);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        tokio::select! {
            answer = b.as_mut() => panic!("B was not held after its lookup: {answer}"),
            () = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
        rearm("call_claimed");
        // C claims past B's lease, and holds after its join.
        set_clock(&clock, 302);
        let c = resume_run(&client, Some("c1"), &run);
        tokio::pin!(c);
        until_held(&mut c, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_looked_up-release"), b"").expect("release");
        let (a_answer, b_answer) = tokio::join!(a, b);
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        (a_answer, b_answer, c.await)
    };
    stop(child, client).await;
    assert_eq!(code_of(&a_answer), "run_resuming", "{a_answer}");
    assert_eq!(code_of(&b_answer), "run_resuming", "{b_answer}");
    assert_eq!(
        setup.called("refund"),
        0,
        "C decided its refund with no conversation taint: {c_answer}"
    );
    assert_eq!(code_of(&c_answer), "denied", "{c_answer}");
}

/// (iv): a stale claimer that arrives after the run ended. A is held right
/// after it journals the request's answer (`approval_journaled`), before it
/// joins anything here. Its whole lease passes; C claims the run, sends the
/// refund and ends it. A goes on: its row is C's, so it sends nothing and is
/// answered as a claimer that lost its claim, with the run's end (#544). After
/// that, this process keeps nothing for the run: no conversations' entry, no
/// mark, no claim, no span and no journal writer state. Before, A kept what it
/// put in, since the row it found was taken by a claim of this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c_iv_a_stale_claimer_after_the_runs_end_leaves_nothing_here() {
    let collector = callgate_testkit::otlp::Collector::discarding().await;
    let setup = Setup::with("code", "0s", &telemetry_to(&collector));
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:approval_journaled:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let (stale, ended) = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "approval_journaled").await;
        set_clock(&clock, 151);
        let ended = resume_run(&client, Some("c1"), &run).await;
        std::fs::write(holds.join("approval_journaled-release"), b"").expect("release");
        (a.await, ended)
    };
    let held = held_for(&holds, &run);
    stop(child, client).await;
    assert!(refunded(&ended), "{ended}");
    assert_eq!(setup.called("refund"), 1);
    assert!(refunded(&stale), "{stale}");
    assert!(
        held.is_empty(),
        "this process still keeps {held:?} for the run"
    );
}

/// (v): the same for a row another process left untaken. A, in one
/// `serve`, is held after its lookup, and while it is, that `serve` keeps
/// the run's state. A's lease passes; B, in another `serve`, claims the
/// run, decides it and is held before it takes the request's answer
/// (`call_asking`) until its time to send passes: it gives the row back,
/// untaken. A goes on, out of time: `run_resuming`, and its `serve` keeps
/// nothing for the run. Before, it kept everything, since the row was not
/// taken. A one-call run is never stored again by another process (its
/// call, decided again, reads the request it stored, and a run with an
/// open request is not claimed); a row given back is left as a row stored
/// again is: untaken, with no claim and no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c_v_a_stale_claimer_on_a_row_another_process_left_untaken_leaves_nothing() {
    let collector = callgate_testkit::otlp::Collector::discarding().await;
    let setup = Setup::with("code", "0s", &telemetry_to(&collector));
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let (a_holds, b_holds) = (setup.path().join("holds-a"), setup.path().join("holds-b"));
    std::fs::create_dir(&a_holds).expect("the holds directory");
    std::fs::create_dir(&b_holds).expect("the holds directory");
    let a_hook = format!("hold:call_looked_up:{}", a_holds.display());
    let b_hook = format!("hold:call_asking:{}", b_holds.display());
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &a_hook)])
        .await;
    let (b_child, b_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &b_hook)])
        .await;
    let (run, id) = waiting(&refund(&a_client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let (stale, given_back, holding) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &a_holds, "call_looked_up").await;
        // Another call answered by A's `serve` shows what it keeps now.
        let pinged = call_tool(&a_client, Some("c2"), "svc.ping", json!({})).await;
        assert!(code_of(&pinged).is_empty(), "the ping failed: {pinged}");
        let holding = held_for(&a_holds, &run);
        set_clock(&clock, 151);
        let b = resume_run(&b_client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &b_holds, "call_asking").await;
        set_clock(&clock, 212);
        std::fs::write(b_holds.join("call_asking-release"), b"").expect("release");
        let given_back = b.await;
        std::fs::write(a_holds.join("call_looked_up-release"), b"").expect("release");
        (a.await, given_back, holding)
    };
    let held = held_for(&a_holds, &run);
    stop(b_child, b_client).await;
    stop(a_child, a_client).await;
    assert!(
        holding.iter().any(|part| part == "conversation"),
        "while A ran, its serve showed {holding:?}"
    );
    assert_eq!(code_of(&given_back), "run_resuming", "{given_back}");
    assert_eq!(
        given_back["structuredContent"]["details"]["retry_after_ms"], 0,
        "B did not give the row back: {given_back}"
    );
    assert_eq!(code_of(&stale), "run_resuming", "{stale}");
    assert_eq!(setup.called("refund"), 0);
    assert!(
        held.is_empty(),
        "A's serve still keeps {held:?} for the run"
    );
}

/// (vi): `lost_claim` on an untaken row. A, in a `serve` whose `svc`
/// cannot start, claims the run; its lookup fails, so it ends with no
/// decision on record, and is held before its check that its claim still
/// holds the row (`run_ending`). Its lease passes; B, in another `serve`,
/// claims the run, decides it and gives the row back out of time, as in
/// (v). A goes on: its claim is gone, so it journals no end, and its
/// `serve` keeps nothing for the run. Before, it kept everything, since
/// the row was not taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c_vi_a_lost_claim_on_an_untaken_row_leaves_nothing() {
    let collector = callgate_testkit::otlp::Collector::discarding().await;
    let setup = Setup::with("code", "0s", &telemetry_to(&collector));
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let (a_holds, b_holds) = (setup.path().join("holds-a"), setup.path().join("holds-b"));
    std::fs::create_dir(&a_holds).expect("the holds directory");
    std::fs::create_dir(&b_holds).expect("the holds directory");
    let a_hook = format!("hold:run_ending:{}", a_holds.display());
    let b_hook = format!("hold:call_asking:{}", b_holds.display());
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (b_child, b_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &b_hook)])
        .await;
    let (run, id) = waiting(&refund(&b_client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    // A's `serve` reads a config whose `svc` cannot start.
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("the config");
    let program = setup.svc.program().display().to_string();
    assert!(text.contains(&format!("{program:?}")), "{text}");
    let broken = setup.path().join("no-such-server");
    std::fs::write(
        &config,
        text.replace(
            &format!("{program:?}"),
            &format!("{:?}", broken.display().to_string()),
        ),
    )
    .expect("write the config");
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &a_hook)])
        .await;
    std::fs::write(&config, text).expect("restore the config");
    let (lost, given_back) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &a_holds, "run_ending").await;
        set_clock(&clock, 151);
        let b = resume_run(&b_client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &b_holds, "call_asking").await;
        set_clock(&clock, 212);
        std::fs::write(b_holds.join("call_asking-release"), b"").expect("release");
        let given_back = b.await;
        std::fs::write(a_holds.join("run_ending-release"), b"").expect("release");
        (a.await, given_back)
    };
    let held = held_for(&a_holds, &run);
    stop(a_child, a_client).await;
    stop(b_child, b_client).await;
    assert_eq!(
        given_back["structuredContent"]["details"]["retry_after_ms"], 0,
        "B did not give the row back: {given_back}"
    );
    assert!(!refunded(&lost), "{lost}");
    assert_eq!(setup.called("refund"), 0);
    assert!(
        held.is_empty(),
        "A's serve still keeps {held:?} for the run"
    );
    let ends = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| {
            entry.run_id == run && entry.kind == callgate_journal::EntryKind::RunFinished
        })
        .count();
    assert_eq!(ends, 0, "A journaled an end with its claim gone");
}

/// Z of the review at `d3c445c1`: a direct call stored past its short wait
/// ends its run's span at the store, as a run's end does, so no span is
/// left open in the exporter for a run that went on elsewhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_z_a_stored_one_call_runs_span_ends_at_the_store() {
    let collector = callgate_testkit::otlp::Collector::start().await;
    let setup = Setup::with("code", "0s", &telemetry_to(&collector));
    let (child, client) = setup.serve().await;
    let (run, _) = waiting(&refund(&client, Some("c1"), "o-1").await);
    collector
        .wait_for(LIMIT, |spans| {
            spans.iter().any(|span| {
                span.name == "callgate.run"
                    && span.attributes.get("callgate.run.id") == Some(&json!(run))
            })
        })
        .await;
    stop(child, client).await;
}

// --- criterion 5: the three details on every path --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_approval_pending_details_on_every_path() {
    // `execute_code`, `call_tool` and passthrough each give `approval_id`,
    // `run_id` and `expires_at`, and the `run_id` is the run the journal
    // records the asking call in.
    let code = Setup::new("code", "0s");
    let (child, client) = code.serve().await;
    let script = code.past_plans(&client, "c1", SCRIPT).await;
    let direct = refund(&client, Some("c2"), "o-2").await;
    stop(child, client).await;
    let passthrough = Setup::new("passthrough", "0s");
    let (child, client) = passthrough.serve().await;
    let passed = call_within(
        PAST_THE_SHORT_WAIT,
        &client,
        Some("c1"),
        "svc__refund",
        json!({"order": "o-3"}),
    )
    .await;
    stop(child, client).await;

    for (setup, answer, path) in [
        (&code, &script, "execute_code"),
        (&code, &direct, "call_tool"),
        (&passthrough, &passed, "passthrough"),
    ] {
        let (run, _) = waiting(answer);
        let entries = journal_entries(setup.path()).await;
        let of_run: Vec<_> = entries.iter().filter(|e| e.run_id == run).collect();
        assert!(
            of_run
                .iter()
                .any(|e| e.kind == callgate_journal::EntryKind::RunStarted),
            "{path}: no run_started for {run}"
        );
        assert!(
            of_run
                .iter()
                .any(|e| e.kind == callgate_journal::EntryKind::Call
                    && e.data["tool"] == "svc.refund"),
            "{path}: the journal has no svc.refund call in {run}"
        );
    }
}

// --- criterion 6: the key holds no secret ---------------------------------------------------

/// Leaves run `run`'s row as a resume that stopped before it kept the
/// answer leaves it: no answer, and its claim's lease over. The rows
/// changed.
async fn unkeep(dir: &Path, run: &str) -> u64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let changed = sqlx::query(
        "UPDATE suspended SET answer = NULL, lease_until_ms = 0 \
         WHERE run_id = ? AND answer IS NOT NULL",
    )
    .bind(run)
    .execute(&pool)
    .await
    .expect("clear the kept answer")
    .rows_affected();
    pool.close().await;
    changed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_call_a_stopped_resume_sent_is_not_sent_again() {
    // Criterion 7's one send, across a stop: a resume sent the call,
    // journaled its result and the run's end, and stopped before it kept
    // the answer on the run's row (the run's end is journaled first). The
    // next resume, in another process, finds the call sent in the journal:
    // `unknown_outcome`, and nothing sent.
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert!(refunded(&first), "{first}");
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(
        unkeep(setup.path(), &run).await,
        1,
        "no kept answer to clear"
    );
    let (child, client) = setup.serve().await;
    let again = resume_run(&client, Some("c1"), &run).await;
    let retry = refund(&client, Some("c1"), "o-1").await;
    stop(child, client).await;
    assert_eq!(setup.called("refund"), 1, "sent again: {again} {retry}");
    assert_eq!(code_of(&again), "unknown_outcome", "{again}");
    // The answer is kept now: the same call is a new call.
    waiting(&retry);
}

/// N6 of the architect's review of #396 at `7f02e192`: a one-call run's
/// `unknown_outcome` is in the call's own words, not a script's: "make it
/// again", never "run the script again", and never "its result was never
/// recorded", since a one-call run's result is journaled (here it was).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n6_a_one_call_runs_unknown_outcome_is_in_its_own_words() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert!(refunded(&first), "{first}");
    assert_eq!(
        unkeep(setup.path(), &run).await,
        1,
        "no kept answer to clear"
    );
    let (child, client) = setup.serve().await;
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&again), "unknown_outcome", "{again}");
    let text = again["content"][0]["text"].as_str().unwrap_or_default();
    assert!(text.contains("before you make it again"), "{text}");
    assert!(!text.contains("script"), "{text}");
    assert!(!text.contains("never recorded"), "{text}");
    assert_eq!(setup.called("refund"), 1);
}

/// N6 of the architect's review of #396 at `7f02e192`: the same passthrough
/// call again, when the stored runs it would join cannot be read, is not
/// made, and its `journal_error` is a call's: it names no script and no
/// `resume_run`, which passthrough does not offer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n6_a_join_the_store_cannot_read_is_in_a_calls_words() {
    let setup = Setup::new("passthrough", "0s");
    let (child, client) = setup.serve().await;
    let call = || {
        call_within(
            PAST_THE_SHORT_WAIT,
            &client,
            Some("c1"),
            "svc__refund",
            json!({"order": "o-1"}),
        )
    };
    waiting(&call().await);
    // The stored runs' keys can no longer be read.
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    sqlx::query("ALTER TABLE suspended_scripts RENAME TO suspended_scripts_gone")
        .execute(&pool)
        .await
        .expect("hide the stored runs' keys");
    pool.close().await;
    let again = call().await;
    stop(child, client).await;
    assert_eq!(code_of(&again), "journal_error", "{again}");
    let text = again["content"][0]["text"].as_str().unwrap_or_default();
    assert!(text.contains("this call was not made"), "{text}");
    assert!(!text.contains("script"), "{text}");
    assert!(!text.contains("resume_run"), "{text}");
    assert_eq!(setup.called("refund"), 0);
}

/// Every row of every table of the store whose name is like `like`, each
/// column quoted, as text.
async fn store_rows(dir: &Path, like: &str) -> Vec<String> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let tables: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE ?")
            .bind(like)
            .fetch_all(&pool)
            .await
            .expect("tables");
    let mut rows = Vec::new();
    for (table,) in tables {
        let columns: Vec<(String,)> = sqlx::query_as("SELECT name FROM pragma_table_info(?)")
            .bind(&table)
            .fetch_all(&pool)
            .await
            .expect("columns");
        let quoted: Vec<String> = columns
            .iter()
            .map(|(column,)| format!("quote(\"{column}\")"))
            .collect();
        let query = format!(
            "SELECT '{table}: ' || {} FROM \"{table}\"",
            quoted.join(" || ' ' || ")
        );
        let found: Vec<(String,)> = sqlx::query_as(sqlx::AssertSqlSafe(query))
            .fetch_all(&pool)
            .await
            .expect("rows");
        rows.extend(found.into_iter().map(|(row,)| row));
    }
    pool.close().await;
    rows
}

/// The runs of 32 or more characters that could be a hash or a MAC, in
/// hex or base64.
fn long_tokens(rows: &[String]) -> std::collections::BTreeSet<String> {
    rows.iter()
        .flat_map(|row| {
            row.split(|c: char| !(c.is_ascii_alphanumeric() || "+/=_-".contains(c)))
                .filter(|token| token.len() >= 32)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_stored_calls_key_and_arguments_hold_no_redacted_value() {
    // `order` is redacted and low-entropy, as a PIN is. No table holds it,
    // or an unkeyed SHA-256 of it or of the arguments (hex, base64 or
    // base64url); the stored run's tables hold nothing long that two stores
    // with other keys share, so the call's key is keyed. The value is not
    // hex, so random ids in the store cannot hold it by chance.
    use base64::Engine as _;
    use sha2::{Digest as _, Sha256};
    const CODE: &str = "pin-4928";
    let mut forbidden = vec![CODE.to_owned()];
    for bytes in [
        CODE.to_owned(),
        format!(r#"{{"order":"{CODE}"}}"#),
        format!(r#"{{"order": "{CODE}"}}"#),
        format!(r#"svc.refund{{"order":"{CODE}"}}"#),
        format!("svc.refund\0{{\"order\":\"{CODE}\"}}"),
    ] {
        let digest = Sha256::digest(bytes.as_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        forbidden.push(hex.to_uppercase());
        forbidden.push(hex);
        forbidden.push(base64::engine::general_purpose::STANDARD.encode(digest));
        forbidden.push(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest));
    }
    let keys: [&[(&str, &str)]; 2] = [
        &[],
        &[
            (
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "YW5vdGhlci1qb3VybmFsLW1hYy1hcHAtMDAyLWtleSE=",
            ),
            (
                "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
                "YW5vdGhlci1yZXN1bHQta2V5LWFwcC0wMDItdGVzdHM=",
            ),
        ],
    ];
    let mut stored = Vec::new();
    for env in keys {
        let setup = Setup::new("code", "0s");
        setup.redact(r#"["args.order"]"#);
        let (child, client) = setup.serve_with(env).await;
        let (run, _) = waiting(&refund(&client, Some("c1"), CODE).await);
        // The identical call joins, so the key is what found the run.
        let (joined, _) = waiting(&refund(&client, Some("c1"), CODE).await);
        stop(child, client).await;
        assert_eq!(joined, run);
        for row in store_rows(setup.path(), "%").await {
            for clear in &forbidden {
                assert!(!row.contains(clear.as_str()), "{clear} in {row}");
            }
        }
        let suspended = store_rows(setup.path(), "suspended%").await;
        assert!(
            suspended.iter().any(|row| row.contains(&run)),
            "the stored run is in no suspended table: {suspended:?}"
        );
        stored.push(long_tokens(&suspended));
    }
    let shared: Vec<&String> = stored[0].intersection(&stored[1]).collect();
    assert!(
        shared.is_empty(),
        "the same in two stores with other keys: {shared:?}"
    );
}

// --- criterion 7: one send ------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_retry_and_resume_run_racing_on_two_serves_send_the_call_once() {
    // Each round stores a transfer on serve A; once approved, A's identical
    // call and B's `resume_run` race. The server takes 5 s to answer, so
    // whichever claims the run first is still sending when the other
    // arrives: the two overlap, as the criterion's race does. The server
    // and the journal see one send; each answer is the result or
    // `run_resuming`, and one of them is the result.
    let setup = Setup::with(
        "code",
        "0s",
        "[[rule]]\nid = \"transfers\"\ntools = [\"svc.transfer\"]\nverdict = \"ask\"\n",
    );
    let (a_child, a) = setup.serve().await;
    let (b_child, b) = setup.serve().await;
    let transferred = |answer: &Value| {
        answer["isError"] != json!(true) && answer.to_string().contains("transferred")
    };
    let orders = ["o-1", "o-2", "o-3"];
    for (round, order) in orders.iter().enumerate() {
        let arguments = json!({"order": order});
        let (run, id) =
            waiting(&call_tool(&a, Some("c1"), "svc.transfer", arguments.clone()).await);
        setup.approve(&id).await;
        let (retry, resumed) = tokio::join!(
            call_tool(&a, Some("c1"), "svc.transfer", arguments.clone()),
            resume_run(&b, Some("c1"), &run)
        );
        for answer in [&retry, &resumed] {
            assert!(
                transferred(answer) || code_of(answer) == "run_resuming",
                "round {round}: {answer}"
            );
        }
        assert!(
            transferred(&retry) || transferred(&resumed),
            "round {round}: no result: {retry} {resumed}"
        );
        assert_eq!(setup.called("transfer"), round + 1, "round {round}");
    }
    stop(a_child, a).await;
    stop(b_child, b).await;
    let entries = journal_entries(setup.path()).await;
    let transfers: std::collections::BTreeSet<(String, u64)> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Call && e.data["tool"] == "svc.transfer")
        .map(|e| (e.run_id.clone(), e.data["sequence"].as_u64().unwrap_or(0)))
        .collect();
    let results = entries
        .iter()
        .filter(|e| {
            e.kind == callgate_journal::EntryKind::Result
                && transfers.contains(&(e.run_id.clone(), e.data["sequence"].as_u64().unwrap_or(0)))
        })
        .count();
    assert_eq!(results, orders.len(), "the journal's transfer results");
}

// --- criterion 8: everything a stored run has applies ---------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_stored_call_is_listed_as_its_conversations_waiting_run() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, _) = waiting(&refund(&client, Some("c1"), "o-1").await);
    let listed = call_within(LIMIT, &client, Some("c1"), "resume_run", json!({})).await;
    stop(child, client).await;
    let runs = listed["structuredContent"]["runs"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let shown = runs
        .iter()
        .find(|r| r["run_id"] == json!(run))
        .unwrap_or_else(|| panic!("not listed: {listed}"));
    assert_eq!(shown["state"], "waiting", "{shown}");
    assert_eq!(shown["tools"], json!(["svc.refund"]), "{shown}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_stored_calls_result_taints_its_conversation_as_a_live_calls_does() {
    // The refund's result is untrusted, and `svc.send` is denied in a
    // conversation that has seen untrusted data. Once the stored refund is
    // answered, c1 has seen it; c2 has not.
    let setup = Setup::with(
        "code",
        "0s",
        "[[label]]\ntools = [\"svc.refund\"]\nadd = [\"untrusted\"]\n\n\
         [[rule]]\nid = \"no-send-after-untrusted\"\ntools = [\"svc.send\"]\n\
         when = 'conv.seen(\"untrusted\")'\nverdict = \"deny\"\n",
    );
    let (child, client) = setup.serve().await;
    let (_, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let retry = refund(&client, Some("c1"), "o-1").await;
    let tainted = call_tool(&client, Some("c1"), "svc.send", json!({"to": "c1"})).await;
    let clean = call_tool(&client, Some("c2"), "svc.send", json!({"to": "c2"})).await;
    stop(child, client).await;
    assert!(refunded(&retry), "{retry}");
    assert_eq!(tainted["isError"], json!(true), "{tainted}");
    assert_ne!(clean["isError"], json!(true), "{clean}");
    assert_eq!(setup.called("send"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_stored_call_takes_its_budget_once() {
    // One refund an hour. Neither the wait nor the retries while it is open
    // count; the approved retry takes the one, so the next refund is over
    // the budget.
    let setup = Setup::with(
        "code",
        "0s",
        "[[budget]]\nid = \"refunds\"\nscope = \"user\"\ntools = [\"svc.refund\"]\nper = \"1/h\"\n",
    );
    let (child, client) = setup.serve().await;
    let first = waiting(&refund(&client, Some("c1"), "o-1").await);
    let open = refund(&client, Some("c1"), "o-1").await;
    setup.approve(&first.1).await;
    let retry = refund(&client, Some("c1"), "o-1").await;
    let over = refund(&client, Some("c1"), "o-2").await;
    stop(child, client).await;
    assert_eq!(waiting(&open), first, "{open}");
    assert!(refunded(&retry), "{retry}");
    assert_eq!(code_of(&over), "budget_exceeded", "{over}");
    assert_eq!(setup.called("refund"), 1);
}

// --- A of the architect's review of #396: a `requestState` retry on a direct tool -------------

/// `svc__refund` of `order`, a direct tool's call (passthrough, or hybrid's
/// `[expose] direct`).
fn direct_refund(order: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("svc__refund").with_arguments(object(json!({"order": order})))
}

#[rstest::rstest]
#[case::passthrough_on_the_same_serve("passthrough", false)]
#[case::passthrough_after_a_restart("passthrough", true)]
#[case::hybrid_on_the_same_serve("hybrid", false)]
#[case::hybrid_after_a_restart("hybrid", true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_request_state_retry_resumes_a_direct_tools_one_call_run(
    #[case] mode: &str,
    #[case] restart: bool,
) {
    // A of the architect's review of #396 (criterion 2): a 2026-07-28
    // client calls a direct tool and gets `input_required`; the short wait
    // passes and the run is stored. The client's retry, with its approval
    // and the same `requestState`, decides the request and resumes the run,
    // on the same `serve` or after a restart: the call is sent once, and
    // its result answers the retry.
    let setup = Setup::mcp(mode, "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, direct_refund("o-1")).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run_id).await;
    let (child, client) = if restart {
        stop_answering(child, client).await;
        setup.serve_answering().await
    } else {
        (child, client)
    };
    assert_eq!(
        setup.called("refund"),
        0,
        "{mode}: sent before its approval"
    );

    let resumed = complete(once(&client, retry(direct_refund("o-1"), &state, approve())).await);
    stop_answering(child, client).await;
    assert_ne!(resumed.is_error, Some(true), "{mode}: {resumed:?}");
    assert!(texts(&resumed).contains("refunded"), "{mode}: {resumed:?}");
    assert_eq!(setup.called("refund"), 1, "{mode}: not sent once");
    assert!(
        setup.pending().await.is_empty(),
        "{mode}: the retry's answer did not decide the request"
    );
    let entries = journal_entries(setup.path()).await;
    assert!(
        entries.iter().any(|e| e.run_id == run_id
            && e.kind == callgate_journal::EntryKind::RunFinished
            && e.data["state"] == "done"),
        "{mode}: run {run_id} did not end done"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_a_scripts_request_state_on_a_direct_tool_is_refused_before_its_answer() {
    // A of the architect's review of #396: a `requestState` that names a
    // script's run, retried on hybrid's direct tool, is refused as a plan's
    // is on a call that is not its script (`invalid_answer`): its answer
    // is not taken, the request stays pending, and nothing is sent.
    let setup = Setup::mcp("hybrid", "0s");
    let (child, client) = setup.serve_answering().await;
    let execute = CallToolRequestParams::new("execute_code").with_arguments(object(json!({
        "code": "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n"
    })));
    let mut asked = input_required(once(&client, execute.clone()).await);
    // Past the plan, if one is asked for first (APP-001).
    let (message, state) = the_request(&asked);
    if message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(execute.clone(), &state, approve())).await);
    }
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run_id).await;

    let refused = complete(once(&client, retry(direct_refund("o-1"), &state, approve())).await);
    stop_answering(child, client).await;
    let refused = serde_json::to_value(refused).expect("json");
    assert_eq!(code_of(&refused), "invalid_answer", "{refused}");
    assert_eq!(setup.called("refund"), 0, "the script's call was sent");
    let still = setup.pending().await;
    assert_eq!(still.len(), 1, "the request was answered: {still:?}");
    assert_eq!(still[0]["run_id"], json!(run_id), "{still:?}");
}

/// `call_tool` of `svc.refund` for `order`, code mode's call of the tool.
fn call_tool_refund(order: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("call_tool").with_arguments(object(
        json!({"tool": "svc.refund", "arguments": {"order": order}}),
    ))
}

/// N7 of the architect's review of #396 at `7f02e192` (ruling): a retry
/// that carries a one-call run's `requestState` must be the stored call,
/// the same tool with the same canonical arguments, on every surface: on
/// a direct tool, that tool; in code mode, `call_tool` of it. Any other
/// call, another tool, other arguments, or a meta-tool, is refused with
/// `invalid_answer`, cause `not_the_same_call`, before its answer is
/// taken: nothing is sent or journaled, and the request stays pending.
/// Before, the retry sent the stored call and answered the other tool with
/// its result. The stored call, retried as the ruling has it, still goes
/// on: in hybrid as code mode's `call_tool`, on a run a direct tool stored.
#[rstest::rstest]
#[case::passthrough("passthrough")]
#[case::hybrid("hybrid")]
#[case::code("code")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n7_a_one_call_runs_request_state_opens_only_its_own_call(#[case] mode: &str) {
    let setup = Setup::mcp(mode, "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = if mode == "code" {
        call_tool_refund("o-1")
    } else {
        direct_refund("o-1")
    };
    let (_, state) = the_request(&input_required(once(&client, asked).await));
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run_id).await;
    let entries = journal_entries(setup.path()).await.len();

    let ping = CallToolRequestParams::new("svc__ping").with_arguments(object(json!({})));
    let execute = CallToolRequestParams::new("execute_code")
        .with_arguments(object(json!({"code": "print('done')\n"})));
    let search = CallToolRequestParams::new("search_tools")
        .with_arguments(object(json!({"query": "refund"})));
    let others: Vec<(&str, CallToolRequestParams)> = match mode {
        "passthrough" => vec![
            ("another tool", ping),
            ("other arguments", direct_refund("o-2")),
        ],
        "hybrid" => vec![
            ("another tool", ping),
            ("other arguments", direct_refund("o-2")),
            ("call_tool with other arguments", call_tool_refund("o-2")),
            ("execute_code", execute),
            ("search_tools", search),
        ],
        _ => vec![
            ("call_tool with other arguments", call_tool_refund("o-2")),
            ("execute_code", execute),
            ("search_tools", search),
        ],
    };
    for (what, other) in others {
        let refused = complete(once(&client, retry(other, &state, approve())).await);
        let refused = serde_json::to_value(refused).expect("json");
        assert_eq!(
            code_of(&refused),
            "invalid_answer",
            "{mode}, {what}: {refused}"
        );
        assert_eq!(
            refused["structuredContent"]["details"]["cause"], "not_the_same_call",
            "{mode}, {what}: {refused}"
        );
    }
    assert_eq!(
        setup.called("refund"),
        0,
        "{mode}: the stored call was sent"
    );
    assert_eq!(setup.called("ping"), 0, "{mode}: the other tool was called");
    let still = setup.pending().await;
    assert_eq!(
        still.len(),
        1,
        "{mode}: the request was answered: {still:?}"
    );
    assert_eq!(
        journal_entries(setup.path()).await.len(),
        entries,
        "{mode}: a refused retry journaled something"
    );

    let same = if mode == "passthrough" {
        direct_refund("o-1")
    } else {
        call_tool_refund("o-1")
    };
    let resumed = complete(once(&client, retry(same, &state, approve())).await);
    stop_answering(child, client).await;
    assert_ne!(resumed.is_error, Some(true), "{mode}: {resumed:?}");
    assert!(texts(&resumed).contains("refunded"), "{mode}: {resumed:?}");
    assert_eq!(setup.called("refund"), 1, "{mode}: not sent once");
}

/// N13 of the architect's review of #396 at `34b9457c` (N7's rule on the
/// last surface): a script's stored run's `requestState` opens only
/// `execute_code` of that same script, matched by the script's MAC and
/// its sealed text, as a plan's state is. `call_tool` (even of the call
/// that asked), `search_tools`, `resume_run` and `execute_code` of another
/// script are refused with `invalid_answer`, cause `not_the_same_call`,
/// before the answer is taken: nothing is sent or journaled, and the
/// request stays pending. Before, any of them resumed the script and
/// answered that call with the script's result. The same script, retried,
/// still goes on, and its call is sent once.
#[rstest::rstest]
#[case::code("code")]
#[case::hybrid("hybrid")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n13_a_scripts_request_state_opens_only_its_own_execute_code(#[case] mode: &str) {
    let setup = Setup::mcp(mode, "0s");
    let (child, client) = setup.serve_answering().await;
    let script = "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n";
    let execute = |code: &str| {
        CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
    };
    let mut asked = input_required(once(&client, execute(script)).await);
    // Past the plan, if one is asked for first (APP-001).
    let (message, state) = the_request(&asked);
    if message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(execute(script), &state, approve())).await);
    }
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run_id).await;
    let entries = journal_entries(setup.path()).await.len();

    let others: Vec<(&str, CallToolRequestParams)> = vec![
        ("call_tool of the call that asked", call_tool_refund("o-1")),
        (
            "search_tools",
            CallToolRequestParams::new("search_tools")
                .with_arguments(object(json!({"query": "refund"}))),
        ),
        (
            "resume_run",
            CallToolRequestParams::new("resume_run")
                .with_arguments(object(json!({"run_id": run_id}))),
        ),
        ("execute_code of another script", execute("print('done')\n")),
    ];
    for (what, other) in others {
        let refused = complete(once(&client, retry(other, &state, approve())).await);
        let refused = serde_json::to_value(refused).expect("json");
        assert_eq!(
            code_of(&refused),
            "invalid_answer",
            "{mode}, {what}: {refused}"
        );
        assert_eq!(
            refused["structuredContent"]["details"]["cause"], "not_the_same_call",
            "{mode}, {what}: {refused}"
        );
    }
    assert_eq!(
        setup.called("refund"),
        0,
        "{mode}: the script's call was sent"
    );
    let still = setup.pending().await;
    assert_eq!(
        still.len(),
        1,
        "{mode}: the request was answered: {still:?}"
    );
    assert_eq!(
        journal_entries(setup.path()).await.len(),
        entries,
        "{mode}: a refused retry journaled something"
    );

    let resumed = complete(once(&client, retry(execute(script), &state, approve())).await);
    stop_answering(child, client).await;
    assert_ne!(resumed.is_error, Some(true), "{mode}: {resumed:?}");
    assert!(texts(&resumed).contains("done"), "{mode}: {resumed:?}");
    assert_eq!(setup.called("refund"), 1, "{mode}: not sent once");
}

// --- criterion 9: docs ----------------------------------------------------------------------

#[test]
fn app_002_gate_md_no_longer_says_a_direct_call_waits_live() {
    let gate = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/architecture/gate.md"),
    )
    .expect("gate.md");
    assert!(
        !gate.contains("A direct or passthrough call waits live."),
        "gate.md still says a direct call waits live"
    );
}

// --- The tester's list on the review of #396 at `34b9457c` (7991748260) ------------------------

/// [`SCRIPT`] without its loop: its calls are known before it runs, so it
/// waits at its plan (APP-001), stored past the short wait (#397).
const PLANNED: &str = "svc.ping()\nsvc.refund(order='o-1')\nprint('done')\n";

/// The kinds of stored run a resume reads the journal of before it goes on.
#[derive(Clone, Copy, Debug)]
enum Stored {
    /// A script stored at its call's ask, past its plan.
    Script,
    /// A script stored at its plan.
    Plan,
    /// A one-call run (#390).
    Call,
}

impl Stored {
    /// Stores a run of this kind from `client` in conversation `c1`, past
    /// its short wait: its run and its request. [`SCRIPT`] raises a plan
    /// first, approved and gone past, so it is stored at the refund's ask
    /// and its resume reads its chain as a replay does, not as a plan's
    /// start does.
    async fn store(self, setup: &Setup, client: &Client) -> (String, String) {
        let execute = |code: &str| {
            call_within(
                PAST_THE_SHORT_WAIT,
                client,
                Some("c1"),
                "execute_code",
                json!({"code": code}),
            )
        };
        let answer = match self {
            Stored::Script => setup.past_plans(client, "c1", SCRIPT).await,
            Stored::Plan => execute(PLANNED).await,
            Stored::Call => refund(client, Some("c1"), "o-1").await,
        };
        let (run, id) = waiting(&answer);
        // The request is the one this kind waits on.
        let pending = setup.pending().await;
        let kind = &request(&pending, &id)["kind"];
        assert_eq!(
            kind == "plan",
            matches!(self, Stored::Plan),
            "{self:?} waits on a {kind} request"
        );
        (run, id)
    }
}

/// Changes run `run_id`'s first journal entry in the store, its trigger
/// dropped first, as anyone who can write the file can: the run's chain no
/// longer verifies.
async fn break_chain(dir: &Path, run_id: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET data = json_set(data, '$.changed', 1) \
         WHERE run_id = ?1 AND idx = 0",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .expect("change the journal")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "run {run_id} has no first entry");
}

/// The data of each `run_finished` entry of run `run_id`, as stored, in
/// order: read from the table, since a broken chain does not read through
/// the journal.
async fn ends(dir: &Path, run_id: &str) -> Vec<Value> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT data FROM journal_entries WHERE run_id = ?1 AND kind = 'run_finished' \
         ORDER BY idx",
    )
    .bind(run_id)
    .fetch_all(&pool)
    .await
    .expect("the run's ends");
    pool.close().await;
    rows.iter()
        .map(|row| serde_json::from_str(row).expect("an entry's data"))
        .collect()
}

/// N8 of the architect's review of #396 at `7f02e192`, the tester's part
/// (b): a stored run resumed over a chain that does not verify ends once,
/// `journal_error`, journaled by its claimer, for a script stored at a
/// call's ask, a script stored at its plan and a one-call run. The end is
/// kept, so the next resume answers it, and nothing is sent. Before the
/// fix of N8, `Recorded::read` journaled the end itself; with that and its
/// claimer's end, the chain held two.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_n8_a_resume_over_a_broken_chain_journals_its_end_once(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    break_chain(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "journal_error", "{kind:?}: {resumed}");
    assert_eq!(code_of(&again), "journal_error", "{kind:?}: {again}");
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{kind:?}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{kind:?}: {ends:?}");
    assert_eq!(setup.called("refund"), 0, "{kind:?}");
}

/// N8, part (b)'s other half: a claimer whose claim another claim took
/// before its end journals none. A reads the broken chain and holds at
/// `run_ending`, right before it would journal the end; the test clock
/// passes A's whole lease; B claims the run, reads the same chain and holds
/// there too; both go on. B ends the run. A, its claim gone, journals
/// nothing and answers as a resume while B runs it: B's end, or
/// `run_resuming`. The chain holds one end.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_n8_a_claimer_that_lost_its_claim_journals_no_end(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    break_chain(setup.path(), &run).await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (lost, ended) = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "run_ending").await;
        // `run_ending` holds the next claimer again.
        std::fs::remove_file(holds.join("run_ending-held")).expect("re-arm");
        // Past A's whole lease: a script's 60 s to start, its 30 s and the
        // 30 s grace; a call's 60 s to send, the server's 60 s and the
        // grace.
        set_clock(&clock, 600);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "run_ending").await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        (a.await, b.await)
    };
    stop(child, client).await;
    assert_eq!(code_of(&ended), "journal_error", "{kind:?}: {ended}");
    assert!(
        matches!(code_of(&lost), "journal_error" | "run_resuming"),
        "{kind:?}: {lost}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{kind:?}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{kind:?}: {ends:?}");
    assert_eq!(setup.called("refund"), 0, "{kind:?}");
}

/// N1 of the architect's review of #396 at `7f02e192`, its kept end (the
/// tester's list): a call whose time to send ran out after its `allow`
/// ends `server_unavailable`, cause `not_sent_in_time`, and that end is
/// journaled once and kept on its row, so the next claimer answers it and
/// sends nothing.
///
/// Condition 1 of answer (i) on item 2 of #396, its negative: only a send
/// the dispatcher refused with cause `stopping` gives its spend back.
/// `not_sent_in_time` is the dispatcher's refusal too, after the spend and
/// before any byte is written to the server, and its spend is kept: the
/// request's item stays spent by the resume's own decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n1_a_call_not_sent_in_time_keeps_its_end_for_the_next_claimer() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_allowed:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let resumed = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "call_allowed").await;
        // The claim was taken at 0 s: its time to send ends at 60 s.
        set_clock(&clock, 61);
        std::fs::write(holds.join("call_allowed-release"), b"").expect("release");
        resume.await
    };
    // The next claimer, on the same clock: the stage lets it pass.
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "server_unavailable", "{resumed}");
    assert_eq!(
        resumed["structuredContent"]["details"]["cause"], "not_sent_in_time",
        "{resumed}"
    );
    assert_eq!(
        again["structuredContent"], resumed["structuredContent"],
        "the next claimer did not answer the kept end: {again}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["state"], "failed", "{ends:?}");
    assert_eq!(setup.called("refund"), 0, "the call was sent past its time");
    // Not `stopping`: the spend is not given back. The item is spent once,
    // under the decision whose `ask` the approval answers, right before
    // the resume's `allow`.
    let spends = spends_of(setup.path(), &id).await;
    assert_eq!(
        spends.len(),
        1,
        "a send refused with not_sent_in_time gave its spend back: {spends:?}"
    );
    let decisions = of_kind(setup.path(), &run, callgate_journal::EntryKind::Decision).await;
    let allows: Vec<usize> = decisions
        .iter()
        .enumerate()
        .filter(|(_, d)| d["tool"] == "svc.refund" && d["verdict"] == "allow")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(allows.len(), 1, "the call's decisions: {decisions:#?}");
    let asked = &decisions[allows[0] - 1];
    assert_eq!(asked["verdict"], "ask", "{decisions:#?}");
    assert_eq!(
        spends[0].1.as_deref(),
        asked["decision_id"].as_str(),
        "the item is not spent by the resume's decision: {decisions:#?}"
    );
}

/// Ruling 4 on B1 of the architect's review of #396 at `34b9457c`: a
/// claimer that lets its run go ends the run's span its resume started,
/// so no span stays open for the run id. The run is stored by a `serve`
/// with no telemetry; a second, exporting, resumes it, and its claimer
/// gives the row back out of time (N4's flow). Nothing resumes the run
/// after it, and its `callgate.run` span is exported once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_b1_r4_a_claimer_that_lets_its_run_go_ends_its_span() {
    let collector = callgate_testkit::otlp::Collector::start().await;
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    stop(child, client).await;
    setup.approve(&id).await;
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("the config");
    callgate_testkit::home::write_config(
        &config,
        &format!(
            "{text}\n[telemetry]\notlp_endpoint = {:?}\n",
            collector.endpoint()
        ),
    );
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let unheld = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "call_claimed").await;
        set_clock(&clock, 61);
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        resume.await
    };
    stop(child, client).await;
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        unheld["structuredContent"]["details"]["retry_after_ms"], 0,
        "the row was not given back: {unheld}"
    );
    let of_run = |spans: &[callgate_testkit::otlp::Span]| {
        spans
            .iter()
            .filter(|s| {
                s.name == "callgate.run" && s.attributes.get("callgate.run.id") == Some(&json!(run))
            })
            .count()
    };
    let spans = collector
        .wait_for(Duration::from_secs(10), |spans| of_run(spans) > 0)
        .await;
    assert_eq!(of_run(&spans), 1, "{spans:#?}");
}

/// The config of L's tests: one worker, so a run that holds it keeps every
/// other run waiting for one.
const ONE_WORKER: &str = "[execute]\npool_size = 1\n";

/// A refund the loop hides from the plan preview, so the script asks for it
/// only when it runs (APP-001).
const ONE_REFUND: &str = "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n";

/// Waits until `stage` holds in `holds`.
async fn wait_held(holds: &Path, stage: &str) {
    let held = holds.join(format!("{stage}-held"));
    let deadline = Instant::now() + LIMIT;
    while !held.exists() {
        assert!(Instant::now() < deadline, "{stage} was never reached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Lets `stage` go on in `holds`.
fn release(holds: &Path, stage: &str) {
    std::fs::write(holds.join(format!("{stage}-release")), b"").expect("release");
}

/// Makes `stage` hold the next one to reach it, once every one before
/// passed (whether or not one reached it).
fn rearm(holds: &Path, stage: &str) {
    std::fs::remove_file(holds.join(format!("{stage}-release"))).expect("re-arm");
    let held = holds.join(format!("{stage}-held"));
    if held.exists() {
        std::fs::remove_file(held).expect("re-arm");
    }
}

/// L1 of the architect's review of #396 at `721a8899`: a claimer that has
/// no worker by the end of its window (`RESUME_PRE_RUN_MS` from its claim)
/// does not start its run. Script run S asks for a refund and is stored.
/// Run O, in another conversation, holds the one worker (its call is held
/// at `script_call`). S is approved, and claimer A claims it at 0 s and
/// waits for a worker; the clock passes the window. A gives its row back,
/// lets go of what it keeps here, journals no end and no result, and
/// answers `run_resuming`. Once O ends, a resume at 61 s (well within the
/// lease A's claim took) claims the run and runs it to its end, its refund
/// sent once. Before, A waited for a worker with no bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_l1_a_claimer_with_no_worker_by_the_end_of_its_window_gives_its_row_back() {
    let setup = Setup::with("code", "0s", ONE_WORKER);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call,worker_waiting:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    // S passes both stages: its plan, approved past the short wait, is
    // continued by a resume (`worker_waiting`), and its call reaches the
    // host (`script_call`). It asks and is stored.
    release(&holds, "script_call");
    release(&holds, "worker_waiting");
    let asked = setup.past_plans(&client, "c1", ONE_REFUND).await;
    rearm(&holds, "script_call");
    rearm(&holds, "worker_waiting");
    let (run, id) = waiting(&asked);
    let occupier = {
        let peer = client.peer().clone();
        tokio::spawn(async move {
            peer.call_tool(params(
                "execute_code",
                json!({"code": "svc.ping()\nprint('pinged')\n"}),
                Some("c2"),
            ))
            .await
        })
    };
    wait_held(&holds, "script_call").await;
    setup.approve(&id).await;
    let given_back = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "worker_waiting").await;
        release(&holds, "worker_waiting");
        // A is in its wait for a worker when its window passes.
        tokio::time::sleep(Duration::from_millis(500)).await;
        set_clock(&clock, 61);
        tokio::time::timeout(Duration::from_secs(20), a)
            .await
            .expect("A waited for a worker past its window")
    };
    let kept_here = held_for(&holds, &run);
    let refunds_then = setup.called("refund");
    let written_then: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| {
            e.run_id == run
                && matches!(
                    e.kind,
                    callgate_journal::EntryKind::RunFinished | callgate_journal::EntryKind::Result
                )
        })
        .collect();
    release(&holds, "script_call");
    let pinged = tokio::time::timeout(LIMIT, occupier)
        .await
        .expect("O ends")
        .expect("task")
        .expect("O's answer");
    let pinged = serde_json::to_value(pinged).expect("json");
    let done = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&given_back), "run_resuming", "{given_back}");
    assert!(
        kept_here.is_empty(),
        "A keeps {kept_here:?} for run {run} here"
    );
    assert_eq!(refunds_then, 0, "A sent the refund");
    assert!(written_then.is_empty(), "A journaled {written_then:#?}");
    assert!(pinged.to_string().contains("pinged"), "{pinged}");
    assert!(
        done["isError"] != json!(true) && done.to_string().contains("done"),
        "the later resume: {done}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(ends(setup.path(), &run).await.len(), 1);
}

/// L2 of the architect's review of #396 at `721a8899`: a claimer that got
/// its worker late in its window and runs for its whole wall time keeps
/// its run until its lease passes. Script run S asks for a refund and is
/// stored; approvals come through the client (`mcp`). Claimer A, the
/// approving `requestState` retry, claims S at 0 s, gets the worker at
/// 59 s, and is held in its run at its refund (`script_call`). At 119 s,
/// within A's lease (claim, 60 s window, 30 s wall time, 30 s grace), a
/// `resume_run` and the same retry again, from the same `serve` and from a
/// second one, take nothing: `run_resuming`, or for the retry how its
/// request was decided (`approval_decided`; the ruling on #291 of
/// 2026-12-23). A goes on: the run ends once, done, its refund sent once.
/// Before, A's lease was its claim, its wall time and the grace, so at
/// 119 s any of them took the run from a healthy A.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_l2_a_late_started_resume_keeps_its_run_until_its_lease() {
    let setup = Setup::with("code", "0s", ONE_WORKER);
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("config").replacen(
        "channels = [\"terminal\"]",
        "channels = [\"mcp\"]",
        1,
    );
    std::fs::write(&config, text).expect("write the config");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call,worker_waiting:{}", holds.display());
    let clock_path = clock.to_str().expect("a UTF-8 path");
    let env = [
        ("CALLGATE_TEST_CLOCK", clock_path),
        ("CALLGATE_TEST_STORE", hook.as_str()),
    ];
    let (child, client) = setup.serve_answering_with(&env).await;
    let execute = CallToolRequestParams::new("execute_code")
        .with_arguments(object(json!({"code": ONE_REFUND})));
    // S passes both stages, past its plan if one is asked for first
    // (APP-001); its call asks, and S is stored past the short wait.
    release(&holds, "script_call");
    release(&holds, "worker_waiting");
    let mut asked = input_required(once(&client, execute.clone()).await);
    let (message, state) = the_request(&asked);
    if message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(execute.clone(), &state, approve())).await);
    }
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run).await;
    rearm(&holds, "script_call");
    rearm(&holds, "worker_waiting");
    let a = {
        let peer = client.peer().clone();
        let approving = retry(execute.clone(), &state, approve());
        tokio::spawn(async move { peer.call_tool_once(approving).await })
    };
    wait_held(&holds, "worker_waiting").await;
    set_clock(&clock, 59);
    release(&holds, "worker_waiting");
    wait_held(&holds, "script_call").await;
    set_clock(&clock, 119);
    let resume =
        || CallToolRequestParams::new("resume_run").with_arguments(object(json!({"run_id": run})));
    let here = [
        complete(once(&client, resume()).await),
        complete(once(&client, retry(execute.clone(), &state, approve())).await),
    ];
    let (second, other) = setup.serve_answering_with(&env).await;
    let there = [
        complete(once(&other, resume()).await),
        complete(once(&other, retry(execute.clone(), &state, approve())).await),
    ];
    stop_answering(second, other).await;
    release(&holds, "script_call");
    let done = complete(
        tokio::time::timeout(LIMIT, a)
            .await
            .expect("A ends")
            .expect("task")
            .expect("A's answer"),
    );
    stop_answering(child, client).await;
    for (place, [resumed, retried]) in [("here", here), ("on a second serve", there)] {
        let resumed = serde_json::to_value(resumed).expect("json");
        assert_eq!(code_of(&resumed), "run_resuming", "{place}: {resumed}");
        let retried = serde_json::to_value(retried).expect("json");
        assert!(
            matches!(code_of(&retried), "run_resuming" | "approval_decided"),
            "{place}: {retried}"
        );
    }
    assert_ne!(done.is_error, Some(true), "A: {done:?}");
    assert!(texts(&done).contains("done"), "A: {done:?}");
    assert_eq!(setup.called("refund"), 1);
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["state"], "done", "{ends:?}");
}

// --- N10 and N11 of the review of `7f02e192` (stages `run_stopping` and `answer_journaling`) ---

/// The `approval` records of request `approval_id` in run `run_id`'s chain,
/// as stored.
async fn approval_records(dir: &Path, run_id: &str, approval_id: &str) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM journal_entries WHERE run_id = ?1 AND kind = 'approval' \
         AND json_extract(data, '$.approval_id') = ?2",
    )
    .bind(run_id)
    .bind(approval_id)
    .fetch_one(&pool)
    .await
    .expect("count the approval records");
    pool.close().await;
    count
}

/// Renames table `from` of the store to `to`, as a failure to read it.
async fn rename_table(dir: &Path, from: &str, to: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {from} RENAME TO {to}"
    )))
    .execute(&pool)
    .await
    .unwrap_or_else(|e| panic!("rename {from} to {to}: {e}"));
    pool.close().await;
}

/// N10 of the architect's review of #396 at `7f02e192`, on the one-call
/// path: a live call whose run a join ended meanwhile answers how the run
/// ended, never `approval_pending` for a run that ended. Since the merge of
/// main, a live run's own process holds off a join while it runs (the
/// review at `721a8899`), so the join is a second `serve` on the same
/// store, once the test clock is past the live call's `live_until_ms`.
/// The live call's short wait gives up and it holds at `run_stopping`,
/// right before the store is asked how its run stopped; its request is
/// denied; the second `serve`'s identical call answers the denial and ends
/// the run; the live call goes on and answers the denial too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n10_a_live_call_whose_run_a_join_ended_answers_its_end() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (other, joiner) = setup.serve_with(&[clock_env]).await;
    let (live, joined, run) = {
        let call = refund(&client, Some("c1"), "o-1");
        tokio::pin!(call);
        until_held(&mut call, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("an id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        setup.deny(&id).await;
        // Past the live call's `live_until_ms`: its server's timeout, the
        // short wait and the grace.
        set_clock(&clock, 600);
        let joined = refund(&joiner, Some("c1"), "o-1").await;
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (call.await, joined, run)
    };
    stop(other, joiner).await;
    stop(child, client).await;
    assert_eq!(code_of(&joined), "approval_denied", "{joined}");
    assert_eq!(
        code_of(&live),
        "approval_denied",
        "the live call did not answer its run's end: {live}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(setup.called("refund"), 0);
}

/// N10 on the script path: a script resumed past its plan whose refund's
/// short wait gives up holds at `run_stopping`; its request is denied; the
/// same script again, from a second `serve` once the clock is past the
/// run's `live_until_ms`, answers the denial and ends the run; the held
/// script goes on and answers the denial, not `approval_pending`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_n10_a_live_script_whose_run_a_join_ended_answers_its_end() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (other, joiner) = setup.serve_with(&[clock_env]).await;
    // The script waits at its plan first, with no worker: no `run_stopping`.
    let (run, plan) = waiting(
        &call_within(
            PAST_THE_SHORT_WAIT,
            &client,
            Some("c1"),
            "execute_code",
            json!({"code": SCRIPT}),
        )
        .await,
    );
    setup.approve(&plan).await;
    let (live, joined) = {
        let resumed = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resumed);
        until_held(&mut resumed, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        assert_eq!(pending[0]["kind"], "call", "{pending:?}");
        setup.deny(pending[0]["id"].as_str().expect("an id")).await;
        // Past the run's `live_until_ms`: its 30 s, the short wait and the
        // grace.
        set_clock(&clock, 600);
        let joined = call_within(
            PAST_THE_SHORT_WAIT,
            &joiner,
            Some("c1"),
            "execute_code",
            json!({"code": SCRIPT}),
        )
        .await;
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (resumed.await, joined)
    };
    stop(other, joiner).await;
    stop(child, client).await;
    assert_eq!(code_of(&joined), "approval_denied", "{joined}");
    assert_eq!(
        code_of(&live),
        "approval_denied",
        "the live script did not answer its run's end: {live}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(setup.called("refund"), 0);
}

/// Item 4 of the architect's read of #466 at `1564b28a`: N10's live call and
/// live script, whose run a join ended while they held at `run_stopping`,
/// with a journal that cannot be read when they go on. Whether the run
/// ended is not known, so the answer is that callgate could not read it:
/// not `approval_pending`, and no `suspended` state is journaled after the
/// run's end.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_live_run_that_cannot_read_its_end_is_not_answered_as_waiting(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (reads, reads_file) = reads_fail_env(setup.path());
    let (child, client) = setup
        .serve_with(&[
            clock_env,
            ("CALLGATE_TEST_STORE", &hook),
            (reads, reads_file.as_str()),
        ])
        .await;
    let (other, joiner) = setup.serve_with(&[clock_env]).await;
    let execute = |client| {
        call_within(
            PAST_THE_SHORT_WAIT,
            client,
            Some("c1"),
            "execute_code",
            json!({"code": SCRIPT}),
        )
    };
    let script = matches!(kind, Stored::Script);
    // The script waits at its plan first, with no worker: no `run_stopping`.
    let planned = if script {
        let (run, plan) = waiting(&execute(&client).await);
        setup.approve(&plan).await;
        Some(run)
    } else {
        None
    };
    let (live, run, before) = {
        let live = async {
            match &planned {
                Some(run) => resume_run(&client, Some("c1"), run).await,
                None => refund(&client, Some("c1"), "o-1").await,
            }
        };
        tokio::pin!(live);
        until_held(&mut live, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        setup.deny(pending[0]["id"].as_str().expect("an id")).await;
        // Past the run's `live_until_ms`.
        set_clock(&clock, 600);
        let joined = if script {
            execute(&joiner).await
        } else {
            refund(&joiner, Some("c1"), "o-1").await
        };
        assert_eq!(code_of(&joined), "approval_denied", "{kind:?}: {joined}");
        let before = chain(setup.path(), &run).await;
        EndFault::ReadFailsWritesWork
            .begin(setup.path(), &run, "a live run")
            .await;
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (live.await, run, before)
    };
    stop(other, joiner).await;
    stop(child, client).await;
    std::fs::remove_file(reads_fail(setup.path())).expect("the reads work again");
    assert_eq!(code_of(&live), "journal_error", "{kind:?}: {live}");
    assert!(
        text_of(&live).contains(STORE_UNAVAILABLE),
        "{kind:?}: {live}"
    );
    let after = chain(setup.path(), &run).await;
    assert_eq!(after, before, "{kind:?}: something was journaled: {live}");
    assert_eq!(setup.called("refund"), 0, "{kind:?}");
}

/// The kinds of run `run_id`'s journal entries, in order: read from the
/// table, since a broken chain does not read through the journal.
async fn stored_kinds(dir: &Path, run_id: &str) -> Vec<String> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let kinds =
        sqlx::query_scalar("SELECT kind FROM journal_entries WHERE run_id = ?1 ORDER BY idx")
            .bind(run_id)
            .fetch_all(&pool)
            .await
            .expect("the run's entries");
    pool.close().await;
    kinds
}

/// The architect's answer on item 4 (8058791849 on #466): a live run that
/// holds at `run_stopping` while its row is removed and its chain broken,
/// with no end in it. There is no row to resume, so the answer is never
/// `approval_pending`: it is the `journal_error` a later ask gets for that
/// chain, and nothing is journaled onto it.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_live_run_with_no_row_and_a_broken_chain_is_not_answered_as_waiting(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (child, client) = setup.serve_with(&[("CALLGATE_TEST_STORE", &hook)]).await;
    // The script waits at its plan first, with no worker: no `run_stopping`.
    let planned = if matches!(kind, Stored::Script) {
        let (run, plan) = waiting(
            &call_within(
                PAST_THE_SHORT_WAIT,
                &client,
                Some("c1"),
                "execute_code",
                json!({"code": SCRIPT}),
            )
            .await,
        );
        setup.approve(&plan).await;
        Some(run)
    } else {
        None
    };
    let (live, run, before) = {
        let live = async {
            match &planned {
                Some(run) => resume_run(&client, Some("c1"), run).await,
                None => refund(&client, Some("c1"), "o-1").await,
            }
        };
        tokio::pin!(live);
        until_held(&mut live, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        let removed = edit_store(
            setup.path(),
            "DELETE FROM suspended WHERE run_id = ?1",
            &[&run],
        )
        .await;
        assert_eq!(removed, 1, "{kind:?}: the run has no row");
        break_chain(setup.path(), &run).await;
        let before = stored_kinds(setup.path(), &run).await;
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (live.await, run, before)
    };
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&live), "journal_error", "{kind:?}: {live}");
    assert!(
        text_of(&live).contains("does not verify"),
        "{kind:?}: {live}"
    );
    assert_eq!(
        live["structuredContent"], again["structuredContent"],
        "{kind:?}: a later ask answers something else"
    );
    let after = stored_kinds(setup.path(), &run).await;
    assert_eq!(after, before, "{kind:?}: something was journaled: {live}");
    assert_eq!(setup.called("refund"), 0, "{kind:?}");
}

/// N11 of the architect's review of #396 at `7f02e192`: a claimer whose
/// read of its request fails in `journal_answer_once` journals nothing
/// there, and the call it then decides journals no `approval` record
/// either: an earlier claimer got it stored. The first claimer journals
/// the request's answer and gives its row back out of time (N4's flow).
/// The second holds at `answer_journaling` while the `approvals` table is
/// renamed, so its read fails; at `call_claimed` the table is put back,
/// and it decides and sends the call. The chain holds one `approval`
/// record of the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_n11_a_failed_read_of_the_answer_journals_no_second_approval() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:answer_journaling,call_claimed:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let rearm = |stage: &str| {
        for end in ["held", "release"] {
            std::fs::remove_file(holds.join(format!("{stage}-{end}"))).expect("re-arm");
        }
    };
    let release = |stage: &str| {
        std::fs::write(holds.join(format!("{stage}-release")), b"").expect("release");
    };
    let unheld = {
        let first = resume_run(&client, Some("c1"), &run);
        tokio::pin!(first);
        until_held(&mut first, &holds, "answer_journaling").await;
        release("answer_journaling");
        until_held(&mut first, &holds, "call_claimed").await;
        rearm("answer_journaling");
        // Its time to send ends at 60 s.
        set_clock(&clock, 61);
        release("call_claimed");
        first.await
    };
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        unheld["structuredContent"]["details"]["retry_after_ms"], 0,
        "the row was not given back: {unheld}"
    );
    assert_eq!(approval_records(setup.path(), &run, &id).await, 1);
    rearm("call_claimed");
    let resumed = {
        let second = resume_run(&client, Some("c1"), &run);
        tokio::pin!(second);
        until_held(&mut second, &holds, "answer_journaling").await;
        rename_table(setup.path(), "approvals", "approvals_gone").await;
        release("answer_journaling");
        until_held(&mut second, &holds, "call_claimed").await;
        rename_table(setup.path(), "approvals_gone", "approvals").await;
        release("call_claimed");
        second.await
    };
    stop(child, client).await;
    assert!(
        refunded(&resumed),
        "the second claimer did not send it: {resumed}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(
        approval_records(setup.path(), &run, &id).await,
        1,
        "the call decided again journaled the request's answer a second time"
    );
}

// --- findings 1, 2 and 4 of the architect's read of #396 at `178378a6` (8009769789) ---

/// A refund the plan preview shows: the run waits for its plan, and the
/// plan's approval covers the call.
const PLANNED_REFUND: &str = "svc.refund(order='o-1')\nprint('done')\n";

/// The test clock's start (`set_clock`'s 0 s), in milliseconds since the epoch.
const CLOCK_START_MS: u64 = 1_935_817_689_000;

/// The script run's wall-time limit, `RESUME_PRE_RUN_MS` and `LEASE_GRACE_MS`.
const WALL_MS: u64 = 30_000;
const WINDOW_MS: u64 = 60_000;
const GRACE_MS: u64 = 30_000;

/// Runs `svc.ping()` in conversation `c2`, a run that holds the one worker
/// while its call is held at `script_call`. Its answer, once it ends.
fn occupy(client: &Client) -> tokio::task::JoinHandle<Value> {
    let peer = client.peer().clone();
    tokio::spawn(async move {
        let answer = peer
            .call_tool(params(
                "execute_code",
                json!({"code": "svc.ping()\nprint('pinged')\n"}),
                Some("c2"),
            ))
            .await
            .expect("O's answer");
        serde_json::to_value(answer).expect("json")
    })
}

/// Run `run`'s journal entries of `kind`, as data.
async fn of_kind(dir: &Path, run: &str, kind: callgate_journal::EntryKind) -> Vec<Value> {
    journal_entries(dir)
        .await
        .into_iter()
        .filter(|e| e.run_id == run && e.kind == kind)
        .map(|e| e.data)
        .collect()
}

/// Run `run`'s row: its `wall_ms` and `lease_until_ms`, or `None` when it
/// has none.
async fn row_times(dir: &Path, run: &str) -> Option<(i64, i64)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT wall_ms, lease_until_ms FROM suspended WHERE run_id = ?1")
            .bind(run)
            .fetch_optional(&pool)
            .await
            .expect("the run's row");
    pool.close().await;
    row
}

/// Stores, `serve`d with the test clock at 0 s and `script_call` and
/// `worker_waiting` held: run S, waiting for its plan past the short wait
/// (0 s), its plan then approved; and run O holding the one worker. A
/// `resume_run` of S (claimer A) claims S's row and its plan at 0 s and
/// waits for a worker; the clock passes A's window (61 s), and A answers.
/// Returns `serve`, its client, S's run and plan ids, O's task and A's
/// answer.
async fn plan_given_back(
    setup: &Setup,
    clock: &Path,
    holds: &Path,
) -> (
    Child,
    Client,
    String,
    String,
    tokio::task::JoinHandle<Value>,
    Value,
) {
    set_clock(clock, 0);
    let hook = format!("hold:script_call,worker_waiting:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let asked = client
        .peer()
        .call_tool(params(
            "execute_code",
            json!({"code": PLANNED_REFUND}),
            Some("c1"),
        ))
        .await
        .expect("execute_code");
    let (run, plan) = waiting(&serde_json::to_value(asked).expect("json"));
    assert!(
        setup
            .pending()
            .await
            .iter()
            .any(|r| r["id"] == plan.as_str() && r["kind"] == "plan"),
        "S does not wait for its plan"
    );
    let occupier = occupy(&client);
    wait_held(holds, "script_call").await;
    setup.approve_at(&plan, clock).await;
    let answer = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, holds, "worker_waiting").await;
        release(holds, "worker_waiting");
        // A is in its wait for a worker when its window passes.
        tokio::time::sleep(Duration::from_millis(500)).await;
        set_clock(clock, 61);
        tokio::time::timeout(Duration::from_secs(20), a)
            .await
            .expect("A waited for a worker past its window")
    };
    (child, client, run, plan, occupier, answer)
}

/// Finding 1 of the architect's read of #396 at `178378a6` (8009769789): a
/// plan's continuation that gives its row back leaves the run to the next
/// claimer, which runs the script. S waits for its plan and is stored; O
/// holds the one worker; the plan is approved. Claimer A, a `resume_run`,
/// claims S's row and its plan, journals the plan's answer, has no worker
/// by the end of its window, and gives the row back (`run_resuming`, 0 ms).
/// Once O ends, the same `resume_run` runs the script: the plan's answer
/// journaled once, one decision for the refund, one refund, one end, done.
/// Before: the next claimer read "plan claimed, row not taken" as another
/// `serve` having run it, answered `approval_decided`, and the approved
/// script never ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_f1_a_plan_continuation_that_gave_its_row_back_runs_at_the_next_resume() {
    let setup = Setup::with("code", "0s", ONE_WORKER);
    let clock = setup.path().join("clock");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let (child, client, run, plan, occupier, given_back) =
        plan_given_back(&setup, &clock, &holds).await;
    let refunds_then = setup.called("refund");
    release(&holds, "script_call");
    let pinged = tokio::time::timeout(LIMIT, occupier)
        .await
        .expect("O ends")
        .expect("task");
    assert!(pinged.to_string().contains("pinged"), "{pinged}");
    let done = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&given_back), "run_resuming", "{given_back}");
    assert_eq!(
        given_back["structuredContent"]["details"]["retry_after_ms"], 0,
        "A did not give its row back: {given_back}"
    );
    assert_eq!(refunds_then, 0, "A sent the refund");
    assert!(
        done["isError"] != json!(true) && done.to_string().contains("done"),
        "the next resume did not run the script: {done}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(ends(setup.path(), &run).await.len(), 1);
    let answers: Vec<Value> = of_kind(setup.path(), &run, callgate_journal::EntryKind::Approval)
        .await
        .into_iter()
        .filter(|a| a["approval_id"] == plan.as_str())
        .collect();
    assert_eq!(answers.len(), 1, "the plan's answer: {answers:#?}");
    // A call its plan answers is journaled as its ask, then its allow by
    // the plan (plan_preview.rs): decided once is those two records.
    let refunds: Vec<(Value, Value)> =
        of_kind(setup.path(), &run, callgate_journal::EntryKind::Decision)
            .await
            .into_iter()
            .filter(|d| d["tool"] == "svc.refund")
            .map(|d| (d["verdict"].clone(), d["allowed_by"].clone()))
            .collect();
    assert_eq!(
        refunds,
        [(json!("ask"), Value::Null), (json!("allow"), json!("plan"))],
        "the refund's decisions"
    );
}

/// Finding 1, the sweep: a plan row given back (as in the test above) and
/// then past its request's expiry (the approval timeout, 1 h) is ended by a
/// `serve`'s start-up sweep: one end, `approval_expired` (an approval past
/// its expiry, unused), the plan's answer journaled once, nothing sent.
/// Before: the sweep read "plan claimed, row not taken" as another `serve`
/// having run it, removed the row and journaled nothing, so the chain kept
/// `running` with no end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_f1_a_given_back_plan_row_past_its_expiry_is_ended_by_the_sweep() {
    let setup = Setup::with("code", "0s", ONE_WORKER);
    let clock = setup.path().join("clock");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let (child, client, run, plan, occupier, given_back) =
        plan_given_back(&setup, &clock, &holds).await;
    assert_eq!(code_of(&given_back), "run_resuming", "{given_back}");
    release(&holds, "script_call");
    let _ = tokio::time::timeout(LIMIT, occupier).await;
    stop(child, client).await;
    assert_eq!(setup.called("refund"), 0, "A sent the refund");
    set_clock(&clock, 3_700);
    let (child, client) = setup
        .serve_with(&[("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))])
        .await;
    stop(child, client).await;
    let ends = ends(setup.path(), &run).await;
    assert_eq!(
        ends.len(),
        1,
        "the sweep ended nothing or ended it twice: {ends:#?}"
    );
    assert_eq!(ends[0]["cause"], "approval_expired", "{ends:#?}");
    let answers: Vec<Value> = of_kind(setup.path(), &run, callgate_journal::EntryKind::Approval)
        .await
        .into_iter()
        .filter(|a| a["approval_id"] == plan.as_str())
        .collect();
    assert_eq!(answers.len(), 1, "the plan's answer: {answers:#?}");
    assert_eq!(setup.called("refund"), 0);
}

/// Finding 2 of the architect's read of #396 at `178378a6` (8009769789): a
/// live `execute_code` whose plan is approved within the short wait claims
/// its row and starts through the same bounded start as every claimer of a
/// script row (its start-by instant). O holds the one worker; S's plan is
/// approved within the 30 s short wait, and S claims its row at 0 s; S's
/// start has no worker by the end of its window (the clock at 61 s) and answers
/// `run_resuming`, its row given back (0 ms), nothing sent. Once O ends,
/// `resume_run` runs the script once. Before: the live start waited for a
/// worker with no bound, past its lease, while another `serve` could take
/// the row and run the script a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_f2_a_live_start_with_no_worker_by_its_window_gives_its_row_back() {
    let setup = Setup::with("code", "30s", ONE_WORKER);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let occupier = occupy(&client);
    wait_held(&holds, "script_call").await;
    let live = {
        let peer = client.peer().clone();
        tokio::spawn(async move {
            peer.call_tool(params(
                "execute_code",
                json!({"code": PLANNED_REFUND}),
                Some("c1"),
            ))
            .await
        })
    };
    let plan = setup
        .wait_pending(1)
        .await
        .into_iter()
        .find(|r| r["kind"] == "plan")
        .expect("S's plan");
    let run = plan["run_id"].as_str().expect("run_id").to_owned();
    setup
        .approve_at(plan["id"].as_str().expect("id"), &clock)
        .await;
    // S's start claims its row at 0 s (its lease set), then waits for the
    // worker O holds; the clock then passes its window.
    let deadline = Instant::now() + LIMIT;
    while !row_times(setup.path(), &run)
        .await
        .is_some_and(|(_, lease)| lease > 0)
    {
        assert!(Instant::now() < deadline, "S's start never claimed its row");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    set_clock(&clock, 61);
    let started = tokio::time::timeout(Duration::from_secs(20), live)
        .await
        .expect("the live start waited for a worker past its window")
        .expect("task")
        .expect("execute_code");
    let started = serde_json::to_value(started).expect("json");
    let refunds_then = setup.called("refund");
    release(&holds, "script_call");
    let pinged = tokio::time::timeout(LIMIT, occupier)
        .await
        .expect("O ends")
        .expect("task");
    assert!(pinged.to_string().contains("pinged"), "{pinged}");
    let done = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&started), "run_resuming", "{started}");
    assert_eq!(
        started["structuredContent"]["details"]["run_id"],
        run.as_str(),
        "{started}"
    );
    assert_eq!(
        started["structuredContent"]["details"]["retry_after_ms"], 0,
        "the live start did not give its row back: {started}"
    );
    assert_eq!(refunds_then, 0, "the live start sent the refund");
    assert!(
        done["isError"] != json!(true) && done.to_string().contains("done"),
        "the resume did not run the script: {done}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(ends(setup.path(), &run).await.len(), 1);
}

/// Finding 4 of the architect's read of #396 at `178378a6` (8009769789): a
/// script row stored before the window (its `wall_ms` the wall time only,
/// as `main` stores it) gets the window's lease at its first claim. S waits
/// for its plan and is stored; its row is put back to the old form; the
/// plan is approved. A `resume_run` at 0 s claims it and runs it: while its
/// refund is held at `script_call`, the row's lease is claim + window +
/// wall time + grace, and it runs to its end once, the refund sent once.
/// Before: its start-by instant was its claim, so the claimer gave it back
/// at once ("no worker was free", 0 ms) at every claim.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_f4_a_row_stored_without_the_window_gets_it_at_its_first_claim() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let asked = client
        .peer()
        .call_tool(params(
            "execute_code",
            json!({"code": PLANNED_REFUND}),
            Some("c1"),
        ))
        .await
        .expect("execute_code");
    let (run, plan) = waiting(&serde_json::to_value(asked).expect("json"));
    let (stored_wall, _) = row_times(setup.path(), &run).await.expect("S's row");
    assert_eq!(
        stored_wall,
        (WINDOW_MS + WALL_MS) as i64,
        "S's row as stored now"
    );
    {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
            )
            .await
            .expect("open the store");
        let changed = sqlx::query("UPDATE suspended SET wall_ms = ?1 WHERE run_id = ?2")
            .bind(WALL_MS as i64)
            .bind(&run)
            .execute(&pool)
            .await
            .expect("put the row back to its old form")
            .rows_affected();
        pool.close().await;
        assert_eq!(changed, 1);
    }
    setup.approve_at(&plan, &clock).await;
    let (held_row, done) = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "script_call").await;
        let held_row = row_times(setup.path(), &run).await;
        release(&holds, "script_call");
        (held_row, resume.await)
    };
    stop(child, client).await;
    let (wall, lease) = held_row.expect("the row while its claimer runs it");
    assert_eq!(
        lease,
        (CLOCK_START_MS + WINDOW_MS + WALL_MS + GRACE_MS) as i64,
        "the claim's lease (wall_ms {wall})"
    );
    assert!(
        done["isError"] != json!(true) && done.to_string().contains("done"),
        "the resume did not run the script: {done}"
    );
    assert_eq!(setup.called("refund"), 1);
    assert_eq!(ends(setup.path(), &run).await.len(), 1);
}

// --- criterion 8: what every stored run has (APP-008, #291, #383) ---------------------------

/// Run `run`'s ends once it has one, within a minute.
async fn ended_within_a_minute(dir: &Path, run: &str) -> Vec<Value> {
    let deadline = Instant::now() + LIMIT;
    loop {
        let ended = ends(dir, run).await;
        if !ended.is_empty() {
            return ended;
        }
        assert!(
            Instant::now() < deadline,
            "run {run} was not ended within a minute"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Waits until conversation `key` has counted `denials`, within a minute: a
/// run's denial is counted only once its end is stored, so a call made as
/// soon as the end shows may be decided before the count (#488).
async fn counted_within_a_minute(dir: &Path, key: &str, denials: i64) {
    let deadline = Instant::now() + LIMIT;
    loop {
        let counted = crate::support::denials_counted(dir, key).await;
        if counted.is_some_and(|counted| counted >= denials) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{key} did not count {denials} denials within a minute: {counted:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// How a stored call's request is refused.
#[derive(Debug, Clone, Copy)]
enum Refused {
    /// Denied by another process (`callgate approvals deny`) while `serve`
    /// runs: its sweep, on its timer, ends the run.
    Denied,
    /// Left to expire, the clock moved past its expiry while `serve` runs.
    Expired,
    /// Denied while no `serve` runs: the next one's sweep at its start.
    DeniedWhileNoServeRuns,
}

/// Criterion 8 (APP-008, #291): a stored one-call run is ended when its
/// request is refused, not when someone next calls. `serve`'s sweep ends
/// it with no retry, once, and its denial counts in its conversation once:
/// the kept refusal then answers the first identical call and counts
/// nothing more. With `denials_per_conversation = 2`, `c1` still calls
/// after its first refused call, and is spent at its second: every call in
/// it is then refused, and `c2`'s are not.
#[rstest::rstest]
#[case::denied(Refused::Denied)]
#[case::expired(Refused::Expired)]
#[case::denied_while_no_serve_runs(Refused::DeniedWhileNoServeRuns)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c8_a_refused_stored_call_is_ended_by_the_sweep_and_counts_once(
    #[case] how: Refused,
) {
    let setup = Setup::with("code", "0s", "[limits]\ndenials_per_conversation = 2\n");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (mut child, mut client) = setup.serve_with(&[clock_env]).await;
    let code = match how {
        Refused::Expired => "approval_expired",
        Refused::Denied | Refused::DeniedWhileNoServeRuns => "approval_denied",
    };
    let mut now = 0;
    for (n, order) in ["o-1", "o-2"].into_iter().enumerate() {
        let (run, id) = waiting(&refund(&client, Some("c1"), order).await);
        match how {
            Refused::Denied => setup.deny(&id).await,
            Refused::Expired => {
                now += 2 * 3600;
                set_clock(&clock, now);
            }
            Refused::DeniedWhileNoServeRuns => {
                stop(child, client).await;
                setup.deny(&id).await;
                (child, client) = setup.serve_with(&[clock_env]).await;
            }
        }
        let ended = ended_within_a_minute(setup.path(), &run).await;
        assert_eq!(ended.len(), 1, "{how:?}, call {n}: {ended:?}");
        assert_eq!(ended[0]["code"], code, "{how:?}, call {n}: {ended:?}");
        let denials = i64::try_from(n + 1).expect("a count");
        counted_within_a_minute(setup.path(), "c1", denials).await;
        if n == 0 {
            let again = refund(&client, Some("c1"), order).await;
            assert_eq!(code_of(&again), code, "{how:?}: {again}");
            let ping = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
            assert_ne!(
                ping["isError"],
                json!(true),
                "{how:?}: c1 is spent after one refused call: {ping}"
            );
        }
    }
    let spent = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
    let other = call_tool(&client, Some("c2"), "svc.ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&spent), "too_many_denials", "{how:?}: {spent}");
    assert_ne!(other["isError"], json!(true), "{how:?}: {other}");
    assert_eq!(setup.called("refund"), 0, "{how:?}");
    assert_eq!(setup.called("ping"), 2, "{how:?}");
}

/// Criterion 8 (`live_until_ms` and `may_run`, #291): no sweep ends a
/// one-call run that a process still runs, though its request is refused.
/// The live call's short wait gives up and it holds at `run_stopping`, its
/// row stored, and another process denies its request.
/// - In the first case a second `serve` starts on the same store and clock
///   (its sweep at start, then a pass on its timer): the row's
///   `live_until_ms` (its store, plus the server's timeout, the short wait
///   and the grace) keeps that sweep off the run.
/// - In the second the clock moves ten minutes on, past the row's
///   `live_until_ms`, and the holding `serve`'s own sweep passes on its
///   timer: only its own set of the runs it runs keeps it off.
///
/// Nothing ends the run while it is held. Once released, it is ended once,
/// `approval_denied`, its denial counts once, and nothing is sent.
#[rstest::rstest]
#[case::another_serves_sweep(false)]
#[case::its_own_sweep_past_its_live_until(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c8_a_sweep_never_ends_a_stored_call_its_process_still_runs(
    #[case] past_live_until: bool,
) {
    let setup = Setup::with("code", "0s", "[limits]\ndenials_per_conversation = 2\n");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (live, run) = {
        // A minute's limit: the call is held for longer than the helpers'.
        let call = call_within(
            LIMIT,
            &client,
            Some("c1"),
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
        );
        tokio::pin!(call);
        until_held(&mut call, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("an id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        setup.deny(&id).await;
        let other = if past_live_until {
            set_clock(&clock, 600);
            None
        } else {
            Some(setup.serve_with(&[clock_env]).await)
        };
        // Past a sweep pass on a timer (every 10 s).
        tokio::time::sleep(Duration::from_secs(12)).await;
        let held = ends(setup.path(), &run).await;
        if let Some((other_child, other_client)) = other {
            stop(other_child, other_client).await;
        }
        assert!(
            held.is_empty(),
            "past its live_until: {past_live_until}: a sweep ended a run its process still runs: \
             {held:?}"
        );
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (call.await, run)
    };
    let ended = ended_within_a_minute(setup.path(), &run).await;
    // Else the call below could be answered before the count it checks.
    counted_within_a_minute(setup.path(), "c1", 1).await;
    let ping = call_tool(&client, Some("c1"), "svc.ping", json!({})).await;
    stop(child, client).await;
    assert!(
        ["approval_denied", "approval_pending"].contains(&code_of(&live)),
        "past its live_until: {past_live_until}: {live}"
    );
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["code"], "approval_denied", "{ended:?}");
    assert_ne!(
        ping["isError"],
        json!(true),
        "the one denial counted twice: {ping}"
    );
    assert_eq!(setup.called("refund"), 0);
}

/// How `serve` is stopped in order.
#[derive(Debug, Clone, Copy)]
enum StopBy {
    Sigterm,
    /// The end of its stdin: the client closes its end.
    Eof,
}

/// Stops `serve` `how`, and checks that it exits by itself, with 0,
/// within 30 s: it is never killed.
async fn stop_in_order(mut child: Child, client: Client, how: StopBy) {
    let waited = match how {
        StopBy::Sigterm => {
            let pid = child.id().expect("pid");
            let _ = std::process::Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .status();
            let waited = tokio::time::timeout(Duration::from_secs(30), child.wait()).await;
            drop(client);
            waited
        }
        StopBy::Eof => {
            drop(client);
            tokio::time::timeout(Duration::from_secs(30), child.wait()).await
        }
    };
    let status = waited
        .unwrap_or_else(|_| panic!("serve did not exit in 30 s after {how:?}"))
        .expect("wait");
    assert!(status.success(), "{how:?}: serve exited with {status:?}");
}

/// Criterion 8 (#383): `serve` stops in order while a direct call waits
/// live for its approval, within a five-minute short wait. A stop is not a
/// crash: the run is released as `serve` stops, so once its request is
/// approved a new `serve` resumes it at once, by the identical call or by
/// `resume_run`: no `run_resuming`, the refund's result, and one refund.
#[rstest::rstest]
#[case::sigterm_then_the_identical_call(StopBy::Sigterm, false)]
#[case::end_of_stdin_then_resume_run(StopBy::Eof, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_c8_a_call_waiting_live_is_released_when_serve_stops_in_order(
    #[case] how: StopBy,
    #[case] by_resume_run: bool,
) {
    let setup = Setup::new("code", "5m");
    let (child, client) = setup.serve().await;
    let peer = client.peer().clone();
    let live = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    let pending = setup.wait_pending(1).await;
    let id = pending[0]["id"].as_str().expect("an id").to_owned();
    let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
    stop_in_order(child, client, how).await;
    live.abort();
    assert_eq!(
        setup.called("refund"),
        0,
        "{how:?}: sent before its approval"
    );

    let (child, client) = setup.serve().await;
    setup.approve(&id).await;
    let resumed = if by_resume_run {
        resume_run(&client, Some("c1"), &run).await
    } else {
        refund(&client, Some("c1"), "o-1").await
    };
    stop(child, client).await;
    assert_ne!(
        code_of(&resumed),
        "run_resuming",
        "{how:?}: a call its serve stopped in order waits for its deadline: {resumed}"
    );
    assert!(refunded(&resumed), "{how:?}: {resumed}");
    assert_eq!(setup.called("refund"), 1, "{how:?}");
}

// --- items 2 and 4 of the architect's read of #396 at `e838de3c` ----------------------------

/// How many `running` states run `run`'s chain holds: one for each claim
/// that went on with the run.
async fn running_states(dir: &Path, run: &str) -> usize {
    of_kind(dir, run, callgate_journal::EntryKind::RunState)
        .await
        .iter()
        .filter(|state| state["state"] == "running")
        .count()
}

/// How a resume of an approved one-call run meets `serve`'s stop (item 2 of
/// the architect's read of #396 at `e838de3c`, and its ruling 8016361679).
#[derive(Debug, Clone, Copy)]
enum LateResume {
    /// The identical `call_tool` call, in code mode, its request approved
    /// with `callgate approvals approve`. Held at the test stage
    /// `call_landed`: in `Calls::run`, before the call begins its run task
    /// and joins the stored run. A new stage, for builder 1 to add with
    /// the fix.
    IdenticalCall,
    /// A 2026-07-28 client's `requestState` retry on a passthrough tool,
    /// which approves the request. Held at `answer_taken`: its answer is
    /// stored, and the run is not claimed yet.
    RequestStateRetry,
    /// The identical call, as in `IdenticalCall`, held at `call_claimed`:
    /// it claimed the row before the stop began (after its chain's check,
    /// before the tool's lookup).
    ClaimedIdenticalCall,
    /// The passthrough retry, as in `RequestStateRetry`, held at
    /// `call_claimed`: it claimed the row before the stop began.
    ClaimedRequestStateRetry,
    /// The identical call, as in `IdenticalCall`, held at `call_allowed`:
    /// its `allow` is journaled and its send is not made yet (the
    /// architect's fourth case, "held at `call_sending`"; ruling (a) on
    /// #396: the result record keeps `cause`).
    AllowedIdenticalCall,
    /// The identical call, as in `IdenticalCall`, held at `call_looked_up`:
    /// it claimed the row and looked its tool up before the stop began, so
    /// the listing is kept, and the stop's `stopping` meets it where the
    /// call begins (`listing_now`; item 1 of the architect's read of #396
    /// at `0507dcb3`).
    LookedUpIdenticalCall,
    /// The passthrough retry, as in `RequestStateRetry`, held at
    /// `call_looked_up`, as `LookedUpIdenticalCall` is.
    LookedUpRequestStateRetry,
}

impl LateResume {
    /// The test stage it is held at.
    fn stage(self) -> &'static str {
        match self {
            LateResume::IdenticalCall => "call_landed",
            LateResume::RequestStateRetry => "answer_taken",
            LateResume::ClaimedIdenticalCall | LateResume::ClaimedRequestStateRetry => {
                "call_claimed"
            }
            LateResume::AllowedIdenticalCall => "call_allowed",
            LateResume::LookedUpIdenticalCall | LateResume::LookedUpRequestStateRetry => {
                "call_looked_up"
            }
        }
    }

    /// Whether it is a passthrough `requestState` retry.
    fn is_retry(self) -> bool {
        matches!(
            self,
            LateResume::RequestStateRetry
                | LateResume::ClaimedRequestStateRetry
                | LateResume::LookedUpRequestStateRetry
        )
    }

    /// Whether it claimed the row before the stop began.
    fn claimed(self) -> bool {
        matches!(
            self,
            LateResume::ClaimedIdenticalCall
                | LateResume::ClaimedRequestStateRetry
                | LateResume::AllowedIdenticalCall
                | LateResume::LookedUpIdenticalCall
                | LateResume::LookedUpRequestStateRetry
        )
    }
}

/// Waits up to 30 s for `serve`'s `log` to say that a downstream server
/// stopped: its dispatcher's shutdown has begun, and from then on every
/// call to that server is refused with `stopping` and sends nothing.
async fn server_stopped(log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !std::fs::read_to_string(log).is_ok_and(|text| text.contains("the server stopped")) {
        assert!(
            Instant::now() < deadline,
            "serve did not log that a server stopped in 30 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Item 2 of the architect's read of #396 at `e838de3c` (#383, criterion
/// 7: a resume claims nothing once the stop began), and its ruling
/// 8016361679: a one-call claimer whose call was not sent because callgate
/// is stopping ends nothing. The one-call run's request is approved, and a
/// resume of it, the identical call or a passthrough `requestState` retry,
/// meets `serve`'s stop.
///
/// Two cases land once the stop has begun: each is held before it claims
/// anything, `serve` gets SIGTERM, and once its log says the stop has begun
/// the resume goes on, within rmcp's 2 s drain. It claims nothing:
/// - the row is untouched (not taken, no answer kept);
/// - the request stays approved, and the resume journals no `running`
///   state and no `approval` record;
/// - nothing is sent, and the run does not end;
/// - the resume is answered as callgate stopping: `server_unavailable`
///   with cause `stopping`, or `executor_unavailable` with the resume's
///   "callgate is stopping" text (the builder says which).
///
/// Two cases claimed the row before the stop began: each is held at
/// `call_claimed`, `serve` gets SIGTERM, and the claimer goes on only once
/// the log says a server stopped, so its lookup or its send is refused
/// with `stopping` (rmcp's drain has ended by then, so the client gets no
/// answer; the stop waits for the claimer, its run task). It ends nothing:
/// the row is given back (not taken, no answer kept), the request stays
/// approved, nothing is sent, and the run does not end. Its `running`
/// state and the request's `approval` record may be journaled once.
///
/// The fifth case is held at `call_allowed`, once its `allow` is journaled
/// and before its send, and goes on as the claimed cases do: the
/// dispatcher refuses its send with `stopping`, and it ends nothing in the
/// same way (ruling (a) on #396). The call's `result` is journaled `failed`,
/// `server_unavailable`, with cause `stopping`, which a later claimer reads
/// as not sent.
///
/// The sixth and seventh cases are held at `call_looked_up`, once the
/// claimer has looked its tool up and before its call is decided, and go
/// on as the claimed cases do (item 1 of the architect's read of #396 at
/// `0507dcb3`). The listing their lookup used is kept, so the stop's
/// `stopping` meets them where the call begins, when its server's listing
/// is read again (`listing_now`), or at the check of the stop before it.
/// They end nothing in the same way, and journal no `rejected` call. (The
/// `call_claimed` cases do not walk that path: on that `serve` nothing had
/// listed `svc` before, so their lookup lists it now, and the dispatcher's
/// refusal meets them at the lookup.)
///
/// In every case `serve` exits 0 by itself, and the next `serve` resumes
/// the run at once with the same resume: the refund's result, sent once,
/// the run ended `done` once, and the request's `approval` record in the
/// chain once. After the fifth case, the chain holds two `allow` decisions
/// and two results for the call: the first `failed`, `server_unavailable`,
/// cause `stopping`; the second `ok`.
///
/// Before the fixes, a passthrough claim begins no run task, and a joining
/// call whose task could not begin still takes the row. A claimer whose
/// send is refused with `stopping` ends the run `Failed` and keeps that
/// answer on the row, so the next `serve` cannot resume it. At `0507dcb3`,
/// a claimer whose call begins after the dispatcher was shut down ends the
/// run `rejected`.
#[rstest::rstest]
#[case::the_identical_call(LateResume::IdenticalCall)]
#[case::a_passthrough_request_state_retry(LateResume::RequestStateRetry)]
#[case::the_identical_call_claimed_before_the_stop(LateResume::ClaimedIdenticalCall)]
#[case::a_passthrough_retry_claimed_before_the_stop(LateResume::ClaimedRequestStateRetry)]
#[case::the_identical_call_allowed_before_its_send(LateResume::AllowedIdenticalCall)]
#[case::the_identical_call_looked_up_before_the_stop(LateResume::LookedUpIdenticalCall)]
#[case::a_passthrough_retry_looked_up_before_the_stop(LateResume::LookedUpRequestStateRetry)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_i2_a_one_call_resume_landing_after_the_stop_began_claims_nothing(
    #[case] late: LateResume,
) {
    let what = format!("{late:?}");
    let stage = late.stage();
    let setup = if late.is_retry() {
        Setup::mcp("passthrough", "0s")
    } else {
        Setup::new("code", "0s")
    };
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:{stage}:{}", holds.display());
    let hook = [("CALLGATE_TEST_STORE", hook.as_str())];
    let log = setup.path().join("serve-stopping.log");

    // The stored run, its request approved, and the resume that meets the
    // stop: its answer, or why there is none.
    let (run, id, records_before, answer, state) = if late.is_retry() {
        let (mut child, client) = setup.serve_logged(answering_client(), &hook, &log).await;
        let asked = input_required(once(&client, direct_refund("o-1")).await);
        let (_, state) = the_request(&asked);
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("an id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        setup.suspended(&run).await;
        let peer = client.peer().clone();
        let approving = retry(direct_refund("o-1"), &state, approve());
        let landing = tokio::spawn(async move { peer.call_tool_once(approving).await });
        wait_held(&holds, stage).await;
        // The retry's answer is stored: the request is approved.
        let records_before = approval_records(setup.path(), &run, &id).await;
        crate::durable_resume::sigterm(&child);
        crate::durable_resume::stop_begun(&log).await;
        if late.claimed() {
            server_stopped(&log).await;
        }
        release(&holds, stage);
        let answer = match tokio::time::timeout(LIMIT, landing).await {
            Ok(Ok(Ok(rmcp::model::CallToolResponse::Complete(answer)))) => {
                Ok(serde_json::to_value(answer).expect("json"))
            }
            Ok(Ok(Ok(other))) => Err(format!("not a complete result: {other:?}")),
            Ok(Ok(Err(error))) => Err(error.to_string()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("no answer within a minute".to_owned()),
        };
        crate::durable_resume::exited_in_order(&mut child, &what).await;
        drop(client);
        (run, id, records_before, answer, Some(state))
    } else {
        let (child, client) = setup.serve().await;
        let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
        stop(child, client).await;
        setup.approve(&id).await;
        let records_before = approval_records(setup.path(), &run, &id).await;
        let (mut child, client) = setup.serve_logged((), &hook, &log).await;
        let peer = client.peer().clone();
        let landing = tokio::spawn(async move {
            peer.call_tool(params(
                "call_tool",
                json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
                Some("c1"),
            ))
            .await
        });
        wait_held(&holds, stage).await;
        crate::durable_resume::sigterm(&child);
        crate::durable_resume::stop_begun(&log).await;
        if late.claimed() {
            server_stopped(&log).await;
        }
        release(&holds, stage);
        let answer = match tokio::time::timeout(LIMIT, landing).await {
            Ok(Ok(Ok(answer))) => Ok(serde_json::to_value(answer).expect("json")),
            Ok(Ok(Err(error))) => Err(error.to_string()),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err("no answer within a minute".to_owned()),
        };
        crate::durable_resume::exited_in_order(&mut child, &what).await;
        drop(client);
        (run, id, records_before, answer, None)
    };

    // It ended nothing, and a resume that landed once the stop began
    // claimed nothing.
    assert_eq!(
        crate::durable_resume::row_of(setup.path(), &run).await,
        Some((0, false)),
        "{what}: the row is still taken, or was given an answer, as serve stopped"
    );
    assert_eq!(
        crate::durable_resume::request_state(setup.path(), &id).await,
        "approved",
        "{what}: the request is not approved"
    );
    let running = running_states(setup.path(), &run).await;
    let records = approval_records(setup.path(), &run, &id).await;
    if late.claimed() {
        assert!(running <= 1, "{what}: {running} running states");
        assert!(
            records <= 1,
            "{what}: the request's answer journaled {records} times"
        );
    } else {
        assert_eq!(
            running, 0,
            "{what}: a resume that landed once the stop began went on with the run"
        );
        assert_eq!(
            records, records_before,
            "{what}: a resume that landed once the stop began journaled the request's answer"
        );
    }
    assert_eq!(setup.called("refund"), 0, "{what}: sent as serve stopped");
    let rejected: Vec<Value> = of_kind(setup.path(), &run, callgate_journal::EntryKind::Call)
        .await
        .into_iter()
        .filter(|call| call["status"] == "rejected")
        .collect();
    assert!(
        rejected.is_empty(),
        "{what}: a call not sent because callgate stopped was journaled rejected: {rejected:#?}"
    );
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "{what}: the run ended as serve stopped: {:?}",
        ends(setup.path(), &run).await
    );
    // A claimer let go on only after rmcp's drain has no client to answer.
    match (&answer, late.claimed()) {
        (Ok(answer), _) => {
            assert_eq!(answer["isError"], json!(true), "{what}: {answer}");
            assert!(
                ["server_unavailable", "executor_unavailable"].contains(&code_of(answer)),
                "{what}: {answer}"
            );
            assert!(
                answer.to_string().contains("stopping"),
                "{what}: the answer does not say callgate is stopping: {answer}"
            );
        }
        (Err(_), true) => {}
        (Err(why), false) => {
            panic!("{what}: the resume that landed once the stop began was not answered: {why}")
        }
    }
    let log_text = std::fs::read_to_string(&log).expect("the log");
    assert!(
        !log_text.contains("panicked"),
        "{what}: serve panicked: {log_text}"
    );

    // The next `serve` resumes it at once, with the same resume.
    let resumed = match state {
        None => {
            let (child, client) = setup.serve().await;
            let resumed = refund(&client, Some("c1"), "o-1").await;
            stop(child, client).await;
            resumed
        }
        Some(state) => {
            let (child, client) = setup.serve_answering().await;
            let resumed =
                complete(once(&client, retry(direct_refund("o-1"), &state, approve())).await);
            stop_answering(child, client).await;
            serde_json::to_value(resumed).expect("json")
        }
    };
    assert!(
        refunded(&resumed),
        "{what}: the next serve did not resume it at once: {resumed}"
    );
    assert_eq!(setup.called("refund"), 1, "{what}: not sent once");
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "{what}: {ended:?}");
    assert_eq!(ended[0]["state"], "done", "{what}: {ended:?}");
    assert_eq!(
        approval_records(setup.path(), &run, &id).await,
        1,
        "{what}: the request's answer is not in the chain once"
    );
    if matches!(late, LateResume::AllowedIdenticalCall) {
        // Ruling (a) on #396: the first claimer's `allow` and its result,
        // not sent because callgate was stopping, then the next claimer's.
        let decisions = of_kind(setup.path(), &run, callgate_journal::EntryKind::Decision).await;
        let allows = decisions
            .iter()
            .filter(|d| d["tool"] == "svc.refund" && d["verdict"] == "allow")
            .count();
        assert_eq!(allows, 2, "{what}: the call's decisions: {decisions:#?}");
        let results = of_kind(setup.path(), &run, callgate_journal::EntryKind::Result).await;
        assert_eq!(results.len(), 2, "{what}: the call's results: {results:#?}");
        assert_eq!(
            (
                &results[0]["status"],
                &results[0]["error_code"],
                &results[0]["cause"]
            ),
            (
                &json!("failed"),
                &json!("server_unavailable"),
                &json!("stopping")
            ),
            "{what}: the first result: {results:#?}"
        );
        assert_eq!(
            results[1]["status"], "ok",
            "{what}: the second result: {results:#?}"
        );
    }
}

/// Item 4 of the architect's read of #396 at `e838de3c`. A one-call
/// claimer journals the request's answer, then runs out of time before it
/// sends: it gives the row back with `taken = 0`, as ruled. Nobody resumes
/// it, and the approval lapses (the clock moves past the request's
/// expiry). Then the sweep ends the run `approval_expired`: on its timer
/// on the same `serve`, or at the next `serve`'s start. The chain holds
/// the request's `approval` record once, and nothing is sent.
///
/// Before the ruling, `end_refused` took the `taken = 0` row for one never
/// claimed and journaled the answer again (`journal_decided`, not
/// `journal_decided_once`), so the chain held it twice.
#[rstest::rstest]
#[case::by_the_sweeps_timer(false)]
#[case::by_the_next_serves_sweep_at_its_start(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_i4_the_sweep_journals_a_given_back_calls_answer_once(#[case] restart: bool) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed:{}", holds.display());
    let (mut child, mut client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    // The claimer is held after its claim; its lease (its claim plus the
    // server's wall time, the pre-send time and the grace) passes, and it
    // gives the row back.
    let unheld = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "call_claimed").await;
        set_clock(&clock, 61);
        release(&holds, "call_claimed");
        resume.await
    };
    assert_eq!(code_of(&unheld), "run_resuming", "{unheld}");
    assert_eq!(
        unheld["structuredContent"]["details"]["retry_after_ms"], 0,
        "the claimer did not give its row back: {unheld}"
    );
    // What the test stands on: the claimer journaled the request's answer
    // before it gave the row back, and the row is given back untaken.
    let deadline = Instant::now() + Duration::from_secs(10);
    while approval_records(setup.path(), &run, &id).await != 1 {
        assert!(
            Instant::now() < deadline,
            "the claimer did not journal the request's answer once: {}",
            approval_records(setup.path(), &run, &id).await
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        crate::durable_resume::row_of(setup.path(), &run).await,
        Some((0, false)),
        "the one-call give-back left the row taken, or with an answer"
    );

    // The approval lapses, and the sweep ends the run.
    if restart {
        stop(child, client).await;
        set_clock(&clock, 2 * 3600);
        (child, client) = setup.serve_with(&[clock_env]).await;
    } else {
        set_clock(&clock, 2 * 3600);
    }
    let ended = ended_within_a_minute(setup.path(), &run).await;
    stop(child, client).await;
    assert_eq!(ended.len(), 1, "restart: {restart}: {ended:?}");
    assert_eq!(
        ended[0]["code"], "approval_expired",
        "restart: {restart}: {ended:?}"
    );
    assert_eq!(
        approval_records(setup.path(), &run, &id).await,
        1,
        "restart: {restart}: the sweep journaled the request's answer again"
    );
    assert_eq!(setup.called("refund"), 0, "restart: {restart}");
}

// --- answer (i) on item 2 of #396: the spender gives its spend back --------------------------

/// The spends of request `approval_id`'s items in the store, each with the
/// decision kept with it (`NULL` for none), by item.
async fn spends_of(dir: &Path, approval_id: &str) -> Vec<(i64, Option<String>)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let spends: Vec<(i64, Option<String>)> = sqlx::query_as(
        "SELECT item, decision_id FROM approval_spends WHERE approval_id = ?1 ORDER BY item",
    )
    .bind(approval_id)
    .fetch_all(&pool)
    .await
    .expect("the spends");
    pool.close().await;
    spends
}

/// The first half of the tester's fifth case of item 2 (`call_allowed`),
/// on the test clock `clock`, with `stages` held as well: a one-call run
/// stored and approved, then the identical call, held once its `allow` is
/// journaled, sends while `serve` stops, and the dispatcher refuses the
/// send with `stopping`. `stages` held past `call_allowed` are left to the
/// caller, with `serve` and the landing call: `(run, id, serve, call)`.
async fn refused_as_stopping(
    setup: &Setup,
    clock: &Path,
    holds: &Path,
    stages: &str,
    log: &Path,
) -> (
    String,
    String,
    Child,
    tokio::task::JoinHandle<Result<rmcp::model::CallToolResult, rmcp::ServiceError>>,
    RunningService<RoleClient, ()>,
) {
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    stop(child, client).await;
    setup.approve(&id).await;
    let hook = format!("hold:{stages}:{}", holds.display());
    let (child, client) = setup
        .serve_logged((), &[clock_env, ("CALLGATE_TEST_STORE", &hook)], log)
        .await;
    let peer = client.peer().clone();
    let landing = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    wait_held(holds, "call_allowed").await;
    crate::durable_resume::sigterm(&child);
    crate::durable_resume::stop_begun(log).await;
    server_stopped(log).await;
    release(holds, "call_allowed");
    (run, id, child, landing, client)
}

/// Answer (i) on item 2 of #396, condition 5, the crash window. The
/// claimer whose send the dispatcher refused with `stopping` stores its
/// records (the result with cause `stopping`), and `serve` is killed
/// before it gives its spend back (`call_refused_stopping`). The item
/// stays spent by its decision, and the row taken until its lease. Once
/// the lease has passed, the next `serve`'s identical call decides the
/// call again, finds the item spent, and answers `approval_unavailable`:
/// nothing is sent, and the run ends once. It fails safe: one approval is
/// asked again, and nothing is sent twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_i2_a_serve_killed_before_the_spend_is_given_back_sends_nothing() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let log = setup.path().join("serve-stopping.log");
    let (run, id, mut child, landing, client) = refused_as_stopping(
        &setup,
        &clock,
        &holds,
        "call_allowed,call_refused_stopping",
        &log,
    )
    .await;
    wait_held(&holds, "call_refused_stopping").await;
    let _ = child.start_kill();
    let _ = child.wait().await;
    landing.abort();
    drop(client);

    // What the test stands on: killed between the result record and the
    // spend's give-back.
    let results = of_kind(setup.path(), &run, callgate_journal::EntryKind::Result).await;
    assert_eq!(results.len(), 1, "the call's results: {results:#?}");
    assert_eq!(
        (&results[0]["error_code"], &results[0]["cause"]),
        (&json!("server_unavailable"), &json!("stopping")),
        "{results:#?}"
    );
    let spends = spends_of(setup.path(), &id).await;
    assert_eq!(spends.len(), 1, "the item is not spent: {spends:?}");
    assert!(
        spends[0]
            .1
            .as_deref()
            .is_some_and(|d| d.starts_with("dec_")),
        "the spend names no decision: {spends:?}"
    );
    assert_eq!(
        crate::durable_resume::row_of(setup.path(), &run).await,
        Some((1, false)),
        "the row was given back before the kill"
    );
    assert_eq!(setup.called("refund"), 0);

    // The killed claimer's lease passes: 60 s to send, the server's 60 s
    // and the 30 s grace.
    set_clock(&clock, 151);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let resumed = refund(&client, Some("c1"), "o-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "approval_unavailable", "{resumed}");
    assert_eq!(setup.called("refund"), 0, "sent with a spent approval");
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "the run's ends: {ended:?}");
    assert_eq!(
        approval_records(setup.path(), &run, &id).await,
        1,
        "the request's answer is not in the chain once"
    );
    assert_eq!(
        spends_of(setup.path(), &id).await,
        spends,
        "the killed claimer's spend changed"
    );
}

/// #445 follow-up (item 2; the architect's answer 8039576742): the run of
/// the case above, its claimer's send refused with `stopping` once its
/// `allow` was journaled, read back through `runs show --json`. The call
/// was let out (its decision `allow`) and nothing was sent: its result is
/// `server_unavailable` with `cause: "stopping"`, which the bench reads as
/// a call never sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_002_runs_show_gives_the_cause_of_a_call_refused_as_callgate_stopped() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let log = setup.path().join("serve-stopping.log");
    let (run, _id, mut child, landing, client) =
        refused_as_stopping(&setup, &clock, &holds, "call_allowed", &log).await;
    let _ = tokio::time::timeout(LIMIT, landing).await;
    crate::durable_resume::exited_in_order(&mut child, "the serve").await;
    drop(client);
    assert_eq!(setup.called("refund"), 0, "the call was sent");

    let shown = setup
        .command(&["runs", "show", &run, "--json"])
        .output()
        .await
        .expect("run callgate runs show");
    assert!(shown.status.success(), "runs show failed");
    let document: Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    let calls = document["calls"].as_array().expect("calls");
    let refund = calls
        .iter()
        .rev()
        .find(|call| call["tool"].as_str().is_some_and(|t| t.ends_with("refund")))
        .unwrap_or_else(|| panic!("no refund call: {document:#}"));
    assert_eq!(refund["decision"]["verdict"], "allow", "{refund:#}");
    assert_eq!(
        refund["result"]["error_code"], "server_unavailable",
        "{refund:#}"
    );
    assert_eq!(refund["result"]["cause"], "stopping", "{refund:#}");
    for call in calls {
        let cause = &call["result"]["cause"];
        assert!(
            cause.is_null()
                || cause
                    .as_str()
                    .is_some_and(|c| callgate_journal::SERVER_UNAVAILABLE_CAUSES.contains(&c)),
            "{call:#}"
        );
    }
}

/// Answer (i) on item 2 of #396, condition 5: two claimers after a spend
/// given back, one of them stale. The tester's fifth case gives the row
/// and the spend back as `serve` stops. On the next `serve`, claimer A
/// claims the run and holds after its lookup (`call_looked_up`) while its
/// whole lease passes; claimer B takes the run and holds after its claim
/// (`call_claimed`). A goes on, out of time, and B then sends: the refund
/// is sent once, the run ends `done` once, and the item is spent by B's
/// decision alone (the `ask` its approval answers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_i2_two_claimers_after_a_given_back_spend_send_once() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let log = setup.path().join("serve-stopping.log");
    let (run, id, mut child, landing, client) =
        refused_as_stopping(&setup, &clock, &holds, "call_allowed", &log).await;
    let _ = tokio::time::timeout(LIMIT, landing).await;
    crate::durable_resume::exited_in_order(&mut child, "the first serve").await;
    drop(client);
    // What the test stands on: the row and the spend given back.
    assert_eq!(
        crate::durable_resume::row_of(setup.path(), &run).await,
        Some((0, false)),
        "the row was not given back"
    );
    assert_eq!(
        spends_of(setup.path(), &id).await,
        [],
        "the spend was not given back"
    );
    assert_eq!(setup.called("refund"), 0);

    let holds = setup.path().join("holds-2");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_claimed,call_looked_up:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[
            ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
            ("CALLGATE_TEST_STORE", &hook),
        ])
        .await;
    let (stale, resumed) = {
        // A claims, passes `call_claimed`, and holds after its lookup.
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        until_held(&mut a, &holds, "call_looked_up").await;
        // `call_claimed` holds the next claimer again.
        std::fs::remove_file(holds.join("call_claimed-release")).expect("re-arm");
        std::fs::remove_file(holds.join("call_claimed-held")).expect("re-arm");
        // A's whole lease passes: its 60 s to send, the server's 60 s and
        // the 30 s grace.
        set_clock(&clock, 151);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "call_claimed").await;
        std::fs::write(holds.join("call_looked_up-release"), b"").expect("release");
        let stale = a.await;
        std::fs::write(holds.join("call_claimed-release"), b"").expect("release");
        (stale, b.await)
    };
    stop(child, client).await;
    assert_eq!(code_of(&stale), "run_resuming", "{stale}");
    assert!(refunded(&resumed), "{resumed}");
    assert_eq!(setup.called("refund"), 1, "not sent once");
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["state"], "done", "{ended:?}");
    let spends = spends_of(setup.path(), &id).await;
    assert_eq!(spends.len(), 1, "{spends:?}");
    let decisions = of_kind(setup.path(), &run, callgate_journal::EntryKind::Decision).await;
    let allows: Vec<usize> = decisions
        .iter()
        .enumerate()
        .filter(|(_, d)| d["tool"] == "svc.refund" && d["verdict"] == "allow")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(allows.len(), 2, "the call's decisions: {decisions:#?}");
    // The spend is kept under the decision whose `ask` the approval
    // answers: B's, right before B's `allow`.
    let asked = &decisions[allows[1] - 1];
    assert_eq!(asked["verdict"], "ask", "{decisions:#?}");
    assert_eq!(
        spends[0].1.as_deref(),
        asked["decision_id"].as_str(),
        "the item is not spent by B's decision: {decisions:#?}"
    );
}

/// Item 2 of the architect's read of #396 at `0507dcb3`: the live claimer
/// is a claimer too. A direct call waits live in its short wait (30 s),
/// holding its stored one-call row. `serve` gets SIGTERM and is held at
/// `stop_began`, before its dispatcher is shut down and before the live
/// waits are ended. The request is approved then: the live call decides
/// its call, spends the request's item, and is held at `call_allowed`.
/// Once the log says a server stopped, it goes on, and the dispatcher
/// refuses its send with `stopping`.
///
/// The ruling: whoever holds a stored one-call row and is refused with
/// `stopping` before its send gives its spend back, gives the row back and
/// ends nothing. So the row is given back (not taken, no answer kept), the
/// request stays approved and its item unspent, nothing is sent, the run
/// does not end, and `serve` exits 0 by itself. The next `serve` resumes
/// the run at once with the identical call: the refund is sent once, the
/// run ends `done` once, and the chain holds the request's `approval`
/// record once, two `allow` decisions for the call and two results (the
/// first `failed`, `server_unavailable`, cause `stopping`; the second
/// `ok`). The item is spent once, by the second decision.
///
/// At `0507dcb3` the live call has no stopping path (`stop_began` and
/// `note_spend` are for a resume only): the run ends `failed`, the answer
/// is kept, and the spend is not given back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_002_i2_a_live_call_approved_after_the_stop_began_ends_nothing() {
    let setup = Setup::new("code", "30s");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:stop_began,call_allowed:{}", holds.display());
    let log = setup.path().join("serve-stopping.log");
    let (mut child, client) = setup
        .serve_logged((), &[("CALLGATE_TEST_STORE", &hook)], &log)
        .await;
    let peer = client.peer().clone();
    let live = tokio::spawn(async move {
        peer.call_tool(params(
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            Some("c1"),
        ))
        .await
    });
    let pending = setup.wait_pending(1).await;
    let id = pending[0]["id"].as_str().expect("an id").to_owned();
    let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
    assert!(!live.is_finished(), "the call did not wait live");

    // The stop begins; the approval arrives before the dispatcher is shut
    // down, and the live call is held once its `allow` is journaled.
    crate::durable_resume::sigterm(&child);
    crate::durable_resume::stop_begun(&log).await;
    wait_held(&holds, "stop_began").await;
    setup.approve(&id).await;
    wait_held(&holds, "call_allowed").await;
    let spent = spends_of(setup.path(), &id).await;
    release(&holds, "stop_began");
    server_stopped(&log).await;
    release(&holds, "call_allowed");
    let _ = tokio::time::timeout(LIMIT, live).await;
    crate::durable_resume::exited_in_order(&mut child, "the live call's serve").await;
    drop(client);

    // What the test stands on: the live call's decision spent the item
    // before its send was refused.
    assert_eq!(spent.len(), 1, "the live call spent nothing: {spent:?}");
    // It ended nothing.
    assert_eq!(
        crate::durable_resume::row_of(setup.path(), &run).await,
        Some((0, false)),
        "the row is still taken, or was given an answer, as serve stopped"
    );
    assert_eq!(
        crate::durable_resume::request_state(setup.path(), &id).await,
        "approved",
        "the request is not approved"
    );
    assert_eq!(
        spends_of(setup.path(), &id).await,
        [],
        "the refused send's spend was not given back"
    );
    assert_eq!(setup.called("refund"), 0, "sent as serve stopped");
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "the run ended as serve stopped: {:?}",
        ends(setup.path(), &run).await
    );
    let log_text = std::fs::read_to_string(&log).expect("the log");
    assert!(!log_text.contains("panicked"), "serve panicked: {log_text}");

    // The next `serve` resumes it at once, with the identical call.
    let (child, client) = setup.serve().await;
    let resumed = refund(&client, Some("c1"), "o-1").await;
    stop(child, client).await;
    assert!(
        refunded(&resumed),
        "the next serve did not resume it at once: {resumed}"
    );
    assert_eq!(setup.called("refund"), 1, "not sent once");
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    assert_eq!(ended[0]["state"], "done", "{ended:?}");
    assert_eq!(
        approval_records(setup.path(), &run, &id).await,
        1,
        "the request's answer is not in the chain once"
    );
    let decisions = of_kind(setup.path(), &run, callgate_journal::EntryKind::Decision).await;
    let allows: Vec<&Value> = decisions
        .iter()
        .filter(|d| d["tool"] == "svc.refund" && d["verdict"] == "allow")
        .collect();
    assert_eq!(allows.len(), 2, "the call's decisions: {decisions:#?}");
    let results = of_kind(setup.path(), &run, callgate_journal::EntryKind::Result).await;
    assert_eq!(results.len(), 2, "the call's results: {results:#?}");
    assert_eq!(
        (
            &results[0]["status"],
            &results[0]["error_code"],
            &results[0]["cause"]
        ),
        (
            &json!("failed"),
            &json!("server_unavailable"),
            &json!("stopping")
        ),
        "the first result: {results:#?}"
    );
    assert_eq!(
        results[1]["status"], "ok",
        "the second result: {results:#?}"
    );
    let spends = spends_of(setup.path(), &id).await;
    assert_eq!(spends.len(), 1, "{spends:?}");
    assert_ne!(
        spends, spent,
        "the item is spent by the live call's decision, not the resume's"
    );
}

// --- #462: a stored run whose request has no approval row ends with `journal_error` ------------

/// Removes request `approval_id`'s row from the approvals store, as an
/// outside edit or a partly restored store would (#462).
async fn remove_request(dir: &Path, approval_id: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let removed = sqlx::query("DELETE FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .execute(&pool)
        .await
        .expect("remove the request")
        .rows_affected();
    pool.close().await;
    assert_eq!(removed, 1, "no request {approval_id}");
}

/// #462: `answer` is the end of a stored run whose request has no
/// approval row: `journal_error`, cause `request_missing`.
fn request_missing(answer: &Value, what: &str) {
    assert_eq!(code_of(answer), "journal_error", "{what}: {answer}");
    assert_eq!(
        answer["structuredContent"]["details"]["cause"], "request_missing",
        "{what}: {answer}"
    );
}

/// #462, criterion 4: run `run_id` has one end, `journal_error` with the
/// cause `request_missing` at the sequence of the call or plan that
/// asked, with nothing of the request in it (its order, `o-1`). Nothing
/// was replayed, and the refund was not sent.
async fn ended_once_request_missing(setup: &Setup, run_id: &str, what: &str) {
    let ends = ends(setup.path(), run_id).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    assert_eq!(ends[0]["cause"], "request_missing", "{what}: {ends:?}");
    assert!(ends[0]["sequence"].is_u64(), "{what}: {ends:?}");
    assert!(
        !ends[0].to_string().contains("o-1"),
        "{what}: the request's arguments are in the run's end: {ends:?}"
    );
    let replayed = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == callgate_journal::EntryKind::Replayed)
        .count();
    assert_eq!(replayed, 0, "{what}: the run was replayed");
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
}

/// `callgate runs list`'s status of run `run_id`.
async fn listed_status(setup: &Setup, run_id: &str) -> String {
    let runs = setup.runs().await;
    runs.iter()
        .find(|run| run["id"] == run_id)
        .and_then(|run| run["status"].as_str())
        .unwrap_or_else(|| panic!("{run_id} is not listed: {runs:?}"))
        .to_owned()
}

/// #462, criteria 1 and 3: a stored run whose request's row is gone from
/// the approvals store ends at its `resume_run` with `journal_error`,
/// cause `request_missing`, nothing replayed and nothing sent, for a
/// script stored at a call's ask, a script stored at its plan and a
/// one-call run. The row is removed once `serve` has started, so its
/// start's sweep has passed. The next resume answers the same.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_resume_ends_a_run_whose_request_has_no_approval_row(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    request_missing(&resumed, &format!("{kind:?}"));
    request_missing(&again, &format!("{kind:?}, again"));
    assert_eq!(
        text_of(&again),
        text_of(&resumed),
        "{kind:?}: the same answer"
    );
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
}

/// The text of a tool answer.
fn text_of(answer: &Value) -> String {
    answer["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// #462, criteria 2 and 5: `serve`'s sweep at its start ends a stored run
/// whose request has no approval row, with nobody asking: `runs list`
/// reads it `waiting` before the sweep (#459) and `error` after it. The
/// sweep answers nobody, so its end is kept for the first caller, as an
/// expiry's is; a later resume gets the same answer from the journal. A
/// one-call run's identical call after that is a new call, which asks
/// again.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_sweep_at_start_ends_a_run_whose_request_has_no_approval_row(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    remove_request(setup.path(), &id).await;
    let before = listed_status(&setup, &run).await;
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    let swept = ends(setup.path(), &run).await;
    let after = listed_status(&setup, &run).await;
    let (child, client) = setup.serve().await;
    let first = resume_run(&client, Some("c1"), &run).await;
    let later = resume_run(&client, Some("c1"), &run).await;
    let anew = match kind {
        Stored::Call => Some(refund(&client, Some("c1"), "o-1").await),
        Stored::Script | Stored::Plan => None,
    };
    stop(child, client).await;
    assert_eq!(before, "waiting", "{kind:?}: before the sweep");
    assert_eq!(swept.len(), 1, "{kind:?}: the sweep at start: {swept:?}");
    assert_eq!(after, "error", "{kind:?}: after the sweep");
    request_missing(&first, &format!("{kind:?}: the first caller"));
    request_missing(&later, &format!("{kind:?}: a later resume"));
    assert_eq!(
        text_of(&later),
        text_of(&first),
        "{kind:?}: the same answer"
    );
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
    if let Some(anew) = anew {
        let (second, _) = waiting(&anew);
        assert_ne!(
            second, run,
            "the identical call joined the ended run: {anew}"
        );
    }
}

/// #462, criterion 2: the sweep `serve` runs every 10 seconds ends a
/// stored run whose request's row goes while `serve` runs, with nobody
/// asking.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_sweep_every_10_seconds_ends_a_run_whose_request_has_no_approval_row() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = Stored::Script.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(
            Instant::now() < deadline,
            "no sweep ended the run within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop(child, client).await;
    ended_once_request_missing(&setup, &run, "the sweep every 10 s").await;
}

/// #462, criteria 3 and 4: the identical call of a one-call run (a join),
/// and the same script sent again (a resubmission), end a stored run
/// whose request has no approval row the same way, and journal why.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_same_call_again_ends_a_run_whose_request_has_no_approval_row(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let again = match kind {
        Stored::Call => refund(&client, Some("c1"), "o-1").await,
        Stored::Script | Stored::Plan => {
            call_within(
                PAST_THE_SHORT_WAIT,
                &client,
                Some("c1"),
                "execute_code",
                json!({"code": SCRIPT}),
            )
            .await
        }
    };
    stop(child, client).await;
    request_missing(&again, &format!("{kind:?}"));
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
}

/// #462, criteria 1 and 3: a passthrough client's `requestState` retry of
/// a one-call run whose request has no approval row ends the run, its
/// answer not taken, nothing sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_state_retry_ends_a_one_call_run_whose_request_has_no_approval_row() {
    let setup = Setup::mcp("passthrough", "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, direct_refund("o-1")).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    setup.suspended(&run_id).await;
    stop_answering(child, client).await;
    let (child, client) = setup.serve_answering().await;
    remove_request(setup.path(), &id).await;
    let retried = complete(once(&client, retry(direct_refund("o-1"), &state, approve())).await);
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    request_missing(&retried, "the retry");
    ended_once_request_missing(&setup, &run_id, "the retry").await;
}

/// #462, criterion 4, two claimers: A finds the request gone and holds at
/// `run_ending`, right before its end; the test clock passes A's whole
/// lease; B claims the run and holds there too; both go on. B ends the
/// run; A, its claim gone, journals nothing. The chain holds one end.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_two_claimers_of_a_run_whose_request_has_no_approval_row_end_it_once(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    remove_request(setup.path(), &id).await;
    let (lost, ended) = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "run_ending").await;
        std::fs::remove_file(holds.join("run_ending-held")).expect("re-arm");
        set_clock(&clock, 600);
        let b = resume_run(&client, Some("c1"), &run);
        tokio::pin!(b);
        until_held(&mut b, &holds, "run_ending").await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        (a.await, b.await)
    };
    stop(child, client).await;
    request_missing(&ended, &format!("{kind:?}: B"));
    assert!(
        matches!(code_of(&lost), "journal_error" | "run_resuming"),
        "{kind:?}: {lost}"
    );
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
}

/// #462, criterion 4, a claimer that stopped after its end: the run's end
/// is journaled and its row was not given its answer (the claimer stopped
/// between the two), so the row is claimed again once its lease passed.
/// The next claimer journals no second end, and answers the same.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_after_an_unkept_end_of_a_run_whose_request_has_no_approval_row_adds_none(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let unkept = sqlx::query(
        "UPDATE suspended SET answer = NULL, taken = 1, claimer = 'stopped', \
         lease_until_ms = 1 WHERE run_id = ?1",
    )
    .bind(&run)
    .execute(&pool)
    .await
    .expect("unkeep the end")
    .rows_affected();
    pool.close().await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(unkept, 1, "{kind:?}: the first end was not kept on the row");
    request_missing(&first, &format!("{kind:?}: the first claimer"));
    request_missing(&next, &format!("{kind:?}: the next claimer"));
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
}

// --- The architect's review of #466 at `77acdbb1` (tester's part) ------------------------------

/// Runs `sql`, with `binds` for `?1`, `?2`..., on the store at `dir`
/// while no `serve` writes it: the rows it changed.
async fn edit_store(dir: &Path, sql: &'static str, binds: &[&str]) -> u64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let mut query = sqlx::query(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    let changed = query
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"))
        .rows_affected();
    pool.close().await;
    changed
}

/// Run `run_id`'s row in `suspended`: whether it keeps an answer, and
/// whether a claim holds it (`taken`). `None` once it is gone.
async fn stored_row(dir: &Path, run_id: &str) -> Option<(bool, bool)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let row: Option<(bool, bool)> =
        sqlx::query_as("SELECT answer IS NOT NULL, taken != 0 FROM suspended WHERE run_id = ?1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("read the row");
    pool.close().await;
    row
}

/// The claim on run `run_id`'s row in `suspended`: its `claimer`, and its
/// `lease_until_ms`, 0 once the claimer ended its own lease. `None` once
/// the row is gone.
async fn claim_of(dir: &Path, run_id: &str) -> Option<(Option<String>, i64)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let claim: Option<(Option<String>, i64)> =
        sqlx::query_as("SELECT claimer, lease_until_ms FROM suspended WHERE run_id = ?1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("read the claim");
    pool.close().await;
    claim
}

/// Marks run `run_id`'s row claimed by a claimer that stopped, its lease
/// long past and no process running it, with no answer kept.
async fn claimed_by_a_stopped_claimer(dir: &Path, run_id: &str) {
    let changed = edit_store(
        dir,
        "UPDATE suspended SET taken = 1, answer = NULL, claimer = 'stopped', \
         lease_until_ms = 1, live_until_ms = 0 WHERE run_id = ?1",
        &[run_id],
    )
    .await;
    assert_eq!(changed, 1, "no row of {run_id}");
}

/// The approval ids of stored run `run_id`'s two requests, from the
/// store: the one whose call refunds `o-1`, then `o-2`'s.
async fn requests_by_order(dir: &Path, run_id: &str) -> (String, String) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let rows: Vec<(String, String)> = sqlx::query_as("SELECT approval_id, data FROM approvals")
        .fetch_all(&pool)
        .await
        .expect("the requests");
    pool.close().await;
    let of = |order: &str| {
        let found: Vec<&String> = rows
            .iter()
            .filter(|(_, data)| data.contains(run_id) && data.contains(order))
            .map(|(id, _)| id)
            .collect();
        assert_eq!(
            found.len(),
            1,
            "run {run_id}'s request for {order}: {rows:?}"
        );
        found[0].clone()
    };
    (of("o-1"), of("o-2"))
}

/// The sequence of the call request `approval_id` asks about, from its
/// row: the first `sequence` in it, depth first. `None` for a plan's
/// request, which names none.
async fn sequence_of(dir: &Path, approval_id: &str) -> Option<u64> {
    fn first(value: &Value) -> Option<u64> {
        match value {
            Value::Object(map) => map
                .get("sequence")
                .and_then(Value::as_u64)
                .or_else(|| map.values().find_map(first)),
            Value::Array(items) => items.iter().find_map(first),
            _ => None,
        }
    }
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let (data,): (String,) = sqlx::query_as("SELECT data FROM approvals WHERE approval_id = ?1")
        .bind(approval_id)
        .fetch_one(&pool)
        .await
        .expect("the request");
    pool.close().await;
    let data: Value = serde_json::from_str(&data).expect("json");
    first(&data)
}

/// `execute_code` of `code`, as a 2026-07-28 client calls it.
fn execute(code: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
}

/// Two refunds in one gather, through an alias so no plan is asked: a
/// batch that asks once for each (K4 of the review of #285), the client
/// handed one.
const TWO_REFUNDS: &str = "import asyncio\n\
                           refund = svc.refund\n\
                           print(await asyncio.gather(refund(order='o-1'), refund(order='o-2')))\n\
                           print('done')\n";

/// The text `store_unavailable` answers with: the store could not be read,
/// so nothing was resumed or ended.
const STORE_UNAVAILABLE: &str = "could not read the stored run";

/// Item 1 of the review of #466: a `requestState` retry on the `serve`
/// whose call asked, its short wait long over, with the request's row
/// removed meanwhile. The kept call is not running, so the retry goes to
/// the stored run, which ends with `journal_error`, cause
/// `request_missing`, nothing sent; not `taint_unavailable` from the kept
/// call's join.
#[rstest::rstest]
#[case::passthrough("passthrough")]
#[case::hybrid("hybrid")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_state_retry_on_the_serve_that_asked_ends_a_run_whose_request_has_no_approval_row(
    #[case] mode: &str,
) {
    let setup = Setup::mcp(mode, "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, direct_refund("o-1")).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    setup.suspended(&run_id).await;
    remove_request(setup.path(), &id).await;
    let same = if mode == "passthrough" {
        direct_refund("o-1")
    } else {
        call_tool_refund("o-1")
    };
    let retried = complete(once(&client, retry(same, &state, approve())).await);
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    request_missing(&retried, &format!("{mode}: the retry on the same serve"));
    ended_once_request_missing(&setup, &run_id, mode).await;
}

/// Bullet 2 of the review of #466's tests: a script's `requestState`
/// retry, a plan's, and a retry that names a sibling of the request whose
/// row is gone (a batch of two, the client handed one), on the `serve`
/// that asked and after a restart. Each ends the run with `journal_error`,
/// cause `request_missing` at the sequence of the request that is gone,
/// nothing replayed and nothing sent.
#[derive(Debug, Clone, Copy)]
enum Retried {
    /// A script stored at its call's ask, its plan approved first if it
    /// asks one.
    Call,
    /// A script stored at its plan.
    Plan,
    /// A batch of two, retried with an answer to the request the client
    /// was handed; the other's row is the one removed.
    Sibling,
}

#[rstest::rstest]
#[case::call_on_the_same_serve(Retried::Call, false)]
#[case::call_after_a_restart(Retried::Call, true)]
#[case::plan_on_the_same_serve(Retried::Plan, false)]
#[case::plan_after_a_restart(Retried::Plan, true)]
#[case::sibling_on_the_same_serve(Retried::Sibling, false)]
#[case::sibling_after_a_restart(Retried::Sibling, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_scripts_request_state_retry_ends_its_run_whose_request_has_no_approval_row(
    #[case] kind: Retried,
    #[case] restart: bool,
) {
    let what = format!("{kind:?}, restart: {restart}");
    let setup = Setup::mcp("code", "0s");
    let (child, client) = setup.serve_answering().await;
    let script = match kind {
        Retried::Call => "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n",
        Retried::Plan => PLANNED,
        Retried::Sibling => TWO_REFUNDS,
    };
    let mut asked = input_required(once(&client, execute(script)).await);
    let (message, state) = the_request(&asked);
    if matches!(kind, Retried::Call) && message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(execute(script), &state, approve())).await);
    }
    let (message, state) = the_request(&asked);
    let pending = setup
        .wait_pending(if matches!(kind, Retried::Sibling) {
            2
        } else {
            1
        })
        .await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    // A plan's wait journals no `suspended` state: its run has not started.
    if !matches!(kind, Retried::Plan) {
        setup.suspended(&run_id).await;
    }
    let gone = match kind {
        Retried::Sibling => {
            let (first, second) = requests_by_order(setup.path(), &run_id).await;
            assert_ne!(
                message.contains("o-1"),
                message.contains("o-2"),
                "{what}: the client is handed one request: {message}"
            );
            if message.contains("o-1") {
                second
            } else {
                first
            }
        }
        Retried::Call | Retried::Plan => {
            assert_eq!(
                pending[0]["kind"] == "plan",
                matches!(kind, Retried::Plan),
                "{what}: {pending:?}"
            );
            pending[0]["id"].as_str().expect("id").to_owned()
        }
    };
    let sequence = sequence_of(setup.path(), &gone).await;
    assert_eq!(
        sequence.is_none(),
        matches!(kind, Retried::Plan),
        "{what}: only a plan's request names no sequence"
    );
    let (child, client) = if restart {
        stop_answering(child, client).await;
        setup.serve_answering().await
    } else {
        (child, client)
    };
    remove_request(setup.path(), &gone).await;
    let retried = complete(once(&client, retry(execute(script), &state, approve())).await);
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    request_missing(&retried, &what);
    ended_once_request_missing(&setup, &run_id, &what).await;
    if let Some(sequence) = sequence {
        let ends = ends(setup.path(), &run_id).await;
        assert_eq!(
            ends[0]["sequence"],
            json!(sequence),
            "{what}: the end names the request that is gone: {ends:?}"
        );
    }
}

/// Item 2 of the review of #466: a claimer ended the run and stopped
/// before it kept the end on the row; its lease passed. The same script
/// sent again (a resubmission), or a one-call run's identical call, is
/// the next claimer (`unjoinable`): it adds no second end, and answers
/// with the one in the chain. The row is marked claimed once `serve` has
/// started: its start's sweep would otherwise end the run first, through
/// the path that checks the chain, and keep that end for the call.
#[rstest::rstest]
#[case::resubmission(Stored::Script)]
#[case::identical_call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_resubmission_after_an_unkept_end_of_a_run_whose_request_has_no_approval_row_adds_none(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    let next = match kind {
        Stored::Call => refund(&client, Some("c1"), "o-1").await,
        Stored::Script | Stored::Plan => {
            call_within(
                PAST_THE_SHORT_WAIT,
                &client,
                Some("c1"),
                "execute_code",
                json!({"code": SCRIPT}),
            )
            .await
        }
    };
    stop(child, client).await;
    request_missing(&first, &format!("{kind:?}: the first claimer"));
    request_missing(&next, &format!("{kind:?}: the same call again"));
    ended_once_request_missing(&setup, &run, &format!("{kind:?}")).await;
}

/// How the end of a claimer that found the request gone is not stored.
#[derive(Debug, Clone, Copy)]
enum EndFault {
    /// Its `run_finished` is not written: every insert into
    /// `journal_entries` fails.
    WriteFails,
    /// The chain cannot be read, so whether the run ended already is not
    /// known: `journal_entries` is gone.
    ReadFails,
    /// The chain cannot be read while writes still work (the delta read of
    /// #466, tests for item 3): the journal store's reads fail while the
    /// file [`reads_fail`] names exists, and its writes go on. A real store
    /// failure (#498): an entry that does not decode is a chain that cannot
    /// be trusted, not one that cannot be read. `serve` gets the hook from
    /// [`reads_fail_env`].
    ReadFailsWritesWork,
}

impl EndFault {
    /// Makes the journal of `run` fail so.
    async fn begin(self, dir: &Path, run: &str, what: &str) {
        match self {
            Self::WriteFails => {
                edit_store(
                    dir,
                    "CREATE TRIGGER no_entries BEFORE INSERT ON journal_entries \
                     BEGIN SELECT RAISE(ABORT, 'no entries'); END",
                    &[],
                )
                .await;
            }
            Self::ReadFails => {
                rename_table(dir, "journal_entries", "journal_entries_gone").await;
            }
            Self::ReadFailsWritesWork => {
                let _ = run;
                std::fs::write(reads_fail(dir), b"").unwrap_or_else(|e| panic!("{what}: {e}"));
            }
        }
    }
}

/// The file whose presence makes the journal store's reads fail, in a
/// `serve` started with [`reads_fail_env`] (#498).
fn reads_fail(dir: &Path) -> std::path::PathBuf {
    dir.join("reads-fail")
}

/// `CALLGATE_TEST_READS_FAIL` for a `serve` of `dir`: its journal store's
/// reads fail while [`reads_fail`] exists, its writes go on.
fn reads_fail_env(dir: &Path) -> (&'static str, String) {
    (
        "CALLGATE_TEST_READS_FAIL",
        reads_fail(dir).to_str().expect("a UTF-8 path").to_owned(),
    )
}

/// Item 3 of the review of #466: the journal fails under a claimer
/// (`resume_run`) of a run whose request's row is gone. For a write it
/// fails while the claimer holds at `run_ending`; for a read, before the
/// resume, since a claimer reads its chain once, right after its claim (A
/// of the delta read of #466 at `30ecad76`).
/// - When the end is not written, the claimer keeps nothing on the row:
///   a kept answer with no end in the journal would be taken once, and
///   then the run would read `waiting` for ever.
/// - When the chain cannot be read, it ends nothing and answers
///   `store_unavailable`.
///
/// No end is journaled either way. The row stays claimed, its lease ended
/// at once, so the next claimer can try again without waiting for it
/// (item 6 of the delta read of #466). Once the journal is back, the next
/// claimer ends the run once.
#[rstest::rstest]
#[case::script_write_fails(Stored::Script, EndFault::WriteFails)]
#[case::script_read_fails(Stored::Script, EndFault::ReadFails)]
#[case::script_read_fails_writes_work(Stored::Script, EndFault::ReadFailsWritesWork)]
#[case::call_write_fails(Stored::Call, EndFault::WriteFails)]
#[case::call_read_fails(Stored::Call, EndFault::ReadFails)]
#[case::call_read_fails_writes_work(Stored::Call, EndFault::ReadFailsWritesWork)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_whose_end_is_not_stored_keeps_nothing_and_the_next_ends_the_run_once(
    #[case] kind: Stored,
    #[case] fault: EndFault,
) {
    let what = format!("{kind:?}, {fault:?}");
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (reads, reads_file) = reads_fail_env(setup.path());
    let (child, client) = setup
        .serve_with(&[
            clock_env,
            ("CALLGATE_TEST_STORE", &hook),
            (reads, reads_file.as_str()),
        ])
        .await;
    remove_request(setup.path(), &id).await;
    let first = if matches!(fault, EndFault::WriteFails) {
        let claimer = resume_run(&client, Some("c1"), &run);
        tokio::pin!(claimer);
        until_held(&mut claimer, &holds, "run_ending").await;
        fault.begin(setup.path(), &run, &what).await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        claimer.await
    } else {
        fault.begin(setup.path(), &run, &what).await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        resume_run(&client, Some("c1"), &run).await
    };
    stop(child, client).await;
    match fault {
        EndFault::WriteFails => {
            edit_store(setup.path(), "DROP TRIGGER no_entries", &[]).await;
        }
        EndFault::ReadFails => {
            rename_table(setup.path(), "journal_entries_gone", "journal_entries").await;
        }
        EndFault::ReadFailsWritesWork => {
            std::fs::remove_file(reads_fail(setup.path())).expect("the reads work again");
        }
    }
    let row = stored_row(setup.path(), &run).await;
    let claim = claim_of(setup.path(), &run).await;
    let ended = ends(setup.path(), &run).await;
    // The clock has not moved: the next claimer takes the row only because
    // the first one ended its lease.
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&first), "journal_error", "{what}: {first}");
    if matches!(fault, EndFault::ReadFails | EndFault::ReadFailsWritesWork) {
        assert!(
            text_of(&first).contains(STORE_UNAVAILABLE),
            "{what}: not store_unavailable: {first}"
        );
    }
    assert!(ended.is_empty(), "{what}: an end was journaled: {ended:?}");
    assert_eq!(
        row,
        Some((false, true)),
        "{what}: the row kept an answer, is gone, or is no longer claimed, with no end in \
         the journal"
    );
    let (claimer, lease) = claim.expect("the row");
    assert!(claimer.is_some(), "{what}: the row names no claimer");
    assert_eq!(lease, 0, "{what}: the claim's lease was not ended at once");
    request_missing(&next, &format!("{what}: the next claimer"));
    ended_once_request_missing(&setup, &run, &what).await;
}

/// Item 4 of the review of #466: a batch of two, its row claimed by a
/// claimer that stopped, its lease past. The retry approves the request the
/// client was handed and is held at `claim_take`; the other cannot be read
/// then. It is no go-ahead, so nothing is sent and nothing ended: before,
/// the replay went on and the approved refund was sent. When the store cannot
/// be read, with both approved, the retry is answered `store_unavailable` and
/// gives the run back; when the other's row alone is damaged it still waits,
/// by its columns, and the retry says so and claims nothing (#588).
#[rstest::rstest]
#[case::store(false, "journal_error")]
#[case::row(true, "approval_pending")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_retry_whose_sibling_request_cannot_be_read_sends_nothing_and_gives_the_run_back(
    #[case] row: bool,
    #[case] code: &str,
) {
    let setup = Setup::mcp("code", "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, execute(TWO_REFUNDS)).await);
    let (message, state) = the_request(&asked);
    let pending = setup.wait_pending(2).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run_id).await;
    stop_answering(child, client).await;
    let (first, second) = requests_by_order(setup.path(), &run_id).await;
    assert_ne!(
        message.contains("o-1"),
        message.contains("o-2"),
        "the client is handed one request: {message}"
    );
    let sibling = if message.contains("o-1") {
        second
    } else {
        first
    };
    claimed_by_a_stopped_claimer(setup.path(), &run_id).await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:claim_take:{}", holds.display());
    if row {
        damaged_request(setup.path(), &sibling).await;
    } else {
        setup.approve(&sibling).await;
    }
    let hooks: &[(&str, &str)] = if row {
        &[]
    } else {
        &[("CALLGATE_TEST_STORE", &hook)]
    };
    let (child, client) = setup.serve_answering_with(hooks).await;
    let retried = {
        let retried = async {
            let answer = once(&client, retry(execute(TWO_REFUNDS), &state, approve())).await;
            serde_json::to_value(complete(answer)).expect("json")
        };
        tokio::pin!(retried);
        if !row {
            until_held(&mut retried, &holds, "claim_take").await;
            requests_unreadable(setup.path()).await;
            std::fs::write(holds.join("claim_take-release"), b"").expect("release");
        }
        retried.await
    };
    stop_answering(child, client).await;
    assert_eq!(code_of(&retried), code, "{retried}");
    assert_eq!(
        text_of(&retried).contains(STORE_UNAVAILABLE),
        !row,
        "store_unavailable, or not: {retried}"
    );
    assert_eq!(setup.called("refund"), 0, "a refund was sent");
    let ended = ends(setup.path(), &run_id).await;
    assert!(ended.is_empty(), "the run was ended: {ended:?}");
    assert_eq!(
        stored_row(setup.path(), &run_id).await,
        Some((false, row)),
        "the run was not given back, or, with nothing claimed, left as it was"
    );
}

/// Bullet 2 of the review of #466's tests: the sweep every 10 seconds
/// ends a one-call run and a script waiting at its plan whose request's
/// row goes while `serve` runs, with nobody asking (a script stored at a
/// call's ask is the test above).
#[rstest::rstest]
#[case::call(Stored::Call)]
#[case::plan(Stored::Plan)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_sweep_every_10_seconds_ends_each_kind_of_run_whose_request_has_no_approval_row(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(
            Instant::now() < deadline,
            "{kind:?}: no sweep ended the run within 30 s"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    stop(child, client).await;
    ended_once_request_missing(&setup, &run, &format!("{kind:?}: the sweep every 10 s")).await;
}

/// Who meets a live run whose request's row is gone.
#[derive(Debug, Clone, Copy)]
enum Meets {
    /// A second `serve`'s sweep, at its start and on its timer.
    Sweep,
    /// `resume_run` in a second `serve`.
    Resume,
    /// The identical call in a second `serve` (item 6).
    IdenticalCall,
}

/// Bullet 2 of the review of #466's tests, and item 6: a one-call run
/// still live (its short wait gave up and it holds at `run_stopping`, its
/// row stored) loses its request's row. No sweep, `resume_run` or
/// identical call of a second `serve` ends it: each claimer answers
/// `run_resuming`, as for any run some process may still run. Once the
/// live call goes on, the run is ended once, `request_missing`, nothing
/// sent.
#[rstest::rstest]
#[case::sweep(Meets::Sweep)]
#[case::resume(Meets::Resume)]
#[case::identical_call(Meets::IdenticalCall)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_nothing_ends_a_live_run_whose_request_has_no_approval_row(#[case] who: Meets) {
    let setup = Setup::new("code", "0s");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_stopping:{}", holds.display());
    let (child, client) = setup.serve_with(&[("CALLGATE_TEST_STORE", &hook)]).await;
    let (live, run, met) = {
        let call = call_within(
            LIMIT,
            &client,
            Some("c1"),
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
        );
        tokio::pin!(call);
        until_held(&mut call, &holds, "run_stopping").await;
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("an id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("a run id").to_owned();
        remove_request(setup.path(), &id).await;
        let (other_child, other_client) = setup.serve().await;
        let met = match who {
            Meets::Sweep => {
                // Past a sweep pass on a timer (every 10 s).
                tokio::time::sleep(Duration::from_secs(12)).await;
                None
            }
            Meets::Resume => Some(resume_run(&other_client, Some("c1"), &run).await),
            Meets::IdenticalCall => Some(refund(&other_client, Some("c1"), "o-1").await),
        };
        let held = ends(setup.path(), &run).await;
        stop(other_child, other_client).await;
        assert!(
            held.is_empty(),
            "{who:?}: a run some process still runs was ended: {held:?}"
        );
        std::fs::write(holds.join("run_stopping-release"), b"").expect("release");
        (call.await, run, met)
    };
    let ended = ended_within_a_minute(setup.path(), &run).await;
    stop(child, client).await;
    if let Some(met) = met {
        assert_eq!(code_of(&met), "run_resuming", "{who:?}: {met}");
    }
    assert!(
        ["approval_pending", "journal_error"].contains(&code_of(&live)),
        "{who:?}: {live}"
    );
    ended_once_request_missing(&setup, &run, &format!("{who:?}")).await;
    assert_eq!(ended.len(), 1, "{who:?}: {ended:?}");
}

/// Who takes the refusal the sweep kept.
#[derive(Debug, Clone, Copy)]
enum Takes {
    /// The same script sent again.
    Resubmission,
    /// A one-call run's identical call.
    IdenticalCall,
}

/// Bullet 3 of the review of #466's tests: the start sweep ends a run
/// whose request has no approval row and keeps its refusal for the first
/// caller. A resubmission of the script, or a one-call run's identical
/// call, is that caller: it is answered with the kept refusal, and a
/// later `resume_run` with the same answer from the journal. The run has
/// one end.
#[rstest::rstest]
#[case::resubmission(Takes::Resubmission)]
#[case::identical_call(Takes::IdenticalCall)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_same_call_again_takes_the_refusal_the_sweep_kept(#[case] who: Takes) {
    let setup = Setup::new("code", "0s");
    let kind = match who {
        Takes::Resubmission => Stored::Script,
        Takes::IdenticalCall => Stored::Call,
    };
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    remove_request(setup.path(), &id).await;
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    let swept = ends(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let first = match who {
        Takes::IdenticalCall => refund(&client, Some("c1"), "o-1").await,
        Takes::Resubmission => {
            call_within(
                PAST_THE_SHORT_WAIT,
                &client,
                Some("c1"),
                "execute_code",
                json!({"code": SCRIPT}),
            )
            .await
        }
    };
    let later = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(swept.len(), 1, "{who:?}: the sweep at start: {swept:?}");
    request_missing(&first, &format!("{who:?}: the first caller"));
    request_missing(&later, &format!("{who:?}: a later resume"));
    assert_eq!(text_of(&later), text_of(&first), "{who:?}: the same answer");
    ended_once_request_missing(&setup, &run, &format!("{who:?}")).await;
}

/// Bullet 3 of the review of #466's tests: the start sweep ends a
/// passthrough client's one-call run whose request has no approval row;
/// the client's `requestState` retry is the first caller, answered with
/// the refusal the sweep kept. Nothing is sent; the run has one end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_state_retry_takes_the_refusal_the_sweep_kept() {
    let setup = Setup::mcp("passthrough", "0s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, direct_refund("o-1")).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run_id = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    setup.suspended(&run_id).await;
    stop_answering(child, client).await;
    remove_request(setup.path(), &id).await;
    let (child, client) = setup.serve_answering().await;
    stop_answering(child, client).await;
    let swept = ends(setup.path(), &run_id).await;
    let (child, client) = setup.serve_answering().await;
    let retried = complete(once(&client, retry(direct_refund("o-1"), &state, approve())).await);
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    assert_eq!(swept.len(), 1, "the sweep at start: {swept:?}");
    request_missing(&retried, "the retry, after the sweep");
    ended_once_request_missing(&setup, &run_id, "the retry, after the sweep").await;
}

/// Item 7 of the review of #466: the chain holds an end of another kind
/// already (the request was denied and the start sweep ended the run
/// `approval_denied`), the row is then found claimed with nothing kept
/// (as if that claimer stopped before it kept the end), and the request's
/// row is gone. The next claimer (`resume_run`, once this `serve`'s start
/// sweep has passed) keeps the end in the chain and answers with it: no
/// `request_missing` answer, no second end.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_keeps_an_end_of_another_kind_already_in_the_chain(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.deny(&id).await;
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    let before = ends(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    remove_request(setup.path(), &id).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = ends(setup.path(), &run).await;
    assert_eq!(before.len(), 1, "{kind:?}: the sweep at start: {before:?}");
    assert_eq!(before[0]["code"], "approval_denied", "{kind:?}: {before:?}");
    assert_eq!(
        code_of(&next),
        "approval_denied",
        "{kind:?}: the next claimer did not answer with the end in the chain: {next}"
    );
    assert_eq!(after, before, "{kind:?}: the chain's end changed");
    assert_eq!(setup.called("refund"), 0, "{kind:?}: the refund was sent");
}

/// Item 8 of the review of #466: `request_missing` says that none of the
/// run's *remaining* calls is sent. A script may have made calls before it
/// suspended, and an earlier claimer may have sent the call, so "none of
/// its calls is sent" can be false.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_request_missing_answer_says_none_of_its_remaining_calls_is_sent() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = Stored::Script.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    remove_request(setup.path(), &id).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    request_missing(&resumed, "the resume");
    let reason = resumed["structuredContent"]["reason"]
        .as_str()
        .unwrap_or_default();
    assert!(
        reason.contains("none of its remaining calls is sent"),
        "{resumed}"
    );
    assert!(!reason.contains("none of its calls is sent"), "{resumed}");
    assert!(
        text_of(&resumed).contains("none of its remaining calls is sent"),
        "{resumed}"
    );
}

/// Item 8 of the review of #466: a one-call run claimed again after its
/// call was sent answers `unknown_outcome`, though its request's row is
/// gone: the check of what was sent comes first for a row claimed again.
/// Claimer A, the request approved, sends the refund and holds right after
/// the send returns (`call_answered`) while its whole lease passes; the
/// request's row is removed; claimer B, in the same `serve` or another,
/// claims the run. B answers `unknown_outcome` and ends the run so,
/// nothing sent again; not `request_missing`, which says nothing was sent.
#[rstest::rstest]
#[case::one_serve(false)]
#[case::two_serves(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_row_claimed_again_after_its_call_was_sent_answers_unknown_outcome_though_its_request_is_gone(
    #[case] two_serves: bool,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_answered:{}", holds.display());
    let env = [
        ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
        ("CALLGATE_TEST_STORE", hook.as_str()),
    ];
    let (child, client) = setup.serve_with(&env).await;
    let other = if two_serves {
        Some(setup.serve_with(&env[..1]).await)
    } else {
        None
    };
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let ended = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_answered").await;
        // A's whole lease passes: its 60 s to send, the server's 60 s and
        // the 30 s grace.
        set_clock(&clock, 151);
        remove_request(setup.path(), &id).await;
        let b = other.as_ref().map_or(&client, |(_, client)| client);
        let ended = resume_run(b, Some("c1"), &run).await;
        std::fs::write(holds.join("call_answered-release"), b"").expect("release");
        let _ = a.await;
        ended
    };
    if let Some((child, client)) = other {
        stop(child, client).await;
    }
    stop(child, client).await;
    assert_eq!(setup.called("refund"), 1, "two_serves: {two_serves}");
    assert_eq!(
        code_of(&ended),
        "unknown_outcome",
        "two_serves: {two_serves}: {ended}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "two_serves: {two_serves}: {ends:?}");
    assert_ne!(
        ends[0]["cause"], "request_missing",
        "two_serves: {two_serves}: {ends:?}"
    );
}

// --- The architect's delta read of #466 at `d3c35851` (builder's red step) ---------------------

/// Every journal entry of run `run_id`, in order: its kind and its data.
async fn chain(dir: &Path, run_id: &str) -> Vec<(callgate_journal::EntryKind, Value)> {
    journal_entries(dir)
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run_id)
        .map(|entry| (entry.kind, entry.data))
        .collect()
}

/// Item 2 of the delta read of #466 (item 7's scenario): the chain holds
/// an end of another kind (`approval_denied`, by the start sweep), the row
/// is found claimed with nothing kept, and the request's row is gone. The
/// next claimer answers with the end in the chain and journals nothing at
/// all: the whole chain is the same after it, not only its `run_finished`
/// entries. The chain is read once, and an end in it is answered before
/// anything asks whether a call was sent.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_that_finds_an_end_in_the_chain_journals_nothing(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.deny(&id).await;
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    let before = chain(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    remove_request(setup.path(), &id).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    assert_eq!(
        code_of(&next),
        "approval_denied",
        "{kind:?}: the next claimer did not answer with the end in the chain: {next}"
    );
    assert_eq!(
        after[before.len().min(after.len())..],
        [],
        "{kind:?}: the claimer that found the end journaled after it"
    );
    assert_eq!(after, before, "{kind:?}: the chain changed");
    assert_eq!(setup.called("refund"), 0, "{kind:?}: the refund was sent");
}

/// Item 2 of the delta read of #466: a one-call run whose call was sent
/// and whose request's row is gone is ended `unknown_outcome` by the
/// claimer after the sender (item 8). That end is then found unkept (the
/// claimer stopped before it kept it), so a third claimer, `resume_run`
/// once the start sweep has passed, takes the row: it finds the end in the
/// chain and journals nothing, no second
/// `unknown_outcome` record, no `replayed` record and no second
/// `run_finished`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_after_an_unkept_unknown_outcome_end_journals_nothing() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:call_answered:{}", holds.display());
    let env = [
        ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path")),
        ("CALLGATE_TEST_STORE", hook.as_str()),
    ];
    let (child, client) = setup.serve_with(&env).await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    let ended = {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "call_answered").await;
        set_clock(&clock, 151);
        remove_request(setup.path(), &id).await;
        let ended = resume_run(&client, Some("c1"), &run).await;
        std::fs::write(holds.join("call_answered-release"), b"").expect("release");
        let _ = a.await;
        ended
    };
    stop(child, client).await;
    // Unkept once this `serve`'s start sweep has passed, so the resume is
    // the claimer that finds it.
    let (child, client) = setup.serve_with(&env[..1]).await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    let before = chain(setup.path(), &run).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    let row = stored_row(setup.path(), &run).await;
    assert_eq!(
        code_of(&ended),
        "unknown_outcome",
        "the second claimer: {ended}"
    );
    assert_eq!(
        after[before.len().min(after.len())..],
        [],
        "the third claimer journaled after the end: {next}"
    );
    assert_eq!(after, before, "the chain changed: {next}");
    assert_eq!(setup.called("refund"), 1, "the refund was sent again");
    // An end that let the call out is never answered as "no run" (the
    // architect's ruling on #466 at `30ecad76`, question 2), though its
    // request is gone; the answer is kept on the row.
    ended_after_sending(&next, &run, "svc.refund", "the third claimer");
    assert_eq!(row, Some((true, true)), "the row does not keep the answer");
}

/// The config line that makes `svc.transfer`, whose answer takes 5 s, a
/// call that asks.
const TRANSFERS_ASK: &str =
    "[[rule]]\nid = \"transfers\"\ntools = [\"svc.transfer\"]\nverdict = \"ask\"\n";

/// [`SCRIPT`] with a transfer where the refund is.
const TRANSFER_SCRIPT: &str =
    "svc.ping()\nfor _ in range(1):\n    svc.transfer(order='o-1')\nprint('done')\n";

/// Item 8 of the review of #466 for a script (the ruling 8035298741): a
/// script run whose asking call was sent and has no result in the chain
/// (its `serve` was killed while the transfer was out), its lease long
/// past, and its request's row removed. The next claimer ends it as a
/// sent call with no recorded result ends everywhere else:
/// `unknown_outcome`, one end, nothing sent again; never `request_missing`,
/// which hides that a call went out and may have taken effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_script_claimed_again_after_its_asking_call_was_sent_answers_unknown_outcome_though_its_request_is_gone()
 {
    let setup = Setup::with("code", "0s", TRANSFERS_ASK);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let (mut child, client) = setup.serve_with(&env).await;
    let answer = setup.past_plans(&client, "c1", TRANSFER_SCRIPT).await;
    let (run, id) = waiting(&answer);
    setup.approve(&id).await;
    {
        let resumed = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resumed);
        let deadline = Instant::now() + Duration::from_secs(60);
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = resumed.as_mut() => panic!("the resume answered before its transfer was out: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(Instant::now() < deadline, "the transfer was never sent");
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
    let before = ends(setup.path(), &run).await;
    set_clock(&clock, 2_000);
    remove_request(setup.path(), &id).await;
    let (child, client) = setup.serve_with(&env).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert!(
        before.is_empty(),
        "the run ended before the kill: {before:?}"
    );
    assert_eq!(setup.called("transfer"), 1, "the transfer was sent again");
    // `svc.ping()` ran before the script asked: the replay serves it from
    // the journal (the tester's read 8036609286, point 4).
    assert_eq!(setup.called("ping"), 1, "the ping was sent again");
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "a sent call with no result, its request gone: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{ends:?}");
    assert_ne!(ends[0]["cause"], "request_missing", "{ends:?}");
}

/// Item 7 of the review of #466, the delta read's tests: the end in the
/// chain is found by `serve`'s start sweep, not by a resume. The chain
/// holds `approval_denied` (an earlier start sweep), the row is found
/// claimed with nothing kept, and the request's row is gone, while no
/// `serve` runs. The next start's sweep keeps that end on the row and
/// journals nothing; `resume_run` then answers with it.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_sweep_that_finds_an_end_in_the_chain_keeps_it_and_journals_nothing(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.deny(&id).await;
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    remove_request(setup.path(), &id).await;
    let before = chain(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let row = stored_row(setup.path(), &run).await;
        if matches!(row, Some((true, _))) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{kind:?}: the start sweep kept nothing in 30 s: {row:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let swept = chain(setup.path(), &run).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(swept, before, "{kind:?}: the sweep journaled");
    assert_eq!(
        code_of(&next),
        "approval_denied",
        "{kind:?}: not the end in the chain: {next}"
    );
    assert_eq!(
        chain(setup.path(), &run).await,
        before,
        "{kind:?}: the chain changed"
    );
    assert_eq!(setup.called("refund"), 0, "{kind:?}: the refund was sent");
}

/// Makes every read of a request fail in the store at `dir`, as a store that
/// cannot be read does: the column its text is in goes by another name, till
/// [`requests_readable`]. Not a damaged row, which the store reads, and which
/// ends by its columns (#588).
async fn requests_unreadable(dir: &Path) {
    let away = "ALTER TABLE approvals RENAME COLUMN data TO data_away";
    edit_store(dir, away, &[]).await;
}

/// Undoes [`requests_unreadable`].
async fn requests_readable(dir: &Path) {
    let back = "ALTER TABLE approvals RENAME COLUMN data_away TO data";
    edit_store(dir, back, &[]).await;
}

/// Damages request `approval_id`'s row: its text no longer parses.
async fn damaged_request(dir: &Path, approval_id: &str) {
    let damage = "UPDATE approvals SET data = '{' WHERE approval_id = ?1";
    let changed = edit_store(dir, damage, &[approval_id]).await;
    assert_eq!(changed, 1, "no request {approval_id}");
}

/// Item 4 of the review of #466, the delta read's tests, the one-call
/// path: a one-call run whose request cannot be read is not sent and not
/// ended, and its row stays untaken. When the store cannot be read its
/// claimer (`resume_run`) answers `store_unavailable`. When the row alone is
/// damaged it still waits, by its columns, and `resume_run` says so (#588).
#[rstest::rstest]
#[case::store(false, "journal_error")]
#[case::row(true, "approval_pending")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_one_call_run_whose_request_cannot_be_read_sends_nothing_and_is_given_back(
    #[case] row: bool,
    #[case] code: &str,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = Stored::Call.store(&setup, &client).await;
    stop(child, client).await;
    let (child, client) = setup.serve().await;
    if row {
        damaged_request(setup.path(), &id).await;
    } else {
        requests_unreadable(setup.path()).await;
    }
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), code, "{resumed}");
    assert_eq!(
        text_of(&resumed).contains(STORE_UNAVAILABLE),
        !row,
        "store_unavailable, or not: {resumed}"
    );
    assert_eq!(setup.called("refund"), 0, "the refund was sent");
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "the run was ended"
    );
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((false, false)),
        "the run was not given back, untaken"
    );
}

/// Item 4 of the review of #466, the delta read's tests: a request that
/// cannot be read once the run is claimed. (One that cannot be read before
/// the claim is answered with no claim made, as the test above.) A
/// `requestState` retry approves the request and holds at `claim_take`,
/// right before it claims the run; the request then stops being readable.
/// The claimer sends nothing and ends nothing, and lets the row go at once:
/// - `plan`: a script waiting at its plan, its row claimed before by a
///   claimer that stopped. The claimer ends its own lease (exactly 0) and
///   leaves the row taken, so the next one reads it as claimed before and
///   goes on with a plan the stopped claimer may have claimed.
/// - `call`: a one-call run never claimed before. The row goes back untaken.
///
/// The test clock never moves, so the next claimer, once the request can be
/// read again, takes the run only because the lease was ended, and runs it.
#[rstest::rstest]
#[case::plan(true)]
#[case::call(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_run_whose_request_cannot_be_read_once_claimed_is_let_go_at_once(
    #[case] plan: bool,
) {
    let what = if plan { "plan" } else { "call" };
    let same = || {
        if plan {
            execute(PLANNED)
        } else {
            call_tool_refund("o-1")
        }
    };
    let setup = Setup::mcp("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_answering_with(&[clock_env]).await;
    let asked = input_required(once(&client, same()).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    assert_eq!(pending[0]["kind"] == "plan", plan, "{what}: {pending:?}");
    stop_answering(child, client).await;
    if plan {
        claimed_by_a_stopped_claimer(setup.path(), &run).await;
    }
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:claim_take:{}", holds.display());
    let (child, client) = setup
        .serve_answering_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let retried = {
        let retried = async {
            let answer = once(&client, retry(same(), &state, approve())).await;
            serde_json::to_value(complete(answer)).expect("json")
        };
        tokio::pin!(retried);
        until_held(&mut retried, &holds, "claim_take").await;
        requests_unreadable(setup.path()).await;
        std::fs::write(holds.join("claim_take-release"), b"").expect("release");
        retried.await
    };
    stop_answering(child, client).await;
    assert_eq!(code_of(&retried), "journal_error", "{what}: {retried}");
    assert!(
        text_of(&retried).contains(STORE_UNAVAILABLE),
        "{what}: not store_unavailable: {retried}"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
    let ended = ends(setup.path(), &run).await;
    assert!(ended.is_empty(), "{what}: the run was ended: {ended:?}");
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((false, plan)),
        "{what}: whether the row was left taken"
    );
    let (claimer, lease) = claim_of(setup.path(), &run).await.expect("the row");
    assert_eq!(
        claimer
            .as_deref()
            .is_some_and(|claimer| claimer != "stopped"),
        plan,
        "{what}: the claimer the row names: {claimer:?}"
    );
    assert_eq!(lease, 0, "{what}: the claim's lease was not ended at once");

    // The request can be read again; the clock has not moved.
    requests_readable(setup.path()).await;
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let next = resume_run(&client, None, &run).await;
    stop(child, client).await;
    assert_ne!(
        next["isError"],
        json!(true),
        "{what}: the next claimer: {next}"
    );
    assert_eq!(setup.called("refund"), 1, "{what}: the refund: {next}");
}

/// Item 9 of the review of #466, the delta read's tests: a script's
/// replay with no worker. With its request approved, the claimer that
/// finds no worker gives the row back, untaken, and answers the pool's
/// error: nothing sent, nothing ended. With its request's row gone, the
/// run ends `request_missing` all the same, since ending it needs no
/// worker.
#[rstest::rstest]
#[case::approved(false)]
#[case::request_gone(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_script_claimed_with_no_worker_is_given_back_or_ended(#[case] gone: bool) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = Stored::Script.store(&setup, &client).await;
    stop(child, client).await;
    if gone {
        remove_request(setup.path(), &id).await;
    } else {
        setup.approve(&id).await;
    }
    let no_worker = setup.path().join("no-such-worker");
    let no_worker = no_worker.to_str().expect("a UTF-8 path");
    let (child, client) = setup.serve_with(&[("CALLGATE_WORKER", no_worker)]).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(
        setup.called("refund"),
        0,
        "gone: {gone}: the refund was sent"
    );
    if gone {
        request_missing(&resumed, "the request gone, no worker");
        ended_once_request_missing(&setup, &run, "the request gone, no worker").await;
        return;
    }
    assert_eq!(code_of(&resumed), "executor_unavailable", "{resumed}");
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "the run was ended: {resumed}"
    );
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((false, false)),
        "the run was not given back, untaken: {resumed}"
    );
}

/// Item 2 of the delta read of #466, its first bullet, built as the
/// tester's read 8036609286 (point 3) describes: a chain that holds an
/// `allow` with no outcome and then a `run_finished`. The run's approved
/// transfer is out when its `serve` is killed, and its approval's expiry
/// passes. An `approval_expired` end is then journaled as a callgate from
/// before #478 journaled it (its sweep read an approval not used in time),
/// which leaves the sent transfer with no result. The row is then found claimed with nothing
/// kept and the request's row gone. The next claimer answers with the end
/// in the chain and journals nothing: the whole chain is the same after
/// it, and the row keeps that end as its answer. Before the fix the
/// one-call claimer journaled a `replayed` record of the transfer after
/// the end; a script's journaled nothing, and is a guard.
#[rstest::rstest]
#[case::call(false)]
#[case::script(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_after_an_end_that_left_a_sent_call_without_its_outcome_journals_nothing(
    #[case] script: bool,
) {
    let what = if script { "script" } else { "call" };
    let setup = Setup::with("code", "0s", TRANSFERS_ASK);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let (mut child, client) = setup.serve_with(&env).await;
    let answer = if script {
        setup.past_plans(&client, "c1", TRANSFER_SCRIPT).await
    } else {
        call_tool(&client, Some("c1"), "svc.transfer", json!({"order": "o-1"})).await
    };
    let (run, id) = waiting(&answer);
    setup.approve(&id).await;
    {
        let resumed = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resumed);
        let deadline = Instant::now() + Duration::from_secs(60);
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = resumed.as_mut() => panic!("{what}: the resume answered before its transfer was out: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the transfer was never sent"
            );
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
    set_clock(&clock, 2 * 3600);
    {
        use callgate_journal::{Journal, JournalConfig, RunEnd, RunFinished, SqliteStore};
        let store = SqliteStore::open(&setup.path().join("journal.db"))
            .await
            .expect("the store");
        let journal = Journal::new(
            std::sync::Arc::new(store),
            JournalConfig::default().clock(std::sync::Arc::new(ClockFile(clock.clone()))),
        );
        journal
            .run_finished(
                RunFinished::new(&run, RunEnd::Denied)
                    .code("approval_expired")
                    .cause("approval_expired")
                    .approval_id(&id),
            )
            .await;
        journal.close().await.expect("close");
    }
    let before = chain(setup.path(), &run).await;
    // The premise: one end, `approval_expired`, after an `allow` that has
    // no result.
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "{what}: {ended:?}");
    assert_eq!(ended[0]["code"], "approval_expired", "{what}: {ended:?}");
    let last_end = before
        .iter()
        .rposition(|(kind, _)| *kind == callgate_journal::EntryKind::RunFinished)
        .expect("an end");
    let unanswered: Vec<u64> = before[..last_end]
        .iter()
        .filter(|(kind, data)| {
            *kind == callgate_journal::EntryKind::Decision && data["verdict"] == "allow"
        })
        .filter_map(|(_, data)| data["sequence"].as_u64())
        .filter(|seq| {
            !before.iter().any(|(kind, data)| {
                *kind == callgate_journal::EntryKind::Result
                    && data["sequence"].as_u64() == Some(*seq)
            })
        })
        .collect();
    assert_eq!(
        unanswered.len(),
        1,
        "{what}: not one allow with no outcome before the end: {before:?}"
    );
    let (child, client) = setup.serve_with(&env).await;
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    remove_request(setup.path(), &id).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    let row = stored_row(setup.path(), &run).await;
    assert_eq!(
        code_of(&next),
        "approval_expired",
        "{what}: the claimer did not answer with the end in the chain: {next}"
    );
    assert_eq!(after, before, "{what}: the chain changed: {next}");
    // `approval_expired` is an end the journal can give again, so it is
    // kept on the row as its answer (the tester's read 8038762518, point 3).
    assert!(
        matches!(row, Some((true, _))),
        "{what}: the end in the chain was not kept on the row: {row:?}"
    );
    assert_eq!(
        setup.called("transfer"),
        1,
        "{what}: the transfer was sent again"
    );
}

// --- The architect's delta read of #466 at `b757a8dd` (builder's red step) ---------------------

/// Sends `resume_run` of `run` to `client`'s `serve`, waits until the
/// transfer it replays or sends is out, and kills `serve`: the transfer's
/// `allow` is stored (a decision is stored before its call is sent), and
/// it has no result.
async fn resumed_then_killed_with_the_transfer_out(
    setup: &Setup,
    mut child: Child,
    client: Client,
    run: &str,
    what: &str,
) {
    {
        let resumed = resume_run(&client, Some("c1"), run);
        tokio::pin!(resumed);
        let deadline = Instant::now() + Duration::from_secs(60);
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = resumed.as_mut() => panic!("{what}: the resume answered before its transfer was out: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the transfer was never sent"
            );
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
}

/// Starts `serve` with `env`, whose `CALLGATE_TEST_STORE` holds `stage` in
/// `holds`, waits until a claimer holds there, and kills `serve`. The
/// claimer is the start sweep, which runs before `serve` answers a client,
/// so no client is connected: its handshake would wait for the sweep.
async fn start_sweep_held_then_killed(
    setup: &Setup,
    env: &[(&str, &str)],
    holds: &Path,
    stage: &str,
) {
    let mut child = setup
        .command(&["serve", "--stdio"])
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .spawn()
        .expect("start callgate serve");
    let held = holds.join(format!("{stage}-held"));
    let deadline = Instant::now() + Duration::from_secs(60);
    while !held.exists() {
        assert!(Instant::now() < deadline, "`{stage}` was never reached");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
}

/// The sequence of run `run_id`'s call to `tool`, from its chain.
fn call_sequence(chain: &[(callgate_journal::EntryKind, Value)], tool: &str) -> u64 {
    chain
        .iter()
        .find(|(kind, data)| *kind == callgate_journal::EntryKind::Call && data["tool"] == tool)
        .and_then(|(_, data)| data["sequence"].as_u64())
        .unwrap_or_else(|| panic!("no call to {tool}: {chain:?}"))
}

/// The statuses of the results of call `seq` in `chain`, in order.
fn results_of(chain: &[(callgate_journal::EntryKind, Value)], seq: u64) -> Vec<String> {
    chain
        .iter()
        .filter(|(kind, data)| {
            *kind == callgate_journal::EntryKind::Result && data["sequence"].as_u64() == Some(seq)
        })
        .map(|(_, data)| data["status"].as_str().unwrap_or_default().to_owned())
        .collect()
}

/// Item 2 of the architect's delta read of #466 at `b757a8dd`, its first
/// chain: a result of status `unknown` says nothing of what the call did.
/// The run's approved transfer is out when its `serve` is killed, and its
/// request's row is then removed. Claimer A, the next `serve`'s start sweep,
/// ends the run `unknown_outcome`:
/// it journals the transfer's `unknown` result and is killed right after
/// (`outcome_journaled`), before the run's end. Claimer B, past A's lease,
/// finds a call let out whose only result is `unknown`: the run is not
/// settled, so B ends it `unknown_outcome` too, with no second `unknown`
/// result and the transfer never sent again. Before, B read the `unknown`
/// result as an answer and ended the run `request_missing`, which says
/// nothing was sent.
#[rstest::rstest]
#[case::call(false)]
#[case::script(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_after_an_unknown_result_with_no_end_ends_the_run_unknown_outcome(
    #[case] script: bool,
) {
    let what = if script { "script" } else { "call" };
    let setup = Setup::with("code", "0s", TRANSFERS_ASK);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let answer = if script {
        setup.past_plans(&client, "c1", TRANSFER_SCRIPT).await
    } else {
        call_tool(&client, Some("c1"), "svc.transfer", json!({"order": "o-1"})).await
    };
    let (run, id) = waiting(&answer);
    setup.approve(&id).await;
    resumed_then_killed_with_the_transfer_out(&setup, child, client, &run, what).await;
    // Past the sender's lease, and the request's row gone.
    set_clock(&clock, 2_000);
    remove_request(setup.path(), &id).await;

    // A: held once its `unknown` result is stored, and killed.
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:outcome_journaled:{}", holds.display());
    start_sweep_held_then_killed(
        &setup,
        &[clock_env, ("CALLGATE_TEST_STORE", &hook)],
        &holds,
        "outcome_journaled",
    )
    .await;
    let before = chain(setup.path(), &run).await;
    let transfer = call_sequence(&before, "svc.transfer");
    assert_eq!(
        results_of(&before, transfer),
        ["unknown"],
        "{what}: A's `unknown` result"
    );
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "{what}: A ended the run before it was killed"
    );

    // B: past A's lease.
    set_clock(&clock, 4_000);
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "{what}: a call let out whose only result is `unknown`: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{what}: {ends:?}");
    assert_eq!(ends[0]["sequence"], json!(transfer), "{what}: {ends:?}");
    assert_ne!(ends[0]["cause"], "request_missing", "{what}: {ends:?}");
    assert_eq!(
        results_of(&after, transfer),
        ["unknown"],
        "{what}: B journaled a second result for the transfer"
    );
    assert_eq!(
        setup.called("transfer"),
        1,
        "{what}: the transfer was sent again"
    );
}

/// Item 2 of the architect's delta read of #466 at `b757a8dd`, its second
/// chain: a one-call run records no result to serve, so once its call is
/// let out it is settled by no result. The approved refund is sent and its
/// result journaled; the claimer is killed right before the run's end
/// (`run_ending`). The request's row is then removed. The next claimer
/// ends the run `unknown_outcome`, as it does with the request found
/// (`send_claimed`), and sends nothing again. Before, the result counted
/// as an answer and the run ended `request_missing` (at `d3c35851` it was
/// `unknown_outcome`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_one_call_run_whose_call_came_back_with_no_end_ends_unknown_outcome_though_its_request_is_gone()
 {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (mut child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (run, id) = waiting(&refund(&client, Some("c1"), "o-1").await);
    setup.approve(&id).await;
    {
        let a = resume_run(&client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "run_ending").await;
        // Its result stored before the kill.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let chain = chain(setup.path(), &run).await;
            if chain
                .iter()
                .any(|(kind, _)| *kind == callgate_journal::EntryKind::Result)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the refund's result was not stored in 30 s: {chain:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
    let before = chain(setup.path(), &run).await;
    let refund_seq = call_sequence(&before, "svc.refund");
    assert_eq!(results_of(&before, refund_seq), ["ok"], "{before:?}");
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "the run ended before the kill"
    );
    // Past the claimer's lease, and the request's row gone.
    set_clock(&clock, 2_000);
    remove_request(setup.path(), &id).await;
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "a one-call run's call let out, its request gone: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{ends:?}");
    assert_ne!(ends[0]["cause"], "request_missing", "{ends:?}");
    assert_eq!(setup.called("refund"), 1, "the refund was sent again");
}

/// A script that asks for a refund in a loop (no plan approves it), and
/// then makes a transfer, allowed, whose answer takes 5 s.
const TRANSFER_AFTER_THE_ASK: &str = "svc.ping()\nfor _ in range(1):\n    svc.refund(order='o-1')\nsvc.transfer(order='o-1')\nprint('done')\n";

/// A script whose plan asks for its refund, and whose first call is a
/// transfer, allowed, whose answer takes 5 s.
const TRANSFER_UNDER_THE_PLAN: &str =
    "svc.transfer(order='o-1')\nsvc.refund(order='o-1')\nprint('done')\n";

/// Item 2 of the architect's delta read of #466 at `b757a8dd`, its third
/// chain: every call the run let out is asked, not only those it waits on.
/// `script`: the run waits on its refund's request; once it is approved,
/// the replay sends the refund (its result journaled) and then the
/// transfer, allowed. `plan`: the run waits on its plan (sequence 0); once
/// it is approved, the run sends its first call, the transfer. Either way
/// `serve` is killed while the transfer is out, and the request's row is
/// removed. The next claimer ends the run `unknown_outcome` at the
/// transfer, nothing sent again. Before, only the sequence the run waited
/// on was asked: it was answered (`script`) or no call at all (`plan`), so
/// the run ended `request_missing`.
#[rstest::rstest]
#[case::script(false)]
#[case::plan(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_run_with_a_later_call_out_ends_unknown_outcome_at_it_though_its_request_is_gone(
    #[case] plan: bool,
) {
    let what = if plan { "plan" } else { "script" };
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let answer = if plan {
        call_within(
            PAST_THE_SHORT_WAIT,
            &client,
            Some("c1"),
            "execute_code",
            json!({"code": TRANSFER_UNDER_THE_PLAN}),
        )
        .await
    } else {
        setup
            .past_plans(&client, "c1", TRANSFER_AFTER_THE_ASK)
            .await
    };
    let (run, id) = waiting(&answer);
    let pending = setup.pending().await;
    assert_eq!(
        request(&pending, &id)["kind"] == "plan",
        plan,
        "{what}: the run waits on another kind of request"
    );
    setup.approve(&id).await;
    resumed_then_killed_with_the_transfer_out(&setup, child, client, &run, what).await;
    let before = chain(setup.path(), &run).await;
    let transfer = call_sequence(&before, "svc.transfer");
    assert!(
        results_of(&before, transfer).is_empty(),
        "{what}: the transfer has a result"
    );
    if !plan {
        let refund_seq = call_sequence(&before, "svc.refund");
        assert_eq!(
            results_of(&before, refund_seq),
            ["ok"],
            "{what}: the refund the run waited on was not answered"
        );
    }
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "{what}: the run ended before the kill"
    );
    // Past the sender's lease, and the request's row gone.
    set_clock(&clock, 2_000);
    remove_request(setup.path(), &id).await;
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "{what}: a later call let out, its request gone: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{what}: {ends:?}");
    assert_eq!(ends[0]["sequence"], json!(transfer), "{what}: {ends:?}");
    assert_eq!(
        setup.called("transfer"),
        1,
        "{what}: the transfer was sent again"
    );
    assert_eq!(
        setup.called("refund"),
        usize::from(!plan),
        "{what}: the refund"
    );
}

/// Item 3 of the architect's delta read of #466 at `b757a8dd`: a run whose
/// chain holds an end is never replayed. A run of each kind is stored, its
/// request approved, and resumed to its end: its refund is sent and its
/// `run_finished` journaled, and its row keeps its answer. The row is then
/// left as a claimer that journaled the end and stopped before it kept the
/// answer leaves it: claimed, its lease long past, nothing kept. The next
/// claimer (a script's replay, a plan's continuation, a one-call run's
/// send) finds the end in the chain it reads under its claim: it replays
/// nothing, sends nothing and journals nothing, so the chain is the same
/// after it. The end is of a kind the journal cannot give again, and the
/// run let calls out, so the answer is `unknown_outcome`, naming the
/// lowest of them and kept on the row: never `unknown_run`, which would
/// invite the caller to send them again (the architect's ruling on #466 at
/// `30ecad76`, question 2). The claimer is a `resume_run` or, `again`, the
/// same script or call sent again; the one after it gets the same answer,
/// from the row. Before, a script was replayed after its end, and a
/// one-call run journaled a second one.
#[rstest::rstest]
#[case::script(Stored::Script, false)]
#[case::script_sent_again(Stored::Script, true)]
#[case::plan(Stored::Plan, false)]
#[case::plan_sent_again(Stored::Plan, true)]
#[case::call(Stored::Call, false)]
#[case::call_sent_again(Stored::Call, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_of_each_kind_that_finds_an_end_replays_nothing(
    #[case] kind: Stored,
    #[case] again: bool,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    let (child, client) = setup.serve().await;
    let ended = resume_run(&client, Some("c1"), &run).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(
            Instant::now() < deadline,
            "{kind:?}: the run did not end in 30 s: {ended}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop(child, client).await;
    assert_ne!(ended["isError"], json!(true), "{kind:?}: {ended}");
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund");
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((true, true)),
        "{kind:?}: the ended run's row does not keep its answer"
    );
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    let before = chain(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let script = |code: &'static str| {
        call_within(
            PAST_THE_SHORT_WAIT,
            &client,
            Some("c1"),
            "execute_code",
            json!({"code": code}),
        )
    };
    let next = match (again, kind) {
        (false, _) => resume_run(&client, Some("c1"), &run).await,
        (true, Stored::Script) => script(SCRIPT).await,
        (true, Stored::Plan) => script(PLANNED).await,
        (true, Stored::Call) => refund(&client, Some("c1"), "o-1").await,
    };
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    assert_eq!(after, before, "{kind:?}: the chain changed: {next}");
    assert_eq!(
        setup.called("refund"),
        1,
        "{kind:?}: the refund was sent again"
    );
    // `svc.ping()` is the first call of the script and of the plan's.
    let first = match kind {
        Stored::Script | Stored::Plan => "svc.ping",
        Stored::Call => "svc.refund",
    };
    ended_after_sending(&next, &run, first, &format!("{kind:?}, again: {again}"));
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{kind:?}: the second asker's answer"
    );
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((true, true)),
        "{kind:?}: the row does not keep the answer"
    );
}

/// A of the architect's delta read of #466 at `30ecad76`: the chain is read
/// before the stored state is opened. A run of each kind ends after it sent
/// its refund, its answer is not kept, and its sealed state then stops
/// opening (a changed row, as a changed `callgate.result-key` leaves it).
/// The next claimer answers by the end in the chain, `unknown_outcome`: it
/// journals no second end and no answer of the request, and sends nothing;
/// the one after it gets the same answer from the row. Before, a claimer
/// whose state did not open journaled a second `run_finished`
/// (`journal_error`) without reading the chain.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_whose_state_does_not_open_answers_the_end_in_the_chain(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    let (child, client) = setup.serve().await;
    let ended = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_ne!(ended["isError"], json!(true), "{kind:?}: {ended}");
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "{kind:?}: its end");
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    state_does_not_open(setup.path(), &run).await;
    let before = chain(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = chain(setup.path(), &run).await;
    assert_eq!(after, before, "{kind:?}: the chain changed: {next}");
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund");
    let first = match kind {
        Stored::Script | Stored::Plan => "svc.ping",
        Stored::Call => "svc.refund",
    };
    ended_after_sending(&next, &run, first, &format!("{kind:?}"));
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{kind:?}: the second asker's answer"
    );
}

/// The architect's answer to 8052145558 on #466, rows 2 and 3 of its table,
/// for a claimer whose state does not open: a chain that is read and does
/// not verify ends the run once, `journal_error`, as N8 does; one that shows
/// a `run_finished`, verified or not, never gets another. Either way the
/// answer is `journal_error`, kept on the row for the next resume, and
/// nothing is sent again.
#[rstest::rstest]
#[case::script(Stored::Script, false)]
#[case::script_ended(Stored::Script, true)]
#[case::plan(Stored::Plan, false)]
#[case::plan_ended(Stored::Plan, true)]
#[case::call(Stored::Call, false)]
#[case::call_ended(Stored::Call, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_whose_state_does_not_open_over_a_broken_chain_ends_the_run_once(
    #[case] kind: Stored,
    #[case] ended: bool,
) {
    let what = format!("{kind:?}, ended: {ended}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    if ended {
        let (child, client) = setup.serve().await;
        let answer = resume_run(&client, Some("c1"), &run).await;
        stop(child, client).await;
        assert_ne!(answer["isError"], json!(true), "{what}: {answer}");
        claimed_by_a_stopped_claimer(setup.path(), &run).await;
    }
    assert_eq!(
        ends(setup.path(), &run).await.len(),
        usize::from(ended),
        "{what}: the ends before"
    );
    break_chain(setup.path(), &run).await;
    state_does_not_open(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "journal_error", "{what}: {next}");
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{what}: the second asker's answer"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    if !ended {
        assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    }
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((true, true)),
        "{what}: the row does not keep the answer"
    );
    assert_eq!(setup.called("refund"), usize::from(ended), "{what}");
}

/// #498, criteria 3 and 4: a stored run whose chain holds an entry that
/// does not decode (its `kind` is one no build knows, as a later build or a
/// damaged file could leave) is read and cannot be trusted: N8's case, not
/// a store that cannot be read. Its claimer ends it once with
/// `journal_error`, the answer is kept for the next resume, and nothing is
/// sent; when an entry that does decode is its `run_finished`, the run has
/// ended already and its claimer journals no other end. Before #498 the
/// run read as `store_unavailable` on every resume and never ended.
#[rstest::rstest]
#[case::script(Stored::Script, false)]
#[case::script_ended(Stored::Script, true)]
#[case::plan(Stored::Plan, false)]
#[case::plan_ended(Stored::Plan, true)]
#[case::call(Stored::Call, false)]
#[case::call_ended(Stored::Call, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_resume_over_an_entry_that_does_not_decode_ends_the_run_once(
    #[case] kind: Stored,
    #[case] ended: bool,
) {
    let what = format!("{kind:?}, ended: {ended}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    if ended {
        let (child, client) = setup.serve().await;
        let answer = resume_run(&client, Some("c1"), &run).await;
        stop(child, client).await;
        assert_ne!(answer["isError"], json!(true), "{what}: {answer}");
        claimed_by_a_stopped_claimer(setup.path(), &run).await;
    }
    assert_eq!(
        ends(setup.path(), &run).await.len(),
        usize::from(ended),
        "{what}: the ends before"
    );
    entry_that_does_not_decode(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "journal_error", "{what}: {next}");
    assert!(
        !text_of(&next).contains(STORE_UNAVAILABLE),
        "{what}: read as a store that cannot be read: {next}"
    );
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{what}: the second asker's answer"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    if !ended {
        assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    }
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((true, true)),
        "{what}: the row does not keep the answer"
    );
    assert_eq!(setup.called("refund"), usize::from(ended), "{what}");
}

/// #498, criterion 3, with the run's last entry the one that does not
/// decode (U2 of the mutants named in the PR). The entries before it still
/// make a chain that verifies and holds no end, so only the count of
/// entries that did not decode tells this run from an open one: read as
/// open, its claimer would replay the script and send the approved call.
/// It ends once with `journal_error`, as the first entry's case does, and
/// nothing is sent.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_resume_over_a_last_entry_that_does_not_decode_ends_the_run_once(
    #[case] kind: Stored,
) {
    let what = format!("{kind:?}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    assert_eq!(
        ends(setup.path(), &run).await.len(),
        0,
        "{what}: an end before"
    );
    last_entry_that_does_not_decode(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "journal_error", "{what}: {next}");
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{what}: the second asker's answer"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    // Nit 4 of tester 2's read of #530: the answer is kept for the next
    // resume, as in the first entry's case.
    assert_eq!(
        stored_row(setup.path(), &run).await,
        Some((true, true)),
        "{what}: the row does not keep the answer"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: the call was sent");
}

/// The head rule of the architect's answer on #530 (8085005356): a run
/// whose last stored row has a `hash` that does not decode (a BLOB, which
/// SQLite keeps in a `TEXT` column). Its claimer ends it once with
/// `journal_error`; the end is stored at the next index, its `prev_hash`
/// the marker `undecodable`; the next claimer journals nothing and gets the
/// same answer; nothing is sent.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_resume_over_a_last_hash_that_does_not_decode_ends_the_run_once(
    #[case] kind: Stored,
) {
    let what = format!("{kind:?}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    let last = last_hash_that_does_not_decode(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "journal_error", "{what}: {next}");
    let (child, client) = setup.serve().await;
    let again = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(
        again["structuredContent"], next["structuredContent"],
        "{what}: the next claimer's answer"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    assert_eq!(
        end_place(setup.path(), &run).await,
        vec![(last + 1, Some("undecodable".to_owned()))],
        "{what}: where the end is"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: the call was sent");
}

/// Makes the `hash` of run `run_id`'s last journal entry a BLOB, and says
/// that entry's index.
async fn last_hash_that_does_not_decode(dir: &Path, run_id: &str) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let last: i64 = sqlx::query_scalar("SELECT MAX(idx) FROM journal_entries WHERE run_id = ?1")
        .bind(run_id)
        .fetch_one(&pool)
        .await
        .expect("the last index");
    let changed = sqlx::query(
        "UPDATE journal_entries SET hash = CAST(hash AS BLOB) WHERE run_id = ?1 AND idx = ?2",
    )
    .bind(run_id)
    .bind(last)
    .execute(&pool)
    .await
    .expect("change the journal")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "run {run_id} has no entry");
    last
}

/// The index and `prev_hash` of each of run `run_id`'s `run_finished`
/// entries, as stored.
async fn end_place(dir: &Path, run_id: &str) -> Vec<(i64, Option<String>)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let rows: Vec<(i64, Option<String>)> = sqlx::query_as(
        "SELECT idx, prev_hash FROM journal_entries \
         WHERE run_id = ?1 AND kind = 'run_finished' ORDER BY idx",
    )
    .bind(run_id)
    .fetch_all(&pool)
    .await
    .expect("the run's ends");
    pool.close().await;
    rows
}

/// Makes run `run_id`'s last journal entry one that does not decode, as
/// [`entry_that_does_not_decode`] does its first.
async fn last_entry_that_does_not_decode(dir: &Path, run_id: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET kind = 'a_kind_of_a_later_build' \
         WHERE run_id = ?1 \
         AND idx = (SELECT MAX(idx) FROM journal_entries WHERE run_id = ?1)",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .expect("change the journal")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "run {run_id} has no entry");
}

/// Makes run `run_id`'s first journal entry one that does not decode: its
/// `kind` becomes one no build knows, its trigger dropped first, as a later
/// build or anyone who can write the file could leave it.
async fn entry_that_does_not_decode(dir: &Path, run_id: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    sqlx::query("DROP TRIGGER IF EXISTS journal_entries_no_update")
        .execute(&pool)
        .await
        .expect("drop the trigger");
    let changed = sqlx::query(
        "UPDATE journal_entries SET kind = 'a_kind_of_a_later_build' \
         WHERE run_id = ?1 AND idx = 0",
    )
    .bind(run_id)
    .execute(&pool)
    .await
    .expect("change the journal")
    .rows_affected();
    pool.close().await;
    assert_eq!(changed, 1, "run {run_id} has no first entry");
}

/// Changes run `run_id`'s sealed state in the store, so it opens under no
/// key.
async fn state_does_not_open(dir: &Path, run_id: &str) {
    let changed = edit_store(
        dir,
        "UPDATE suspended SET sealed = x'00' WHERE run_id = ?1",
        &[run_id],
    )
    .await;
    assert_eq!(changed, 1, "no row of {run_id}");
}

/// `answer` says that run `run` ended after it let calls out, the lowest
/// of them to `tool`, and that its answer is not given again:
/// `unknown_outcome` with the details its other forms have (the
/// architect's ruling on #466 at `30ecad76`, question 2).
fn ended_after_sending(answer: &Value, run: &str, tool: &str, what: &str) {
    assert_eq!(code_of(answer), "unknown_outcome", "{what}: {answer}");
    let details = &answer["structuredContent"]["details"];
    assert_eq!(details["run_id"], run, "{what}: {answer}");
    assert_eq!(details["tool"], tool, "{what}: {answer}");
    // The lowest call let out: each run asked about here sent its first.
    assert_eq!(details["seq"], 1, "{what}: {answer}");
}

/// The architect's ruling on #466 at `30ecad76`, question 2, for a
/// script's `requestState` retry: a script, stored at its call's ask or at
/// its plan, is retried to its end and its answer is then not kept. The
/// same retry again finds the end: `unknown_outcome`, the refund sent
/// once, the chain unchanged; a `resume_run` after it gets the same answer
/// from the row.
#[rstest::rstest]
#[case::call(Retried::Call)]
#[case::plan(Retried::Plan)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_state_retry_of_an_ended_script_that_sent_a_call_answers_unknown_outcome(
    #[case] kind: Retried,
) {
    let setup = Setup::mcp("code", "0s");
    let (child, client) = setup.serve_answering().await;
    let script = match kind {
        Retried::Plan => PLANNED_REFUND,
        Retried::Call | Retried::Sibling => {
            "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n"
        }
    };
    let mut asked = input_required(once(&client, execute(script)).await);
    let (message, state) = the_request(&asked);
    if matches!(kind, Retried::Call) && message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(execute(script), &state, approve())).await);
    }
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    assert_eq!(
        pending[0]["kind"] == "plan",
        matches!(kind, Retried::Plan),
        "{kind:?}: {pending:?}"
    );
    if matches!(kind, Retried::Call) {
        setup.suspended(&run).await;
    }
    // On a `serve` that did not ask, so the retry runs the stored run.
    stop_answering(child, client).await;
    let (child, client) = setup.serve_answering().await;
    let ended = complete(once(&client, retry(execute(script), &state, approve())).await);
    stop_answering(child, client).await;
    assert_ne!(ended.is_error, Some(true), "{kind:?}: {ended:?}");
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "{kind:?}: its end");
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    let before = chain(setup.path(), &run).await;
    let (child, client) = setup.serve_answering().await;
    let next = complete(once(&client, retry(execute(script), &state, approve())).await);
    stop_answering(child, client).await;
    // A finished run's kept answer is given to every later `resume_run`,
    // and to no `requestState` retry (item 1 of the review of #291's merge
    // of #417), so the second asker resumes.
    let (child, client) = setup.serve().await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let next = serde_json::to_value(next).expect("json");
    let after = chain(setup.path(), &run).await;
    assert_eq!(after, before, "{kind:?}: the chain changed: {next}");
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund");
    ended_after_sending(&next, &run, "svc.refund", &format!("{kind:?}"));
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{kind:?}: the second asker's answer"
    );
}

/// The guard of the same ruling: a run that ended and let nothing out
/// answers `unknown_run`, as before, and its row is removed. The policy
/// denies the refund by the time the approved run resumes, so the run ends
/// with that denial, an end the journal cannot give again. Nothing was
/// sent, so making it again is safe.
#[rstest::rstest]
#[case::script(true)]
#[case::call(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_an_ended_run_that_let_nothing_out_answers_unknown_run(#[case] script: bool) {
    let what = if script { "script" } else { "call" };
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let answer = if script {
        let code = "for _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n";
        setup.past_plans(&client, "c1", code).await
    } else {
        refund(&client, Some("c1"), "o-1").await
    };
    let (run, id) = waiting(&answer);
    stop(child, client).await;
    setup.approve(&id).await;
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    let denies = text.replacen("verdict = \"ask\"", "verdict = \"deny\"", 1);
    assert_ne!(denies, text, "no rule asks");
    std::fs::write(&config, denies).expect("write the config");
    let (child, client) = setup.serve().await;
    let ended = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(ended["isError"], json!(true), "{what}: {ended}");
    let before = chain(setup.path(), &run).await;
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "{what}: its end");
    assert!(
        !before.iter().any(|(kind, data)| {
            *kind == callgate_journal::EntryKind::Decision && data["verdict"] == "allow"
        }),
        "{what}: a call was let out: {before:?}"
    );
    claimed_by_a_stopped_claimer(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(chain(setup.path(), &run).await, before, "{what}: {next}");
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
    assert_eq!(code_of(&next), "unknown_run", "{what}: {next}");
    assert_eq!(
        stored_row(setup.path(), &run).await,
        None,
        "{what}: its row"
    );
}

// --- #435: what a claimer that lost its claim can still write ------------------------------------

/// Run `run_id`'s row in `suspended`: whether it keeps an answer, whether
/// it is taken, and its claimer. `None` once the row is gone.
async fn row_kept_taken_claimer(dir: &Path, run_id: &str) -> Option<(bool, bool, Option<String>)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row: Option<(bool, bool, Option<String>)> = sqlx::query_as(
        "SELECT answer IS NOT NULL, taken != 0, claimer FROM suspended WHERE run_id = ?1",
    )
    .bind(run_id)
    .fetch_optional(&pool)
    .await
    .expect("read the row");
    pool.close().await;
    row
}

/// Run `run_id`'s journal entries, checked to verify as one chain.
async fn verified_chain(dir: &Path, run_id: &str) -> Vec<callgate_journal::Entry> {
    let entries: Vec<callgate_journal::Entry> = journal_entries(dir)
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run_id)
        .collect();
    callgate_journal::verify_chain(&entries)
        .unwrap_or_else(|error| panic!("run {run_id}'s chain does not verify: {error:?}"));
    entries
}

/// A script stored at its plan whose run, once the plan is approved, asks
/// again: the refund in the loop is not one of the plan's sites, so it asks
/// when it runs, and its run is stored again with that request.
const PLANNED_THEN_ASKS: &str = "svc.ping()\nsvc.refund(order='o-1')\nfor _ in range(1):\n    svc.refund(order='o-2')\nprint('done')\n";

/// #435 part 1, criterion 1, a script's run: a claimer whose claim was
/// taken, and whose run another claimer ended, stores nothing.
///
/// A script waits at its plan, stored; the plan is approved. Claimer A (a
/// second `serve`) claims the run and holds at `plan_grants_made`, before
/// its script runs. The run's chain is then broken, and the test clock
/// passes A's whole lease. Claimer B (a third `serve`) claims the run,
/// reads the broken chain, ends it `journal_error` and keeps that answer on
/// the row. A goes on: its script runs and its loop's refund asks, so A
/// stores the run again with that request. Before the fix that store is an
/// unconditional upsert: the row is untaken again, with no answer, and
/// waits on A's request.
///
/// Required: A's store stores nothing. The row keeps B's answer, stays
/// taken by B and cannot be claimed, and a later `resume_run` (a fourth
/// `serve`) gets the kept end, `journal_error`. One end is journaled.
///
/// `stalled` (the architect's ruling 8071687321, point 1): A's `serve`
/// reads a clock that stands still at 0 s, a fair model of a process
/// stalled between its last check of its lease (`send_window`) and the
/// store's write, such as a journal flush up to `write_timeout` or a
/// stopped process. The store's write does not read the storer's clock,
/// so A stores the run again; red before the fix. `own_clock` is the
/// guard: A reads the clock B reads, `send_window` stops A before any
/// store, and it passes before the fix and must keep passing.
///
/// A one-call run is not stored again by a claimer: its call, decided again,
/// reads the request it stored, and a run with an open request is not
/// claimed (see `app_002_c_v_...`). So criterion 1's one-call case has no
/// store to place; part 3's test covers a one-call claimer's end.
#[rstest::rstest]
#[case::stalled(true)]
#[case::own_clock(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_that_lost_its_claim_stores_nothing_over_the_end(#[case] stalled: bool) {
    let what = if stalled {
        "A's clock stands still"
    } else {
        "one clock"
    };
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let clock_a = setup.path().join("clock-a");
    set_clock(&clock_a, 0);
    let a_clock_env = if stalled {
        (
            "CALLGATE_TEST_CLOCK",
            clock_a.to_str().expect("a UTF-8 path"),
        )
    } else {
        clock_env
    };
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let stored = call_within(
        PAST_THE_SHORT_WAIT,
        &client,
        Some("c1"),
        "execute_code",
        json!({"code": PLANNED_THEN_ASKS}),
    )
    .await;
    stop(child, client).await;
    let (run, plan) = waiting(&stored);
    let pending = setup.pending().await;
    assert_eq!(request(&pending, &plan)["kind"], "plan", "{pending:?}");
    setup.approve_at(&plan, &clock).await;

    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:plan_grants_made:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[a_clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (a_answer, b_answer) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "plan_grants_made").await;
        break_chain(setup.path(), &run).await;
        // Past A's whole lease: a script's 60 s to start, its wall time and
        // the 30 s grace.
        set_clock(&clock, 600);
        let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
        let b = resume_run(&b_client, Some("c1"), &run).await;
        stop(b_child, b_client).await;
        std::fs::write(holds.join("plan_grants_made-release"), b"").expect("release");
        (a.await, b)
    };
    stop(a_child, a_client).await;
    let row = row_kept_taken_claimer(setup.path(), &run).await;

    let (c_child, c_client) = setup.serve_with(&[clock_env]).await;
    let later = resume_run(&c_client, Some("c1"), &run).await;
    stop(c_child, c_client).await;

    assert_eq!(code_of(&b_answer), "journal_error", "{what}: B: {b_answer}");
    assert_ne!(
        code_of(&a_answer),
        "approval_pending",
        "{what}: A stored the run again after B ended it: {a_answer}"
    );
    let (kept, taken, claimer) =
        row.unwrap_or_else(|| panic!("{what}: the row is gone; A: {a_answer}"));
    assert!(
        kept && taken,
        "{what}: A's store wrote over B's end: kept {kept}, taken {taken}, \
         claimer {claimer:?}; A: {a_answer}"
    );
    assert_eq!(
        code_of(&later),
        "journal_error",
        "{what}: a later resume_run did not get the kept end: {later}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
}

/// A script whose asking refund runs first, then a call that needs no
/// approval: the call after the wait. The refund sits in a loop of one, so
/// the plan the preview asks for first does not cover it and it asks when
/// it runs; an error at the refund does not stop the script.
const ASKS_THEN_SENDS: &str = "for _ in range(1):\n    try:\n        svc.refund(order='o-1')\n    \
    except Exception as error:\n        print('refund', len(str(error)))\n\
    svc.send(to='after')\nprint('done')\n";

/// #435 part 2, criterion 4: a live run whose wait ends `Unavailable`
/// while its row is stored either claims the row before it goes on, or
/// does not go on.
///
/// The live run (A, a 30 s short wait) has its plan approved and runs; its
/// refund asks, stores the run with the refund's request and waits for it.
/// The store can then read no request, so A's wait ends `Unavailable`.
/// A is held at its next call (`script_call`, the `send`), if it goes on.
/// The request is put back and approved, and a second `serve` sends
/// `resume_run`. Then A goes on.
///
/// Required: exactly one of the two runs the rest of the script. The
/// downstream server receives `send` once and the refund at most once, and
/// the journal has one `run_finished`. Before the fix A's arm does not
/// claim, so the resume claims the row and replays the run while A runs it
/// too.
///
/// The approval and B come past A's `live_until_ms` on the test clock
/// (600 s): a stall longer than the run's wall time, the short wait and the
/// grace (the architect's ruling 8071687321, point 2). On one clock F2
/// (`may_run`, `script.rs`) stops B: traced at `ca6859b9`, A's wait ends
/// `Unavailable` and A goes on (the refund `approval_unavailable`, then
/// `send ok`), and B's `resume_run` answers `run_resuming` ("still running
/// in a callgate process"), because B's now is before the row's
/// `live_until_ms`. So F2 narrows the window and does not close it: past
/// `live_until_ms`, before the fix, `send` reaches the server twice and A
/// and B each answer the whole output.
///
/// The stage `script_call` holds every batch of a script's calls: the
/// refund's is let by until its request is pending, then the hold is armed
/// again for the `send`'s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_live_run_whose_wait_ends_unavailable_runs_its_rest_once() {
    let setup = Setup::new("code", "30s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call:{}", holds.display());
    let (held, release) = (
        holds.join("script_call-held"),
        holds.join("script_call-release"),
    );
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (a_answer, resumed, run, went_on) = {
        let a = call_within(
            LIMIT,
            &a_client,
            Some("c1"),
            "execute_code",
            json!({"code": ASKS_THEN_SENDS}),
        );
        tokio::pin!(a);
        // The plan is approved; A runs to its refund's call.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut approved = std::collections::BTreeSet::new();
        while !held.exists() {
            tokio::select! {
                answer = a.as_mut() => panic!("A answered before its refund: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
            for request in setup.pending().await {
                if request["kind"] == "plan"
                    && let Some(id) = request["id"].as_str()
                    && approved.insert(id.to_owned())
                {
                    setup.approve_at(id, &clock).await;
                }
            }
            assert!(Instant::now() < deadline, "A never reached its refund");
        }
        // The refund's call goes by, until its request is pending and its
        // run stored; A then waits for it, so no call reaches the hold
        // until the hold is armed again.
        std::fs::remove_file(&held).expect("re-arm");
        std::fs::write(&release, b"").expect("release the refund");
        let request = loop {
            tokio::select! {
                answer = a.as_mut() => panic!("A answered before its request was pending: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            if let Some(request) = setup
                .pending()
                .await
                .into_iter()
                .find(|request| request["kind"] != "plan")
            {
                break request;
            }
            assert!(
                Instant::now() < deadline,
                "the refund's request was never pending"
            );
        };
        std::fs::remove_file(&release).expect("arm the hold for the next call");
        let id = request["id"].as_str().expect("id").to_owned();
        let run = request["run_id"].as_str().expect("run_id").to_owned();
        assert!(
            row_kept_taken_claimer(setup.path(), &run).await.is_some(),
            "A waits with no stored row"
        );
        // A's wait reads the request and cannot: `Unavailable`.
        requests_unreadable(setup.path()).await;
        // A goes on to its `send` and is held there, or answers: it does
        // not go on.
        let mut a_answer = None;
        while !held.exists() {
            tokio::select! {
                answer = a.as_mut() => { a_answer = Some(answer); break; }
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(Instant::now() < deadline, "A neither went on nor answered");
        }
        let went_on = a_answer.is_none();
        // The request is readable again, and approved.
        requests_readable(setup.path()).await;
        // Past A's `live_until_ms`: a stall longer than the run's wall time,
        // the short wait and the grace.
        set_clock(&clock, 600);
        setup.approve_at(&id, &clock).await;
        // A second `serve` resumes the run while A is held; A goes on once
        // the resume answered, or after 10 s if the resume waits for A.
        let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
        let resumed = {
            let b = resume_run(&b_client, Some("c1"), &run);
            tokio::pin!(b);
            let answered = tokio::time::timeout(Duration::from_secs(10), b.as_mut()).await;
            std::fs::write(&release, b"").expect("release A");
            match answered {
                Ok(answer) => answer,
                Err(_) => b.await,
            }
        };
        stop(b_child, b_client).await;
        let a_answer = match a_answer {
            Some(answer) => answer,
            None => a.await,
        };
        (a_answer, resumed, run, went_on)
    };
    stop(a_child, a_client).await;
    let ends = ends(setup.path(), &run).await;
    assert_eq!(
        setup.called("send"),
        1,
        "the rest of the script ran {} times; A went on: {went_on}\nA: {a_answer}\nresume: {resumed}",
        setup.called("send")
    );
    assert!(
        setup.called("refund") <= 1,
        "the refund was sent twice; A went on: {went_on}\nA: {a_answer}\nresume: {resumed}"
    );
    assert_eq!(
        ends.len(),
        1,
        "{ends:?}\nA went on: {went_on}\nA: {a_answer}\nresume: {resumed}"
    );
}

/// #435 part 3 (the architect's comment 8050704202): a claimer that lost
/// its claim cannot end the run.
///
/// A run stored at its refund's ask, approved. Claimer A (a second `serve`)
/// resumes it, sends the refund, reaches its end and holds at `claim_held`:
/// its check that the claim still holds said yes, and its end is not yet
/// written. The test clock passes A's whole lease and grace. Claimer B (a
/// third `serve`) claims the run, replays it from the chain and ends it,
/// its answer kept on the row. A goes on and writes its end: before the
/// fix, a second `run_finished`.
///
/// Required: A writes nothing. One `run_finished`, B's; B's answer on the
/// row; the chain verifies; the refund sent once.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_that_lost_its_claim_cannot_end_the_run(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:claim_held:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let (a_answer, b_answer) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "claim_held").await;
        // Past A's whole lease and grace: a script's 60 s to start, its
        // wall time and the 30 s grace; a call's 60 s to send, the
        // server's 60 s and the grace.
        set_clock(&clock, 600);
        let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
        let b = resume_run(&b_client, Some("c1"), &run).await;
        stop(b_child, b_client).await;
        std::fs::write(holds.join("claim_held-release"), b"").expect("release");
        (a.await, b)
    };
    stop(a_child, a_client).await;
    let ends = ends(setup.path(), &run).await;
    let row = row_kept_taken_claimer(setup.path(), &run).await;
    // B replays the run from the chain and ends it: a script completes; a
    // one-call run whose call A sent answers `unknown_outcome` (the ruling
    // on question 2 of #466).
    match kind {
        Stored::Call => assert_eq!(
            code_of(&b_answer),
            "unknown_outcome",
            "{kind:?}: B: {b_answer}"
        ),
        _ => assert_ne!(b_answer["isError"], json!(true), "{kind:?}: B: {b_answer}"),
    }
    assert_eq!(
        ends.len(),
        1,
        "{kind:?}: a claimer that lost its claim ended the run: {ends:?}\nA: {a_answer}\nB: {b_answer}"
    );
    let (kept, _, _) = row.unwrap_or_else(|| panic!("{kind:?}: the row is gone"));
    assert!(kept, "{kind:?}: B's answer is not on the row");
    verified_chain(setup.path(), &run).await;
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund");
}

/// The architect's ask on the merge `11bac11f` (8110415733 on #517): the
/// end of a script its worker refused before running it (too deep, #495;
/// past a pre-scan bound, #518) gives the run back to `lost_claim` when
/// its end was not stored under its claim, by #519's rule. The site is new
/// with #517, so #519's tests do not reach it.
///
/// A run stored at its plan, approved. Claimer A (a second `serve`)
/// resumes it with a worker that refuses the script at once (too deep, or
/// past a pre-scan bound), reaches the refusal's end and holds at
/// `claim_held`: its check that the claim still holds said yes, and its
/// end is not yet written. The test clock passes A's whole lease and
/// grace. Claimer B (a third `serve`, the real worker) claims the run and
/// runs its script; at that clock the plan's binding of the refund has
/// expired, so the refund asks again and B stores the run, waiting. A
/// goes on.
///
/// Required: A answers as for a run another process holds
/// (`run_resuming`), never its refusal ("was not run"); no `run_finished`,
/// A's or anyone's; the row is B's, waiting, with no answer kept; the chain
/// verifies; nothing refunded.
///
/// Only a run stored at its plan reaches this end on a resume. A run
/// stored at a call's ask runs its script again from the start, so a
/// refusal ends it before the call that asked: that is the early end's
/// answer (`replay_diverged`), which has its own `lost_claim` return.
#[rstest::rstest]
#[case::too_deep(
    Stored::Plan,
    json!({"type": "failed", "kind": "too_deep", "message": "22001", "line": null,
           "partial_output": "", "limit": null})
)]
#[case::past_bound(
    Stored::Plan,
    json!({"type": "failed", "kind": "past_bound", "message": "nesting 201", "line": null,
           "partial_output": "", "limit": null})
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_lost_claimer_whose_worker_refused_the_script_ends_nothing(
    #[case] kind: Stored,
    #[case] refusal: Value,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    // The worker's run ends with its refusal: nothing after it, so the
    // run's chain holds no message after its end for B's replay to meet.
    let refusing = callgate_testkit::fake_worker::install_scripted(
        setup.path(),
        &[refusal, json!({"end": true})],
    );
    let refusing = refusing.to_str().expect("a UTF-8 path").to_owned();
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:claim_held:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[
            clock_env,
            ("CALLGATE_TEST_STORE", &hook),
            ("CALLGATE_WORKER", &refusing),
        ])
        .await;
    let (a_answer, b_answer) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "claim_held").await;
        // Past A's whole lease and grace, as in the test above.
        set_clock(&clock, 600);
        let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
        let b = resume_run(&b_client, Some("c1"), &run).await;
        stop(b_child, b_client).await;
        std::fs::write(holds.join("claim_held-release"), b"").expect("release");
        (a.await, b)
    };
    stop(a_child, a_client).await;
    let ends = ends(setup.path(), &run).await;
    let row = row_kept_taken_claimer(setup.path(), &run).await;
    assert_eq!(
        code_of(&b_answer),
        "approval_pending",
        "{kind:?}: B: {b_answer}"
    );
    assert!(
        !a_answer.to_string().contains("was not run"),
        "{kind:?}: A answered its refusal, though its claim was lost: {a_answer}\nB: {b_answer}"
    );
    assert_eq!(
        code_of(&a_answer),
        "run_resuming",
        "{kind:?}: A does not answer as for a run another process holds\nA: {a_answer}\nB: \
         {b_answer}"
    );
    assert_eq!(
        ends.len(),
        0,
        "{kind:?}: a claimer that lost its claim ended the run: {ends:?}\nA: {a_answer}\nB: {b_answer}"
    );
    let (kept, taken, claimer) = row.unwrap_or_else(|| panic!("{kind:?}: the row is gone"));
    assert!(!kept, "{kind:?}: an answer is kept on the row B stored");
    // B stored the run and let it go: a claimer that lost its claim marks
    // nothing on a row it no longer holds.
    assert!(!taken, "{kind:?}: the row B stored is taken");
    assert_eq!(claimer, None, "{kind:?}: the row B stored has a claimer");
    verified_chain(setup.path(), &run).await;
    assert_eq!(setup.called("refund"), 0, "{kind:?}: the refund");
}

/// #435 part 4 (the architect's comment 8060881511, builder 1's read
/// 8066592028 and the ruling 8071687321): a plan's `requestState` retry on
/// a run that ended.
///
/// A 2026-07-28 client runs a script that asks for its plan. With a 30 s
/// short wait the client is handed the plan's request (`input_required`)
/// while the run waits for it live. The store can then read no request,
/// so the wait ends `Unavailable`: the run ends, its `run_finished`
/// journaled, and its request stays pending. The store reads again. A second
/// `serve`, the first stopped so no answer is kept for the call, gets the
/// client's `requestState` retry. Either a person answers the request
/// first, through the CLI (`later`, builder 1's path), or the retry's own
/// answer decides it. In the `identical_script` cases the client sends the
/// same script again instead, with no `requestState`, once a person
/// answered: a resubmission, which `Calls::join_planned` may join to the
/// ended run. Before the fix `Scripts::run_planned` and
/// `Calls::join_planned` do not look for the run's end: approved, the
/// script runs under the ended run's id; denied, a second `run_finished`
/// is written.
///
/// Required: the retry answers what the run's end says, with its code; the
/// script does not run (no call reaches the server); and after the run's
/// `run_finished` its chain holds no `run_started`, `call` or second
/// `run_finished`. A resubmission's answer is not asserted (a new run that
/// asks its plan again is as right as the end's answer); the rest is.
#[rstest::rstest]
#[case::approved_later(true, true, false)]
#[case::denied_later(false, true, false)]
#[case::approved_by_the_retry(true, false, false)]
#[case::denied_by_the_retry(false, false, false)]
#[case::approved_later_identical_script(true, true, true)]
#[case::denied_later_identical_script(false, true, true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_retry_on_a_run_that_ended_runs_nothing_and_ends_nothing(
    #[case] approved: bool,
    #[case] later: bool,
    #[case] identical: bool,
) {
    let what = &format!(
        "{}, {}{}",
        if approved { "approved" } else { "denied" },
        if later {
            "by a person later"
        } else {
            "by the retry"
        },
        if identical {
            ", the identical script sent again"
        } else {
            ""
        }
    );
    let setup = Setup::mcp("code", "30s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, execute(PLANNED)).await);
    let (message, state) = the_request(&asked);
    assert!(
        message.contains("Plan approval needed"),
        "{what}: the client is handed the plan's request: {message}"
    );
    let pending = setup.wait_pending(1).await;
    assert_eq!(pending[0]["kind"], "plan", "{what}: {pending:?}");
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    // The live wait reads the request and cannot: `Unavailable`.
    requests_unreadable(setup.path()).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(
            Instant::now() < deadline,
            "{what}: the plan's wait did not end on an unreadable request"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop_answering(child, client).await;
    requests_readable(setup.path()).await;
    let ended = ends(setup.path(), &run).await;
    assert_eq!(ended.len(), 1, "{what}: {ended:?}");
    assert_eq!(
        crate::durable_resume::request_state(setup.path(), &id).await,
        "pending",
        "{what}: the ended run's request is still open to an answer"
    );
    if later {
        if approved {
            setup.approve(&id).await;
        } else {
            setup.deny(&id).await;
        }
    }
    let response = if approved {
        approve()
    } else {
        json!({"action": "accept", "content": {"answer": "deny"}})
    };
    let (child, client) = setup.serve_answering().await;
    let (retried, code) = if identical {
        let answer = once(&client, execute(PLANNED)).await;
        (format!("{answer:?}"), None)
    } else {
        let answer = complete(once(&client, retry(execute(PLANNED), &state, response)).await);
        let answer = serde_json::to_value(answer).expect("json");
        let code = code_of(&answer).to_owned();
        (answer.to_string(), Some(code))
    };
    stop_answering(child, client).await;
    let after: Vec<callgate_journal::EntryKind> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.run_id == run)
        .map(|entry| entry.kind)
        .skip_while(|kind| *kind != callgate_journal::EntryKind::RunFinished)
        .skip(1)
        .filter(|kind| {
            matches!(
                kind,
                callgate_journal::EntryKind::RunStarted
                    | callgate_journal::EntryKind::Call
                    | callgate_journal::EntryKind::RunFinished
            )
        })
        .collect();
    assert_eq!(
        (setup.called("ping"), setup.called("refund")),
        (0, 0),
        "{what}: the ended run's script ran: {retried}"
    );
    assert!(
        after.is_empty(),
        "{what}: the ended run went on after its end: {after:?}; {retried}"
    );
    let Some(code) = code else {
        return;
    };
    assert_eq!(
        code,
        ended[0]["code"].as_str().expect("the end's code"),
        "{what}: the retry does not answer what the run's end says ({:?}): {retried}",
        ended[0]
    );
}

/// #435 part 4, its second entry (8074106057, ruled in 8074115887): a
/// plan's `requestState` retry on an ended run that has no row. The plan's
/// live wait ends `Unavailable`, so the run ends with no decision on its
/// request, and its row is removed, as `claimed_chain` removes the row of
/// an end the journal cannot give again. The same retry then comes twice, to
/// a second `serve`. Before the fix it reached `Scripts::run_planned`, which
/// did not look for the run's end: approved, the script ran under the ended
/// run's id; denied, a second `run_finished` was written.
///
/// Required: both retries get the same answer, the one the claimer that
/// found the end gives (`unknown_run`); nothing is sent, journaled, or
/// claimed.
#[rstest::rstest]
#[case::approved(true)]
#[case::denied(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_plans_retry_on_an_ended_run_with_no_row_runs_nothing_and_ends_nothing(
    #[case] approved: bool,
) {
    let setup = Setup::mcp("code", "30s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, execute(PLANNED)).await);
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    requests_unreadable(setup.path()).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(Instant::now() < deadline, "the plan's wait did not end");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop_answering(child, client).await;
    requests_readable(setup.path()).await;
    edit_store(
        setup.path(),
        "DELETE FROM suspended WHERE run_id = ?1",
        &[&run],
    )
    .await;
    let before = verified_chain(setup.path(), &run).await;

    let response = if approved {
        approve()
    } else {
        json!({"action": "accept", "content": {"answer": "deny"}})
    };
    let (child, client) = setup.serve_answering().await;
    let mut answers = Vec::new();
    for _ in 0..2 {
        let answer =
            complete(once(&client, retry(execute(PLANNED), &state, response.clone())).await);
        answers.push(serde_json::to_value(answer).expect("json"));
    }
    stop_answering(child, client).await;

    assert_eq!(
        (setup.called("ping"), setup.called("refund")),
        (0, 0),
        "the ended run's script ran: {answers:?}"
    );
    let after = verified_chain(setup.path(), &run).await;
    assert_eq!(
        after.len(),
        before.len(),
        "journaled after the run's end: {:?}",
        &after[before.len().min(after.len())..]
    );
    let codes: Vec<&str> = answers.iter().map(code_of).collect();
    assert_eq!(codes, ["unknown_run", "unknown_run"], "{answers:?}");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let claimed: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM approval_spends WHERE approval_id = ?1")
            .bind(&id)
            .fetch_one(&pool)
            .await
            .expect("the claims");
    pool.close().await;
    assert_eq!(claimed, 0, "the ended run's plan was claimed");
}

/// A script stored at its refund's ask whose run, resumed, then sends the
/// slow `svc.transfer` (5 s at the server).
const ASKS_THEN_TRANSFERS: &str =
    "svc.ping()\nfor _ in range(1):\n    svc.refund(order='o-1')\nsvc.transfer()\nprint('done')\n";

/// #435 criterion 8 (the architect's comment 8004073415): a script
/// claimer's send that outlived its claim journals no result.
///
/// A script is stored at its refund's ask and approved. Claimer A (a
/// second `serve`) resumes it: the refund goes, then `svc.transfer`, which
/// the server answers after 5 s. While the transfer is out, the test clock
/// passes A's whole lease and grace, and claimer B (a third `serve`)
/// claims the run, reads the transfer's call with no outcome and ends the
/// run `unknown_outcome`. The transfer's answer then reaches A. Before the
/// fix W's post-send check covers a one-call claimer only, so A journals
/// the transfer's `result` after B's `run_finished`, and the chain holds a
/// result after its end and two results for one sequence.
///
/// Required: one `run_finished`, the last of the run's entries; one
/// `result` for each sequence; the chain verifies; the transfer sent once.
/// No stage is added: the server's 5 s hold A between its send and its
/// result.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_script_claimers_send_that_outlived_its_claim_journals_no_result() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = waiting(&setup.past_plans(&client, "c1", ASKS_THEN_TRANSFERS).await);
    stop(child, client).await;
    setup.approve_at(&id, &clock).await;
    let (a_child, a_client) = setup.serve_with(&[clock_env]).await;
    let (a_answer, b_answer) = {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        let deadline = Instant::now() + Duration::from_secs(30);
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = a.as_mut() => panic!("A answered before its transfer was sent: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(Instant::now() < deadline, "A never sent its transfer");
        }
        // Past A's whole lease: a script's 60 s to start, its wall time and
        // the 30 s grace.
        set_clock(&clock, 600);
        let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
        let b = resume_run(&b_client, Some("c1"), &run).await;
        stop(b_child, b_client).await;
        assert_eq!(
            setup.called("transfer"),
            1,
            "B answered after the transfer's 5 s or sent it again: {b}"
        );
        (a.await, b)
    };
    stop(a_child, a_client).await;
    let entries = verified_chain(setup.path(), &run).await;
    let kinds: Vec<callgate_journal::EntryKind> = entries.iter().map(|entry| entry.kind).collect();
    let ends = kinds
        .iter()
        .filter(|kind| **kind == callgate_journal::EntryKind::RunFinished)
        .count();
    let mut results = std::collections::BTreeMap::new();
    for entry in &entries {
        if entry.kind == callgate_journal::EntryKind::Result {
            *results
                .entry(entry.data["sequence"].as_u64())
                .or_insert(0_usize) += 1;
        }
    }
    assert_eq!(code_of(&b_answer), "unknown_outcome", "B: {b_answer}");
    assert_eq!(
        (ends, kinds.last()),
        (1, Some(&callgate_journal::EntryKind::RunFinished)),
        "an entry after the run's end: {:?}\nA: {a_answer}\nB: {b_answer}",
        entries
            .iter()
            .skip_while(|entry| entry.kind != callgate_journal::EntryKind::RunFinished)
            .map(|entry| (entry.kind, &entry.data))
            .collect::<Vec<_>>()
    );
    assert!(
        results.values().all(|count| *count == 1),
        "two results for one sequence: {results:?}\nA: {a_answer}"
    );
    assert_eq!(setup.called("transfer"), 1, "the transfer");
}

/// #435 criterion 14 (8009127554), with the loop of point 6 (8030678753):
/// no end is written for a sequence that already has a result, and a run
/// that ended is not claimed again.
///
/// A run of this kind is stored at its refund's ask and approved. Claimer
/// A (a second `serve`) resumes it: the refund is sent, A is held at its
/// check before the run's end (`run_ending`), and once the refund's result
/// is in the chain A is killed (builder 1's note 2 on #435, 8078076463: the
/// result may still be queued when A is held). The clock then passes the
/// request's hour and A's lease. Claimer B, the start sweep of a third
/// `serve`, reads an approved request past its expiry as unused and goes
/// to `end_refused`. Before the fix that end queues a `results` row for the
/// refund's sequence, which A stored. The group is dropped, the row stays
/// claimed, and each sweep after claims it again and fails the same way,
/// with `run_resuming` between.
///
/// Required: B's sweep ends the run before anybody resumes it, and its end
/// is `unknown_outcome`: the run sent its refund and never gave its answer
/// (the architect's answer on #435, 8078117804, for the script's run; #478
/// for a one-call run). One `run_finished`, the last of the run's entries;
/// one result for the refund; the refund sent once; B's `resume_run`
/// answered with that end. Later, on a fourth `serve` past B's lease,
/// `resume_run` gets the same answer, nothing more is journaled, and the
/// row, if it is still there, keeps that answer or is claimed by nobody.
#[rstest::rstest]
#[case::call(Stored::Call)]
#[case::script(Stored::Script)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_run_whose_claimer_stopped_after_its_result_is_ended_once_and_let_go(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve_at(&id, &clock).await;

    // A: held before the run's end, once the refund's result is journaled,
    // and killed.
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (mut a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let refund_results = |entries: &[callgate_journal::Entry]| {
        entries
            .iter()
            .filter(|entry| {
                entry.kind == callgate_journal::EntryKind::Result
                    && entries.iter().any(|call| {
                        call.kind == callgate_journal::EntryKind::Call
                            && call.data["tool"] == "svc.refund"
                            && call.data["sequence"] == entry.data["sequence"]
                    })
            })
            .count()
    };
    {
        let a = resume_run(&a_client, Some("c1"), &run);
        tokio::pin!(a);
        until_held(&mut a, &holds, "run_ending").await;
        // Held, A may still have the refund's result queued: the kill comes
        // once it is in the chain.
        let deadline = Instant::now() + Duration::from_secs(20);
        while refund_results(&verified_chain(setup.path(), &run).await) == 0 {
            assert!(
                Instant::now() < deadline,
                "{kind:?}: A, held at run_ending, did not journal the refund's result"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    a_child.start_kill().expect("kill serve");
    let _ = a_child.wait().await;
    drop(a_client);
    let before = verified_chain(setup.path(), &run).await;
    assert_eq!(
        refund_results(&before),
        1,
        "{kind:?}: A did not journal the refund's result: {before:#?}"
    );
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "{kind:?}: A ended the run before it was killed"
    );

    // B: past the request's hour and A's lease. Its start sweep ends the
    // run before anybody resumes it (builder 1's note 1): the resume comes
    // once the end is in the journal.
    set_clock(&clock, 4_000);
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(
            Instant::now() < deadline,
            "{kind:?}: B's sweep did not end the run; row (answer kept, taken, claimer): {:?}",
            row_kept_taken_claimer(setup.path(), &run).await
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let after = verified_chain(setup.path(), &run).await;
    let ended = ends(setup.path(), &run).await;

    // Later, past B's lease.
    set_clock(&clock, 8_000);
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let later = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    let last = verified_chain(setup.path(), &run).await;
    let row = row_kept_taken_claimer(setup.path(), &run).await;

    let kinds: Vec<callgate_journal::EntryKind> = after.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        (ended.len(), kinds.last()),
        (1, Some(&callgate_journal::EntryKind::RunFinished)),
        "{kind:?}: not one end, last: {kinds:?}\nfirst: {first}"
    );
    assert_eq!(
        refund_results(&after),
        1,
        "{kind:?}: a second result for the refund"
    );
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund");
    assert_eq!(
        ended[0]["code"],
        json!("unknown_outcome"),
        "{kind:?}: the run sent its refund and never gave its answer: {ended:?}"
    );
    assert_ne!(
        code_of(&first),
        "run_resuming",
        "{kind:?}: the run ended ({ended:?}) and its resume answers run_resuming; row (answer kept, taken, claimer) after the later resume: {row:?}\nlater: {later}"
    );
    assert_eq!(
        code_of(&first),
        ended[0]["code"].as_str().unwrap_or_default(),
        "{kind:?}: B's answer is not the end the journal holds: {first}\n{ended:?}"
    );
    assert_eq!(
        code_of(&later),
        code_of(&first),
        "{kind:?}: the later resume: {later}"
    );
    assert_eq!(
        last.len(),
        after.len(),
        "{kind:?}: journaled after the end: {:?}",
        &last[after.len().min(last.len())..]
    );
    // A row that keeps an answer is an ended run and never claimed again,
    // taken or not (data.md, "Suspension"): only one with none is stuck.
    assert!(
        row.as_ref().is_none_or(|(kept, taken, _)| *kept || !taken),
        "{kind:?}: the row is still claimed: {row:?}"
    );
}

/// Run `run_id`'s row's `live_until_ms`; `None` once the row is gone.
async fn live_until(dir: &Path, run_id: &str) -> Option<i64> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row: Option<(i64,)> =
        sqlx::query_as("SELECT live_until_ms FROM suspended WHERE run_id = ?1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("read the row");
    pool.close().await;
    row.map(|(at,)| at)
}

/// The id of a pending request of kind `call` not in `seen`, waited for.
async fn next_call_request(setup: &Setup, seen: &[&str]) -> String {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(id) = setup.pending().await.iter().find_map(|request| {
            let id = request["id"].as_str()?;
            (request["kind"] == "call" && !seen.contains(&id)).then(|| id.to_owned())
        }) {
            return id;
        }
        assert!(Instant::now() < deadline, "no new request after {seen:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A script that asks three times, a refund each.
const THREE_ASKS: &str =
    "svc.ping()\nfor order in ['o-1', 'o-2', 'o-3']:\n    svc.refund(order=order)\nprint('done')\n";

/// #435 criterion 12 (8004073415): `not_running` clears only the row its
/// own store wrote.
///
/// A script that asks three times is stored at its first ask and approved.
/// Claimer A (a `serve` with a 0 s short wait) resumes it, stores it again
/// at its second ask, and is held in its conclude (`stopped_stored`), before
/// it marks the run as run by no process. The second ask is approved and
/// the clock passes A's stored-again row's `live_until_ms`. Claimer B (a
/// `serve` with a 60 s short wait) claims the row, stores the run again at
/// its third ask and waits, live. A is released. Before the fix A's
/// `not_running` is by run id and unconditional, so it sets B's row's
/// `live_until_ms` to 0 while B's run runs, and a sweep may end it.
///
/// Required: B's row keeps its `live_until_ms`. With the third ask
/// approved, B's run then finishes: one `run_finished`, the last entry, and
/// each refund sent once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_stale_claimer_leaves_a_newer_claimers_row_live() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, first) = waiting(&setup.past_plans(&client, "c1", THREE_ASKS).await);
    stop(child, client).await;
    setup.approve_at(&first, &clock).await;

    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:stopped_stored:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let a = resume_run(&a_client, Some("c1"), &run);
    let mut a = Box::pin(a);
    until_held(&mut a.as_mut(), &holds, "stopped_stored").await;
    let second = next_call_request(&setup, &[&first]).await;
    let stored_by_a = live_until(setup.path(), &run).await;
    setup.approve_at(&second, &clock).await;
    // Past A's stored-again row: its wall time and the 30 s grace.
    set_clock(&clock, 600);

    // B, with a short wait that keeps its run live at the third ask.
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("the config");
    assert!(text.contains("short_wait = \"0s\""), "{text}");
    std::fs::write(
        &config,
        text.replace("short_wait = \"0s\"", "short_wait = \"60s\""),
    )
    .expect("the config");
    let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
    let b = resume_run(&b_client, Some("c1"), &run);
    let mut b = Box::pin(b);
    let third = {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            tokio::select! {
                answer = b.as_mut() => panic!("B answered before its third ask: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
            let pending = setup.pending().await;
            if let Some(id) = pending.iter().find_map(|request| {
                let id = request["id"].as_str()?;
                (request["kind"] == "call" && id != first && id != second).then(|| id.to_owned())
            }) && live_until(setup.path(), &run).await != stored_by_a
            {
                break id;
            }
            assert!(
                Instant::now() < deadline,
                "B never stored the run at its third ask"
            );
        }
    };
    let stored_by_b = live_until(setup.path(), &run).await;

    std::fs::write(holds.join("stopped_stored-release"), b"").expect("release");
    let stale = a.await;
    stop(a_child, a_client).await;
    let after_a = live_until(setup.path(), &run).await;
    setup.approve_at(&third, &clock).await;
    let done = b.await;
    stop(b_child, b_client).await;

    assert_eq!(
        after_a, stored_by_b,
        "A's not_running changed B's row (A stored {stored_by_a:?}): A answered {stale}"
    );
    let entries = verified_chain(setup.path(), &run).await;
    let kinds: Vec<callgate_journal::EntryKind> = entries.iter().map(|entry| entry.kind).collect();
    assert_eq!(
        (ends(setup.path(), &run).await.len(), kinds.last()),
        (1, Some(&callgate_journal::EntryKind::RunFinished)),
        "{kinds:?}\nB: {done}"
    );
    assert!(done.to_string().contains("done"), "B: {done}");
    assert_eq!(setup.called("refund"), 3, "the refunds");
}

/// Run `run_id`'s `call` records for `tool`, from `entries`.
fn calls_to(entries: &[callgate_journal::Entry], tool: &str) -> usize {
    entries
        .iter()
        .filter(|entry| {
            entry.kind == callgate_journal::EntryKind::Call && entry.data["tool"] == tool
        })
        .count()
}

/// #435 criterion 10 (8004073415), and the rule under it: a claimer writes
/// for a run only while the store says the run is still its claim.
///
/// [`SCRIPT`] is stored at its refund's ask and approved; its first run
/// journaled the refund's `call` record and its ask. Claimer A (a second
/// `serve`) resumes it and is held at its first batch of calls
/// (`script_call`), before anything of the resume is journaled. The clock
/// passes the request's hour and A's lease, and claimer B, the start sweep
/// of a third `serve`, ends the run on the approval not used in time, with
/// the refund never sent. A is released. Its claim in its own process is
/// still the newest there, and `begin` checks only that one, so before the
/// fix A goes on replaying the run and journals its replays after B's end.
///
/// Required: one end, the refund never sent, nothing journaled after B's
/// end, and the refund's one `call` record the first run's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_stale_script_claimer_journals_nothing_after_the_runs_end() {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = Stored::Script.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve_at(&id, &clock).await;

    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:script_call:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let mut a = Box::pin(resume_run(&a_client, Some("c1"), &run));
    until_held(&mut a.as_mut(), &holds, "script_call").await;
    // Past the request's hour and A's lease: B's start sweep ends the run.
    set_clock(&clock, 4_000);
    let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
    stop(b_child, b_client).await;
    let ended = ends(setup.path(), &run).await;
    let at_the_end = verified_chain(setup.path(), &run).await.len();

    std::fs::write(holds.join("script_call-release"), b"").expect("release");
    let stale = a.await;
    stop(a_child, a_client).await;
    let entries = verified_chain(setup.path(), &run).await;
    let after: Vec<(callgate_journal::EntryKind, &Value)> = entries
        [at_the_end.min(entries.len())..]
        .iter()
        .map(|entry| (entry.kind, &entry.data))
        .collect();

    assert_eq!(ended.len(), 1, "B's sweep did not end the run: {ended:?}");
    assert_eq!(
        calls_to(&entries, "svc.refund"),
        1,
        "A journaled a second `call` record for the refund after B's end: {after:?}\nA: {stale}"
    );
    assert_eq!(setup.called("refund"), 0, "the refund was sent");
    assert!(
        after.is_empty(),
        "A journaled after B's end: {after:?}\nA: {stale}"
    );
}

/// [`ASKS_THEN_TRANSFERS`] under a wall time shorter than the transfer's
/// 5 s at the server.
const WALL_TIME_3S: &str = "[execute.limits]\nwall_ms = 3000\n";

/// #435 criterion 9 (8004073415): `Scripts::conclude` asks `ending()` before
/// it journals anything.
///
/// [`ASKS_THEN_TRANSFERS`] is stored at its refund's ask, under a 3 s wall
/// time, and approved. Claimer A (a second `serve`) resumes it: the refund
/// is sent, then `svc.transfer`, which the server answers after 5 s, so the
/// wall time ends the run with the transfer out. (A wait for an ask pauses
/// the wall time; a call does not.) A is held as it concludes
/// (`conclude`), before it journals the transfer's `abandoned` result. The
/// clock passes A's lease, and claimer B (a third `serve`) claims the run,
/// finds the transfer sent with no result and ends the run
/// `unknown_outcome`. A is released. Before the fix A's conclude journals
/// the transfer's `abandoned` result, and its own end, after B's end.
///
/// Required: one `run_finished`, the last entry; nothing journaled after
/// B's end; one result for each sequence; each call sent once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_stale_claimers_conclude_journals_nothing() {
    let setup = Setup::with("code", "0s", WALL_TIME_3S);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = waiting(&setup.past_plans(&client, "c1", ASKS_THEN_TRANSFERS).await);
    stop(child, client).await;
    setup.approve_at(&id, &clock).await;

    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:conclude:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let mut a = Box::pin(resume_run(&a_client, Some("c1"), &run));
    until_held(&mut a.as_mut(), &holds, "conclude").await;
    assert_eq!(
        setup.called("transfer"),
        1,
        "A's wall time ended the run before its transfer"
    );
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "A ended the run before its conclude"
    );
    // Past A's lease: a script's 60 s to start, its 3 s and the 30 s grace.
    set_clock(&clock, 600);
    let (b_child, b_client) = setup.serve_with(&[clock_env]).await;
    let ended = resume_run(&b_client, Some("c1"), &run).await;
    stop(b_child, b_client).await;
    let at_the_end = verified_chain(setup.path(), &run).await.len();

    std::fs::write(holds.join("conclude-release"), b"").expect("release");
    let stale = a.await;
    stop(a_child, a_client).await;
    let entries = verified_chain(setup.path(), &run).await;
    let kinds: Vec<callgate_journal::EntryKind> = entries.iter().map(|entry| entry.kind).collect();
    let mut results = std::collections::BTreeMap::new();
    for entry in &entries {
        if entry.kind == callgate_journal::EntryKind::Result {
            *results
                .entry(entry.data["sequence"].as_u64())
                .or_insert(0_usize) += 1;
        }
    }

    let after: Vec<(callgate_journal::EntryKind, &Value)> = entries
        [at_the_end.min(entries.len())..]
        .iter()
        .map(|entry| (entry.kind, &entry.data))
        .collect();
    assert!(
        after.is_empty(),
        "A journaled after B's end: {after:?}\nA: {stale}"
    );
    assert_eq!(code_of(&ended), "unknown_outcome", "B: {ended}");
    assert_eq!(
        (ends(setup.path(), &run).await.len(), kinds.last()),
        (1, Some(&callgate_journal::EntryKind::RunFinished)),
        "{kinds:?}\nA: {stale}\nB: {ended}"
    );
    assert_eq!(
        entries.len(),
        at_the_end,
        "A journaled after B's end: {:#?}",
        &entries[at_the_end.min(entries.len())..]
    );
    assert!(
        results.values().all(|count| *count == 1),
        "two results for one sequence: {results:?}"
    );
    assert_eq!(
        (setup.called("refund"), setup.called("transfer")),
        (1, 1),
        "each call sent once"
    );
}

/// Which of #435 part 3's two places ends the run: `end_refused` for a
/// denied request, `end_claimed_missing` for a request with no row.
#[derive(Debug, Clone, Copy)]
enum Ending {
    Refused,
    Missing,
}

/// Every request row in the store, by id, as its data reads.
async fn request_rows(dir: &Path) -> Vec<(String, String)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let rows = sqlx::query_as("SELECT approval_id, data FROM approvals ORDER BY approval_id")
        .fetch_all(&pool)
        .await
        .expect("the requests");
    pool.close().await;
    rows
}

/// #435 part 3 (ruling (a), 8073866823): a claimer that ends a stored run
/// it does not run writes for it only while the store says the run is
/// still its claim, checked before its first write after the chain read.
///
/// [`TWO_REFUNDS`] is stored waiting on its two requests. Its second is
/// approved, or left pending. A `serve` runs with the stage
/// `ending_chain_read`; the clock passes the requests' hour (a sweep ends
/// a run only once no request of it is open or approved in time), and the
/// first request is denied (or its row removed). Claimer A, that `serve`'s
/// sweep, ends the run and is held right after it read the run's chain,
/// which has no end and no `approval` record yet. The clock passes A's lease,
/// and claimer B, the start sweep of another `serve`, ends the run
/// (`approval_denied`, or `request_missing`) and settles both requests:
/// it journals each decided request's `approval` record once, and expires
/// or closes a pending one. A is released. Before the fix it journals the
/// `approval` records again from its own read of the chain, and only then
/// finds the run is no longer its claim.
///
/// Required: one end; each request's `approval` record at most once;
/// nothing journaled after B's end; every request row as B left it; no
/// refund sent. With the second request pending and the first one's row
/// gone, B closes the second, and A, finding it closed, writes nothing
/// today: that case is the guard.
#[rstest::rstest]
#[case::refused_sibling_approved(Ending::Refused, true)]
#[case::refused_sibling_pending(Ending::Refused, false)]
#[case::missing_sibling_approved(Ending::Missing, true)]
#[case::missing_sibling_pending(Ending::Missing, false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_claimer_held_after_its_chain_read_writes_nothing_for_a_run_a_newer_claimer_ended(
    #[case] ending: Ending,
    #[case] approved: bool,
) {
    let what = format!(
        "{ending:?}, the other request {}",
        if approved { "approved" } else { "pending" }
    );
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let timed = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[timed]).await;
    let stored = call_within(
        PAST_THE_SHORT_WAIT,
        &client,
        Some("c1"),
        "execute_code",
        json!({"code": TWO_REFUNDS}),
    )
    .await;
    // Two requests: `waiting` reads one request's answer only.
    assert_eq!(code_of(&stored), "approval_pending", "{what}: {stored}");
    let run = stored["structuredContent"]["details"]["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();
    setup.wait_pending(2).await;
    setup.suspended(&run).await;
    stop(child, client).await;
    let (first, second) = requests_by_order(setup.path(), &run).await;
    if approved {
        setup.approve(&second).await;
    }

    let hook = format!("hold:ending_chain_read:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[timed, ("CALLGATE_TEST_STORE", hook.as_str())])
        .await;
    set_clock(&clock, 3_700);
    match ending {
        Ending::Refused => setup.deny(&first).await,
        Ending::Missing => remove_request(setup.path(), &first).await,
    }
    let held = holds.join("ending_chain_read-held");
    let deadline = Instant::now() + Duration::from_secs(60);
    while !held.exists() {
        assert!(
            Instant::now() < deadline,
            "{what}: A's sweep never reached ending_chain_read"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    set_clock(&clock, 8_000);
    let (child, client) = setup.serve_with(&[timed]).await;
    stop(child, client).await;
    let ended = ends(setup.path(), &run).await;
    let settled = chain(setup.path(), &run).await;
    let rows = request_rows(setup.path()).await;
    std::fs::write(holds.join("ending_chain_read-release"), b"").expect("release");
    stop(a_child, a_client).await;
    let after = chain(setup.path(), &run).await;

    assert_eq!(ended.len(), 1, "{what}: B's end: {ended:?}");
    match ending {
        Ending::Refused => assert_eq!(ended[0]["code"], "approval_denied", "{what}: {ended:?}"),
        Ending::Missing => assert_eq!(ended[0]["cause"], "request_missing", "{what}: {ended:?}"),
    }
    for id in [&first, &second] {
        let records: Vec<&Value> = after
            .iter()
            .filter(|(kind, data)| {
                *kind == callgate_journal::EntryKind::Approval && data["approval_id"] == id.as_str()
            })
            .map(|(_, data)| data)
            .collect();
        assert!(
            records.len() <= 1,
            "{what}: request {id}'s `approval` record journaled again: {records:#?}"
        );
    }
    let added = after.get(settled.len()..).unwrap_or_default();
    assert!(
        added.is_empty(),
        "{what}: A journaled after B's end: {added:#?}"
    );
    assert_eq!(after, settled, "{what}: the chain changed after B's end");
    assert_eq!(
        request_rows(setup.path()).await,
        rows,
        "{what}: A changed a request B settled"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: a refund was sent");
}

// --- #478: a stored run ended without running says a sent call is out ---------------------------

/// Starts `serve` with `env`, so its start sweep ends run `run`, and
/// returns the one end once it is stored.
async fn ended_by_the_start_sweep(setup: &Setup, env: &[(&str, &str)], run: &str) -> Value {
    let (child, client) = setup.serve_with(env).await;
    let mut ended = ended_within_a_minute(setup.path(), run).await;
    stop(child, client).await;
    assert_eq!(ended.len(), 1, "{ended:?}");
    ended.remove(0)
}

/// #478, criterion 1: a run's approved transfer is out when its `serve` is
/// killed, and the approval's expiry passes. The next start's sweep ends the
/// run `unknown_outcome`, once, not `approval_expired`: that would say the
/// approval was not used in time, and a caller that believes it may send
/// the transfer a second time. Every asker gets that answer, the client
/// that holds the request's old state too, and the server saw the transfer
/// once.
#[rstest::rstest]
#[case::call(false)]
#[case::script(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_run_whose_sent_call_has_no_result_at_its_approvals_expiry_ends_unknown_outcome(
    #[case] script: bool,
) {
    let what = if script { "script" } else { "call" };
    let setup = Setup::with("code", "0s", TRANSFERS_ASK);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let (child, client) = setup.serve_with(&env).await;
    let answer = if script {
        setup.past_plans(&client, "c1", TRANSFER_SCRIPT).await
    } else {
        call_tool(&client, Some("c1"), "svc.transfer", json!({"order": "o-1"})).await
    };
    let (run, id) = waiting(&answer);
    setup.approve(&id).await;
    resumed_then_killed_with_the_transfer_out(&setup, child, client, &run, what).await;
    set_clock(&clock, 2 * 3600);
    let ended = ended_by_the_start_sweep(&setup, &env, &run).await;
    let swept = chain(setup.path(), &run).await;
    let transfer = call_sequence(&swept, "svc.transfer");
    assert_eq!(ended["code"], "unknown_outcome", "{what}: {ended}");
    assert_eq!(ended["sequence"], json!(transfer), "{what}: {ended}");
    assert_eq!(results_of(&swept, transfer), ["unknown"], "{what}");

    let (child, client) = setup.serve_with(&env).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    for answer in [&first, &second] {
        assert_eq!(code_of(answer), "unknown_outcome", "{what}: {answer}");
        assert!(
            answer.to_string().contains("svc.transfer"),
            "{what}: the answer does not name the call: {answer}"
        );
    }
    assert_eq!(chain(setup.path(), &run).await, swept, "{what}: the chain");
    assert_eq!(setup.called("transfer"), 1, "{what}: sent again");
}

/// #478, criterion 1, the client's side: the client that holds the state
/// of the request it approved, whose transfer went out before `serve` was
/// killed, sends it again once the approval has expired and the run was
/// ended. It gets `unknown_outcome`, not how its request was decided.
#[rstest::rstest]
#[case::call(false)]
#[case::script(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_old_state_of_a_run_ended_with_a_call_out_answers_unknown_outcome(
    #[case] script: bool,
) {
    let what = if script { "script" } else { "call" };
    let setup = Setup::mcp("code", "0s");
    let config = setup.path().join("callgate.toml");
    let mut text = std::fs::read_to_string(&config).expect("config");
    text.push_str(TRANSFERS_ASK);
    std::fs::write(&config, text).expect("write the config");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let call = || {
        if script {
            execute(TRANSFER_SCRIPT)
        } else {
            CallToolRequestParams::new("call_tool").with_arguments(object(
                json!({"tool": "svc.transfer", "arguments": {"order": "o-1"}}),
            ))
        }
    };
    let (mut child, client) = setup.serve_answering_with(&env).await;
    let mut asked = input_required(once(&client, call()).await);
    let (message, state) = the_request(&asked);
    if message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(call(), &state, approve())).await);
    }
    let (_, state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    setup.suspended(&run).await;
    {
        let approved = once(&client, retry(call(), &state, approve()));
        tokio::pin!(approved);
        let deadline = Instant::now() + LIMIT;
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = approved.as_mut() => panic!("{what}: answered before its transfer was out: {answer:?}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the transfer was never sent"
            );
        }
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
    set_clock(&clock, 2 * 3600);
    let (child, client) = setup.serve_answering_with(&env).await;
    let ended = ended_within_a_minute(setup.path(), &run).await;
    let retried = complete(once(&client, retry(call(), &state, approve())).await);
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    assert_eq!(ended[0]["code"], "unknown_outcome", "{what}: {ended:?}");
    assert_eq!(code_of(&retried), "unknown_outcome", "{what}: {retried}");
    assert_eq!(setup.called("transfer"), 1, "{what}: sent again");
}

/// A transfer, allowed, and a refund that asks, in one gather, through
/// aliases so no plan is asked.
const TRANSFER_AND_REFUND: &str = "import asyncio\n\
     transfer = svc.transfer\n\
     refund = svc.refund\n\
     print(await asyncio.gather(transfer(order='o-1'), refund(order='o-2')))\n";

/// #478, criterion 2: of two gathered calls, one is out when `serve` is
/// killed and the other waits for a person. The other's denial, or its
/// expiry, ends the run `unknown_outcome` at the call that is out. The
/// decided request keeps its one `approval` record, and its denial is
/// counted once.
#[rstest::rstest]
#[case::denied(true)]
#[case::expired(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_refused_sibling_of_a_sent_call_ends_the_run_unknown_outcome(
    #[case] denied: bool,
) {
    let what = if denied { "denied" } else { "expired" };
    let setup = Setup::with("code", "0s", "");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let (mut child, client) = setup.serve_with(&env).await;
    let (run, id) = {
        let running = call_within(
            LIMIT,
            &client,
            Some("c1"),
            "execute_code",
            json!({"code": TRANSFER_AND_REFUND}),
        );
        tokio::pin!(running);
        let deadline = Instant::now() + LIMIT;
        while setup.called("transfer") == 0 {
            tokio::select! {
                answer = running.as_mut() => panic!("{what}: answered before its transfer was out: {answer}"),
                () = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            assert!(
                Instant::now() < deadline,
                "{what}: the transfer was never sent"
            );
        }
        let pending = setup.wait_pending(1).await;
        (
            pending[0]["run_id"].as_str().expect("run_id").to_owned(),
            pending[0]["id"].as_str().expect("id").to_owned(),
        )
    };
    let _ = child.start_kill();
    let _ = child.wait().await;
    drop(client);
    if denied {
        setup.deny(&id).await;
        set_clock(&clock, 2_000);
    } else {
        set_clock(&clock, 2 * 3600);
    }
    let ended = ended_by_the_start_sweep(&setup, &env, &run).await;
    let swept = chain(setup.path(), &run).await;
    let transfer = call_sequence(&swept, "svc.transfer");
    assert_eq!(ended["code"], "unknown_outcome", "{what}: {ended}");
    assert_eq!(ended["sequence"], json!(transfer), "{what}: {ended}");
    assert_eq!(results_of(&swept, transfer), ["unknown"], "{what}");
    let approvals = swept
        .iter()
        .filter(|(kind, _)| *kind == callgate_journal::EntryKind::Approval)
        .count();
    assert_eq!(
        approvals, 1,
        "{what}: the request's `approval` record: {swept:?}"
    );
    counted_within_a_minute(setup.path(), "c1", 1).await;

    let (child, client) = setup.serve_with(&env).await;
    let resumed = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "unknown_outcome", "{what}: {resumed}");
    assert_eq!(
        crate::support::denials_counted(setup.path(), "c1").await,
        Some(1),
        "{what}: counted once"
    );
    assert_eq!(setup.called("transfer"), 1, "{what}: sent again");
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
}

/// `resume_run` for `run`, as a 2026-07-28 client calls it.
fn resume_run_params(run: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("resume_run").with_arguments(object(json!({"run_id": run})))
}

/// #478, criterion 3 on the retry path (the tester's read 8075478666): a
/// refused end with no call out is unchanged for the client that holds the
/// request's old state. A run of this kind is stored waiting on its
/// refund's request. With `serve` down the request is denied, or its hour
/// passes. The next start's sweep ends the run with that refusal and keeps
/// it for the first asker. The client then retries with the old state:
///
/// - Denied: the retry is that first asker and takes the kept refusal,
///   `approval_denied` (ruling 2 on #291's merge of #417).
/// - Expired: past its expiry, the retry is told what the run's end says,
///   `approval_expired`, read from its chain (item 5 of the architect's
///   8083933200 on #519). It does not take the kept refusal, which stays
///   for the next asker.
///
/// The first `resume_run` after it gets the refusal, nothing more is
/// journaled, and the refund is never sent.
#[rstest::rstest]
#[case::call_denied(false, true)]
#[case::call_expired(false, false)]
#[case::script_denied(true, true)]
#[case::script_expired(true, false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_the_old_state_of_a_run_refused_with_no_call_out_is_answered_as_before(
    #[case] script: bool,
    #[case] denied: bool,
) {
    let what = format!(
        "{} {}",
        if script { "script" } else { "call" },
        if denied { "denied" } else { "expired" }
    );
    let refusal = if denied {
        "approval_denied"
    } else {
        "approval_expired"
    };
    let setup = Setup::mcp("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let env = [("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"))];
    let call = || {
        if script {
            execute(SCRIPT)
        } else {
            CallToolRequestParams::new("call_tool").with_arguments(object(
                json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
            ))
        }
    };
    let (child, client) = setup.serve_answering_with(&env).await;
    let mut asked = input_required(once(&client, call()).await);
    let (message, state) = the_request(&asked);
    if message.contains("Plan approval needed") {
        asked = input_required(once(&client, retry(call(), &state, approve())).await);
    }
    let (message, state) = the_request(&asked);
    assert!(message.contains("svc.refund"), "{what}: {message}");
    let pending = setup.wait_pending(1).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    setup.suspended(&run).await;
    stop_answering(child, client).await;
    if denied {
        setup.deny(&id).await;
        set_clock(&clock, 2_000);
    } else {
        set_clock(&clock, 2 * 3600);
    }

    let (child, client) = setup.serve_answering_with(&env).await;
    let ended = ended_within_a_minute(setup.path(), &run).await;
    let swept = chain(setup.path(), &run).await;
    let retried = complete(once(&client, retry(call(), &state, approve())).await);
    let after_retry = stored_row(setup.path(), &run).await;
    let resumed = complete(once(&client, resume_run_params(&run)).await);
    let after_resume = stored_row(setup.path(), &run).await;
    stop_answering(child, client).await;
    let retried = serde_json::to_value(retried).expect("json");
    let resumed = serde_json::to_value(resumed).expect("json");

    assert_eq!(ended.len(), 1, "{what}: the sweep's end: {ended:?}");
    assert_eq!(ended[0]["code"], refusal, "{what}: {ended:?}");
    assert_eq!(
        code_of(&retried),
        refusal,
        "{what}: the old state's retry: {retried}"
    );
    assert_eq!(
        code_of(&resumed),
        refusal,
        "{what}: the first resume_run after the retry: {resumed}"
    );
    // Denied: the retry is the first asker and takes the refusal, so the row
    // goes. Expired: the retry is told the end, and the refusal stays kept
    // for the next asker.
    assert_eq!(
        after_retry.map(|(answer, _)| answer),
        (!denied).then_some(true),
        "{what}: the kept refusal after the retry"
    );
    assert_eq!(
        after_resume, None,
        "{what}: the row after the first resume_run"
    );
    assert_eq!(
        chain(setup.path(), &run).await,
        swept,
        "{what}: journaled after the sweep's end"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
}

// --- #425: an entry's stored text is covered byte for byte ------------------------------------

/// Adds a space after the text of run `run_id`'s last journal entry, its
/// trigger dropped first: the entry reads as the same value, and every hash
/// of the chain still holds.
async fn pad_last_entry(dir: &Path, run_id: &str) {
    edit_store(dir, "DROP TRIGGER IF EXISTS journal_entries_no_update", &[]).await;
    let changed = edit_store(
        dir,
        "UPDATE journal_entries SET data = data || ' ' WHERE run_id = ?1 \
         AND idx = (SELECT MAX(idx) FROM journal_entries WHERE run_id = ?1)",
        &[run_id],
    )
    .await;
    assert_eq!(changed, 1, "run {run_id} has no entry");
}

/// #425: a stored run one of whose entries is no longer the text callgate
/// wrote is not resumed, though its value and its hashes are the same. Its
/// claimer ends it once with `journal_error`, the next one gets the same
/// answer, and nothing is sent.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_resume_over_an_entry_whose_text_was_changed_ends_the_run_once(
    #[case] kind: Stored,
) {
    let what = format!("{kind:?}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    verified_chain(setup.path(), &run).await;
    pad_last_entry(setup.path(), &run).await;
    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&next), "journal_error", "{what}: {next}");
    assert_eq!(
        second["structuredContent"], next["structuredContent"],
        "{what}: the second asker's answer"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    assert_eq!(setup.called("refund"), 0, "{what}: the call was sent");
}

/// #425, the first condition of its ruling: what goes downstream does not
/// change. A number a double cannot hold, and one with a last zero, reach
/// the server as the client wrote them, though the journal records the
/// canonical form: live, and once the call waited, was stored, was approved
/// with `serve` down and was resumed by another `serve`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_calls_numbers_go_downstream_as_they_were_written() {
    const GIVEN: &str = r#"{"order":"o-1","rate":1.50,"units":9007199254740993.0}"#;
    let given = || serde_json::from_str::<Value>(GIVEN).expect("arguments");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let sent = call_tool(&client, Some("c1"), "svc.send", given()).await;
    assert_ne!(sent["isError"], json!(true), "{sent}");
    let (run, id) = waiting(&call_tool(&client, Some("c1"), "svc.refund", given()).await);
    stop(child, client).await;
    setup.approve(&id).await;
    let (child, client) = setup.serve().await;
    let resumed = call_tool(&client, Some("c1"), "svc.refund", given()).await;
    stop(child, client).await;
    assert_ne!(resumed["isError"], json!(true), "{run}: {resumed}");
    for tool in ["send", "refund"] {
        let received: Vec<String> = setup
            .svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| r.arguments.as_ref().expect("arguments").to_string())
            .collect();
        assert_eq!(received, [GIVEN], "{tool}");
    }
}

// --- #468: a run's journal failure is reported to that run only ---------------------------------
//
// Criterion 2 of #468, and the architect's acceptance of the site table
// (`flush()` sites move to `flush_run(run_id)`). Run A's records are
// refused by the store: a trigger refuses every journal entry that holds
// [`FAILS_ITS_RUN`], which only A's call passes. A's own end goes through
// `flush_run`, so A's failure is still unreported when run B ends. B's
// end, by a claimer, by the sweep or as a direct call's record, is stored,
// so B is not told of A's failure and acts on its own records; A's
// script still fails with its call's `journal_error`. A claimer's or the
// sweep's B is held at `approval_journaled` while A fails: that test stage
// flushes the whole journal itself (site 8 of the table), so A must fail
// after it, before B's end is flushed.

/// What run A's call passes, so that the store refuses A's entries.
const FAILS_ITS_RUN: &str = "fails-its-run-468";

/// Has the store refuse every journal entry whose data holds
/// [`FAILS_ITS_RUN`].
async fn refuse_entries_marked(dir: &Path) {
    edit_store(
        dir,
        "CREATE TRIGGER refuse_marked BEFORE INSERT ON journal_entries \
         WHEN NEW.data LIKE '%fails-its-run-468%' \
         BEGIN SELECT RAISE(ABORT, 'the test refuses this run'); END",
        &[],
    )
    .await;
}

/// Run A: a script in conversation `c-a` whose call passes
/// [`FAILS_ITS_RUN`], so its records are refused: the call is not made,
/// and the script fails with the call's `journal_error`.
async fn run_that_fails(client: &Client) -> Value {
    let answer = call_within(
        PAST_THE_SHORT_WAIT,
        client,
        Some("c-a"),
        "execute_code",
        json!({"code": format!("svc.ping(note='{FAILS_ITS_RUN}')\nprint('pinged')\n")}),
    )
    .await;
    // Which of A's records the refusal is first seen at is a race: the
    // call's (`journal_error`) or its decision's.
    let text = answer.to_string();
    assert!(
        text.contains("journal_error: callgate could not record the call to `svc.ping`")
            || text.contains(
                "decision_log_unavailable: callgate could not record its decision about `svc.ping`"
            ),
        "run A was not told of its own failure: {answer}"
    );
    assert_eq!(code_of(&answer), "script_error", "run A: {answer}");
    answer
}

/// The lines of `serve`'s log at `log` that say a record of run `run_id`,
/// or a rejected call, could not be stored.
fn told_of_a_failure(log: &Path, run_id: Option<&str>) -> Vec<String> {
    let text = std::fs::read_to_string(log).unwrap_or_default();
    text.lines()
        .filter(|line| {
            line.contains("a rejected call could not be stored")
                || run_id.is_some_and(|run| {
                    line.contains(run) && line.contains("an ended run could not be recorded")
                })
        })
        .map(str::to_owned)
        .collect()
}

/// #468, criterion 2, a claimer's end: B, a stored run whose request was
/// denied, is claimed by its resume; A fails while B's claimer holds at
/// `approval_journaled`. B's end is stored, so the claimer removes its row
/// and answers the denial; nothing tells it of A's failure. No sweep ends
/// B (`sweep_held`), so the claimer does.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_claimers_end_is_never_told_of_another_runs_failure(#[case] kind: Stored) {
    let what = format!("{kind:?}");
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run_b, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.deny(&id).await;
    refuse_entries_marked(setup.path()).await;
    let hold = setup.path().join("hold");
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:approval_journaled,sweep_held:{}", hold.display());
    let log = setup.path().join("serve.log");
    let (child, client) = setup
        .serve_logged((), &[("CALLGATE_TEST_STORE", held.as_str())], &log)
        .await;
    let answer = {
        let b = resume_run(&client, Some("c1"), &run_b);
        tokio::pin!(b);
        until_held(&mut b, &hold, "approval_journaled").await;
        run_that_fails(&client).await;
        std::fs::write(hold.join("approval_journaled-release"), b"").expect("release");
        b.await
    };
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_denied", "{what}: {answer}");
    assert_eq!(ends(setup.path(), &run_b).await.len(), 1, "{what}: B's end");
    assert_eq!(
        told_of_a_failure(&log, Some(&run_b)),
        Vec::<String>::new(),
        "{what}: B was told of A's failure"
    );
    assert_eq!(
        stored_row(setup.path(), &run_b).await,
        None,
        "{what}: B's row was not removed"
    );
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
}

/// #468, criterion 2, the sweep's end: B's request is denied by another
/// process (`approvals deny`), and the sweep's next pass ends B; A fails
/// while the sweep holds at `approval_journaled`. B's end is stored, so the
/// sweep keeps B's refusal on its row at once; nothing tells it of A's
/// failure. Told of it, the sweep keeps nothing until a later pass, 10 s
/// on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_the_sweeps_end_is_never_told_of_another_runs_failure() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run_b, id) = Stored::Script.store(&setup, &client).await;
    stop(child, client).await;
    refuse_entries_marked(setup.path()).await;
    let hold = setup.path().join("hold");
    std::fs::create_dir_all(&hold).expect("a hold directory");
    let held = format!("hold:approval_journaled:{}", hold.display());
    let log = setup.path().join("serve.log");
    let (child, client) = setup
        .serve_logged((), &[("CALLGATE_TEST_STORE", held.as_str())], &log)
        .await;
    setup.deny(&id).await;
    // The sweep passes every 10 s: it holds within one pass.
    let started = std::time::Instant::now();
    while !hold.join("approval_journaled-held").exists() {
        assert!(started.elapsed() < LIMIT, "no sweep reached B");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    run_that_fails(&client).await;
    std::fs::write(hold.join("approval_journaled-release"), b"").expect("release");
    // B's refusal is kept right after its end is stored: within 4 s, well
    // before the next pass.
    let released = std::time::Instant::now();
    let mut row = stored_row(setup.path(), &run_b).await;
    while row != Some((true, true)) && released.elapsed() < Duration::from_secs(4) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        row = stored_row(setup.path(), &run_b).await;
    }
    stop(child, client).await;
    assert_eq!(ends(setup.path(), &run_b).await.len(), 1, "B's end");
    assert_eq!(row, Some((true, true)), "B's refusal was not kept");
    assert_eq!(
        told_of_a_failure(&log, Some(&run_b)),
        Vec::<String>::new(),
        "B was told of A's failure"
    );
    assert_eq!(setup.called("refund"), 0, "the refund was sent");
}

/// #468, criterion 2, a direct call's record: B is a `call_tool` call of a
/// tool that is not offered, refused before the gate and stored before its
/// answer. Its record is stored, so nothing says it could not be; it
/// answers its own refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_direct_calls_record_is_never_told_of_another_runs_failure() {
    let setup = Setup::new("code", "0s");
    // The store's schema is made by `serve`; the trigger needs its table.
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    refuse_entries_marked(setup.path()).await;
    let log = setup.path().join("serve.log");
    let (child, client) = setup.serve_logged((), &[], &log).await;
    run_that_fails(&client).await;
    let answer = call_tool(&client, Some("c1"), "svc.no_such_tool", json!({})).await;
    stop(child, client).await;
    assert_ne!(code_of(&answer), "journal_error", "{answer}");
    assert_eq!(
        told_of_a_failure(&log, None),
        Vec::<String>::new(),
        "the direct call was told of A's failure"
    );
}

/// #468, criterion 2, the other way a direct call is refused before the
/// gate: its tool is listed and only scripts may call it (`code_only`), so
/// the call's own end waits for its record (`end_call`, site 6 of the
/// issue's table), not `reject`, which the test above reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_code_only_tools_direct_call_is_never_told_of_another_runs_failure() {
    let setup = Setup::new("code", "0s");
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    let code_only = "[expose]\ncode_only = [\"svc.send\"]\n";
    let text = text.replacen("[expose]\n", code_only, 1);
    std::fs::write(&config, text).expect("write the config");
    let (child, client) = setup.serve().await;
    stop(child, client).await;
    refuse_entries_marked(setup.path()).await;
    let log = setup.path().join("serve.log");
    let (child, client) = setup.serve_logged((), &[], &log).await;
    run_that_fails(&client).await;
    let answer = call_tool(&client, Some("c1"), "svc.send", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "not_callable_directly", "{answer}");
    assert_eq!(
        told_of_a_failure(&log, None),
        Vec::<String>::new(),
        "the direct call was told of A's failure"
    );
}

// --- #468: an end the store did not take is not kept (the ruling on its two more ends) ---------

/// Run `run_id`'s refund, as sent, in the journal at `dir`: its `allow`
/// and, for a script, its result. Waits for them to be stored.
async fn refund_stored(dir: &Path, run_id: &str, kind: Stored) {
    let deadline = Instant::now() + LIMIT;
    loop {
        let entries = journal_entries(dir).await;
        let of_run = |kind: callgate_journal::EntryKind| {
            entries
                .iter()
                .filter(move |e| e.run_id == run_id && e.kind == kind)
        };
        let allowed = of_run(callgate_journal::EntryKind::Decision)
            .find(|e| e.data["tool"] == "svc.refund" && e.data["verdict"] == "allow")
            .map(|e| e.data["sequence"].clone());
        let stored = allowed.is_some_and(|seq| {
            matches!(kind, Stored::Call)
                || of_run(callgate_journal::EntryKind::Result).any(|e| e.data["sequence"] == seq)
        });
        if stored {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{kind:?}: the refund was not stored"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Run `run_id`'s row at `dir`: whether it keeps an answer, and its lease.
async fn row_kept(dir: &Path, run_id: &str) -> Option<(i64, i64)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row = sqlx::query_as(
        "SELECT answer IS NOT NULL, lease_until_ms FROM suspended WHERE run_id = ?1",
    )
    .bind(run_id)
    .fetch_optional(&pool)
    .await
    .expect("read the row");
    pool.close().await;
    row
}

/// The denials counted in every conversation at `dir` (APP-008).
async fn all_denials(dir: &Path) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let n = sqlx::query_scalar("SELECT COALESCE(SUM(denials), 0) FROM conversations")
        .fetch_one(&pool)
        .await
        .expect("the denials");
    pool.close().await;
    n
}

/// The criterion added to #468 (item 9 of the architect's read of #519,
/// 8088191475), for the two ends the ruling on the issue adds. Each keeps
/// an answer after an end whose flush error is thrown away: `end_call`'s
/// (`direct.rs:1027` at `aed54b2a`) for a one-call run, and
/// `RowHold::answered` for a script's own end.
///
/// A run of `kind` is stored at the refund's ask, and approved while
/// `serve` is down. A trigger refuses every `run_finished` the store is
/// given, and `resume_run` claims the run and sends the refund. The
/// claimer is held at `run_ending` until what the refund left is stored,
/// so the store refuses the end alone, and no other claim has the row.
/// The caller still gets the run's answer. The row keeps no answer and its
/// lease is over, the chain holds no end, and no denial is counted. Then
/// the trigger goes, and the next `resume_run` claims the run: the first
/// answer, and that claimer's.
///
/// With `same_serve`, the next claimer comes to the `serve` whose end the
/// store refused, where the run is still marked failed, and the checks
/// between run while it serves (point 6 of the design note on #468,
/// 8100597339; the architect's comment on #576). Its hold at `run_ending`
/// is released already, so the next claimer passes it.
async fn sent_and_its_end_refused(kind: Stored, same_serve: bool) -> (Setup, String, Value, Value) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;
    edit_store(
        setup.path(),
        "CREATE TRIGGER refuse_ends BEFORE INSERT ON journal_entries \
         WHEN NEW.kind = 'run_finished' \
         BEGIN SELECT RAISE(ABORT, 'the test refuses this end'); END",
        &[],
    )
    .await;
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (child, client) = setup.serve_with(&[("CALLGATE_TEST_STORE", &hook)]).await;
    let first = {
        let resume = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resume);
        until_held(&mut resume, &holds, "run_ending").await;
        refund_stored(setup.path(), &run, kind).await;
        std::fs::write(holds.join("run_ending-release"), b"").expect("release");
        resume.await
    };
    let running = if same_serve {
        Some((child, client))
    } else {
        stop(child, client).await;
        None
    };
    assert_eq!(
        row_kept(setup.path(), &run).await,
        Some((0, 0)),
        "{kind:?}: (kept an answer, lease) of the row: an end the store refused was kept"
    );
    let ends_stored = ends(setup.path(), &run).await;
    assert!(ends_stored.is_empty(), "{kind:?}: {ends_stored:?}");
    assert_eq!(
        all_denials(setup.path()).await,
        0,
        "{kind:?}: a denial was counted"
    );
    edit_store(setup.path(), "DROP TRIGGER refuse_ends", &[]).await;
    let (child, client) = match running {
        Some(running) => running,
        None => setup.serve().await,
    };
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    (setup, run, first, next)
}

/// `end_call`'s end, for a one-call run whose resume sent its call. The
/// caller gets the refund's result. The next claimer finds the `allow` with
/// no result, as a one-call run records none: the call went out and its
/// outcome is not in the journal, so it ends the run `unknown_outcome` and
/// sends nothing. That is not what the first caller got (said on #468
/// before this assertion was written).
#[rstest::rstest]
#[case::a_new_serve(false)]
#[case::the_same_serve(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_one_call_runs_end_after_its_call_the_store_refused_is_not_kept(
    #[case] same_serve: bool,
) {
    let (setup, run, first, next) = sent_and_its_end_refused(Stored::Call, same_serve).await;
    assert!(refunded(&first), "not the call's answer: {first}");
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "the next claimer: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{ends:?}");
    assert_eq!(setup.called("refund"), 1, "the refund was sent again");
}

/// `RowHold::answered`, a script's own end once its resume ran it to the
/// end. The caller gets what the script printed. The next claimer replays
/// the run, serves the refund from its recorded result, and ends it with
/// the same answer; the refund is not sent again.
#[rstest::rstest]
#[case::a_new_serve(false)]
#[case::the_same_serve(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_scripts_own_end_the_store_refused_is_not_kept(#[case] same_serve: bool) {
    let (setup, run, first, next) = sent_and_its_end_refused(Stored::Script, same_serve).await;
    assert!(
        first["isError"] != json!(true) && text_of(&first).contains("done"),
        "not the script's answer: {first}"
    );
    assert_eq!(
        (&next["isError"], text_of(&next)),
        (&first["isError"], text_of(&first)),
        "the next claimer: {next}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(setup.called("refund"), 1, "the refund was sent again");
}

// --- #385: a run whose journal's writer panicked ----------------------------------------------

/// The case of the reviewer's 8111045083 on #581: a resumed run holds its
/// claim and its refund is sent, then the journal's writer panics, before
/// the refund's result (a script) or the run's end (a one-call run) is
/// stored. The run keeps no answer, since its chain has no end. The next
/// claimer, in another `serve`, reads the chain: an `allow` with nothing
/// after it, so the run ends `unknown_outcome`, and the refund is not sent
/// again.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_a_resumed_run_whose_journals_writer_panicked_keeps_no_answer(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    setup.approve(&id).await;

    let hooks = setup.path().join("hooks");
    std::fs::create_dir_all(&hooks).expect("the hooks directory");
    // Released before it is reached: the writer panics at once.
    std::fs::write(hooks.join("writer_panic_end-release"), b"").expect("release");
    let hook = format!("hold:writer_panic_end:{}", hooks.display());
    let (child, client) = setup
        .serve_with(&[("CALLGATE_TEST_STORE", hook.as_str())])
        .await;
    let first = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert!(
        hooks.join("writer_panic_end-held").exists(),
        "{kind:?}: the writer did not panic: {first}"
    );
    assert_eq!(setup.called("refund"), 1, "{kind:?}: the refund: {first}");
    // An end that is not stored is still the caller's answer, as for a store
    // that refuses it (#468): the refund was sent, and nothing the caller
    // is told says otherwise (ruling 8112722560).
    let own_end = match kind {
        Stored::Call => refunded(&first),
        _ => first["isError"] != json!(true) && text_of(&first).contains("done"),
    };
    assert!(own_end, "{kind:?}: not the run's own answer: {first}");
    let (kept, _, _) = row_kept_taken_claimer(setup.path(), &run)
        .await
        .unwrap_or_else(|| panic!("{kind:?}: the row went: {first}"));
    assert!(
        !kept,
        "{kind:?}: an answer was kept for an end that is not stored: {first}"
    );

    let (child, client) = setup.serve().await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(
        code_of(&next),
        "unknown_outcome",
        "{kind:?}: the next claimer: {next}"
    );
    let ends: Vec<Value> = verified_chain(setup.path(), &run)
        .await
        .into_iter()
        .filter(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
        .map(|entry| entry.data)
        .collect();
    assert_eq!(ends.len(), 1, "{kind:?}: {ends:?}");
    assert_eq!(ends[0]["code"], "unknown_outcome", "{kind:?}: {ends:?}");
    assert_eq!(
        setup.called("refund"),
        1,
        "{kind:?}: the refund was sent again"
    );
}

// --- #493: a call whose result is in the chain and whose payload is not kept ------------------

/// [`svc`], its refund answering with `bytes` bytes.
fn svc_refunding(bytes: usize) -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "ping", "description": "The ping tool.", "inputSchema": {"type": "object"}},
                {"name": "refund", "description": "The refund tool.", "inputSchema": {"type": "object"}}
            ],
            "responses": {"ping": {"text": "pong"}, "refund": {"huge": bytes}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// How the chain of #493 comes to be, or the chain beside it whose payload
/// is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Between {
    /// Killed once the refund's `result` entry is stored, before the
    /// outcome the script gets is recorded.
    Writes,
    /// The refund passes `run_results_mb` (DAT-002), so its outcome is
    /// never recorded; killed before the run's end.
    LimitAndEnd,
    /// The refund's outcome is recorded; killed before the run's end.
    PayloadAndEnd,
}

/// How many recorded results the store holds of calls of run `run_id`
/// (sequence 0 and below are not calls').
async fn kept_results(dir: &Path, run_id: &str) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let kept =
        sqlx::query_scalar("SELECT COUNT(*) FROM results WHERE run_id = ?1 AND sequence > 0")
            .bind(run_id)
            .fetch_one(&pool)
            .await
            .expect("count the results");
    pool.close().await;
    kept
}

/// A run of [`SCRIPT`] whose approved refund was sent and answered under
/// one `serve`, killed at `between`, its lease then past: the setup, the
/// run, its request, the clock's file and the refund's sequence. The
/// refund's result entry is in the chain, once, and the run has no end; its
/// payload is kept only for [`Between::PayloadAndEnd`].
async fn killed_with_the_refund_answered(
    between: Between,
) -> (Setup, String, String, std::path::PathBuf, u64) {
    let (stage, bytes, kept) = match between {
        Between::Writes => ("result_entry_stored", 10, 1),
        Between::LimitAndEnd => ("conclude", 1_200_000, 1),
        Between::PayloadAndEnd => ("conclude", 10, 2),
    };
    let more = "[limits]\nrun_results_mb = 1\n";
    let setup = Setup::serving(&svc_refunding(bytes), "code", "0s", more);
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let answer = setup.past_plans(&client, "c1", SCRIPT).await;
    let (run, id) = waiting(&answer);
    stop(child, client).await;
    setup.approve(&id).await;

    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:{stage}:{}", holds.display());
    let (mut child, client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    {
        let resumed = resume_run(&client, Some("c1"), &run);
        tokio::pin!(resumed);
        until_held(&mut resumed, &holds, stage).await;
        // What was queued before the hold is in the store.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let chain = chain(setup.path(), &run).await;
            if results_of(&chain, call_sequence(&chain, "svc.refund")) == ["ok"]
                && kept_results(setup.path(), &run).await == kept
            {
                break;
            }
            assert!(Instant::now() < deadline, "{between:?}: not stored");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    drop(client);
    set_clock(&clock, 2_000);

    let before = chain(setup.path(), &run).await;
    let refund = call_sequence(&before, "svc.refund");
    assert_eq!(results_of(&before, refund), ["ok"], "{between:?}");
    assert_eq!(kept_results(setup.path(), &run).await, kept, "{between:?}");
    assert!(ends(setup.path(), &run).await.is_empty(), "{between:?}");
    (setup, run, id, clock, refund)
}

/// #493: the chain says the refund ended `ok`, and its payload is not kept.
/// The run stops with `journal_error`, cause `result_not_kept`, naming the
/// call, whether its request is found (`resume_run` replays the run) or
/// gone (the start sweep ends it): never `unknown_outcome`, which says no
/// result was recorded, nor `request_missing`. The call gets no second
/// result and is not sent again, and the next resume says the same.
#[rstest::rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_004_a_recorded_result_whose_payload_is_not_kept_stops_the_run(
    #[values(Between::Writes, Between::LimitAndEnd)] between: Between,
    #[values(false, true)] request_gone: bool,
) {
    let what = format!("{between:?}, request gone: {request_gone}");
    let (setup, run, id, clock, refund) = killed_with_the_refund_answered(between).await;
    if request_gone {
        remove_request(setup.path(), &id).await;
    }
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let first = resume_run(&client, Some("c1"), &run).await;
    let next = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;

    for answer in [&first, &next] {
        assert_eq!(code_of(answer), "journal_error", "{what}: {answer}");
        assert_eq!(
            answer["structuredContent"]["details"],
            json!({"run_id": run, "seq": refund, "tool": "svc.refund", "cause": "result_not_kept"}),
            "{what}: {answer}"
        );
    }
    let after = chain(setup.path(), &run).await;
    assert_eq!(
        results_of(&after, refund),
        ["ok"],
        "{what}: the refund's results"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    assert_eq!(ends[0]["cause"], "result_not_kept", "{what}: {ends:?}");
    assert_eq!(ends[0]["sequence"], json!(refund), "{what}: {ends:?}");
    assert_eq!(setup.called("refund"), 1, "{what}: the refund's sends");
    assert_eq!(setup.called("ping"), 1, "{what}: the ping's sends");
}

/// #493, the guard: the same kill with the refund's payload kept. A resume
/// serves it and the run is done; with its request gone, every call's
/// payload is kept, so the run ends `request_missing`, as before.
#[rstest::rstest]
#[case::request_found(false)]
#[case::request_gone(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_004_a_recorded_result_whose_payload_is_kept_is_served(#[case] request_gone: bool) {
    let (setup, run, id, clock, refund) =
        killed_with_the_refund_answered(Between::PayloadAndEnd).await;
    if request_gone {
        remove_request(setup.path(), &id).await;
    }
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    if request_gone {
        request_missing(&answer, "every payload kept");
    } else {
        assert_ne!(answer["isError"], json!(true), "{answer}");
        assert!(answer.to_string().contains("done"), "{answer}");
    }
    let after = chain(setup.path(), &run).await;
    assert_eq!(results_of(&after, refund), ["ok"]);
    assert_eq!(setup.called("refund"), 1, "the refund was sent again");
}

/// A refund that asks, then a ping, allowed, in one gather, through
/// aliases so no plan is asked.
const REFUND_AND_PING: &str = "import asyncio\n\
     refund = svc.refund\n\
     ping = svc.ping\n\
     print(await asyncio.gather(refund(order='o-1'), ping()))\n";

/// Removes the recorded result of call `seq` of run `run_id`, as if it had
/// never been stored. Its `result` entry stays in the chain.
async fn remove_result(dir: &Path, run_id: &str, seq: u64) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(dir.join("journal.db")))
        .await
        .expect("open the store");
    let removed = sqlx::query("DELETE FROM results WHERE run_id = ?1 AND sequence = ?2")
        .bind(run_id)
        .bind(i64::try_from(seq).expect("a sequence"))
        .execute(&pool)
        .await
        .expect("remove the result")
        .rows_affected();
    pool.close().await;
    assert_eq!(removed, 1, "no recorded result of call {seq}");
}

/// #493, D1 of the architect's read of #566: in a batch, the run's end
/// names the call whose result was not kept, not the lowest call the stop
/// halted. The refund asks and the ping, gathered after it, is answered;
/// the ping's payload is gone. The approved refund is not sent, and
/// `run_finished` names the ping, as the answer does, whether the refund's
/// request is found (a replay ends the run) or gone (the start sweep does).
#[rstest::rstest]
#[case::request_found(false)]
#[case::request_gone(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_004_a_batchs_end_names_the_call_whose_payload_is_not_kept(#[case] request_gone: bool) {
    let what = format!("request gone: {request_gone}");
    let setup = Setup::with("code", "0s", "");
    let (child, client) = setup.serve().await;
    let answer = setup.past_plans(&client, "c1", REFUND_AND_PING).await;
    let (run, id) = waiting(&answer);
    stop(child, client).await;
    let stored = chain(setup.path(), &run).await;
    let refund = call_sequence(&stored, "svc.refund");
    let ping = call_sequence(&stored, "svc.ping");
    assert!(refund < ping, "{what}: {refund}, {ping}");
    assert_eq!(results_of(&stored, ping), ["ok"], "{what}");
    remove_result(setup.path(), &run, ping).await;
    setup.approve(&id).await;
    if request_gone {
        remove_request(setup.path(), &id).await;
    }

    let (child, client) = setup.serve().await;
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "journal_error", "{what}: {answer}");
    assert_eq!(
        answer["structuredContent"]["details"],
        json!({"run_id": run, "seq": ping, "tool": "svc.ping", "cause": "result_not_kept"}),
        "{what}: {answer}"
    );
    let ends = ends(setup.path(), &run).await;
    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
    assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
    assert_eq!(ends[0]["cause"], "result_not_kept", "{what}: {ends:?}");
    assert_eq!(ends[0]["sequence"], json!(ping), "{what}: {ends:?}");
    assert_eq!(setup.called("refund"), 0, "{what}: the refund was sent");
    assert_eq!(setup.called("ping"), 1, "{what}: the ping's sends");
}

// --- #588: a stored run whose request says one thing in its columns, another in its text --------

/// The correction 8113522769, point 1, for a stored run: its request's
/// expiry column is no integer, so the request is due, whatever its text
/// says. `serve` expires it, and the run's `resume_run` ends it
/// `approval_expired`, once; nothing is sent.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::plan(Stored::Plan)]
#[case::call(Stored::Call)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_that_is_due_by_its_column_ends_its_stored_run(#[case] kind: Stored) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let damage = "UPDATE approvals SET expires_at_ms = 'soon' WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);
    let (child, client) = setup.serve().await;
    let first = resume_run(&client, Some("c1"), &run).await;
    let second = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&first), "approval_expired", "{kind:?}: {first}");
    assert_eq!(second, first, "{kind:?}: the second asker");
    assert_eq!(setup.called("refund"), 0, "{kind:?}: it was sent");
}

/// The denials counted in every conversation at `dir` (APP-008).
async fn denials_counted(dir: &Path) -> i64 {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let counted = sqlx::query_scalar("SELECT COALESCE(SUM(denials), 0) FROM conversations")
        .fetch_one(&pool)
        .await
        .expect("read the denials");
    pool.close().await;
    counted
}

/// The `approval` and `approval_invalid` records of request `id` in a chain.
fn records_of<'a>(
    entries: &'a [callgate_journal::Entry],
    id: &str,
) -> Vec<(callgate_journal::EntryKind, &'a Value)> {
    use callgate_journal::EntryKind::{Approval, ApprovalInvalid};
    entries
        .iter()
        .filter(|entry| matches!(entry.kind, Approval | ApprovalInvalid))
        .filter(|entry| entry.data["approval_id"] == json!(id))
        .map(|entry| (entry.kind, &entry.data))
        .collect()
}

/// #588, points 4 and 5 of 8113522769 and the ruling 8113866554: a stored
/// run whose request's row cannot be read ends `approval_expired` when the
/// row's expiry passes. One `approval_invalid` record carries the request's
/// id and the word, and nothing of the row. The denial is counted for the
/// tool of the call the run waits at, which its journal names; a plan waits
/// at no call, and only the row knew its tool, so nothing is counted and
/// the record says so (`denial_counted: false`).
#[rstest::rstest]
#[case::script(Stored::Script, true)]
#[case::call(Stored::Call, true)]
#[case::plan(Stored::Plan, false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unreadable_requests_expiry_says_whether_its_denial_counted(
    #[case] kind: Stored,
    #[case] counted: bool,
) {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let before = denials_counted(setup.path()).await;
    let damage = "UPDATE approvals SET data = '{FORGED', expires_at_ms = 1 WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);

    let (child, client) = setup.serve().await;
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_expired", "{kind:?}: {answer}");
    assert_eq!(setup.called("refund"), 0, "{kind:?}: it was sent");
    let after = denials_counted(setup.path()).await;
    assert_eq!(after - before, i64::from(counted), "{kind:?}: the denials");

    let entries = verified_chain(setup.path(), &run).await;
    let of_request = records_of(&entries, &id);
    assert_eq!(of_request.len(), 1, "{kind:?}: one record: {of_request:?}");
    let (record_kind, record) = of_request[0];
    let invalid = callgate_journal::EntryKind::ApprovalInvalid;
    assert_eq!(record_kind, invalid, "{kind:?}: {record}");
    assert_eq!(record["reason"], "undecodable", "{kind:?}: {record}");
    let said = record.get("denial_counted");
    assert_eq!(
        said,
        (!counted).then_some(&json!(false)),
        "{kind:?}: {record}"
    );
    for entry in &entries {
        assert!(
            !entry.data.to_string().contains("FORGED"),
            "{kind:?}: {entry:?}"
        );
    }
}

/// The architect's note on the red step (8115141192): a later claimer reads
/// in the chain whether a request's record was written. A damaged request's
/// expiry is an `approval_invalid` record, so that one counts for it. A's
/// sweep is killed with the record stored and before the run's end; the next
/// claimer ends the run and writes no second record.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[case::plan(Stored::Plan)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unreadable_requests_expiry_is_recorded_once_by_two_claimers(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let before = denials_counted(setup.path()).await;
    let damage = "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);

    // A: past the request's hour, its sweep held before the run's end. It starts
    // before that: the sweep a `serve` starts with would hold its handshake.
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let (mut a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    set_clock(&clock, 4_000);
    {
        let nobody = std::future::pending::<Value>();
        tokio::pin!(nobody);
        until_held(&mut nobody, &holds, "run_ending").await;
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    while records_of(&verified_chain(setup.path(), &run).await, &id).is_empty() {
        assert!(Instant::now() < deadline, "{kind:?}: A wrote no record");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    a_child.start_kill().expect("kill serve");
    let _ = a_child.wait().await;
    drop(a_client);
    assert!(
        ends(setup.path(), &run).await.is_empty(),
        "{kind:?}: A ended the run before it was killed"
    );

    // B: past A's lease.
    set_clock(&clock, 8_000);
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(Instant::now() < deadline, "{kind:?}: B did not end the run");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_expired", "{kind:?}: {answer}");
    let entries = verified_chain(setup.path(), &run).await;
    let of_request = records_of(&entries, &id);
    assert_eq!(of_request.len(), 1, "{kind:?}: one record: {of_request:?}");
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "{kind:?}: one end");
    let counted = i64::from(!matches!(kind, Stored::Plan));
    let after = denials_counted(setup.path()).await;
    assert_eq!(after - before, counted, "{kind:?}: the denials");
}

/// The change the design note took (8115949306): the record of a damaged
/// request's expiry is a claimer's, queued under its claim as an `approval`
/// record is. A's sweep makes the request expired and is held before it
/// queues the record (`expiry_journaling`) while its lease passes. B finds
/// no record: it writes one, ends the run and counts. A goes on, its claim
/// lost: its record is dropped, and nothing follows the run's end.
#[rstest::rstest]
#[case::script(Stored::Script)]
#[case::call(Stored::Call)]
#[case::plan(Stored::Plan)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unreadable_requests_expiry_is_not_recorded_by_a_claimer_past_its_lease(
    #[case] kind: Stored,
) {
    let setup = Setup::new("code", "0s");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let (run, id) = kind.store(&setup, &client).await;
    stop(child, client).await;
    let before = denials_counted(setup.path()).await;
    let damage = "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);

    // A: past the request's hour, held with the column written. It starts
    // before that: the sweep a `serve` starts with would hold its handshake.
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:expiry_journaling,run_ending:{}", holds.display());
    let (a_child, a_client) = setup
        .serve_with(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    set_clock(&clock, 4_000);
    {
        let nobody = std::future::pending::<Value>();
        tokio::pin!(nobody);
        until_held(&mut nobody, &holds, "expiry_journaling").await;
    }
    let entries = verified_chain(setup.path(), &run).await;
    assert!(
        records_of(&entries, &id).is_empty(),
        "{kind:?}: A wrote its record before it was held"
    );

    // B: past A's lease. It records, ends and counts.
    set_clock(&clock, 8_000);
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(Instant::now() < deadline, "{kind:?}: B did not end the run");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_expired", "{kind:?}: {answer}");
    let ended = verified_chain(setup.path(), &run).await;
    assert_eq!(records_of(&ended, &id).len(), 1, "{kind:?}: {ended:#?}");

    // A goes on. At `run_ending` it has queued what it records of the
    // expiry, and it stores what is queued before it stops.
    std::fs::write(holds.join("expiry_journaling-release"), b"").expect("release A");
    {
        let nobody = std::future::pending::<Value>();
        tokio::pin!(nobody);
        until_held(&mut nobody, &holds, "run_ending").await;
    }
    std::fs::write(holds.join("run_ending-release"), b"").expect("release A");
    stop(a_child, a_client).await;
    let after = verified_chain(setup.path(), &run).await;
    assert_eq!(after, ended, "{kind:?}: A wrote after the run's end");
    let last = after.last().map(|entry| entry.kind);
    let end = callgate_journal::EntryKind::RunFinished;
    assert_eq!(last, Some(end), "{kind:?}: {after:#?}");
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "{kind:?}: one end");
    let counted = i64::from(!matches!(kind, Stored::Plan));
    let denials = denials_counted(setup.path()).await;
    assert_eq!(denials - before, counted, "{kind:?}: the denials");
}

/// The request's column `state`, as the store holds it.
async fn state_column(dir: &Path, id: &str) -> String {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let state = sqlx::query_scalar("SELECT state FROM approvals WHERE approval_id = ?1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .expect("the request");
    pool.close().await;
    state
}

/// Point 4 of the design note on #588 (8115880067): a call and a plan whose
/// request's row is damaged while they wait live. The waiter holds the
/// tool, so the expiry counts one denial, a plan's too, and its one record
/// does not say otherwise. `runs show` tells the request apart from an
/// answer's token.
#[rstest::rstest]
#[case::plan("execute_code", json!({"code": PLANNED}))]
#[case::call("call_tool", json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unreadable_request_that_expires_live_counts_its_denial(
    #[case] tool: &str,
    #[case] arguments: Value,
) {
    let setup = Setup::new("code", "30s");
    let (child, client) = setup.serve().await;
    let before = denials_counted(setup.path()).await;
    let answer = call_within(LIMIT, &client, Some("c1"), tool, arguments);
    let damaged = async {
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
        let damage =
            "UPDATE approvals SET data = '{FORGED', expires_at_ms = 1 WHERE approval_id = ?1";
        assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);
        (run, id)
    };
    let (answer, (run, id)) = tokio::join!(answer, damaged);
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_expired", "{tool}: {answer}");
    assert_eq!(setup.called("refund"), 0, "{tool}: it was sent");
    let after = denials_counted(setup.path()).await;
    assert_eq!(after - before, 1, "{tool}: the denials");
    let entries = verified_chain(setup.path(), &run).await;
    let of_request = records_of(&entries, &id);
    assert_eq!(of_request.len(), 1, "{tool}: one record: {of_request:?}");
    let (kind, record) = of_request[0];
    let invalid = callgate_journal::EntryKind::ApprovalInvalid;
    assert_eq!(kind, invalid, "{tool}: {record}");
    assert_eq!(record["reason"], "undecodable", "{tool}: {record}");
    assert_eq!(record.get("denial_counted"), None, "{tool}: {record}");
    let shown = setup
        .command(&["runs", "show", &run])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("callgate runs show");
    let shown = String::from_utf8_lossy(&shown.stdout).into_owned();
    let line = format!("{id}  the request could not be read and ended: undecodable\n");
    assert!(shown.contains(&line), "{tool}: {shown}");
}

/// Point 4 of the design note on #588 (8115880067): a request ended by
/// someone else, its row damaged, while its plan or its call waits live. The
/// waiter goes by the state column: a denial refuses the call as any denial
/// does, an approval whose token nobody can read permits nothing, and the
/// waiter writes the request's one record.
#[rstest::rstest]
#[case::plan_denied("denied", "approval_denied", "execute_code", json!({"code": PLANNED}))]
#[case::plan_approved("approved", "approval_unavailable", "execute_code", json!({"code": PLANNED}))]
#[case::call_denied("denied", "approval_denied", "call_tool", json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}))]
#[case::call_approved("approved", "approval_unavailable", "call_tool", json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_unreadable_request_ended_elsewhere_answers_by_its_column(
    #[case] state: &str,
    #[case] code: &str,
    #[case] tool: &str,
    #[case] arguments: Value,
) {
    let setup = Setup::new("code", "30s");
    let (child, client) = setup.serve().await;
    let answer = call_within(LIMIT, &client, Some("c1"), tool, arguments);
    let ended = async {
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
        let end = "UPDATE approvals SET data = '{FORGED', state = ?2 WHERE approval_id = ?1";
        assert_eq!(edit_store(setup.path(), end, &[&id, state]).await, 1);
        (run, id)
    };
    let (answer, (run, id)) = tokio::join!(answer, ended);
    stop(child, client).await;
    assert_eq!(code_of(&answer), code, "{tool}: {answer}");
    assert_eq!(setup.called("refund"), 0, "{tool}: it was sent");
    let entries = verified_chain(setup.path(), &run).await;
    let of_request = records_of(&entries, &id);
    assert_eq!(of_request.len(), 1, "{tool}: one record: {of_request:?}");
    let (kind, record) = of_request[0];
    let invalid = callgate_journal::EntryKind::ApprovalInvalid;
    assert_eq!(kind, invalid, "{tool}: {record}");
    assert_eq!(record["reason"], "undecodable", "{tool}: {record}");
}

/// The architect's finding 3 on #605 (8125160596): A waits live on a stored
/// plan whose request is damaged and due, and is held with the request's
/// column written and no record yet. Whoever ends the run writes the one
/// record, and only it knows whether the denial is counted.
/// - `ended_elsewhere`: B's sweep ends the run meanwhile. A then goes on,
///   and writes nothing after the run's end.
/// - `claim_fails`: A goes on while the store refuses its claim, so A leaves
///   the run stored. B's sweep ends it.
///
/// Either way B has only the row to know the tool by, and cannot read it:
/// the denial is counted nowhere, and the record says so.
#[rstest::rstest]
#[case::ended_elsewhere(false)]
#[case::claim_fails(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_live_plans_unreadable_expiry_is_recorded_by_whoever_ends_its_run(
    #[case] claim_fails: bool,
) {
    let setup = Setup::new("code", "30s");
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    // A's own sweep ends nothing here: B's does.
    let hook = format!("hold:expiry_journaling,sweep_held:{}", holds.display());
    let (a_child, a_client) = setup.serve_with(&[("CALLGATE_TEST_STORE", &hook)]).await;
    let before = denials_counted(setup.path()).await;
    let script = json!({"code": PLANNED});
    let mut answer = Box::pin(call_within(
        LIMIT,
        &a_client,
        Some("c1"),
        "execute_code",
        script,
    ));
    let damaged = async {
        let pending = setup.wait_pending(1).await;
        let id = pending[0]["id"].as_str().expect("id").to_owned();
        let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
        let damage =
            "UPDATE approvals SET data = '{FORGED', expires_at_ms = 1 WHERE approval_id = ?1";
        assert_eq!(edit_store(setup.path(), damage, &[&id]).await, 1);
        (run, id)
    };
    let (run, id) = tokio::select! {
        early = &mut answer => panic!("answered before its request was damaged: {early}"),
        damaged = damaged => damaged,
    };
    until_held(&mut answer.as_mut(), &holds, "expiry_journaling").await;
    assert_eq!(state_column(setup.path(), &id).await, "expired");
    let entries = verified_chain(setup.path(), &run).await;
    assert!(records_of(&entries, &id).is_empty(), "A wrote its record");

    let release = || std::fs::write(holds.join("expiry_journaling-release"), b"").expect("release");
    if claim_fails {
        let refuse = "CREATE TRIGGER no_claim BEFORE UPDATE ON suspended \
                      BEGIN SELECT RAISE(ABORT, 'no claim'); END";
        edit_store(setup.path(), refuse, &[]).await;
        release();
        let left = (&mut answer).await;
        assert_ne!(code_of(&left), "approval_expired", "A ended it: {left}");
        edit_store(setup.path(), "DROP TRIGGER no_claim", &[]).await;
    }
    // A holds the run while its call waits (#630), and in `claim_fails` the
    // store refused to release it: B's clock is past that hold's bound.
    let clock = setup.path().join("clock");
    std::fs::write(&clock, "2031-05-06T07:08:09Z").expect("the clock");
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve_with(&[clock_env]).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while ends(setup.path(), &run).await.is_empty() {
        assert!(Instant::now() < deadline, "B did not end the run");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let ended = verified_chain(setup.path(), &run).await;
    if !claim_fails {
        release();
        let _ = (&mut answer).await;
    }
    stop(child, client).await;
    drop(answer);
    stop(a_child, a_client).await;

    let after = verified_chain(setup.path(), &run).await;
    assert_eq!(after, ended, "A wrote after the run's end");
    let of_request = records_of(&after, &id);
    assert_eq!(of_request.len(), 1, "one record: {of_request:?}");
    let (kind, record) = of_request[0];
    let invalid = callgate_journal::EntryKind::ApprovalInvalid;
    assert_eq!(kind, invalid, "{record}");
    assert_eq!(record["denial_counted"], json!(false), "{record}");
    let last = after.last().map(|entry| entry.kind);
    let end = callgate_journal::EntryKind::RunFinished;
    assert_eq!(last, Some(end), "{after:#?}");
    let denials = denials_counted(setup.path()).await;
    assert_eq!(denials - before, 0, "the denial has no tool to count for");
    assert_eq!(setup.called("refund"), 0, "it was sent");
}

/// The reviewer's finding 2 on #605: a plan that someone else decided, its
/// row damaged before its expiry, and then the client's `requestState`
/// retry. The state column says how the plan ended, so the retry gets that
/// end and is not told that the plan still waits.
#[rstest::rstest]
#[case::denied("denied", "approval_denied")]
#[case::approved("approved", "approval_unavailable")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_retry_of_a_decided_unreadable_plan_gets_its_end(
    #[case] state: &str,
    #[case] code: &str,
) {
    let setup = Setup::mcp("code", "30s");
    let (child, client) = setup.serve_answering().await;
    let asked = input_required(once(&client, execute(PLANNED)).await);
    let (_, request_state) = the_request(&asked);
    let pending = setup.wait_pending(1).await;
    let id = pending[0]["id"].as_str().expect("id").to_owned();
    let end = "UPDATE approvals SET data = '{FORGED', state = ?2 WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), end, &[&id, state]).await, 1);
    let again = retry(execute(PLANNED), &request_state, approve());
    let answer = complete(once(&client, again).await);
    stop_answering(child, client).await;
    let said = texts(&answer);
    assert_eq!(
        crate::approval_mcp::code(&answer).as_deref(),
        Some(code),
        "{said}"
    );
    assert!(!said.contains("FORGED"), "{said}");
    assert_eq!(setup.called("refund"), 0, "{state}: it was sent");
}

/// Criterion 8 of #588 (the end of its own run closes a damaged row): of a
/// batch's two requests one has no row, which ends the run, and the other's
/// row cannot be read. The run ends once, and the damaged request is closed
/// by its column, with no record, as one that reads is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_runs_end_closes_its_unreadable_request() {
    let setup = Setup::new("code", "0s");
    let (child, client) = setup.serve().await;
    setup.past_plans(&client, "c1", TWO_REFUNDS).await;
    let pending = setup.wait_pending(2).await;
    let run = pending[0]["run_id"].as_str().expect("run_id").to_owned();
    let id = |n: usize| pending[n]["id"].as_str().expect("id").to_owned();
    let (gone, damaged) = (id(0), id(1));
    setup.suspended(&run).await;
    remove_request(setup.path(), &gone).await;
    let damage = "UPDATE approvals SET data = '{FORGED' WHERE approval_id = ?1";
    assert_eq!(edit_store(setup.path(), damage, &[&damaged]).await, 1);
    let answer = resume_run(&client, Some("c1"), &run).await;
    stop(child, client).await;
    request_missing(&answer, "the resume");
    assert_eq!(state_column(setup.path(), &damaged).await, "closed");
    let entries = verified_chain(setup.path(), &run).await;
    let of_request = records_of(&entries, &damaged);
    assert!(of_request.is_empty(), "{of_request:?}");
    assert_eq!(ends(setup.path(), &run).await.len(), 1, "one end");
    assert_eq!(setup.called("refund"), 0, "it was sent");
}
