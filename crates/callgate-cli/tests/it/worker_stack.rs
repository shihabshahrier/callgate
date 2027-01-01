//! #783: `serve`'s deepest paths on half its worker stack. A run resumed
//! inside a request (the identical script joining its approved run, a
//! replay, a plan's retry) polls the whole run on the request's worker
//! thread, and so does a direct call. A server can start from there: a
//! lookup that lists it lists it on the request's stack (a direct call
//! before any listing, a run's call after its server said its tools
//! changed, a resumed run's call to a tool its listing lacks), and so does
//! a call whose connection is gone with the listing still kept; rmcp runs
//! the handshake in the task that asks for the connection. A call whose
//! server ended its HTTP session, or restarted after the call was decided,
//! is checked and sent from there too (#787). Each row here
//! starts `serve` with the test hook `CALLGATE_TEST_WORKER_STACK` at half
//! of the stack `serve` sets ([`HALF_WORKER_STACK`]), so a path that grows
//! past half turns its row red, here, rather than aborting `serve` for a
//! user. An overflow is not a panic: the process aborts. The path's depth
//! follows the nesting of a script's arguments, of a server's result and of
//! a client's arguments, so rows nest each as deep as its path takes it:
//! a script's run, passthrough's calls and code mode's `call_tool`.

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_journal::EntryKind;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{HttpServer, MockServer, Outcome, Response, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResponse, MetaObject, RequestMetaObject};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

type Client = rmcp::service::RunningService<RoleClient, ()>;
/// A client that answers `input_required` (APP-005).
type Answering = rmcp::service::RunningService<RoleClient, rmcp::model::ClientConfig>;

/// Half of `WORKER_STACK` in `crates/callgate-cli/src/runtime.rs`, the stack
/// of each thread of `serve`'s runtime (a row below reads it there). The
/// deepest known path fits in half of it in a debug build (#783).
const HALF_WORKER_STACK: usize = 1024 * 1024;

const LIMIT: Duration = Duration::from_secs(60);
/// How long a test waits for an answer that a `short_wait` of 0 s gives
/// at once.
const AT_ONCE: Duration = Duration::from_secs(15);
const META_KEY: &str = "io.callgate/conversation";

/// A script whose refund is asked about: under `short_wait` 0 s its plan's
/// wait is stored before any worker runs it (APP-001).
const PLANNED: &str = "svc.ping()\nsvc.refund(order='o-1')\nprint('done')\n";

/// A script that reads, then asks before a refund its plan does not bind
/// (the refund is in a loop of one): `svc.ping` is made before the run
/// waits for the refund's request, and is replayed from the journal when
/// the run resumes.
const SCRIPT: &str = "svc.ping()\nfor _ in range(1):\n    svc.refund(order='o-1')\nprint('done')\n";

const TERMINAL: &str = "[\"terminal\"]";

/// The most levels callgate reads in a client's message
/// (`callgate_mcp::MAX_NESTING`). A `tools/call` puts a call's arguments
/// object at the third level: the message, its `params`, the arguments.
const MESSAGE_NESTING: usize = 127;
/// The most levels a call's arguments nest, their object counted, for a
/// call a person is asked about (`MAX_ASKED_DEPTH` in
/// `crates/callgate/src/approvals.rs`, #588). One deeper is refused as
/// `invalid_arguments`, and nobody is asked.
const ASKED_NESTING: usize = 123;
/// A 2026-07-28 client that answers, and a person at the terminal.
const MCP_AND_TERMINAL: &str = "[\"mcp\", \"terminal\"]";

/// `serve`'s environment for a row: each runtime thread on half the stack.
fn on_half_the_stack() -> [(&'static str, String); 1] {
    [("CALLGATE_TEST_WORKER_STACK", HALF_WORKER_STACK.to_string())]
}

fn tools() -> Value {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    json!([tool("ping"), tool("refund")])
}

/// `svc`, a process or an HTTP server.
enum Svc {
    Stdio(StdioMock),
    Http(MockServer, HttpServer),
}

impl Svc {
    fn stdio() -> Svc {
        Svc::stdio_answering(json!({"text": "refunded"}))
    }

    /// A stdio `svc` whose refund answers `refund`.
    fn stdio_answering(refund: Value) -> Svc {
        let scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": tools(),
                "responses": {"ping": {"text": "pong"}, "refund": refund}
            })
            .to_string(),
        )
        .expect("a valid scenario");
        Svc::Stdio(StdioMock::new(&scenario))
    }

    /// A stdio `svc` that holds each listing `ms` before it answers it
    /// (CON-001, #485).
    fn stdio_holding_listings(ms: u64) -> Svc {
        let scenario = Scenario::from_json(
            &json!({
                "name": "svc",
                "tools": tools(),
                "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"}},
                "list_delay_ms": ms
            })
            .to_string(),
        )
        .expect("a valid scenario");
        Svc::Stdio(StdioMock::new(&scenario))
    }

    async fn http() -> Svc {
        let server = MockServer::builder("svc")
            .tools_from_json(tools())
            .expect("tools")
            .respond("ping", Response::text("pong"))
            .respond("refund", Response::text("refunded"))
            .build();
        let http = server.serve_http().await.expect("serve");
        Svc::Http(server, http)
    }

    /// An HTTP `svc` of 2025-11-25, which gives sessions.
    async fn http_with_sessions() -> Svc {
        let server = MockServer::builder("svc")
            .revision(rmcp::model::ProtocolVersion::V_2025_11_25)
            .tools_from_json(tools())
            .expect("tools")
            .respond("ping", Response::text("pong"))
            .respond("refund", Response::text("refunded"))
            .build();
        let http = server.serve_http().await.expect("serve");
        Svc::Http(server, http)
    }

    /// Ends the one session of an HTTP `svc`: the next request in it is
    /// answered 404. That there is one says callgate has connected since
    /// the last was ended.
    async fn end_session(&self) {
        let Svc::Http(_, http) = self else {
            unreachable!("an HTTP svc")
        };
        assert_eq!(http.expire_sessions().await, 1, "svc's sessions");
    }

    /// The `[server.svc]` table.
    fn table(&self) -> String {
        match self {
            Svc::Stdio(mock) => format!(
                "[server.svc]\ncommand = {:?}\nargs = {:?}\n",
                mock.program().display().to_string(),
                mock.args()
            ),
            Svc::Http(_, http) => format!("[server.svc]\nurl = {:?}\n", http.url()),
        }
    }

    /// How many requests `svc` got, of any method.
    fn requests(&self) -> usize {
        match self {
            Svc::Stdio(mock) => mock.requests().len(),
            Svc::Http(server, ..) => server.recorder().requests().len(),
        }
    }

    /// How many times `tool` was called.
    fn called(&self, tool: &str) -> usize {
        let requests = match self {
            Svc::Stdio(mock) => mock.requests(),
            Svc::Http(server, ..) => server.recorder().requests(),
        };
        requests
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }

    /// How many of an HTTP `svc`'s calls of `tool` it answered. The rest it
    /// refused with 404, their session ended: it did not run them.
    fn ran(&self, tool: &str) -> usize {
        let Svc::Http(server, _) = self else {
            unreachable!("an HTTP svc")
        };
        let requests = server.recorder().requests();
        requests
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .filter(|r| r.outcome == Some(Outcome::Result))
            .count()
    }

    async fn stop(self) {
        if let Svc::Http(_, http) = self {
            http.shutdown().await;
        }
    }
}

struct Setup {
    dir: tempfile::TempDir,
    svc: Svc,
}

impl Setup {
    /// Code mode, `svc` with the approval `channels` (a TOML array) and a
    /// `short_wait` of 0 s: `svc.refund` asked about, everything else
    /// allowed.
    fn new(svc: Svc, channels: &str) -> Setup {
        Setup::with(svc, "code", channels, "")
    }

    /// As [`Setup::new`], in passthrough: `svc`'s tools are offered as
    /// `svc__ping` and `svc__refund`.
    fn passthrough(svc: Svc, channels: &str) -> Setup {
        Setup::with(svc, "passthrough", channels, "")
    }

    /// As [`Setup::new`], with `svc`'s listing kept for an hour
    /// (`listing_ttl_min`), whatever `ttlMs` it sends: a request finds it
    /// fresh, and lists nothing, until `svc` is started again.
    fn listing_kept(svc: Svc, channels: &str) -> Setup {
        Setup::with(svc, "code", channels, "listing_ttl_min = \"1h\"\n")
    }

    fn with(svc: Svc, mode: &str, channels: &str, server: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = {channels}\nshort_wait = \"0s\"\ntimeout = \"1h\"\n\n\
             {table}{server}\n\
             [[label]]\ntools = [\"svc.*\"]\nadd = []\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            table = svc.table(),
        );
        // The lock pins `svc`'s tools, so none is quarantined as new.
        let path = dir.path().join("callgate.toml");
        match &svc {
            Svc::Stdio(_) => callgate_testkit::home::write_config(&path, &config),
            Svc::Http(server, ..) => {
                callgate_testkit::home::write_config_with(&path, &config, &[("svc", server)]);
            }
        }
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = self.prepared(env!("CARGO_BIN_EXE_callgate"));
        command.args(args);
        command
    }

    /// `program` in the setup's directory, with its environment only.
    fn prepared(&self, program: &str) -> Command {
        let dir = self.path();
        let mut command = Command::new(program);
        command
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .envs(crate::approval_flows::Setup::env())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        command
    }

    /// `serve --stdio` with `env`, and a 2026-07-28 client of it.
    async fn serve(&self, env: &[(&str, String)]) -> (Child, Client) {
        let (child, transport) = self.serve_transport(env);
        (child, handshake(transport).await)
    }

    /// As [`Setup::serve`], for a client that answers `input_required`.
    async fn serve_answering(&self, env: &[(&str, String)]) -> (Child, Answering) {
        let (child, transport) = self.serve_transport(env);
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

    fn serve_transport(
        &self,
        env: &[(&str, String)],
    ) -> (
        Child,
        impl rmcp::transport::Transport<RoleClient, Error = std::io::Error> + 'static,
    ) {
        let mut child = self
            .command(&["serve", "--stdio"])
            .envs(env.iter().map(|(key, value)| (*key, value.as_str())))
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        (child, transport)
    }
    async fn approve(&self, id: &str) {
        let run = self
            .command(&["approvals", "approve", id])
            .stdin(Stdio::null())
            .output()
            .await
            .expect("approve");
        assert!(run.status.success(), "approve {id}");
    }

    /// The one request pending, which is a plan's.
    async fn the_plan(&self) -> Value {
        let run = self
            .command(&["approvals", "list", "--json"])
            .stdin(Stdio::null())
            .output()
            .await
            .expect("callgate");
        let pending: Value = serde_json::from_slice(&run.stdout).expect("JSON");
        let pending = pending.as_array().cloned().unwrap_or_default();
        assert_eq!(pending.len(), 1, "not one request: {pending:?}");
        assert_eq!(pending[0]["kind"], "plan", "{pending:?}");
        pending[0].clone()
    }

    /// `(ping, refund)` calls made downstream.
    fn made(&self) -> (usize, usize) {
        (self.svc.called("ping"), self.svc.called("refund"))
    }
}

/// A 2026-07-28 client over `transport`, to `serve`.
async fn handshake(
    transport: impl rmcp::transport::Transport<RoleClient, Error = std::io::Error> + 'static,
) -> Client {
    tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio")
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

fn execute(code: &str, conversation: Option<&str>) -> CallToolRequestParams {
    params("execute_code", json!({"code": code}), conversation)
}

async fn call(client: &Client, conversation: Option<&str>, tool: &str, arguments: Value) -> Value {
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(params(tool, arguments, conversation)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}: did `serve` end?"));
    serde_json::to_value(answer).expect("json")
}

/// `execute_code` of `code` in `conversation`, no plan request answered.
async fn send(client: &Client, conversation: Option<&str>, code: &str) -> Value {
    call(client, conversation, "execute_code", json!({"code": code})).await
}

/// `params` sent once by a client that answers: its response, within
/// [`AT_ONCE`].
async fn at_once(client: &Answering, params: CallToolRequestParams) -> CallToolResponse {
    tokio::time::timeout(AT_ONCE, client.peer().call_tool_once(params))
        .await
        .unwrap_or_else(|_| panic!("no answer within {AT_ONCE:?}"))
        .unwrap_or_else(|e| panic!("tools/call: {e}: did `serve` end?"))
}

fn code_of(answer: &Value) -> &str {
    answer["structuredContent"]["code"]
        .as_str()
        .unwrap_or_default()
}

fn output(answer: &Value) -> &str {
    answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default()
}

/// The run an `approval_pending` answer names, and the request ids it lists.
fn pending_run(answer: &Value) -> (String, Vec<String>) {
    assert_eq!(code_of(answer), "approval_pending", "{answer}");
    let details = &answer["structuredContent"]["details"];
    let run = details["run_id"]
        .as_str()
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned();
    let ids = match details["approvals"].as_array() {
        Some(open) => open
            .iter()
            .filter_map(|o| o["approval_id"].as_str().map(str::to_owned))
            .collect(),
        None => details["approval_id"]
            .as_str()
            .map(|id| vec![id.to_owned()])
            .unwrap_or_default(),
    };
    (run, ids)
}

/// The answer was run `run_id`'s own, run to its end.
fn ran(answer: &Value, run_id: &str) {
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        answer["structuredContent"]["run_id"],
        json!(run_id),
        "{answer}"
    );
    assert!(output(answer).contains("done"), "{answer}");
}

/// `arrays` arrays nested around a number: `[[1]]` for 2.
fn nested(arrays: usize) -> Value {
    (0..arrays).fold(json!(1), |inner, _| json!([inner]))
}

/// The answer is the downstream tool's result `text`, not an error.
fn answered(answer: &Value, text: &str) {
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(answer.to_string().contains(text), "{answer}");
}

/// Waits until run `run_id` has a stored row: its plan's wait is stored.
async fn stored(setup: &Setup, run_id: &str) {
    let deadline = Instant::now() + AT_ONCE;
    loop {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
            )
            .await
            .expect("open the store");
        let rows: Vec<(String,)> = sqlx::query_as("SELECT run_id FROM suspended")
            .fetch_all(&pool)
            .await
            .expect("suspended runs");
        pool.close().await;
        if rows.iter().any(|(row,)| row == run_id) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "run {run_id}'s plan wait was not stored: {rows:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn stop<C>(mut child: Child, client: C) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// A run stored waiting for `script`'s plan, approved, with `serve` gone:
/// the run, ready for a second `serve` to resume.
async fn approved_after_a_restart(setup: &Setup, script: &str) -> String {
    let (child, client) = setup.serve(&[]).await;
    let (run, plan) = pending_run(&send(&client, Some("c1"), script).await);
    setup.approve(&plan[0]).await;
    let answer = call(&client, Some("c1"), "resume_run", json!({"run_id": run})).await;
    stop(child, client).await;
    let (same, requests) = pending_run(&answer);
    assert_eq!(same, run, "{answer}");
    setup.approve(&requests[0]).await;
    run
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_the_identical_script_joins_its_approved_run_on_half_the_worker_stack() {
    // The row #783 measured: the identical script, sent again once its
    // plan is approved, joins the stored run, which runs inside that
    // request to its end.
    let setup = Setup::new(Svc::stdio(), TERMINAL);
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), PLANNED).await);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), PLANNED).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert_eq!(setup.made(), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_resume_by_replay_runs_on_half_the_worker_stack() {
    // A second `serve` resumes the run: `svc.ping` is replayed from the
    // journal, not sent, and the refund is the run's first call made live.
    let setup = Setup::new(Svc::stdio(), TERMINAL);
    let run = approved_after_a_restart(&setup, SCRIPT).await;
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let resumed = call(&client, Some("c1"), "resume_run", json!({"run_id": run})).await;
    stop(child, client).await;
    ran(&resumed, &run);
    assert_eq!(setup.made(), (1, 1), "the ping was sent again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_786_a_resume_that_meets_the_load_in_flight_runs_on_half_the_worker_stack() {
    // CON-001 (#485): the row above, with the load at `serve`'s start in
    // flight when the resume comes. `svc` holds each listing 3 s; the
    // resume is sent once `svc` has the second `serve`'s first listing
    // request, the load's, and before it could answer it (by order: the
    // send against that arrival plus the hold). The resumed run's call
    // waits for the load's listing of `svc` and takes it, from the deepest
    // point of that path, on half the worker stack: `svc` is listed once by
    // the second `serve`.
    // On a slow machine the replay may outlast the hold, and the call then
    // takes a listing already kept: the row passes without meeting the
    // listing in flight (note 3 of 8269736725).
    const HOLD_MS: u64 = 3_000;
    let setup = Setup::new(Svc::stdio_holding_listings(HOLD_MS), TERMINAL);
    let run = approved_after_a_restart(&setup, SCRIPT).await;
    let Svc::Stdio(mock) = &setup.svc else {
        unreachable!("a stdio svc")
    };
    let arrivals = || -> Vec<u64> {
        mock.requests()
            .iter()
            .filter(|r| r.method == "tools/list")
            .map(|r| r.received_unix_ms.expect("its arrival"))
            .collect()
    };
    let before = arrivals().len();
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while arrivals().len() == before && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let sent = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_millis();
    let resumed = call(&client, Some("c1"), "resume_run", json!({"run_id": run})).await;
    let listed = arrivals();
    stop(child, client).await;
    let load = *listed.get(before).expect("the load did not list svc");
    assert!(
        u64::try_from(sent).expect("ms") < load + HOLD_MS,
        "the resume was sent after the load's listing could be answered"
    );
    ran(&resumed, &run);
    assert_eq!(setup.made(), (1, 1), "the ping was sent again");
    assert_eq!(
        listed.len() - before,
        1,
        "the second serve listed svc other than once: the resumed call did not take the \
         load's listing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_resume_by_replay_calls_an_http_server_on_half_the_worker_stack() {
    // As the row above, with `svc` over Streamable HTTP: the refund goes
    // out on the connection this `serve` made when the request listed
    // `svc`. That connection, once made, stays until `serve` stops it, so
    // no call of the run connects again. When a renewed session is a new
    // connection to callgate (#787), the call that reconnects joins these
    // rows.
    let setup = Setup::new(Svc::http().await, TERMINAL);
    let run = approved_after_a_restart(&setup, SCRIPT).await;
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let resumed = call(&client, Some("c1"), "resume_run", json!({"run_id": run})).await;
    stop(child, client).await;
    ran(&resumed, &run);
    assert_eq!(setup.made(), (1, 1), "the ping was sent again");
    setup.svc.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_plans_retry_runs_its_script_on_half_the_worker_stack() {
    // A 2026-07-28 client retries with the plan's approval: the script
    // runs inside the retry, under the plan, to its end.
    use crate::approval_mcp::{approve, input_required, retry, the_request};
    let setup = Setup::new(Svc::stdio(), MCP_AND_TERMINAL);
    let (child, client) = setup.serve_answering(&on_half_the_stack()).await;
    let asked = input_required(at_once(&client, execute(PLANNED, Some("c1"))).await);
    let (_, state) = the_request(&asked);
    let run = setup.the_plan().await["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();
    stored(&setup, &run).await;
    let retried = at_once(
        &client,
        retry(execute(PLANNED, Some("c1")), &state, approve()),
    )
    .await;
    stop(child, client).await;
    let retried = serde_json::to_value(crate::approval_mcp::complete(retried)).expect("json");
    ran(&retried, &run);
    assert_eq!(setup.made(), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_783_a_joined_runs_first_call_starts_a_stdio_server_on_half_the_worker_stack() {
    // The first row's run, with `svc`'s process killed while the run waits
    // and its listing kept: the joined request lists nothing, so the run's
    // first call starts `svc` again, from the deepest point of that path.
    let setup = Setup::listing_kept(Svc::stdio(), TERMINAL);
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), PLANNED).await);
    let Svc::Stdio(mock) = &setup.svc else {
        unreachable!("a stdio svc")
    };
    let started = mock.pids();
    assert_eq!(started.len(), 1, "svc started once: {started:?}");
    mock.kill(started[0]);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), PLANNED).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert_eq!(setup.made(), (1, 1));
    assert_eq!(mock.pids().len(), 2, "svc was not started again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_783_a_joined_runs_lookup_starts_its_stopped_stdio_server_on_half_the_worker_stack()
{
    // A joined run's own lookup starts a server (8254778523 on #789). `svc`
    // says its tools changed, with the same tools, as it answers each
    // listing, so each call's lookup finds the epoch moved and lists `svc`
    // again, on the run's stack. The run's second call crashes `svc` before
    // it is answered; its failure reaches the run only once `serve` has seen
    // the connection end, and the script catches it. The refund's lookup
    // then lists `svc`, and that listing starts it. The first call's
    // argument is nested as deep as a run takes a value
    // (`callgate_proto::MAX_VALUE_DEPTH`, #788).
    let deepest = callgate_proto::MAX_VALUE_DEPTH;
    let scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": tools(),
            "revision": "2025-11-25",
            "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"}},
            "list_changed_with_each_listing": true,
            "crash": {"after_calls": 1, "exit_code": 3}
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let setup = Setup::new(Svc::Stdio(StdioMock::new(&scenario)), TERMINAL);
    // The refund's argument is written out, so the approved plan binds it
    // and the refund is not asked about again; a debug build's script
    // parser refuses a written-out value nested past 30 levels, so the
    // nesting is on the first call, as in the guard row below.
    let script = format!(
        "x = 1\nfor _ in range({deepest}):\n    x = [x]\nsvc.ping(order=x)\n\
         try:\n    svc.ping()\nexcept Exception:\n    print('gone')\n\
         svc.refund(order='o-1')\nprint('done')\n"
    );
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), &script).await);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), &script).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert!(joined.to_string().contains("gone"), "{joined}");
    assert_eq!(setup.made(), (2, 1));
    let Svc::Stdio(mock) = &setup.svc else {
        unreachable!("a stdio svc")
    };
    assert_eq!(mock.pids().len(), 2, "svc was not started again");
    // The second process was listed after the crash and before the refund:
    // its start came from the refund's lookup, not from its connection.
    let methods: Vec<String> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/list" || r.method == "tools/call")
        .map(|r| format!("{} {}", r.method, r.tool.unwrap_or_default()))
        .collect();
    let crashed = methods.iter().rposition(|m| m == "tools/call ping");
    let refund = methods.iter().position(|m| m == "tools/call refund");
    let (Some(crashed), Some(refund)) = (crashed, refund) else {
        panic!("all three calls were made: {methods:?}")
    };
    assert!(
        methods[crashed..refund]
            .iter()
            .any(|m| m.starts_with("tools/list")),
        "svc was not listed between the crash and the refund: {methods:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_783_a_direct_calls_lookup_makes_the_first_http_connection_on_half_the_worker_stack()
 {
    // A direct call that comes before any listing looks its tool up, and
    // the lookup lists `svc` on the request's own stack: here that makes
    // callgate's first connection to an HTTP server. By code mode's
    // `call_tool` and by passthrough, each argument at its cap.
    let cases = [
        (
            "code",
            "call_tool",
            json!({"tool": "svc.ping", "arguments": {"order": nested(MESSAGE_NESTING - 4)}}),
        ),
        (
            "passthrough",
            "svc__ping",
            json!({"order": nested(MESSAGE_NESTING - 3)}),
        ),
    ];
    for (mode, tool, arguments) in cases {
        // `load = "first_use"` (CON-001, #485; 8268530240 on #786): with the
        // load at `serve`'s start, the load would make that connection, and
        // the call would take its listing.
        let setup = Setup::with(
            Svc::http().await,
            mode,
            TERMINAL,
            "\n[servers]\nload = \"first_use\"\n",
        );
        let (child, client) = setup.serve(&on_half_the_stack()).await;
        assert_eq!(
            setup.svc.requests(),
            0,
            "{mode}: svc was reached before the call"
        );
        let answer = call(&client, Some("c1"), tool, arguments).await;
        stop(child, client).await;
        answered(&answer, "pong");
        let Setup { svc, .. } = setup;
        svc.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_787_a_joined_runs_call_that_meets_an_ended_session_on_half_the_worker_stack() {
    // A joined run's first call is answered 404 for its session (#787), so
    // its tool is checked on a new connection and it is sent again, all
    // inside the joined request. Its argument is nested as deep as a run
    // takes it; the listing is kept, so the call meets the 404 itself.
    let deepest = callgate_proto::MAX_VALUE_DEPTH;
    let setup = Setup::listing_kept(Svc::http_with_sessions().await, TERMINAL);
    let script = format!(
        "x = 1\nfor _ in range({deepest}):\n    x = [x]\nsvc.ping(order=x)\n\
         svc.refund(order='o-1')\nprint('done')\n"
    );
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), &script).await);
    setup.svc.end_session().await;
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), &script).await;
    // The run connected anew.
    setup.svc.end_session().await;
    stop(child, client).await;
    ran(&joined, &run);
    // The ping has two POSTs, one refused, and ran once.
    assert_eq!(setup.made(), (2, 1));
    assert_eq!((setup.svc.ran("ping"), setup.svc.ran("refund")), (1, 1));
    let Setup { svc, .. } = setup;
    svc.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_787_direct_calls_at_their_caps_that_meet_an_ended_session_on_half_the_worker_stack()
 {
    // The same of a direct call, by code mode's `call_tool` and by
    // passthrough: `svc.ping`, allowed and sent at once; and `svc.refund`,
    // asked about, stored, approved and sent again. Each argument is at its
    // cap, and each call meets the 404 itself.
    let cases = [
        ("code", MESSAGE_NESTING - 4),
        ("passthrough", MESSAGE_NESTING - 3),
    ];
    for (mode, deepest) in cases {
        let kept = "listing_ttl_min = \"1h\"\n";
        let setup = Setup::with(Svc::http_with_sessions().await, mode, TERMINAL, kept);
        let (child, client) = setup.serve(&on_half_the_stack()).await;
        let to = async |tool: &str, order: Value| {
            let arguments = json!({"order": order});
            let (tool, arguments) = match mode {
                "code" => (
                    "call_tool".to_owned(),
                    json!({"tool": format!("svc.{tool}"), "arguments": arguments}),
                ),
                _ => (format!("svc__{tool}"), arguments),
            };
            call(&client, Some("c1"), &tool, arguments).await
        };
        answered(&to("ping", json!(1)).await, "pong");
        setup.svc.end_session().await;
        let pinged = to("ping", nested(deepest)).await;
        let first = to("refund", nested(ASKED_NESTING - 1)).await;
        let (_, requests) = pending_run(&first);
        setup.approve(&requests[0]).await;
        setup.svc.end_session().await;
        let again = to("refund", nested(ASKED_NESTING - 1)).await;
        setup.svc.end_session().await;
        stop(child, client).await;
        answered(&pinged, "pong");
        answered(&again, "refunded");
        // One POST of each call at its cap was refused.
        assert_eq!(setup.made(), (3, 2), "{mode}");
        let ran = (setup.svc.ran("ping"), setup.svc.ran("refund"));
        assert_eq!(ran, (2, 1), "{mode}");
        let Setup { svc, .. } = setup;
        svc.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_787_a_joined_runs_send_starts_its_stopped_stdio_server_on_half_the_worker_stack() {
    // A stdio server that stops after a joined run's call was decided and
    // before it is sent (8253056035 on #791): the send starts it, on the
    // run's stack, and the call's tool is checked before it goes out. `svc`
    // takes one request at a time and crashes on its third call. The third
    // call and the refund are of one batch, decided together, so the refund
    // waits for the slot while `svc` crashes. The last call waits for it in
    // turn, so the refund is made before the run ends.
    let deepest = callgate_proto::MAX_VALUE_DEPTH;
    let scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": tools(),
            "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"}},
            "crash": {"after_calls": 2, "exit_code": 3}
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let keys = "listing_ttl_min = \"1h\"\nconcurrency = 1\n";
    let svc = Svc::Stdio(StdioMock::new(&scenario));
    let setup = Setup::with(svc, "code", TERMINAL, keys);
    let script = format!(
        "import asyncio\nx = 1\nfor _ in range({deepest}):\n    x = [x]\n\
         svc.ping(order=x)\nsvc.ping()\n\
         try:\n    await asyncio.gather(svc.ping(), svc.refund(order='o-1'))\n\
         except Exception:\n    print('gone')\nsvc.ping()\nprint('done')\n"
    );
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), &script).await);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), &script).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert!(joined.to_string().contains("gone"), "{joined}");
    assert_eq!(setup.made(), (4, 1));
    let Svc::Stdio(mock) = &setup.svc else {
        unreachable!("a stdio svc")
    };
    assert_eq!(mock.pids().len(), 2, "svc was not started again");
    // The refund was decided before `svc` crashed: its start and the
    // listing after it are the send's and its check's.
    let entries = crate::support::journal_entries(setup.path()).await;
    let at = |kind: EntryKind, sequence: u64| {
        entries
            .iter()
            .position(|e| e.run_id == run && e.kind == kind && e.data["sequence"] == sequence)
            .unwrap_or_else(|| panic!("no {kind:?} of call {sequence}: {entries:?}"))
    };
    let (crashed, refund) = (3, 4);
    assert!(
        at(EntryKind::Decision, refund) < at(EntryKind::Result, crashed),
        "the refund was decided after svc crashed: {entries:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_783_a_joined_runs_first_call_starts_a_stdio_server_on_the_stack_serve_sets() {
    // The row above on the stack `serve` sets itself, no hook: the start
    // inside the run must not abort `serve` as it is shipped. On main a
    // debug build needed 2,168 KiB here, over the 2 MiB default (#783).
    let setup = Setup::listing_kept(Svc::stdio(), TERMINAL);
    let (child, client) = setup.serve(&[]).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), PLANNED).await);
    let Svc::Stdio(mock) = &setup.svc else {
        unreachable!("a stdio svc")
    };
    let started = mock.pids();
    assert_eq!(started.len(), 1, "svc started once: {started:?}");
    mock.kill(started[0]);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), PLANNED).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert_eq!(setup.made(), (1, 1));
    assert_eq!(mock.pids().len(), 2, "svc was not started again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_arguments_and_a_result_nested_as_deep_as_a_run_takes_on_half_the_worker_stack()
{
    // The first row's path with its input nested as deep as the run
    // takes it: `svc.ping`'s argument and the refund's result each at the
    // limit of a value either side sends (`callgate_proto::MAX_VALUE_DEPTH`;
    // a deeper argument is refused in the worker, and a deeper result is an
    // error of its call, #788). The gate, the journal and the redactor walk
    // both inside the run.
    let deepest = callgate_proto::MAX_VALUE_DEPTH;
    let mut result = json!(1);
    for _ in 1..deepest {
        result = json!([result]);
    }
    let setup = Setup::new(
        Svc::stdio_answering(json!({"json": {"a": result}})),
        TERMINAL,
    );
    let script = format!(
        "x = 1\nfor _ in range({deepest}):\n    x = [x]\nsvc.ping(order=x)\n\
         svc.refund(order='o-1')\nprint('done')\n"
    );
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), &script).await);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), &script).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert_eq!(setup.made(), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_passthrough_call_asked_about_resumes_with_arguments_at_their_cap_on_half_the_worker_stack()
 {
    // Passthrough: `svc__refund` is asked about, stored as a one-call run
    // under `short_wait` 0 s, approved, then sent again, so the stored run
    // is claimed and its call made inside that request. Its one argument
    // nests as deep as a call a person is asked about may: the arguments
    // object is one of those levels.
    let setup = Setup::passthrough(Svc::stdio(), TERMINAL);
    let arguments = json!({"order": nested(ASKED_NESTING - 1)});
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let first = call(&client, Some("c1"), "svc__refund", arguments.clone()).await;
    let (_, requests) = pending_run(&first);
    setup.approve(&requests[0]).await;
    let again = call(&client, Some("c1"), "svc__refund", arguments).await;
    stop(child, client).await;
    answered(&again, "refunded");
    assert_eq!(setup.made(), (0, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_passthrough_call_allowed_at_once_with_arguments_at_their_cap_on_half_the_worker_stack()
 {
    // Passthrough: `svc__ping` is allowed and sent at once, its one
    // argument nested as deep as a client's message can carry it. Its
    // answer is the server's: the mock's record of so deep a call is past
    // what serde_json reads back, so the record is not read.
    let setup = Setup::passthrough(Svc::stdio(), TERMINAL);
    let arguments = json!({"order": nested(MESSAGE_NESTING - 3)});
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let answer = call(&client, Some("c1"), "svc__ping", arguments).await;
    stop(child, client).await;
    answered(&answer, "pong");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_call_tool_with_arguments_at_their_caps_on_half_the_worker_stack() {
    // Code mode's `call_tool`, a guard on that path: `svc.ping` allowed,
    // its argument as deep as a client's message carries it (the message,
    // its `params`, `call_tool`'s arguments and the call's arguments are
    // four levels); then `svc.refund` asked about, stored, approved and
    // sent again, its argument as deep as a call asked about may nest.
    let setup = Setup::new(Svc::stdio(), TERMINAL);
    let ping = json!({"tool": "svc.ping", "arguments": {"order": nested(MESSAGE_NESTING - 4)}});
    let refund = json!({"tool": "svc.refund",
                        "arguments": {"order": nested(ASKED_NESTING - 1)}});
    let (child, client) = setup.serve(&on_half_the_stack()).await;
    let pinged = call(&client, Some("c1"), "call_tool", ping).await;
    let first = call(&client, Some("c1"), "call_tool", refund.clone()).await;
    let (_, requests) = pending_run(&first);
    setup.approve(&requests[0]).await;
    let again = call(&client, Some("c1"), "call_tool", refund).await;
    stop(child, client).await;
    answered(&pinged, "pong");
    answered(&again, "refunded");
    assert_eq!(setup.made(), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_rust_min_stack_does_not_lower_the_worker_stack() {
    // `RUST_MIN_STACK` may raise the stack of `serve`'s runtime threads, as
    // `serve_panics` does, and does not lower it: on 64 KiB of it, with no
    // hook, the first row's path runs to its end.
    let setup = Setup::new(Svc::stdio(), TERMINAL);
    let (child, client) = setup
        .serve(&[("RUST_MIN_STACK", (64 * 1024).to_string())])
        .await;
    let (run, requests) = pending_run(&send(&client, Some("c1"), PLANNED).await);
    setup.approve(&requests[0]).await;
    let joined = send(&client, Some("c1"), PLANNED).await;
    stop(child, client).await;
    ran(&joined, &run);
    assert_eq!(setup.made(), (1, 1));
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_783_a_worker_stack_too_small_for_the_path_aborts_serve_and_says_so() {
    // The hook takes effect, so the rows above do not pass on a stack it
    // left as it was: on 64 KiB, the first script's path overflows its
    // worker's stack, and `serve` aborts with the runtime's message. A
    // core file is not written (`ulimit -c 0`).
    use std::os::unix::process::ExitStatusExt as _;
    let setup = Setup::new(Svc::stdio(), TERMINAL);
    let mut command = setup.prepared("/bin/sh");
    command
        .arg("-c")
        .arg("ulimit -c 0 && exec \"$0\" serve --stdio")
        .arg(env!("CARGO_BIN_EXE_callgate"))
        .env("CALLGATE_TEST_WORKER_STACK", (64 * 1024).to_string())
        .stdin(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("start callgate serve");
    let mut stderr = child.stderr.take().expect("stderr");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let handshake = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake or end in time");
    if let Ok(client) = handshake {
        let _ = tokio::time::timeout(LIMIT, client.call_tool(execute(PLANNED, Some("c1")))).await;
        drop(client);
    }
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .expect("serve ended")
        .expect("its status");
    let mut said = String::new();
    tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut said)
        .await
        .expect("stderr");
    assert_eq!(status.signal(), Some(6), "not aborted: {status:?}\n{said}");
    assert!(said.contains("has overflowed its stack"), "{said}");
}

#[test]
fn app_006_783_the_rows_run_on_half_the_stack_serve_sets() {
    // `WORKER_STACK` is a product of integer literals, as `4 * 1024 * 1024`.
    let source =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/runtime.rs"))
            .expect("runtime.rs");
    let line = source
        .lines()
        .find(|line| line.contains("const WORKER_STACK: usize ="))
        .expect("runtime.rs names the worker stack `WORKER_STACK`");
    let value = line
        .split_once('=')
        .and_then(|(_, value)| value.trim().strip_suffix(';'))
        .expect("`const WORKER_STACK: usize = <value>;`");
    let bytes: usize = value
        .split('*')
        .map(|factor| {
            factor
                .trim()
                .replace('_', "")
                .parse::<usize>()
                .unwrap_or_else(|_| panic!("not an integer literal: {factor}"))
        })
        .product();
    assert_eq!(HALF_WORKER_STACK * 2, bytes, "{line}");
}
