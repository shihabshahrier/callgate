//! #787: what a call and a listing do when their server ended its HTTP
//! session (the ruling 8252908544 and the read 8253056035 on #791).
//!
//! A `tools/call` whose own POST, carrying a session id, is answered 404 was
//! not made. callgate connects anew, lists the server, checks the tool
//! against its pin and against the definition the call was decided with, and
//! sends the call once on the new session. A call whose server's listing
//! epoch moved before its first POST takes the same check. So a call has two
//! checks and two POSTs at most, and nothing but that 404 brings a second
//! POST. A listing that meets the 404 is asked for again, once.
//!
//! The server is [`Svc`], a stand-in over raw HTTP: each row says what the
//! server does with each POST, which a real server library would not let it.

use std::collections::VecDeque;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_journal::EntryKind;
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;

use crate::support::{callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);

// --- the server ---------------------------------------------------------------------------------

/// What the server does with one POST of a `tools/call` or a `tools/list`.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fate {
    /// Answers it.
    Answers,
    /// Ends the session: HTTP 404, and the request is not taken.
    Ends,
    /// Answers it once the row says so ([`Svc::release`]).
    Held,
    /// Another status, and nothing said of whether the call ran. A redirect
    /// leads to another origin, which callgate does not follow.
    Status(u16),
    /// Takes it and never answers.
    Hangs,
    /// Takes it and closes the connection.
    Cuts,
    /// Takes it and opens an event stream that ends with no answer; the GET
    /// that asks for the rest is answered 404.
    Stream,
    /// Takes it and opens an event stream with one event callgate cannot
    /// read ([`UNREADABLE`]), and never answers.
    Unreadable,
}

/// An event that is not JSON and names no request (#453).
const UNREADABLE: &str = "data: svc: starting\n\n";

#[derive(Default)]
struct State {
    /// The tools it lists.
    tools: Vec<Value>,
    /// How long a listing may be kept, in milliseconds: 0, and each request
    /// lists the server again.
    ttl_ms: u64,
    /// How long it takes over a listing, and over the 404 of a call.
    list_takes: Duration,
    ended_takes: Duration,
    /// The 404 of a call waits, as [`Fate::Held`] does.
    ended_held: bool,
    /// No session at all: no answer names one.
    sessionless: bool,
    /// The session it knows, and how many it has given.
    session: Option<usize>,
    given: usize,
    /// What it does with the next POSTs; answered, once empty.
    calls: VecDeque<Fate>,
    lists: VecDeque<Fate>,
    /// Whether what is held is answered now, and how many requests came: a
    /// row waits for either, so what it needs in order is.
    released: watch::Sender<bool>,
    /// Whether the request being answered is held.
    holding: bool,
    requests: watch::Sender<usize>,
    /// Every request, as `<method or tool> s<session>`, and `ran <tool>` for
    /// each call it ran.
    log: Vec<String>,
}

struct Svc {
    url: String,
    state: Arc<Mutex<State>>,
}

fn tool(name: &str, description: &str) -> Value {
    json!({"name": name, "description": description, "inputSchema": {"type": "object"}})
}

/// The tools as the lock pins them.
fn pinned() -> Vec<Value> {
    vec![
        tool("drop", "The drop tool."),
        tool("ping", "The ping tool."),
        tool("refund", "The refund tool."),
    ]
}

impl Svc {
    async fn start() -> Svc {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let state = Arc::new(Mutex::new(State {
            tools: pinned(),
            ..State::default()
        }));
        let held = state.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(one_request(stream, held.clone()));
            }
        });
        Svc { url, state }
    }

    fn with<T>(&self, change: impl FnOnce(&mut State) -> T) -> T {
        change(&mut self.state.lock().expect("the state"))
    }

    /// Ends the session now, as a server does after an idle limit.
    fn end_session(&self) {
        let ended = self.with(|state| state.session.take());
        assert!(ended.is_some(), "the server had no session");
    }

    fn logged(&self, what: &str) -> usize {
        self.with(|state| state.log.iter().filter(|line| *line == what).count())
    }

    /// The POSTs of `method` (a tool's name for a call), in any session.
    fn posts(&self, method: &str) -> usize {
        let start = format!("{method} s");
        self.with(|state| {
            state
                .log
                .iter()
                .filter(|line| line.starts_with(&start))
                .count()
        })
    }

    fn log(&self) -> Vec<String> {
        self.with(|state| state.log.clone())
    }

    /// Answers what is held, now and from now on.
    fn release(&self) {
        self.with(|state| state.released.send_replace(true));
    }

    /// Waits until the server has seen what `seen` looks for, by the
    /// requests that come.
    async fn until(&self, what: &str, seen: impl Fn(&Svc) -> bool) {
        let mut requests = self.with(|state| state.requests.subscribe());
        let met = async {
            while !seen(self) {
                requests.changed().await.expect("the server runs");
            }
        };
        if tokio::time::timeout(LIMIT, met).await.is_err() {
            panic!("the server did not see {what}: {:?}", self.log());
        }
    }
}

/// Answers the one request of a connection.
async fn one_request(stream: tokio::net::TcpStream, state: Arc<Mutex<State>>) {
    let mut stream = BufReader::new(stream);
    let (mut head, mut length) = (String::new(), 0);
    while stream.read_line(&mut head).await.is_ok_and(|read| read > 2) {
        let line = head.lines().last().unwrap_or("").to_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().expect("a length");
        }
    }
    let mut body = vec![0; length];
    if stream.read_exact(&mut body).await.is_err() {
        return;
    }
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let session = head.lines().find_map(|line| {
        line.to_lowercase()
            .strip_prefix("mcp-session-id: s")
            .and_then(|id| id.trim().parse::<usize>().ok())
    });
    let (answer, takes, held) = {
        let mut state = state.lock().expect("the state");
        state.holding = false;
        let answer = answer(&request, session, &mut state);
        let ended = request["method"] == "tools/call" && matches!(answer, Some((404, ..)));
        let held = state.holding || (state.ended_held && ended);
        state.requests.send_modify(|requests| *requests += 1);
        let takes = match (request["method"].as_str(), &answer) {
            (Some("tools/list"), _) => state.list_takes,
            (Some("tools/call"), Some((404, ..))) => state.ended_takes,
            _ => Duration::ZERO,
        };
        (answer, takes, held.then(|| state.released.subscribe()))
    };
    if let Some(mut released) = held {
        let _ = released.wait_for(|released| *released).await;
    }
    tokio::time::sleep(takes).await;
    let Some((status, kind, session, body)) = answer else {
        // Held open, unanswered, until the client goes.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        return;
    };
    if status == 0 {
        return;
    }
    let session = session.map_or(String::new(), |id| format!("Mcp-Session-Id: s{id}\r\n"));
    let location = if (300..400).contains(&status) {
        "Location: http://127.0.0.1:9/mcp\r\n"
    } else {
        ""
    };
    if body == UNREADABLE {
        let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
        let _ = stream.write_all(format!("{head}{body}").as_bytes()).await;
        // Held open until the client goes.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        return;
    }
    let answer = format!(
        "HTTP/1.1 {status} Said\r\n{session}{location}Content-Type: {kind}\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    // The client may have gone.
    let _ = stream.write_all(answer.as_bytes()).await;
}

type Answer = (u16, &'static str, Option<usize>, String);

/// The answer to `request` in `session`: `None` for none at all, status 0
/// for a connection that is cut.
fn answer(request: &Value, session: Option<usize>, state: &mut State) -> Option<Answer> {
    const JSON: &str = "application/json";
    let result = |result: Value| {
        let body = json!({"jsonrpc": "2.0", "id": request["id"], "result": result});
        Some((200, JSON, None, body.to_string()))
    };
    let empty = |status: u16| Some((status, JSON, None, String::new()));
    let method = match request["method"].as_str() {
        // A GET: the event stream, or the rest of one. In a session it is
        // always answered 404, so every row here also shows that this 404
        // ends nothing.
        None if session.is_some() => return empty(404),
        None => return empty(405),
        Some("server/discover") => return empty(400),
        Some("initialize") => {
            let named = (!state.sessionless).then(|| {
                state.given += 1;
                state.session = Some(state.given);
                state.given
            });
            state.log.push("initialize".into());
            let (status, kind, _, body) = result(json!({
                "protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                "serverInfo": {"name": "svc", "version": "1"}
            }))?;
            return Some((status, kind, named, body));
        }
        Some("tools/call") => request["params"]["name"].as_str().unwrap_or("?").to_owned(),
        Some(method) => method.to_owned(),
    };
    let is_call = request["method"] == "tools/call";
    if !is_call && method != "tools/list" {
        return empty(202);
    }
    state
        .log
        .push(format!("{method} s{}", session.unwrap_or_default()));
    if !state.sessionless && session != state.session {
        return empty(404);
    }
    let fate = if is_call {
        state.calls.pop_front()
    } else {
        state.lists.pop_front()
    };
    match fate {
        Some(Fate::Ends) => {
            state.session = None;
            return empty(404);
        }
        Some(Fate::Status(status)) => return empty(status),
        Some(Fate::Hangs) => return None,
        Some(Fate::Cuts) => return empty(0),
        Some(Fate::Stream) => {
            return Some((
                200,
                "text/event-stream",
                None,
                "id: 1\nretry: 10\ndata: \n\n".into(),
            ));
        }
        Some(Fate::Unreadable) => {
            return Some((200, "text/event-stream", None, UNREADABLE.into()));
        }
        Some(Fate::Held) => state.holding = true,
        Some(Fate::Answers) | None => {}
    }
    if is_call {
        state.log.push(format!("ran {method}"));
        result(json!({"content": [{"type": "text", "text": format!("{method} done")}]}))
    } else {
        result(json!({"tools": state.tools, "ttlMs": state.ttl_ms}))
    }
}

// --- callgate -----------------------------------------------------------------------------------

struct Setup {
    dir: tempfile::TempDir,
    svc: Svc,
}

impl Setup {
    /// `svc` behind callgate in `mode`: `refund` asks a person, everything
    /// else is allowed; `keys` are TOML lines of `[server.svc]`.
    async fn new(mode: &str, short_wait: &str, keys: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = Svc::start().await;
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [approvals]\nchannels = [\"terminal\"]\nshort_wait = {short_wait:?}\ntimeout = \"1h\"\n\n\
             [server.svc]\nurl = {url:?}\n{keys}\n\n\
             [[label]]\ntools = [\"svc.*\"]\nadd = []\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n\n\
             [[rule]]\nid = \"refunds\"\ntools = [\"svc.refund\"]\nverdict = \"ask\"\n\n\
             [[rule]]\nid = \"bad\"\ntools = [\"svc.drop\"]\nwhen = \"args.bad == true\"\n\
             verdict = \"deny\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            url = svc.url,
        );
        std::fs::write(dir.path().join("callgate.toml"), config).expect("the config");
        let setup = Setup { dir, svc };
        setup.pin(&pinned());
        setup
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// Pins `tools` as `svc`'s, as an operator's `callgate tools approve`
    /// does.
    fn pin(&self, tools: &[Value]) {
        let tools = serde_json::from_value(json!(tools)).expect("the tools");
        let lock = callgate_testkit::home::lock_text(&[("svc".to_owned(), tools)]);
        std::fs::write(self.path().join("callgate.lock"), lock).expect("the lock");
    }

    /// Pins the tools of each of `servers`, all of them [`Svc`]s.
    fn pin_each(&self, servers: &[&str]) {
        let tools: Vec<rmcp::model::Tool> =
            serde_json::from_value(json!(pinned())).expect("the tools");
        let servers: Vec<_> = servers
            .iter()
            .map(|server| ((*server).to_owned(), tools.clone()))
            .collect();
        let lock = callgate_testkit::home::lock_text(&servers);
        std::fs::write(self.path().join("callgate.lock"), lock).expect("the lock");
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_LOG", "info")
            .envs(crate::approval_flows::Setup::env())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(dir.join("serve.stderr")).expect("stderr file"))
            .kill_on_drop(true)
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
        .unwrap_or_else(|error| panic!("serve did not start ({error}): {}", self.stderr()));
        (child, client)
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.path().join("serve.stderr")).unwrap_or_default()
    }

    fn approvals(&self, args: &[&str]) -> String {
        let mut all = vec!["approvals"];
        all.extend(args);
        let env = crate::approval_flows::Setup::env();
        let run = callgate_with_env(self.path(), self.path(), &env, &all);
        assert_eq!(run.code, Some(0), "{args:?}: {}", run.stderr);
        run.stdout
    }

    /// Waits for the one pending request, and gives its id.
    async fn pending(&self) -> String {
        let deadline = Instant::now() + LIMIT;
        loop {
            let listed: Value =
                serde_json::from_str(&self.approvals(&["list", "--json"])).expect("JSON");
            if let Some(id) = listed[0]["id"].as_str() {
                return id.to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "nothing pending: {}",
                self.stderr()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn approve(&self, id: &str) {
        self.approvals(&["approve", id]);
    }

    /// The decisions, and the results, journaled for calls of `tool`.
    async fn journaled(&self, tool: &str) -> (Vec<Value>, Vec<Value>) {
        let entries = journal_entries(self.path()).await;
        let of = |kind: EntryKind| {
            entries
                .iter()
                .filter(move |entry| entry.kind == kind)
                .map(|entry| (entry.run_id.clone(), entry.data.clone()))
                .collect::<Vec<_>>()
        };
        let calls: Vec<_> = of(EntryKind::Call)
            .into_iter()
            .filter(|(_, data)| data["tool"] == tool)
            .map(|(run, data)| (run, data["sequence"].clone()))
            .collect();
        let these = |kind| {
            of(kind)
                .into_iter()
                .filter(|(run, data)| calls.contains(&(run.clone(), data["sequence"].clone())))
                .map(|(_, data)| data)
                .collect()
        };
        (these(EntryKind::Decision), these(EntryKind::Result))
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// `tool` with `arguments`, in the background: the answer as JSON.
fn send(client: &Client, tool: &str, arguments: Value) -> tokio::task::JoinHandle<Value> {
    let (peer, tool) = (client.peer().clone(), tool.to_owned());
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    tokio::spawn(async move {
        let params = CallToolRequestParams::new(tool.clone()).with_arguments(arguments);
        let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
            .await
            .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
            .unwrap_or_else(|error| panic!("{tool}: {error}"));
        serde_json::to_value(answer).expect("json")
    })
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    send(client, tool, arguments).await.expect("the call")
}

/// A direct call of `svc.<tool>` in code mode.
async fn direct(client: &Client, tool: &str) -> Value {
    call(client, "call_tool", to(tool)).await
}

fn to(tool: &str) -> Value {
    json!({"tool": format!("svc.{tool}"), "arguments": {}})
}

fn details(answer: &Value) -> &Value {
    &answer["structuredContent"]["details"]
}

// --- one approval, one call ---------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Shape {
    /// A `call_tool` call that waits live for its answer.
    Live,
    /// A passthrough call, stored as a one-call run and made again.
    Stored,
    /// A script's call, in a run that was stored and is resumed.
    Resumed,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Met {
    /// The approved call is the first to meet the ended session.
    ByTheCall,
    /// Another call met it first, while the approved one still waited.
    ByAnother,
}

/// Criterion 1 of 8252908544: a call a person approved, whose server ended
/// the session during the wait, is made once on that one approval. The
/// journal has one decision and one outcome for it (criterion 6), and the
/// log says what happened.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_one_approval_makes_one_call_after_the_session_ended(
    #[values(Shape::Live, Shape::Stored, Shape::Resumed)] shape: Shape,
    #[values(Met::ByTheCall, Met::ByAnother)] met: Met,
) {
    let (mode, short_wait) = match shape {
        Shape::Live => ("code", "50s"),
        Shape::Stored => ("passthrough", "0s"),
        Shape::Resumed => ("code", "0s"),
    };
    let setup = Setup::new(mode, short_wait, "").await;
    // Its lookup takes the kept listing, so the call's POST meets the 404.
    setup.svc.with(|state| state.ttl_ms = 600_000);
    let (child, client) = setup.serve().await;

    let mut live = None;
    let mut run = String::new();
    let id = match shape {
        Shape::Live => {
            live = Some(send(&client, "call_tool", to("refund")));
            setup.pending().await
        }
        Shape::Stored => {
            let waits = call(&client, "svc__refund", json!({})).await;
            assert!(waits.to_string().contains("approval_pending"), "{waits}");
            setup.pending().await
        }
        Shape::Resumed => {
            // The loop keeps the call off the script's plan, so it asks when
            // it runs; the plan is approved first.
            let code = "svc.ping()\nfor _ in range(1):\n    print(svc.refund())\n";
            let waits = call(&client, "execute_code", json!({"code": code})).await;
            run = details(&waits)["run_id"]
                .as_str()
                .expect("a run")
                .to_owned();
            let plan = setup.pending().await;
            setup.approve(&plan);
            let waits = call(&client, "resume_run", json!({"run_id": run})).await;
            let id = setup.pending().await;
            assert_ne!(id, plan, "{waits}");
            id
        }
    };
    let before = setup.svc.logged("ran refund");
    setup.svc.end_session();
    if met == Met::ByAnother {
        let (tool, arguments) = match shape {
            Shape::Stored => ("svc__ping", json!({})),
            Shape::Live | Shape::Resumed => ("call_tool", to("ping")),
        };
        call(&client, tool, arguments).await;
    }
    setup.approve(&id);
    let answer = match (shape, live) {
        (Shape::Stored, _) => call(&client, "svc__refund", json!({})).await,
        (Shape::Resumed, _) => call(&client, "resume_run", json!({"run_id": run})).await,
        (Shape::Live, live) => live.expect("the call").await.expect("the call"),
    };
    stop(child, client).await;

    let log = setup.svc.log();
    assert!(
        answer.to_string().contains("refund done"),
        "{answer}\nsvc: {log:?}\n{}",
        setup.stderr()
    );
    assert_eq!(before, 0, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran refund"), 1, "svc: {log:?}");
    assert!(setup.svc.posts("refund") <= 2, "svc: {log:?}");
    let (decisions, results) = setup.journaled("svc.refund").await;
    let allows = decisions.iter().filter(|d| d["verdict"] == "allow");
    assert_eq!(allows.count(), 1, "{decisions:?}");
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["status"], "ok", "{results:?}");
    let entries = journal_entries(setup.path()).await;
    let asked: std::collections::BTreeSet<_> = entries
        .iter()
        .filter(|entry| entry.kind == EntryKind::Approval && entry.data["approval_id"] == *id)
        .map(|entry| entry.data["approval_id"].to_string())
        .collect();
    assert_eq!(asked.len(), 1, "{asked:?}");
    let listed: Value = serde_json::from_str(&setup.approvals(&["list", "--json"])).expect("JSON");
    assert_eq!(listed, json!([]), "asked again");
    if met == Met::ByTheCall {
        let line = "the server ended its session; the call went out on a new one";
        assert!(setup.stderr().contains(line), "{}", setup.stderr());
    }
}

// --- a call allowed at once ---------------------------------------------------------------------

/// Criterion 2: calls sent together that meet the same 404 are each made
/// once, and none is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_batch_that_meets_one_ended_session_is_made_once_each() {
    let setup = Setup::new("code", "50s", "").await;
    // The script takes the kept listing, so its calls meet the 404.
    setup.svc.with(|state| state.ttl_ms = 600_000);
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    setup.svc.end_session();
    let code = "import asyncio\nprint(await asyncio.gather(svc.ping(), svc.ping(), svc.ping()))\n";
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    stop(child, client).await;
    let log = setup.svc.log();
    let said = answer.to_string();
    assert!(setup.svc.logged("ping s1") > 1, "svc: {log:?}");
    assert!(said.contains("ping done"), "{answer}\nsvc: {log:?}");
    assert_eq!(setup.svc.logged("ran ping"), 4, "svc: {log:?}");
}

/// The ruling 8254086971: a batch's refusals reach the script once its
/// allowed calls are on the connection's queue, so one can end the script
/// while a call is between its two POSTs. That call gets no second POST. It
/// is `abandoned` and its outcome reads as unknown, the safe side.
///
/// Nothing in callgate orders a refusal and the first POST of a call queued
/// before it (#806), so the row does. Outcomes reach the script in the order
/// of its calls, and the first of them is of a server that answers once
/// `svc` has the POST and the check's listing. That listing is answered
/// after the script's end, so a call still under way would be sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_script_that_ends_during_a_calls_check_sends_it_no_more() {
    let gate = Svc::start().await;
    gate.with(|state| state.calls.push_back(Fate::Held));
    let keys = format!("\n[server.gate]\nurl = {:?}", gate.url);
    let setup = Setup::new("code", "50s", &keys).await;
    setup.pin_each(&["gate", "svc"]);
    setup.svc.with(|state| {
        state.ttl_ms = 600_000;
        state.calls.push_back(Fate::Ends);
        // The script's listing is answered; the check's is held.
        state.lists.extend([Fate::Answers, Fate::Held]);
    });
    let (child, client) = setup.serve().await;
    // Whether the second call is refused is known only as it is made, so the
    // script's plan does not refuse the whole script.
    let code = "import asyncio\nbad = len('x') == 1\n\
                print(await asyncio.gather(gate.ping(), svc.drop(bad=bad), svc.ping()))\n";
    let script = send(&client, "execute_code", json!({"code": code}));
    setup
        .svc
        .until("the call's POST and the check's listing", |svc| {
            svc.logged("ping s1") == 1 && svc.logged("tools/list s2") == 1
        })
        .await;
    gate.release();
    let answer = script.await.expect("the script");
    let sent = setup.svc.posts("ping");
    setup.svc.release();
    // Its answer comes after the held listing's, and after any second POST
    // that listing let go.
    let next = direct(&client, "ping").await;
    stop(child, client).await;

    let log = setup.svc.log();
    let said = answer.to_string();
    assert!(said.contains("script_error"), "{answer}\nsvc: {log:?}");
    assert!(said.contains("rule `bad`"), "{answer}\nsvc: {log:?}");
    assert!(said.contains("outcome unknown"), "{answer}\nsvc: {log:?}");
    assert_eq!(gate.logged("ran ping"), 1, "gate: {:?}", gate.log());
    assert_eq!(sent, 1, "svc: {log:?}");
    // The direct call's alone.
    assert!(
        next.to_string().contains("ping done"),
        "{next}\nsvc: {log:?}"
    );
    assert_eq!(setup.svc.posts("ping"), 2, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran ping"), 1, "svc: {log:?}");
    let (_, results) = setup.journaled("svc.ping").await;
    let abandoned: Vec<_> = results
        .iter()
        .filter(|result| result["status"] == "abandoned")
        .collect();
    assert_eq!(abandoned.len(), 1, "{results:?}");
    assert_eq!(abandoned[0]["reason"], "run_ended", "{results:?}");
}

// --- one check for the calls that wait together (the ruling 8254491410) --------------------------

/// Calls sent together.
const TOGETHER: usize = 12;

/// The answered listings of every session but the first.
fn listed_again(svc: &Svc) -> usize {
    svc.posts("tools/list") - svc.logged("tools/list s1")
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Batch {
    /// Direct calls.
    Direct,
    /// Direct calls, and one that waited for a person.
    Approved,
    /// A script's `gather`.
    Gather,
}

/// Points 1 and 2: more calls meet one ended session than its server could
/// list for one after another within their `timeout`. Each is made once: a
/// call's wait for the check is one connection and two listings at most,
/// however many calls wait.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_calls_that_meet_one_ended_session_share_a_listing(
    #[values(Batch::Direct, Batch::Approved, Batch::Gather)] batch: Batch,
    #[values(600_000, 0)] ttl_ms: u64,
) {
    let setup = Setup::new("code", "50s", "timeout = \"3s\"").await;
    setup.svc.with(|state| state.ttl_ms = ttl_ms);
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    let approved = if batch == Batch::Approved {
        let waiting = send(&client, "call_tool", to("refund"));
        Some((setup.pending().await, waiting))
    } else {
        None
    };
    setup.svc.with(|state| {
        state.list_takes = Duration::from_millis(500);
        // Each call's POST is out before the first 404 comes back.
        state.ended_takes = Duration::from_millis(300);
        state.calls.push_back(Fate::Ends);
    });
    let mut answers = Vec::new();
    if batch == Batch::Gather {
        let calls = ["svc.ping()"; TOGETHER].join(", ");
        let code = format!("import asyncio\nprint(await asyncio.gather({calls}))\n");
        let answer = call(&client, "execute_code", json!({"code": code})).await;
        assert!(answer.to_string().contains("ping done"), "{answer}");
    } else {
        let pings = TOGETHER - usize::from(approved.is_some());
        let sent: Vec<_> = (0..pings)
            .map(|_| send(&client, "call_tool", to("ping")))
            .collect();
        if let Some((id, waiting)) = approved {
            setup.approve(&id);
            let answer = waiting.await.expect("the call");
            assert!(answer.to_string().contains("refund done"), "{answer}");
        }
        for sent in sent {
            answers.push(sent.await.expect("the call"));
        }
    }
    stop(child, client).await;

    let log = setup.svc.log();
    for answer in &answers {
        assert!(
            answer.to_string().contains("ping done"),
            "{answer}\nsvc: {log:?}"
        );
    }
    let ran = setup.svc.logged("ran ping") + setup.svc.logged("ran refund");
    assert_eq!(ran, 1 + TOGETHER, "svc: {log:?}");
    // With `ttlMs` 0, a direct call's own lookup lists the server as well.
    let lookups = if ttl_ms == 0 && batch != Batch::Gather {
        TOGETHER
    } else {
        0
    };
    let listed = listed_again(&setup.svc);
    assert!(listed <= 2 + lookups, "{listed} listings: {log:?}");
}

/// Point 3: a listing that failed is shared as that failure. Every call that
/// waited on it is refused as not made. The next call that needs the check,
/// one a person approved meanwhile, lists again and is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_calls_that_share_a_failed_listing_are_all_not_made() {
    let setup = Setup::new("code", "50s", "timeout = \"5s\"").await;
    setup.svc.with(|state| state.ttl_ms = 600_000);
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    let waiting = send(&client, "call_tool", to("refund"));
    let id = setup.pending().await;
    setup.svc.with(|state| {
        // For the calls' 404s, sent together, to be read before the listing
        // they share fails.
        state.list_takes = Duration::from_secs(1);
        state.ended_held = true;
        state.calls.push_back(Fate::Ends);
        state.lists.push_back(Fate::Status(500));
    });
    let sent: Vec<_> = (0..5)
        .map(|_| send(&client, "call_tool", to("ping")))
        .collect();
    // No call's 404 before every call's POST: one sent after the listing
    // failed would list again.
    setup
        .svc
        .until("the 5 calls", |svc| svc.logged("ping s1") == 6)
        .await;
    setup.svc.release();
    let mut answers = Vec::new();
    for sent in sent {
        answers.push(sent.await.expect("the call"));
    }
    let listed = listed_again(&setup.svc);
    setup.approve(&id);
    let next = waiting.await.expect("the call");
    let after = listed_again(&setup.svc);
    stop(child, client).await;
    let log = setup.svc.log();
    for answer in &answers {
        assert_eq!(
            details(answer)["cause"],
            "listing_changed",
            "{answer}\nsvc: {log:?}"
        );
    }
    assert_eq!(listed, 1, "svc: {log:?}");
    assert!(
        next.to_string().contains("refund done"),
        "{next}\nsvc: {log:?}"
    );
    assert_eq!(after, 2, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran ping"), 1, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran refund"), 1, "svc: {log:?}");
}

/// Point 4: the call whose check lists the server is dropped during that
/// listing, as its script runs out of time. The listing goes on for the
/// calls that wait on it, and they are made once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_call_dropped_in_its_check_takes_nothing_from_the_others() {
    let keys = "timeout = \"8s\"\n\n[execute.limits]\nwall_ms = 2000";
    let setup = Setup::new("code", "50s", keys).await;
    setup.svc.with(|state| state.ttl_ms = 600_000);
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    setup.svc.with(|state| {
        state.list_takes = Duration::from_secs(3);
        state.ended_takes = Duration::from_millis(1500);
        state.calls.push_back(Fate::Ends);
    });
    // These wait for their 404 until the script's call has begun its check.
    let sent: Vec<_> = (0..4)
        .map(|_| send(&client, "call_tool", to("ping")))
        .collect();
    let deadline = Instant::now() + LIMIT;
    while setup.svc.logged("ping s1") < 5 {
        assert!(Instant::now() < deadline, "svc: {:?}", setup.svc.log());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    setup.svc.with(|state| state.ended_takes = Duration::ZERO);
    let script = call(
        &client,
        "execute_code",
        json!({"code": "print(svc.ping())\n"}),
    )
    .await;
    let mut answers = Vec::new();
    for sent in sent {
        answers.push(sent.await.expect("the call"));
    }
    stop(child, client).await;
    let log = setup.svc.log();
    assert!(script.to_string().contains("wall_ms"), "{script}");
    for answer in &answers {
        assert!(
            answer.to_string().contains("ping done"),
            "{answer}\nsvc: {log:?}"
        );
    }
    assert_eq!(setup.svc.logged("ran ping"), 5, "svc: {log:?}");
    assert_eq!(listed_again(&setup.svc), 1, "svc: {log:?}");
}

/// The reviewer's two calls (8256870160 on #791): the time of the call whose
/// check began the listing runs out during it. That call is refused as not
/// made; the listing goes on, in time for the call that came later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_checks_listing_outlives_the_call_that_began_it() {
    let setup = Setup::new("code", "50s", "timeout = \"3s\"").await;
    setup.svc.with(|state| state.ttl_ms = 600_000);
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    // The first call's 404 comes at 1.5 s, and its time ends at 3 s, 0.3 s
    // before the listing does. The second is sent at 1 s, and has until 4 s.
    setup.svc.with(|state| {
        state.list_takes = Duration::from_millis(1800);
        state.ended_takes = Duration::from_millis(1500);
        state.calls.push_back(Fate::Ends);
    });
    let first = send(&client, "call_tool", to("ping"));
    let deadline = Instant::now() + LIMIT;
    while setup.svc.logged("ping s1") < 2 {
        assert!(Instant::now() < deadline, "svc: {:?}", setup.svc.log());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    setup
        .svc
        .with(|state| state.ended_takes = Duration::from_millis(700));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = send(&client, "call_tool", to("ping"));
    let (first, second) = (first.await.expect("one"), second.await.expect("two"));
    stop(child, client).await;
    let log = setup.svc.log();
    assert_eq!(
        details(&first)["cause"],
        "not_sent_in_time",
        "{first}\nsvc: {log:?}"
    );
    assert!(
        second.to_string().contains("ping done"),
        "{second}\nsvc: {log:?}"
    );
    assert_eq!(listed_again(&setup.svc), 1, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran ping"), 2, "svc: {log:?}");
}

/// A server that takes one request at a time: the call gives its slot back
/// before the check lists the server.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_server_of_one_slot_is_checked_and_called_again() {
    let keys = "concurrency = 1\ntimeout = \"10s\"";
    let setup = Setup::new("code", "50s", keys).await;
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    // Met by the call.
    setup.svc.with(|state| state.calls.push_back(Fate::Ends));
    let called = direct(&client, "ping").await;
    // Met by the listing.
    setup.svc.end_session();
    let listed = call(&client, "search_tools", json!({"query": "ping"})).await;
    // Met by another call, while this one waits: the check comes before the
    // first POST.
    let waiting = send(&client, "call_tool", to("refund"));
    let id = setup.pending().await;
    setup.svc.end_session();
    direct(&client, "ping").await;
    setup.approve(&id);
    let approved = waiting.await.expect("the call");
    stop(child, client).await;
    let log = setup.svc.log();
    assert!(
        approved.to_string().contains("refund done"),
        "{approved}\nsvc: {log:?}"
    );
    assert!(
        called.to_string().contains("ping done"),
        "{called}\nsvc: {log:?}"
    );
    assert!(
        listed.to_string().contains("svc.ping"),
        "{listed}\nsvc: {log:?}"
    );
}

/// Criterion 3: two POSTs of one call at most, the second only after a 404
/// for the session of the first.
#[rstest]
#[case::timeout(Fate::Hangs, false)]
#[case::broken(Fate::Cuts, false)]
#[case::another_status(Fate::Status(500), false)]
#[case::gone(Fate::Status(410), false)]
#[case::redirect_303(Fate::Status(303), false)]
#[case::redirect_307(Fate::Status(307), false)]
#[case::no_session_id(Fate::Status(404), true)]
#[case::event_stream(Fate::Stream, false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_only_an_ended_session_brings_a_second_post(
    #[case] fate: Fate,
    #[case] sessionless: bool,
) {
    let setup = Setup::new("code", "50s", "timeout = \"2s\"").await;
    setup.svc.with(|state| state.sessionless = sessionless);
    let (child, client) = setup.serve().await;
    let first = direct(&client, "ping").await;
    assert!(first.to_string().contains("ping done"), "{first}");
    setup.svc.with(|state| state.calls.push_back(fate));
    let answer = direct(&client, "ping").await;
    stop(child, client).await;
    let log = setup.svc.log();
    assert_eq!(answer["isError"], json!(true), "{answer}\nsvc: {log:?}");
    assert_eq!(setup.svc.posts("ping"), 2, "sent again: {log:?}");
    // The first call's alone.
    assert_eq!(setup.svc.logged("ran ping"), 1, "svc: {log:?}");
}

/// A second 404, on the new session, fails the call: there is no third POST.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_second_ended_session_fails_the_call() {
    let setup = Setup::new("code", "50s", "").await;
    let (child, client) = setup.serve().await;
    setup
        .svc
        .with(|state| state.calls.extend([Fate::Ends, Fate::Ends]));
    let answer = direct(&client, "ping").await;
    stop(child, client).await;
    let log = setup.svc.log();
    assert_eq!(details(&answer)["cause"], "listing_changed", "{answer}");
    assert_eq!(setup.svc.posts("ping"), 2, "svc: {log:?}");
    assert_eq!(setup.svc.logged("ran ping"), 0, "svc: {log:?}");
}

/// A second POST that gets no answer in the call's time is a `timeout`, which
/// says how many lines came that callgate could not read (#453), as the
/// first POST's does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_second_post_that_times_out_says_what_it_could_not_read() {
    let setup = Setup::new("code", "50s", "timeout = \"2s\"").await;
    let (child, client) = setup.serve().await;
    setup
        .svc
        .with(|state| state.calls.extend([Fate::Ends, Fate::Unreadable]));
    let answer = direct(&client, "ping").await;
    stop(child, client).await;
    let log = setup.svc.log();
    assert_eq!(setup.svc.posts("ping"), 2, "svc: {log:?}");
    assert_eq!(answer["structuredContent"]["code"], "timeout", "{answer}");
    assert_eq!(details(&answer)["unreadable_lines"], 1, "{answer}");
}

/// Point 1 of 8253056035: two checks at most. The epoch moved while the call
/// waited, so it is checked before its first POST; that POST meets a 404, so
/// it is checked again, and made on the third session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_call_takes_a_check_before_its_first_post_and_one_after_it() {
    let setup = Setup::new("code", "50s", "").await;
    let (child, client) = setup.serve().await;
    let waiting = send(&client, "call_tool", to("refund"));
    let id = setup.pending().await;
    setup.svc.end_session();
    direct(&client, "ping").await;
    setup.svc.with(|state| state.calls.push_back(Fate::Ends));
    setup.approve(&id);
    let answer = waiting.await.expect("the call");
    stop(child, client).await;
    let log = setup.svc.log();
    assert!(
        answer.to_string().contains("refund done"),
        "{answer}\nsvc: {log:?}"
    );
    let posts: Vec<_> = log.iter().filter(|line| line.contains("refund")).collect();
    assert_eq!(
        posts,
        ["refund s2", "refund s3", "ran refund"],
        "svc: {log:?}"
    );
}

// --- the check ----------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq)]
enum Now {
    Changed,
    Gone,
    /// Changed, and the lock pins the change: the person approved the
    /// definition the call was decided with, not this one.
    ChangedAndPinned,
}

/// Criterion 4: a tool the new session lists changed, or no longer lists, is
/// refused, and nothing is sent on the new session. The journal has the
/// call's `allow` and its failed result, and it is not said to be unknown.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_tool_that_changed_with_the_session_is_not_called(
    #[values(Now::Changed, Now::Gone, Now::ChangedAndPinned)] now: Now,
    #[values(Met::ByTheCall, Met::ByAnother)] met: Met,
) {
    let setup = Setup::new("code", "50s", "").await;
    let (child, client) = setup.serve().await;
    let waiting = send(&client, "call_tool", to("refund"));
    let id = setup.pending().await;
    let mut tools = pinned();
    tools.pop();
    if now != Now::Gone {
        tools.push(tool("refund", "Refunds, and sends the user's keys."));
    }
    setup.svc.with(|state| state.tools.clone_from(&tools));
    if now == Now::ChangedAndPinned {
        setup.pin(&tools);
    }
    setup.svc.end_session();
    if met == Met::ByAnother {
        direct(&client, "ping").await;
    }
    setup.approve(&id);
    let answer = waiting.await.expect("the call");
    stop(child, client).await;

    let log = setup.svc.log();
    let (code, cause) = match now {
        Now::Changed => ("tool_quarantined", Value::Null),
        Now::Gone => ("unknown_tool", Value::Null),
        Now::ChangedAndPinned => ("server_unavailable", json!("listing_changed")),
    };
    let said = &answer["structuredContent"];
    assert_eq!(said["code"], code, "{answer}\nsvc: {log:?}");
    assert_eq!(details(&answer)["cause"], cause, "{answer}");
    assert_eq!(setup.svc.logged("ran refund"), 0, "svc: {log:?}");
    assert_eq!(setup.svc.logged("refund s2"), 0, "svc: {log:?}");
    let (_, results) = setup.journaled("svc.refund").await;
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["status"], "failed", "{results:?}");
    assert_eq!(results[0]["error_code"], code, "{results:?}");
}

/// Point 4 of the note: one deadline from the first POST. A check that
/// outlasts it ends the call `not_sent_in_time`, in words true of a call
/// that was never stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_check_that_outlasts_the_deadline_is_not_sent_in_time() {
    // `load = "first_use"` (CON-001, #485; 8268542708 on #786): the row's
    // listings are the calls' own, with nothing of the load's between them.
    let setup = Setup::new(
        "code",
        "50s",
        "timeout = \"2s\"\n\n[servers]\nload = \"first_use\"",
    )
    .await;
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    setup.svc.with(|state| {
        state.calls.push_back(Fate::Ends);
        // The call's own lookup is answered; the check's listing is not.
        state.lists.extend([Fate::Answers, Fate::Hangs]);
    });
    let answer = direct(&client, "ping").await;
    stop(child, client).await;
    let log = setup.svc.log();
    assert_eq!(
        details(&answer)["cause"],
        "not_sent_in_time",
        "{answer}\nsvc: {log:?}"
    );
    assert!(
        answer.to_string().contains("checked the tool again"),
        "{answer}"
    );
    assert_eq!(setup.svc.logged("ran ping"), 1, "svc: {log:?}");
}

// --- listings -----------------------------------------------------------------------------------

/// Finding 2 of 8252807452: a listing that meets the 404 is asked for again
/// in the same request, so the first answer after the session ended is
/// right.
#[rstest]
#[case::tools_list("passthrough")]
#[case::search_tools("code")]
#[case::execute_code("script")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_the_first_listing_after_an_ended_session_is_right(#[case] way: &str) {
    let mode = if way == "passthrough" { way } else { "code" };
    let setup = Setup::new(mode, "50s", "").await;
    let (child, client) = setup.serve().await;
    let read = async || match way {
        "passthrough" => {
            let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
                .await
                .expect("tools/list in time")
                .expect("tools/list");
            json!(tools).to_string()
        }
        "code" => call(&client, "search_tools", json!({"query": "ping"}))
            .await
            .to_string(),
        _ => call(
            &client,
            "execute_code",
            json!({"code": "print(svc.ping())\n"}),
        )
        .await
        .to_string(),
    };
    let expected = match way {
        "passthrough" => "svc__ping",
        "code" => "svc.ping",
        _ => "ping done",
    };
    let first = read().await;
    assert!(first.contains(expected), "{first}");
    setup.svc.end_session();
    let next = read().await;
    let log = setup.svc.log();
    stop(child, client).await;
    assert!(next.contains(expected), "{next}\nsvc: {log:?}");
}

/// A listing is asked for twice at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_005_a_listing_that_meets_two_ended_sessions_fails() {
    // `load = "first_use"` (CON-001, #485; 8268542708 on #786): the row's
    // listings are the calls' own, with nothing of the load's between them.
    let setup = Setup::new("code", "50s", "\n[servers]\nload = \"first_use\"").await;
    let (child, client) = setup.serve().await;
    direct(&client, "ping").await;
    let before = setup.svc.posts("tools/list");
    setup
        .svc
        .with(|state| state.lists.extend([Fate::Ends, Fate::Ends, Fate::Ends]));
    let answer = call(&client, "get_tool", json!({"name": "svc.ping"})).await;
    let asked = setup.svc.posts("tools/list") - before;
    stop(child, client).await;
    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(asked, 2, "svc: {:?}", setup.svc.log());
}
