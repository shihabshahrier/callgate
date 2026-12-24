//! APP-008 (#219): escalation. After N denials in a run, or in a
//! conversation, callgate stops and tells the model why.
//!
//! The rulings on #219 and on its testability review the tests follow:
//! - **A run** ends at its Nth denial: that call returns
//!   `too_many_denials`, the worker is stopped (`try`/`except` cannot save
//!   it), `run_finished` has code `too_many_denials` and no `limit`, and
//!   `runs list` shows `denied`.
//! - **A conversation** keeps its Nth denial's own code; after it, every
//!   direct call and every new `execute_code` run in it is refused with
//!   `too_many_denials`, whatever the policy says, until a reset.
//! - **A denial** is every gate refusal of a call: deny by rule,
//!   `no_matching_rule`, `budget_exceeded`, an approval denied or expired.
//!   A refusal before the gate (an unknown tool, invalid arguments, a
//!   quarantined tool) is not; a pending ask is not. Every gate denial in a
//!   conversation counts there, a script's too. A script a certain deny
//!   rejects counts once (APP-001).
//! - **The conversation counter** lives with the conversation's taint (the
//!   same store row, expiry and key, #209), and any approved request in the
//!   conversation resets it to 0.
//!
//! The conversation is named in `_meta["io.callgate/conversation"]`
//! (GAT-005). Direct calls go through the `call_tool` meta-tool.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::EntryKind;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ClientConfig, MetaObject, RequestMetaObject};
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::approval_flows::Setup as Keys;
use crate::support::{Run, callgate_with_env, journal_entries};

/// A script with `prefix` before it: `blocked`, `refund` and `unlisted`
/// bound to `svc`'s tools. A call through such an alias is an unresolved
/// reference to the plan preview (APP-001, #288), decided when it runs, so
/// the script raises no plan request and is not rejected for a certain
/// deny before it runs: its calls are decided one by one, as these tests
/// mean (the architect's ruling on #291, 22 Dec; `scoped_grants.rs` does
/// the same). With no plan request, no approved plan resets a
/// conversation's counter between the denials a test counts.
macro_rules! aliased {
    ($script:expr) => {
        concat!(
            "blocked = svc.blocked\nrefund = svc.refund\nunlisted = svc.unlisted\n",
            $script
        )
    };
}

const LIMIT: Duration = Duration::from_secs(60);
/// A canary in arguments: the error names refused tools, never arguments.
const CANARY: &str = "canary-arg-7f2c";

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"},
                                                                 "note": {"type": "string"}}}})
    };
    let tools: Vec<Value> = [
        "ping", "blocked", "unlisted", "refund", "metered", "fresh", "hang", "heavy", "slow",
        "lag", "failing",
    ]
    .map(tool)
    .to_vec();
    Scenario::from_json(
        &json!({"name": "svc", "tools": tools,
                "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"},
                              "metered": {"text": "metered"}, "hang": "hang",
                              "slow": {"delayed": {"delay_ms": 2000, "then": {"text": "slowed"}}},
                              "lag": {"delayed": {"delay_ms": 10_000, "then": {"text": "lagged"}}},
                              "failing": {"delayed": {"delay_ms": 1000,
                                                      "then": {"tool_error": "failed"}}},
                              // 0.7 MiB: two pass `run_results_mb = 1` (DAT-002).
                              "heavy": {"huge": 734_003}}})
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `ping`, `metered`, `hang` (never answers), `heavy` (0.7 MiB), `slow`
/// (answers after 2 s), `lag` (after 10 s) and `failing` (a tool error
/// after 1 s) allowed, `blocked` denied,
/// `refund` asked about, `unlisted` matched by no rule.
const POLICY: &str = r#"
[[rule]]
id      = "reads"
tools   = ["svc.ping", "svc.metered", "svc.fresh", "svc.hang", "svc.heavy", "svc.slow",
           "svc.lag", "svc.failing"]
verdict = "allow"

[[rule]]
id      = "blocked"
tools   = ["svc.blocked"]
verdict = "deny"
reason  = "Blocked calls are never made."

[[rule]]
id      = "refunds"
tools   = ["svc.refund"]
verdict = "ask"
"#;

/// For the budget case only: `metered` once an hour (GAT-007, #260).
const BUDGET: &str = r#"
[[budget]]
id       = "metered-hourly"
scope    = "user"
tools    = ["svc.metered"]
per      = "1/h"
"#;

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    /// `svc` in code mode, the terminal channel with `timeout`, `limits` as
    /// the body of `[limits]`, and `more`.
    fn new(limits: &str, timeout: &str, more: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let scenario = svc();
        let mock = StdioMock::new(&scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[approvals]\nchannels = [\"terminal\"]\ntimeout = {timeout:?}\n\n\
             [limits]\n{limits}\n\n{more}\n\n[server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n{POLICY}",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = mock.program().display().to_string(),
            args = mock.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        // The lock pins every tool but `svc.fresh`, so `fresh` is
        // quarantined (CON-004): a refusal before the gate.
        let mut pinned = scenario.server().expect("svc").listed_tools();
        pinned.retain(|tool| tool.name != "fresh");
        std::fs::write(
            dir.path().join(callgate_testkit::home::LOCK_FILE),
            callgate_testkit::home::lock_text(&[("svc".to_owned(), pinned)]),
        )
        .expect("write the lock");
        Setup { dir, svc: mock }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn command(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(args)
            .current_dir(self.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join(".config"))
            .env("XDG_DATA_HOME", self.path().join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in Keys::env().into_iter().chain(env.iter().copied()) {
            command.env(key, value);
        }
        command
    }

    async fn serve(&self, env: &[(&str, &str)]) -> (Child, Client) {
        let mut child = self
            .command(&["serve", "--stdio"], env)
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

    fn watch(&self) -> Watch {
        let mut child = self
            .command(&["approvals", "watch", "--json"], &[])
            .spawn()
            .expect("start approvals watch");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let stdin = child.stdin.take().expect("stdin");
        Watch {
            _child: child,
            lines,
            stdin,
        }
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.path(), self.path(), &Keys::env(), args)
    }

    /// How many calls to `tool` `svc` received.
    fn received(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }
}

struct Watch {
    _child: Child,
    lines: Lines<BufReader<ChildStdout>>,
    stdin: ChildStdin,
}

impl Watch {
    async fn next(&mut self) -> Value {
        let line = tokio::time::timeout(Duration::from_secs(30), self.lines.next_line())
            .await
            .expect("a request in time")
            .expect("read")
            .expect("watch printed a line");
        serde_json::from_str(&line).expect("a JSON request")
    }

    async fn answer(&mut self, request: &Value, answer: &str) {
        let line = json!({"id": request["id"], "answer": answer});
        self.stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .expect("answer");
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

/// `tool` (a meta-tool) with `arguments` in `conversation`, on a task of
/// its own.
fn send(client: &Client, conversation: &str, tool: &str, arguments: Value) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    let mut meta = serde_json::Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    tokio::spawn(async move {
        let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        let answer = serde_json::to_value(answer).expect("json");
        each_call_once(&answer);
        answer
    })
}

/// Every call is in `answer`'s partial-failure report at most once, so
/// none is both `denied` and `abandoned` (the 1-in-30 flake on #291: call
/// #4 was both). Checked on every answer this module gets; an answer with
/// no report passes.
fn each_call_once(answer: &Value) {
    let structured = &answer["structuredContent"];
    let Some(calls) = structured["details"]["calls"]
        .as_array()
        .or_else(|| structured["calls"].as_array())
    else {
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    for call in calls {
        let seq = call["seq"].as_u64().expect("a call's seq");
        assert!(
            seen.insert(seq),
            "call #{seq} is in the report more than once: {answer}"
        );
    }
}

/// A direct call of `svc.<tool>` in `conversation`.
async fn direct(client: &Client, conversation: &str, tool: &str, arguments: Value) -> Value {
    send(
        client,
        conversation,
        "call_tool",
        json!({"tool": format!("svc.{tool}"), "arguments": arguments}),
    )
    .await
    .expect("task")
}

async fn script(client: &Client, conversation: &str, code: &str) -> Value {
    send(client, conversation, "execute_code", json!({"code": code}))
        .await
        .expect("task")
}

fn code_of(answer: &Value) -> &Value {
    &answer["structuredContent"]["code"]
}

/// `set_clock`'s time 0, 2031-05-06T07:08:09Z, in seconds since 1970.
const CLOCK_START_S: u64 = 1_935_817_689;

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

// --- criterion 1, rulings 1 and 2: a run -------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_the_nth_denial_ends_the_run() {
    // `denials_per_run = 3`: the third denied call returns
    // `too_many_denials`, though the script catches every `PermissionError`;
    // no further call is made.
    let setup = Setup::new("denials_per_run = 3", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        &format!(
            aliased!(
                "for i in range(5):\n\
             \x20   try:\n\
             \x20       blocked(n=i, note='{CANARY}')\n\
             \x20   except PermissionError:\n\
             \x20       pass\n\
             print(svc.ping())\n"
            ),
            CANARY = CANARY
        ),
    )
    .await;
    stop(child, client).await;

    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let shown = answer.to_string();
    assert!(
        shown.contains("svc.blocked"),
        "it names the refused tool: {answer}"
    );
    assert!(!shown.contains(CANARY), "it names no argument: {answer}");
    assert_eq!(setup.received("ping"), 0, "a call after the end");

    let entries = journal_entries(setup.path()).await;
    let run_id = answer["structuredContent"]["details"]["run_id"]
        .as_str()
        .or_else(|| answer["structuredContent"]["run_id"].as_str())
        .expect("the run's id")
        .to_owned();
    let decisions = entries
        .iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::Decision)
        .count();
    assert_eq!(decisions, 3, "three calls were decided");
    let finished = entries
        .iter()
        .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .expect("run_finished");
    assert_eq!(
        finished.data["code"], "too_many_denials",
        "{}",
        finished.data
    );
    assert!(
        finished.data.get("limit").is_none_or(Value::is_null),
        "{}",
        finished.data
    );
    let listed = setup.callgate(&["runs", "list", "--json"]);
    let runs: Value = serde_json::from_str(&listed.stdout).expect("runs list --json");
    let status = runs["runs"]
        .as_array()
        .and_then(|runs| runs.iter().find(|r| r["id"] == run_id.as_str()))
        .map(|r| r["status"].clone());
    assert_eq!(status, Some(json!("denied")), "{runs}");
    let shown = setup.callgate(&["runs", "show", &run_id]);
    assert!(
        shown.stdout.contains("too_many_denials"),
        "{}",
        shown.stdout
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_pending_ask_is_no_denial() {
    // Ruling 6: with `denials_per_run = 2`, one denial and an ask that is
    // still waiting leave the run going; approving it, the run goes on.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let running = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": aliased!("try:\n    blocked(n=1)\nexcept PermissionError:\n    pass\n\
                         print(refund(n=1))\nprint(svc.ping())\n")}),
    );
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let answer = running.await.expect("task");
    // The control: a second denial is the run's second, and ends it.
    let ended = script(
        &client,
        "c-2",
        aliased!("for i in range(2):\n    try:\n        blocked(n=i)\n    except PermissionError:\n        pass\n"),
    )
    .await;
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("ping"), 1);
    assert_eq!(code_of(&ended), "too_many_denials", "{ended}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_runs_have_no_denial_limit_by_default() {
    // Criterion 5: with no `denials_per_run`, ten denials in one run end
    // nothing. (`denials_per_conversation` is raised so the conversation's
    // counter plays no part.)
    let setup = Setup::new("denials_per_conversation = 1000", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!("for i in range(10):\n    try:\n        blocked(n=i)\n    except PermissionError:\n        pass\nprint(svc.ping())\n"),
    )
    .await;
    stop(child, client).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert_eq!(setup.received("ping"), 1);
}

// --- criteria 2, 3 and 5, rulings 1 and 3: a conversation --------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_after_the_conversations_nth_denial_every_call_in_it_is_refused() {
    // The default, 5. The fifth denial keeps its own code; then a call the
    // policy allows, and a new script, are refused with
    // `too_many_denials`, also after a restart; another conversation is
    // unaffected.
    let setup = Setup::new("", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut codes = Vec::new();
    for n in 0..5 {
        codes.push(code_of(&direct(&client, "c-1", "blocked", json!({"n": n})).await).clone());
    }
    let allowed = direct(&client, "c-1", "ping", json!({})).await;
    let scripted = script(&client, "c-1", "print(svc.ping())\n").await;
    let other = direct(&client, "c-2", "ping", json!({})).await;
    stop(child, client).await;
    let (child, client) = setup.serve(&[]).await;
    let restarted = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;

    assert_eq!(codes, vec![json!("denied"); 5], "the fifth keeps its code");
    assert_eq!(code_of(&allowed), "too_many_denials", "{allowed}");
    assert_eq!(code_of(&scripted), "too_many_denials", "{scripted}");
    assert_ne!(other["isError"], json!(true), "{other}");
    assert_eq!(code_of(&restarted), "too_many_denials", "{restarted}");
    assert_eq!(
        setup.received("ping"),
        1,
        "only the other conversation's ping"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_scripts_denials_count_in_its_conversation_too() {
    // Ruling 3: a script's denials count toward its run and its
    // conversation. With `denials_per_conversation = 3`, a script with three
    // caught denials spends the conversation, and its next direct call is
    // refused.
    let setup = Setup::new("denials_per_conversation = 3", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let first = script(
        &client,
        "c-1",
        aliased!("for i in range(3):\n    try:\n        blocked(n=i)\n    except PermissionError:\n        pass\n"),
    )
    .await;
    let after = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    assert_ne!(first["isError"], json!(true), "no run limit: {first}");
    assert_eq!(code_of(&after), "too_many_denials", "{after}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approved_request_resets_the_conversations_counter() {
    let setup = Setup::new("denials_per_conversation = 5", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    for n in 0..4 {
        let _ = direct(&client, "c-1", "blocked", json!({"n": n})).await;
    }
    let asked = send(
        &client,
        "c-1",
        "call_tool",
        json!({"tool": "svc.refund", "arguments": {}}),
    );
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let _ = asked.await;
    for n in 4..8 {
        let _ = direct(&client, "c-1", "blocked", json!({"n": n})).await;
    }
    let allowed = direct(&client, "c-1", "ping", json!({})).await;
    // The control: the same eight denials in c-2, with no approval between.
    for n in 0..8 {
        let _ = direct(&client, "c-2", "blocked", json!({"n": n})).await;
    }
    let refused = direct(&client, "c-2", "ping", json!({})).await;
    stop(child, client).await;
    assert_ne!(
        allowed["isError"],
        json!(true),
        "the counter was reset: {allowed}"
    );
    assert_eq!(code_of(&refused), "too_many_denials", "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_the_counter_expires_with_the_conversation() {
    // Ruling 5: the counter lives as the conversation's taint does, so it
    // is gone `conversation_ttl` after the last request.
    let setup = Setup::new(
        "denials_per_conversation = 2",
        "60s",
        "[taint]\nconversation_ttl = \"1m\"\n",
    );
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let (child, client) = setup
        .serve(&[("CALLGATE_TEST_CLOCK", clock_env.as_str())])
        .await;
    for n in 0..2 {
        let _ = direct(&client, "c-1", "blocked", json!({"n": n})).await;
    }
    let spent = direct(&client, "c-1", "ping", json!({})).await;
    set_clock(&clock, 2 * 61);
    let later = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&spent), "too_many_denials", "{spent}");
    assert_ne!(later["isError"], json!(true), "{later}");
}

// --- criterion 4, ruling 3: what counts --------------------------------------------------------

/// With `denials_per_conversation = 2`, two refusals of one kind, then a
/// ping: whether the ping was refused with `too_many_denials`, and the two
/// refusals' codes.
async fn spends(setup: &Setup, kind: &str) -> (bool, Vec<Value>) {
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut codes = Vec::new();
    for n in 0..2 {
        let answer = match kind {
            "by_rule" => direct(&client, "c-1", "blocked", json!({"n": n})).await,
            "no_matching_rule" => direct(&client, "c-1", "unlisted", json!({"n": n})).await,
            "budget_exceeded" => {
                // The first is within the budget; the next two exceed it.
                if n == 0 {
                    let _ = direct(&client, "c-1", "metered", json!({})).await;
                }
                direct(&client, "c-1", "metered", json!({"n": n})).await
            }
            "approval_denied" | "approval_expired" => {
                let asked = send(
                    &client,
                    "c-1",
                    "call_tool",
                    json!({"tool": "svc.refund", "arguments": {"n": n}}),
                );
                let request = watch.next().await;
                if kind == "approval_denied" {
                    watch.answer(&request, "deny").await;
                }
                asked.await.expect("task")
            }
            "unknown_tool" => direct(&client, "c-1", "nope", json!({})).await,
            "invalid_arguments" => direct(&client, "c-1", "ping", json!({"n": "three"})).await,
            "quarantined" => direct(&client, "c-1", "fresh", json!({})).await,
            other => panic!("{other}"),
        };
        codes.push(code_of(&answer).clone());
    }
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    (code_of(&ping) == "too_many_denials", codes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_every_gate_refusal_counts_and_nothing_before_the_gate_does() {
    let mut wrong = Vec::new();
    for (kind, code, counts) in [
        ("by_rule", "denied", true),
        ("no_matching_rule", "denied", true),
        ("approval_denied", "approval_denied", true),
        ("approval_expired", "approval_expired", true),
        ("unknown_tool", "unknown_tool", false),
        ("invalid_arguments", "invalid_arguments", false),
        ("quarantined", "tool_quarantined", false),
    ] {
        let timeout = if kind == "approval_expired" {
            "1s"
        } else {
            "60s"
        };
        let more = if kind == "budget_exceeded" {
            BUDGET
        } else {
            ""
        };
        let setup = Setup::new("denials_per_conversation = 2", timeout, more);
        let (spent, codes) = spends(&setup, kind).await;
        if codes.iter().any(|c| c != code) {
            wrong.push(format!("{kind}: codes {codes:?}, want {code}"));
        }
        if spent != counts {
            wrong.push(format!("{kind}: counts {spent}, want {counts}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_budget_refusal_counts() {
    // Ruling 3's `budget_exceeded` (GAT-007, #260): `metered` once an hour.
    let setup = Setup::new("denials_per_conversation = 2", "60s", BUDGET);
    let (spent, codes) = spends(&setup, "budget_exceeded").await;
    assert_eq!(codes, vec![json!("budget_exceeded"); 2]);
    assert!(spent, "two budget refusals spend the conversation");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_script_a_certain_deny_rejects_counts_once() {
    // Ruling 4 (with APP-001): a script plan preview rejects before it runs
    // makes no call, and still counts once toward its conversation.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let first = script(&client, "c-1", "svc.blocked(n=1)\n").await;
    let second = script(&client, "c-1", "svc.blocked(n=2)\n").await;
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&first), "denied", "{first}");
    assert_eq!(code_of(&second), "denied", "{second}");
    assert_eq!(code_of(&ping), "too_many_denials", "{ping}");
    assert_eq!(setup.received("blocked"), 0);
}

// --- the architect's rulings of 13 Dec on #291 ---------------------------------------------

/// `Setup::new` with no approval channel: every ask is
/// `approval_unavailable` at once (config.md, `[approvals] channels`).
fn without_channels(limits: &str) -> Setup {
    let setup = Setup::new(limits, "60s", "");
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replace("channels = [\"terminal\"]", "channels = []");
    assert_ne!(changed, config, "the config lists the terminal channel");
    std::fs::write(&path, changed).expect("config");
    setup
}

/// The codes of the run's or the journal's decisions for `tool`.
async fn decision_codes(setup: &Setup, tool: &str) -> Vec<Value> {
    journal_entries(setup.path())
        .await
        .iter()
        .filter(|e| e.kind == EntryKind::Decision && e.data["tool"] == tool)
        .map(|e| e.data["code"].clone())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unavailable_approval_counts_toward_the_run() {
    // Ruling 1: an ask no channel can take is a gate refusal of the call,
    // so it counts; otherwise a script could loop without end on calls
    // that can never be approved. No channel, `denials_per_run = 2`: the
    // second `refund` (each `approval_unavailable`, each caught) ends the
    // run with `too_many_denials`, and nothing after it is called.
    let setup = without_channels("denials_per_run = 2");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!("for i in range(3):\n    try:\n        refund(n=i)\n    except Exception:\n        pass\n\
         print(svc.ping())\n"),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert!(answer.to_string().contains("`svc.refund`"), "{answer}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("ping"), 0, "a call after the end");
    assert_eq!(
        decision_codes(&setup, "svc.refund").await,
        vec![json!("approval_unavailable"); 2],
        "the run counted two unavailable approvals and decided no third call"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unavailable_approval_counts_toward_the_conversation() {
    // Ruling 1, at conversation level: no channel,
    // `denials_per_conversation = 2`. Two direct `refund` calls keep their
    // own code, `approval_unavailable`, and spend the conversation: its next
    // call, which the policy allows, is refused with `too_many_denials`.
    // Another conversation is unaffected.
    let setup = without_channels("denials_per_conversation = 2");
    let (child, client) = setup.serve(&[]).await;
    let mut codes = Vec::new();
    for n in 0..2 {
        codes.push(code_of(&direct(&client, "c-1", "refund", json!({"n": n})).await).clone());
    }
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    let other = direct(&client, "c-2", "ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(codes, vec![json!("approval_unavailable"); 2]);
    assert_eq!(code_of(&ping), "too_many_denials", "{ping}");
    assert_ne!(other["isError"], json!(true), "{other}");
    assert_eq!(setup.received("ping"), 1, "only the other conversation's");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_counts_its_denials_in_seq_order() {
    // Ruling 3 (EXE-006): a batch is counted in `seq` order, as if its calls
    // were made one after another. Five gathered calls, the second and
    // fourth denied, `denials_per_run = 2`: the first and third are sent,
    // the fourth ends the run with `too_many_denials`, the fifth is not
    // sent though it was allowed, the answer names only the counted tool,
    // and every one of the five has an end in the journal.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.ping(n=1), blocked(n=2), svc.metered(n=3), \
         blocked(n=4), svc.ping(n=5))\n\
         except Exception:\n\
         \x20   pass\n\
         print(svc.ping(n=6))\n"
        ),
    )
    .await;
    stop(child, client).await;

    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let shown = answer.to_string();
    assert!(shown.contains("`svc.blocked`"), "{answer}");
    for not_counted in ["`svc.ping`", "`svc.metered`"] {
        assert!(!shown.contains(not_counted), "{not_counted}: {answer}");
    }
    let mut pinged: Vec<u64> = setup
        .svc
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some("ping"))
        .filter_map(|r| r.arguments.and_then(|a| a["n"].as_u64()))
        .collect();
    pinged.sort_unstable();
    assert_eq!(pinged, [1], "the first was sent, the fifth and sixth not");
    assert_eq!(setup.received("metered"), 1, "the third was sent");
    assert_eq!(setup.received("blocked"), 0);

    let run_id = answer["structuredContent"]["details"]["run_id"]
        .as_str()
        .or_else(|| answer["structuredContent"]["run_id"].as_str())
        .expect("the run's id")
        .to_owned();
    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id)
        .collect();
    let shape: Vec<String> = entries
        .iter()
        .map(|e| format!("{:?} {}", e.kind, e.data))
        .collect();
    let of = |kind: EntryKind, seq: u64| {
        entries
            .iter()
            .filter(|e| e.kind == kind && e.data["sequence"] == seq)
            .collect::<Vec<_>>()
    };
    let calls: Vec<u64> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::Call)
        .filter_map(|e| e.data["sequence"].as_u64())
        .collect();
    assert_eq!(calls, [1, 2, 3, 4, 5], "{shape:#?}");
    for seq in 1..=5 {
        let decisions = of(EntryKind::Decision, seq);
        let last = decisions
            .last()
            .unwrap_or_else(|| panic!("call {seq} has no decision: {shape:#?}"));
        // A refusal is its own end; an allowed call ends in a result
        // record, sent or not (EXE-006's record for a call its run's end
        // stopped).
        let refused = last.data["verdict"] == "deny";
        let results = of(EntryKind::Result, seq);
        assert!(
            refused || results.len() == 1,
            "call {seq} has no end: {shape:#?}"
        );
    }
    // The architect's review of #291, rule 1: the allowed call after the
    // Nth denial is not sent, and ends `abandoned` with `not_sent` (R5 of
    // the re-check: `run_ended` is for a call out when its run ended).
    let fifth = of(EntryKind::Result, 5);
    assert_eq!(fifth.len(), 1, "{shape:#?}");
    assert_eq!(fifth[0].data["status"], "abandoned", "{shape:#?}");
    assert_eq!(fifth[0].data["reason"], "not_sent", "{shape:#?}");
    for seq in [2, 4] {
        // A rule's deny: the gate's code for it is `denied_by_rule`.
        assert_eq!(
            of(EntryKind::Decision, seq)[0].data["code"],
            "denied_by_rule",
            "{shape:#?}"
        );
    }
    let finished = entries
        .iter()
        .find(|e| e.kind == EntryKind::RunFinished)
        .unwrap_or_else(|| panic!("no run_finished: {shape:#?}"));
    assert_eq!(
        finished.data["code"], "too_many_denials",
        "{}",
        finished.data
    );
}

// --- the stateless client, option 2 (the architect's ruling of 13 Dec on #291) --------------
//
// A denial counts in the run's own conversation only: the one the request
// named, or for a stateless request that named none, the id minted for it.
// The principal's conversation never holds a denial count, the limit is
// read in that one conversation, and an approval resets its own only.

/// The key a request names its conversation with, and a result returns a
/// minted id under (GAT-005).
const META_KEY: &str = "io.callgate/conversation";

/// `serve --http` on a free port: the child, its URL, and the lines it
/// writes to stderr, collected as they come.
async fn serve_http(
    setup: &Setup,
) -> (Child, String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    serve_http_with(setup, &[]).await
}

/// [`serve_http`] with `env` added.
async fn serve_http_with(
    setup: &Setup,
    env: &[(&str, &str)],
) -> (Child, String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let mut child = setup
        .command(&["serve", "--http", "127.0.0.1:0"], env)
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start callgate serve --http");
    let logged = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let mut errors = BufReader::new(child.stderr.take().expect("stderr")).lines();
    let into = logged.clone();
    tokio::spawn(async move {
        while let Ok(Some(line)) = errors.next_line().await {
            into.lock().expect("lines").push(line);
        }
    });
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
    (child, url, logged)
}

/// A 2026-07-28 HTTP client: no session, so a request that names no
/// conversation is stateless.
async fn stateless(url: &str) -> Client {
    callgate_testkit::connect_http(url, Revision::V2026_07_28)
        .await
        .expect("a stateless client")
}

/// `tool` (a meta-tool) with `arguments`, in `conversation` or in none, on
/// a task of its own.
fn send_in(
    client: &Client,
    conversation: Option<&str>,
    tool: &str,
    arguments: Value,
) -> JoinHandle<Value> {
    let peer = client.peer().clone();
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let mut params = CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments);
    if let Some(conversation) = conversation {
        let mut meta = serde_json::Map::new();
        meta.insert(META_KEY.into(), json!(conversation));
        params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    }
    tokio::spawn(async move {
        let answer = tokio::time::timeout(LIMIT, peer.call_tool(params))
            .await
            .expect("an answer in time")
            .expect("a tool result");
        let answer = serde_json::to_value(answer).expect("json");
        each_call_once(&answer);
        answer
    })
}

/// A direct call of `svc.<tool>`, in `conversation` or in none.
async fn direct_in(
    client: &Client,
    conversation: Option<&str>,
    tool: &str,
    arguments: Value,
) -> Value {
    send_in(
        client,
        conversation,
        "call_tool",
        json!({"tool": format!("svc.{tool}"), "arguments": arguments}),
    )
    .await
    .expect("task")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stateless_client_that_names_no_conversation_meets_no_conversation_limit() {
    // Ruling on the stateless client, a: each request that names no
    // conversation is in a new minted one, so `denials_per_conversation +
    // 2` denials over separate requests each keep their own code, none is
    // `too_many_denials`, and an allowed direct call after them is sent.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    let (mut child, url, _) = serve_http(&setup).await;
    let client = stateless(&url).await;
    let mut codes = Vec::new();
    for n in 0..4 {
        codes.push(code_of(&direct_in(&client, None, "blocked", json!({"n": n})).await).clone());
    }
    let ping = direct_in(&client, None, "ping", json!({})).await;
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    assert_eq!(codes, vec![json!("denied"); 4]);
    assert_ne!(ping["isError"], json!(true), "{ping}");
    assert_eq!(setup.received("ping"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_minted_id_sent_back_is_counted_and_refused_in_its_conversation() {
    // b: the client sends one minted id back and reaches the limit in it.
    // The next direct call and the next script in that conversation are
    // refused with `too_many_denials`; a request of the same principal that
    // names no conversation is not.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    let (mut child, url, _) = serve_http(&setup).await;
    let client = stateless(&url).await;
    let first = direct_in(&client, None, "ping", json!({})).await;
    let minted = first["_meta"][META_KEY]
        .as_str()
        .unwrap_or_else(|| panic!("no minted id in the result's _meta: {first}"))
        .to_owned();
    let mut codes = Vec::new();
    for n in 0..2 {
        codes.push(
            code_of(&direct_in(&client, Some(&minted), "blocked", json!({"n": n})).await).clone(),
        );
    }
    let refused = direct_in(&client, Some(&minted), "ping", json!({})).await;
    let scripted = send_in(
        &client,
        Some(&minted),
        "execute_code",
        json!({"code": "print(svc.ping())\n"}),
    )
    .await
    .expect("task");
    let elsewhere = direct_in(&client, None, "ping", json!({})).await;
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    assert_eq!(codes, vec![json!("denied"); 2]);
    assert_eq!(code_of(&refused), "too_many_denials", "{refused}");
    assert_eq!(code_of(&scripted), "too_many_denials", "{scripted}");
    assert_ne!(elsewhere["isError"], json!(true), "{elsewhere}");
    assert_eq!(
        setup.received("ping"),
        2,
        "the first ping and the one that named no conversation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approval_in_a_stateless_request_resets_no_named_conversation() {
    // c: a named conversation of the principal is at its limit. An approval
    // in a stateless request that names no conversation resets its own
    // count only, never that one's: the named conversation's next call is
    // still refused.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    let (mut child, url, _) = serve_http(&setup).await;
    let client = stateless(&url).await;
    for n in 0..2 {
        let _ = direct_in(&client, Some("c-named"), "blocked", json!({"n": n})).await;
    }
    let before = direct_in(&client, Some("c-named"), "ping", json!({})).await;
    let mut watch = setup.watch();
    let asked = send_in(
        &client,
        None,
        "call_tool",
        json!({"tool": "svc.refund", "arguments": {"n": 1}}),
    );
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let approved = asked.await.expect("task");
    let after = direct_in(&client, Some("c-named"), "ping", json!({})).await;
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    assert_eq!(
        code_of(&before),
        "too_many_denials",
        "at its limit: {before}"
    );
    assert_ne!(approved["isError"], json!(true), "{approved}");
    assert_eq!(setup.received("refund"), 1);
    assert_eq!(code_of(&after), "too_many_denials", "reset: {after}");
    assert_eq!(setup.received("ping"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_the_stateless_log_line_says_there_is_no_conversation_denial_limit() {
    // d: `serve` logs once, at the first stateless request that names no
    // conversation (F2 of the review of #281), and the line now also says
    // that this client has no conversation denial limit until it sends a
    // conversation id.
    let setup = Setup::new("", "60s", "");
    let (mut child, url, logged) = serve_http(&setup).await;
    let client = stateless(&url).await;
    let stateless_lines = |logged: &std::sync::Mutex<Vec<String>>| -> Vec<String> {
        logged
            .lock()
            .expect("lines")
            .iter()
            .filter(|line| line.to_lowercase().contains("stateless"))
            .cloned()
            .collect()
    };
    let _ = direct_in(&client, None, "ping", json!({})).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while stateless_lines(&logged).is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let at_first = stateless_lines(&logged);
    for n in 0..3 {
        let _ = direct_in(&client, None, "blocked", json!({"n": n})).await;
    }
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let all = stateless_lines(&logged);
    assert_eq!(at_first.len(), 1, "at the first request: {at_first:#?}");
    assert_eq!(all, at_first, "logged once");
    let line = all[0].to_lowercase();
    assert!(
        line.contains("denial") && line.contains("limit"),
        "it does not say there is no conversation denial limit: {}",
        all[0]
    );
}

// --- the architect's design review of #291 at 0339e6fe: the batch ruling, F1 to F5, A8 --------
//
// The batch ruling: a batch's certain denials are counted in `seq` order
// before anything is sent; an ask counts when it is refused, whenever that
// is; no call is held for an ask; a batch's answers are acted on in `seq`
// order, so an approval after the Nth denial is not acted on.

/// `serve`'s own channel in place of the terminal: the local callback to
/// `receiver`, which takes answers on `listen`; `[approvals]` gets `line`
/// too, such as `short_wait = "0s"`.
fn with_callback(
    setup: &Setup,
    receiver: &crate::approval_flows::Receiver,
    listen: &str,
    line: &str,
) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        "channels = [\"terminal\"]",
        &format!("channels = [\"callback\"]\n{line}"),
        1,
    );
    assert_ne!(changed, config, "the config lists the terminal channel");
    let changed = format!(
        "{changed}\n[approvals.callback]\nurl = {:?}\nlisten = {listen:?}\n\
         secret = \"secret:approvals-callback\"\n",
        receiver.url
    );
    std::fs::write(&path, changed).expect("config");
}

/// The request the callback got `n`th (from 1): its id and run id.
async fn delivered_request(
    receiver: &crate::approval_flows::Receiver,
    n: usize,
) -> (String, String) {
    let delivered = receiver.delivery(n).await;
    let request: Value = serde_json::from_slice(&delivered.body).expect("a JSON request");
    (
        request["id"].as_str().expect("id").to_owned(),
        request["run_id"].as_str().expect("run_id").to_owned(),
    )
}

/// `[approvals]` with `line` added, such as `short_wait = "0s"`.
fn with_approvals(setup: &Setup, line: &str) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        "channels = [\"terminal\"]",
        &format!("channels = [\"terminal\"]\n{line}"),
        1,
    );
    assert_ne!(changed, config, "the config lists the terminal channel");
    std::fs::write(&path, changed).expect("config");
}

/// The run an answer is about: `details.run_id`, or `run_id`.
fn run_id_of(answer: &Value) -> String {
    let content = &answer["structuredContent"];
    content["details"]["run_id"]
        .as_str()
        .or_else(|| content["run_id"].as_str())
        .unwrap_or_else(|| panic!("no run id: {answer}"))
        .to_owned()
}

/// The code of `run_id`'s `run_finished`, once it is journaled (15 s at
/// most).
async fn finished_code(setup: &Setup, run_id: &str) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let entries = journal_entries(setup.path()).await;
        if let Some(finished) = entries
            .iter()
            .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        {
            return finished.data["code"].clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{run_id} has no run_finished in 15 s"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `resume_run` for `run_id` from `conversation`, again every 100 ms while
/// it still waits for an answer (15 s at most): a stored run is ended, or
/// replayed, once its answer is in.
async fn resumed_once_answered(client: &Client, conversation: &str, run_id: &str) -> Value {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let answer = send(
            client,
            conversation,
            "resume_run",
            json!({"run_id": run_id}),
        )
        .await
        .expect("task");
        if code_of(&answer) != "approval_pending" {
            return answer;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{run_id} still waits 15 s after its answer: {answer}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until `svc` has received `n` calls to `tool` (15 s at most).
async fn until_received(setup: &Setup, tool: &str, n: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while setup.received(tool) < n {
        assert!(
            std::time::Instant::now() < deadline,
            "{tool} was received {} times, not {n}, in 15 s",
            setup.received(tool)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Whether `conversation` is spent: its next direct call, a ping the
/// policy allows, is refused with `too_many_denials`.
async fn spent(client: &Client, conversation: &str) -> bool {
    code_of(&direct(client, conversation, "ping", json!({})).await) == "too_many_denials"
}

/// Each approval item spent in the store, `(approval_id, item)`.
async fn approval_spends(setup: &Setup) -> Vec<(String, i64)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    sqlx::query_as("SELECT approval_id, item FROM approval_spends ORDER BY approval_id, item")
        .fetch_all(&pool)
        .await
        .expect("read the spends")
}

/// `callgate replay <run> --json`: its exit code and its document.
fn replayed(setup: &Setup, run_id: &str) -> (Option<i32>, Value) {
    let run = setup.callgate(&["replay", run_id, "--json"]);
    let document = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|_| panic!("replay --json:\n{}\n{}", run.stdout, run.stderr));
    (run.code, document)
}

const BATCH_ASK: &str = aliased!(
    "import asyncio\n\
                         try:\n\
                         \x20   await asyncio.gather(blocked(n=1), blocked(n=2), \
                         refund(n=3), svc.ping(n=4))\n\
                         except Exception:\n\
                         \x20   pass\n\
                         print('after')\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batchs_allowed_call_goes_out_at_once_and_a_refusal_in_the_short_wait_ends_the_run()
 {
    // [deny, deny, ask, allow], `denials_per_run = 3`: the allowed call is
    // sent before anyone answers, and a refusal within the short wait is
    // the third denial, so the live run ends `too_many_denials`.
    let setup = Setup::new("denials_per_run = 3", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let running = send(&client, "c-1", "execute_code", json!({"code": BATCH_ASK}));
    let request = watch.next().await;
    until_received(&setup, "ping", 1).await;
    watch.answer(&request, "deny").await;
    let answer = running.await.expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("ping"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_refusal_after_the_short_wait_ends_the_stored_run_approval_denied_and_counts() {
    // The same batch with `short_wait = "0s"`: the run is stored, its
    // allowed call already sent. The refusal ends the stored run with its
    // own code, `approval_denied` (rule 5), and still counts (F1): with
    // `denials_per_conversation = 3` the conversation is spent.
    let setup = Setup::new(
        "denials_per_run = 3\ndenials_per_conversation = 3",
        "60s",
        "",
    );
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", BATCH_ASK).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    until_received(&setup, "ping", 1).await;
    let request = watch.next().await;
    watch.answer(&request, "deny").await;
    let ended = resumed_once_answered(&client, "c-1", &run_id).await;
    let code = finished_code(&setup, &run_id).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&ended), "approval_denied", "{ended}");
    assert_eq!(code, "approval_denied");
    assert!(
        spent_after,
        "two denials and a refused ask did not spend the conversation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_whose_certain_denials_reach_the_limit_sends_and_asks_nothing_after() {
    // [deny, deny, deny, allow, ask], `denials_per_run = 3`: decided before
    // anything is sent, the third deny ends the run; the allowed call is
    // not sent and the ask is never asked.
    let setup = Setup::new("denials_per_run = 3", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(blocked(n=1), blocked(n=2), blocked(n=3), \
         svc.ping(n=4), refund(n=5))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("ping"), 0);
    assert_eq!(setup.received("refund"), 0);
    let run_id = run_id_of(&answer);
    let entries = journal_entries(setup.path()).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.run_id == run_id && e.kind == EntryKind::Approval),
        "the ask was asked"
    );
}

/// [ask, deny] in one batch, `denials_per_run = 1` (R1 of the re-check of
/// #291).
const ASK_BEFORE_THE_END: &str = aliased!(
    "import asyncio\n\
                                  await asyncio.gather(refund(n=1), blocked(n=2))\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_ask_before_the_nth_denial_is_not_asked_and_the_run_ends_at_once() {
    // R1 of the re-check of #291: the deny is certain at decision and is
    // the run's first denial of one, so the ask before it is never asked.
    // The run ends at once, `denied` with `too_many_denials`, not at its
    // wall time: no request, no approval record, nothing sent. The ask is
    // recorded `not_sent` (R5) and is no denial, so the answer does not
    // name its tool.
    let setup = Setup::new(
        "denials_per_run = 1",
        "60s",
        "[execute.limits]\nwall_ms = 30000",
    );
    let (child, client) = setup.serve(&[]).await;
    let begun = std::time::Instant::now();
    let answer = script(&client, "c-1", ASK_BEFORE_THE_END).await;
    let took = begun.elapsed();
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    // The failure this guards against takes the wall time, 30 s; the box
    // runs at load 20 (N1 of the re-check of #291 at 7030a333).
    assert!(
        took < Duration::from_secs(15),
        "the run took {took:?}: {answer}"
    );
    assert!(answer.to_string().contains("`svc.blocked`"), "{answer}");
    assert!(!answer.to_string().contains("`svc.refund`"), "{answer}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("blocked"), 0);
    let run_id = run_id_of(&answer);
    let entries = journal_entries(setup.path()).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.run_id == run_id && e.kind == EntryKind::Approval),
        "the ask was asked"
    );
    let ends = results_of(&setup, &run_id, 1).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(ends[0]["status"], "abandoned", "{ends:#?}");
    assert_eq!(ends[0]["reason"], "not_sent", "{ends:#?}");
    let finished = entries
        .iter()
        .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .expect("run_finished");
    assert_eq!(
        finished.data["code"], "too_many_denials",
        "{}",
        finished.data
    );
    assert!(
        finished.data.get("limit").is_none_or(Value::is_null),
        "{}",
        finished.data
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_ask_before_the_nth_denial_replays_to_the_same_end() {
    // R1: `callgate replay` of that run reaches the same end, `denied`,
    // with the ask served as never answered.
    let setup = Setup::new(
        "denials_per_run = 1",
        "60s",
        "[execute.limits]\nwall_ms = 30000",
    );
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", ASK_BEFORE_THE_END).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let (exit, document) = replayed(&setup, &run_id_of(&answer));
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert_eq!(document["end"]["state"], "denied", "{document}");
}

/// [ask, allow that answers after 2 s, deny] in one batch,
/// `denials_per_run = 1` (N1 of the re-check of #291 at `7030a333`).
const ASK_SLOW_DENY: &str = aliased!(
    "import asyncio\n\
                             await asyncio.gather(refund(n=1), svc.slow(n=2), blocked(n=3))\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unasked_asks_end_waits_for_the_batchs_sent_calls() {
    // N1: the deny ends the run, so the ask before it is not asked; the
    // allowed call before it is sent. The ask's end reaches the script only
    // once that call is back and the deny is recorded: `slow`'s result is
    // in the journal, the deny is recorded once and never `not_sent`, and
    // the run ends `too_many_denials`.
    let setup = Setup::new(
        "denials_per_run = 1",
        "60s",
        "[execute.limits]\nwall_ms = 30000",
    );
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", ASK_SLOW_DENY).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("slow"), 1);
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("blocked"), 0);
    let run_id = run_id_of(&answer);
    let slow = results_of(&setup, &run_id, 2).await;
    assert_eq!(slow.len(), 1, "{slow:#?}");
    assert_eq!(slow[0]["status"], "ok", "{slow:#?}");
    let entries = journal_entries(setup.path()).await;
    let denied = entries
        .iter()
        .filter(|e| {
            e.run_id == run_id
                && e.kind == EntryKind::Decision
                && e.data["sequence"] == 3
                && e.data["verdict"] == "deny"
        })
        .count();
    assert_eq!(denied, 1, "the deny's decisions");
    let third = results_of(&setup, &run_id, 3).await;
    assert!(
        !third.iter().any(|r| r["reason"] == "not_sent"),
        "the deny was recorded not sent: {third:#?}"
    );
    let finished = entries
        .iter()
        .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .expect("run_finished");
    assert_eq!(
        finished.data["code"], "too_many_denials",
        "{}",
        finished.data
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_unasked_asks_end_with_a_sent_call_replays_to_the_same_end() {
    // N1: the replay of that run reaches the same end.
    let setup = Setup::new(
        "denials_per_run = 1",
        "60s",
        "[execute.limits]\nwall_ms = 30000",
    );
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", ASK_SLOW_DENY).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let (exit, document) = replayed(&setup, &run_id_of(&answer));
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert_eq!(document["end"]["state"], "denied", "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_denies_after_the_nth_still_add_to_the_conversation() {
    // F9 of the design review of #291 (the re-check asks for its test):
    // three certain denies in one batch, `denials_per_run = 1` and
    // `denials_per_conversation = 3`. The first ends the run; the two after
    // it are not sent and the script never gets them, but each is a gate
    // denial in the conversation, so the conversation is spent. Counted
    // once each: a fourth would not be needed.
    let setup = Setup::new(
        "denials_per_run = 1\ndenials_per_conversation = 3",
        "60s",
        "",
    );
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(blocked(n=1), blocked(n=2), blocked(n=3))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let spent_after = spent(&client, "c-1").await;
    let other = spent(&client, "c-2").await;
    stop(child, client).await;
    assert!(spent_after, "the denies after the run's end did not count");
    assert!(!other, "another conversation is not spent");
    assert_eq!(setup.received("blocked"), 0);
}

/// `svc.unlisted` asked about too, so two asks of one batch can be told
/// apart.
const UNLISTED_ASKS: &str =
    "[[rule]]\nid      = \"unlisted-asks\"\ntools   = [\"svc.unlisted\"]\nverdict = \"ask\"\n";

/// [ask 1, ask 2]: `refund`, then `unlisted`.
const TWO_ASKS: &str = aliased!(
    "import asyncio\n\
                        try:\n\
                        \x20   await asyncio.gather(refund(n=1), unlisted(n=2))\n\
                        except Exception:\n\
                        \x20   pass\n"
);

/// The `refund` request and the `unlisted` one, in either order.
async fn refund_and_unlisted(watch: &mut Watch) -> (Value, Value) {
    let (first, second) = (watch.next().await, watch.next().await);
    if first.to_string().contains("svc.refund") {
        (first, second)
    } else {
        (second, first)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_refusal_is_an_answer_in_seq_order_live_and_resumed() {
    // R2 of the re-check of #291: [ask 1, ask 2], `denials_per_run = 1`, 1
    // approved and 2 denied. Live, the answers are acted on in `seq` order:
    // call 1 is sent, then the refusal ends the run. With the same answers
    // after the short wait and a `resume_run`, the stored refusal is an
    // answer too, not a certain denial at decision: the resumed run sends
    // the same call and ends the same way.
    let mut ends = Vec::new();
    for resumed in [false, true] {
        let setup = Setup::new("denials_per_run = 1", "60s", UNLISTED_ASKS);
        if resumed {
            with_approvals(&setup, "short_wait = \"0s\"");
        }
        let (child, client) = setup.serve(&[]).await;
        let mut watch = setup.watch();
        let answer = if resumed {
            let pending = script(&client, "c-1", TWO_ASKS).await;
            assert_eq!(code_of(&pending), "approval_pending", "{pending}");
            let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
            watch.answer(&refund, "approve").await;
            watch.answer(&unlisted, "deny").await;
            resumed_once_answered(&client, "c-1", &run_id_of(&pending)).await
        } else {
            let running = send(&client, "c-1", "execute_code", json!({"code": TWO_ASKS}));
            let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
            watch.answer(&refund, "approve").await;
            watch.answer(&unlisted, "deny").await;
            running.await.expect("task")
        };
        stop(child, client).await;
        let how = if resumed { "resumed" } else { "live" };
        assert_eq!(code_of(&answer), "too_many_denials", "{how}: {answer}");
        assert_eq!(setup.received("refund"), 1, "{how}: call 1 is sent");
        assert_eq!(setup.received("unlisted"), 0, "{how}");
        ends.push(code_of(&answer).clone());
    }
    assert_eq!(ends[0], ends[1]);
}

/// Makes `refund` denied by its rule from the next start of `serve` on.
fn stop_refunds(setup: &Setup) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        "tools   = [\"svc.refund\"]\nverdict = \"ask\"",
        "tools   = [\"svc.refund\"]\nverdict = \"deny\"\nreason  = \"Refunds are stopped.\"",
        1,
    );
    assert_ne!(changed, config, "the config asks about refunds");
    std::fs::write(&path, changed).expect("config");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_refusal_after_a_certain_deny_ended_the_resumed_run_does_not_count() {
    // N5 of the re-check of #291 at `7030a333`: [ask 1, ask 2], 1 approved
    // and 2 denied after the short wait. Before the resume the policy
    // denies `refund`, so the resumed batch's call 1 is a certain deny,
    // its first of `denials_per_run = 1`: the run ends at decision. Call
    // 2's stored refusal comes after that end, and the live run acts on no
    // answer after its end, so it does not count. The deny counts, once:
    // with `denials_per_conversation = 2` the conversation is not spent.
    let setup = Setup::new(
        "denials_per_run = 1\ndenials_per_conversation = 2",
        "60s",
        UNLISTED_ASKS,
    );
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", TWO_ASKS).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    watch.answer(&refund, "approve").await;
    watch.answer(&unlisted, "deny").await;
    stop(child, client).await;
    stop_refunds(&setup);
    let (child, client) = setup.serve(&[]).await;
    let ended = resumed_once_answered(&client, "c-1", &run_id).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&ended), "too_many_denials", "{ended}");
    assert!(!spent_after, "the refusal after the run's end counted");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("unlisted"), 0);
}

/// [ask 1, ask 2, ask 3]: `refund`, `unlisted`, `refund`.
const THREE_ASKS: &str = aliased!(
    "import asyncio\n\
                          try:\n\
                          \x20   await asyncio.gather(refund(n=1), unlisted(n=2), \
                          refund(n=3))\n\
                          except Exception:\n\
                          \x20   pass\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_refusal_after_an_answer_ended_the_resumed_run_does_not_count() {
    // N5: [ask 1, ask 2, ask 3], 1 and 2 denied and 3 approved after the
    // short wait, `denials_per_run = 1`. The resumed run acts on the
    // answers in `seq` order: call 1's refusal is its first denial and ends
    // it; call 2's refusal comes after the end and does not count, as the
    // live run would not act on it. With `denials_per_conversation = 2`
    // the conversation is not spent.
    let setup = Setup::new(
        "denials_per_run = 1\ndenials_per_conversation = 2",
        "60s",
        UNLISTED_ASKS,
    );
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", THREE_ASKS).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let third = callgate_gate::args_hash(&json!({"n": 3})).to_string();
    for _ in 0..3 {
        let request = watch.next().await;
        let item = &request["items"][0];
        let answer = if item["tool"] == "svc.refund" && item["args_hash"] == third.as_str() {
            "approve"
        } else {
            "deny"
        };
        watch.answer(&request, answer).await;
    }
    let ended = resumed_once_answered(&client, "c-1", &run_id).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&ended), "too_many_denials", "{ended}");
    assert!(!spent_after, "the refusal after the run's end counted");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("unlisted"), 0);
}

/// [ask 1, ask 2]: `unlisted`, then `refund`.
const UNLISTED_THEN_REFUND: &str = aliased!(
    "import asyncio\n\
                                    try:\n\
                                    \x20   await asyncio.gather(unlisted(n=1), refund(n=2))\n\
                                    except Exception:\n\
                                    \x20   pass\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_refusal_before_a_certain_deny_that_ends_the_resumed_run_does_not_count() {
    // N5, builder 3's reading, ruled on #291: [ask 1, ask 2], 1 denied and
    // 2 approved after the short wait. Before the resume the policy denies
    // `refund`, so the resumed batch's call 2 is a certain deny, its first
    // of `denials_per_run = 1`, and the run ends at decision. The live run
    // under this policy would never have asked call 1, so call 1's stored
    // refusal is not acted on and does not count, though it comes first in
    // `seq`: with `denials_per_conversation = 2` the conversation is not
    // spent. A person did answer it, so its `approval` record is journaled,
    // once (R4).
    let setup = Setup::new(
        "denials_per_run = 1\ndenials_per_conversation = 2",
        "60s",
        UNLISTED_ASKS,
    );
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", UNLISTED_THEN_REFUND).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    watch.answer(&unlisted, "deny").await;
    watch.answer(&refund, "approve").await;
    stop(child, client).await;
    stop_refunds(&setup);
    let (child, client) = setup.serve(&[]).await;
    let ended = resumed_once_answered(&client, "c-1", &run_id).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code_of(&ended), "too_many_denials", "{ended}");
    assert!(
        !spent_after,
        "the stored refusal before the certain deny counted"
    );
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("unlisted"), 0);
    let refused = unlisted["id"].as_str().expect("an id");
    let records = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| {
            e.run_id == run_id
                && e.kind == EntryKind::Approval
                && e.data["approval_id"].as_str() == Some(refused)
        })
        .count();
    assert_eq!(records, 1, "the refused request's `approval` records");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resumed_run_journals_each_answered_request_once() {
    // R4 of the re-check of #291: [deny, ask 2, ask 3], `denials_per_run =
    // 2`, the same answers as the live case (3 approved, 2 denied), given
    // after the short wait. The resumed run ends as the live run does, at
    // call 2's refusal, `too_many_denials` (R2): call 1's served denial
    // reaches the script only once the batch's calls are out, as live (F1),
    // so the script's `gather` cannot end the run first. It never reaches
    // call 3, yet each request a person answered gets its `approval`
    // record, once, and call 3's approval is not spent.
    let setup = Setup::new("denials_per_run = 2", "60s", UNLISTED_ASKS);
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(blocked(n=1), refund(n=2), unlisted(n=3))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    watch.answer(&unlisted, "approve").await;
    watch.answer(&refund, "deny").await;
    let answer = resumed_once_answered(&client, "c-1", &run_id).await;
    stop(child, client).await;

    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("unlisted"), 0, "call 3 was sent");
    assert_eq!(setup.received("refund"), 0);
    let entries = journal_entries(setup.path()).await;
    let mut decided: Vec<String> = entries
        .iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::Approval)
        .map(|e| {
            e.data["approval_id"]
                .as_str()
                .unwrap_or_default()
                .to_owned()
        })
        .collect();
    decided.sort();
    let mut answered = vec![
        refund["id"].as_str().expect("an id").to_owned(),
        unlisted["id"].as_str().expect("an id").to_owned(),
    ];
    answered.sort();
    assert_eq!(
        decided, answered,
        "one `approval` record per answered request"
    );
    assert_eq!(
        approval_spends(&setup).await,
        Vec::<(String, i64)>::new(),
        "approval 3 was spent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approval_after_the_nth_denial_of_a_batch_is_not_acted_on() {
    // [deny, ask 2, ask 3], `denials_per_run = 2`, ask 3 approved first and
    // ask 2 refused: the answers are acted on in `seq` order, so the
    // refusal is the second denial and ends the run. Call 3 is not sent,
    // its approval is not spent (no `allow` for it), its request is
    // journaled as decided, and the conversation's count is not reset.
    let asks = "[[rule]]\nid      = \"unlisted-asks\"\ntools   = [\"svc.unlisted\"]\n\
                verdict = \"ask\"\n";
    let setup = Setup::new(
        "denials_per_run = 2\ndenials_per_conversation = 3",
        "60s",
        asks,
    );
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let running = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": aliased!("import asyncio\n\
                        try:\n\
                        \x20   await asyncio.gather(blocked(n=1), refund(n=2), \
                        unlisted(n=3))\n\
                        except Exception:\n\
                        \x20   pass\n")}),
    );
    let (first, second) = (watch.next().await, watch.next().await);
    let (third, refund) = if first.to_string().contains("svc.unlisted") {
        (first, second)
    } else {
        (second, first)
    };
    watch.answer(&third, "approve").await;
    watch.answer(&refund, "deny").await;
    let answer = running.await.expect("task");
    let _ = direct(&client, "c-1", "blocked", json!({"n": 4})).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;

    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("unlisted"), 0, "call 3 was sent");
    assert_eq!(setup.received("refund"), 0);
    let run_id = run_id_of(&answer);
    let entries = journal_entries(setup.path()).await;
    assert!(
        !entries.iter().any(|e| e.run_id == run_id
            && e.kind == EntryKind::Decision
            && e.data["tool"] == "svc.unlisted"
            && e.data["verdict"] == "allow"),
        "approval 3 was spent"
    );
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.run_id == run_id && e.kind == EntryKind::Approval)
            .count(),
        2,
        "each request is journaled as decided"
    );
    assert!(spent_after, "approval 3 reset the conversation's count");
    // R3 of the re-check of #291: nothing is spent in the store before
    // the call's turn comes, so approval 3's item never is.
    assert_eq!(
        approval_spends(&setup).await,
        Vec::<(String, i64)>::new(),
        "approval 3 was spent"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_too_many_denials_answer_carries_denials_per_run() {
    // F5: errors.md says the answer's details carry the limit.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!("for i in range(2):\n    try:\n        blocked(n=i)\n    except Exception:\n        pass\n"),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(
        answer["structuredContent"]["details"]["denials_per_run"],
        json!(2),
        "{answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_run_ended_with_a_not_sent_call_replays_to_its_end() {
    // F4: the five-call batch, `denials_per_run = 2`, whose fifth call is
    // allowed and not sent: `callgate replay` answers that call from its
    // `abandoned` record and ends where the run ended, `denied` with
    // `too_many_denials`.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.ping(n=1), blocked(n=2), svc.metered(n=3), \
         blocked(n=4), svc.ping(n=5))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let (exit, document) = replayed(&setup, &run_id_of(&answer));
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert_eq!(document["end"]["state"], "denied", "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_run_ended_by_its_refusal_replays_to_its_end() {
    // F4: a stored run whose ask was refused, ended by the resume that
    // finds it refused, replays to the same end: `denied`.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let request = watch.next().await;
    watch.answer(&request, "deny").await;
    let ended = resumed_once_answered(&client, "c-1", &run_id).await;
    stop(child, client).await;
    assert_eq!(code_of(&ended), "approval_denied", "{ended}");
    let (exit, document) = replayed(&setup, &run_id);
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(document["matched"], json!(true), "{document}");
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert_eq!(document["end"]["state"], "denied", "{document}");
}

/// Call `seq`'s result records in run `run_id`.
async fn results_of(setup: &Setup, run_id: &str, seq: u64) -> Vec<Value> {
    journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| {
            e.run_id == run_id
                && e.kind == EntryKind::Result
                && e.data["sequence"].as_u64() == Some(seq)
        })
        .map(|e| e.data)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_ask_still_waiting_when_its_run_ends_is_not_sent() {
    // R5, the re-check of #291 at `7030a333`: [heavy, heavy, ask],
    // `run_results_mb = 1`. The second `heavy` ends the run (DAT-002) while
    // the ask still waits for its answer: call 3 was decided and never
    // sent, so its result is `abandoned` with `not_sent`, never
    // `run_ended`.
    let setup = Setup::new("run_results_mb = 1", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.heavy(n=1), svc.heavy(n=2), refund(n=3))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "limit_exceeded", "{answer}");
    assert_eq!(setup.received("refund"), 0);
    let ends = results_of(&setup, &run_id_of(&answer), 3).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(ends[0]["status"], "abandoned", "{ends:#?}");
    assert_eq!(ends[0]["reason"], "not_sent", "{ends:#?}");
}

/// A call's entry in `answer`'s partial-failure report.
fn report_entry(answer: &Value, seq: u64) -> Value {
    answer["structuredContent"]["details"]["calls"]
        .as_array()
        .expect("a report")
        .iter()
        .find(|call| call["seq"] == json!(seq))
        .cloned()
        .unwrap_or(Value::Null)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_ended_at_a_denial_ends_there_while_a_call_is_out() {
    // The 1-in-30 flake of `app_008_a_run_ended_with_a_not_sent_call_
    // replays_to_its_end` on #291, made certain: #3 is `slow` (2 s), so it
    // is still out when the script could act on #2's denial. The second
    // denial (#4) ends the run, which is certain before anything is sent:
    // the run ends there with `too_many_denials`, whatever the script does
    // with an earlier result. #3 is sent once and keeps its result, #5 is
    // not sent, and each call is in the report once.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.ping(n=1), blocked(n=2), svc.slow(n=3), \
         blocked(n=4), svc.ping(n=5))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("slow"), 1, "#3 was sent once");
    assert_eq!(setup.received("ping"), 1, "#5 was not sent");
    assert_eq!(report_entry(&answer, 3)["status"], "ok", "{answer}");
    assert_eq!(report_entry(&answer, 5)["status"], "abandoned", "{answer}");
    let (exit, document) = replayed(&setup, &run_id_of(&answer));
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert_eq!(document["end"]["state"], "denied", "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_run_whose_end_is_certain_answers_it_whatever_its_script_does() {
    // I2 of the architect's ruling on the #291 race: [failing, slow, ask]
    // after a first denial, `denials_per_run = 2`. The person refuses the
    // ask at once: the second denial, so the run's end is certain while
    // `slow` is out. A second later `failing`'s tool error reaches the
    // script, which catches it and ends on its own before `slow` is back.
    // The run still answers `too_many_denials`, once `slow` is back and
    // recorded.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let running = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": aliased!("import asyncio\n\
                        try:\n\
                        \x20   await blocked(n=1)\n\
                        except Exception:\n\
                        \x20   pass\n\
                        try:\n\
                        \x20   await asyncio.gather(svc.failing(n=2), svc.slow(n=3), \
                        refund(n=4))\n\
                        except Exception:\n\
                        \x20   pass\n")}),
    );
    let refund = watch.next().await;
    watch.answer(&refund, "deny").await;
    let answer = running.await.expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("slow"), 1);
    assert_eq!(report_entry(&answer, 2)["status"], "tool_error", "{answer}");
    assert_eq!(report_entry(&answer, 3)["status"], "ok", "{answer}");
    let ends = results_of(&setup, &run_id_of(&answer), 3).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(
        ends[0]["status"], "ok",
        "#3 is back and recorded: {ends:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_call_the_script_makes_after_its_runs_end_is_certain_is_not_sent() {
    // I1 of the architect's ruling on the #291 race: [ping, deny, slow,
    // deny], `denials_per_run = 2`. Call 4's denial makes the run's end
    // certain before anything is sent. Whatever the script gets meanwhile,
    // a call it makes after that (#5) is not sent, and the run answers
    // `too_many_denials`.
    let setup = Setup::new("denials_per_run = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.ping(n=1), blocked(n=2), svc.slow(n=3), \
         blocked(n=4))\n\
         except Exception:\n\
         \x20   svc.metered(n=5)\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("metered"), 0, "#5 was sent");
    assert_eq!(setup.received("slow"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_stored_at_its_ask_halts_there_while_a_call_is_out() {
    // The halt's form of the #291 race, found by the stress run of
    // `denial_escalation` (1 in about 150 there, in
    // `app_008_a_refusal_after_the_short_wait_ends_the_stored_run_...`):
    // [deny, slow, ask], `short_wait = "0s"`. The ask stores the run at
    // once, and the denial, held until the batch's calls are out, reaches
    // the script while `slow` is out. The script catches it and finishes,
    // but the run halts at its ask, as the host decided, once `slow` is
    // back: `approval_pending`.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(blocked(n=1), svc.slow(n=2), refund(n=3))\n\
         except Exception:\n\
         \x20   pass\n\
         print('after')\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_pending", "{answer}");
    assert_eq!(setup.received("slow"), 1);
    assert_eq!(setup.received("refund"), 0);
    let ends = results_of(&setup, &run_id_of(&answer), 2).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(
        ends[0]["status"], "ok",
        "#2 is back and recorded: {ends:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denial_whose_run_ended_another_way_is_in_the_report_once() {
    // The sibling of the flake (builder 3's cause on #291): [heavy, heavy,
    // blocked, ask], `run_results_mb = 1`. #3's denial is held until every
    // call of the batch is out, and the ask (#4) is never answered, so it
    // never is: the second `heavy` ends the run (DAT-002) first. #3, which
    // the script never got, is in the report once, `abandoned`, and its
    // result is `abandoned` with `not_sent`.
    let setup = Setup::new("run_results_mb = 1", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.heavy(n=1), svc.heavy(n=2), blocked(n=3), \
         refund(n=4))\n\
         except Exception:\n\
         \x20   pass\n"
        ),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "limit_exceeded", "{answer}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(report_entry(&answer, 3)["status"], "abandoned", "{answer}");
    let ends = results_of(&setup, &run_id_of(&answer), 3).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(ends[0]["status"], "abandoned", "{ends:#?}");
    assert_eq!(ends[0]["reason"], "not_sent", "{ends:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_run_ended_by_wall_time_with_a_call_in_flight_is_refused_results_missing() {
    // R5 of the re-check of #291: a call sent and never answered, its run
    // ended by wall time, has no outcome a replay could serve, so the
    // replay is refused with `results_missing`, as before F4.
    let setup = Setup::new("", "60s", "[execute.limits]\nwall_ms = 5000");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", "print(svc.hang(n=1))\n").await;
    stop(child, client).await;
    let run_id = run_id_of(&answer);
    let ends = results_of(&setup, &run_id, 1).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(ends[0]["status"], "abandoned", "{ends:#?}");
    assert_eq!(ends[0]["reason"], "run_wall_time", "{ends:#?}");
    let (exit, document) = replayed(&setup, &run_id);
    assert_ne!(exit, Some(0), "{document}");
    assert_eq!(document["error"]["code"], "results_missing", "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_call_out_when_its_run_ended_another_way_is_run_ended_never_not_sent() {
    // R5: a call sent and still out when its run ended for another reason
    // (here DAT-002's `run_results_mb`, passed by the second `heavy`) is
    // `abandoned` with `run_ended`: a sent call is never recorded as not
    // sent. (Its replay is refused at call 2, the call that stopped the run
    // and has no outcome, so the replay rule for `run_ended` is pinned in
    // replay.rs's unit tests.)
    let setup = Setup::new("run_results_mb = 1", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        "import asyncio\n\
         try:\n\
         \x20   await asyncio.gather(svc.heavy(n=1), svc.heavy(n=2), svc.hang(n=3))\n\
         except Exception:\n\
         \x20   pass\n",
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "limit_exceeded", "{answer}");
    let ends = results_of(&setup, &run_id_of(&answer), 3).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(ends[0]["status"], "abandoned", "{ends:#?}");
    assert_eq!(ends[0]["reason"], "run_ended", "{ends:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_each_stored_scripts_refused_ask_counts_once_and_five_spend_the_default() {
    // F1: a script's ask refused after its run was stored counts one
    // denial in the run's conversation, once. With the default limit, 5:
    // after four such scripts the conversation is not spent (counted
    // twice, it would be); after the fifth it is.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut codes = Vec::new();
    let mut after_four = None;
    for n in 0..5 {
        let pending = script(
            &client,
            "c-1",
            &format!(aliased!("print(refund(n={n}))\n"), n = n),
        )
        .await;
        assert_eq!(code_of(&pending), "approval_pending", "{pending}");
        let request = watch.next().await;
        watch.answer(&request, "deny").await;
        let run_id = run_id_of(&pending);
        codes.push(code_of(&resumed_once_answered(&client, "c-1", &run_id).await).clone());
        if n == 3 {
            after_four = Some(spent(&client, "c-1").await);
        }
    }
    let after_five = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(codes, vec![json!("approval_denied"); 5]);
    assert_eq!(
        after_four,
        Some(false),
        "four refusals counted more than four"
    );
    assert!(
        after_five,
        "five refused stored asks did not spend the conversation"
    );
}

/// Run `run_id`'s `run_finished` code, once it is recorded within
/// `within`.
async fn finished_within(setup: &Setup, run_id: &str, within: Duration) -> Value {
    let deadline = std::time::Instant::now() + within;
    loop {
        let entries = journal_entries(setup.path()).await;
        if let Some(finished) = entries
            .iter()
            .find(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        {
            return finished.data["code"].clone();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{run_id} has no run_finished in {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Within a minute, and a little more for a loaded box (R6).
const WITHIN_A_MINUTE: Duration = Duration::from_secs(70);

/// Waits until conversation `key` has counted `n` denials, within `within`
/// (the re-check of #291 at `7030a333`: a run's `run_finished` is written
/// before its count, which follows the flush).
async fn until_counted(setup: &Setup, key: &str, n: i64, within: Duration) {
    let deadline = std::time::Instant::now() + within;
    loop {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(setup.path().join("journal.db"))
                    .read_only(true),
            )
            .await
            .expect("open the store read-only");
        let counted: Option<i64> =
            sqlx::query_scalar("SELECT denials FROM conversations WHERE key = ?")
                .bind(key)
                .fetch_optional(&pool)
                .await
                .expect("read the conversation");
        pool.close().await;
        if counted.unwrap_or(0) >= n {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{key} counted {counted:?} of {n} denials in {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denied_stored_run_counts_without_a_resume() {
    // R6 of the re-check of #291: five scripts whose asks a person denies
    // after the short wait, none of them resumed, in one `serve`. A stored
    // run is ended when its request is refused, not when someone next
    // looks, so each counts in the conversation, and the sixth script is
    // refused with `too_many_denials` (the default limit, 5). The denials
    // come from `callgate approvals watch`, another process, which never
    // writes a run's journal: `serve` ends each run at its sweep.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut runs = Vec::new();
    for n in 0..5 {
        let pending = script(
            &client,
            "c-1",
            &format!(aliased!("print(refund(n={n}))\n"), n = n),
        )
        .await;
        assert_eq!(code_of(&pending), "approval_pending", "{pending}");
        let request = watch.next().await;
        watch.answer(&request, "deny").await;
        runs.push(run_id_of(&pending));
    }
    let mut codes = Vec::new();
    for run_id in &runs {
        codes.push(finished_within(&setup, run_id, WITHIN_A_MINUTE).await);
    }
    until_counted(&setup, "c-1", 5, WITHIN_A_MINUTE).await;
    let sixth = script(&client, "c-1", "print(svc.ping(n=1))\n").await;
    stop(child, client).await;
    assert_eq!(codes, vec![json!("approval_denied"); 5]);
    assert_eq!(code_of(&sixth), "too_many_denials", "{sixth}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("ping"), 0);
}

/// The denials conversation `key` has counted, as the store holds them.
async fn denials_counted(setup: &Setup, key: &str) -> Option<i64> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let counted = sqlx::query_scalar("SELECT denials FROM conversations WHERE key = ?")
        .bind(key)
        .fetch_optional(&pool)
        .await
        .expect("read the conversation");
    pool.close().await;
    counted
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_sweep_counts_each_refused_request_of_a_stored_batch() {
    // Ruling 2 on #291 (`end_refused`): [ask 1, ask 2], both denied after
    // the short wait and never resumed, `denials_per_run = 1`. The sweep
    // ends the run `approval_denied` and counts each refused request of
    // its batch, 2, where a resume counts them in `seq` order up to the
    // run's end, 1 (`…_after_an_answer_ended_the_resumed_run_does_not_count`).
    // With `denials_per_conversation = 2` the conversation is spent.
    let setup = Setup::new(
        "denials_per_run = 1\ndenials_per_conversation = 2",
        "60s",
        UNLISTED_ASKS,
    );
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", TWO_ASKS).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    watch.answer(&refund, "deny").await;
    watch.answer(&unlisted, "deny").await;
    let code = finished_within(&setup, &run_id, WITHIN_A_MINUTE).await;
    until_counted(&setup, "c-1", 2, WITHIN_A_MINUTE).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code, json!("approval_denied"));
    assert_eq!(denials_counted(&setup, "c-1").await, Some(2));
    assert!(spent_after, "the sweep did not count both refusals");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("unlisted"), 0);
}

/// [allow that answers after 10 s, ask] (N2 of the re-check of #291 at
/// `7030a333`).
const LAG_THEN_ASK: &str = aliased!(
    "import asyncio\n\
                            try:\n\
                            \x20   await asyncio.gather(svc.lag(n=1), refund(n=2))\n\
                            except Exception:\n\
                            \x20   pass\n"
);

#[rstest::rstest]
#[case::on_one_clock(None)]
#[case::the_clock_moved_past_its_live_until(Some(600))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_sweep_never_ends_a_run_its_process_still_runs(#[case] jump: Option<u64>) {
    // N2: with `short_wait = "0s"` the run is stored and its short wait
    // has passed while it still waits for `lag`. A person denies through
    // `serve`'s own channel 6 s after the request, which wakes the sweep
    // at once, while `lag` is out. The sweep leaves the run to the process
    // that runs it: the run suspends once `lag` is back, and is ended
    // then, once, `approval_denied`, its `run_finished` after `lag`'s
    // result.
    //
    // In the second case the clock moves ten minutes on once the request
    // is out, past the row's `live_until_ms` (its store, plus the wall
    // time, plus the short wait), while `lag` is still out: only the
    // process's own set of the runs it runs keeps the sweep off the run.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "1h", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let (child, client) = setup
        .serve(&[("CALLGATE_TEST_CLOCK", clock_env.as_str())])
        .await;
    let pending = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": LAG_THEN_ASK}),
    );
    let (id, run_id) = delivered_request(&receiver, 1).await;
    if let Some(seconds) = jump {
        set_clock(&clock, seconds);
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    // Signed at `serve`'s time, the test clock's.
    let deny = json!({"id": id, "answer": "deny"}).to_string().into_bytes();
    let signed =
        crate::approval_flows::signature("answer", CLOCK_START_S + jump.unwrap_or(0), &deny);
    let (status, body) = crate::approval_flows::post(
        &listen,
        &format!("/approvals/{id}"),
        None,
        &[("Callgate-Signature", signed)],
        &deny,
    )
    .await;
    assert_eq!(status, 204, "{body}");
    let pending = pending.await.expect("task");
    let code = finished_within(&setup, &run_id, WITHIN_A_MINUTE).await;
    stop(child, client).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    assert_eq!(code, "approval_denied");
    assert_eq!(setup.received("lag"), 1);
    let entries: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id)
        .collect();
    let finished: Vec<u64> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::RunFinished)
        .map(|e| e.index)
        .collect();
    assert_eq!(finished.len(), 1, "{entries:#?}");
    let lagged = entries
        .iter()
        .find(|e| e.kind == EntryKind::Result && e.data["sequence"] == 1)
        .unwrap_or_else(|| panic!("no result for `lag`: {entries:#?}"));
    assert_eq!(lagged.data["status"], "ok", "{entries:#?}");
    assert!(
        lagged.index < finished[0],
        "the run ended before `lag` was back: {entries:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_run_denied_through_serves_channel_counts_at_once() {
    // R6, the re-check of #291 at `7030a333`: the same five scripts, each
    // denied after the short wait through `serve`'s own channel, the local
    // callback. `serve` stores the denial and wakes its sweep, so each run
    // is ended at once, not at the next tick: the five count well within
    // the 10 s tick, and the sixth script is refused.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut runs = Vec::new();
    for n in 0..5 {
        let pending = script(
            &client,
            "c-1",
            &format!(aliased!("print(refund(n={n}))\n"), n = n),
        )
        .await;
        assert_eq!(code_of(&pending), "approval_pending", "{pending}");
        let (id, run_id) = delivered_request(&receiver, n + 1).await;
        assert_eq!(run_id, run_id_of(&pending));
        let (status, body) =
            crate::approval_flows::answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
        assert_eq!(status, 204, "{body}");
        runs.push(run_id);
    }
    let mut codes = Vec::new();
    for run_id in &runs {
        codes.push(finished_within(&setup, run_id, Duration::from_secs(8)).await);
    }
    until_counted(&setup, "c-1", 5, Duration::from_secs(8)).await;
    let sixth = script(&client, "c-1", "print(svc.ping(n=1))\n").await;
    stop(child, client).await;
    assert_eq!(codes, vec![json!("approval_denied"); 5]);
    assert_eq!(code_of(&sixth), "too_many_denials", "{sixth}");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("ping"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_expired_stored_run_counts_without_a_resume() {
    // R6: the same five scripts with each request left to expire, the
    // clock moved past the expiry. `serve` ends each run within a minute
    // of its expiry, by its sweep on a timer as well as at start, so the
    // five count and the sixth script is refused.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let (child, client) = setup
        .serve(&[("CALLGATE_TEST_CLOCK", clock_env.as_str())])
        .await;
    let mut runs = Vec::new();
    for n in 0..5 {
        let pending = script(
            &client,
            "c-1",
            &format!(aliased!("print(refund(n={n}))\n"), n = n),
        )
        .await;
        assert_eq!(code_of(&pending), "approval_pending", "{pending}");
        runs.push(run_id_of(&pending));
    }
    set_clock(&clock, 61);
    let mut codes = Vec::new();
    for run_id in &runs {
        codes.push(finished_within(&setup, run_id, WITHIN_A_MINUTE).await);
    }
    until_counted(&setup, "c-1", 5, WITHIN_A_MINUTE).await;
    let sixth = script(&client, "c-1", "print(svc.ping(n=1))\n").await;
    stop(child, client).await;
    assert_eq!(codes, vec![json!("approval_expired"); 5]);
    assert_eq!(code_of(&sixth), "too_many_denials", "{sixth}");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_scripts_ask_that_expires_counts() {
    // F1: an ask left to expire after its run was stored counts too. Its
    // run is ended `approval_expired` (by `serve`, or by the resume that
    // finds it expired), and with `denials_per_conversation = 1` the
    // conversation is then spent.
    let setup = Setup::new("denials_per_conversation = 1", "1s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    tokio::time::sleep(Duration::from_secs(3)).await;
    let _ = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    let code = finished_code(&setup, &run_id).await;
    let spent_after = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code, "approval_expired");
    assert!(spent_after, "the expired ask did not count");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_the_sweep_at_start_counts_an_expired_stored_run_once() {
    // F1: a stored run whose ask expired while `serve` was down is ended by
    // the sweep at the next start, and counts once. With
    // `denials_per_conversation = 2`: after the restart the conversation is
    // not spent (counted twice, it would be), and one more denial spends it
    // (not counted, it would not).
    let setup = Setup::new("denials_per_conversation = 2", "1s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    stop(child, client).await;
    tokio::time::sleep(Duration::from_secs(3)).await;

    let (child, client) = setup.serve(&[]).await;
    let code = finished_code(&setup, &run_id).await;
    let after_sweep = spent(&client, "c-1").await;
    let _ = direct(&client, "c-1", "blocked", json!({"n": 1})).await;
    let after_one_more = spent(&client, "c-1").await;
    stop(child, client).await;
    assert_eq!(code, "approval_expired");
    assert!(!after_sweep, "the sweep counted the expired ask twice");
    assert!(after_one_more, "the sweep did not count the expired ask");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resumed_run_counts_in_the_conversation_it_started_in() {
    // F2: a run's own conversation is the one it started in, whoever
    // resumes it. `denials_per_conversation = 2`. A has one denial; a
    // script started in A asks and is stored; the approval of A's request
    // resets A; the run is resumed from B and makes one denial, which
    // counts in A (A = 1, not spent; B untouched). Then one denial in B
    // leaves B unspent (B = 1), and one more in A spends A.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let _ = direct(&client, "conv-a", "blocked", json!({"n": 1})).await;
    let pending = script(
        &client,
        "conv-a",
        aliased!(
            "print(refund(n=1))\ntry:\n    blocked(n=2)\nexcept Exception:\n    pass\n\
         print('resumed')\n"
        ),
    )
    .await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let resumed = resumed_once_answered(&client, "conv-b", &run_id).await;
    let a_after_resume = spent(&client, "conv-a").await;
    let _ = direct(&client, "conv-b", "blocked", json!({"n": 3})).await;
    let b_after_one = spent(&client, "conv-b").await;
    let _ = direct(&client, "conv-a", "blocked", json!({"n": 4})).await;
    let a_after_two = spent(&client, "conv-a").await;
    stop(child, client).await;

    assert!(resumed.to_string().contains("resumed"), "{resumed}");
    assert_eq!(setup.received("refund"), 1);
    assert!(
        !a_after_resume,
        "A was not reset by its approval, or counted twice"
    );
    assert!(!b_after_one, "the resumed run's denial counted in B");
    assert!(a_after_two, "the resumed run's denial did not count in A");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_new_script_fails_closed_when_the_count_cannot_be_read() {
    // F3: the store cannot read the conversation's denials. A new script is
    // refused with `taint_unavailable`, with a complete run record, and
    // calls nothing.
    let setup = Setup::new("", "60s", "");
    let (child, client) = setup
        .serve(&[("CALLGATE_TEST_STORE", "fail:conversation_denials")])
        .await;
    let answer = script(&client, "c-1", "print(svc.ping())\n").await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "taint_unavailable", "{answer}");
    assert_eq!(setup.received("ping"), 0);
    let entries = journal_entries(setup.path()).await;
    let started: Vec<_> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::RunStarted)
        .collect();
    assert_eq!(started.len(), 1, "one run record");
    assert!(
        entries
            .iter()
            .any(|e| e.run_id == started[0].run_id && e.kind == EntryKind::RunFinished),
        "the run record is not complete"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_spent_conversation_refuses_a_script_before_the_pool_starts() {
    // F7: the spent check comes before the pool is started and the tools
    // are listed. With a worker that is not there (so the pool cannot
    // start; `model_errors.rs` gets `executor_unavailable` this way), a new
    // script in a spent conversation is refused `too_many_denials`, not
    // `executor_unavailable`, and has a complete run record.
    let setup = Setup::new("denials_per_conversation = 1", "60s", "");
    let missing = setup.path().join("no-such-worker");
    let (child, client) = setup
        .serve(&[("CALLGATE_WORKER", &missing.display().to_string())])
        .await;
    let _ = direct(&client, "c-1", "blocked", json!({"n": 1})).await;
    let answer = script(&client, "c-1", "print(svc.ping())\n").await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let entries = journal_entries(setup.path()).await;
    let started: Vec<_> = entries
        .iter()
        // The direct call has a run record of its own; the script's is
        // the one with mode `code`.
        .filter(|e| e.kind == EntryKind::RunStarted && e.data["mode"] == "code")
        .collect();
    assert_eq!(started.len(), 1, "one run record");
    assert!(
        entries
            .iter()
            .any(|e| e.run_id == started[0].run_id && e.kind == EntryKind::RunFinished),
        "the run record is not complete"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resumed_run_counts_the_denials_it_is_served() {
    // A8: two denials, then an ask that stores the run; once approved and
    // resumed, the replay is served the two denials, and the next one is
    // the run's third: `too_many_denials`.
    let setup = Setup::new("denials_per_run = 3", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(
        &client,
        "c-1",
        aliased!("for i in range(2):\n    try:\n        blocked(n=i)\n    except Exception:\n        pass\n\
         print(refund(n=1))\n\
         try:\n    blocked(n=9)\nexcept Exception:\n    pass\nprint('after')\n"),
    )
    .await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let resumed = resumed_once_answered(&client, "c-1", &run_id).await;
    stop(child, client).await;
    assert_eq!(code_of(&resumed), "too_many_denials", "{resumed}");
    assert_eq!(setup.received("refund"), 1);
    assert!(!resumed.to_string().contains("after"), "{resumed}");
}

// --- criteria 5 and 6: check, errors.md and the golden file -----------------------------------

#[test]
fn app_008_check_takes_the_denial_limits_without_a_warning() {
    let setup = Setup::new(
        "denials_per_run = 3\ndenials_per_conversation = 5",
        "60s",
        "",
    );
    let run = setup.callgate(&["check"]);
    let all = format!("{}{}", run.stdout, run.stderr);
    assert_eq!(run.code, Some(0), "{all}");
    assert!(!all.contains("APP-008"), "{all}");
    let config_md = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/config.md"),
    )
    .expect("config.md");
    for key in ["denials_per_run", "denials_per_conversation"] {
        let row = config_md
            .lines()
            .find(|l| l.starts_with(&format!("| `{key}`")))
            .unwrap_or_else(|| panic!("no {key} row"));
        assert!(!row.contains("Not in effect yet"), "{row}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_too_many_denials_matches_its_golden_file() {
    let setup = Setup::new("denials_per_conversation = 1", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let _ = direct(&client, "c-1", "blocked", json!({"note": CANARY})).await;
    let refused = direct(&client, "c-1", "ping", json!({"note": CANARY})).await;
    stop(child, client).await;

    assert_eq!(refused["isError"], json!(true), "{refused}");
    let structured = &refused["structuredContent"];
    assert_eq!(structured["code"], "too_many_denials", "{refused}");
    let text = refused["content"][0]["text"].as_str().unwrap_or_default();
    let rendered = format!(
        "{}: {} {} {}",
        structured["code"].as_str().unwrap_or_default(),
        structured["message"].as_str().unwrap_or_default(),
        structured["reason"].as_str().unwrap_or_default(),
        structured["next"].as_str().unwrap_or_default(),
    );
    assert_eq!(text, rendered, "<code>: <message> <reason> <next>");
    assert!(
        !refused.to_string().contains(CANARY),
        "an argument: {refused}"
    );
    assert!(text.contains("svc.blocked"), "the refused tool: {text}");
    assert!(
        text.contains("ask the user"),
        "it says to stop and ask the user: {text}"
    );
    insta::assert_snapshot!(
        "app_008_golden_too_many_denials",
        format!(
            "{text}\n\n{}",
            serde_json::to_string_pretty(structured).expect("json")
        )
    );
    let errors_md = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    assert!(
        errors_md.contains("### too_many_denials"),
        "errors.md names the code"
    );
}

// --- N3 of the re-check of #291 at `7030a333`: the sweep's own failures ------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_sweep_pass_that_panics_is_logged_without_its_message_and_the_next_runs() {
    // N3: each pass of `serve`'s sweep is a task of its own. The test hook
    // `panic:sweep` makes the first pass after the start panic. `serve`
    // logs that a pass panicked, without the panic's message (it is not
    // known to hold no secret), and the next pass ends the denied run: the
    // denial's own wake-up or the 10 s tick, whichever the panic did not
    // take.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (mut child, url, logged) =
        serve_http_with(&setup, &[("CALLGATE_TEST_STORE", "panic:sweep")]).await;
    let client = stateless(&url).await;
    let pending = send_in(
        &client,
        Some("c-1"),
        "execute_code",
        json!({"code": aliased!("print(refund(n=1))\n")}),
    )
    .await
    .expect("task");
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let (id, run_id) = delivered_request(&receiver, 1).await;
    assert_eq!(run_id, run_id_of(&pending));
    let (status, body) =
        crate::approval_flows::answer(&listen, &id, &json!({"id": id, "answer": "deny"})).await;
    assert_eq!(status, 204, "{body}");
    let code = finished_within(&setup, &run_id, Duration::from_secs(30)).await;
    drop(client);
    let _ = child.start_kill();
    let _ = child.wait().await;
    // The reader of `serve`'s stderr may be behind under load: wait for
    // both lines, at most 10 s, then assert on what came.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let lines = loop {
        let lines = logged.lock().expect("lines").clone();
        let both = lines
            .iter()
            .any(|line| line.contains("sweep-panic-message-3f9c"))
            && lines
                .iter()
                .any(|line| line.contains("a sweep of the stored runs panicked"));
        if both || tokio::time::Instant::now() >= deadline {
            break lines;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(code, "approval_denied");
    assert!(
        lines
            .iter()
            .any(|line| line.contains("sweep-panic-message-3f9c")),
        "the hook did not panic: {lines:#?}"
    );
    let panicked: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("a sweep of the stored runs panicked"))
        .collect();
    assert_eq!(panicked.len(), 1, "{lines:#?}");
    assert!(
        !panicked[0].contains("sweep-panic-message"),
        "the sweep's log line holds the panic's message: {}",
        panicked[0]
    );
}

/// Whether run `run_id`'s stored row is claimed, `None` once it is gone.
async fn claimed(setup: &Setup, run_id: &str) -> Option<bool> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let taken: Option<i64> = sqlx::query_scalar("SELECT taken FROM suspended WHERE run_id = ?")
        .bind(run_id)
        .fetch_optional(&pool)
        .await
        .expect("read the stored run");
    pool.close().await;
    taken.map(|taken| taken != 0)
}

/// Run `run_id`'s stored row's claim, `None` once it is gone: whether it
/// is taken, by which claimer, and until when. The claimer names its
/// process, so a claim by another `serve` differs.
async fn claim_of(setup: &Setup, run_id: &str) -> Option<(bool, Option<String>, i64)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let claim: Option<(i64, Option<String>, i64)> =
        sqlx::query_as("SELECT taken, claimer, lease_until_ms FROM suspended WHERE run_id = ?")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("read the stored run");
    pool.close().await;
    claim.map(|(taken, claimer, lease)| (taken != 0, claimer, lease))
}

/// What is left of run `run_id`'s stored row once its run ended: `None`
/// if the row is gone; else whether it keeps an answer, and whether that
/// answer is a kept refusal, with its end in `suspended_refusals`. A
/// sweep's end keeps the refusal on the row until its sealed end (#368,
/// point 3; the ruling on #291's merge of #417).
async fn kept(setup: &Setup, run_id: &str) -> Option<(bool, bool)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let row: Option<(bool, bool)> = sqlx::query_as(
        "SELECT s.answer IS NOT NULL,
                EXISTS (SELECT 1 FROM suspended_refusals r WHERE r.run_id = s.run_id)
         FROM suspended s WHERE s.run_id = ?",
    )
    .bind(run_id)
    .fetch_optional(&pool)
    .await
    .expect("read the stored run");
    pool.close().await;
    row
}

/// Run `run_id`'s `run_finished` records.
async fn run_finished(setup: &Setup, run_id: &str) -> Vec<callgate_journal::Entry> {
    journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_sigterm_while_the_sweep_ends_a_run_finishes_that_run_once_and_leaves_the_next() {
    // N3: `Sweeper::stop` stops the sweep between two runs, never in the
    // middle of one, and `serve` waits for it. Every journal write is held
    // back 2 s (`slow:journal`). Two stored runs are denied through
    // `serve`'s own channel, which wakes the sweep; once it has claimed the
    // first, and before that run's `run_finished` is written, `serve` gets
    // SIGTERM. It exits 0; the first run has exactly one `run_finished`,
    // `approval_denied`; the second is still stored and unclaimed, and the
    // sweep of the next start ends it, once.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (mut child, client) = setup
        .serve(&[("CALLGATE_TEST_STORE", "slow:journal")])
        .await;
    let mut runs = Vec::new();
    for n in 1..=2 {
        let pending = script(
            &client,
            "c-1",
            &format!(aliased!("print(refund(n={n}))\n"), n = n),
        )
        .await;
        assert_eq!(code_of(&pending), "approval_pending", "{pending}");
        let (id, run_id) = delivered_request(&receiver, n).await;
        assert_eq!(run_id, run_id_of(&pending));
        runs.push((id, run_id));
    }
    for (id, _) in &runs {
        let (status, body) =
            crate::approval_flows::answer(&listen, id, &json!({"id": id, "answer": "deny"})).await;
        assert_eq!(status, 204, "{body}");
    }
    let (first, second) = (runs[0].1.clone(), runs[1].1.clone());
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        match claimed(&setup, &first).await {
            Some(true) => break,
            Some(false) => {}
            None => panic!("the first run was ended before the test saw the sweep claim it"),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the sweep did not claim the first denied run in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let before = run_finished(&setup, &first).await;
    let pid = child.id().expect("pid");
    let _ = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    drop(client);
    assert!(
        before.is_empty(),
        "the first run had ended before SIGTERM: {before:#?}"
    );
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not exit cleanly on SIGTERM: {status:?}"
    );
    let finished = run_finished(&setup, &first).await;
    assert_eq!(finished.len(), 1, "{finished:#?}");
    assert_eq!(finished[0].data["code"], "approval_denied", "{finished:#?}");
    assert!(
        run_finished(&setup, &second).await.is_empty(),
        "the sweep went on to the second run after SIGTERM"
    );
    assert_eq!(
        claimed(&setup, &second).await,
        Some(false),
        "the second run is not left stored and unclaimed"
    );

    // The next start's sweep ends the second run, once; the first keeps
    // its one end.
    let (child, client) = setup.serve(&[]).await;
    let code = finished_within(&setup, &second, Duration::from_secs(30)).await;
    stop(child, client).await;
    assert_eq!(code, "approval_denied");
    assert_eq!(run_finished(&setup, &second).await.len(), 1);
    assert_eq!(run_finished(&setup, &first).await.len(), 1);
}

// --- F1, F2 and the stop of the re-check of #291 at `fc0021d5` (the tester's) ---------------

/// R5's script, whose run ends while its ask waits (F1): `[heavy, heavy,
/// refund]`, the second `heavy` past `run_results_mb = 1`. (`[lag,
/// refund]` past `wall_ms` does not end so: a run waiting live for an
/// answer does not count the wait in its wall time, ruling 1 on #217, so
/// it waits out the short wait and is stored.)
const ENDED_WHILE_ASKING: &str = aliased!(
    "import asyncio\n\
                                  try:\n\
                                  \x20   await asyncio.gather(svc.heavy(n=1), svc.heavy(n=2), \
                                  refund(n=3))\n\
                                  except Exception:\n\
                                  \x20   pass\n"
);

/// `[approvals] short_wait`, `from` before, `to` after.
fn short_wait_from_to(setup: &Setup, from: &str, to: &str) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        &format!("short_wait = {from:?}"),
        &format!("short_wait = {to:?}"),
        1,
    );
    assert_ne!(changed, config, "the config has no short_wait of {from}");
    std::fs::write(&path, changed).expect("config");
}

/// Run `run_id`'s journal, in order.
async fn run_journal(setup: &Setup, run_id: &str) -> Vec<callgate_journal::Entry> {
    journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id)
        .collect()
}

/// Checks that run `run_id` ended once, its `run_finished` with each
/// field of `fields` as given (`"*"`: any string), and that it is the last
/// record of an intact chain.
async fn ended_once(setup: &Setup, run_id: &str, fields: &[(&str, &str)], what: &str) {
    let entries = run_journal(setup, run_id).await;
    callgate_journal::verify_chain(&entries)
        .unwrap_or_else(|error| panic!("{what}: the run's chain: {error}"));
    let finished: Vec<&callgate_journal::Entry> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::RunFinished)
        .collect();
    assert_eq!(finished.len(), 1, "{what}: {finished:#?}");
    for (field, value) in fields {
        let found = &finished[0].data[*field];
        if *value == "*" {
            assert!(found.is_string(), "{what}: no {field}: {finished:#?}");
        } else {
            assert_eq!(found, value, "{what}: {field}: {finished:#?}");
        }
    }
    let last = entries.last().expect("records");
    assert_eq!(
        last.kind,
        EntryKind::RunFinished,
        "{what}: a record after run_finished: {:?} {}",
        last.kind,
        last.data
    );
}

/// How a run that passed a limit ends: `failed`, naming the limit.
const LIMIT_END: &[(&str, &str)] = &[("state", "failed"), ("limit", "*")];

/// Answers request `id` with `answer` through `serve`'s own channel.
async fn answer_in(listen: &str, id: &str, answer: &str, what: &str) {
    let (status, body) =
        crate::approval_flows::answer(listen, id, &json!({"id": id, "answer": answer})).await;
    assert_eq!(status, 204, "{what}: {answer} {id}: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_stored_row_with_an_answer_is_never_ended_again() {
    // F1 of the re-check of #291 at `fc0021d5`: a run that ends while its
    // ask waits keeps its stored row, with its answer, claimed only by its
    // own end (rule 3 of B of the architect's review of #396: a live run
    // claims its row to end it). A stored row with an answer is an ended
    // run: it is never claimed again, never swept and never ended again,
    // and a resume of it returns the kept answer.
    // The request is then denied through `serve`'s own channel (which
    // wakes the sweep), or left to expire.
    //
    // A sweep has passed over the row afterwards: a new `serve` (whose
    // start sweeps) stores a second run and its request is denied. Its end
    // is a pass that read the first row too, since rows are read in run id
    // order and the first run's id sorts first. The first run still has one
    // `run_finished`, the limit's, last in its journal; its row and
    // answer are kept, unclaimed; and `resume_run` returns that answer.
    for refusal in ["deny", "expire"] {
        let receiver = crate::approval_flows::receiver(0).await;
        let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
        let timeout = if refusal == "expire" { "5s" } else { "60s" };
        let setup = Setup::new("run_results_mb = 1", timeout, "");
        with_callback(&setup, &receiver, &listen, "short_wait = \"30s\"");
        let (child, client) = setup.serve(&[]).await;
        let ended = script(&client, "c-1", ENDED_WHILE_ASKING).await;
        assert_eq!(code_of(&ended), "limit_exceeded", "{refusal}: {ended}");
        let run_id = run_id_of(&ended);
        let (id, asked) = delivered_request(&receiver, 1).await;
        assert_eq!(asked, run_id, "{refusal}");
        let _ = finished_within(&setup, &run_id, Duration::from_secs(30)).await;
        ended_once(&setup, &run_id, LIMIT_END, refusal).await;
        let ended_claim = claim_of(&setup, &run_id).await;
        assert!(
            ended_claim
                .as_ref()
                .is_some_and(|(taken, claimer, _)| *taken && claimer.is_some()),
            "{refusal}: the ended run's row is not stored, claimed by its end: {ended_claim:?}"
        );
        if refusal == "deny" {
            answer_in(&listen, &id, "deny", refusal).await;
        } else {
            // Past the request's 5 s.
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        stop(child, client).await;

        short_wait_from_to(&setup, "30s", "0s");
        let (child, client) = setup.serve(&[]).await;
        let witness = script(&client, "c-2", aliased!("print(refund(n=9))\n")).await;
        assert_eq!(
            code_of(&witness),
            "approval_pending",
            "{refusal}: {witness}"
        );
        let (witness_id, witness_run) = delivered_request(&receiver, 2).await;
        assert_eq!(witness_run, run_id_of(&witness), "{refusal}");
        assert!(witness_run > run_id, "{refusal}: the witness sorts first");
        answer_in(&listen, &witness_id, "deny", refusal).await;
        assert_eq!(
            finished_within(&setup, &witness_run, Duration::from_secs(30)).await,
            "approval_denied",
            "{refusal}: the witness"
        );
        let resumed = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task");
        stop(child, client).await;
        assert_eq!(code_of(&resumed), "limit_exceeded", "{refusal}: {resumed}");
        ended_once(&setup, &run_id, LIMIT_END, refusal).await;
        assert_eq!(
            claim_of(&setup, &run_id).await,
            ended_claim,
            "{refusal}: the row and its answer are not kept, under its end's claim alone"
        );
        assert_eq!(setup.received("refund"), 0, "{refusal}: a refund was sent");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resume_of_a_run_still_running_answers_run_resuming_and_ends_nothing() {
    // F2 of the re-check of #291 at `fc0021d5`: a resumed run reaches
    // `[lag, refund]` and is stored again while `lag` runs (10 s), and that
    // request is denied. A second `resume_run` meanwhile answers
    // `run_resuming` and ends nothing: some process may still run the run.
    // Once `lag` is back, the run ends `approval_denied` once, and its
    // journal has no record after its `run_finished`.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let pending = script(
        &client,
        "c-1",
        aliased!(
            "import asyncio\n\
         print(refund(n=1))\n\
         print(await asyncio.gather(svc.lag(n=2), refund(n=3)))\n"
        ),
    )
    .await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (first, asked) = delivered_request(&receiver, 1).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &first, "approve", "request 1").await;
    let resuming = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    let (second, asked) = delivered_request(&receiver, 2).await;
    assert_eq!(asked, run_id);
    until_received(&setup, "lag", 1).await;
    answer_in(&listen, &second, "deny", "request 2").await;

    let again = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    assert_eq!(code_of(&again), "run_resuming", "{again}");
    assert!(
        run_finished(&setup, &run_id).await.is_empty(),
        "the second resume_run ended a run still running"
    );
    let _ = resuming.await.expect("task");

    let deadline = std::time::Instant::now() + Duration::from_secs(45);
    let ended = loop {
        let answer = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task");
        if code_of(&answer) != "run_resuming" && code_of(&answer) != "approval_pending" {
            break answer;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the run did not end in 45 s: {answer}"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    };
    stop(child, client).await;
    assert_eq!(code_of(&ended), "approval_denied", "{ended}");
    ended_once(&setup, &run_id, &[("code", "approval_denied")], "F2").await;
    assert_eq!(setup.received("refund"), 1, "only the first refund");
    assert_eq!(setup.received("lag"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_sigterm_waits_for_the_run_the_sweep_is_ending() {
    // The stop of the re-check of #291 at `fc0021d5` (`Sweeper::stop`):
    // `serve` waits for the run a pass is ending before it closes the
    // dispatcher and the journal. A stored run is denied through `serve`'s
    // own channel; the sweep claims it and holds (`hold:end_refused`)
    // before anything of its end is journaled. `serve` gets SIGTERM and
    // has not exited 2 s later. Released, the sweep ends the run: `serve`
    // exits 0, the run has one `run_finished`, `approval_denied`, last in
    // an intact chain, and its row keeps the refusal (#368, point 3).
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused:{}", hold.display());
    let (mut child, client) = setup.serve(&[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (id, asked) = delivered_request(&receiver, 1).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &id, "deny", "the request").await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !hold.join("held").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the sweep did not reach the run's end in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");
    assert!(run_finished(&setup, &run_id).await.is_empty());

    let pid = child.id().expect("pid");
    let _ = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let early = child.try_wait().expect("try_wait");
    std::fs::write(hold.join("release"), b"").expect("release");
    let status = tokio::time::timeout(LIMIT, child.wait())
        .await
        .map(|waited| waited.expect("wait"));
    drop(client);
    assert_eq!(early, None, "serve exited while the sweep was ending a run");
    assert!(
        status.as_ref().is_ok_and(std::process::ExitStatus::success),
        "serve did not exit cleanly on SIGTERM: {status:?}"
    );
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the held run",
    )
    .await;
    assert_eq!(
        kept(&setup, &run_id).await,
        Some((true, true)),
        "the sweep's end did not keep its refusal on the row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resume_while_this_process_ends_its_run_waits_for_that_end() {
    // The stress run of #291 at `8f871d14`: a person denies a stored run's
    // request through `serve`'s own channel, and the sweep, woken at once,
    // claims the run to end it. A `resume_run` sent while that end is under
    // way (held here by `hold:end_refused`, after the claim and before
    // anything of the end is journaled) is not told the run is being
    // resumed by another process: it is not answered while the end is
    // held, and once released it answers `approval_denied`. The run has one
    // `run_finished`, and its row is gone: the sweep's end kept the refusal
    // on it (#368, point 3), and the resume answered with it took it (the
    // ruling on #291's merge of #417, point 2).
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused:{}", hold.display());
    let (child, client) = setup.serve(&[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (id, asked) = delivered_request(&receiver, 1).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &id, "deny", "the request").await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !hold.join("held").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "the sweep did not reach the run's end in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");

    let resume = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let early = resume.is_finished();
    std::fs::write(hold.join("release"), b"").expect("release");
    let answer = resume.await.expect("task");
    stop(child, client).await;
    assert!(
        !early,
        "the resume was answered while this process was ending the run: {answer}"
    );
    assert_eq!(code_of(&answer), "approval_denied", "{answer}");
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the held run",
    )
    .await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the caller answered with its kept refusal did not take it"
    );
}

// --- the architect's review of the race fixes (comment 7946683514 on #291) ---

/// For the race fixes' tests in the plan preview's form (APP-001; the
/// ruling on the merge of #288 into #291): `metered` with `note = "deny"`
/// is denied. A script passes the note from a loop, so the preview cannot
/// decide the call: it is no certain deny, the script runs, and the call
/// is denied when it runs.
const LATE_DENY: &str = r#"
[[rule]]
id      = "late-deny"
tools   = ["svc.metered"]
when    = 'args.note == "deny"'
verdict = "deny"
reason  = "Denied when the call runs."
"#;

/// The batch of `app_008_a_batch_ended_at_a_denial_ends_there_while_a_
/// call_is_out` under [`LATE_DENY`]: [ping, deny, slow, deny], and a fifth
/// call, `ping`, when `fifth`. `handler` is the body of its `except`, and
/// `after` follows it. #4's denial ends the run while #3 (`slow`, 2 s) is
/// out, and the script acts on #2's denial meanwhile.
fn ended_while_out(fifth: bool, handler: &str, after: &str) -> String {
    let fifth = if fifth { ", svc.ping(n=5)" } else { "" };
    format!(
        "import asyncio\n\
         for d in ['deny']:\n\
         \x20   try:\n\
         \x20       await asyncio.gather(svc.ping(n=1), svc.metered(n=2, note=d), \
         svc.slow(n=3), svc.metered(n=4, note=d){fifth})\n\
         \x20   except Exception:\n\
         \x20       {handler}\n\
         {after}"
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_read_with_a_long_handle_while_the_runs_end_is_certain_still_ends_it_there() {
    // F1 of the architect's review of the race fixes on #291: [ping, deny,
    // slow, deny], `denials_per_run = 2`, the denials decided when the
    // calls run (`LATE_DENY`). Call 4's denial makes the run's end certain.
    // The script catches #2's denial while #3 (`slow`) is out and reads an
    // output with a 200-byte handle, which the host refuses from a worker
    // as a protocol violation. A script must not be able to escape the
    // run's end that way: it still answers `too_many_denials`, and #3 is
    // sent once and recorded.
    let setup = Setup::new("denials_per_run = 2", "60s", LATE_DENY);
    let (child, client) = setup.serve(&[]).await;
    let answer = script(
        &client,
        "c-1",
        &ended_while_out(false, "callgate.read_output('x' * 200)", ""),
    )
    .await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("slow"), 1, "#3 was sent once");
    assert_eq!(report_entry(&answer, 3)["status"], "ok", "{answer}");
    let ends = results_of(&setup, &run_id_of(&answer), 3).await;
    assert_eq!(ends.len(), 1, "{ends:#?}");
    assert_eq!(
        ends[0]["status"], "ok",
        "#3 is back and recorded: {ends:#?}"
    );
}

/// `callgate replay` of run `answer` ended, with `too_many_denials`: it
/// matches the recording, its output and its end alike.
fn replays_as_recorded(setup: &Setup, answer: &Value) {
    assert_eq!(code_of(answer), "too_many_denials", "{answer}");
    let (exit, document) = replayed(setup, &run_id_of(answer));
    assert_eq!(document["matched"], true, "{document}");
    assert_eq!(exit, Some(0), "{document}");
    assert_eq!(
        document["output"], document["recorded_output"],
        "{document}"
    );
    assert_eq!(document["end"], document["recorded_end"], "{document}");
    assert!(document.get("missed").is_none(), "{document}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_ended_at_a_denial_while_a_call_is_out_drops_what_its_handler_printed() {
    // F2 of the architect's review of the race fixes on #291: the script
    // prints in its handler while #3 is out, after the call that ended the
    // run (#4) was sent. D1 of the ruling on F2: the run's output is what
    // the script had printed when it sent #4, live and in the replay, so
    // the handler's print is dropped and the replay matches the recording.
    let setup = Setup::new("denials_per_run = 2", "60s", LATE_DENY);
    let (child, client) = setup.serve(&[]).await;
    let code = format!(
        "print('before')\n{}",
        ended_while_out(true, "print('caught')", "")
    );
    let answer = script(&client, "c-1", &code).await;
    stop(child, client).await;
    assert_eq!(setup.received("slow"), 1, "#3 was sent once");
    replays_as_recorded(&setup, &answer);
    let (_, document) = replayed(&setup, &run_id_of(&answer));
    let recorded = document["recorded_output"].as_str().unwrap_or_default();
    assert!(recorded.contains("before"), "{document}");
    assert!(!recorded.contains("caught"), "{document}");
}

/// A script that prints 20,000 lines: past the output cap, so its answer
/// is cut and the whole output is kept behind a handle.
const LONG_OUTPUT: &str = "for i in range(20000):\n    print('line', i)\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_batch_ended_at_a_denial_while_a_call_is_out_replays_past_a_read_after_it() {
    // F2: the script reads a kept output after its handler, while #3 is
    // out: a read the live run made after the call that ended it. The
    // replay matches the recording.
    let setup = Setup::new("denials_per_run = 2", "60s", LATE_DENY);
    let (child, client) = setup.serve(&[]).await;
    let long = script(&client, "c-1", LONG_OUTPUT).await;
    let handle = long["structuredContent"]["truncated"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("no handle: {long}"))
        .to_owned();
    let read = format!("print(callgate.read_output({handle:?}, offset=0, limit=6))\n");
    let answer = script(&client, "c-1", &ended_while_out(true, "pass", &read)).await;
    stop(child, client).await;
    assert_eq!(setup.received("slow"), 1, "#3 was sent once");
    replays_as_recorded(&setup, &answer);
}

/// Waits, at most 20 s, until `path` exists: a stage of the hold hook was
/// reached (`CALLGATE_TEST_STORE=hold:…`).
async fn reached(path: &Path, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !path.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} was not reached in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The one script run's id, as its `run_started` names it.
async fn the_script_run(setup: &Setup) -> String {
    let runs: Vec<String> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::RunStarted && e.data["mode"] == "code")
        .map(|e| e.run_id)
        .collect();
    assert_eq!(runs.len(), 1, "{runs:?}");
    runs[0].clone()
}

/// A refund that asks when it runs, under the plan preview (APP-001): in
/// a loop of one, the approved plan does not bind it.
const RUNTIME_REFUND: &str = "for _ in range(1):\n    print(svc.refund(n=1))\n";

/// `Setup::new`'s config with the MCP channel alone, and `line` in
/// `[approvals]` (APP-005): a 2026-07-28 client answers in the protocol.
fn with_mcp(setup: &Setup, line: &str) {
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        "channels = [\"terminal\"]",
        &format!("channels = [\"mcp\"]\n{line}"),
        1,
    );
    assert_ne!(changed, config, "the config lists the terminal channel");
    std::fs::write(&path, changed).expect("config");
}

/// `callgate serve --stdio` with `env`, for a 2026-07-28 client that
/// answers `input_required` (APP-005).
async fn serve_answering(
    setup: &Setup,
    env: &[(&str, &str)],
) -> (Child, RunningService<RoleClient, ClientConfig>) {
    let mut child = setup
        .command(&["serve", "--stdio"], env)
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

/// `execute_code` with `code`, as a 2026-07-28 client sends it.
fn execute(code: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("execute_code")
        .with_arguments(crate::approval_mcp::object(json!({"code": code})))
}

/// `params`, a plan's `requestState` retry, once, from `client`, past a
/// hold of `stage` in `hold` that is there for a later call. Since #397's
/// stored plan waits (merged with #419), a plan's retry continues a stored
/// run through `claim`, so it can reach the stage too: there it is
/// released, and once it has answered the stage is armed again, its
/// `-held` and `-release` files gone.
async fn once_past_hold(
    client: &RunningService<RoleClient, ClientConfig>,
    params: CallToolRequestParams,
    hold: &Path,
    stage: &str,
) -> rmcp::model::CallToolResponse {
    let peer = client.peer().clone();
    let call = tokio::spawn(async move {
        tokio::time::timeout(LIMIT, peer.call_tool_once(params))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    let held = hold.join(format!("{stage}-held"));
    let release = hold.join(format!("{stage}-release"));
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while !held.exists() && !call.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the plan's retry neither answered nor reached {stage} in 20 s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let passed = held.exists();
    if passed {
        std::fs::write(&release, b"").expect("release the plan's retry");
    }
    let answer = call.await.expect("task");
    if passed {
        std::fs::remove_file(&held).expect("arm the stage again");
        std::fs::remove_file(&release).expect("arm the stage again");
    }
    answer
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_that_denies_while_this_process_ends_its_run_waits_for_that_end() {
    // F3 of the architect's review of the race fixes on #291: a client
    // denies a stored run's request by its `requestState` retry, on
    // `serve`'s own `mcp` channel. The denial wakes the sweep, which claims
    // the run to end it (held by `hold:end_refused`). The retry reaches its
    // claim after that (held by `hold:claim` until the sweep holds, which
    // places the race) and finds the run claimed. It is not told that
    // another process resumes the run: it waits for that end, and once the
    // end is released it answers `approval_denied`, the refusal the end
    // kept on the row. The run has one `run_finished`, and its row is gone:
    // the retry answered with the kept refusal took it (the ruling on
    // #291's merge of #417, point 2).
    use crate::approval_mcp::{approve, code, complete, input_required, once, retry, the_request};
    let setup = Setup::new("", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused,claim:{}", hold.display());
    let (mut child, client) =
        serve_answering(&setup, &[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let plan = input_required(once(&client, execute(RUNTIME_REFUND)).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    // The plan's retry continues the stored plan wait through `claim`.
    let asked = input_required(
        once_past_hold(
            &client,
            retry(execute(RUNTIME_REFUND), &state, approve()),
            &hold,
            "claim",
        )
        .await,
    );
    let (_, state) = the_request(&asked);
    let run_id = the_script_run(&setup).await;
    let peer = client.peer().clone();
    let denying = tokio::spawn(async move {
        let denial = retry(
            execute(RUNTIME_REFUND),
            &state,
            json!({"action": "decline"}),
        );
        tokio::time::timeout(LIMIT, peer.call_tool_once(denial))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    reached(&hold.join("held"), "the sweep's end of the run").await;
    reached(&hold.join("claim-held"), "the retry's claim").await;
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");
    std::fs::write(hold.join("claim-release"), b"").expect("release the retry");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let early = denying.is_finished();
    std::fs::write(hold.join("release"), b"").expect("release the sweep");
    let answer = complete(denying.await.expect("task"));
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert!(
        !early,
        "the retry was answered while this process was ending the run: {answer:?}"
    );
    assert_eq!(
        code(&answer).as_deref(),
        Some("approval_denied"),
        "{answer:?}"
    );
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the held run",
    )
    .await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the caller answered with its kept refusal did not take it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_resume_that_read_the_claim_before_the_end_here_was_done_answers_that_end() {
    // F4 of the architect's review of the race fixes on #291. A person
    // denies a stored run's request through `serve`'s own channel, and the
    // sweep claims the run to end it (held by `hold:end_refused`). A
    // `resume_run` reads the row as claimed and is held right after that
    // read (`hold:answer_claimed`). The sweep is released and finishes: the
    // run's end is journaled, its refusal kept on its row (#368, point 3),
    // and the end's mark here dropped. Then the resume goes on. It must not
    // answer `run_resuming` from the row it read: it answers the run's end,
    // `approval_denied`, and takes the kept refusal, so the row is gone
    // (the ruling on #291's merge of #417, point 2).
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused,answer_claimed:{}", hold.display());
    let (child, client) = setup.serve(&[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let running = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": RUNTIME_REFUND}),
    );
    let (plan, _) = delivered_request(&receiver, 1).await;
    answer_in(&listen, &plan, "approve", "the plan").await;
    let pending = running.await.expect("task");
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    // Past the short wait, the plan wait is a stored run (#397, merged
    // with #419): once its plan is approved, `resume_run` continues it to
    // the call that asks.
    let pending = if pending["structuredContent"]["details"]["approval_id"] == json!(plan) {
        send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task")
    } else {
        pending
    };
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    assert_eq!(run_id_of(&pending), run_id, "{pending}");
    let (id, asked) = delivered_request(&receiver, 2).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &id, "deny", "the request").await;
    reached(&hold.join("held"), "the sweep's end of the run").await;
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");

    let resume = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    reached(
        &hold.join("answer_claimed-held"),
        "the resume's read of the claim",
    )
    .await;
    std::fs::write(hold.join("release"), b"").expect("release the sweep");
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while kept(&setup, &run_id).await != Some((true, true)) {
        assert!(
            std::time::Instant::now() < deadline,
            "the sweep did not end the run in 20 s: {:?}",
            kept(&setup, &run_id).await
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The refusal is kept, the end's last step; the sweep's mark goes when
    // its end returns, at once.
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(hold.join("answer_claimed-release"), b"").expect("release the resume");
    let answer = resume.await.expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&answer), "approval_denied", "{answer}");
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the ended run",
    )
    .await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the resume answered with its kept refusal did not take it"
    );
}

// --- the ruling on #291's merge of #417 (points 1 to 3): a kept refusal is given once ---------

/// `[approvals]` with the MCP channel and the callback, and `line`: a
/// person answers through the callback a request a 2026-07-28 client waits
/// on in the protocol.
fn with_mcp_and_callback(
    setup: &Setup,
    receiver: &crate::approval_flows::Receiver,
    listen: &str,
    line: &str,
) {
    with_callback(setup, receiver, listen, line);
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path).expect("config");
    let changed = config.replacen(
        "channels = [\"callback\"]",
        "channels = [\"mcp\", \"callback\"]",
        1,
    );
    assert_ne!(changed, config, "the config lists the callback");
    std::fs::write(&path, changed).expect("config");
}

/// The request stored run `run_id` waits on, as its row names it.
async fn waits_on(setup: &Setup, run_id: &str) -> String {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(setup.path().join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let id: String = sqlx::query_scalar("SELECT approval_id FROM suspended WHERE run_id = ?")
        .bind(run_id)
        .fetch_one(&pool)
        .await
        .expect("read the stored run");
    pool.close().await;
    id
}

/// Waits up to 20 s until a sweep's end of run `run_id` kept its refusal
/// on the row ([`kept`]).
async fn refusal_kept(setup: &Setup, run_id: &str, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let row = kept(setup, run_id).await;
        if row == Some((true, true)) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: no sweep kept the run's refusal in 20 s: {row:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The script runs started, oldest first.
async fn script_runs(setup: &Setup) -> Vec<String> {
    journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == EntryKind::RunStarted && e.data["mode"] == "code")
        .map(|e| e.run_id)
        .collect()
}

/// The text blocks of an answer `send` got.
fn text_of(answer: &Value) -> String {
    answer["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|block| block["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// That an answer is run `run_id`'s own refusal (errors.md's second
/// example), the run's end at request `approval_id`, with code `want`:
/// not how the request was decided, nor `approval_pending`.
fn assert_runs_refusal(
    code: Option<&str>,
    text: &str,
    (run_id, approval_id): (&str, &str),
    want: &str,
    what: &str,
) {
    assert_eq!(code, Some(want), "{what}: {text}");
    let named = format!("Run {run_id} waited for approval {approval_id}, ");
    assert!(
        text.contains(&named),
        "{what}: not the run's refusal: {text}"
    );
}

/// `resume_run` of `run_id`, for an MCP client.
fn resume_run_params(run_id: &str) -> CallToolRequestParams {
    CallToolRequestParams::new("resume_run")
        .with_arguments(crate::approval_mcp::object(json!({"run_id": run_id})))
}

/// Script `code` (a runtime refund, under the plan preview) from a
/// 2026-07-28 client: its plan approved by a `requestState` retry, past
/// the hold `past` names if any ([`once_past_hold`]), then stored, waiting
/// on its call's request and free. Its run and the `requestState` of that
/// request.
async fn asked_in_protocol(
    client: &RunningService<RoleClient, ClientConfig>,
    setup: &Setup,
    code: &str,
    past: Option<(&Path, &str)>,
) -> (String, String) {
    use crate::approval_mcp::{approve, input_required, once, retry, the_request};
    let before = script_runs(setup).await;
    let plan = input_required(once(client, execute(code)).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    let approval = retry(execute(code), &state, approve());
    let asked = input_required(match past {
        Some((hold, stage)) => once_past_hold(client, approval, hold, stage).await,
        None => once(client, approval).await,
    });
    let (_, state) = the_request(&asked);
    let run_id = script_runs(setup)
        .await
        .into_iter()
        .find(|run| !before.contains(run))
        .expect("a new script run");
    crate::approval_mcp::wait_until_stored_and_free(
        &setup.path().join("journal.db"),
        &run_id,
        &asked,
    )
    .await;
    (run_id, state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_kept_refusal_a_resume_was_answered_with_is_taken_and_the_same_script_runs_again()
{
    // Points 2 and 3 of the architect's ruling on #291's merge of #417: a
    // kept refusal is given once. A person denies a stored run's request
    // through `serve`'s own channel; the woken sweep ends the run and
    // keeps the refusal on its row. `resume_run` is answered with it and
    // takes it: the row is gone. The identical script then starts a new
    // run, which asks again (interface.md: "once the run has ended and its
    // end has been answered, the same script starts a new run"), and a
    // second `resume_run` of the first run answers the same refusal.
    const CODE: &str = aliased!("print(refund(n=1))\n");
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let pending = script(&client, "c-1", CODE).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (id, asked) = delivered_request(&receiver, 1).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &id, "deny", "the request").await;
    refusal_kept(&setup, &run_id, "the denied run").await;

    let first = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    assert_runs_refusal(
        code_of(&first).as_str(),
        &text_of(&first),
        (&run_id, &id),
        "approval_denied",
        "the first resume_run",
    );
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the resume answered with its kept refusal did not take it"
    );

    let again = script(&client, "c-1", CODE).await;
    assert_eq!(
        code_of(&again),
        "approval_pending",
        "the same script did not start a new run that asks: {again}"
    );
    let new_run = run_id_of(&again);
    assert_ne!(new_run, run_id, "{again}");
    let (_, asked) = delivered_request(&receiver, 2).await;
    assert_eq!(asked, new_run, "the new run did not ask");

    let second = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_eq!(
        second["structuredContent"], first["structuredContent"],
        "the second resume_run did not answer the same refusal: {second}"
    );
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the first run",
    )
    .await;
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_kept_refusal_a_retry_was_answered_with_is_taken_and_the_same_script_runs_again()
{
    // Points 1 to 3 of the ruling on #291's merge of #417. A person
    // denies, through the callback, the request a client waits on in the
    // protocol; the woken sweep ends the run and keeps the refusal. The
    // client's `requestState` retry then names that request: `claim`'s
    // first read finds the kept refusal, and the retry is answered with the
    // run's refusal and takes it. The identical script starts a new run,
    // which asks again, and `resume_run` of the first run answers the same
    // refusal.
    use crate::approval_mcp::{code, complete, input_required, once, retry, texts, the_request};
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_mcp_and_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let (mut child, client) = serve_answering(&setup, &[]).await;
    let (run_id, state) = asked_in_protocol(&client, &setup, RUNTIME_REFUND, None).await;
    let id = waits_on(&setup, &run_id).await;
    answer_in(&listen, &id, "deny", "the call's request").await;
    refusal_kept(&setup, &run_id, "the denied run").await;

    let retried = complete(
        once(
            &client,
            retry(
                execute(RUNTIME_REFUND),
                &state,
                json!({"action": "decline"}),
            ),
        )
        .await,
    );
    assert_runs_refusal(
        code(&retried).as_deref(),
        &texts(&retried),
        (&run_id, &id),
        "approval_denied",
        "the retry",
    );
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the retry answered with its kept refusal did not take it"
    );

    let again = once(&client, execute(RUNTIME_REFUND)).await;
    let (message, _) = the_request(&input_required(again));
    assert!(
        message.contains("Plan approval needed"),
        "the same script did not start a new run that asks: {message}"
    );
    let resumed = complete(once(&client, resume_run_params(&run_id)).await);
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert_eq!(
        resumed.structured_content, retried.structured_content,
        "resume_run did not answer the same refusal: {resumed:?}"
    );
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the first run",
    )
    .await;
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_two_callers_answered_with_a_kept_refusal_at_once_both_get_it_and_it_is_taken_once()
{
    // Point 3 of the ruling on #291's merge of #417: two callers answered
    // at once. A person denies a stored run's request; the woken sweep
    // claims the run to end it (held by `hold:end_refused`). Two
    // `resume_run`s sent meanwhile both wait for that end. Released, the
    // end keeps the refusal, and both are answered with it: one takes it
    // (`take_kept`'s compare-and-set), the other reads the end from the
    // journal. Both get the same refusal, the run has one `run_finished`,
    // and the row is gone.
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused:{}", hold.display());
    let (child, client) = setup.serve(&[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let pending = script(&client, "c-1", aliased!("print(refund(n=1))\n")).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (id, asked) = delivered_request(&receiver, 1).await;
    assert_eq!(asked, run_id);
    answer_in(&listen, &id, "deny", "the request").await;
    reached(&hold.join("held"), "the sweep's end of the run").await;
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");

    let one = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    let two = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    tokio::time::sleep(Duration::from_secs(1)).await;
    let early = one.is_finished() || two.is_finished();
    std::fs::write(hold.join("release"), b"").expect("release");
    let one = one.await.expect("task");
    let two = two.await.expect("task");
    stop(child, client).await;
    assert!(!early, "a resume was answered while the end was held");
    for (answer, what) in [(&one, "the first resume_run"), (&two, "the second")] {
        assert_runs_refusal(
            code_of(answer).as_str(),
            &text_of(answer),
            (&run_id, &id),
            "approval_denied",
            what,
        );
    }
    assert_eq!(
        one["structuredContent"], two["structuredContent"],
        "the two callers got different refusals"
    );
    ended_once(
        &setup,
        &run_id,
        &[("code", "approval_denied")],
        "the ended run",
    )
    .await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: neither caller answered with its kept refusal took it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_whose_end_lost_the_take_to_the_sweep_gets_the_runs_refusal() {
    // Point 1 of the ruling on #291's merge of #417, the first site. A
    // client declines run R1's request by a `requestState` retry; its
    // `claim` reads R1's row unclaimed and goes to end the run (held by
    // `hold:claim_end`: a stage, for builder 3 to add, in `claim`'s
    // `Standing::Refused` arm before `end_refused(.., true)`). The sweep
    // takes R1 first, ends it and keeps the refusal. The retry's end loses
    // the take (`lost_claim`): it is answered with R1's refusal, never
    // `approval_pending`, and takes it. To place the race, the sweep is
    // first held (`hold:end_refused`) ending another run, R0, denied
    // through the callback, so the retry reads R1's row before the sweep
    // reaches it.
    use crate::approval_mcp::{code, complete, retry, texts};
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_mcp_and_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:end_refused,claim_end:{}", hold.display());
    let (mut child, client) =
        serve_answering(&setup, &[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let (r1, state) = asked_in_protocol(&client, &setup, RUNTIME_REFUND, None).await;
    let r1_request = waits_on(&setup, &r1).await;
    let r0_code = "for _ in range(1):\n    print(svc.refund(n=2))\n";
    let (r0, _) = asked_in_protocol(&client, &setup, r0_code, None).await;
    let r0_request = waits_on(&setup, &r0).await;
    answer_in(&listen, &r0_request, "deny", "R0's request").await;
    reached(&hold.join("held"), "the sweep's end of R0").await;
    assert_eq!(claimed(&setup, &r0).await, Some(true), "R0 not claimed");

    let peer = client.peer().clone();
    let declining = tokio::spawn(async move {
        let decline = retry(
            execute(RUNTIME_REFUND),
            &state,
            json!({"action": "decline"}),
        );
        tokio::time::timeout(LIMIT, peer.call_tool_once(decline))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    reached(&hold.join("claim_end-held"), "the retry's end of R1").await;
    assert_eq!(
        claimed(&setup, &r1).await,
        Some(false),
        "R1 was claimed before the retry read it"
    );
    std::fs::write(hold.join("release"), b"").expect("release the sweep");
    refusal_kept(&setup, &r1, "R1, ended by the sweep").await;
    std::fs::write(hold.join("claim_end-release"), b"").expect("release the retry");
    let answer = complete(declining.await.expect("task"));
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert_runs_refusal(
        code(&answer).as_deref(),
        &texts(&answer),
        (&r1, &r1_request),
        "approval_denied",
        "the retry that lost the take",
    );
    ended_once(&setup, &r1, &[("code", "approval_denied")], "R1").await;
    assert_eq!(
        kept(&setup, &r1).await,
        None,
        "the row is still stored: the retry answered with its kept refusal did not take it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_whose_claim_lost_the_take_to_the_sweep_gets_the_runs_refusal() {
    // Point 1 of the ruling on #291's merge of #417, the second site: the
    // take at the end of `claim`. A client approves a stored run's request
    // by a `requestState` retry; its `claim` reads the request approved and
    // goes to take the run (held by `hold:claim_take`). Before it does, the
    // approval expires unused (the clock moves past it), and the sweep ends
    // the run with that refusal (`approval_expired`, A8) and keeps it. The
    // retry's take loses (`lost_claim`): it is answered with the run's
    // refusal, never `approval_pending`, and takes it. Nothing runs.
    use crate::approval_mcp::{approve, code, complete, retry, texts};
    let setup = Setup::new("", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:claim_take:{}", hold.display());
    let (mut child, client) = serve_answering(
        &setup,
        &[
            ("CALLGATE_TEST_CLOCK", clock_env.as_str()),
            ("CALLGATE_TEST_STORE", hook.as_str()),
        ],
    )
    .await;
    let (run_id, state) =
        asked_in_protocol(&client, &setup, RUNTIME_REFUND, Some((&hold, "claim_take"))).await;
    let id = waits_on(&setup, &run_id).await;

    let peer = client.peer().clone();
    let approving = tokio::spawn(async move {
        let approval = retry(execute(RUNTIME_REFUND), &state, approve());
        tokio::time::timeout(LIMIT, peer.call_tool_once(approval))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    reached(&hold.join("claim_take-held"), "the retry's take of the run").await;
    assert_eq!(
        claimed(&setup, &run_id).await,
        Some(false),
        "the run was claimed before the retry's take"
    );
    // Past the approval's expiry: the timed sweep ends the run, unused.
    set_clock(&clock, 3 * 60);
    refusal_kept(&setup, &run_id, "the run whose approval expired unused").await;
    std::fs::write(hold.join("claim_take-release"), b"").expect("release the retry");
    let answer = complete(approving.await.expect("task"));
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert_runs_refusal(
        code(&answer).as_deref(),
        &texts(&answer),
        (&run_id, &id),
        "approval_expired",
        "the retry that lost the take",
    );
    assert!(
        texts(&answer).contains(
            "which was approved, but the run was not resumed before the approval expired"
        ),
        "{answer:?}"
    );
    ended_once(&setup, &run_id, &[("code", "approval_expired")], "the run").await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the retry answered with its kept refusal did not take it"
    );
    assert_eq!(setup.received("refund"), 0, "the refund was sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_whose_take_lost_to_an_end_under_way_waits_and_gets_the_runs_refusal() {
    // Point 1 of the ruling on #291's merge of #417, `lost_claim`'s second
    // arm. As in `a_retry_whose_claim_lost_the_take_to_the_sweep_gets_the_
    // runs_refusal`, a retry that approves is held before its take
    // (`hold:claim_take`), and the approval expires unused. But the retry
    // is released while the sweep's end is still under way (held by
    // `hold:end_refused`, after its claim and before anything of the end).
    // The retry's take loses and finds the row claimed with no answer: it
    // waits for that end, is not answered meanwhile, and once the end keeps
    // the refusal it is answered with it and takes it, never
    // `approval_pending` or `run_resuming`.
    use crate::approval_mcp::{approve, code, complete, retry, texts};
    let setup = Setup::new("", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:claim_take,end_refused:{}", hold.display());
    let (mut child, client) = serve_answering(
        &setup,
        &[
            ("CALLGATE_TEST_CLOCK", clock_env.as_str()),
            ("CALLGATE_TEST_STORE", hook.as_str()),
        ],
    )
    .await;
    let (run_id, state) =
        asked_in_protocol(&client, &setup, RUNTIME_REFUND, Some((&hold, "claim_take"))).await;
    let id = waits_on(&setup, &run_id).await;

    let peer = client.peer().clone();
    let approving = tokio::spawn(async move {
        let approval = retry(execute(RUNTIME_REFUND), &state, approve());
        tokio::time::timeout(LIMIT, peer.call_tool_once(approval))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    reached(&hold.join("claim_take-held"), "the retry's take of the run").await;
    assert_eq!(
        claimed(&setup, &run_id).await,
        Some(false),
        "the run was claimed before the retry's take"
    );
    // Past the approval's expiry: the timed sweep claims the run to end
    // it, unused, and is held there.
    set_clock(&clock, 3 * 60);
    reached(&hold.join("held"), "the sweep's end of the run").await;
    assert_eq!(claimed(&setup, &run_id).await, Some(true), "not claimed");
    std::fs::write(hold.join("claim_take-release"), b"").expect("release the retry");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let early = approving.is_finished();
    std::fs::write(hold.join("release"), b"").expect("release the sweep");
    let answer = complete(approving.await.expect("task"));
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert!(
        !early,
        "the retry was answered while this process was ending the run: {answer:?}"
    );
    assert_runs_refusal(
        code(&answer).as_deref(),
        &texts(&answer),
        (&run_id, &id),
        "approval_expired",
        "the retry that waited for the end",
    );
    ended_once(&setup, &run_id, &[("code", "approval_expired")], "the run").await;
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the retry answered with its kept refusal did not take it"
    );
    assert_eq!(setup.received("refund"), 0, "the refund was sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_of_a_request_its_run_went_past_does_not_take_the_next_requests_refusal() {
    // N1 in `retry_kept` (the architect on #291, after the mutants of
    // `d823b252`): a retry acts only on the request it names. A client
    // approves request X of a run by a `requestState` retry, which is held
    // before its take (`hold:claim_take`). Meanwhile a `resume_run` takes
    // the run and replays it past X (X's refund is sent) to the next call
    // that asks, Y, and the run is stored again, waiting on Y. A person
    // denies Y through the callback; the woken sweep ends the run and keeps
    // Y's refusal. The released retry loses its take (`lost_claim`) and
    // finds a row that keeps a refusal, but Y's, a request it does not
    // name: it is not answered with that refusal and does not take it. The
    // refusal stays for the run's own caller: a `resume_run` then gets Y's
    // refusal and takes it.
    use crate::approval_mcp::{approve, code, complete, once, retry, texts};
    const TWO_ASKS: &str = "for n in range(2):\n    print(svc.refund(n=n))\n";
    let receiver = crate::approval_flows::receiver(0).await;
    let listen = format!("127.0.0.1:{}", crate::approval_flows::free_port());
    let setup = Setup::new("", "60s", "");
    with_mcp_and_callback(&setup, &receiver, &listen, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:claim_take:{}", hold.display());
    let (mut child, client) =
        serve_answering(&setup, &[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let (run_id, state) =
        asked_in_protocol(&client, &setup, TWO_ASKS, Some((&hold, "claim_take"))).await;
    let x = waits_on(&setup, &run_id).await;

    let peer = client.peer().clone();
    let approving = tokio::spawn(async move {
        let approval = retry(execute(TWO_ASKS), &state, approve());
        tokio::time::timeout(LIMIT, peer.call_tool_once(approval))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer")
    });
    reached(&hold.join("claim_take-held"), "the retry's take of the run").await;

    // A `resume_run` replays the run past X, to Y, where it is stored again.
    let resumed = once(&client, resume_run_params(&run_id)).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let y = loop {
        let now = waits_on(&setup, &run_id).await;
        if now != x {
            break now;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the run was not stored again at its next ask: {resumed:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    crate::approval_mcp::wait_until_stored_and_free(
        &setup.path().join("journal.db"),
        &run_id,
        &resumed,
    )
    .await;
    assert_eq!(setup.received("refund"), 1, "X's refund was not sent once");
    answer_in(&listen, &y, "deny", "Y").await;
    refusal_kept(&setup, &run_id, "the run, ended on Y").await;

    std::fs::write(hold.join("claim_take-release"), b"").expect("release the retry");
    let answer = complete(approving.await.expect("task"));
    assert!(
        !texts(&answer).contains(&format!("waited for approval {y}")),
        "the retry of X was answered with Y's refusal: {answer:?}"
    );
    assert_eq!(
        kept(&setup, &run_id).await,
        Some((true, true)),
        "the retry of X took Y's refusal: {answer:?}"
    );
    let first = complete(once(&client, resume_run_params(&run_id)).await);
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert_runs_refusal(
        code(&first).as_deref(),
        &texts(&first),
        (&run_id, &y),
        "approval_denied",
        "the resume_run after the retry",
    );
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "the row is still stored: the resume answered with Y's refusal did not take it"
    );
    ended_once(&setup, &run_id, &[("code", "approval_denied")], "the run").await;
    assert_eq!(setup.received("refund"), 1, "Y's refund was sent");
}

#[rstest::rstest]
#[case::its_row_taken_by_a_resume(true)]
#[case::its_refusal_kept_by_a_sweep(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_run_another_process_ended_between_its_store_and_its_stop_answers_that_end(
    #[case] resumed: bool,
) {
    // Item 4 of the review of #291's merge of #417 (the architect on #291,
    // 23 Dec): the live run's guard. With `short_wait = "0s"` a runtime
    // refund's ask stores the run at once and its worker stops. Process A
    // is held at `stopped_stored`, after the stop and before the guard
    // reads the row. The shared test clock moves an hour on, past the
    // request's 60 s and the row's `live_until_ms`, and a second `serve`,
    // B, on the same store ends the run `approval_expired` meanwhile:
    //
    // - with `resumed`, a `resume_run` B is sent gets that end and takes
    //   the row, so A's guard finds no row;
    // - without, B's sweep at start ends the run and keeps its refusal,
    //   so A's guard finds a row with an answer.
    //
    // Released, A's call is answered with the run's refusal, not
    // `approval_pending`; the run has one `run_finished`, the last record
    // of its chain; the row is gone (a kept refusal taken by A, once); and
    // no refund was sent.
    let setup = Setup::new("", "60s", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = clock.display().to_string();
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:stopped_stored:{}", hold.display());
    let (a, client_a) = setup
        .serve(&[
            ("CALLGATE_TEST_CLOCK", clock_env.as_str()),
            ("CALLGATE_TEST_STORE", hook.as_str()),
        ])
        .await;
    let pending = send(
        &client_a,
        "c-1",
        "execute_code",
        json!({"code": aliased!("print(refund(n=1))\n")}),
    );
    reached(
        &hold.join("stopped_stored-held"),
        "A's run, stored and stopped",
    )
    .await;
    let run_id = the_script_run(&setup).await;
    let approval_id = waits_on(&setup, &run_id).await;
    assert_eq!(
        kept(&setup, &run_id).await,
        Some((false, false)),
        "the run's row, stored without an answer"
    );

    set_clock(&clock, 3_600);
    let (b, client_b) = setup
        .serve(&[("CALLGATE_TEST_CLOCK", clock_env.as_str())])
        .await;
    if resumed {
        let resumed = send(&client_b, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task");
        assert_runs_refusal(
            code_of(&resumed).as_str(),
            &text_of(&resumed),
            (&run_id, &approval_id),
            "approval_expired",
            "B's resume_run",
        );
        assert_eq!(
            kept(&setup, &run_id).await,
            None,
            "B's resume_run answered with the end did not take the row"
        );
    } else {
        refusal_kept(&setup, &run_id, "B's sweep at start").await;
    }
    stop(b, client_b).await;

    std::fs::write(hold.join("stopped_stored-release"), b"").expect("release A");
    let answer = pending.await.expect("task");
    stop(a, client_a).await;
    let what = if resumed {
        "A's call, its row taken"
    } else {
        "A's call, its refusal kept"
    };
    assert_runs_refusal(
        code_of(&answer).as_str(),
        &text_of(&answer),
        (&run_id, &approval_id),
        "approval_expired",
        what,
    );
    assert_eq!(
        kept(&setup, &run_id).await,
        None,
        "{what}: the row is still stored"
    );
    ended_once(&setup, &run_id, &[("code", "approval_expired")], what).await;
    assert_eq!(setup.received("refund"), 0, "{what}: a refund was sent");
}

// --- ruling 3 of 22 Dec on #291: a refused plan counts once ----------------------------------

/// A script with two literal asking sites: its plan (APP-001) is one request
/// that lists both, asked before any worker runs it.
const PLAN_TWO_ASKS: &str = "print(svc.refund(n=1))\nprint(svc.refund(n=2))\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_a_person_denies_counts_once_and_five_spend_the_default() {
    // Ruling 3: a plan is one request, so a plan a person denies counts
    // once toward `denials_per_conversation`, however many sites it lists.
    // Five such scripts, two asking sites each, spend the default of 5: the
    // fifth is still asked (counted per site, the third would have ended
    // the conversation), and the direct call after it is `too_many_denials`.
    let setup = Setup::new("", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let mut answers = Vec::new();
    for _ in 0..5 {
        let running = send(
            &client,
            "c-1",
            "execute_code",
            json!({"code": PLAN_TWO_ASKS}),
        );
        let plan = watch.next().await;
        assert_eq!(plan["kind"], "plan", "{plan}");
        watch.answer(&plan, "deny").await;
        answers.push(running.await.expect("task"));
    }
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    for (n, answer) in answers.iter().enumerate() {
        assert_eq!(
            code_of(answer),
            "approval_denied",
            "script {}: {answer}",
            n + 1
        );
    }
    assert_eq!(code_of(&ping), "too_many_denials", "{ping}");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_plan_that_expires_counts_once() {
    // Ruling 3: a plan's request that expires counts once. With a limit of
    // 2, the second script's plan is still asked and expires (counted per
    // site, the first would have reached the limit), and the direct call
    // after it is `too_many_denials`.
    let setup = Setup::new("denials_per_conversation = 2", "1s", "");
    let (child, client) = setup.serve(&[]).await;
    let first = script(&client, "c-1", PLAN_TWO_ASKS).await;
    let second = script(&client, "c-1", PLAN_TWO_ASKS).await;
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&first), "approval_expired", "{first}");
    assert_eq!(code_of(&second), "approval_expired", "{second}");
    assert_eq!(code_of(&ping), "too_many_denials", "{ping}");
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_of_a_denied_plan_does_not_count_it_twice() {
    // Ruling 3: a plan's refusal counts when it ends the run, and a
    // repeated `requestState` retry of the same request does not count it
    // again. On `serve`'s `mcp` channel, a 2026-07-28 client declines the
    // plan by its retry, then sends that retry again. With a limit of 2 the
    // conversation then holds one denial: a direct call still runs, and one
    // more denial reaches the limit.
    use crate::approval_mcp::{code, complete, input_required, once, retry, the_request};
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let (mut child, client) = serve_answering(&setup, &[]).await;
    let plan = input_required(once(&client, execute(PLAN_TWO_ASKS)).await);
    let (message, state) = the_request(&plan);
    assert!(message.contains("Plan approval needed"), "{message}");
    let decline = json!({"action": "decline"});
    let denied = complete(
        once(
            &client,
            retry(execute(PLAN_TWO_ASKS), &state, decline.clone()),
        )
        .await,
    );
    let again = once(&client, retry(execute(PLAN_TWO_ASKS), &state, decline)).await;
    let call = |tool: &str| {
        CallToolRequestParams::new("call_tool").with_arguments(crate::approval_mcp::object(
            json!({"tool": format!("svc.{tool}"), "arguments": {}}),
        ))
    };
    let pong = complete(once(&client, call("ping")).await);
    let blocked = complete(once(&client, call("blocked")).await);
    let refused = complete(once(&client, call("ping")).await);
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    assert_eq!(
        code(&denied).as_deref(),
        Some("approval_denied"),
        "{denied:?}"
    );
    assert_ne!(
        code(&pong).as_deref(),
        Some("too_many_denials"),
        "the retry counted the plan's denial again (the second retry answered {again:?})"
    );
    assert_eq!(code(&blocked).as_deref(), Some("denied"), "{blocked:?}");
    assert_eq!(
        code(&refused).as_deref(),
        Some("too_many_denials"),
        "the plan's denial did not count: {refused:?}"
    );
    assert_eq!(setup.received("refund"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_an_approved_plan_resets_the_conversations_counter() {
    // Ruling 3: an approved plan is an approved request, so it resets the
    // conversation's counter to 0. With a limit of 2: a denial, an approved
    // plan (its refund runs under it), a second denial, and the direct call
    // after them still runs.
    let setup = Setup::new("denials_per_conversation = 2", "60s", "");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let first = direct(&client, "c-1", "blocked", json!({})).await;
    let running = send(
        &client,
        "c-1",
        "execute_code",
        json!({"code": "print(svc.refund(n=1))\n"}),
    );
    let plan = watch.next().await;
    assert_eq!(plan["kind"], "plan", "{plan}");
    watch.answer(&plan, "approve").await;
    let refunded = running.await.expect("task");
    let second = direct(&client, "c-1", "blocked", json!({})).await;
    let ping = direct(&client, "c-1", "ping", json!({})).await;
    stop(child, client).await;
    assert_eq!(code_of(&first), "denied", "{first}");
    assert!(
        refunded["content"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("refunded")),
        "{refunded}"
    );
    assert_eq!(code_of(&second), "denied", "{second}");
    assert_ne!(
        code_of(&ping),
        "too_many_denials",
        "the approved plan did not reset the counter: {ping}"
    );
    assert_eq!(setup.received("ping"), 1);
}

/// Eight `hang` calls take svc's eight concurrency slots
/// (`DEFAULT_CONCURRENCY`), so the ninth allowed call never goes out, and
/// the denial at #10 that ends the run is held until it does.
const HELD_AT_THE_WALL_TIME: &str = "import asyncio\n\
                                     for d in ['deny']:\n\
                                     \x20   await asyncio.gather(svc.hang(n=1), svc.hang(n=2), \
                                     svc.hang(n=3), svc.hang(n=4), svc.hang(n=5), \
                                     svc.hang(n=6), svc.hang(n=7), svc.hang(n=8), \
                                     svc.ping(n=9), svc.metered(n=10, note=d))\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_run_ended_at_its_wall_time_reports_its_held_ending_denial_denied() {
    // F6 of the architect's review of the race fixes on #291: the run's
    // wall time comes while the denial that ended it is still held. The
    // answer is `too_many_denials`, naming that call's tool, and the
    // report lists the call `denied`, as the answer says, never
    // `abandoned`: it was decided, and never sent.
    let more = format!("[execute.limits]\nwall_ms = 5000\n\n{LATE_DENY}");
    let setup = Setup::new("denials_per_run = 1", "60s", &more);
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", HELD_AT_THE_WALL_TIME).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    assert_eq!(setup.received("metered"), 0, "{answer}");
    assert_eq!(report_entry(&answer, 10)["status"], "denied", "{answer}");
    let ends = results_of(&setup, &run_id_of(&answer), 10).await;
    assert!(
        ends.is_empty(),
        "the ending denial was abandoned: {ends:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_denial_after_the_end_is_in_the_report_once_abandoned() {
    // F6: [ping, deny, slow, deny], `denials_per_run = 1`. #2 ends the run;
    // #4's denial comes after the end, so its decision is journaled and
    // counted, and the script never gets it. Each call is in the report
    // once: #4 is listed `abandoned`, as gate.md has it, not left out.
    let setup = Setup::new("denials_per_run = 1", "60s", LATE_DENY);
    let (child, client) = setup.serve(&[]).await;
    let answer = script(&client, "c-1", &ended_while_out(false, "pass", "")).await;
    stop(child, client).await;
    assert_eq!(code_of(&answer), "too_many_denials", "{answer}");
    let calls = answer["structuredContent"]["details"]["calls"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for seq in 1..=4 {
        let listed = calls
            .iter()
            .filter(|call| call["seq"] == json!(seq))
            .count();
        assert_eq!(listed, 1, "call {seq} is listed {listed} times: {answer}");
    }
    assert_eq!(report_entry(&answer, 2)["status"], "denied", "{answer}");
    assert_eq!(report_entry(&answer, 4)["status"], "abandoned", "{answer}");
}

/// Two refunds that ask when they run (through an alias, so no plan is
/// asked), with a `slow` call (2 s) between them: a replay approved at the
/// first keeps the run claimed for 2 s before the second ask stores it
/// again, waiting on a new request.
const TWO_ASKS_APART: &str =
    aliased!("print(refund(n=1))\nprint(svc.slow(n=2))\nprint(refund(n=3))\n");

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_that_reads_its_run_again_acts_only_on_the_request_it_names() {
    // N1 of the architect's re-check of #291 at `da99bf61`. A stored run
    // waits on request A. A first `requestState` retry approves A, claims
    // the run and replays it: the replay calls `slow`, then asks B, which
    // stores the run again, waiting on B. A second retry of A (the same
    // state, sent again) reads the run while the replay holds it, and is
    // held right after that read (`hold:claim_reread`). Once the replay has
    // stored B, it is released and reads the run again. The run now waits
    // on B, which this retry does not name: it claims nothing, replays
    // nothing, and is told how A was decided (`approval_decided`).
    use crate::approval_mcp::{approve, code, complete, input_required, once, retry, the_request};
    let setup = Setup::new("", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:claim_reread:{}", hold.display());
    let (mut child, client) =
        serve_answering(&setup, &[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let asked_a = input_required(once(&client, execute(TWO_ASKS_APART)).await);
    let (message, state_a) = the_request(&asked_a);
    assert!(!message.contains("Plan approval needed"), "{message}");
    let run_id = the_script_run(&setup).await;
    // The answer comes on the short wait's timer, before the run's task has
    // freed the row: a retry sent at once can find the run still running
    // (#291's stress run, the ruling there; #405 removes this wait).
    crate::approval_mcp::wait_until_stored_and_free(
        &setup.path().join("journal.db"),
        &run_id,
        &asked_a,
    )
    .await;
    let send_a = |client: &RunningService<RoleClient, ClientConfig>| {
        let peer = client.peer().clone();
        let retried = retry(execute(TWO_ASKS_APART), &state_a, approve());
        tokio::spawn(async move {
            tokio::time::timeout(LIMIT, peer.call_tool_once(retried))
                .await
                .expect("an answer in time")
                .expect("a tools/call answer")
        })
    };
    let first = send_a(&client);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while claimed(&setup, &run_id).await != Some(true) {
        assert!(
            std::time::Instant::now() < deadline,
            "the first retry's replay did not claim the run"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let second = send_a(&client);
    reached(&hold.join("claim_reread-held"), "the second retry's claim").await;
    let asked_b = input_required(first.await.expect("task"));
    let (_, state_b) = the_request(&asked_b);
    assert_ne!(state_b, state_a, "the replay did not ask B");
    assert_eq!(
        claimed(&setup, &run_id).await,
        Some(false),
        "the run is not stored waiting on B"
    );
    std::fs::write(hold.join("claim_reread-release"), b"").expect("release the retry");
    let answer = second.await.expect("task");
    let replays = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::Replayed)
        .count();
    let stored = claimed(&setup, &run_id).await;
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    // Not complete (the bug: a resume of B, which asks again) panics here
    // with the answer.
    let shown = format!("{answer:?}");
    assert_eq!(
        code(&complete(answer)).as_deref(),
        Some("approval_decided"),
        "{shown}"
    );
    // The first retry's replay sent A's refund and `slow` live; only a
    // second replay would answer them from the record.
    assert_eq!(replays, 0, "the second retry replayed the run");
    assert_eq!(stored, Some(false), "the run waiting on B was claimed");
    assert_eq!(setup.received("refund"), 1, "a refund sent twice");
}

/// [`TWO_ASKS_APART`] with one more `slow` call (2 s) after the second ask:
/// a replay approved at B keeps the run claimed, waiting on B, for 2 s.
const TWO_ASKS_THEN_SLOW: &str = aliased!(
    "print(refund(n=1))\nprint(svc.slow(n=2))\nprint(refund(n=3))\nprint(svc.slow(n=4))\n"
);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_a_retry_that_loses_its_claim_to_a_later_request_is_told_its_own_was_decided() {
    // The architect's ruling on the `lost_claim` survivor of N1's fix
    // (#291, 22 Dec). Two `serve` processes share one store: X holds a
    // retry's claim right before its `take` (`hold:claim_take`), Y has no
    // hook. A run stored on Y waits on request A.
    // - R2, a retry approving A on X, reads the run (waiting on A, not
    //   claimed) and is held before its `take`.
    // - R1, the same retry on Y, claims the run and replays it: the replay
    //   reaches B and stores the run waiting on B.
    // - R3, a retry approving B on Y, claims it; its replay is in its last
    //   `slow`, so the run is claimed, with no answer, waiting on B.
    // - R2 is released: its `take` of A finds nothing, and the run it reads
    //   then waits on B, which R2 does not name. It is told how A was
    //   decided (`approval_decided`), never that its run is being resumed
    //   (`run_resuming`): the claim it lost was not about its request. The
    //   run stays claimed by R3, and R2 sends nothing.
    use crate::approval_mcp::{approve, code, complete, input_required, once, retry, the_request};
    let setup = Setup::new("", "60s", "");
    with_mcp(&setup, "short_wait = \"0s\"");
    let hold = setup.path().join("hold");
    std::fs::create_dir(&hold).expect("the hold's dir");
    let hook = format!("hold:claim_take:{}", hold.display());
    let (mut child_y, client_y) = serve_answering(&setup, &[]).await;
    let (mut child_x, client_x) =
        serve_answering(&setup, &[("CALLGATE_TEST_STORE", hook.as_str())]).await;
    let asked_a = input_required(once(&client_y, execute(TWO_ASKS_THEN_SLOW)).await);
    let (message, state_a) = the_request(&asked_a);
    assert!(!message.contains("Plan approval needed"), "{message}");
    let run_id = the_script_run(&setup).await;
    let spawn = |client: &RunningService<RoleClient, ClientConfig>, state: &str| {
        let peer = client.peer().clone();
        let retried = retry(execute(TWO_ASKS_THEN_SLOW), state, approve());
        tokio::spawn(async move {
            tokio::time::timeout(LIMIT, peer.call_tool_once(retried))
                .await
                .expect("an answer in time")
                .expect("a tools/call answer")
        })
    };

    // The answer comes on the short wait's timer, before the run's task has
    // freed the row (#291's stress run; #405 removes these waits).
    crate::approval_mcp::wait_until_stored_and_free(
        &setup.path().join("journal.db"),
        &run_id,
        &asked_a,
    )
    .await;
    let r2 = spawn(&client_x, &state_a);
    reached(&hold.join("claim_take-held"), "R2's take").await;
    let asked_b = input_required(spawn(&client_y, &state_a).await.expect("R1"));
    let (_, state_b) = the_request(&asked_b);
    assert_ne!(state_b, state_a, "R1's replay did not ask B");
    // B's ask waits live for the short wait, then stores the run: R3 is
    // sent once it is stored and free, and unclaimed.
    crate::approval_mcp::wait_until_stored_and_free(
        &setup.path().join("journal.db"),
        &run_id,
        &asked_b,
    )
    .await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while claimed(&setup, &run_id).await != Some(false) {
        assert!(
            std::time::Instant::now() < deadline,
            "R1's replay did not store the run on B"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let r3 = spawn(&client_y, &state_b);
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while claimed(&setup, &run_id).await != Some(true) {
        if r3.is_finished() {
            let answer = r3.await.expect("R3");
            panic!("R3 answered before it claimed the run: {answer:?}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "R3's replay did not claim the run"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    std::fs::write(hold.join("claim_take-release"), b"").expect("release R2");
    let r2 = r2.await.expect("R2");
    let still_claimed = claimed(&setup, &run_id).await;
    let r3 = complete(r3.await.expect("R3"));
    for (child, client) in [(&mut child_x, client_x), (&mut child_y, client_y)] {
        drop(client);
        if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
            let _ = child.start_kill();
        }
    }

    let shown = format!("{r2:?}");
    assert_eq!(
        code(&complete(r2)).as_deref(),
        Some("approval_decided"),
        "R2, whose claim was lost to B's: {shown}"
    );
    assert_eq!(
        still_claimed,
        Some(true),
        "R2 changed the run R3 had claimed"
    );
    let r3 = serde_json::to_value(r3).expect("json");
    assert_ne!(r3["isError"], json!(true), "R3: {r3}");
    assert_eq!(setup.received("refund"), 2, "A and B, each once");
    assert_eq!(setup.received("slow"), 2, "each `slow` once");
}

/// E of the architect's review of #396 at `721a8899`: the end at a stored run's
/// `denials_per_run`th denial checks its claim, as every other end does. Run S
/// asks for a refund and is stored; once it is approved, claimer A (the first
/// `serve`) replays it: the refund goes out, and its next call, `blocked`, is
/// the run's first denial, with `denials_per_run = 1`. A is held right before
/// its check (`run_ending`) while its whole lease passes. Claimer B, in a
/// second `serve` (its start-up sweep, or a resume), takes the run, replays it
/// to the same denial and ends it. A goes on: its claim no longer holds the
/// row, so it journals no end and answers as `lost_claim` does, with B's kept
/// end. Before, that end journaled A's `run_finished` with no check (A never
/// reached `run_ending`), and the chain held two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_008_e_a_stale_claimers_denial_end_is_not_journaled() {
    // Its request stays valid past A's lease, so B replays the approved
    // call rather than ending the run with it unused.
    let setup = Setup::new("denials_per_run = 1", "10m", "");
    with_approvals(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:run_ending:{}", holds.display());
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup
        .serve(&[clock_env, ("CALLGATE_TEST_STORE", &hook)])
        .await;
    let mut watch = setup.watch();
    let pending = script(
        &client,
        "c-1",
        aliased!("refund(n=1)\nblocked()\nprint('x')\n"),
    )
    .await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    // A resumes once the answer is in (the watcher's answer is stored a
    // moment after it is given), and is held at its check.
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let mut stale = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
    while !holds.join("run_ending-held").exists() {
        if stale.is_finished() {
            let answer = stale.await.expect("task");
            assert_eq!(
                code_of(&answer),
                "approval_pending",
                "A ended without checking its claim: {answer}"
            );
            stale = send(&client, "c-1", "resume_run", json!({"run_id": run_id}));
        }
        assert!(
            std::time::Instant::now() < deadline,
            "A never reached run_ending"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Past A's lease (its 60 s window, the 30 s wall time and the 30 s
    // grace), before its request's expiry.
    set_clock(&clock, 300);
    // The second `serve` takes the run, by its start-up sweep or by this
    // resume, and ends it; a resume while it runs is `run_resuming`.
    let (second, other) = setup.serve(&[clock_env]).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    let current = loop {
        let answer = send(&other, "c-1", "resume_run", json!({"run_id": run_id}))
            .await
            .expect("task");
        if code_of(&answer) != "run_resuming" {
            break answer;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "B still runs after 60 s: {answer}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    stop(second, other).await;
    std::fs::write(holds.join("run_ending-release"), b"").expect("release");
    let stale = stale.await.expect("task");
    stop(child, client).await;
    assert_eq!(code_of(&current), "too_many_denials", "B: {current}");
    assert_eq!(
        code_of(&stale),
        "too_many_denials",
        "A answers with B's kept end: {stale}"
    );
    assert_eq!(setup.received("refund"), 1, "the refund was sent again");
    let finished: Vec<_> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
        .collect();
    assert_eq!(finished.len(), 1, "{finished:#?}");
}

/// Item 5 of the architect's delta read of #466 (`d3c35851`): a stored
/// batch [refund, unlisted] ends because the `unlisted` request has no
/// approval row (#462), while a person had decided the `refund` request.
/// A person's decision is always in the journal: the decided request gets
/// its `approval` record, once, as `end_refused` journals it, and a denial
/// counts one in the run's conversation, as there. An approval counts
/// none. A request nobody decided (`none`) is closed, stored expired, with
/// no `approval` record and no denial counted (item 5 of the review of
/// #466). The run's end stays `journal_error`, cause `request_missing`.
#[rstest::rstest]
#[case::denied("deny")]
#[case::approved("approve")]
#[case::pending("none")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_decided_sibling_of_a_missing_request_keeps_its_record_and_its_denial(
    #[case] verdict: &str,
) {
    let setup = Setup::new("denials_per_conversation = 5", "60s", UNLISTED_ASKS);
    with_approvals(&setup, "short_wait = \"0s\"");
    let (child, client) = setup.serve(&[]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", TWO_ASKS).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    drop(watch);
    stop(child, client).await;
    let decided = refund["id"].as_str().expect("an id").to_owned();
    let gone = unlisted["id"].as_str().expect("an id").to_owned();
    if verdict != "none" {
        let run = setup.callgate(&["approvals", verdict, &decided]);
        assert_eq!(run.code, Some(0), "{verdict}: {}", run.stderr);
    }
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
        )
        .await
        .expect("open the store");
    let removed = sqlx::query("DELETE FROM approvals WHERE approval_id = ?1")
        .bind(&gone)
        .execute(&pool)
        .await
        .expect("remove the request")
        .rows_affected();
    pool.close().await;
    assert_eq!(removed, 1, "{verdict}: no request {gone}");
    let (child, client) = setup.serve(&[]).await;
    let resumed = resumed_once_answered(&client, "c-1", &run_id).await;
    let code = finished_within(&setup, &run_id, WITHIN_A_MINUTE).await;
    // "Once" across resumes too: a second `resume_run` after the end adds
    // no record and counts no denial (the tester's read 8036609286,
    // point 5).
    let again = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_eq!(code, json!("journal_error"), "{verdict}: {resumed}");
    assert_eq!(
        code_of(&again),
        "journal_error",
        "{verdict}: the second resume: {again}"
    );
    assert_eq!(
        resumed["structuredContent"]["details"]["cause"], "request_missing",
        "{verdict}: {resumed}"
    );
    let records: Vec<Value> = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| {
            e.run_id == run_id
                && e.kind == EntryKind::Approval
                && e.data["approval_id"].as_str() == Some(decided.as_str())
        })
        .map(|e| e.data)
        .collect();
    assert_eq!(
        records.len(),
        usize::from(verdict != "none"),
        "{verdict}: the decided request's `approval` records: {records:?}"
    );
    if let Some(record) = records.first() {
        let response = if verdict == "deny" {
            "denied"
        } else {
            "approved"
        };
        assert_eq!(record["response"], response, "{verdict}: {record}");
        // The person's decision, by the CLI: the local user until team
        // mode (ruling 5 of 2026-11-10 on #217), on the terminal.
        assert_eq!(record["approver"], "local", "{verdict}: {record}");
        assert_eq!(record["channel"], "terminal", "{verdict}: {record}");
    }
    let gone_records = journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| {
            e.kind == EntryKind::Approval && e.data["approval_id"].as_str() == Some(gone.as_str())
        })
        .count();
    assert_eq!(
        gone_records, 0,
        "{verdict}: the request with no row has an `approval` record"
    );
    if verdict == "none" {
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(setup.path().join("journal.db"))
                    .read_only(true),
            )
            .await
            .expect("open the store");
        let state: String =
            sqlx::query_scalar("SELECT state FROM approvals WHERE approval_id = ?1")
                .bind(&decided)
                .fetch_one(&pool)
                .await
                .expect("the other request");
        pool.close().await;
        assert_eq!(state, "expired", "the other request was not closed");
    }
    let counted = denials_counted(&setup, "c-1").await.unwrap_or(0);
    let want = i64::from(verdict == "deny");
    assert_eq!(counted, want, "{verdict}: the denials counted in c-1");
    assert_eq!(setup.received("refund"), 0, "{verdict}");
    assert_eq!(setup.received("unlisted"), 0, "{verdict}");
}

/// Item 1 of the architect's delta read of #466 at `b757a8dd`: closing is
/// a stored fact. A stored batch [refund, unlisted] ends because the
/// `unlisted` request has no approval row (#462), and nobody decided the
/// `refund` request. Claimer A (the second `serve`'s start sweep) closes the `refund` request, stored expired, and is
/// killed right after (`approval_journaled`), before its end: no end is
/// stored. Claimer B (a third `serve`, past A's lease) ends the run. The
/// closed request is told from one that expired by its row: B journals no
/// `approval` record for it and counts no denial, as A would not have.
/// Before, B read it as expired, journaled its record and counted a
/// denial in the run's conversation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_006_a_request_closed_by_an_end_that_was_not_stored_is_never_journaled_or_counted() {
    let setup = Setup::new("denials_per_conversation = 5", "60s", UNLISTED_ASKS);
    with_approvals(&setup, "short_wait = \"0s\"");
    let clock = setup.path().join("clock");
    set_clock(&clock, 0);
    let clock_env = ("CALLGATE_TEST_CLOCK", clock.to_str().expect("a UTF-8 path"));
    let (child, client) = setup.serve(&[clock_env]).await;
    let mut watch = setup.watch();
    let pending = script(&client, "c-1", TWO_ASKS).await;
    assert_eq!(code_of(&pending), "approval_pending", "{pending}");
    let run_id = run_id_of(&pending);
    let (refund, unlisted) = refund_and_unlisted(&mut watch).await;
    drop(watch);
    stop(child, client).await;
    let closed = refund["id"].as_str().expect("an id").to_owned();
    let gone = unlisted["id"].as_str().expect("an id").to_owned();
    let open = || async {
        sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new().filename(setup.path().join("journal.db")),
            )
            .await
            .expect("open the store")
    };
    let pool = open().await;
    let removed = sqlx::query("DELETE FROM approvals WHERE approval_id = ?1")
        .bind(&gone)
        .execute(&pool)
        .await
        .expect("remove the request")
        .rows_affected();
    pool.close().await;
    assert_eq!(removed, 1, "no request {gone}");

    // A: held once it has closed the `refund` request, then killed.
    let holds = setup.path().join("holds");
    std::fs::create_dir(&holds).expect("the holds directory");
    let hook = format!("hold:approval_journaled:{}", holds.display());
    // The start sweep is the claimer. It runs before `serve` answers a
    // client, so none is connected: its handshake would wait for the sweep.
    let mut child = setup
        .command(
            &["serve", "--stdio"],
            &[clock_env, ("CALLGATE_TEST_STORE", &hook)],
        )
        .spawn()
        .expect("start callgate serve");
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !holds.join("approval_journaled-held").exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "A never reached approval_journaled"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    child.start_kill().expect("kill serve");
    let _ = child.wait().await;
    // What A left: the `refund` request closed, stored expired, and no end.
    let pool = open().await;
    let state: String = sqlx::query_scalar("SELECT state FROM approvals WHERE approval_id = ?1")
        .bind(&closed)
        .fetch_one(&pool)
        .await
        .expect("the closed request");
    pool.close().await;
    assert_eq!(state, "expired", "A did not close the request");
    let ends = |entries: &[callgate_journal::Entry]| {
        entries
            .iter()
            .filter(|e| e.run_id == run_id && e.kind == EntryKind::RunFinished)
            .count()
    };
    assert_eq!(
        ends(&journal_entries(setup.path()).await),
        0,
        "A ended the run before it was killed"
    );

    // B: past A's lease (its 60 s window, the 30 s wall time and the 30 s
    // grace).
    set_clock(&clock, 300);
    let (child, client) = setup.serve(&[clock_env]).await;
    let resumed = resumed_once_answered(&client, "c-1", &run_id).await;
    let code = finished_within(&setup, &run_id, WITHIN_A_MINUTE).await;
    let again = send(&client, "c-1", "resume_run", json!({"run_id": run_id}))
        .await
        .expect("task");
    stop(child, client).await;
    assert_eq!(code, json!("journal_error"), "{resumed}");
    assert_eq!(
        resumed["structuredContent"]["details"]["cause"], "request_missing",
        "{resumed}"
    );
    assert_eq!(
        code_of(&again),
        "journal_error",
        "the second resume: {again}"
    );
    let entries = journal_entries(setup.path()).await;
    assert_eq!(ends(&entries), 1, "the run's ends");
    let records: Vec<Value> = entries
        .iter()
        .filter(|e| {
            e.kind == EntryKind::Approval && e.data["approval_id"].as_str() == Some(closed.as_str())
        })
        .map(|e| e.data.clone())
        .collect();
    assert!(
        records.is_empty(),
        "the closed request has an `approval` record: {records:?}"
    );
    let counted = denials_counted(&setup, "c-1").await.unwrap_or(0);
    assert_eq!(counted, 0, "the closed request counted a denial in c-1");
    // The mark that tells it from an expired request, in the row itself.
    let pool = open().await;
    let mark: Option<i64> = sqlx::query_scalar(
        "SELECT json_extract(data, '$.closed') FROM approvals WHERE approval_id = ?1",
    )
    .bind(&closed)
    .fetch_one(&pool)
    .await
    .expect("the closed request");
    pool.close().await;
    assert_eq!(mark, Some(1), "the closed request carries no mark");
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(setup.received("unlisted"), 0);
}
