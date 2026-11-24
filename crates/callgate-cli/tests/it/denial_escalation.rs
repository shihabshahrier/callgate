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
use rmcp::model::{CallToolRequestParams, MetaObject, RequestMetaObject};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::approval_flows::Setup as Keys;
use crate::support::{Run, callgate_with_env, journal_entries};

const LIMIT: Duration = Duration::from_secs(60);
/// A canary in arguments: the error names refused tools, never arguments.
const CANARY: &str = "canary-arg-7f2c";

fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"},
                                                                 "note": {"type": "string"}}}})
    };
    let tools: Vec<Value> = ["ping", "blocked", "unlisted", "refund", "metered", "fresh"]
        .map(tool)
        .to_vec();
    Scenario::from_json(
        &json!({"name": "svc", "tools": tools,
                "responses": {"ping": {"text": "pong"}, "refund": {"text": "refunded"},
                              "metered": {"text": "metered"}}})
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `ping` and `metered` allowed, `blocked` denied, `refund` asked about,
/// `unlisted` matched by no rule.
const POLICY: &str = r#"
[[rule]]
id      = "reads"
tools   = ["svc.ping", "svc.metered", "svc.fresh"]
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
        serde_json::to_value(answer).expect("json")
    })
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
            "for i in range(5):\n\
             \x20   try:\n\
             \x20       svc.blocked(n=i, note='{CANARY}')\n\
             \x20   except PermissionError:\n\
             \x20       pass\n\
             print(svc.ping())\n"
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
        json!({"code": "try:\n    svc.blocked(n=1)\nexcept PermissionError:\n    pass\n\
                         print(svc.refund(n=1))\nprint(svc.ping())\n"}),
    );
    let request = watch.next().await;
    watch.answer(&request, "approve").await;
    let answer = running.await.expect("task");
    // The control: a second denial is the run's second, and ends it.
    let ended = script(
        &client,
        "c-2",
        "for i in range(2):\n    try:\n        svc.blocked(n=i)\n    except PermissionError:\n        pass\n",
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
        "for i in range(10):\n    try:\n        svc.blocked(n=i)\n    except PermissionError:\n        pass\nprint(svc.ping())\n",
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
        "for i in range(3):\n    try:\n        svc.blocked(n=i)\n    except PermissionError:\n        pass\n",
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
