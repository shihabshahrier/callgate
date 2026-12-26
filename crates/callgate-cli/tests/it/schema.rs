//! #113 (GAT-002): every call's arguments are validated against the tool's
//! `inputSchema` on the host, before the gate, on every path: passthrough,
//! code mode's `call_tool`, and scripts (runtime.md, "Sandbox protocol";
//! threat model B1/B2). Invalid arguments are refused with `invalid_arguments`
//! (the JSON pointer of the first problem, at most 100 characters of the
//! value), journaled as a `rejected` call (reason `schema`) with no decision,
//! and never reach the server. A schema that does not compile fails every
//! call to its tool (`tool_schema_invalid`). Valid arguments pass through
//! unchanged, never coerced.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

/// The server `svc`: `find` (a closed schema), `broken` (a schema that does
/// not compile) and `anything` (every JSON type), each echoing what it got.
fn scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "find", "description": "Finds items.",
                 "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string", "maxLength": 10},
                        "count": {"type": "integer"},
                        "tags": {"type": "array", "items": {"type": "string"}}
                    },
                    "required": ["name"],
                    "additionalProperties": false
                 }},
                {"name": "broken", "description": "Has a schema that does not compile.",
                 "inputSchema": {"type": "object", "properties": {"x": {"type": "not-a-type"}}}},
                {"name": "anything", "description": "Takes every JSON type.",
                 "inputSchema": {
                    "type": "object",
                    "properties": {
                        "s": {"type": "string"},
                        "i": {"type": "integer"},
                        "n": {"type": "number"},
                        "b": {"type": "boolean"},
                        "a": {"type": "array", "items": {"type": "string"}},
                        "o": {"type": "object", "properties": {"k": {"type": "string"}},
                              "additionalProperties": false}
                    },
                    "additionalProperties": false
                 }}
            ],
            "responses": {"find": "echo", "broken": {"text": "ran"}, "anything": "echo"}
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
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n[[rule]]\nid      = \"svc\"\n\
             tools   = [\"svc.find\", \"svc.broken\", \"svc.anything\"]\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    async fn serve(&self) -> Session {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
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
        .expect("handshake with callgate serve --stdio");
        Session { child, client }
    }

    /// The arguments of every `tools/call` `svc` received for `tool`.
    fn received(&self, tool: &str) -> Vec<Value> {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .map(|r| r.arguments.unwrap_or(Value::Null))
            .collect()
    }
}

struct Session {
    child: Child,
    client: Client,
}

impl Session {
    async fn call(&self, tool: &'static str, arguments: Value) -> Answer {
        let Value::Object(map) = arguments else {
            panic!("arguments must be an object")
        };
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new(tool).with_arguments(map)),
        )
        .await
        .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
        match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {tool}: {error}"),
        }
    }

    async fn stop(mut self) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
    }
}

/// Every entry of every run in the journal, through the journal API.
async fn journal_entries(dir: &Path) -> Vec<callgate_journal::Entry> {
    use callgate_journal::Store as _;
    let path = dir.join("journal.db");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .read_only(true),
        )
        .await
        .expect("open the journal read-only");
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

/// Invalid arguments for `svc.find`, each with a word its message must hold
/// (the pointer of the first problem, or the property it is about).
fn invalid_find_arguments() -> Vec<(Value, &'static str)> {
    vec![
        (json!({}), "name"),
        (json!({"name": 5}), "/name"),
        (json!({"name": "x", "extra": 1}), "extra"),
        (json!({"name": "x", "count": "3"}), "/count"),
        (json!({"name": "x", "count": 3.5}), "/count"),
        (json!({"name": "x", "tags": ["a", 2]}), "/tags/1"),
        (json!({"name": "Q".repeat(500)}), "/name"),
    ]
}

/// The longest run of `c` in `text`.
fn longest_run(text: &str, c: char) -> usize {
    text.split(|x| x != c).map(str::len).max().unwrap_or(0)
}

/// Checks the refusals of [`invalid_find_arguments`] and the journal.
async fn assert_refused(setup: &Setup, answers: &[(Value, &str, Answer)]) {
    for (arguments, word, answer) in answers {
        assert_eq!(
            answer.error_code().as_deref(),
            Some("invalid_arguments"),
            "{arguments}: {}",
            answer.text()
        );
        assert!(
            answer.texts().iter().any(|t| t.contains(word)),
            "{arguments}: the message does not point at {word:?}: {}",
            answer.text()
        );
        let echoed = answer
            .texts()
            .iter()
            .map(|t| longest_run(t, 'Q'))
            .max()
            .unwrap_or(0);
        assert!(
            echoed <= 100,
            "{echoed} characters of the value echoed back: {}",
            answer.text()
        );
    }
    assert!(
        setup.received("find").len() <= 1,
        "invalid arguments reached the server: {:?}",
        setup.received("find")
    );

    let entries = journal_entries(setup.dir.path()).await;
    let rejected = entries
        .iter()
        .filter(|e| {
            e.kind == callgate_journal::EntryKind::Call
                && e.data["status"] == "rejected"
                && e.data["reason"] == "schema"
        })
        .count();
    assert_eq!(
        rejected,
        answers.len(),
        "each refusal is a rejected call with reason schema: {entries:#?}"
    );
    let rejected_runs: Vec<&str> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Call && e.data["reason"] == "schema")
        .map(|e| e.run_id.as_str())
        .collect();
    assert!(
        entries
            .iter()
            .all(|e| e.kind != callgate_journal::EntryKind::Decision
                || !rejected_runs.contains(&e.run_id.as_str())),
        "a refused call got a decision: {entries:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_passthrough_validates_arguments_against_the_input_schema() {
    let setup = Setup::new("passthrough");
    let session = setup.serve().await;
    let mut answers = Vec::new();
    for (arguments, word) in invalid_find_arguments() {
        let answer = session.call("svc__find", arguments.clone()).await;
        answers.push((arguments, word, answer));
    }
    let valid = json!({"name": "x", "count": 3, "tags": ["a", "b"]});
    let answer = session.call("svc__find", valid.clone()).await;
    assert!(!answer.failed(), "{}", answer.text());
    session.stop().await;

    assert_refused(&setup, &answers).await;
    assert_eq!(
        setup.received("find"),
        [valid],
        "valid arguments, unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_call_tool_validates_arguments_against_the_input_schema() {
    let setup = Setup::new("code");
    let session = setup.serve().await;
    let mut answers = Vec::new();
    for (arguments, word) in invalid_find_arguments() {
        let answer = session
            .call(
                "call_tool",
                json!({"tool": "svc.find", "arguments": arguments}),
            )
            .await;
        answers.push((arguments, word, answer));
    }
    let valid = json!({"name": "x", "count": 3, "tags": ["a", "b"]});
    let answer = session
        .call("call_tool", json!({"tool": "svc.find", "arguments": valid}))
        .await;
    assert!(!answer.failed(), "{}", answer.text());
    session.stop().await;

    assert_refused(&setup, &answers).await;
    assert_eq!(
        setup.received("find"),
        [valid],
        "valid arguments, unchanged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_scripts_validate_arguments_against_the_input_schema() {
    let setup = Setup::new("code");
    let session = setup.serve().await;
    let execute = async |code: &str| session.call("execute_code", json!({"code": code})).await;

    // Arguments with a JSON form are checked by the host: the call is
    // refused (`invalid_arguments`), journaled, and never reaches `svc`.
    // The arguments are unpacked from a dict: EXE-005's type check refuses
    // these mistakes when they are written as keywords, before the run, and
    // the host's check is what this test is about.
    for code in [
        "svc.find(**{'name': 5})\n",
        "svc.find(**{'name': 'x', 'extra': 1})\n",
        "svc.find(**{'name': 'x', 'count': '3'})\n",
    ] {
        let answer = execute(code).await;
        assert!(
            answer
                .texts()
                .iter()
                .any(|t| t.contains("invalid_arguments")),
            "{code:?}: {}",
            answer.text()
        );
    }

    // Values with no JSON form are refused in the worker, as a `TypeError`
    // naming the parameter, before any `call` message: never turned into
    // strings. Unpacked for the same reason as above.
    for (code, parameter) in [
        (
            "svc.find(**{'name': 'x', 'count': float('nan')})\n",
            "count",
        ),
        (
            "svc.find(**{'name': 'x', 'count': float('inf')})\n",
            "count",
        ),
        ("svc.find(**{'name': b'bytes'})\n", "name"),
        ("svc.find(**{'name': 'x', 'tags': {1, 2}})\n", "tags"),
    ] {
        let answer = execute(code).await;
        assert!(answer.failed(), "{code:?} ran: {}", answer.text());
        assert!(
            answer
                .texts()
                .iter()
                .any(|t| t.contains("TypeError") && t.contains(parameter)),
            "{code:?}: no TypeError naming {parameter:?}: {}",
            answer.text()
        );
        assert!(
            answer
                .value()
                .is_none_or(|v| v.get("calls").is_none_or(|calls| calls == &json!([]))
                    && v["details"]["calls"].as_array().is_none_or(Vec::is_empty)),
            "{code:?}: a call was made: {}",
            answer.text()
        );
    }

    let answer = execute("print(svc.find(name='x', count=3)['count'])\n").await;
    assert!(!answer.failed(), "{}", answer.text());
    session.stop().await;

    assert_eq!(
        setup.received("find"),
        [json!({"name": "x", "count": 3})],
        "only the valid call reached the server"
    );
    let entries = journal_entries(setup.dir.path()).await;
    let rejected = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Call && e.data["reason"] == "schema")
        .count();
    assert_eq!(rejected, 3, "the three host-side refusals: {entries:#?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_schema_that_does_not_compile_fails_every_call() {
    // Fail closed: never skip validation because the schema is broken.
    let setup = Setup::new("passthrough");
    let session = setup.serve().await;
    for arguments in [json!({}), json!({"x": 1}), json!({"x": "y"})] {
        let answer = session.call("svc__broken", arguments.clone()).await;
        assert_eq!(
            answer.error_code().as_deref(),
            Some("tool_schema_invalid"),
            "{arguments}: {}",
            answer.text()
        );
    }
    session.stop().await;
    assert!(
        setup.received("broken").is_empty(),
        "a call reached the server"
    );
}

/// Arguments the `anything` schema accepts.
fn valid_anything() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<String>().prop_map(|s| ("s", json!(s))),
        any::<i64>().prop_map(|i| ("i", json!(i))),
        // Integers beyond 64 bits travel exactly (data.md, "Canonical arguments").
        any::<u128>().prop_map(|n| {
            let big = format!("{n}{n}");
            ("i", serde_json::from_str(&big).expect("an integer"))
        }),
        any::<f64>()
            .prop_filter("finite", |n| n.is_finite())
            .prop_map(|n| ("n", json!(n))),
        any::<bool>().prop_map(|b| ("b", json!(b))),
        prop::collection::vec(any::<String>(), 0..4).prop_map(|a| ("a", json!(a))),
        any::<String>().prop_map(|k| ("o", json!({"k": k}))),
    ];
    prop::collection::vec(leaf, 0..6).prop_map(|fields| {
        let mut map = Map::new();
        for (key, value) in fields {
            map.insert(key.to_owned(), value);
        }
        Value::Object(map)
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_valid_arguments_pass_through_unchanged() {
    // Property: any arguments the schema accepts reach the server exactly as
    // sent, with no coercion (numbers, strings, nesting all as they were).
    let setup = Setup::new("passthrough");
    let session = setup.serve().await;
    let mut runner = TestRunner::deterministic();
    let mut sent = Vec::new();
    for _ in 0..48 {
        let arguments = valid_anything()
            .new_tree(&mut runner)
            .expect("a value")
            .current();
        let answer = session.call("svc__anything", arguments.clone()).await;
        assert!(!answer.failed(), "{arguments}: {}", answer.text());
        sent.push(arguments);
    }
    session.stop().await;
    assert_eq!(setup.received("anything"), sent);
}
