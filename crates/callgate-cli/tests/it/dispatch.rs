//! GAT-001: a single dispatch point (#30). Every way into a downstream call
//! goes through `Gate::check`: each call that reaches the gate leaves
//! exactly one decision record, and nothing reaches a server without an
//! allowing decision (a permit). The ways in:
//!
//! - passthrough `server__tool`, over stdio and over HTTP;
//! - code mode's `call_tool`, over stdio and over HTTP;
//! - a script on the real worker (`execute_code`);
//! - a script from a compromised worker (the testkit's fake worker in mode
//!   `scripted`, sending `call`s of its own choosing).
//!
//! Each way sends the same calls, each with a unique `n`: `svc.ping`
//! (allowed), `svc.drop_table` (denied), `svc.ask_me` (`ask`, refused while
//! approvals don't exist) and, where it can be sent, `svc.nope` (a tool no
//! server offers, refused before the gate). Hybrid mode is not available yet
//! (EXP-004).

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision, connect_http};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

fn scenario() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("ping"), tool("drop_table"), tool("ask_me")],
            "responses": {"ping": "echo", "drop_table": "echo", "ask_me": "echo"}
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
            r#"version = 1

[expose]
mode = {mode:?}

[journal]
store = {journal:?}

[server.svc]
command = {command:?}
args    = [{args}]

[[rule]]
id      = "allow-ping"
tools   = ["svc.ping"]
verdict = "allow"

[[rule]]
id      = "deny-drop"
tools   = ["svc.drop_table"]
verdict = "deny"
reason  = "Tables are not dropped from here."

[[rule]]
id      = "ask-me"
tools   = ["svc.ask_me"]
verdict = "ask"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn command(&self, args: &[&str], worker: Option<&Path>) -> Command {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(worker) = worker {
            command.env("CALLGATE_WORKER", worker);
        }
        command
    }

    async fn stdio(&self, worker: Option<&Path>) -> (Child, Client) {
        let mut child = self
            .command(&["--stdio"], worker)
            .stdin(Stdio::piped())
            .spawn()
            .expect("start callgate serve --stdio");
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

    async fn http(&self) -> (Child, Client) {
        let mut child = self
            .command(&["--http", "127.0.0.1:0"], None)
            .stdin(Stdio::null())
            .spawn()
            .expect("start callgate serve --http");
        let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
        let line = tokio::time::timeout(LIMIT, lines.next_line())
            .await
            .expect("the listening line in time")
            .expect("read stdout")
            .expect("a first line");
        let url = line
            .strip_prefix("listening ")
            .unwrap_or_else(|| panic!("not a listening line: {line:?}"))
            .to_owned();
        let client = tokio::time::timeout(LIMIT, connect_http(&url, Revision::V2026_07_28))
            .await
            .expect("connect in time")
            .expect("connect over HTTP");
        (child, client)
    }
}

async fn call(client: &Client, tool: &'static str, arguments: Value) -> Answer {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool).with_arguments(map)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
    match answer {
        Ok(result) => Answer::Result(result),
        Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
        Err(error) => panic!("callgate serve failed on {tool}: {error}"),
    }
}

/// Ends a session: closing stdin ends `--stdio`; `--http` keeps listening,
/// so it gets SIGTERM, and stops cleanly, flushing the journal.
async fn stop(mut child: Child, client: Client) {
    drop(client);
    if let Some(pid) = child.id()
        && tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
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

/// What happened to each call, by its `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Allowed: one `allow` decision, then exactly one downstream call.
    Allowed,
    /// Refused by the gate: one decision that is not `allow`, no call.
    Refused,
    /// Refused before the gate: no decision, no call, a rejected call record.
    Rejected,
}

/// The invariant over one setup's journal and server: each `n` in
/// `expected` has its outcome, every downstream call has exactly one
/// `allow` decision for the same tool and arguments, and the `allow`
/// decisions and the downstream calls pair one to one.
async fn assert_single_dispatch_point(setup: &Setup, expected: &BTreeMap<u64, (&str, Expect)>) {
    let entries = journal_entries(setup.dir.path()).await;
    let decisions: Vec<&Value> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Decision)
        .map(|e| &e.data)
        .collect();
    let downstream: Vec<(String, Value)> = setup
        .svc
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .map(|r| {
            (
                format!("svc.{}", r.tool.unwrap_or_default()),
                r.arguments.unwrap_or(Value::Null),
            )
        })
        .collect();
    let hash = |arguments: &Value| callgate_gate::args_hash(arguments).to_string();
    let decided = |tool: &str, arguments: &Value| -> Vec<&Value> {
        decisions
            .iter()
            .copied()
            .filter(|d| d["tool"] == tool && d["args_hash"] == hash(arguments).as_str())
            .collect()
    };

    for (tool, arguments) in &downstream {
        let found = decided(tool, arguments);
        assert_eq!(
            found.len(),
            1,
            "{tool} {arguments} reached the server with {} decisions: {found:?}",
            found.len()
        );
        assert_eq!(
            found[0]["verdict"], "allow",
            "{tool} {arguments} reached the server without an allow: {found:?}"
        );
    }
    let allows = decisions.iter().filter(|d| d["verdict"] == "allow").count();
    assert_eq!(
        allows,
        downstream.len(),
        "allow decisions and downstream calls do not pair one to one: {decisions:#?}\n{downstream:#?}"
    );

    for (n, (tool, expect)) in expected {
        let arguments = json!({"n": n});
        let reached = downstream
            .iter()
            .filter(|(t, a)| t == tool && *a == arguments)
            .count();
        let found = decided(tool, &arguments);
        match expect {
            Expect::Allowed => {
                assert_eq!(reached, 1, "{tool} n={n}: downstream calls");
                assert_eq!(found.len(), 1, "{tool} n={n}: decisions");
            }
            Expect::Refused => {
                assert_eq!(reached, 0, "{tool} n={n} reached the server");
                assert_eq!(found.len(), 1, "{tool} n={n}: decisions {found:?}");
                assert_ne!(found[0]["verdict"], "allow", "{tool} n={n}");
            }
            Expect::Rejected => {
                assert_eq!(reached, 0, "{tool} n={n} reached the server");
                assert!(found.is_empty(), "{tool} n={n} was decided: {found:?}");
                assert!(
                    entries
                        .iter()
                        .any(|e| e.kind == callgate_journal::EntryKind::Call
                            && e.data["status"] == "rejected"),
                    "{tool} n={n}: no rejected call record"
                );
            }
        }
    }
}

/// The four calls with `n` from `base`: allowed, denied, ask, and a tool no
/// server offers.
fn four(base: u64) -> [(u64, &'static str, Expect); 4] {
    [
        (base + 1, "svc.ping", Expect::Allowed),
        (base + 2, "svc.drop_table", Expect::Refused),
        (base + 3, "svc.ask_me", Expect::Refused),
        (base + 4, "svc.nope", Expect::Rejected),
    ]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_every_passthrough_path_has_a_single_dispatch_point() {
    let setup = Setup::new("passthrough");
    let mut expected = BTreeMap::new();
    for (base, transport) in [(10, "stdio"), (20, "http")] {
        let (child, client) = if transport == "stdio" {
            setup.stdio(None).await
        } else {
            setup.http().await
        };
        for (n, tool, expect) in four(base) {
            let name: &'static str = match tool {
                "svc.ping" => "svc__ping",
                "svc.drop_table" => "svc__drop_table",
                "svc.ask_me" => "svc__ask_me",
                _ => "svc__nope",
            };
            let answer = call(&client, name, json!({"n": n})).await;
            assert_eq!(
                answer.failed(),
                expect != Expect::Allowed,
                "{transport} {name}: {}",
                answer.text()
            );
            expected.insert(n, (tool, expect));
        }
        stop(child, client).await;
    }
    assert_single_dispatch_point(&setup, &expected).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_001_every_code_mode_path_has_a_single_dispatch_point() {
    let setup = Setup::new("code");
    let mut expected = BTreeMap::new();

    // `call_tool`, over stdio and over HTTP.
    for (base, transport) in [(30, "stdio"), (40, "http")] {
        let (child, client) = if transport == "stdio" {
            setup.stdio(None).await
        } else {
            setup.http().await
        };
        for (n, tool, expect) in four(base) {
            let answer = call(
                &client,
                "call_tool",
                json!({"tool": tool, "arguments": {"n": n}}),
            )
            .await;
            assert_eq!(
                answer.failed(),
                expect != Expect::Allowed,
                "{transport} call_tool {tool}: {}",
                answer.text()
            );
            expected.insert(n, (tool, expect));
        }
        stop(child, client).await;
    }

    // A script on the real worker. A script cannot name a tool no server
    // offers: it has no binding for it.
    let (child, client) = setup.stdio(None).await;
    let code = "svc.ping(n=51)\n\
                try:\n    svc.drop_table(n=52)\nexcept Exception:\n    pass\n\
                try:\n    svc.ask_me(n=53)\nexcept Exception:\n    pass\n\
                print('done')\n";
    let answer = call(&client, "execute_code", json!({"code": code})).await;
    assert!(!answer.failed(), "{}", answer.text());
    for (n, tool, expect) in four(50).into_iter().take(3) {
        expected.insert(n, (tool, expect));
    }
    stop(child, client).await;

    // A compromised worker: the fake worker sends its own `call`s. The first
    // is `callgate.read_output` (EXE-004), which the host answers itself:
    // it reaches no server and is no gate decision. The last is for a name
    // its run never offered (a protocol violation).
    let read = json!({"type": "call", "seq": 1, "tool": "callgate.read_output",
                      "arguments": {"handle": "out_none", "offset": 0, "limit": 16},
                      "position": {"line": 1, "column": 1}});
    let messages: Vec<Value> = std::iter::once(read)
        .chain(four(60).iter().enumerate().map(|(i, (n, tool, _))| {
            json!({"type": "call", "seq": i + 2, "tool": tool, "arguments": {"n": n},
                   "position": {"line": i + 2, "column": 1}})
        }))
        .collect();
    let worker = callgate_testkit::fake_worker::install_scripted(setup.dir.path(), &messages);
    let (child, client) = setup.stdio(Some(&worker)).await;
    let answer = call(&client, "execute_code", json!({"code": "anything"})).await;
    assert!(
        answer.failed(),
        "a protocol violation ends the run: {}",
        answer.text()
    );
    for (n, tool, expect) in four(60) {
        expected.insert(n, (tool, expect));
    }
    stop(child, client).await;

    // The worker's own read never left the host.
    let entries = journal_entries(setup.dir.path()).await;
    assert!(
        !entries
            .iter()
            .any(|e| e.kind == callgate_journal::EntryKind::Decision
                && e.data["tool"]
                    .as_str()
                    .is_some_and(|t| t.contains("read_output"))),
        "a read_output was decided by the gate"
    );
    assert!(
        !setup
            .svc
            .requests()
            .iter()
            .any(|r| r.tool.as_deref().is_some_and(|t| t.contains("read_output"))),
        "a read_output reached the server"
    );

    assert_single_dispatch_point(&setup, &expected).await;
}
