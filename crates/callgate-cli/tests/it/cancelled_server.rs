//! CON-003 (#691): a stdio server that ends on a cancellation, end to end
//! through `callgate serve`.
//!
//! At a run's wall time each call still out is abandoned, and its request is
//! cancelled (`notifications/cancelled`), as on a timeout. A server that ends
//! on that is started again by the next request; the calls already sent to it
//! fail with `server_unavailable` (data.md, "Restart"). Found in
//! `ben-002-utility`, where MCP-Universe's `yfinance` server ended a few
//! seconds after such cancellations and the next run's calls failed.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::{Entry, EntryKind};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::journal_entries;

const LIMIT: Duration = Duration::from_secs(60);

/// `svc`: `hang` never answers and `probe` answers `ok`. The process ends,
/// exit status 3, when a call arrives after it was sent a cancellation.
fn svc() -> Scenario {
    let open = json!({"type": "object"});
    let tool = |name: &str| json!({"name": name, "description": format!("The {name} tool."), "inputSchema": open});
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("hang"), tool("probe")],
            "responses": {"hang": "hang", "probe": {"text": "ok"}},
            "crash_after_cancel": 3
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `serve --stdio` in `dir`, its client.
async fn serve(dir: &Path) -> (Child, Client) {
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
    let mut child = command.spawn().expect("start callgate serve");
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

/// `execute_code` with `code`: the whole answer, as JSON.
async fn run(client: &Client, code: &str) -> Value {
    let Value::Object(arguments) = json!({"code": code}) else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")
}

/// How many `notifications/cancelled` the server's record holds.
fn cancellations(svc: &StdioMock) -> usize {
    svc.requests()
        .into_iter()
        .filter(|r| r.method == "notifications/cancelled")
        .count()
}

fn run_id(answer: &Value) -> String {
    answer["structuredContent"]["run_id"]
        .as_str()
        .or_else(|| answer["structuredContent"]["details"]["run_id"].as_str())
        .unwrap_or_else(|| panic!("no run_id: {answer}"))
        .to_owned()
}

/// `run_id`'s result records, by sequence: (status, reason, error code).
async fn results(dir: &Path, run_id: &str) -> Vec<(u64, String, String, String)> {
    let entries: Vec<Entry> = journal_entries(dir)
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == EntryKind::Result)
        .collect();
    let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
    let mut results: Vec<_> = entries
        .iter()
        .map(|e| {
            (
                e.data["sequence"].as_u64().unwrap_or_default(),
                text(&e.data["status"]),
                text(&e.data["reason"]),
                text(&e.data["error_code"]),
            )
        })
        .collect();
    results.sort();
    results
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_003_a_server_that_ends_on_a_cancellation_fails_the_calls_out_and_starts_again() {
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&svc());
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [execute.limits]\nwall_ms = 1500\n\n\
         [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
         [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = svc.args(),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    let (child, client) = serve(dir.path()).await;

    // Run A: two calls still out at the wall time, abandoned, and cancelled.
    let a = run(
        &client,
        "import asyncio\nawait asyncio.gather(svc.hang(), svc.hang())\n",
    )
    .await;
    // Run B: its call reaches a server that has been told of both
    // cancellations, which then ends. Wait, with a bound, until the server's
    // record holds both: a new run starting after the notifications arrive is
    // no promise on a loaded runner.
    let told = tokio::time::timeout(LIMIT, async {
        while cancellations(&svc) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        told.is_ok(),
        "the server was not told of both abandoned calls within {LIMIT:?}"
    );
    let b = run(&client, "print(svc.probe())\n").await;
    // Run C: the next request starts the server again.
    let c = run(&client, "print(svc.probe())\n").await;
    drop(client);
    let mut child = child;
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }

    assert_eq!(a["structuredContent"]["code"], "limit_exceeded", "{a}");
    let abandoned = |n| {
        (
            n,
            "abandoned".to_owned(),
            "run_wall_time".to_owned(),
            String::new(),
        )
    };
    assert_eq!(
        results(dir.path(), &run_id(&a)).await,
        [abandoned(1), abandoned(2)]
    );
    assert_eq!(
        cancellations(&svc),
        2,
        "the server was not told of both abandoned calls"
    );

    assert_eq!(b["isError"], json!(true), "{b}");
    let failed = results(dir.path(), &run_id(&b)).await;
    assert_eq!(
        failed,
        [(
            1,
            "failed".to_owned(),
            String::new(),
            "server_unavailable".to_owned()
        )],
        "{b}"
    );

    assert_ne!(c["isError"], json!(true), "{c}");
    assert_eq!(
        c["structuredContent"]["output"].as_str().map(str::trim),
        Some("ok"),
        "{c}"
    );
    assert_eq!(svc.pids().len(), 2, "the server was started again once");
}
