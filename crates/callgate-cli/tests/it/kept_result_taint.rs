//! DAT-002 (#231) with GAT-004 (#208): a result cut past `[limits]
//! result_kb` is kept under a handle, and a script that reads it with
//! `callgate.read_output` takes on its run's taint, as for a script's kept
//! output (GAT-004 criterion 7). A `call_tool` result in code mode and a
//! direct tool's result in hybrid mode are each a one-call run, whose taint
//! at its end is that call's source labels.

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

/// `svc.big` answers 200,000 bytes and is untrusted; `svc.probe` carries no
/// label, so its decision shows the reading run's taint.
fn svc() -> Scenario {
    let tool = |name: &str| {
        json!({"name": name, "description": format!("The {name} tool."),
               "inputSchema": {"type": "object"}})
    };
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [tool("big"), tool("probe")],
            "responses": {"big": {"huge": 200_000}, "probe": {"text": "probe"}}
        })
        .to_string(),
    )
    .expect("the svc scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&svc());
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n{direct}\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[label]]\ntools = [\"svc.big\"]\nadd = [\"untrusted\"]\n\n\
             [[label]]\ntools = [\"svc.probe\"]\nadd = []\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            // Hybrid offers `svc.big` by its direct name, `svc__big`.
            direct = if mode == "hybrid" {
                "direct = [\"svc.big\"]\n"
            } else {
                ""
            },
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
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
        (child, client)
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

/// The handle of a cut result's `_meta["io.callgate/truncated"]`.
fn handle(result: &Value) -> String {
    result["_meta"]["io.callgate/truncated"]["handle"]
        .as_str()
        .unwrap_or_else(|| panic!("the result was not kept: {result}"))
        .to_owned()
}

async fn entries(dir: &Path, run_id: &str, kind: EntryKind) -> Vec<Entry> {
    journal_entries(dir)
        .await
        .into_iter()
        .filter(|e| e.run_id == run_id && e.kind == kind)
        .collect()
}

/// A script that reads a page of `handle`, then calls `svc.probe`: the
/// `labels_added` of its `read_output` record, and the run taint its
/// probe was decided with.
async fn read_then_probe(setup: &Setup, client: &Client, handle: &str) -> (Value, Value) {
    let answer = call(
        client,
        "execute_code",
        json!({"code": format!("callgate.read_output({handle:?}, offset=0, limit=10)\nsvc.probe()\n")}),
    )
    .await;
    assert_ne!(
        answer["isError"],
        json!(true),
        "the script failed: {answer}"
    );
    let run_id = answer["structuredContent"]["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();
    let reads = entries(setup.path(), &run_id, EntryKind::ReadOutput).await;
    assert_eq!(reads.len(), 1, "{reads:#?}");
    let decisions: Vec<Value> = entries(setup.path(), &run_id, EntryKind::Decision)
        .await
        .into_iter()
        .filter(|e| e.data["tool"] == json!("svc.probe"))
        .map(|e| e.data["run_taint"].clone())
        .collect();
    assert_eq!(decisions.len(), 1, "{decisions:#?}");
    (reads[0].data["labels_added"].clone(), decisions[0].clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_kept_call_tool_result_carries_its_taint_to_the_reader() {
    let setup = Setup::new("code");
    let (child, client) = setup.serve().await;
    let result = call(
        &client,
        "call_tool",
        json!({"tool": "svc.big", "arguments": {}}),
    )
    .await;
    let handle = handle(&result);
    let (added, taint) = read_then_probe(&setup, &client, &handle).await;
    stop(child, client).await;
    assert_eq!(added, json!(["untrusted"]));
    assert_eq!(taint, json!(["untrusted"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dat_002_a_kept_direct_result_in_hybrid_carries_its_taint_to_the_reader() {
    let setup = Setup::new("hybrid");
    let (child, client) = setup.serve().await;
    let result = call(&client, "svc__big", json!({})).await;
    let handle = handle(&result);
    let (added, taint) = read_then_probe(&setup, &client, &handle).await;
    stop(child, client).await;
    assert_eq!(added, json!(["untrusted"]));
    assert_eq!(taint, json!(["untrusted"]));
}
