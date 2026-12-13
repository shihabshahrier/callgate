//! TYP-001 (#349), through `serve`: a tool whose schema makes the stub
//! generator revisit shared definitions past its budget no longer stalls
//! `serve`. Its stub is `Any` with a constant reason, written once; a
//! script that does not call it runs, and `get_tool` shows the schema and
//! that stub. The fan shape is never built above fan 5 (#349).

use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::Command;

const LIMIT: Duration = Duration::from_secs(60);

/// #349's shape at fan 5: 8 definitions, each `{"allOf": [5 × {"$ref":
/// next}]}`, the last an object with one property.
fn fanned() -> Value {
    let mut defs = Map::new();
    for i in 0..8 {
        let members: Vec<Value> = (0..5)
            .map(|_| json!({"$ref": format!("#/$defs/a{}", i + 1)}))
            .collect();
        defs.insert(format!("a{i}"), json!({"allOf": members}));
    }
    defs.insert(
        "a8".to_owned(),
        json!({"type": "object", "properties": {"deep_field": {"type": "string"}}}),
    );
    json!({"type": "object", "properties": {"p": {"$ref": "#/$defs/a0"}}, "$defs": defs})
}

/// Each call's answer as text, and how long it took.
struct Answer {
    text: String,
    took: Duration,
}

/// Starts `serve` in code mode with a server `svc` offering `fanned` and a
/// plain tool `plain`, makes `calls` in order, and says whether `serve`
/// was still running half a second after the last.
async fn serve_and_calls(calls: &[(&str, Value)]) -> (Vec<Answer>, bool) {
    let scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "fanned", "description": "A tool.", "inputSchema": fanned()},
                {"name": "plain", "description": "Another tool.",
                 "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}},
            ],
            "responses": {"fanned": {"text": "fanned-ran"}, "plain": {"text": "plain-ran"}},
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&scenario);
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\n[[rule]]\nid      = \"svc\"\n\
         tools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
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
    let mut answers = Vec::new();
    for (name, arguments) in calls {
        let Value::Object(arguments) = arguments.clone() else {
            panic!("arguments must be an object")
        };
        let started = Instant::now();
        let answer = tokio::time::timeout(
            LIMIT,
            client.call_tool(
                CallToolRequestParams::new((*name).to_owned()).with_arguments(arguments),
            ),
        )
        .await;
        let took = started.elapsed();
        let text = match answer {
            Ok(Ok(result)) => format!(
                "result: {}",
                serde_json::to_string(&result).unwrap_or_default()
            ),
            Ok(Err(error)) => format!("error: {error}"),
            Err(_) => "no answer in 60 s".to_owned(),
        };
        answers.push(Answer { text, took });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    (answers, running)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_serve_runs_a_script_and_shows_get_tool_with_a_tool_over_the_stub_budget() {
    // Criterion 3: with `svc.fanned` listed, `execute_code` runs a script
    // that does not call it, and prints, within 5 s; `get_tool` for it
    // answers with the schema and the `Any` stub. Before the budget, the
    // stub generator made about 390,000 visits on a tokio worker first.
    let (answers, running) = serve_and_calls(&[
        ("execute_code", json!({"code": "print('still here')\n"})),
        ("get_tool", json!({"name": "svc.fanned"})),
        ("get_tool", json!({"name": "svc.plain"})),
    ])
    .await;
    assert!(
        running,
        "serve ended: {}",
        answers
            .iter()
            .map(|a| a.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let script = &answers[0];
    assert!(script.text.contains("still here"), "{}", script.text);
    assert!(
        script.took < Duration::from_secs(5),
        "the script took {:?}",
        script.took
    );
    let shown = &answers[1];
    assert!(
        shown.text.contains("def fanned() -> Any:"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("too large to describe"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("deep_field"),
        "the schema itself is shown: {}",
        shown.text
    );
    assert!(
        shown.took < Duration::from_secs(5),
        "get_tool took {:?}",
        shown.took
    );
    let plain = &answers[2];
    assert!(plain.text.contains("def plain("), "{}", plain.text);
    assert!(
        !plain.text.contains("too large to describe"),
        "{}",
        plain.text
    );
}
