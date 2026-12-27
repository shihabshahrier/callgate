//! CON-001 (#269): callgate connects to downstream servers of every
//! 2025-era revision, not only 2025-11-25. A server that answers
//! `initialize` with 2025-03-26, 2025-06-18 or 2025-11-25 is used over stdio
//! and over Streamable HTTP (session-based): its tools are listed, and calls
//! succeed in passthrough, `call_tool` and scripts. Feature differences are
//! handled conservatively, per revision: before 2025-06-18 there is no
//! `structuredContent` and no `outputSchema`, so a result is read from its
//! `content` only and a stub types the result as unknown, even when the
//! server sends those fields anyway. callgate offers downstream servers no
//! client capability (no elicitation, sampling or roots). Any other
//! revision, earlier or unknown, is still refused (`protocol_version.rs`).
//!
//! The server `svc` is a test kit mock of one revision, a stdio process or
//! an in-process HTTP server. It offers `echo` (answers `pong`) and `report`
//! (an `outputSchema` of `{n: integer}`, and a result whose content says
//! `seven` while its `structuredContent` is `{"n": 7}`).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, HttpServer, MockServer, Response, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, ProtocolVersion};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

/// Every revision callgate's client must accept, oldest first.
const ACCEPTED: [&str; 4] = ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"];

fn tools() -> Value {
    json!([
        {"name": "echo", "description": "Answers pong.",
         "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
        {"name": "report", "description": "Reports a number.",
         "inputSchema": {"type": "object", "properties": {}},
         "outputSchema": {"type": "object", "properties": {"n": {"type": "integer"}},
                          "required": ["n"]}}
    ])
}

/// `report`'s result: content and structured content that disagree, so a
/// test can tell which one callgate read.
fn report() -> Value {
    json!({"content": [{"type": "text", "text": "seven"}], "structuredContent": {"n": 7}})
}

fn revision(version: &str) -> ProtocolVersion {
    serde_json::from_value(json!(version)).expect("a protocol version")
}

/// Where the server runs.
#[derive(Debug, Clone, Copy)]
enum Transport {
    Stdio,
    Http,
}

/// A mock `svc` of one revision, as a process or an HTTP server.
enum Svc {
    Stdio(StdioMock),
    Http(MockServer, HttpServer),
}

impl Svc {
    async fn start(version: &str, transport: Transport) -> Svc {
        match transport {
            Transport::Stdio => {
                let scenario = Scenario::from_json(
                    &json!({
                        "name": "svc",
                        "revision": version,
                        "tools": tools(),
                        "responses": {"echo": {"text": "pong"}, "report": {"result": report()}}
                    })
                    .to_string(),
                )
                .expect("a valid scenario");
                Svc::Stdio(StdioMock::new(&scenario))
            }
            Transport::Http => {
                let server = MockServer::builder("svc")
                    .tools_from_json(tools())
                    .expect("tools")
                    .respond("echo", Response::text("pong"))
                    .respond(
                        "report",
                        Response::Result(serde_json::from_value(report()).expect("a result")),
                    )
                    .revision(revision(version))
                    .build();
                let http = server.serve_http().await.expect("serve");
                Svc::Http(server, http)
            }
        }
    }

    /// The `[server.svc]` table.
    fn table(&self) -> String {
        match self {
            Svc::Stdio(mock) => {
                let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
                format!(
                    "[server.svc]\ncommand = {:?}\nargs = [{}]\ntimeout = \"10s\"\n",
                    mock.program().display().to_string(),
                    args.join(", ")
                )
            }
            Svc::Http(_, http) => {
                format!("[server.svc]\nurl = {:?}\ntimeout = \"10s\"\n", http.url())
            }
        }
    }

    /// The `params` of each `initialize` the server received.
    fn initializes(&self) -> Vec<Value> {
        let requests = match self {
            Svc::Stdio(mock) => mock.requests(),
            Svc::Http(server, _) => server.recorder().requests(),
        };
        requests
            .into_iter()
            .filter(|r| r.method == "initialize")
            .map(|r| r.params.unwrap_or(Value::Null))
            .collect()
    }

    async fn stop(self) {
        if let Svc::Http(_, http) = self {
            http.shutdown().await;
        }
    }
}

/// `callgate.toml` in `dir`, in `mode`, with `svc` and every tool allowed,
/// and the lock that pins `svc`'s tools as callgate reads them (CON-004).
fn config(dir: &Path, mode: &str, svc: &Svc) {
    let path = dir.join("callgate.toml");
    let text = format!(
        "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n{}\n\
         [[rule]]\nid = \"svc\"\ntools = [\"svc.*\"]\nverdict = \"allow\"\n",
        format!("sqlite:{}", dir.join("journal.db").display()),
        svc.table()
    );
    match svc {
        Svc::Http(server, _) => {
            callgate_testkit::home::write_config_with(&path, &text, &[("svc", server)]);
        }
        Svc::Stdio(_) => callgate_testkit::home::write_config(&path, &text),
    }
}

/// `callgate serve --stdio` in `dir`, and a client of it.
async fn serve(dir: &Path) -> (Child, Client) {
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

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Answer {
    let Value::Object(arguments) = arguments else {
        panic!("arguments are an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in {LIMIT:?}"));
    match answer {
        Ok(result) => Answer::Result(result),
        Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
        Err(error) => panic!("callgate serve failed on {tool}: {error}"),
    }
}

/// The answer's text blocks, run together.
fn text(answer: &Answer) -> String {
    match answer {
        Answer::Result(result) => result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.text(),
    }
}

// --- criteria 1 and 4: every 2025-era revision, both transports, both modes ---------------

#[rstest]
#[case::r2025_03_26_stdio("2025-03-26", Transport::Stdio)]
#[case::r2025_03_26_http("2025-03-26", Transport::Http)]
#[case::r2025_06_18_stdio("2025-06-18", Transport::Stdio)]
#[case::r2025_06_18_http("2025-06-18", Transport::Http)]
#[case::r2025_11_25_stdio("2025-11-25", Transport::Stdio)]
#[case::r2025_11_25_http("2025-11-25", Transport::Http)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_server_of_each_2025_revision_works_in_both_modes(
    #[case] version: &str,
    #[case] transport: Transport,
) {
    let svc = Svc::start(version, transport).await;
    let dir = tempfile::tempdir().expect("dir");

    // Passthrough: the tool is listed and a call reaches it.
    config(dir.path(), "passthrough", &svc);
    let (child, client) = serve(dir.path()).await;
    let listed = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list");
    let names: Vec<&str> = listed.iter().map(|t| t.name.as_ref()).collect();
    assert!(
        names.contains(&"svc__echo"),
        "{version} over {transport:?}: svc__echo is not listed: {names:?}"
    );
    let answer = call(&client, "svc__echo", json!({"text": "x"})).await;
    assert!(
        !answer.failed() && text(&answer) == "pong",
        "{version} over {transport:?}, passthrough: {}",
        answer.text()
    );
    stop(child, client).await;

    // Code mode: `call_tool` and a script both reach it.
    config(dir.path(), "code", &svc);
    let (child, client) = serve(dir.path()).await;
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.echo", "arguments": {"text": "x"}}),
    )
    .await;
    assert!(
        !answer.failed() && text(&answer) == "pong",
        "{version} over {transport:?}, call_tool: {}",
        answer.text()
    );
    let answer = call(
        &client,
        "execute_code",
        json!({"code": "print(svc.echo(text='x'))\n"}),
    )
    .await;
    let output = answer
        .value()
        .and_then(|v| v["output"].as_str().map(str::to_owned));
    assert!(
        !answer.failed() && output.as_deref() == Some("pong\n"),
        "{version} over {transport:?}, a script: {}",
        answer.text()
    );
    stop(child, client).await;

    // Every connection was a session that the server answered with its own
    // revision.
    assert!(
        !svc.initializes().is_empty(),
        "{version} over {transport:?}: no initialize reached the server"
    );
    svc.stop().await;
}

// --- criterion 2: nothing a later revision adds is assumed -----------------------------------

#[rstest]
#[case::r2025_03_26("2025-03-26", "seven", "-> str")]
#[case::r2025_06_18("2025-06-18", "{\"n\":7}", "-> ReportResult")]
#[case::r2025_11_25("2025-11-25", "{\"n\":7}", "-> ReportResult")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_before_2025_06_18_a_result_is_read_from_its_content_only(
    #[case] version: &str,
    #[case] result: &str,
    #[case] returns: &str,
) {
    // `structuredContent` and `outputSchema` arrived in 2025-06-18. A
    // 2025-03-26 server that sends them anyway is read as its revision
    // allows: the result from `content`, and the stub's result typed only
    // by what the tool returned (TYP-004: one text result, `str`), never by
    // the `outputSchema` the revision does not have.
    let svc = Svc::start(version, Transport::Stdio).await;
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "code", &svc);
    let (child, client) = serve(dir.path()).await;

    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.report", "arguments": {}}),
    )
    .await;
    assert!(!answer.failed(), "{version}: {}", answer.text());
    assert_eq!(text(&answer), result, "{version}: the normalized result");

    let stub = call(&client, "get_tool", json!({"name": "svc.report"})).await;
    let stub = text(&stub);
    assert!(
        stub.contains(returns),
        "{version}: the stub does not return {returns}:\n{stub}"
    );
    if version == "2025-03-26" {
        assert!(
            !stub.contains("ReportResult"),
            "{version}: the stub types the result from an outputSchema the revision does not have:\n{stub}"
        );
    }
    stop(child, client).await;
    svc.stop().await;
}

#[rstest]
#[case::r2025_03_26("2025-03-26")]
#[case::r2025_06_18("2025-06-18")]
#[case::r2025_11_25("2025-11-25")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_callgate_offers_a_2025_server_no_client_capability(#[case] version: &str) {
    // No elicitation (which 2025-03-26 does not have), sampling or roots:
    // callgate's `initialize` declares no client capability at all.
    let svc = Svc::start(version, Transport::Stdio).await;
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "passthrough", &svc);
    let (child, client) = serve(dir.path()).await;
    let _ = call(&client, "svc__echo", json!({"text": "x"})).await;
    stop(child, client).await;
    let initializes = svc.initializes();
    assert!(!initializes.is_empty(), "{version}: no initialize");
    for params in initializes {
        let capabilities = &params["capabilities"];
        for capability in ["elicitation", "sampling", "roots"] {
            assert!(
                capabilities.get(capability).is_none(),
                "{version}: callgate offered {capability}: {params}"
            );
        }
    }
    svc.stop().await;
}

// --- criterion 5: the docs name the four revisions --------------------------------------------

fn doc(path: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(path),
    )
    .unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn con_001_the_docs_name_every_downstream_revision() {
    let interface = doc("docs/architecture/interface.md");
    let row = interface
        .lines()
        .find(|line| line.starts_with("| Downstream"))
        .expect("interface.md's downstream row");
    let requirements = doc("docs/product/requirements.md");
    let con_001 = requirements
        .lines()
        .find(|line| line.starts_with("| CON-001 |"))
        .expect("requirements.md's CON-001 row");
    for (what, line) in [("interface.md", row), ("requirements.md", con_001)] {
        for version in ACCEPTED {
            assert!(
                line.contains(version),
                "{what} does not name {version}: {line}"
            );
        }
    }
}

// --- criterion 6: the fuzz target's seeds cover each revision ------------------------------

#[test]
fn con_001_the_server_message_fuzz_target_has_a_seed_for_each_revision() {
    // TRU-003's `server_messages` target reads every message a server sends,
    // the `initialize` result included. Its seeds hold an `initialize`
    // result for each revision callgate accepts.
    let seeds = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/server_messages");
    let entries = std::fs::read_dir(&seeds).unwrap_or_else(|e| {
        panic!(
            "{}: {e} (the target lands with TRU-003, #253)",
            seeds.display()
        )
    });
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        let Ok(message) = serde_json::from_slice::<Value>(&bytes) else {
            continue;
        };
        if let Some(version) = message["result"]["protocolVersion"].as_str() {
            found.push(version.to_owned());
        }
    }
    for version in ACCEPTED {
        assert!(
            found.iter().any(|f| f == version),
            "no initialize result seed for {version} in {}: {found:?}",
            seeds.display()
        );
    }
}
