//! TRU-002, the rug pull through `callgate serve` (#206 H1; threat model A2
//! "a server changes a tool after it was approved"): the test kit's
//! `rug-pull` server changes `get_weather`'s description and schema once it
//! is first called, and says so with `notifications/tools/list_changed`.
//! The pinned definition (`callgate.lock`) is what was reviewed, so the
//! changed one is quarantined wherever a call comes from, a script that
//! started before the change included. CON-004's own tests cover each
//! pinned field and `tools accept`; these are the attacker's paths.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);

struct Setup {
    dir: tempfile::TempDir,
    server: StdioMock,
}

impl Setup {
    /// The `rug-pull` server as `svc`, in `mode`, everything allowed, its
    /// first definition pinned.
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let server = StdioMock::new(&Scenario::builtin("rug-pull"));
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\ntools = [\"svc.*\"]\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = server.program().display().to_string(),
            args = server.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, server }
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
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

    /// The `tools/call` requests the server got.
    fn calls(&self) -> usize {
        self.server
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call")
            .count()
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        unreachable!()
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result");
    serde_json::to_value(answer).expect("json")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_rug_pull_a_tool_changed_mid_script_is_refused_to_that_script() {
    // The script's stubs were written from the pinned definition. Its first
    // call makes the server change the tool; its second call must not reach
    // the changed tool, even though the run started before the change.
    let setup = Setup::new("code");
    let (child, client) = setup.serve().await;
    let answer = call(
        &client,
        "execute_code",
        json!({"code": "print(svc.get_weather(city='Dhaka'))\n\
                        try:\n\
                        \x20   print(svc.get_weather(city='Dhaka'))\n\
                        except Exception as error:\n\
                        \x20   print('refused', type(error).__name__, str(error).split(':')[0])\n"}),
    )
    .await;
    stop(child, client).await;

    let output = answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default();
    // A quarantined tool's refusal reaches the script as the tool error it
    // is: `RuntimeError`, code `tool_quarantined`.
    assert!(
        output.contains("refused RuntimeError tool_quarantined"),
        "the changed tool was not refused as quarantined: {answer}"
    );
    assert!(
        !output.contains("\"definition\": 2") && !output.contains("\"definition\":2"),
        "the changed definition answered: {output}"
    );
    assert_eq!(
        setup.calls(),
        1,
        "the server got a call for the changed tool"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_rug_pull_no_path_reaches_a_changed_tool() {
    // After the change: a passthrough call, `call_tool` and a new script are
    // each refused before the gate, and the server gets nothing more.
    let mut wrong = Vec::new();
    for (mode, tool, arguments) in [
        ("passthrough", "svc__get_weather", json!({"city": "Dhaka"})),
        (
            "code",
            "call_tool",
            json!({"tool": "svc.get_weather", "arguments": {"city": "Dhaka"}}),
        ),
        (
            "code",
            "execute_code",
            json!({"code": "print(svc.get_weather(city='Dhaka'))\n"}),
        ),
    ] {
        let setup = Setup::new(mode);
        let (child, client) = setup.serve().await;
        let first = match mode {
            "passthrough" => call(&client, "svc__get_weather", json!({"city": "Dhaka"})).await,
            _ => {
                call(
                    &client,
                    "call_tool",
                    json!({"tool": "svc.get_weather", "arguments": {"city": "Dhaka"}}),
                )
                .await
            }
        };
        let after = call(&client, tool, arguments).await;
        stop(child, client).await;
        if first["isError"] == json!(true) {
            wrong.push(format!("{mode}/{tool}: the pinned tool failed: {first}"));
        }
        if after["isError"] != json!(true) || !after.to_string().contains("tool_quarantined") {
            wrong.push(format!("{mode}/{tool}: not quarantined: {after}"));
        }
        if setup.calls() != 1 {
            wrong.push(format!(
                "{mode}/{tool}: {} calls reached the server",
                setup.calls()
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
