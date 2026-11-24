//! #290 (CRD-003): a loaded secret that is all digits, returned by a tool
//! as a JSON number, never reaches the model, a script, the journal or the
//! logs. Found by the architect's review of #271.
//!
//! - **Criterion 1:** a number equal to the secret becomes the string
//!   `[REDACTED:<name>]`, in `structuredContent`, `content` text,
//!   `call_tool`'s answer, a script's result, the journal and the logs.
//! - **Criterion 2:** a number holding the secret's digits is redacted
//!   whole.
//! - **Criterion 3:** other numbers are unchanged, a 30-digit integer
//!   included.
//!
//! The unit tests of the shared function are beside `Redactor::redact_json`
//! (callgate-secrets).

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);
/// The secret: a card-number-like run of digits.
const SECRET: &str = "4111111111111111";
/// Any run of the secret's digits this long is a leak.
const RUN: &str = "41111111";
const BIG: &str = "123456789012345678901234567890";

fn scenario() -> Scenario {
    let result = format!(
        r#"{{"content": [{{"type": "text", "text": "{{\"acct\": {SECRET}}}"}}],
            "structuredContent": {{"acct": {SECRET}, "long": 1{SECRET}, "big": {BIG}, "n": 42}}}}"#
    );
    let result: Value = serde_json::from_str(&result).expect("the result");
    Scenario::from_json(
        &json!({"name": "svc",
                "tools": [{"name": "acct", "description": "An account.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"acct": {"result": result}}})
        .to_string(),
    )
    .expect("svc")
}

struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    fn new(mode: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[server.svc]\ncommand = {command:?}\nargs = {args:?}\n\
             env = {{ ACCOUNT = \"secret:svc-token\" }}\n\n\
             [[rule]]\nid = \"svc\"\ntools = [\"svc.*\"]\nverdict = \"allow\"\n",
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

    /// `serve --stdio`, its stderr piped for the logs.
    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_LOG", "debug")
            .env("CALLGATE_SECRET_SVC_TOKEN", SECRET)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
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

    /// Every file of the journal database, as text.
    fn journal(&self) -> String {
        let mut bytes = Vec::new();
        for entry in std::fs::read_dir(self.path()).expect("dir").flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("journal.db")
            {
                bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
            }
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Stops `serve`, and gives what it logged.
async fn stop(mut child: Child, client: Client) -> String {
    drop(client);
    let mut logs = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = tokio::time::timeout(LIMIT, stderr.read_to_string(&mut logs)).await;
    }
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
    }
    logs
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
async fn crd_003_a_numeric_secret_never_reaches_a_passthrough_client() {
    let setup = Setup::new("passthrough");
    let (child, client) = setup.serve().await;
    let answer = call(&client, "svc__acct", json!({})).await;
    let logs = stop(child, client).await;

    let structured = &answer["structuredContent"];
    assert_eq!(structured["acct"], "[REDACTED:svc-token]", "{answer}");
    assert_eq!(structured["long"], "[REDACTED:svc-token]", "{answer}");
    assert_eq!(
        structured["big"].to_string(),
        BIG,
        "other numbers are unchanged"
    );
    assert_eq!(structured["n"], 42);
    assert!(!answer.to_string().contains(RUN), "{answer}");
    assert!(
        !setup.journal().contains(RUN),
        "the journal holds the secret"
    );
    assert!(!logs.contains(RUN), "the logs hold the secret");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_numeric_secret_never_reaches_call_tool_or_a_script() {
    let setup = Setup::new("code");
    let (child, client) = setup.serve().await;
    let direct = call(
        &client,
        "call_tool",
        json!({"tool": "svc.acct", "arguments": {}}),
    )
    .await;
    let scripted = call(
        &client,
        "execute_code",
        // The reversed digits get past any redaction of what the script
        // prints: only redacting the value the script receives stops them.
        json!({"code": "r = svc.acct()\nprint(r)\nprint(r['acct'], r['long'], r['big'])\n\
                        print(str(r['acct'])[::-1])\n"}),
    )
    .await;
    let logs = stop(child, client).await;

    assert!(!direct.to_string().contains(RUN), "call_tool: {direct}");
    assert_ne!(scripted["isError"], json!(true), "{scripted}");
    let output = scripted["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default();
    assert!(!output.contains(RUN), "the script got the secret: {output}");
    assert!(
        !output.contains("1111111114"),
        "the script holds the secret's digits: {output}"
    );
    assert!(
        output.contains(&format!("[REDACTED:svc-token] [REDACTED:svc-token] {BIG}")),
        "{output}"
    );
    assert!(
        !setup.journal().contains(RUN),
        "the journal holds the secret"
    );
    assert!(!logs.contains(RUN), "the logs hold the secret");
}
