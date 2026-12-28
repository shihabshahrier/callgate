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
    secret: String,
    _svc: StdioMock,
}

impl Setup {
    fn new(mode: &str) -> Setup {
        Setup::with(mode, SECRET, &scenario())
    }

    /// `svc` as `scenario` in `mode`, with `secret` as its credential.
    fn with(mode: &str, secret: &str, scenario: &Scenario) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(scenario);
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
        Setup {
            dir,
            secret: secret.to_owned(),
            _svc: svc,
        }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `serve --stdio`, its stderr piped for the logs.
    async fn serve(&self) -> (Child, Client) {
        self.serve_as(()).await
    }

    /// [`Setup::serve`], for a client with `handler`.
    async fn serve_as<H: rmcp::ClientHandler>(
        &self,
        handler: H,
    ) -> (Child, rmcp::service::RunningService<RoleClient, H>) {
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
            .env("CALLGATE_LOG", "debug")
            .env("CALLGATE_SECRET_SVC_TOKEN", &self.secret)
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
            rmcp::serve_client_with_lifecycle(
                handler,
                transport,
                Revision::V2026_07_28.lifecycle(),
            ),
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

// --- the architect's review of #293 (B1, B2, B4, R1, R2, and a surviving mutation) ----------

/// The forms of [`SECRET`] that would show it: its digits in a run, the
/// mantissa of its scientific notation, and the run split by a point.
fn leaked(text: &str) -> Vec<&'static str> {
    [RUN, "4.111111111111111", "41111111.11111111"]
        .into_iter()
        .filter(|form| text.contains(form))
        .collect()
}

/// `svc` whose one tool, `acct`, answers with `result` (a tool result, its
/// numbers kept as written).
fn answering(result: &str) -> Scenario {
    let result: Value = serde_json::from_str(result).expect("the result");
    Scenario::from_json(
        &json!({"name": "svc",
                "tools": [{"name": "acct", "description": "An account.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"acct": {"result": result}}})
        .to_string(),
    )
    .expect("svc")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_call_tool_redacts_a_number_in_any_notation_whole() {
    // B1: `call_tool` takes the result through the shared, number-aware
    // function, as passthrough and scripts do. Scientific notation, a split
    // run and a run inside a longer number each become the whole redaction
    // string, never `9[REDACTED:…]7`.
    let result = r#"{"content": [{"type": "text", "text": "see structuredContent"}],
        "structuredContent": {"acct": 4.111111111111111e15, "split": 41111111.11111111,
                              "long": 941111111111111117}}"#;
    let setup = Setup::with("code", SECRET, &answering(result));
    let (child, client) = setup.serve().await;
    let direct = call(
        &client,
        "call_tool",
        json!({"tool": "svc.acct", "arguments": {}}),
    )
    .await;
    stop(child, client).await;
    let shown = direct.to_string();
    assert!(leaked(&shown).is_empty(), "{:?}: {shown}", leaked(&shown));
    assert!(
        !shown.contains("9[REDACTED"),
        "redacted as a run, not whole: {shown}"
    );
    assert_eq!(
        shown.matches("[REDACTED:svc-token]").count(),
        3,
        "each number whole: {shown}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_result_holding_a_numeric_secret_is_journaled_as_redacted() {
    // A mutation that survived (the journal's secret check ignoring
    // numbers): a result holding the secret as a number is journaled
    // `redacted: true` with `result_mac`, never `result_hash`, a plain
    // SHA-256 that can be checked against guesses for a short secret. The
    // secret is in the result only as a number: no text holds its digits.
    let result = format!(r#"{{"content": [], "structuredContent": {{"acct": {SECRET}}}}}"#);
    let setup = Setup::with("code", SECRET, &answering(&result));
    let (child, client) = setup.serve().await;
    let _ = call(
        &client,
        "call_tool",
        json!({"tool": "svc.acct", "arguments": {}}),
    )
    .await;
    stop(child, client).await;
    let results: Vec<Value> = crate::support::journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Result)
        .map(|e| e.data)
        .collect();
    assert_eq!(results.len(), 1, "{results:?}");
    let result = &results[0];
    assert_eq!(result["redacted"], json!(true), "{result}");
    assert!(result.get("result_mac").is_some(), "{result}");
    assert!(result.get("result_hash").is_none(), "{result}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_secret_with_leading_zeros_never_reaches_a_client_as_a_number() {
    // B2: the secret `0004111111111`, held by a server as a number, comes
    // as `4111111111`, since JSON writes no leading zeros.
    let result = r#"{"content": [], "structuredContent": {"acct": 4111111111}}"#;
    let setup = Setup::with("passthrough", "0004111111111", &answering(result));
    let (child, client) = setup.serve().await;
    let answer = call(&client, "svc__acct", json!({})).await;
    stop(child, client).await;
    assert_eq!(
        answer["structuredContent"]["acct"], "[REDACTED:svc-token]",
        "{answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_whole_json_text_block_and_a_number_string_are_redacted() {
    // R1: in passthrough, a text block that is exactly one JSON object is
    // parsed and redacted as JSON, so a server that mirrors
    // `structuredContent` into its text shows there what
    // `structuredContent` hides; and a string that is wholly a JSON number
    // literal is checked as a number.
    let result = r#"{"content": [{"type": "text", "text": "{\"acct\": 4.111111111111111e15}"}],
        "structuredContent": {"s": "4.111111111111111e15", "acct": 4.111111111111111e15}}"#;
    let setup = Setup::with("passthrough", SECRET, &answering(result));
    let (child, client) = setup.serve().await;
    let answer = call(&client, "svc__acct", json!({})).await;
    stop(child, client).await;
    let shown = answer.to_string();
    assert!(leaked(&shown).is_empty(), "{:?}: {shown}", leaked(&shown));
    assert_eq!(
        answer["structuredContent"]["s"], "[REDACTED:svc-token]",
        "{answer}"
    );
    let text = answer["content"][0]["text"].as_str().unwrap_or_default();
    assert!(text.contains("[REDACTED:svc-token]"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_a_progress_number_holding_a_secret_is_never_forwarded() {
    // B4: passthrough forwards a server's progress; a notification whose
    // `progress` or `total` holds the secret is dropped, and warned of once
    // for the call.
    use callgate_testkit::{Listener, call_tool_tracked};
    let scenario = Scenario::from_json(
        &json!({"name": "svc",
                "tools": [{"name": "prog", "description": "Works.",
                           "inputSchema": {"type": "object"}}],
                "responses": {"prog": {"notify": {"notices": [
                    {"progress": {"progress": 4111111111111111u64, "total": 4111111111111111u64,
                                  "message": "step"}},
                    {"progress": {"progress": 1, "total": 2, "message": "half"}},
                    {"wait": 200}
                ], "then": {"text": "done"}}}}})
        .to_string(),
    )
    .expect("svc");
    let setup = Setup::with("passthrough", SECRET, &scenario);
    let listener = Listener::default();
    let (mut child, client) = setup.serve_as(listener.clone()).await;
    let request = CallToolRequestParams::new("svc__prog".to_owned());
    let (_token, result) = tokio::time::timeout(LIMIT, call_tool_tracked(&client, request))
        .await
        .expect("in time")
        .expect("a result");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let heard = serde_json::to_string(&listener.progress()).expect("json");
    drop(client);
    let mut logs = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = tokio::time::timeout(LIMIT, stderr.read_to_string(&mut logs)).await;
    }
    let _ = child.wait().await;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert!(
        leaked(&heard).is_empty(),
        "progress carries the secret: {heard}"
    );
    assert!(
        heard.contains("half"),
        "the other progress was dropped too: {heard}"
    );
    let warned = logs
        .lines()
        .filter(|l| l.contains("WARN") && l.contains("progress"))
        .count();
    assert_eq!(warned, 1, "{logs}");
    assert!(leaked(&logs).is_empty(), "{logs}");
}

#[test]
fn crd_003_doctor_warns_of_a_short_numeric_secret() {
    // R2: an all-digit secret shorter than 8 digits redacts every number
    // that holds it, which can turn typed protocol numbers into strings, so
    // `doctor` warns, naming the secret and never its value. A longer one
    // gets no such warning.
    for (value, warned) in [("123456", true), ("4111111111111111", false)] {
        let setup = Setup::with("code", value, &scenario());
        let run = crate::support::callgate_with_env(
            setup.path(),
            setup.path(),
            &[
                ("CALLGATE_SECRET_SVC_TOKEN", value),
                (
                    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                    "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                ),
            ],
            &["doctor", "--json", "--timeout", "10s"],
        );
        let document: Value = serde_json::from_str(&run.stdout)
            .unwrap_or_else(|e| panic!("doctor --json ({e}): {}\n{}", run.stdout, run.stderr));
        let short = document["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .filter(|c| c["status"] == "warn" && c.to_string().contains("svc-token"))
            .filter(|c| {
                let text = c.to_string().to_lowercase();
                text.contains("digit") || text.contains("numeric") || text.contains("number")
            })
            .count();
        assert_eq!(short > 0, warned, "{value}: {document}");
        assert!(
            !run.stdout.contains(value) || !warned,
            "the value was printed: {}",
            run.stdout
        );
    }
}
