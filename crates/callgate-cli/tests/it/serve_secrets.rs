//! A server's credential through `callgate serve`: the `secret:` reference in
//! its `env` is resolved from the configured store when serve starts the
//! server (CON-001, #16), and a server that echoes that credential has it
//! replaced with `[REDACTED:<secret name>]` in what the model gets and in the
//! journal (CRD-003). The `echo-secret` scenario's `whoami` answers
//! `account: <ECHO_SECRET>`; an added tool, `login`, fails with a JSON-RPC
//! error whose message holds the same value.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{ResponseSpec, START_METHOD, Scenario, StdioMock, env_digest};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(30);
const TOKEN: &str = "tok-CANARY-serve-0123";
/// The journal MAC key (data.md, "Redaction"): base64 of 32 bytes.
const MAC_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// A passthrough config whose server `echo` gets `ECHO_SECRET` from the
/// `env` secret store, with `echo.whoami` and `echo.login` allowed.
struct Setup {
    dir: tempfile::TempDir,
    echo: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let mut scenario = Scenario::builtin("echo-secret");
        scenario.tools.push(serde_json::json!({
            "name": "login",
            "description": "Log in with the server's own credential.",
            "inputSchema": {"type": "object", "properties": {}, "required": []}
        }));
        scenario.responses.insert(
            "login".into(),
            ResponseSpec::ProtocolError {
                code: -32603,
                message: format!("authentication failed for token {TOKEN}"),
            },
        );
        let echo = StdioMock::new(&scenario);
        let args: Vec<String> = echo.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "passthrough"

[journal]
store = {journal:?}

[secrets]
backend = "env"

[server.echo]
command = {command:?}
args    = [{args}]
env     = {{ ECHO_SECRET = "secret:echo-token" }}

[[rule]]
id      = "whoami"
tools   = ["echo.whoami", "echo.login"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = echo.program().display().to_string(),
            args = args.join(", "),
        );
        std::fs::write(dir.path().join("callgate.toml"), config).expect("write config");
        Setup { dir, echo }
    }

    /// `callgate serve --stdio` with the secrets in its environment, and an
    /// rmcp client on its pipes. Its stderr is captured.
    async fn serve(&self) -> (Child, Client) {
        self.serve_with(TOKEN).await
    }

    /// [`Setup::serve`] with `token` as the server's secret.
    async fn serve_with(&self, token: &str) -> (Child, Client) {
        let dir = self.dir.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_ECHO_TOKEN", token)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)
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
}

async fn whoami(client: &Client) -> CallToolResult {
    call(client, "echo__whoami").await
}

async fn call(client: &Client, tool: &'static str) -> CallToolResult {
    tokio::time::timeout(LIMIT, client.call_tool(CallToolRequestParams::new(tool)))
        .await
        .expect("an answer in time")
        .expect("a tool result, not a protocol error")
}

/// Stops `child` and returns what it wrote on stderr.
async fn stop(mut child: Child, client: Client) -> String {
    drop(client);
    let mut stderr = child.stderr.take().expect("stderr");
    let _ = child.start_kill();
    let mut text = String::new();
    let _ = tokio::time::timeout(LIMIT, stderr.read_to_string(&mut text)).await;
    let _ = child.wait().await;
    text
}

/// Every file of the journal database (the database and its `-wal` and
/// `-shm` files), as bytes.
fn journal_bytes(dir: &Path) -> Vec<u8> {
    let mut bytes = Vec::new();
    for entry in std::fs::read_dir(dir).expect("dir").flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("journal.db")
        {
            bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
        }
    }
    bytes
}

fn contains(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_serve_starts_a_server_with_its_secret_resolved() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;

    let result = whoami(&client).await;
    let stderr = stop(child, client).await;

    assert_ne!(result.is_error, Some(true), "{result:?}\n{stderr}");
    let start = setup
        .echo
        .requests()
        .into_iter()
        .find(|r| r.method == START_METHOD)
        .expect("the server was started");
    assert_eq!(
        start.params.expect("params")["env"]["ECHO_SECRET"],
        env_digest(TOKEN),
        "the server did not get the resolved secret"
    );
    assert!(
        !stderr.contains("CANARY"),
        "callgate printed the secret:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_serve_redacts_a_servers_credential_from_results_and_the_journal() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;

    let result = whoami(&client).await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert!(
        !model_sees.contains("CANARY"),
        "the model got the credential: {model_sees}"
    );
    assert!(
        model_sees.contains("[REDACTED:echo-token]"),
        "the credential was not replaced by its marker: {model_sees}"
    );
    assert!(
        !contains(&journal_bytes(setup.dir.path()), "CANARY"),
        "the journal holds the credential"
    );
    assert!(
        !stderr.contains("CANARY"),
        "callgate printed the secret:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_serve_redacts_a_credential_in_a_servers_error_message() {
    let setup = Setup::new();
    let (child, client) = setup.serve().await;

    let result = call(&client, "echo__login").await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert_eq!(result.is_error, Some(true), "{model_sees}");
    assert!(
        !model_sees.contains("CANARY"),
        "the model got the credential in the error: {model_sees}"
    );
    assert!(
        !contains(&journal_bytes(setup.dir.path()), "CANARY"),
        "the journal holds the credential"
    );
    assert!(
        !stderr.contains("CANARY"),
        "callgate logged the credential:\n{stderr}"
    );
}

/// Every journal entry `serve` wrote, through the journal API (the run ids
/// from one query, as in the EXP-003 tests).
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_a_secret_equal_to_a_result_key_never_empties_the_answer() {
    // A secret equal to a key of the result's own JSON (`content`). Either
    // only values are redacted and the model gets the redacted text, or the
    // result no longer holds together and the model gets `internal_error`;
    // never the unredacted answer, and never an empty success that silently
    // dropped the content. The journal stores the redacted value with
    // `result_mac` either way (data.md, "Redaction").
    let setup = Setup::new();
    let (child, client) = setup.serve_with("content").await;

    let result = whoami(&client).await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert!(
        !model_sees.contains("account: content"),
        "the unredacted answer reached the model: {model_sees}"
    );
    let error = result.is_error == Some(true) && model_sees.contains("internal_error");
    let redacted_text = model_sees.contains("account: [REDACTED:echo-token]");
    assert!(
        error || redacted_text,
        "neither the redacted answer nor an error: {model_sees}"
    );
    let entries = journal_entries(setup.dir.path()).await;
    let results: Vec<&serde_json::Value> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Result)
        .map(|e| &e.data)
        .collect();
    assert_eq!(results.len(), 1, "{entries:#?}");
    assert_eq!(results[0]["redacted"], true, "{}", results[0]);
    assert!(results[0].get("result_mac").is_some(), "{}", results[0]);
    assert!(results[0].get("result_hash").is_none(), "{}", results[0]);
    assert!(
        !results[0].to_string().contains("account: content"),
        "the journal holds the unredacted answer: {}",
        results[0]
    );
    assert!(
        !stderr.contains("account: content"),
        "callgate logged the unredacted answer:\n{stderr}"
    );
}
