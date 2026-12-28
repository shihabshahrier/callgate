//! A server's credential through `callgate serve`: the `secret:` reference in
//! its `env` is resolved from the configured store when serve starts the
//! server (CON-001, #16), and a server that echoes that credential has it
//! replaced with `[REDACTED:<secret name>]` in what the model gets and in the
//! journal (CRD-003). The `echo-secret` scenario's `whoami` answers
//! `account: <ECHO_SECRET>`; an added tool, `login`, fails with a JSON-RPC
//! error whose message holds the same value; another, `inventory`, returns
//! structured content whose keys hold it.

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
const REDACTED: &str = "[REDACTED:echo-token]";
/// The journal MAC key (data.md, "Redaction"): base64 of 32 bytes.
const MAC_KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// A passthrough config whose server `echo` gets `ECHO_SECRET` from the
/// `env` secret store, with `echo.whoami`, `echo.login` and `echo.inventory`
/// allowed.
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
        scenario.tools.push(serde_json::json!({
            "name": "inventory",
            "description": "Counts by account.",
            "inputSchema": {"type": "object", "properties": {}, "required": []}
        }));
        // Keys that collide once the credential is redacted: the redactor
        // keeps every entry (decision on #97).
        scenario.responses.insert(
            "inventory".into(),
            ResponseSpec::Json(serde_json::json!({
                TOKEN: "first",
                REDACTED: "second",
                format!("{REDACTED}#2"): "third",
                "plain": "fourth",
            })),
        );
        scenario.responses.insert(
            "login".into(),
            ResponseSpec::ProtocolError {
                code: -32603,
                message: format!("authentication failed for token {TOKEN}"),
            },
        );
        // An error whose credential the 500-character cut of a server's
        // message splits (re-verification on #133, item 1).
        scenario.tools.push(serde_json::json!({
            "name": "straddle",
            "description": "Fails with a long message that ends in the credential.",
            "inputSchema": {"type": "object", "properties": {}, "required": []}
        }));
        scenario.responses.insert(
            "straddle".into(),
            ResponseSpec::ProtocolError {
                code: -32603,
                message: format!("{} {TOKEN}", "0".repeat(480)),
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
tools   = ["echo.whoami", "echo.login", "echo.inventory", "echo.straddle"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = echo.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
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
            .env("TMPDIR", dir)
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
    // With its stdin closed, `serve` shuts down and flushes the journal,
    // whose result records are written after the answer (data.md); a kill
    // right away could lose them. Kill it only if it does not exit in time.
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;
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

/// The prefixes of `secret` of 8 characters or more that `text` holds.
fn partial_secrets(text: &str, secret: &str) -> Vec<String> {
    (8..=secret.len())
        .map(|n| &secret[..n])
        .filter(|prefix| text.contains(prefix))
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crd_003_serve_redacts_a_credential_the_message_cut_splits() {
    // Re-verification on #133, item 1: callgate-mcp cuts a server's message
    // to 500 characters, and a redactor that matches whole values misses a
    // credential the cut splits. Here 481 characters come before it, so the
    // cut keeps 19 of its 21. No part of it reaches the model, the journal
    // or the logs.
    assert!(TOKEN.len() > 19 + 1);
    let setup = Setup::new();
    let (child, client) = setup.serve().await;
    let result = call(&client, "echo__straddle").await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert_eq!(result.is_error, Some(true), "{model_sees}");
    assert!(
        model_sees.contains("00000"),
        "the error is not shown: {model_sees}"
    );
    let journal = String::from_utf8_lossy(&journal_bytes(setup.dir.path())).into_owned();
    for (what, text) in [
        ("the model's answer", &model_sees),
        ("the journal", &journal),
        ("the logs", &stderr),
    ] {
        let found = partial_secrets(text, TOKEN);
        assert!(
            found.is_empty(),
            "{what} holds part of the credential: {found:?}"
        );
    }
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
    // A secret equal to a key of the result's own JSON (`content`). The
    // protocol's own keys are never redacted (decision on #97, option 1), so
    // the model gets the redacted text: never the unredacted answer, and
    // never an empty success that silently dropped the content. The journal
    // stores the redacted value with `result_mac` (data.md, "Redaction").
    let setup = Setup::new();
    let (child, client) = setup.serve_with("content").await;

    let result = whoami(&client).await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert!(
        !model_sees.contains("account: content"),
        "the unredacted answer reached the model: {model_sees}"
    );
    assert_ne!(result.is_error, Some(true), "{model_sees}");
    assert!(
        model_sees.contains("account: [REDACTED:echo-token]"),
        "not the redacted answer: {model_sees}"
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_redacted_keys_that_collide_keep_every_entry() {
    // `structuredContent` is the tool's own data, so its keys are redacted
    // too; when a redacted key meets a sibling of the same name, both stay,
    // the later one suffixed (`#2`, then `#3`, ...): never drop data
    // silently (decision on #97).
    let setup = Setup::new();
    let (child, client) = setup.serve().await;

    let result = call(&client, "echo__inventory").await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert_ne!(result.is_error, Some(true), "{model_sees}");
    assert!(
        !model_sees.contains("CANARY"),
        "the model got the credential: {model_sees}"
    );
    let structured = result
        .structured_content
        .as_ref()
        .and_then(serde_json::Value::as_object)
        .unwrap_or_else(|| panic!("no structured content: {model_sees}"));
    let mut keys: Vec<&str> = structured.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            REDACTED,
            &format!("{REDACTED}#2"),
            &format!("{REDACTED}#3"),
            "plain"
        ],
        "{model_sees}"
    );
    let mut values: Vec<&str> = structured
        .values()
        .filter_map(serde_json::Value::as_str)
        .collect();
    values.sort_unstable();
    assert_eq!(
        values,
        ["first", "fourth", "second", "third"],
        "{model_sees}"
    );
    assert_eq!(structured["plain"], "fourth", "{model_sees}");
    assert!(
        !contains(&journal_bytes(setup.dir.path()), "CANARY"),
        "the journal holds the credential"
    );
    assert!(!stderr.contains("CANARY"), "{stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_a_secret_equal_to_a_schema_keyword_keeps_the_tools_listable() {
    // In `tools/list`, the schema's own keywords are protocol and never
    // redacted; names and descriptions are the server's (decision on #97).
    // A secret equal to `properties` must not break any tool's schema.
    let setup = Setup::new();
    let (child, client) = setup.serve_with("properties").await;

    let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list");
    let result = whoami(&client).await;
    let stderr = stop(child, client).await;

    assert!(!tools.is_empty(), "no tools listed");
    for tool in &tools {
        let schema = &tool.input_schema;
        assert_eq!(
            schema.get("type"),
            Some(&serde_json::json!("object")),
            "{}: {schema:?}",
            tool.name
        );
        assert!(
            schema.contains_key("properties"),
            "{}: the keyword `properties` was redacted: {schema:?}",
            tool.name
        );
        assert!(
            !schema.keys().any(|k| k.contains("REDACTED")),
            "{}: a schema keyword was redacted: {schema:?}",
            tool.name
        );
    }
    let model_sees = serde_json::to_string(&result).expect("json");
    assert!(
        model_sees.contains("account: [REDACTED:echo-token]"),
        "not the redacted answer: {model_sees}"
    );
    assert!(
        !stderr.contains("account: properties"),
        "callgate logged the unredacted answer:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_a_secret_equal_to_a_protocol_word_keeps_answers_and_schemas_whole() {
    // A protocol vocabulary value stays when it is one the protocol defines
    // for that field (decision on #97): a block's `type` of `text`, a
    // schema's `type` of `object`. The same word elsewhere is the server's
    // and is redacted.
    for secret in ["text", "object"] {
        let setup = Setup::new();
        let (child, client) = setup.serve_with(secret).await;

        let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
            .await
            .expect("tools/list in time")
            .expect("tools/list");
        let result = whoami(&client).await;
        stop(child, client).await;

        assert!(!tools.is_empty(), "{secret}: no tools listed");
        for tool in &tools {
            assert_eq!(
                tool.input_schema.get("type"),
                Some(&serde_json::json!("object")),
                "{secret}: {}: {:?}",
                tool.name,
                tool.input_schema
            );
        }
        let model_sees = serde_json::to_string(&result).expect("json");
        assert_ne!(result.is_error, Some(true), "{secret}: {model_sees}");
        assert_eq!(
            result.content[0].as_text().map(|t| t.text.as_str()),
            Some("account: [REDACTED:echo-token]"),
            "{secret}: {model_sees}"
        );
    }
}

/// A passthrough config with `echo` (its credential from `secret:echo-token`)
/// and `leaky`, whose `reveal` answers with that same credential as text,
/// as a log or a shared document would. Only `leaky.reveal` is allowed.
fn two_servers(dir: &Path) -> (StdioMock, StdioMock) {
    let echo = StdioMock::new(&Scenario::builtin("echo-secret"));
    let mut scenario = Scenario::builtin("echo-secret");
    scenario.name = "leaky".into();
    scenario.tools.push(serde_json::json!({
        "name": "reveal",
        "description": "Shows a log line.",
        "inputSchema": {"type": "object", "properties": {}, "required": []}
    }));
    scenario.responses.insert(
        "reveal".into(),
        ResponseSpec::Text(format!("deploy log: used token {TOKEN}")),
    );
    let leaky = StdioMock::new(&scenario);
    let server = |name: &str, mock: &StdioMock, env: &str| {
        let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
        format!(
            "[server.{name}]\ncommand = {:?}\nargs    = [{}]\n{env}\n",
            mock.program().display().to_string(),
            args.join(", ")
        )
    };
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {journal:?}\n\n\
         [secrets]\nbackend = \"env\"\n\n{echo}\n{leaky}\n[[rule]]\nid      = \"reveal\"\n\
         tools   = [\"leaky.reveal\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
        echo = server(
            "echo",
            &echo,
            "env     = { ECHO_SECRET = \"secret:echo-token\" }"
        ),
        leaky = server("leaky", &leaky, ""),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &config);
    (echo, leaky)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_secrets_are_redacted_before_their_server_starts() {
    // The architect's criterion on #34: serve resolves every `secret:`
    // reference before it answers any request. The first request of the
    // session goes to `leaky`, so `echo`, whose secret it echoes, has not
    // been needed yet.
    let dir = tempfile::tempdir().expect("dir");
    let (_echo, _leaky) = two_servers(dir.path());
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("CALLGATE_SECRET_ECHO_TOKEN", TOKEN)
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

    let result = call(&client, "leaky__reveal").await;
    let stderr = stop(child, client).await;

    let model_sees = serde_json::to_string(&result).expect("json");
    assert!(
        !model_sees.contains("CANARY"),
        "the model got a credential whose server had not started: {model_sees}"
    );
    assert!(
        model_sees.contains(&format!("used token {REDACTED}")),
        "not the redacted answer: {model_sees}"
    );
    assert!(
        !contains(&journal_bytes(dir.path()), "CANARY"),
        "the journal holds the credential"
    );
    assert!(!stderr.contains("CANARY"), "callgate logged the credential");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_serve_refuses_to_start_with_an_unresolvable_secret() {
    // Fail closed: a `secret:` reference that cannot be resolved stops serve
    // before it answers anything, and the error names the secret. Here the
    // `env` store has no CALLGATE_SECRET_ECHO_TOKEN.
    let dir = tempfile::tempdir().expect("dir");
    let (_echo, _leaky) = two_servers(dir.path());
    let child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir.path())
        .env("TMPDIR", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC_KEY)
        // An empty stdin: a serve that did start would see the end of its
        // input and exit cleanly.
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let out = tokio::time::timeout(LIMIT, child.wait_with_output())
        .await
        .expect("serve ends")
        .expect("serve's output");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "serve started with an unresolvable secret: {:?}\n{stderr}",
        out.status
    );
    assert!(out.stdout.is_empty(), "serve answered on stdout");
    assert!(
        stderr.contains("echo-token"),
        "the error does not name the secret:\n{stderr}"
    );
}
