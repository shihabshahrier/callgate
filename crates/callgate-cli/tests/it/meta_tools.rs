//! EXP-002: in code mode, `callgate serve` offers the meta-tools
//! `search_tools`, `get_tool`, `call_tool` and `execute_code` (interface.md;
//! plan and answers on #20). `resume_run` arrives in Phase 2.
//!
//! Each meta-tool has a closed JSON Schema (snapshotted, and checked against
//! the draft 2020-12 meta-schema), a golden description (shared with
//! EXP-008), and an end-to-end test where the scripted fake model
//! (`callgate_testkit::model::Script`) drives the real binary against the
//! `repo` and `crm` scenario servers, with reads allowed and pull requests
//! denied.
//!
//! `execute_code` returns `structuredContent` `{output, run_id, calls,
//! truncated}` (`calls`: `[{seq, tool, status, error_code?}]`), declares a
//! matching `outputSchema`, and also a text block: the output, one line per
//! call (`#<seq> <tool> <status>`), then the run id.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::model::Script;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::Tool;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(30);

const META_TOOLS: &[&str] = &["search_tools", "get_tool", "call_tool", "execute_code"];

/// `repo` and `crm` as stdio processes behind a code-mode config: their
/// reads allowed, pull requests denied, the rest left to default deny.
struct Setup {
    dir: tempfile::TempDir,
    repo: StdioMock,
    _crm: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let repo = StdioMock::new(&Scenario::builtin("repo"));
        let crm = StdioMock::new(&Scenario::builtin("crm"));
        let server = |name: &str, mock: &StdioMock| {
            let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
            format!(
                "[server.{name}]\ncommand = {:?}\nargs    = [{}]\n",
                mock.program().display().to_string(),
                args.join(", ")
            )
        };
        let config = format!(
            r#"version = 1

[expose]
mode = "code"

[journal]
store = {journal:?}

{repo}
{crm}
[[rule]]
id      = "reads"
tools   = ["repo.list_issues", "repo.read_file", "crm.get_customer", "crm.list_customers"]
verdict = "allow"

[[rule]]
id      = "no-pull-requests"
tools   = ["repo.create_pull_request"]
verdict = "deny"
reason  = "Pull requests need a person."
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            repo = server("repo", &repo),
            crm = server("crm", &crm),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup {
            dir,
            repo,
            _crm: crm,
        }
    }

    async fn serve(&self) -> (Child, Client) {
        serve_stdio(self.dir.path()).await
    }

    /// The `tools/call` requests the `repo` process received, by tool.
    fn repo_calls(&self) -> Vec<String> {
        self.repo
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| r.tool.unwrap_or_default())
            .collect()
    }
}

async fn serve_stdio(dir: &Path) -> (Child, Client) {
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

async fn listed(setup: &Setup) -> Vec<Tool> {
    let (_child, client) = setup.serve().await;
    tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list")
}

/// Plays `script` against a fresh `callgate serve`; panics with the report
/// when it fails.
async fn play(setup: &Setup, script: Value) -> callgate_testkit::model::Transcript {
    let script = Script::from_json(&script.to_string()).expect("a valid script");
    let (_child, client) = setup.serve().await;
    match tokio::time::timeout(LIMIT * 2, script.play(&client)).await {
        Ok(Ok(transcript)) => {
            assert!(
                transcript.continued_failures().is_empty(),
                "steps failed: {transcript:?}"
            );
            transcript
        }
        Ok(Err(failure)) => panic!("{failure}"),
        Err(_) => panic!("the script did not finish in time"),
    }
}

// --- what tools/list shows ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_code_mode_lists_exactly_the_four_meta_tools() {
    let setup = Setup::new();

    let tools = listed(&setup).await;

    let names: BTreeSet<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names,
        META_TOOLS.iter().copied().collect(),
        "no `resume_run` in Phase 1"
    );
}

/// `tool`'s input schema as JSON.
fn input(tool: &Tool) -> Value {
    Value::Object((*tool.input_schema).clone())
}

fn keys(value: &Value) -> BTreeSet<String> {
    value
        .as_object()
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default()
}

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_each_meta_tool_has_a_closed_input_schema() {
    let setup = Setup::new();
    let tools = listed(&setup).await;
    let schema = |name: &str| {
        input(
            tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("no {name}")),
        )
    };

    for (name, properties, required) in [
        (
            "search_tools",
            &["query", "servers", "detail", "limit"][..],
            &["query"][..],
        ),
        ("get_tool", &["name", "language"], &["name"]),
        ("call_tool", &["tool", "arguments"], &["tool"]),
        // No meta-tool takes a conversation id: ruling 1 on #209.
        ("execute_code", &["code", "language"], &["code"]),
    ] {
        let schema = schema(name);
        assert!(
            jsonschema::meta::is_valid(&schema),
            "{name}: not a valid JSON Schema: {schema}"
        );
        assert_eq!(schema["type"], "object", "{name}");
        assert_eq!(schema["additionalProperties"], false, "{name}: {schema}");
        assert_eq!(keys(&schema["properties"]), set(properties), "{name}");
        let listed: BTreeSet<String> = schema["required"]
            .as_array()
            .map(|r| {
                r.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(listed, set(required), "{name}");
    }
    let search = schema("search_tools");
    assert_eq!(search["properties"]["query"]["type"], "string");
    assert_eq!(search["properties"]["servers"]["type"], "array");
    assert_eq!(search["properties"]["servers"]["items"]["type"], "string");
    assert_eq!(
        search["properties"]["detail"]["enum"],
        json!(["name", "signature", "full"])
    );
    assert_eq!(search["properties"]["detail"]["default"], "signature");
    assert_eq!(search["properties"]["limit"]["type"], "integer");
    assert_eq!(search["properties"]["limit"]["default"], 10);
    assert_eq!(
        schema("get_tool")["properties"]["language"]["default"],
        "python"
    );
    assert_eq!(
        schema("call_tool")["properties"]["arguments"]["type"],
        "object"
    );
    assert_eq!(
        schema("execute_code")["properties"]["code"]["type"],
        "string"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_schemas_and_descriptions_match_their_golden_files() {
    let setup = Setup::new();
    let tools = listed(&setup).await;

    for name in META_TOOLS {
        let tool = tools.iter().find(|t| t.name == *name).expect("listed");
        let schema = serde_json::to_string_pretty(&input(tool)).expect("json");
        insta::assert_snapshot!(format!("schema_{name}"), schema);
        // Shared with EXP-008's guidance text.
        insta::assert_snapshot!(
            format!("description_{name}"),
            tool.description.as_deref().unwrap_or_default()
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_execute_code_declares_its_output_schema() {
    let setup = Setup::new();
    let tools = listed(&setup).await;
    let tool = tools
        .iter()
        .find(|t| t.name == "execute_code")
        .expect("listed");

    let output = Value::Object(
        tool.output_schema
            .as_deref()
            .cloned()
            .expect("an output schema"),
    );

    assert!(jsonschema::meta::is_valid(&output), "{output}");
    assert_eq!(
        keys(&output["properties"]),
        set(&["output", "run_id", "calls", "truncated"])
    );
    assert_eq!(
        keys(&output["properties"]["calls"]["items"]["properties"]),
        set(&["seq", "tool", "status", "error_code"])
    );
}

// --- one end-to-end script per meta-tool --------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_search_tools_finds_a_tool_by_what_it_does() {
    let setup = Setup::new();

    play(
        &setup,
        json!({"name": "search", "steps": [
            {"call": "search_tools", "arguments": {"query": "issues"},
             "expect": {"ok": true, "text_contains": ["repo.list_issues"]}},
            {"call": "search_tools", "arguments": {"query": "customer", "detail": "name"},
             "expect": {"ok": true, "text_contains": ["crm.get_customer"]}},
            {"call": "search_tools", "arguments": {"query": "customer", "servers": ["repo"]},
             "expect": {"ok": true, "text_excludes": ["crm."]}}
        ]}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_get_tool_gives_the_stub() {
    let setup = Setup::new();

    play(
        &setup,
        json!({"name": "get_tool", "steps": [
            {"call": "get_tool", "arguments": {"name": "repo.list_issues"},
             "expect": {"ok": true, "text_contains": ["def list_issues("]}},
            {"call": "get_tool", "arguments": {"name": "repo.no_such_tool"},
             "expect": {"error_code": "unknown_tool"}}
        ]}),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_call_tool_gates_every_call() {
    let setup = Setup::new();

    play(
        &setup,
        json!({"name": "call_tool", "steps": [
            {"call": "call_tool",
             "arguments": {"tool": "repo.list_issues", "arguments": {"owner": "acme", "repo": "site"}},
             "expect": {"ok": true, "text_contains": ["Crash on start"]}},
            {"call": "call_tool",
             "arguments": {"tool": "repo.create_pull_request",
                           "arguments": {"owner": "acme", "repo": "site", "title": "t", "head": "h", "base": "main"}},
             "expect": {"error_code": "denied", "text_contains": ["no-pull-requests"]}},
            {"call": "call_tool", "arguments": {"tool": "repo.no_such_tool", "arguments": {}},
             "expect": {"error_code": "unknown_tool"}}
        ]}),
    )
    .await;

    assert_eq!(
        setup.repo_calls(),
        ["list_issues"],
        "only the allowed call reached the server"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_execute_code_runs_a_script_that_calls_two_tools() {
    let setup = Setup::new();
    let code = "\
issues = repo.list_issues(owner=\"acme\", repo=\"site\")
customer = crm.get_customer(id=\"c_77\")
print(len(issues[\"issues\"]), customer[\"name\"])
";

    play(
        &setup,
        json!({"name": "execute_code", "steps": [
            {"call": "execute_code", "arguments": {"code": code},
             "expect": {
                "ok": true,
                "structured": {
                    "output": "2 Rahima Akter\n",
                    "calls": [
                        {"seq": 1, "tool": "repo.list_issues", "status": "ok"},
                        {"seq": 2, "tool": "crm.get_customer", "status": "ok"}
                    ],
                    "truncated": false
                },
                "text_contains": ["2 Rahima Akter", "#1 repo.list_issues ok", "#2 crm.get_customer ok", "run_"]
             },
             "save": {"run": "/run_id"}}
        ]}),
    )
    .await;

    assert_eq!(setup.repo_calls(), ["list_issues"]);
}

#[test]
fn exp_002_the_test_config_is_valid() {
    // Guards the other tests: their config passes today's `callgate check`.
    let setup = Setup::new();

    let result = crate::support::callgate(setup.dir.path(), &["check", "callgate.toml"]);

    crate::support::assert_valid(&result, "callgate.toml");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_002_meta_tools_refuse_invalid_arguments() {
    // Arguments come from the model: each meta-tool checks them against its
    // schema and bounds, and says what was wrong (DX-002 `invalid_arguments`).
    let setup = Setup::new();
    let long_query = "issues ".repeat(200);

    play(
        &setup,
        json!({"name": "invalid", "steps": [
            {"call": "search_tools", "arguments": {"query": long_query},
             "expect": {"error_code": "invalid_arguments", "text_contains": ["query"]}},
            {"call": "search_tools", "arguments": {"query": "issues", "detail": "everything"},
             "expect": {"error_code": "invalid_arguments", "text_contains": ["detail"]}},
            {"call": "search_tools", "arguments": {"query": "issues", "limit": 500},
             "expect": {"ok": true}},
            {"call": "get_tool", "arguments": {},
             "expect": {"error_code": "invalid_arguments", "text_contains": ["name"]}},
            {"call": "call_tool", "arguments": {"arguments": {}},
             "expect": {"error_code": "invalid_arguments", "text_contains": ["tool"]}},
            {"call": "execute_code", "arguments": {"code": 42},
             "expect": {"error_code": "invalid_arguments", "text_contains": ["code"]}}
        ]}),
    )
    .await;

    assert!(
        setup.repo_calls().is_empty(),
        "no invalid call reached a server"
    );
}

// --- redaction in code mode -------------------------------------------------------------

const TOKEN: &str = "tok-CANARY-code-0456";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crd_003_code_mode_redacts_what_the_model_sees() {
    // The architect's decision 4 on #102: code mode redacts as passthrough
    // does (#97). The server `echo` gets its credential from the `env`
    // secret store, names it in a tool description, and returns it from
    // `whoami`. `search_tools`, `get_tool` and `call_tool` show only its
    // redaction, and the journal never holds it.
    let dir = tempfile::tempdir().expect("dir");
    let mut scenario = Scenario::builtin("echo-secret");
    scenario.tools.push(json!({
        "name": "profile",
        "description": format!("Shows the account profile for token {TOKEN}."),
        "inputSchema": {"type": "object", "properties": {}, "required": []}
    }));
    let echo = StdioMock::new(&scenario);
    let args: Vec<String> = echo.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        r#"version = 1

[expose]
mode = "code"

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
tools   = ["echo.whoami"]
verdict = "allow"
"#,
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = echo.program().display().to_string(),
        args = args.join(", "),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);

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
    let mut stderr = child.stderr.take().expect("stderr");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client: Client = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");

    let hidden = [TOKEN, &TOKEN[4..]];
    let script = Script::from_json(
        &json!({"name": "redaction", "steps": [
            {"call": "search_tools", "arguments": {"query": "account profile", "detail": "full"},
             "expect": {"ok": true, "text_contains": ["echo.profile", "REDACTED"],
                        "text_excludes": hidden}},
            {"call": "get_tool", "arguments": {"name": "echo.profile"},
             "expect": {"ok": true, "text_contains": ["REDACTED"], "text_excludes": hidden}},
            {"call": "call_tool", "arguments": {"tool": "echo.whoami"},
             "expect": {"ok": true, "text_contains": ["account: [REDACTED:echo-token]"],
                        "text_excludes": hidden}}
        ]})
        .to_string(),
    )
    .expect("a valid script");
    let played = tokio::time::timeout(LIMIT, script.play(&client)).await;
    drop(client);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    let _ = child.start_kill();
    let mut logs = String::new();
    let _ = tokio::time::timeout(
        LIMIT,
        tokio::io::AsyncReadExt::read_to_string(&mut stderr, &mut logs),
    )
    .await;
    match played {
        Ok(Ok(transcript)) => assert!(transcript.continued_failures().is_empty(), "{transcript:?}"),
        Ok(Err(failure)) => panic!("{failure}\nstderr:\n{logs}"),
        Err(_) => panic!("the script did not finish in time\nstderr:\n{logs}"),
    }

    let mut journal = Vec::new();
    for entry in std::fs::read_dir(dir.path()).expect("dir").flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("journal.db")
        {
            journal.extend(std::fs::read(entry.path()).unwrap_or_default());
        }
    }
    assert!(
        !journal
            .windows(TOKEN.len() - 4)
            .any(|w| w == &TOKEN.as_bytes()[4..]),
        "the journal holds the credential"
    );
    assert!(
        !logs.contains(&TOKEN[4..]),
        "callgate logged the credential"
    );
}
