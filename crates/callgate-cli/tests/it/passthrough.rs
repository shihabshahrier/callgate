//! EXP-003: passthrough mode. `callgate serve` exposes each downstream tool
//! unchanged, namespaced `server__tool` (interface.md), and still gates every
//! call. Plan and questions on #21. `search_tools` joins the listing with
//! DIS-001, whose tests require it there.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_journal::{Entry, EntryKind, SqliteStore, Store, verify_chain};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(30);

/// The `repo` and `crm` scenario servers as processes, and a config that
/// exposes them in passthrough mode: reads allowed, pull requests denied,
/// `crm.update_customer` left to default deny.
struct Setup {
    dir: tempfile::TempDir,
    repo: StdioMock,
    crm: StdioMock,
}

fn toml_list(items: &[String]) -> String {
    let quoted: Vec<String> = items.iter().map(|i| format!("{i:?}")).collect();
    format!("[{}]", quoted.join(", "))
}

impl Setup {
    fn new() -> Setup {
        Setup::with(Scenario::builtin("repo"), Scenario::builtin("crm"), "")
    }

    fn with(repo: Scenario, crm: Scenario, extra_rules: &str) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let repo = StdioMock::new(&repo);
        let crm = StdioMock::new(&crm);
        let program = |mock: &StdioMock| format!("{:?}", mock.program().display().to_string());
        let journal_url = format!("sqlite:{}", dir.path().join("journal.db").display());
        let journal = format!("{journal_url:?}");
        let config = format!(
            r#"version = 1

[expose]
mode = "passthrough"

[journal]
store = {journal}

[server.repo]
command = {repo_cmd}
args    = {repo_args}

[server.crm]
command = {crm_cmd}
args    = {crm_args}

[[rule]]
id      = "read-repo"
tools   = ["repo.list_issues", "repo.read_file"]
verdict = "allow"

[[rule]]
id      = "read-crm"
tools   = ["crm.get_customer", "crm.list_customers"]
verdict = "allow"

[[rule]]
id      = "no-pull-requests"
tools   = ["repo.create_pull_request"]
verdict = "deny"
reason  = "Pull requests need a person."
{extra_rules}"#,
            repo_cmd = program(&repo),
            repo_args = toml_list(&repo.args()),
            crm_cmd = program(&crm),
            crm_args = toml_list(&crm.args()),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, repo, crm }
    }

    async fn serve(&self) -> (Child, Client) {
        serve_stdio(self.dir.path()).await
    }
}

/// `callgate serve --stdio` in `dir`, and an rmcp client on its pipes.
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

async fn call(client: &Client, tool: &str, arguments: Value) -> CallToolResult {
    let Value::Object(map) = arguments else {
        panic!("arguments must be an object")
    };
    tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(map)),
    )
    .await
    .expect("an answer in time")
    .expect("a tool result, not a protocol error")
}

/// The tools/call requests a scenario process received, as (tool, arguments).
fn received(mock: &StdioMock) -> Vec<(String, Value)> {
    mock.requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .map(|r| {
            (
                r.tool.unwrap_or_default(),
                r.arguments.unwrap_or(Value::Null),
            )
        })
        .collect()
}

fn tool_schema(scenario: &Scenario, name: &str) -> Value {
    scenario
        .tools
        .iter()
        .find(|t| t["name"] == name)
        .map(|t| t["inputSchema"].clone())
        .expect("the tool is in the scenario")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_tools_list_shows_every_downstream_tool_namespaced() {
    let setup = Setup::new();
    let (_child, client) = setup.serve().await;

    let tools = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list");

    let names: BTreeSet<String> = tools.iter().map(|t| t.name.to_string()).collect();
    let expected: BTreeSet<String> = [
        "repo__list_issues",
        "repo__get_issue",
        "repo__read_file",
        "repo__get_file",
        "repo__create_pull_request",
        "crm__get_customer",
        "crm__update_customer",
        "crm__list_customers",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    // `search_tools` may be listed too (DIS-001); nothing else may.
    let downstream: BTreeSet<String> = names
        .iter()
        .filter(|name| *name != "search_tools")
        .cloned()
        .collect();
    assert_eq!(downstream, expected);
    let repo = Scenario::builtin("repo");
    let listed = tools
        .iter()
        .find(|t| t.name == "repo__list_issues")
        .expect("listed");
    assert_eq!(
        Value::Object((*listed.input_schema).clone()),
        tool_schema(&repo, "list_issues"),
        "the schema changed on the way"
    );
    assert_eq!(
        listed.description.as_deref(),
        Some("List open issues in a public repository."),
        "the description changed on the way"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_an_allowed_call_reaches_its_server_with_its_arguments() {
    let setup = Setup::new();
    let (_child, client) = setup.serve().await;

    let result = call(
        &client,
        "repo__list_issues",
        json!({"owner": "acme", "repo": "site"}),
    )
    .await;
    let customer = call(&client, "crm__get_customer", json!({"id": "c_77"})).await;

    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_ne!(customer.is_error, Some(true), "{customer:?}");
    assert_eq!(
        received(&setup.repo),
        [(
            "list_issues".to_owned(),
            json!({"owner": "acme", "repo": "site"})
        )]
    );
    assert_eq!(
        received(&setup.crm),
        [("get_customer".to_owned(), json!({"id": "c_77"}))]
    );
    let text = serde_json::to_string(&result).expect("json");
    assert!(
        text.contains("Crash on start"),
        "the result did not come back: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_a_denied_call_never_reaches_its_server() {
    let setup = Setup::new();
    let (_child, client) = setup.serve().await;

    let denied = call(
        &client,
        "repo__create_pull_request",
        json!({"owner": "acme", "repo": "site", "title": "t", "head": "h", "base": "main"}),
    )
    .await;
    let unlisted = call(
        &client,
        "crm__update_customer",
        json!({"id": "c_77", "fields": {"email": "x@example.com"}}),
    )
    .await;

    for (what, result, rule) in [
        ("deny rule", &denied, Some("no-pull-requests")),
        ("default deny", &unlisted, None),
    ] {
        assert_eq!(result.is_error, Some(true), "{what}: {result:?}");
        let structured = result
            .structured_content
            .as_ref()
            .expect("DX-002 structured content");
        assert_eq!(structured["code"], "denied", "{what}: {structured}");
        if let Some(rule) = rule {
            let text = serde_json::to_string(result).expect("json");
            assert!(
                text.contains(rule),
                "{what}: the rule id is not named: {text}"
            );
            assert!(
                text.contains("Pull requests need a person."),
                "{what}: the reason is missing: {text}"
            );
        }
    }
    assert!(
        received(&setup.repo).is_empty(),
        "a denied call reached repo: {:?}",
        received(&setup.repo)
    );
    assert!(
        received(&setup.crm).is_empty(),
        "a denied call reached crm: {:?}",
        received(&setup.crm)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_a_tool_name_with_double_underscores_routes_to_the_right_server() {
    let mut repo = Scenario::builtin("repo");
    repo.tools.push(json!({
        "name": "release__notes",
        "description": "Release notes.",
        "inputSchema": {"type": "object"}
    }));
    let setup = Setup::with(
        repo,
        Scenario::builtin("crm"),
        "\n[[rule]]\nid      = \"notes\"\ntools   = [\"repo.release__notes\"]\nverdict = \"allow\"\n",
    );
    let (_child, client) = setup.serve().await;

    let names: BTreeSet<String> = tokio::time::timeout(LIMIT, client.list_all_tools())
        .await
        .expect("in time")
        .expect("tools/list")
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    let result = call(&client, "repo__release__notes", json!({})).await;

    assert!(names.contains("repo__release__notes"), "{names:?}");
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(
        received(&setup.repo),
        [("release__notes".to_owned(), json!({}))]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_an_unknown_tool_is_an_error_and_reaches_no_server() {
    let setup = Setup::new();
    let (_child, client) = setup.serve().await;

    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new("repo__delete_everything")),
    )
    .await
    .expect("in time");

    let failed = match &answer {
        Ok(result) => result.is_error == Some(true),
        Err(_) => true,
    };
    assert!(failed, "an unknown tool was answered: {answer:?}");
    assert!(received(&setup.repo).is_empty());
    assert!(received(&setup.crm).is_empty());
}

#[test]
fn exp_003_the_test_config_is_valid() {
    // Guards the other tests: their config passes today's `callgate check`.
    let setup = Setup::new();

    let result = crate::support::callgate(setup.dir.path(), &["check", "callgate.toml"]);

    crate::support::assert_valid(&result, "callgate.toml");
}

/// Every run in the setup's journal, read through the journal API: each
/// run's entries from `SqliteStore::entries`, with its hash chain checked.
/// The run ids come from one query, because the journal API reads a run by
/// id; JRN-002's `callgate runs list` will cover listing them.
async fn journal_runs(setup: &Setup) -> Vec<Vec<Entry>> {
    let path = setup.dir.path().join("journal.db");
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
    let store = SqliteStore::open(&path).await.expect("the journal store");
    let mut runs = Vec::new();
    for id in ids {
        let entries = store.entries(&id).await.expect("a run's entries");
        verify_chain(&entries).unwrap_or_else(|error| panic!("run {id}: {error}"));
        runs.push(entries);
    }
    runs
}

/// data.md "Canonical arguments" for arguments with ASCII keys and only
/// strings and small integers: the sorted compact JSON, hashed.
fn simple_args_hash(args: &Value) -> String {
    use sha2::{Digest, Sha256};
    let canonical = serde_json::to_string(args).expect("json");
    Sha256::digest(canonical.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// EXP-003's criterion: every passthrough `tools/call` produces a gate
/// decision record. Each passthrough call is its own one-call run (#36);
/// allowed decisions pair one to one with the downstream calls, denied
/// ones have none (testing.md, I1).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exp_003_every_call_produces_exactly_one_decision_record() {
    let setup = Setup::new();
    let (mut child, client) = setup.serve().await;
    let issues = json!({"owner": "acme", "repo": "site"});
    let pull = json!({"owner": "acme", "repo": "site", "title": "t", "head": "h", "base": "main"});
    let update = json!({"id": "c_77", "fields": {"email": "x@example.com"}});

    call(&client, "repo__list_issues", issues.clone()).await;
    call(&client, "repo__create_pull_request", pull.clone()).await;
    call(&client, "crm__update_customer", update.clone()).await;
    drop(client);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;

    let runs = journal_runs(&setup).await;
    assert_eq!(runs.len(), 3, "one run per passthrough call: {runs:#?}");
    let mut decisions = Vec::new();
    for entries in &runs {
        let of = |kind: EntryKind| -> Vec<&Entry> {
            entries.iter().filter(|e| e.kind == kind).collect()
        };
        let started = of(EntryKind::RunStarted);
        assert_eq!(started.len(), 1, "{entries:#?}");
        assert_eq!(started[0].data["mode"], "passthrough", "{entries:#?}");
        assert_eq!(of(EntryKind::RunFinished).len(), 1, "{entries:#?}");
        let decided = of(EntryKind::Decision);
        assert_eq!(decided.len(), 1, "one decision per run: {entries:#?}");
        let data = &decided[0].data;
        decisions.push((
            data["tool"].as_str().expect("tool").to_owned(),
            data["verdict"].as_str().expect("verdict").to_owned(),
            data["args_hash"].as_str().unwrap_or_default().to_owned(),
        ));
    }
    decisions.sort();
    assert_eq!(
        decisions,
        [
            (
                "crm.update_customer".to_owned(),
                "deny".to_owned(),
                simple_args_hash(&update)
            ),
            (
                "repo.create_pull_request".to_owned(),
                "deny".to_owned(),
                simple_args_hash(&pull)
            ),
            (
                "repo.list_issues".to_owned(),
                "allow".to_owned(),
                simple_args_hash(&issues)
            ),
        ]
    );
    // I1: the only downstream call is the allowed one.
    assert_eq!(received(&setup.repo), [("list_issues".to_owned(), issues)]);
    assert!(received(&setup.crm).is_empty());
}
