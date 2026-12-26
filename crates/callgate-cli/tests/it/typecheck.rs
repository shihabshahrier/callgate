//! EXE-005 (#228): scripts are type-checked against the stubs before they
//! run. Only diagnostics at tool call sites refuse a script: an unknown
//! tool, an unknown, missing or mistyped argument, or a positional one
//! (OQ2). The answer is `type_error` (OQ1), naming the line and the
//! expected parameters, and no call is made. The check runs in a confined
//! checker process of its own (`callgate-typecheck`), within the smaller
//! of 10 s and the run's `wall_ms` (C1 of the architect's review of #251);
//! past its bounds or budget the script is not checked, and runs (the
//! rulings on #228: fail open).
//!
//! A bare tool name gets a hint naming the call to make, in the type
//! check, in the runtime `NameError`, and in `unknown_tool` for a direct
//! call, in the form the caller can use (comments on #228).

use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use rstest::rstest;
use serde_json::{Value, json};
use std::process::Stdio;
use tokio::process::{Child, Command};

use crate::support::{Run, callgate_with_env};

const LIMIT: Duration = Duration::from_secs(60);
/// A loaded secret whose value is a valid Python identifier.
const SECRET: &str = "tokCANARYexe005";

fn lookup_server(name: &str) -> Scenario {
    Scenario::from_json(
        &json!({"name": name, "tools": [{"name": "lookup", "description": "Looks a key up.",
            "inputSchema": {"type": "object", "properties": {"key": {"type": "string"}},
                            "required": ["key"]}}]})
        .to_string(),
    )
    .expect("scenario")
}

/// A project serving `repo`, `crm`, and `alpha` and `beta` (both offering
/// `lookup`), every call allowed. `repo` gets a credential from the `env`
/// store, so `SECRET` is a loaded value.
struct Project {
    dir: tempfile::TempDir,
    mocks: Vec<(&'static str, StdioMock)>,
}

impl Project {
    fn new(mode: &str) -> Project {
        Project::with(mode, Vec::new(), "")
    }

    /// [`new`](Self::new), serving `more` servers too, after the four, and
    /// with `extra` (TOML tables) before the rules.
    fn with(mode: &str, more: Vec<(&'static str, Scenario)>, extra: &str) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let mut mocks = vec![
            ("repo", StdioMock::new(&Scenario::builtin("repo"))),
            ("crm", StdioMock::new(&Scenario::builtin("crm"))),
            ("alpha", StdioMock::new(&lookup_server("alpha"))),
            ("beta", StdioMock::new(&lookup_server("beta"))),
        ];
        mocks.extend(
            more.iter()
                .map(|(name, scenario)| (*name, StdioMock::new(scenario))),
        );
        let journal = format!("sqlite:{}", dir.path().join("journal.db").display());
        let mut config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n"
        );
        for (name, mock) in &mocks {
            config.push_str(&format!(
                "[server.{name}]\ncommand = {:?}\nargs = {:?}\n",
                mock.program().display().to_string(),
                mock.args()
            ));
            if *name == "repo" {
                config.push_str("env = { REPO_TOKEN = \"secret:repo-token\" }\n");
            }
            config.push('\n');
        }
        config.push_str(extra);
        config.push_str("[[rule]]\nid      = \"all\"\nverdict = \"allow\"\n");
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Project { dir, mocks }
    }

    fn env(&self) -> Vec<(&'static str, &'static str)> {
        vec![
            ("CALLGATE_SECRET_REPO_TOKEN", SECRET),
            (
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "ZXhlLTAwNS1qb3VybmFsLW1hYy1rZXktZm9yLXRlc3Q=",
            ),
        ]
    }

    async fn serve(&self) -> (Child, Client) {
        self.serve_with(&[]).await
    }

    /// [`serve`](Self::serve), with `extra` set in its environment too.
    async fn serve_with(&self, extra: &[(&str, &std::ffi::OsStr)]) -> (Child, Client) {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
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
            .kill_on_drop(true);
        for (name, value) in self.env() {
            command.env(name, value);
        }
        for (name, value) in extra {
            command.env(name, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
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

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.dir.path(), self.dir.path(), &self.env(), args)
    }

    /// Every `tools/call` any server received.
    fn calls_received(&self) -> usize {
        self.mocks
            .iter()
            .map(|(_, mock)| {
                mock.requests()
                    .iter()
                    .filter(|r| r.method == "tools/call")
                    .count()
            })
            .sum()
    }

    /// The newest run, from `runs show --json`.
    fn newest_run(&self) -> Value {
        let list = self.callgate(&["runs", "list", "--json"]);
        assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
        let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
        let id = runs["runs"][0]["id"].as_str().expect("a run").to_owned();
        let show = self.callgate(&["runs", "show", &id, "--json"]);
        assert_eq!(show.code, Some(0), "runs show: {}", show.stderr);
        serde_json::from_str(&show.stdout).expect("runs show --json")
    }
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

/// What a client does before it calls a tool: lists the servers' tools
/// (`search_tools` in code mode, `tools/list` in passthrough), so their
/// listings are kept. A bare name's hint reads the kept listings only and
/// lists nothing (A-3 of the delta read of #251).
async fn list_first(client: &Client, passthrough: bool) {
    if passthrough {
        tokio::time::timeout(LIMIT, client.list_all_tools())
            .await
            .expect("tools/list in time")
            .expect("tools/list");
    } else {
        let found = call(client, "search_tools", json!({"query": "lookup"})).await;
        assert_ne!(found.is_error, Some(true), "{found:?}");
    }
}

async fn run(client: &Client, script: &str) -> CallToolResult {
    call(client, "execute_code", json!({"code": script})).await
}

fn code(result: &CallToolResult) -> Option<String> {
    result
        .structured_content
        .as_ref()
        .and_then(|s| s.get("code"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// The text blocks of `result`, joined.
fn text(result: &CallToolResult) -> String {
    texts(result).join("\n")
}

fn texts(result: &CallToolResult) -> Vec<String> {
    let content = serde_json::to_value(&result.content).expect("json");
    content
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b["text"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Asserts `result` is a `type_error` whose text says each of `parts`.
#[track_caller]
fn assert_type_error(result: &CallToolResult, parts: &[&str]) {
    assert_eq!(result.is_error, Some(true), "{result:?}");
    assert_eq!(
        code(result).as_deref(),
        Some("type_error"),
        "{}",
        text(result)
    );
    let said = text(result);
    for part in parts {
        assert!(
            said.contains(part),
            "the error does not say {part:?}: {said}"
        );
    }
}

// --- criteria 1, 2 and 6: what is refused, before anything runs ------------------------------

/// A wrong argument name is refused before the script runs: the valid call
/// on line 2 never reaches its server, and the error names line 4, the
/// argument, and the expected parameters.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_wrong_argument_name_is_refused_before_it_runs() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = "issues = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  issues = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  print(issues)\n\
                  repo.create_pull_request(owner=\"acme\", repository=\"docs\", title=\"t\", head=\"h\", base=\"b\")\n";
    let result = run(&client, script).await;
    assert_type_error(
        &result,
        &[
            "Line 4",
            "repo.create_pull_request",
            "\"repository\"",
            "owner, repo, title, head, base, body",
        ],
    );
    assert_eq!(
        project.calls_received(),
        0,
        "the script ran before it was checked"
    );
}

/// Each call-site mistake is refused before running, at its line, which
/// counts from line 1 of the script as sent (blank lines and comments
/// included).
#[rstest]
#[case::missing_required_argument("repo.list_issues(owner=\"acme\")", &["repo.list_issues", "repo"])]
#[case::wrong_literal_type("crm.list_customers(limit=\"7\")", &["crm.list_customers", "limit"])]
#[case::positional_argument("repo.list_issues(\"acme\", \"docs\")", &["repo.list_issues"])]
#[case::unknown_tool("repo.list_isues(owner=\"acme\", repo=\"docs\")", &["list_isues"])]
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_each_call_site_mistake_is_refused_at_its_line(
    #[case] mistake: &str,
    #[case] parts: &[&str],
) {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = format!(
        "# a comment\n\nx = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\n\n# another\n{mistake}\n"
    );
    let result = run(&client, &script).await;
    let mut wanted = vec!["Line 7"];
    wanted.extend_from_slice(parts);
    assert_type_error(&result, &wanted);
    assert_eq!(project.calls_received(), 0);
}

/// Diagnostics that are not at a tool call site never refuse a script:
/// the type checker does not model Monty's subset exactly (OQ2).
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_other_diagnostics_do_not_refuse_a_script() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = "issues = repo.list_issues(owner=\"acme\", repo=\"docs\")\n\
                  n: int = \"not an int\"\n\
                  print(len(str(issues)) + 0)\n";
    let result = run(&client, script).await;
    assert_ne!(
        code(&result).as_deref(),
        Some("type_error"),
        "{}",
        text(&result)
    );
    assert_eq!(project.calls_received(), 1);
}

// --- criterion 7: redacted, escaped, bounded ------------------------------------------------

/// The diagnostic is redacted: an unexpected argument whose name is a
/// loaded secret's value shows as `[REDACTED:…]`.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_diagnostic_is_redacted() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = format!("repo.list_issues(owner=\"acme\", repo=\"docs\", {SECRET}=1)\n");
    let result = run(&client, &script).await;
    assert_type_error(&result, &["[REDACTED:repo-token]"]);
    let all = serde_json::to_string(&result).expect("json");
    assert!(!all.contains(SECRET), "the secret is in the answer: {all}");
}

/// Many mistakes: the text stays within 1,024 bytes, and `details.errors`
/// keeps what fits in 4,096 bytes with `errors_total` (ruling 5), still
/// valid JSON.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_many_mistakes_are_bounded() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script: String = (0..150)
        .map(|i| format!("repo.list_issues(owner=\"acme\", repo=\"docs\", wrong_{i}=1)\n"))
        .collect();
    let result = run(&client, &script).await;
    assert_type_error(&result, &["Line 1"]);
    let first = texts(&result).into_iter().next().unwrap_or_default();
    assert!(first.len() <= 1024, "the text is {} bytes", first.len());
    let details = result.structured_content.clone().unwrap_or_default()["details"].clone();
    assert!(details.is_object(), "details stay JSON: {details}");
    assert!(
        serde_json::to_string(&details).expect("json").len() <= 4096,
        "{details}"
    );
    assert_eq!(details["errors_total"], json!(150), "{details}");
    let shown = details["errors"].as_array().expect("errors").len();
    assert!((1..150).contains(&shown), "{shown} errors shown");
}

// --- criterion 8: the journal ------------------------------------------------------------------

/// The journal records the run as failed with `type_error` in `analyzing`
/// (criterion 8), with no call records.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_the_journal_records_a_refused_script() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    run(&client, "repo.list_issues(owner=\"acme\")\n").await;
    let shown = project.newest_run();
    assert_eq!(shown["run"]["status"], json!("error"), "{shown:#}");
    assert_eq!(states(&shown), ["analyzing"], "{shown:#}");
    assert_eq!(shown["calls"], json!([]), "{shown:#}");
    assert!(
        shown.to_string().contains("type_error"),
        "the run does not say type_error: {shown:#}"
    );
}

/// The run's states, in order (`runs show --json`).
fn states(shown: &Value) -> Vec<&str> {
    shown["run"]["states"]
        .as_array()
        .map(|states| states.iter().filter_map(|s| s["state"].as_str()).collect())
        .unwrap_or_default()
}

/// Criterion 8 with no approval channel (E2 of the architect's review of
/// #251): a script the check lets through is `analyzing`, then `running`,
/// as with a channel.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_checked_script_with_no_channel_is_analyzing_then_running() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    run(&client, "print(1)\n").await;
    let shown = project.newest_run();
    assert_eq!(states(&shown), ["analyzing", "running"], "{shown:#}");
}

// --- criterion 9: hostile input ----------------------------------------------------------------

/// Deep nesting, a 1 MiB script and a huge literal end promptly, never a
/// crash: as a pass, a refusal by the worker (`script_error`,
/// `limit_exceeded`) or a `type_error`. A script past the check's bounds
/// is not checked, and runs (the rulings on #228). `serve` keeps working.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_hostile_input_is_bounded() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let deep = format!("x = {}1{}\n", "[".repeat(5000), "]".repeat(5000));
    let long: String = (0..60_000).map(|i| format!("v{i} = {i}\n")).collect();
    let huge = format!("s = \"{}\"\nprint(len(s))\n", "a".repeat(1024 * 1024 - 64));
    for (name, script) in [("deep", deep), ("long", long), ("huge", huge)] {
        let started = std::time::Instant::now();
        let result = run(&client, &script).await;
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "{name}: took {:?}",
            started.elapsed()
        );
        let got = code(&result);
        assert!(
            got.is_none()
                || matches!(
                    got.as_deref(),
                    Some("type_error" | "script_error" | "limit_exceeded")
                ),
            "{name}: {got:?} {}",
            text(&result)
        );
    }
    let after = run(&client, "print('after')\n").await;
    assert!(text(&after).contains("after"), "{}", text(&after));
}

// --- criterion 10: concurrent checks -----------------------------------------------------------

/// Eight scripts checked at once get the same diagnostics as one by one.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_concurrent_checks_give_the_same_diagnostics() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let scripts: Vec<String> = (0..8)
        .map(|i| {
            format!(
                "{}repo.list_issues(owner=\"acme\", wrong_{i}=1)\n",
                "\n".repeat(i)
            )
        })
        .collect();
    // The diagnostics, not the whole answer: the answer may name its run.
    let diagnostics = |result: &CallToolResult| {
        result.structured_content.clone().unwrap_or_default()["details"]["errors"].clone()
    };
    let mut alone = Vec::new();
    for script in &scripts {
        let result = run(&client, script).await;
        assert_eq!(
            code(&result).as_deref(),
            Some("type_error"),
            "{}",
            text(&result)
        );
        alone.push(diagnostics(&result));
    }
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        run(&client, &scripts[0]),
        run(&client, &scripts[1]),
        run(&client, &scripts[2]),
        run(&client, &scripts[3]),
        run(&client, &scripts[4]),
        run(&client, &scripts[5]),
        run(&client, &scripts[6]),
        run(&client, &scripts[7]),
    );
    let together = [a, b, c, d, e, f, g, h];
    for (i, result) in together.iter().enumerate() {
        assert_eq!(code(result).as_deref(), Some("type_error"), "script {i}");
        assert_eq!(diagnostics(result), alone[i], "script {i}");
        assert!(alone[i].is_array(), "script {i}: no `details.errors`");
    }
}

// --- criterion 5: no false refusals (the Phase 1 corpus) --------------------------------------

/// Criterion 5 (the architect's ruling 8032422003 on #251): every script of
/// the Phase 1 corpus (`corpus.rs`: the end-to-end flows' scripts, which
/// they take from it, and the scripts written for this test) passes the
/// check, and the journal shows that each one was checked, not skipped. A
/// false `type_error` fails the test, and prints the script. The dogfood
/// corpus is checked by the bench suite; BikroyBuddy's rendered scripts at
/// the integration gate.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_the_corpus_passes_the_check() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let corpus = crate::corpus::all();
    assert_eq!(corpus.len(), 2 + crate::corpus::CHECKED.len());
    let mut refused = Vec::new();
    for script in &corpus {
        let result = run(&client, script).await;
        if code(&result).as_deref() == Some("type_error") {
            refused.push(format!("{script}\n=> {}", text(&result)));
        }
    }
    assert!(
        refused.is_empty(),
        "false refusals:\n{}",
        refused.join("\n\n")
    );
    let list = project.callgate(&["runs", "list", "--json", "--limit", "1000"]);
    assert_eq!(list.code, Some(0), "runs list: {}", list.stderr);
    let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
    let runs = runs["runs"].as_array().expect("runs");
    assert_eq!(runs.len(), corpus.len(), "{runs:?}");
    for run in runs {
        let id = run["id"].as_str().expect("a run id");
        let show = project.callgate(&["runs", "show", id, "--json"]);
        assert_eq!(show.code, Some(0), "runs show: {}", show.stderr);
        let shown: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
        assert!(
            shown["run"].get("type_check").is_none(),
            "the check skipped a script: {shown:#}"
        );
    }
}

// --- the bare-name hints (comments on #228) ----------------------------------------------------

/// A bare tool name that exactly one server offers: the type check names
/// the call to make.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_bare_tool_name_suggests_namespaced_call() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let result = run(&client, "r = list_issues(owner=\"acme\", repo=\"docs\")\n").await;
    assert_type_error(
        &result,
        &["`list_issues` is not defined", "repo.list_issues(...)"],
    );
}

/// A bare name that several servers offer lists them, in the config's
/// `[server.<name>]` order.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_ambiguous_bare_name_lists_servers() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let result = run(&client, "r = lookup(key=\"k\")\n").await;
    assert_type_error(&result, &["alpha.lookup", "beta.lookup"]);
    let said = text(&result);
    assert!(
        said.find("alpha.lookup") < said.find("beta.lookup"),
        "not in config order: {said}"
    );
}

/// A bare name the type check does not see as a call (an alias) reaches
/// the worker, whose `NameError` carries the same hint.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_runtime_bare_name_error_names_the_namespaced_call() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let result = run(
        &client,
        "f = list_issues\nf(owner=\"acme\", repo=\"docs\")\n",
    )
    .await;
    assert_eq!(
        code(&result).as_deref(),
        Some("script_error"),
        "{}",
        text(&result)
    );
    assert!(
        text(&result).contains("repo.list_issues("),
        "{}",
        text(&result)
    );
    assert_eq!(project.calls_received(), 0);
}

/// `call_tool` with a bare name that one server offers: `unknown_tool`,
/// whose `next` names `repo.list_issues` with `call_tool` or a script.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_bare_name_in_code_mode_names_the_namespaced_tool() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    list_first(&client, false).await;
    let result = call(
        &client,
        "call_tool",
        json!({"tool": "list_issues", "arguments": {"owner": "acme", "repo": "docs"}}),
    )
    .await;
    assert_eq!(
        code(&result).as_deref(),
        Some("unknown_tool"),
        "{}",
        text(&result)
    );
    let next = result.structured_content.clone().unwrap_or_default()["next"].to_string();
    assert!(next.contains("repo.list_issues"), "{next}");
    assert!(next.contains("call_tool"), "{next}");
    assert_eq!(project.calls_received(), 0);
}

/// `call_tool` with a bare name two servers offer lists both.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_bare_name_offered_by_two_servers_lists_them() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    list_first(&client, false).await;
    let result = call(
        &client,
        "call_tool",
        json!({"tool": "lookup", "arguments": {"key": "k"}}),
    )
    .await;
    assert_eq!(
        code(&result).as_deref(),
        Some("unknown_tool"),
        "{}",
        text(&result)
    );
    let next = result.structured_content.clone().unwrap_or_default()["next"].to_string();
    assert!(
        next.contains("alpha.lookup") && next.contains("beta.lookup"),
        "{next}"
    );
    assert!(
        next.find("alpha.lookup") < next.find("beta.lookup"),
        "{next}"
    );
}

/// A name no server offers keeps today's `unknown_tool` answer.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_unknown_name_offered_by_none_is_unchanged() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let result = call(
        &client,
        "call_tool",
        json!({"tool": "nothing_here", "arguments": {}}),
    )
    .await;
    assert_eq!(
        code(&result).as_deref(),
        Some("unknown_tool"),
        "{}",
        text(&result)
    );
    let next = result.structured_content.clone().unwrap_or_default()["next"].to_string();
    for server in ["repo.", "crm.", "alpha.", "beta."] {
        assert!(
            !next.contains(server),
            "a hint for a name no server offers: {next}"
        );
    }
}

/// In passthrough the hint names the `server__tool` form, the only one a
/// passthrough client can call.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_bare_name_in_passthrough_names_the_server_tool_form() {
    let project = Project::new("passthrough");
    let (_serve, client) = project.serve().await;
    list_first(&client, true).await;
    let result = call(
        &client,
        "list_issues",
        json!({"owner": "acme", "repo": "docs"}),
    )
    .await;
    assert_eq!(
        code(&result).as_deref(),
        Some("unknown_tool"),
        "{}",
        text(&result)
    );
    let next = result.structured_content.clone().unwrap_or_default()["next"].to_string();
    assert!(next.contains("repo__list_issues"), "{next}");
    assert!(
        !next.contains("call_tool"),
        "passthrough has no call_tool: {next}"
    );
}

// --- the rulings on #228: unchecked scripts run, and their run says why ------------------------

/// A script past the type check's bounds (a chain of 260 attributes and
/// calls, over 250) is not checked, and goes to the worker unchecked:
/// `runs show` says so, and why (`type_check`). Nothing past the bounds is
/// shallow enough for Monty's own parser either (200 levels; 30 in a debug
/// build), so the worker answers `script_error`, not the checker.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_an_unchecked_script_runs_and_its_run_says_why() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = format!(
        "x = \"a\"{}\nprint(repo.list_issues(owner=\"acme\", repo=\"docs\"))\n",
        ".upper()".repeat(130)
    );
    let result = run(&client, &script).await;
    assert_eq!(
        code(&result).as_deref(),
        Some("script_error"),
        "{}",
        text(&result)
    );
    assert!(
        text(&result).contains("too deeply nested"),
        "{}",
        text(&result)
    );
    assert_eq!(project.calls_received(), 0);
    let shown = project.newest_run();
    assert_eq!(
        shown["run"]["type_check"]["state"],
        json!("unchecked"),
        "{shown:#}"
    );
    assert_eq!(
        shown["run"]["type_check"]["cause"],
        json!("bounds"),
        "{shown:#}"
    );
}

/// EXE-005 (A-7 of the delta read of #251, the architect's ruling
/// 8043458653): with a checker that cannot start, `serve` pauses checks
/// after three failures, and the run of a script refused a check while
/// they are paused shows the pause where `runs show --json` shows the
/// record: `unavailable`, its failures, `start_failed`, and `until`, later
/// than the record's own time.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_runs_show_has_the_pause_of_a_script_refused_a_check() {
    use std::os::unix::fs::PermissionsExt as _;
    let project = Project::new("code");
    let dead = project.dir.path().join("dead-checker");
    std::fs::write(&dead, "#!/bin/sh\nexit 1\n").expect("write the dead checker");
    std::fs::set_permissions(&dead, std::fs::Permissions::from_mode(0o755))
        .expect("make it runnable");
    let (_serve, client) = project
        .serve_with(&[("CALLGATE_TYPECHECK", dead.as_os_str())])
        .await;
    let mut seen = Vec::new();
    for _ in 0..6 {
        let run = call(&client, "execute_code", json!({"code": "print(1)\n"})).await;
        assert_ne!(run.is_error, Some(true), "{}", text(&run));
        let type_check = project.newest_run()["run"]["type_check"].clone();
        seen.push(type_check.clone());
        if type_check["cause"] == "unavailable" {
            assert_eq!(type_check["state"], "unchecked", "{type_check}");
            assert!(
                type_check["failures"].as_u64().is_some_and(|n| n >= 3),
                "{type_check}"
            );
            assert_eq!(type_check["reason"], "start_failed", "{type_check}");
            let at = type_check["at"].as_str().expect("at");
            let until = type_check["until"].as_str().expect("until");
            assert!(until > at, "{type_check}");
            assert!(type_check.get("until_ms").is_none(), "{type_check}");
            return;
        }
    }
    panic!("no script was refused a check: {seen:?}");
}

// --- the architect's read of `6b650915` (8072073775): F2, F3, F4 and F7 ------------------------

/// A server whose tool takes one of `members` constants: its stub's
/// annotation is a union of that many `Literal`s, one `|` each.
fn wide_server(name: &str, members: usize) -> Scenario {
    let choices: Vec<Value> = (0..members)
        .map(|n| json!({"const": format!("v{n}")}))
        .collect();
    Scenario::from_json(
        &json!({"name": name, "tools": [{"name": "pick", "description": "Picks one.",
            "inputSchema": {"type": "object", "properties": {"choice": {"anyOf": choices}},
                            "required": ["choice"]}}]})
        .to_string(),
    )
    .expect("scenario")
}

/// EXE-005, F2 of the architect's read of `6b650915` on #251 (8072073775):
/// each stub section passes the scan, measure and teardown a script does
/// before it is parsed for signatures or handed to ty. A server whose stub
/// has the largest union the schema bounds let in, next to ordinary ones:
/// an `anyOf` of 4,090 constants, `Literal["v0"] | Literal["v1"] | ...`.
/// Its section is checked within the budget or left out (D-3), and either
/// way the others are checked: the ordinary server's wrong argument is
/// refused before and after a clean script that calls both servers, so the
/// checker is alive for the next script, and the clean script's run is
/// checked or names the large server in `left_out`, never `timeout` or
/// `crash`. Every answer comes within `LIMIT`, under the nextest memory cap
/// (#349).
///
/// Not the 12,000 members F2 names: a tool's input schema holds at most
/// 4096 objects and arrays (past that, the tool gets the stub of a refused
/// schema and its call is refused `tool_schema_invalid`), and an `enum`
/// past 50 values is `str`. This schema has 4,090 member objects, the
/// root, `properties`, `choice`, `anyOf` and `required`: 4,095.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_a_stub_with_the_largest_union_the_bounds_let_in_leaves_the_others_checked() {
    let project = Project::with(
        "code",
        vec![("wide", wide_server("wide", 4_090))],
        "[limits]\ntool_schema_kb = 1024\n\n",
    );
    let (_serve, client) = project.serve().await;
    let wrong = "alpha.lookup(kee=\"k\")\n";
    let refused = run(&client, wrong).await;
    assert_type_error(&refused, &["Line 1", "alpha.lookup", "\"kee\"", "key"]);
    let clean = run(
        &client,
        "print(alpha.lookup(key=\"k\"))\nprint(wide.pick(choice=\"v1\"))\n",
    )
    .await;
    assert_ne!(clean.is_error, Some(true), "{}", text(&clean));
    let shown = project.newest_run();
    let type_check = &shown["run"]["type_check"];
    assert!(
        type_check.is_null()
            || (type_check["state"] == "partial"
                && type_check["cause"] == "left_out"
                && type_check["servers"] == json!(["wide"])),
        "the clean script was neither checked nor checked with the large section left out: \
         {type_check:#}"
    );
    let again = run(&client, wrong).await;
    assert_type_error(&again, &["Line 1", "alpha.lookup", "\"kee\""]);
    assert_eq!(
        project.calls_received(),
        2,
        "only the clean script's two calls are made"
    );
}

/// EXE-005, F3 of the architect's read of `6b650915` on #251: the work per
/// diagnostic does not grow with its column, the sites or the calls. A
/// line of `a;` yields a diagnostic per statement, none at a call site; its
/// check answers within the budget (the script is checked: its run has no
/// `type_check` entry), not as `timeout`. The script then runs and stops
/// at its first `a`. `lines` is the control: the same statements one to a
/// line.
///
/// The size is 100 KiB, not the 1 MiB F3 names: at 1 MiB, in a debug build
/// at `6b650915`, both shapes run out of the budget (`timeout`, 11.7 s on
/// one line and 12.5 s over lines), so the case would not single out the
/// line. At 100 KiB the lines are checked in 6.1 s and the one line runs out
/// of the budget (10.4 s). Since the type check's token bound (the ruling on
/// #251's 1 MiB finding), the script is sized to it, just under 100 KiB:
/// 99,998 tokens on one line and 99,997 over lines, within two statements
/// of the bound.
#[rstest::rstest]
#[case::one_line(true)]
#[case::lines(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_many_diagnostics_on_one_line_are_checked_within_the_budget(
    #[case] one_line: bool,
) {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    // The head is 15 tokens, and each statement two; the last line's end is
    // one more on one line, and a blank line counts none over lines.
    let head = "x = repo.list_issues(owner=\"acme\", repo=\"docs\")\n";
    let statement = if one_line { "a;" } else { "a\n" };
    let bound = callgate_proto::prescan::Bounds::TYPE_CHECK;
    let script = format!("{head}{}\n", statement.repeat((bound.tokens - 17) / 2));
    assert_eq!(callgate_proto::prescan::prescan(&script, &bound), Ok(()));
    let started = std::time::Instant::now();
    let result = run(&client, &script).await;
    let took = started.elapsed();
    assert_ne!(
        code(&result).as_deref(),
        Some("type_error"),
        "{}",
        text(&result)
    );
    let shown = project.newest_run();
    assert!(
        shown["run"]["type_check"].is_null(),
        "one line: {one_line}: the script was not checked within its budget (took {took:?}): {:#}",
        shown["run"]["type_check"]
    );
    assert!(
        took < Duration::from_secs(30),
        "one line: {one_line}: took {took:?}"
    );
}

/// EXE-005, F4 of the architect's read of `6b650915` on #251: a checker
/// that says `ready` and then dies on every script counts toward the
/// backoff as a check that ran out of its budget does (A-7). After three
/// in a row, scripts are not checked (`unavailable`) for a while, and the
/// run of a script refused a check then shows the pause: its failures and
/// a reason. The reason is not `start_failed`: every start succeeded.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_005_a_checker_that_dies_after_ready_backs_off() {
    use std::os::unix::fs::PermissionsExt as _;
    let project = Project::new("code");
    let ready = project.dir.path().join("ready.frame");
    std::fs::write(
        &ready,
        callgate_proto::typecheck::CheckerMessage::Ready {
            protocol: callgate_proto::PROTOCOL_VERSION,
        }
        .encode()
        .expect("encode ready"),
    )
    .expect("write the ready frame");
    // It says `ready`, takes the first byte of a request and dies.
    let dying = project.dir.path().join("dying-checker");
    std::fs::write(
        &dying,
        format!(
            "#!/bin/sh\n/bin/cat {:?}\n/bin/dd bs=1 count=1 of=/dev/null 2>/dev/null\nexit 1\n",
            ready.display().to_string()
        ),
    )
    .expect("write the dying checker");
    std::fs::set_permissions(&dying, std::fs::Permissions::from_mode(0o755))
        .expect("make it runnable");
    let (_serve, client) = project
        .serve_with(&[("CALLGATE_TYPECHECK", dying.as_os_str())])
        .await;
    let mut seen = Vec::new();
    for _ in 0..6 {
        let run = call(&client, "execute_code", json!({"code": "print(1)\n"})).await;
        assert_ne!(run.is_error, Some(true), "{}", text(&run));
        let type_check = project.newest_run()["run"]["type_check"].clone();
        seen.push(type_check.clone());
        if type_check["cause"] == "unavailable" {
            assert_eq!(type_check["state"], "unchecked", "{type_check}");
            assert!(
                type_check["failures"].as_u64().is_some_and(|n| n >= 3),
                "{type_check}"
            );
            let reason = type_check["reason"].as_str().expect("a reason");
            assert_ne!(reason, "start_failed", "{type_check}");
            assert!(
                seen.iter().any(|one| one["cause"] == "crash"),
                "no script before the pause ended as a crash: {seen:?}"
            );
            return;
        }
    }
    panic!("checks never paused for a checker that dies on every script: {seen:?}");
}

/// EXE-005, F7 of the architect's read of `6b650915` on #251: an argument
/// name is an identifier by Python's rule (`XID_Start`, then
/// `XID_Continue`, after NFKC), combining marks included. A wrong argument
/// named in Thai, or in Bengali with a hasanta (U+09CD), is refused as a
/// Latin one is: the checker's finding is believed, not taken for a broken
/// answer that kills the checker and runs the script unchecked.
#[rstest]
#[case::thai("ชื่อ")]
#[case::bengali_with_a_hasanta("নাম্বার")]
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_wrong_argument_named_in_any_script_is_refused(#[case] name: &str) {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = format!(
        "repo.create_pull_request(owner=\"acme\", repo=\"docs\", title=\"t\", head=\"h\", base=\"b\", {name}=1)\n"
    );
    let result = run(&client, &script).await;
    assert_type_error(
        &result,
        &["Line 1", "repo.create_pull_request", &format!("\"{name}\"")],
    );
    assert_eq!(project.calls_received(), 0, "the script ran unchecked");
    let after = run(
        &client,
        "repo.create_pull_request(owner=\"acme\", repository=\"docs\", title=\"t\", head=\"h\", base=\"b\")\n",
    )
    .await;
    assert_type_error(&after, &["\"repository\""]);
}

// --- the ruling on #251's 1 MiB finding: the type check's token bound -------------------------

/// Item 5 of the architect's delta read of #251 at `24a8732a`: a script
/// that starts with a byte order mark (U+FEFF), which the worker's parser
/// skips, is refused for a wrong argument on line 1, at the line and column
/// the same script has without the mark.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_a_script_that_starts_with_a_byte_order_mark_is_refused_at_its_column() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    let script = "repo.create_pull_request(owner=\"acme\", repository=\"docs\", title=\"t\", head=\"h\", base=\"b\")\n";
    let plain = run(&client, script).await;
    let marked = run(&client, &format!("\u{FEFF}{script}")).await;
    for result in [&plain, &marked] {
        assert_type_error(result, &["Line 1", "\"repository\""]);
    }
    let at = |result: &CallToolResult| {
        let details = result.structured_content.clone().unwrap_or_default()["details"].clone();
        (details["line"].clone(), details["column"].clone())
    };
    assert_eq!(at(&plain).0, json!(1), "{:?}", at(&plain));
    assert_eq!(at(&marked), at(&plain));
    assert_eq!(project.calls_received(), 0);
}

/// The architect's ruling on #251's 1 MiB finding: a script one token past
/// the type check's token bound is not checked, as `bounds`, and is not a
/// failure of the checker: three such scripts in a row count no pause, so
/// the next ordinary script is checked, and its wrong argument refused.
/// Since #567 that bound is every parser's (`callgate_proto::MAX_TOKENS`),
/// so the worker refuses such a script before it parses it (`script_error`,
/// "it has more than 100000 tokens"), and it does not run. No approval
/// channel is set here, so no plan is read first.
#[tokio::test(flavor = "multi_thread")]
async fn exe_005_scripts_past_the_token_bound_are_refused_unchecked_and_count_no_pause() {
    let project = Project::new("code");
    let (_serve, client) = project.serve().await;
    // `print`, `(`, `"ran"`, `)` and the end: five tokens after the
    // `pass` statements, two each, and an odd rest ends with `-1`, three.
    let past = callgate_proto::prescan::Bounds::TYPE_CHECK.tokens + 1;
    let rest = past - 5;
    let filler = if rest.is_multiple_of(2) {
        "pass\n".repeat(rest / 2)
    } else {
        format!("{}-1\n", "pass\n".repeat((rest - 3) / 2))
    };
    let script = format!("{filler}print(\"ran\")\n");
    for n in 1..=3 {
        let result = run(&client, &script).await;
        assert_eq!(
            code(&result).as_deref(),
            Some("script_error"),
            "script {n}: {}",
            text(&result)
        );
        assert!(
            text(&result).starts_with(
                "script_error: The script was not run: it has more than 100000 tokens."
            ),
            "script {n}: {}",
            text(&result)
        );
        let type_check = project.newest_run()["run"]["type_check"].clone();
        assert_eq!(
            type_check["state"],
            json!("unchecked"),
            "script {n}: {type_check}"
        );
        assert_eq!(
            type_check["cause"],
            json!("bounds"),
            "script {n}: {type_check}"
        );
        assert!(
            type_check.get("failures").is_none(),
            "script {n}: {type_check}"
        );
    }
    let result = run(
        &client,
        "repo.create_pull_request(owner=\"acme\", repository=\"docs\", title=\"t\", head=\"h\", base=\"b\")\n",
    )
    .await;
    assert_type_error(&result, &["Line 1", "\"repository\""]);
    assert_eq!(project.calls_received(), 0);
}
