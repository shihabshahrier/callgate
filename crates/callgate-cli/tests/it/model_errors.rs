//! DX-002 (#41): every error that reaches the model, through `callgate
//! serve`, is a tool result with `isError: true`. Its first text block is
//! `<code>: <message> <reason> <next>`, at most 1,024 bytes, and its
//! `structuredContent` is `{code, message, reason, next, details?}`
//! (docs/reference/errors.md).
//!
//! - Each code callgate can be made to give here has a golden file
//!   (`dx_002_golden_<case>`).
//! - A denial names only the rule that decided and its `reason`.
//! - A secret in a downstream error comes back redacted (CRD-003).
//! - callgate's own messages, which can name host paths or carry internal
//!   detail, never reach the model (interface.md: "Only a server's own
//!   protocol error text is passed on").
//!
//! The servers are testkit stdio processes: `svc` (tools that answer, fail,
//! break the protocol or have a broken schema), `slow` (a 1 s timeout and
//! a tool that takes 3 s) and `crashy` (exits on its first call).

use std::collections::BTreeSet;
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
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);
/// `svc`'s credential, which its errors repeat.
const TOKEN: &str = "tok-CANARY-errors-73d0";

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
    slow: StdioMock,
    crashy: StdioMock,
}

fn tool(name: &str, schema: Value) -> Value {
    json!({"name": name, "description": format!("The {name} tool."), "inputSchema": schema})
}

fn svc_scenario() -> Scenario {
    let object = json!({"type": "object", "properties": {"n": {"type": "integer"}}});
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                tool("echo", object.clone()),
                tool("drop_table", object.clone()),
                tool("refund", object.clone()),
                tool("unlisted", object.clone()),
                tool("fails", object.clone()),
                tool("broken", object.clone()),
                tool("leaky_error", object.clone()),
                tool("leaky_protocol", object.clone()),
                // Not a JSON Schema: `type` names no type.
                tool("bad_schema", json!({"type": "objekt"})),
                // Code only and direct only (EXP-004).
                tool("scripted", object.clone()),
                tool("console", object.clone()),
                // Pinned with another description: quarantined (CON-004).
                tool("changed", object.clone()),
            ],
            "responses": {
                "echo": "echo",
                "fails": {"tool_error": "Repository acme/site not found."},
                "broken": {"protocol_error": {"code": -32602, "message": "missing field `owner`"}},
                "leaky_error": {"tool_error": format!("authentication failed for token {TOKEN}")},
                "leaky_protocol": {"protocol_error": {"code": -32603,
                                   "message": format!("upstream refused {TOKEN}")}}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

impl Setup {
    fn new() -> Setup {
        let slow = Scenario::from_json(
            &json!({"name": "slow",
                    "tools": [tool("wait", json!({"type": "object"}))],
                    "responses": {"wait": {"delayed": {"delay_ms": 3000, "then": {"text": "late"}}}}})
            .to_string(),
        )
        .expect("slow");
        let crashy = Scenario::from_json(
            &json!({"name": "crashy",
                    "tools": [tool("go", json!({"type": "object"}))],
                    "crash": {"after_calls": 0, "exit_code": 3}})
            .to_string(),
        )
        .expect("crashy");
        let setup = Setup {
            dir: tempfile::tempdir().expect("dir"),
            svc: StdioMock::new(&svc_scenario()),
            slow: StdioMock::new(&slow),
            crashy: StdioMock::new(&crashy),
        };
        setup.config("code", "");
        setup
    }

    /// `callgate.toml` in `mode`, with `extra` servers appended.
    fn config(&self, mode: &str, extra: &str) {
        let server = |name: &str, mock: &StdioMock, more: &str| {
            let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
            format!(
                "[server.{name}]\ncommand = {:?}\nargs    = [{}]\n{more}\n",
                mock.program().display().to_string(),
                args.join(", ")
            )
        };
        let config = format!(
            r#"version = 1

[expose]
mode = "{mode}"
code_only   = ["svc.scripted"]
direct_only = ["svc.console"]

[journal]
store = {journal:?}

[secrets]
backend = "env"

[limits]
calls_per_run = 2

{svc}
{slow}
{crashy}
{extra}
[[rule]]
id      = "svc-read"
tools   = ["svc.echo", "svc.fails", "svc.broken", "svc.leaky_error", "svc.leaky_protocol",
           "svc.bad_schema", "slow.wait", "crashy.go"]
verdict = "allow"

[[rule]]
id      = "no-drops"
tools   = ["svc.drop_table"]
when    = 'args.n > 0'
verdict = "deny"
reason  = "Dropping tables needs a person."

[[rule]]
id      = "refunds-need-a-person"
tools   = ["svc.refund"]
verdict = "ask"
reason  = "Refunds need a person."
"#,
            journal = format!("sqlite:{}", self.dir.path().join("journal.db").display()),
            svc = server(
                "svc",
                &self.svc,
                "env = { ECHO_SECRET = \"secret:svc-token\" }"
            ),
            slow = server("slow", &self.slow, "timeout = \"1s\""),
            crashy = server("crashy", &self.crashy, ""),
        );
        callgate_testkit::home::write_config(&self.dir.path().join("callgate.toml"), &config);
        // The lock pins `svc.changed` as it was before its description
        // changed, so the tool is quarantined (CON-004).
        let mut svc = svc_scenario().server().expect("svc").listed_tools();
        for tool in &mut svc {
            if tool.name == "changed" {
                tool.description = Some("The changed tool, as it was pinned.".into());
            }
        }
        let listing =
            |scenario: &StdioMock| callgate_testkit::home::Listing::listed_tools(scenario);
        std::fs::write(
            self.dir.path().join(callgate_testkit::home::LOCK_FILE),
            callgate_testkit::home::lock_text(&[
                ("svc".to_owned(), svc),
                ("slow".to_owned(), listing(&self.slow)),
                ("crashy".to_owned(), listing(&self.crashy)),
            ]),
        )
        .expect("write the lock");
    }

    /// `callgate serve --stdio`, with `env` on top of the usual variables.
    async fn serve(&self, env: &[(&str, &str)]) -> (Child, Client) {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        for (key, value) in env {
            command.env(key, value);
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
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

/// A tool result as the model gets it: its text blocks and structured
/// content.
struct Answer {
    is_error: bool,
    texts: Vec<String>,
    structured: Value,
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Answer {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let result = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
    match result {
        Ok(result) => Answer {
            is_error: result.is_error == Some(true),
            texts: result
                .content
                .iter()
                .filter_map(|block| block.as_text().map(|t| t.text.clone()))
                .collect(),
            structured: result.structured_content.clone().unwrap_or(Value::Null),
        },
        // A JSON-RPC error is not an error written for the model.
        Err(error) => Answer {
            is_error: false,
            texts: vec![format!("not a tool result: {error}")],
            structured: Value::Null,
        },
    }
}

/// What is wrong with `answer` as a DX-002 error with `code`; empty when
/// nothing is.
fn problems(answer: &Answer, code: &str) -> Vec<String> {
    let mut wrong = Vec::new();
    if !answer.is_error {
        wrong.push("not a tool result with isError: true".to_owned());
    }
    let s = &answer.structured;
    let keys: BTreeSet<&str> = s
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    let allowed = BTreeSet::from(["code", "message", "reason", "next", "details"]);
    if !keys.is_superset(&BTreeSet::from(["code", "message", "reason", "next"]))
        || !keys.is_subset(&allowed)
    {
        wrong.push(format!("structuredContent has {keys:?}"));
    }
    if s["code"] != code {
        wrong.push(format!("code {}, not {code}", s["code"]));
    }
    let mut rendered = format!("{}:", s["code"].as_str().unwrap_or(""));
    for part in ["message", "reason", "next"] {
        let sentence = s[part].as_str().unwrap_or("");
        if !sentence.is_empty() {
            rendered.push(' ');
            rendered.push_str(sentence);
        }
    }
    match answer.texts.first() {
        None => wrong.push("no text block".to_owned()),
        Some(text) => {
            if *text != rendered {
                wrong.push(format!(
                    "the text is not `<code>: <message> <reason> <next>`:\n  text: {text}\n  want: {rendered}"
                ));
            }
            if text.len() > 1024 {
                wrong.push(format!("the text is {} bytes", text.len()));
            }
        }
    }
    let everything = format!("{} {}", answer.texts.join("\n"), s);
    for internal in [
        TOKEN, "CANARY", "panicked", "src/", ".rs:", "::", "Os {", "kind:", "/home/", "/tmp/",
    ] {
        if everything.contains(internal) {
            wrong.push(format!("it contains {internal:?}"));
        }
    }
    wrong
}

/// `text` with run ids (`run_` and 6 or more letters or digits) and the
/// test's directory replaced.
fn normalize(text: &str, dir: &Path) -> String {
    let text = text.replace(&dir.display().to_string(), "[DIR]");
    let mut out = String::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("run_") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 4..];
        let len = after
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .count();
        if len >= 6 {
            out.push_str("[RUN]");
            rest = &after[len..];
        } else {
            out.push_str("run_");
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_002_errors_that_reach_the_model_match_their_golden_files() {
    let setup = Setup::new();
    let (child, client) = setup.serve(&[]).await;
    let cases: Vec<(&str, &str, &str, Value)> = vec![
        (
            "denied_by_a_rule",
            "denied",
            "call_tool",
            json!({"tool": "svc.drop_table", "arguments": {"n": 1}}),
        ),
        (
            "denied_by_default",
            "denied",
            "call_tool",
            json!({"tool": "svc.unlisted", "arguments": {"n": 1}}),
        ),
        (
            "approval_unavailable",
            "approval_unavailable",
            "call_tool",
            json!({"tool": "svc.refund", "arguments": {"n": 1}}),
        ),
        (
            "invalid_arguments_of_a_meta_tool",
            "invalid_arguments",
            "search_tools",
            json!({"query": "echo", "detail": "everything"}),
        ),
        (
            "invalid_arguments_of_a_tool",
            "invalid_arguments",
            "call_tool",
            json!({"tool": "svc.echo", "arguments": {"n": "three"}}),
        ),
        (
            "unknown_tool",
            "unknown_tool",
            "call_tool",
            json!({"tool": "svc.nope", "arguments": {}}),
        ),
        (
            "tool_quarantined",
            "tool_quarantined",
            "call_tool",
            json!({"tool": "svc.changed", "arguments": {}}),
        ),
        (
            "tool_error",
            "tool_error",
            "call_tool",
            json!({"tool": "svc.fails", "arguments": {}}),
        ),
        (
            "protocol_error",
            "protocol_error",
            "call_tool",
            json!({"tool": "svc.broken", "arguments": {}}),
        ),
        (
            "tool_schema_invalid",
            "tool_schema_invalid",
            "call_tool",
            json!({"tool": "svc.bad_schema", "arguments": {}}),
        ),
        (
            "timeout",
            "timeout",
            "call_tool",
            json!({"tool": "slow.wait", "arguments": {}}),
        ),
        (
            "script_error",
            "script_error",
            "execute_code",
            json!({"code": "print('before')\n1 / 0\n"}),
        ),
        // EXP-004: a direct call to a code-only tool.
        (
            "not_callable_directly",
            "not_callable_directly",
            "call_tool",
            json!({"tool": "svc.scripted", "arguments": {}}),
        ),
        // EXP-004: a script's call to a direct-only tool raises
        // `PermissionError`; uncaught, the model reads it in the script's
        // error.
        (
            "not_callable_from_code",
            "script_error",
            "execute_code",
            json!({"code": "svc.console()\n"}),
        ),
        (
            "limit_exceeded",
            "limit_exceeded",
            "execute_code",
            json!({"code": "for i in range(3):\n    svc.echo(n=i)\n"}),
        ),
    ];
    let mut wrong = Vec::new();
    for (name, code, tool, arguments) in &cases {
        let answer = call(&client, tool, arguments.clone()).await;
        for problem in problems(&answer, code) {
            wrong.push(format!("{name}: {problem}"));
        }
        let golden = format!(
            "{}\n\n{}",
            answer.texts.join("\n---\n"),
            serde_json::to_string_pretty(&answer.structured).expect("json")
        );
        insta::assert_snapshot!(
            format!("dx_002_golden_{name}"),
            normalize(&golden, setup.dir.path())
        );
    }
    // Deterministic: the same error twice renders the same, apart from the
    // run's id.
    let first = call(
        &client,
        "call_tool",
        json!({"tool": "svc.drop_table", "arguments": {"n": 1}}),
    )
    .await;
    let again = call(
        &client,
        "call_tool",
        json!({"tool": "svc.drop_table", "arguments": {"n": 1}}),
    )
    .await;
    assert_eq!(
        normalize(&first.texts.join("\n"), setup.dir.path()),
        normalize(&again.texts.join("\n"), setup.dir.path()),
        "the same denial rendered twice differs"
    );
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// GAT-007, criterion 8 (#211; review of #260, finding 1):
/// `budget_exceeded` as the model gets it, with a golden file each for a
/// rate, refusing a direct call (the test clock fixed, so the reset time is
/// stable), and a run budget, refusing a script's call that the script does
/// not catch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_007_budget_exceeded_matches_its_golden_files() {
    let setup = Setup::new();
    setup.config(
        "code",
        "[[budget]]\nid = \"fails-per-minute\"\nscope = \"user\"\ntools = [\"svc.fails\"]\n\
         per = \"1/min\"\n\n\
         [[budget]]\nid = \"echo-per-run\"\nscope = \"run\"\ntools = [\"svc.echo\"]\n\
         max_calls = 1\n",
    );
    let clock = setup.dir.path().join("clock");
    std::fs::write(&clock, "2026-11-10T12:00:00Z").expect("the test clock");
    let clock = clock.display().to_string();
    let (child, client) = setup.serve(&[("CALLGATE_TEST_CLOCK", &clock)]).await;

    // The window's one slot goes to the first call, which fails downstream
    // and still counts (ruling 6); the second is refused.
    let first = call(
        &client,
        "call_tool",
        json!({"tool": "svc.fails", "arguments": {}}),
    )
    .await;
    assert_eq!(first.structured["code"], "tool_error", "{:?}", first.texts);
    let rate = call(
        &client,
        "call_tool",
        json!({"tool": "svc.fails", "arguments": {}}),
    )
    .await;
    let in_a_script = call(
        &client,
        "execute_code",
        json!({"code": "svc.echo(n=1)\nsvc.echo(n=2)\n"}),
    )
    .await;

    let mut wrong = Vec::new();
    for (name, code, answer) in [
        ("budget_exceeded_on_a_rate", "budget_exceeded", &rate),
        ("budget_exceeded_in_a_script", "script_error", &in_a_script),
    ] {
        for problem in problems(answer, code) {
            wrong.push(format!("{name}: {problem}"));
        }
        let golden = format!(
            "{}\n\n{}",
            answer.texts.join("\n---\n"),
            serde_json::to_string_pretty(&answer.structured).expect("json")
        );
        insta::assert_snapshot!(
            format!("dx_002_golden_{name}"),
            normalize(&golden, setup.dir.path())
        );
    }
    let rate_text = rate.texts.join("\n");
    assert!(
        rate_text.contains("fails-per-minute") && rate_text.contains("2026-11-10T12:01:00"),
        "the rate refusal does not name its budget and its reset: {rate_text}"
    );
    let script_text = in_a_script.texts.join("\n");
    assert!(
        script_text.contains("budget_exceeded") && script_text.contains("echo-per-run"),
        "the script's failure does not name the budget: {script_text}"
    );
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_002_a_denial_names_only_its_rule_and_its_reason() {
    let setup = Setup::new();
    let (child, client) = setup.serve(&[]).await;

    let denied = call(
        &client,
        "call_tool",
        json!({"tool": "svc.drop_table", "arguments": {"n": 1}}),
    )
    .await;
    let said = format!("{} {}", denied.texts.join("\n"), denied.structured);
    assert!(
        said.contains("no-drops"),
        "the deciding rule is not named: {said}"
    );
    assert!(
        said.contains("Dropping tables needs a person."),
        "the rule's reason is not given: {said}"
    );
    for internal in [
        "svc-read",
        "refunds-need-a-person",
        "args.n",
        "when",
        "policy_hash",
    ] {
        assert!(
            !said.contains(internal),
            "the denial shows {internal:?}: {said}"
        );
    }
    let hex_run = said
        .as_bytes()
        .windows(64)
        .any(|w| w.iter().all(u8::is_ascii_hexdigit));
    assert!(!hex_run, "the denial shows a hash: {said}");
    assert_eq!(denied.structured["details"]["rule"], "no-drops", "{said}");

    // Denied by default: no rule decided, so none is named.
    let default = call(
        &client,
        "call_tool",
        json!({"tool": "svc.unlisted", "arguments": {"n": 1}}),
    )
    .await;
    let said = format!("{} {}", default.texts.join("\n"), default.structured);
    for rule in ["no-drops", "svc-read", "refunds-need-a-person"] {
        assert!(!said.contains(rule), "a default deny names {rule}: {said}");
    }
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_002_a_secret_in_a_downstream_error_reaches_the_model_redacted() {
    // `svc` repeats its own credential in a tool error and in a protocol
    // error; through `call_tool`, a script and passthrough the model gets
    // `[REDACTED:svc-token]` (CRD-003).
    let setup = Setup::new();
    let mut said = Vec::new();
    let (child, client) = setup.serve(&[]).await;
    for tool in ["svc.leaky_error", "svc.leaky_protocol"] {
        let answer = call(&client, "call_tool", json!({"tool": tool, "arguments": {}})).await;
        said.push((format!("call_tool {tool}"), answer));
    }
    let answer = call(
        &client,
        "execute_code",
        json!({"code": "try:\n    svc.leaky_error()\nexcept Exception as e:\n    print(e)\nsvc.leaky_protocol()\n"}),
    )
    .await;
    said.push(("a script".to_owned(), answer));
    stop(child, client).await;

    setup.config("passthrough", "");
    let (child, client) = setup.serve(&[]).await;
    for tool in ["svc__leaky_error", "svc__leaky_protocol"] {
        let answer = call(&client, tool, json!({})).await;
        said.push((format!("passthrough {tool}"), answer));
    }
    stop(child, client).await;

    for (path, answer) in &said {
        let everything = format!("{} {}", answer.texts.join("\n"), answer.structured);
        assert!(
            !everything.contains(TOKEN) && !everything.contains("CANARY"),
            "{path}: the secret reached the model: {everything}"
        );
        assert!(
            everything.contains("[REDACTED:svc-token]"),
            "{path}: no redaction marker, so the server's text was lost: {everything}"
        );
    }
}

/// The words `mute` and `blurt` write on their stderr; none may reach the
/// model.
const SERVER_WORDS: &str = "said-QZX7";

/// #477, criterion 3 (the reviewer's 8128439016 and the architect's
/// 8128495497 on #612): a server's start that passes its `timeout` is
/// `server_unavailable`, and the model is told why: the server did not
/// answer within the limit, and the setting's name. A number of callgate's
/// and a name of callgate's, nothing the server wrote. Every other
/// `server_unavailable` keeps the one fixed reason: `blurt`, which writes
/// on its stderr and exits before it answers, and `crashy`, which exits on
/// its first call.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_a_start_past_its_timeout_tells_the_model_the_limit_and_the_setting() {
    let setup = Setup::new();
    setup.config(
        "code",
        &format!(
            "[server.mute]\ncommand = \"/bin/sh\"\n\
             args    = [\"-c\", \"echo 'mute {SERVER_WORDS} at its start' >&2; exec sleep 60\"]\n\
             timeout = \"1s\"\n\n\
             [server.blurt]\ncommand = \"/bin/sh\"\n\
             args    = [\"-c\", \"echo 'blurt {SERVER_WORDS} before it left' >&2; exit 3\"]\n"
        ),
    );
    let (child, client) = setup.serve(&[]).await;
    let fixed = "callgate could not start or reach the server, or the connection closed.";
    let mut wrong = Vec::new();

    let began = std::time::Instant::now();
    let late = call(
        &client,
        "call_tool",
        json!({"tool": "mute.ping", "arguments": {}}),
    )
    .await;
    let took = began.elapsed();
    let golden = format!(
        "{}\n\n{}",
        late.texts.join("\n---\n"),
        serde_json::to_string_pretty(&late.structured).expect("json")
    );
    insta::assert_snapshot!(
        "dx_002_golden_server_unavailable_past_its_start_timeout",
        normalize(&golden, setup.dir.path())
    );
    for problem in problems(&late, "server_unavailable") {
        wrong.push(format!("a start past its timeout: {problem}"));
    }
    let reason = late.structured["reason"].as_str().unwrap_or_default();
    if !(reason.contains("within 1 s") && reason.contains("`timeout`")) {
        wrong.push(format!(
            "a start past its timeout: the reason does not give the limit and the setting: {reason:?}"
        ));
    }
    if took < Duration::from_secs(1) {
        wrong.push(format!(
            "a start past its timeout: answered in {took:?}, before its 1 s"
        ));
    }

    for (what, tool) in [
        ("a server that exits before it answers", "blurt.ping"),
        ("a server that crashes", "crashy.go"),
    ] {
        let answer = call(&client, "call_tool", json!({"tool": tool, "arguments": {}})).await;
        for problem in problems(&answer, "server_unavailable") {
            wrong.push(format!("{what}: {problem}"));
        }
        if answer.structured["reason"] != fixed {
            wrong.push(format!(
                "{what}: not the fixed reason: {}",
                answer.structured["reason"]
            ));
        }
        let everything = format!("{} {}", answer.texts.join("\n"), answer.structured);
        if everything.contains(SERVER_WORDS) {
            wrong.push(format!("{what}: it holds the server's words: {everything}"));
        }
    }
    let everything = format!("{} {}", late.texts.join("\n"), late.structured);
    if everything.contains(SERVER_WORDS) {
        wrong.push(format!(
            "a start past its timeout: it holds the server's words: {everything}"
        ));
    }
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

/// The reason the model gets for a start past its `timeout`: true for a
/// server callgate starts and for one it connects to (finding 1 of the
/// architect's read of #612, 8138075864).
const START_TIMED_OUT: &str = "The server did not answer within 1 s when callgate started or connected to it \
     (`timeout` in its config).";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn con_001_an_http_start_past_its_timeout_tells_the_model_the_limit_and_the_setting() {
    // #477, finding 1 of 8138075864: the start's one limit covers an HTTP
    // server, which callgate does not start. `deaf` accepts every
    // connection and never answers, with `timeout = "1s"`: `deaf.ping` is
    // `server_unavailable`, and its reason, true for both transports, gives
    // the limit and the setting's name.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            match stream {
                Ok(stream) => held.push(stream),
                Err(_) => break,
            }
        }
    });
    let setup = Setup::new();
    setup.config(
        "code",
        &format!("[server.deaf]\nurl     = {url:?}\ntimeout = \"1s\"\n"),
    );
    let (child, client) = setup.serve(&[]).await;
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "deaf.ping", "arguments": {}}),
    )
    .await;
    stop(child, client).await;
    let mut wrong = problems(&answer, "server_unavailable");
    if answer.structured["reason"] != START_TIMED_OUT {
        wrong.push(format!(
            "the reason is {}, not {START_TIMED_OUT:?}",
            answer.structured["reason"]
        ));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_002_callgate_s_own_errors_name_no_host_path_and_no_internals() {
    // A server whose command does not exist, a server that crashes, and a
    // worker that is not there: the model gets the DX-002 error, not
    // callgate's message, which names the host's paths or carries the
    // error's internals.
    let setup = Setup::new();
    let missing = setup.dir.path().join("home/alice/bin/missing-mcp");
    setup.config(
        "code",
        &format!(
            "[server.gone]\ncommand = {:?}\n",
            missing.display().to_string()
        ),
    );
    let worker = setup.dir.path().join("home/alice/missing-worker");
    let (child, client) = setup
        .serve(&[("CALLGATE_WORKER", &worker.display().to_string())])
        .await;
    let mut wrong = Vec::new();
    for (what, name, code, tool, arguments) in [
        (
            "a missing server command",
            "server_unavailable_without_its_command",
            "server_unavailable",
            "call_tool",
            json!({"tool": "gone.anything", "arguments": {}}),
        ),
        (
            "a server that crashes",
            "server_unavailable_after_a_crash",
            "server_unavailable",
            "call_tool",
            json!({"tool": "crashy.go", "arguments": {}}),
        ),
        (
            "a missing worker",
            "executor_unavailable",
            "executor_unavailable",
            "execute_code",
            json!({"code": "print(1)\n"}),
        ),
    ] {
        let answer = call(&client, tool, arguments).await;
        let everything = format!("{} {}", answer.texts.join("\n"), answer.structured);
        let golden = format!(
            "{}\n\n{}",
            answer.texts.join("\n---\n"),
            serde_json::to_string_pretty(&answer.structured).expect("json")
        );
        insta::assert_snapshot!(
            format!("dx_002_golden_{name}"),
            normalize(&golden, setup.dir.path())
        );
        for problem in problems(&answer, code) {
            wrong.push(format!("{what}: {problem}"));
        }
        for host in [
            "alice",
            "missing-mcp",
            "missing-worker",
            "os error",
            "No such file",
        ] {
            if everything.contains(host) {
                wrong.push(format!("{what}: it shows {host:?}: {everything}"));
            }
        }
    }
    stop(child, client).await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
}
