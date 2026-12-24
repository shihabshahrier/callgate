//! TYP-001 (#349), through `serve`: a tool whose schema makes the stub
//! generator revisit shared definitions past its budget no longer stalls
//! `serve`. Its stub is `Any` with a constant reason, written once; a
//! script that does not call it runs, and `get_tool` shows the schema and
//! that stub. The fan shape is never built above fan 5 (#349).

use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::Command;

const LIMIT: Duration = Duration::from_secs(60);

/// `svc`'s credential, `secret:svc-token`: a loaded secret, which also
/// appears in the fanned schema's text (tester's review of #353).
const SECRET: &str = "svc-token-typ-001-349-7b2e9d";

/// The journal's MAC key, which the `env` backend must hold: a test key.
const JOURNAL_MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// #349's shape at fan 5: 8 definitions, each `{"allOf": [5 × {"$ref":
/// next}]}`, the last an object with one property.
fn fanned() -> Value {
    let mut defs = Map::new();
    for i in 0..8 {
        let members: Vec<Value> = (0..5)
            .map(|_| json!({"$ref": format!("#/$defs/a{}", i + 1)}))
            .collect();
        defs.insert(format!("a{i}"), json!({"allOf": members}));
    }
    defs.insert(
        "a8".to_owned(),
        json!({"type": "object", "description": format!("Signed with {SECRET}."),
               "properties": {"deep_field": {"type": "string"}}}),
    );
    json!({"type": "object", "properties": {"p": {"$ref": "#/$defs/a0"}}, "$defs": defs})
}

/// Each call's answer as text, and how long it took.
struct Answer {
    text: String,
    took: Duration,
}

/// Starts `serve` in code mode with a server `svc` offering `fanned` and a
/// plain tool `plain`, makes `calls` in order, and says whether `serve`
/// was still running half a second after the last.
async fn serve_and_calls(calls: &[(&str, Value)]) -> (Vec<Answer>, bool) {
    let served = served(calls).await;
    (served.answers, served.running)
}

/// What [`served`] gives.
struct Served {
    answers: Vec<Answer>,
    running: bool,
    /// `callgate tools show svc.fanned --json`, run after the calls.
    shown: Answer,
}

/// [`serve_and_calls`], then `callgate tools show svc.fanned --json`.
async fn served(calls: &[(&str, Value)]) -> Served {
    served_with(json!({"inputSchema": fanned()}), calls).await
}

/// [`served`] with `schemas` (`inputSchema`, and `outputSchema` if given)
/// as `fanned`'s.
async fn served_with(schemas: Value, calls: &[(&str, Value)]) -> Served {
    let mut fanned_tool = json!({"name": "fanned", "description": "A tool."});
    for (key, schema) in schemas.as_object().expect("schemas") {
        fanned_tool[key] = schema.clone();
    }
    let scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                fanned_tool,
                {"name": "plain", "description": "Another tool.",
                 "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}},
            ],
            "responses": {"fanned": {"text": "fanned-ran"}, "plain": {"text": "plain-ran"}},
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&scenario);
    let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [secrets]\nbackend = \"env\"\n\n\
         [server.svc]\ncommand = {command:?}\nargs    = [{args}]\n\
         env = {{ SVC_TOKEN = \"secret:svc-token\" }}\n\n[[rule]]\nid      = \"svc\"\n\
         tools   = [\"svc.*\"]\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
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
        .env("CALLGATE_SECRET_SVC_TOKEN", SECRET)
        .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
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
    let mut answers = Vec::new();
    for (name, arguments) in calls {
        let Value::Object(arguments) = arguments.clone() else {
            panic!("arguments must be an object")
        };
        let started = Instant::now();
        let answer = tokio::time::timeout(
            LIMIT,
            client.call_tool(
                CallToolRequestParams::new((*name).to_owned()).with_arguments(arguments),
            ),
        )
        .await;
        let took = started.elapsed();
        let text = match answer {
            Ok(Ok(result)) => format!(
                "result: {}",
                serde_json::to_string(&result).unwrap_or_default()
            ),
            Ok(Err(error)) => format!("error: {error}"),
            Err(_) => "no answer in 60 s".to_owned(),
        };
        answers.push(Answer { text, took });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let started = Instant::now();
    let show = tokio::time::timeout(
        LIMIT,
        Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["tools", "show", "svc.fanned", "--json"])
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir.path())
            .env("TMPDIR", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join(".config"))
            .env("XDG_DATA_HOME", dir.path().join(".local/share"))
            .env("CALLGATE_SECRET_SVC_TOKEN", SECRET)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", JOURNAL_MAC)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await;
    let shown = Answer {
        text: match show {
            Ok(Ok(out)) => format!(
                "exit {:?}: {}{}",
                out.status.code(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            Ok(Err(error)) => format!("error: {error}"),
            Err(_) => "no answer in 60 s".to_owned(),
        },
        took: started.elapsed(),
    };
    Served {
        answers,
        running,
        shown,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_serve_runs_a_script_and_shows_get_tool_with_a_tool_over_the_stub_budget() {
    // Criterion 3: with `svc.fanned` listed, `execute_code` runs a script
    // that does not call it, and prints, within 5 s; `get_tool` for it
    // answers with the schema and the `Any` stub. Before the budget, the
    // stub generator made about 390,000 visits on a tokio worker first.
    let (answers, running) = serve_and_calls(&[
        ("execute_code", json!({"code": "print('still here')\n"})),
        ("get_tool", json!({"name": "svc.fanned"})),
        ("get_tool", json!({"name": "svc.plain"})),
    ])
    .await;
    assert!(
        running,
        "serve ended: {}",
        answers
            .iter()
            .map(|a| a.text.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    let script = &answers[0];
    assert!(script.text.contains("still here"), "{}", script.text);
    assert!(
        script.took < Duration::from_secs(5),
        "the script took {:?}",
        script.took
    );
    let shown = &answers[1];
    assert!(
        shown.text.contains("def fanned(**kwargs: Any) -> Any:"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("too large to describe"),
        "{}",
        shown.text
    );
    assert!(
        shown.text.contains("deep_field"),
        "the schema itself is shown: {}",
        shown.text
    );
    assert!(
        shown.took < Duration::from_secs(5),
        "get_tool took {:?}",
        shown.took
    );
    let plain = &answers[2];
    assert!(plain.text.contains("def plain("), "{}", plain.text);
    assert!(
        !plain.text.contains("too large to describe"),
        "{}",
        plain.text
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_every_way_to_a_tool_over_the_stub_budget_answers_in_time_and_redacted() {
    // Tester's review of #353. #349 names four callers of the stub
    // generator: `execute_code` and `get_tool` (criterion 3, above), and
    // `search_tools` with signatures and `callgate tools show`. Each answers
    // within 5 s with the `Any` stub. `get_tool` now shows the schemas
    // themselves "as listed and redacted": the fanned schema's text holds
    // `svc`'s loaded secret, which no answer may carry (CRD-003). A plain
    // tool's `get_tool` is unchanged: one text block, no schemas.
    let served = served(&[
        ("search_tools", json!({"query": "fanned"})),
        ("search_tools", json!({"query": "fanned", "detail": "full"})),
        ("get_tool", json!({"name": "svc.fanned"})),
        ("get_tool", json!({"name": "svc.plain"})),
    ])
    .await;
    assert!(served.running, "serve ended");
    let answers = &served.answers;
    for (index, what) in ["search_tools", "search_tools (full)", "get_tool"]
        .iter()
        .enumerate()
    {
        let answer = &answers[index];
        assert!(
            answer.text.contains("fanned(**kwargs: Any)"),
            "{what}: {}",
            answer.text
        );
        assert!(
            answer.took < Duration::from_secs(5),
            "{what} took {:?}",
            answer.took
        );
        assert!(!answer.text.contains(SECRET), "{what}: {}", answer.text);
    }
    let shown = &answers[2];
    assert!(
        shown.text.contains("deep_field") && shown.text.contains("[REDACTED"),
        "get_tool shows the schemas, redacted: {}",
        shown.text
    );
    let plain: Value = serde_json::from_str(
        answers[3]
            .text
            .strip_prefix("result: ")
            .unwrap_or_else(|| panic!("{}", answers[3].text)),
    )
    .expect("a result");
    assert_eq!(
        plain["content"].as_array().map(Vec::len),
        Some(1),
        "a plain tool's get_tool changed: {plain}"
    );
    assert!(!plain.to_string().contains("inputSchema"), "{plain}");

    let tools_show = &served.shown;
    assert!(
        tools_show.text.starts_with("exit Some(0)"),
        "{}",
        tools_show.text
    );
    assert!(
        tools_show
            .text
            .contains("def fanned(**kwargs: Any) -> Any:")
            && tools_show.text.contains("too large to describe"),
        "{}",
        tools_show.text
    );
    assert!(
        tools_show.took < Duration::from_secs(5),
        "tools show took {:?}",
        tools_show.took
    );
    assert!(!tools_show.text.contains(SECRET), "{}", tools_show.text);
}

/// Untrusted text for F2 of the architect's review of #353: DEL, C1's NEL,
/// a zero-width space, a bidi override and a tag character.
const HOSTILE: &str = "\u{7f}\u{85}\u{200b}\u{202e}\u{e0041}";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_001_get_tool_shows_an_over_budget_tools_schemas_as_compact_ascii_json() {
    // F2 of the architect's design review of #353, the ruling: the schemas
    // `get_tool` adds for a tool over the stub budget are compact JSON in
    // ASCII, every character outside U+0020 to U+007E written `\uXXXX`.
    // `fanned`'s schemas carry HOSTILE in a description, a property name
    // and an enum value, in its input and its output schema. Every byte of
    // the block is 0x20 to 0x7E or a newline callgate wrote; each schema is
    // one line, which parses back to the schema as listed.
    let hostile_property = || {
        let mut properties = Map::new();
        properties.insert(
            format!("name{HOSTILE}"),
            json!({"type": "string", "description": format!("said{HOSTILE}"),
                   "enum": [format!("value{HOSTILE}")]}),
        );
        properties
    };
    let mut input = fanned();
    // No secret in it, so the schema shown is the schema listed (the
    // redaction is the test above).
    input["$defs"]["a8"]["description"] = json!("The last definition.");
    input["properties"]
        .as_object_mut()
        .expect("properties")
        .extend(hostile_property());
    let output = json!({"type": "object", "description": format!("out{HOSTILE}"),
                        "properties": Value::Object(hostile_property())});
    let served = served_with(
        json!({"inputSchema": input.clone(), "outputSchema": output.clone()}),
        &[("get_tool", json!({"name": "svc.fanned"}))],
    )
    .await;
    assert!(served.running, "serve ended");
    let answer = &served.answers[0];
    let result: Value = serde_json::from_str(
        answer
            .text
            .strip_prefix("result: ")
            .unwrap_or_else(|| panic!("{}", answer.text)),
    )
    .expect("a result");
    let texts: Vec<&str> = result["content"]
        .as_array()
        .expect("content")
        .iter()
        .filter_map(|block| block["text"].as_str())
        .collect();
    assert!(
        texts
            .iter()
            .any(|t| t.contains("def fanned(**kwargs: Any) -> Any:")),
        "over the budget: {result}"
    );
    let block = texts
        .iter()
        .find(|t| t.contains("inputSchema"))
        .unwrap_or_else(|| panic!("no schema block: {result}"));

    let schemas: Vec<Value> = block
        .lines()
        .filter(|line| line.starts_with('{'))
        .map(|line| {
            serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("a schema is not one line of JSON ({e}): {block}"))
        })
        .collect();
    assert_eq!(schemas, [input, output], "the schemas as listed: {block}");
    let raw: Vec<String> = block
        .chars()
        .filter(|c| *c != '\n' && !(' '..='~').contains(c))
        .map(|c| format!("U+{:04X}", u32::from(c)))
        .collect();
    assert!(raw.is_empty(), "outside ASCII's printable range: {raw:?}");
}
