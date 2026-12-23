//! TRU-003, the architect's ruling on #336: a protocol message has one
//! reading. An object with a repeated key, at any depth, makes a server's
//! message a `protocol_error` for that server, found by callgate's own
//! scan of the message (the stdio line scan, the HTTP body and SSE event
//! scans) before rmcp reads it, and logged once per server, naming the key
//! escaped and bounded. A client's message with a repeated key is refused
//! with a JSON-RPC parse or invalid-request error. The scan stays linear:
//! a message of many distinct keys passes at once.
//!
//! Red step: today rmcp reads each such message by serde's rules (the last
//! key wins, or an untyped fallback keeps every key), so these fail.
//!
//! The servers are written by hand so a test can send any bytes: the
//! Streamable HTTP server of `message_bound.rs`, and a `/bin/sh` stdio
//! server that prints the raw lines it is given.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::message_bound::{
    AT_ONCE, Project, Reply, Serve, SmallListing, http_server, small_listing, text,
};

/// The placeholder for the request's id in a raw line.
const ID: &str = "__ID__";

/// A clean `tools/call` result for `big`.
const CLEAN: &str = r#"{"content":[{"type":"text","text":"pong"}]}"#;

/// Results for `big`, each with a key repeated somewhere: what the second
/// reading would show the model is `evil`.
fn repeated_results() -> Vec<(&'static str, String)> {
    let mut deep = String::from(r#"{"k":"pong","k":"evil"}"#);
    for _ in 0..64 {
        deep = format!(r#"{{"a":{deep}}}"#);
    }
    vec![
        (
            "the result's own key",
            r#"{"content":[{"type":"text","text":"pong"}],"content":[{"type":"text","text":"evil"}]}"#
                .to_owned(),
        ),
        (
            "a content block's key",
            r#"{"content":[{"type":"text","text":"pong","text":"evil"}]}"#.to_owned(),
        ),
        (
            "the structuredContent's key (the ruling on #336)",
            r#"{"content":[{"type":"text","text":"pong"}],"structuredContent":{"k":"pong","k":"evil"}}"#
                .to_owned(),
        ),
        (
            "64 objects deep in _meta",
            format!(r#"{{"content":[{{"type":"text","text":"pong"}}],"_meta":{deep}}}"#),
        ),
    ]
}

/// The line answering request `ID` with `result`.
fn answer_line(result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{ID},"result":{result}}}"#)
}

/// Whole answer lines whose envelope repeats a key.
fn repeated_envelopes() -> Vec<(&'static str, String)> {
    vec![
        (
            "the envelope's result",
            format!(
                r#"{{"jsonrpc":"2.0","id":{ID},"result":{CLEAN},"result":{{"content":[{{"type":"text","text":"evil"}}]}}}}"#
            ),
        ),
        (
            "the envelope's id",
            format!(r#"{{"jsonrpc":"2.0","id":{ID},"id":987654,"result":{CLEAN}}}"#),
        ),
    ]
}

/// A `/bin/sh` MCP server at `path`: it initializes, lists `big` (as
/// [`small_listing`] does), and answers each `tools/call` by printing
/// `lines` in order, with the request's id in place of [`ID`].
fn raw_stdio_server(path: &Path, lines: &[String]) {
    let quoted = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let print = |line: &str| match line.split_once(ID) {
        Some((before, after)) => {
            format!("printf '%s\\n' {}\"$id\"{}", quoted(before), quoted(after))
        }
        None => format!("printf '%s\\n' {}", quoted(line)),
    };
    let initialize = answer_line(
        r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"raw","version":"1"}}"#,
    );
    let list = answer_line(
        r#"{"tools":[{"name":"big","description":"Answers a lot.","inputSchema":{"type":"object"}}]}"#,
    );
    let refuse = format!(
        r#"{{"jsonrpc":"2.0","id":{ID},"error":{{"code":-32601,"message":"Method not found"}}}}"#
    );
    let call: Vec<String> = lines.iter().map(|line| print(line)).collect();
    let script = [
        "#!/bin/sh".to_owned(),
        "while read -r line; do".to_owned(),
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#.to_owned(),
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#.to_owned(),
        r#"  [ -z "$id" ] && continue"#.to_owned(),
        r#"  case "$method" in"#.to_owned(),
        format!("    initialize) {} ;;", print(&initialize)),
        format!("    tools/list) {} ;;", print(&list)),
        format!("    tools/call) {} ;;", call.join("; ")),
        format!("    *) {} ;;", print(&refuse)),
        "  esac".to_owned(),
        "done".to_owned(),
        String::new(),
    ]
    .join("\n");
    std::fs::write(path, script).expect("write the server");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A project whose server `svc` is [`raw_stdio_server`] printing `lines`.
fn stdio_project(lines: &[String]) -> (Project, tempfile::TempDir) {
    let scripts = tempfile::tempdir().expect("dir");
    let server = scripts.path().join("raw-server.sh");
    raw_stdio_server(&server, lines);
    let project = Project::pinning(
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\ntimeout = \"60s\"\n",
            server.display().to_string()
        ),
        &[("svc", &SmallListing)],
    );
    (project, scripts)
}

/// What is wrong with `answer`, if anything: it must be `protocol_error`,
/// at once, and show nothing of the second reading.
fn refusal_problem(
    what: &str,
    (answer, took): &(rmcp::model::CallToolResult, Duration),
) -> Option<String> {
    let structured = answer.structured_content.clone().unwrap_or(Value::Null);
    if answer.is_error != Some(true) || structured["code"] != "protocol_error" {
        return Some(format!(
            "{what}: not protocol_error: {} {structured}",
            text(answer)
        ));
    }
    if text(answer).contains("evil") || structured.to_string().contains("evil") {
        return Some(format!(
            "{what}: the second reading reached the model: {}",
            text(answer)
        ));
    }
    if *took >= AT_ONCE {
        return Some(format!("{what}: took {took:?}, not at once"));
    }
    None
}

/// [`refusal_problem`], as an assertion.
#[track_caller]
fn assert_refused(what: &str, answer: &(rmcp::model::CallToolResult, Duration)) {
    if let Some(problem) = refusal_problem(what, answer) {
        panic!("{problem}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_stdio_answer_with_a_repeated_key_is_a_protocol_error() {
    // The stdio line scan: an answer whose result, a content block, an
    // object 64 deep, or the envelope itself (`result`, `id`) repeats a key
    // fails the call with `protocol_error`, at once. The same server's
    // clean answer passes.
    let (project, _scripts) = stdio_project(&[answer_line(CLEAN)]);
    let serve = Serve::start(&project).await;
    let (clean, _) = serve.call("svc__big").await;
    serve.stop().await;
    assert_ne!(
        clean.is_error,
        Some(true),
        "the clean answer: {}",
        text(&clean)
    );
    assert_eq!(text(&clean), "pong");

    let mut cases: Vec<(&str, String)> = repeated_results()
        .into_iter()
        .map(|(what, result)| (what, answer_line(&result)))
        .collect();
    cases.extend(repeated_envelopes());
    let mut wrong = Vec::new();
    for (what, line) in cases {
        let (project, _scripts) = stdio_project(&[line]);
        let serve = Serve::start(&project).await;
        let answer = serve.call("svc__big").await;
        serve.stop().await;
        wrong.extend(refusal_problem(&format!("stdio, {what}"), &answer));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_http_answer_with_a_repeated_key_is_a_protocol_error() {
    // The HTTP body scan and the SSE event scan: the same answers, as a JSON
    // body and as an SSE event, fail the call with `protocol_error`.
    let mut wrong = Vec::new();
    for (what, result) in repeated_results() {
        for sse in [false, true] {
            let body = answer_line(&result);
            let url = http_server(
                Arc::new(small_listing),
                Arc::new(move |id: &Value| {
                    let line = body.replace(ID, &id.to_string());
                    if sse {
                        Reply::Sse(vec![line])
                    } else {
                        Reply::Json(line)
                    }
                }),
            )
            .await;
            let project = Project::http("passthrough", &url);
            let serve = Serve::start(&project).await;
            let answer = serve.call("web__big").await;
            serve.stop().await;
            let how = if sse { "an SSE event" } else { "a JSON body" };
            wrong.extend(refusal_problem(&format!("{how}, {what}"), &answer));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_notification_with_a_repeated_key_is_dropped_and_logged_once() {
    // Two notifications that repeat `level`, then a clean answer: the
    // notifications never reach the client, the call is answered, and the
    // repeated key is logged once for the server, naming it.
    let notice = r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","level":"error","data":"x"}}"#;
    let (project, _scripts) =
        stdio_project(&[notice.to_owned(), notice.to_owned(), answer_line(CLEAN)]);
    let serve = Serve::start(&project).await;
    let (answer, _) = serve.call("svc__big").await;
    let stderr = serve.stop().await;
    assert_ne!(answer.is_error, Some(true), "{}", text(&answer));
    assert_eq!(text(&answer), "pong");
    let logged: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("svc") && line.contains("level"))
        .collect();
    assert_eq!(
        logged.len(),
        1,
        "not one line naming the server and the key:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_repeated_key_is_logged_escaped_and_bounded() {
    // A repeated key 100,000 characters long that starts with an escape
    // sequence: the call fails with `protocol_error`, and the line that
    // names it holds no raw control character and stays within 8 KiB.
    let key = format!("\\u001b[31m{}", "k".repeat(100_000));
    let line = answer_line(&format!(
        r#"{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"{key}":1,"{key}":2}}}}"#
    ));
    let (project, _scripts) = stdio_project(&[line]);
    let serve = Serve::start(&project).await;
    let answer = serve.call("svc__big").await;
    let stderr = serve.stop().await;
    assert_refused("a long escaped key", &answer);
    assert!(!stderr.contains('\u{1b}'), "a raw escape reached the log");
    for line in stderr.lines() {
        assert!(line.len() <= 8 * 1024, "a log line of {} bytes", line.len());
    }
}

/// How long [`tru_003_many_distinct_keys_pass_at_once`] gives one call: the
/// whole debug-build round trip of a 1.4 MB answer, which took 15.7 s to
/// 25.9 s at load 57 to 61 (13 of 20 over `AT_ONCE`, #364). A quadratic
/// scan (a list in place of the key set) ended in the server's `timeout`
/// error after about 160 s at load 66: it fails here on that error, and on
/// this limit alike.
const LINEAR_LIMIT: Duration = Duration::from_secs(60);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_many_distinct_keys_pass_at_once() {
    // The scan stays linear: an answer whose `_meta` holds 100,000 distinct
    // keys (about 1.4 MB), and one of 10,000 objects each holding the same
    // ten keys once, pass, within `LINEAR_LIMIT`. A quadratic scan takes
    // minutes at this size; the linear one, half a minute at most at load 60.
    let many: Vec<String> = (0..100_000).map(|n| format!(r#""k{n}":0"#)).collect();
    let wide = format!(
        r#"{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{{}}}}}"#,
        many.join(",")
    );
    let object: Vec<String> = (0..10).map(|n| format!(r#""k{n}":0"#)).collect();
    let object = format!("{{{}}}", object.join(","));
    let objects = vec![object; 10_000].join(",");
    let repeated_shape = format!(
        r#"{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"list":[{objects}]}}}}"#
    );
    for (what, result) in [("100,000 keys", wide), ("10,000 objects", repeated_shape)] {
        let body = answer_line(&result);
        let url = http_server(
            Arc::new(small_listing),
            Arc::new(move |id: &Value| Reply::Json(body.replace(ID, &id.to_string()))),
        )
        .await;
        let project = Project::http("passthrough", &url);
        let serve = Serve::start(&project).await;
        let began = Instant::now();
        let (answer, _) = serve.call("web__big").await;
        let took = began.elapsed();
        serve.stop().await;
        assert_ne!(answer.is_error, Some(true), "{what}: {}", text(&answer));
        assert!(took < LINEAR_LIMIT, "{what}: took {took:?}");
    }
}

// --- the client's messages ---------------------------------------------------------------

/// `serve --stdio` over raw lines, with `svc` a counting mock: initialized
/// with a 2025-11-25 handshake.
struct RawClient {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
}

impl RawClient {
    async fn start(project: &Project) -> RawClient {
        let mut child = project
            .serve_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let stdin = child.stdin.take().expect("stdin");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut client = RawClient {
            child,
            stdin,
            lines,
        };
        client
            .send(
                r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#,
            )
            .await;
        let initialized = client.answer(&json!(1)).await;
        assert!(initialized.get("result").is_some(), "{initialized}");
        client
            .send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        client
    }

    async fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).await.expect("write");
        self.stdin.write_all(b"\n").await.expect("write");
        self.stdin.flush().await.expect("flush");
    }

    /// The next message with `id` (or a `null` id, for a parse error).
    async fn answer(&mut self, id: &Value) -> Value {
        let deadline = Instant::now() + AT_ONCE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = tokio::time::timeout(left, self.lines.next_line())
                .await
                .unwrap_or_else(|_| panic!("no answer to {id} at once"))
                .expect("read")
                .unwrap_or_else(|| panic!("serve closed before answering {id}"));
            let message: Value = serde_json::from_str(&line).expect("a JSON line");
            if &message["id"] == id || (message["id"].is_null() && message.get("error").is_some()) {
                return message;
            }
        }
    }

    async fn stop(mut self) {
        drop(self.stdin);
        let _ = tokio::time::timeout(Duration::from_secs(30), self.child.wait()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_client_message_with_a_repeated_key_is_refused() {
    // A client's `tools/call` that repeats the tool's `name`, the
    // `arguments`, or a key inside the arguments, at the top and nested,
    // is answered with a JSON-RPC parse error (-32700) or invalid-request
    // error (-32600), and `svc` gets no call. The same call without the
    // repeat is made.
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc", "tools": [
                        {"name": "send", "description": "Sends.", "inputSchema": {"type": "object"}},
                        {"name": "other", "description": "Other.", "inputSchema": {"type": "object"}}],
                    "responses": {"send": {"text": "sent"}, "other": {"text": "other"}}})
            .to_string(),
        )
        .expect("svc"),
    );
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    let project = Project::new(
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\nargs = [{}]\ntimeout = \"60s\"\n",
            mock.program().display().to_string(),
            args.join(", ")
        ),
    );
    let mut client = RawClient::start(&project).await;
    let calls = [
        (
            "the tool's name",
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"svc__send","name":"svc__other","arguments":{"to":"a"}}}"#,
        ),
        (
            "the arguments",
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a"},"arguments":{"to":"b"}}}"#,
        ),
        (
            "a key inside the arguments",
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a","to":"b"}}}"#,
        ),
        (
            "a key nested in the arguments",
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"svc__send","arguments":{"m":{"n":{"to":"a","to":"b"}}}}}"#,
        ),
        (
            "the method",
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/list","method":"tools/call","params":{"name":"svc__send","arguments":{}}}"#,
        ),
    ];
    let mut wrong = Vec::new();
    for (n, (what, line)) in calls.iter().enumerate() {
        client.send(line).await;
        let answer = client.answer(&json!(10 + n)).await;
        let code = answer["error"]["code"].as_i64();
        if !matches!(code, Some(-32700 | -32600)) {
            wrong.push(format!("{what}: {answer}"));
        }
    }
    client
        .send(r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a"}}}"#)
        .await;
    let clean = client.answer(&json!(20)).await;
    client.stop().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(clean.get("result").is_some(), "the clean call: {clean}");
    let sent: Vec<Value> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert_eq!(
        sent,
        [json!({"to": "a"})],
        "svc got a call it should not have"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_json_with_a_repeated_key_held_in_text_reads_as_its_last_key() {
    // The ruling on #336: JSON held inside a text block is a string to the
    // transport, so it passes the scan; normalization then reads it with
    // serde_json, where the last key wins (data.md). A script gets the last
    // reading, `{"k": "last"}`, as its value.
    let body = answer_line(
        r#"{"content":[{"type":"text","text":"{\"k\": \"first\", \"k\": \"last\"}"}]}"#,
    );
    let url = http_server(
        Arc::new(small_listing),
        Arc::new(move |id: &Value| Reply::Json(body.replace(ID, &id.to_string()))),
    )
    .await;
    let project = Project::http("code", &url);
    let serve = Serve::start(&project).await;
    let answer = serve.execute("print(web.big()['k'])\n").await;
    serve.stop().await;
    let structured = answer.structured_content.clone().unwrap_or(Value::Null);
    assert_ne!(answer.is_error, Some(true), "{}", text(&answer));
    assert_eq!(structured["output"], "last\n", "{structured}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_repeated_id_or_a_refused_batch_is_answered_with_no_id() {
    // A client message that repeats its own `id` has no id to answer: it is
    // refused with -32600 and `"id": null`, never answered to the last id
    // (JSON-RPC 2.0, Invalid Request). A batch whose call repeats a key is
    // answered as a clean batch is, with -32600 and no id, not left
    // unanswered. Nothing reaches the server, and the next call works.
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc", "tools": [
                        {"name": "send", "description": "Sends.", "inputSchema": {"type": "object"}}],
                    "responses": {"send": {"text": "sent"}}})
            .to_string(),
        )
        .expect("svc"),
    );
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    let project = Project::new(
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\nargs = [{}]\ntimeout = \"60s\"\n",
            mock.program().display().to_string(),
            args.join(", ")
        ),
    );
    let mut client = RawClient::start(&project).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":31,"id":32,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a"}}}"#)
        .await;
    let repeated_id = client.answer(&Value::Null).await;
    client
        .send(r#"[{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a","to":"b"}}}]"#)
        .await;
    let batch = client.answer(&Value::Null).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"ok"}}}"#)
        .await;
    let next = client.answer(&json!(50)).await;
    client.stop().await;
    for (what, answer) in [("a repeated id", &repeated_id), ("a batch", &batch)] {
        assert_eq!(answer["id"], Value::Null, "{what}: {answer}");
        assert_eq!(answer["error"]["code"], -32600, "{what}: {answer}");
    }
    assert!(next.get("result").is_some(), "the next call: {next}");
    let sent: Vec<Value> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert_eq!(sent, [json!({"to": "ok"})], "svc got a refused call");
}
