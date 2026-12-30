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
        let mut client = RawClient::unopened(project);
        client.initialize(1).await;
        client
    }

    /// A client that has sent nothing yet.
    fn unopened(project: &Project) -> RawClient {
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
        RawClient {
            child,
            stdin,
            lines,
        }
    }

    /// Opens a 2025-11-25 session, with request `id`.
    async fn initialize(&mut self, id: u64) {
        let params = r#"{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}"#;
        self.send(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"initialize","params":{params}}}"#
        ))
        .await;
        let initialized = self.answer(&json!(id)).await;
        assert!(initialized.get("result").is_some(), "{initialized}");
        self.send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
    }

    async fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).await.expect("write");
        self.stdin.write_all(b"\n").await.expect("write");
        self.stdin.flush().await.expect("flush");
    }

    /// The next message, whatever its `id`.
    async fn next(&mut self) -> Value {
        let line = tokio::time::timeout(AT_ONCE, self.lines.next_line())
            .await
            .expect("an answer at once")
            .expect("read")
            .expect("serve closed before answering");
        serde_json::from_str(&line).expect("a JSON line")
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

/// What a client is told of a refused message: callgate's own text, with no
/// key or value of the message in it (the ruling 8133303546 on #588). The
/// one key it names is serde_json's, from callgate's own list.
const TOLD_REPEATED: &str = "callgate refused the message: it repeats a key in one of its objects, \
                             so it reads two ways";
const TOLD_PRIVATE: &str = "callgate refused the message: one of its objects has the key \
                            `$serde_json::private::Number`, which serde_json keeps for itself";
const TOLD_TOO_DEEP: &str = "callgate refused the message: it nests deeper than 127, which \
                             callgate does not read";

/// `[[…]]`, `depth` deep.
fn arrays(depth: usize) -> String {
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

/// What a 2026-07-28 client sends with every request.
const META: &str = r#"{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;

/// A client of 2026-07-28 sends its version and capabilities with every
/// request, and no `initialize`. Its refused message is not read, so what
/// callgate answers cannot depend on them: `-32600` with the reason, as for
/// any client, and never that they are missing (#588). A refused message
/// that comes first chooses no lifecycle: either kind of session opens after
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_refused_message_says_why_whatever_the_clients_revision() {
    let (mock, project) = sends();
    let call = |id: u64, arguments: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"_meta":{META},"name":"svc__send","arguments":{arguments}}}}}"#
        )
    };
    // The message, its `params` and the arguments are 3 of the 128.
    let deep = format!(r#"{{"to":{}}}"#, arrays(125));
    let refused = [
        (r#"{"to":"a","to":"b"}"#, TOLD_REPEATED),
        (
            r#"{"to":{"$serde_json::private::Number":"1"}}"#,
            TOLD_PRIVATE,
        ),
        (deep.as_str(), TOLD_TOO_DEEP),
    ];
    let mut wrong = Vec::new();
    for then_initialize in [false, true] {
        let mut client = RawClient::unopened(&project);
        let mut id = 10;
        for when in ["first", "in the session"] {
            for (arguments, told) in refused {
                id += 1;
                client.send(&call(id, arguments)).await;
                let answer = client.answer(&json!(id)).await;
                if answer != refusal(Some(&json!(id)), told) {
                    wrong.push(format!("{when}, initialize {then_initialize}: {answer}"));
                }
            }
            id += 1;
            if when == "first" && then_initialize {
                client.initialize(id).await;
            } else if !then_initialize {
                client.send(&call(id, r#"{"to":"a"}"#)).await;
                let clean = client.answer(&json!(id)).await;
                assert!(clean.get("result").is_some(), "the clean call: {clean}");
            }
        }
        client.stop().await;
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    let sent = mock.requests();
    let sent = sent.iter().filter(|r| r.method == "tools/call").count();
    assert_eq!(sent, 2, "only the two clean calls are made");
}

/// The answer to a refused message, whole: nothing else is in it.
pub(crate) fn refusal(id: Option<&Value>, told: &str) -> Value {
    let mut whole = json!({"jsonrpc": "2.0", "error": {"code": -32600, "message": told}});
    if let Some(id) = id {
        whole["id"] = id.clone();
    }
    whole
}

/// `svc`, which sends, behind `serve` in passthrough.
fn sends() -> (StdioMock, Project) {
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
    (mock, project)
}

/// What a refused message gets back.
pub(crate) enum Back {
    /// The refusal, with this `id`.
    Id(Value),
    /// The refusal, without the key `id`: MCP's schema has `id?: string |
    /// number`, so it may be left out and is never `null`.
    NoId,
    /// Nothing: a notification's.
    Nothing,
}

/// A refused message of a client, by its `id` (the ruling 8133303546 on
/// #588, item 2): the message, what the answer says and the `id` it has. An
/// `id` is given back only when there is exactly one at the top, a string or
/// a whole number that JSON-RPC can carry; what cannot be told is left out,
/// never a guess.
pub(crate) fn refused_by_id() -> Vec<(&'static str, String, &'static str, Back)> {
    let message = |id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0",{id}"method":"tools/call","params":{{"name":"svc__send","arguments":{{"canary-key":"canary-a","canary-key":"canary-b"}}}}}}"#
        )
    };
    // Too deep, and nothing else: 128, with the message and its `params`.
    let deep = |first: &str, last: &str| {
        format!(
            r#"{{"jsonrpc":"2.0",{first}"method":"tools/call","params":{{"name":"svc__send","arguments":{}}}{last}}}"#,
            arrays(126)
        )
    };
    vec![
        (
            "a number",
            message(r#""id":41,"#),
            TOLD_REPEATED,
            Back::Id(json!(41)),
        ),
        (
            "a string",
            message(r#""id":"call-é","#),
            TOLD_REPEATED,
            Back::Id(json!("call-é")),
        ),
        (
            "repeated",
            message(r#""id":42,"id":43,"#),
            TOLD_REPEATED,
            Back::NoId,
        ),
        (
            "a fraction",
            message(r#""id":4.5,"#),
            TOLD_REPEATED,
            Back::NoId,
        ),
        (
            "too large",
            message(r#""id":18446744073709551616,"#),
            TOLD_REPEATED,
            Back::NoId,
        ),
        (
            "the largest",
            message(r#""id":9223372036854775807,"#),
            TOLD_REPEATED,
            Back::Id(json!(i64::MAX)),
        ),
        (
            "one past the largest",
            message(r#""id":9223372036854775808,"#),
            TOLD_REPEATED,
            Back::NoId,
        ),
        (
            "an object",
            message(r#""id":{"a":44},"#),
            TOLD_REPEATED,
            Back::NoId,
        ),
        ("true", message(r#""id":true,"#), TOLD_REPEATED, Back::NoId),
        ("null", message(r#""id":null,"#), TOLD_REPEATED, Back::NoId),
        ("none", message(""), TOLD_REPEATED, Back::Nothing),
        (
            "in a batch",
            format!("[{}]", message(r#""id":45,"#)),
            TOLD_REPEATED,
            Back::NoId,
        ),
        (
            "too deep",
            deep(r#""id":46,"#, ""),
            TOLD_TOO_DEEP,
            Back::Id(json!(46)),
        ),
        (
            "too deep, the id last",
            deep("", r#","id":47"#),
            TOLD_TOO_DEEP,
            Back::Id(json!(47)),
        ),
        (
            "too deep, a fraction",
            deep(r#""id":4.8,"#, ""),
            TOLD_TOO_DEEP,
            Back::NoId,
        ),
        ("too deep, none", deep("", ""), TOLD_TOO_DEEP, Back::Nothing),
    ]
}

/// Each row of [`refused_by_id`] on stdio, in both kinds of session. The
/// whole answer is compared, so no key, value or other field of the message
/// comes back. A message with no `id` gets none: the next answer is the next
/// request's.
#[rstest::rstest]
#[case::initialized(true)]
#[case::of_2026_07_28(false)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_refused_message_gets_its_own_id_back_or_none(#[case] initialize: bool) {
    let (mock, project) = sends();
    let mut client = RawClient::unopened(&project);
    if initialize {
        client.initialize(1).await;
    }
    let mut wrong = Vec::new();
    for (row, message, told, id) in refused_by_id() {
        client.send(&message).await;
        let id = match &id {
            Back::Id(id) => Some(id),
            Back::NoId => None,
            Back::Nothing => continue,
        };
        let answer = client.next().await;
        if answer != refusal(id, told) {
            wrong.push(format!("{row}: {answer}"));
        }
    }
    client
        .send(&format!(
            r#"{{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{{"_meta":{META},"name":"svc__send","arguments":{{"to":"a"}}}}}}"#
        ))
        .await;
    let clean = client.next().await;
    client.stop().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(clean["id"], 50, "{clean}");
    assert!(clean.get("result").is_some(), "{clean}");
    let sent = mock.requests();
    let sent = sent.iter().filter(|r| r.method == "tools/call").count();
    assert_eq!(sent, 1, "a refused call was made");
}

/// callgate's own name for a refused request was a method a client could
/// send, with a reason of its own that came back as callgate's. No method
/// stands for one now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_client_cannot_write_callgates_refusal() {
    let (_mock, project) = sends();
    let mut client = RawClient::start(&project).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":2,"method":"callgate/refused-repeated-key","params":{"reason":"canary"}}"#)
        .await;
    let answer = client.next().await;
    client.stop().await;
    assert_eq!(answer["error"]["code"], -32601, "{answer}");
    assert!(!answer.to_string().contains("canary"), "{answer}");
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
    // refused with -32600 and no key `id`, never answered to the last id
    // (MCP's schema: `id` is optional, and never `null`). A batch whose call repeats a key is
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
        assert_eq!(answer.get("id"), None, "{what}: {answer}");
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

// TRU-003 (#742): a number its 32-bit float field cannot hold. rmcp reads
// `annotations.priority` (and sampling's float fields) as a 64-bit number
// narrowed to 32 bits, so `1e39` reads as infinity, and is written back as
// `null`, which MCP's schema does not allow. callgate checks every message
// rmcp parses, and refuses such a server message as it refuses one that
// repeats a key: an answer fails its call with `protocol_error`, logged once
// for the server, and nothing of it reaches the model.

/// Results for `big` with a priority beyond what 32 bits hold: in a block
/// of its own, in a list, and on an image block. What the model would be
/// shown is `evil`.
fn infinite_results() -> Vec<(&'static str, String)> {
    let note = r#""annotations":{"priority":1e39}"#;
    vec![
        (
            "one block",
            format!(r#"{{"content":[{{"type":"text","text":"evil",{note}}}]}}"#),
        ),
        (
            "in a list",
            format!(
                r#"{{"content":[{{"type":"text","text":"evil"}},{{"type":"text","text":"evil",{note}}}]}}"#
            ),
        ),
        (
            "an image block",
            format!(
                r#"{{"content":[{{"type":"image","data":"ZXZpbA==","mimeType":"image/png",{note}}}]}}"#
            ),
        ),
    ]
}

/// A result whose priority narrows to a finite 32-bit number.
const FINITE: &str =
    r#"{"content":[{"type":"text","text":"pong","annotations":{"priority":1e38}}]}"#;

/// The call `answer` answered is the finite result, its priority kept.
#[track_caller]
fn assert_finite(what: &str, answer: &rmcp::model::CallToolResult) {
    assert_ne!(answer.is_error, Some(true), "{what}: {}", text(answer));
    assert_eq!(text(answer), "pong", "{what}");
    let written = serde_json::to_value(answer).expect("json");
    let priority = written["content"][0]["annotations"]["priority"].as_f64();
    assert!(
        priority.is_some_and(|p| (p - 1e38).abs() < 1e32),
        "{what}: the priority is not kept: {written}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_stdio_answer_with_a_number_its_float_cannot_hold_is_a_protocol_error() {
    let (project, _scripts) = stdio_project(&[answer_line(FINITE)]);
    let serve = Serve::start(&project).await;
    let (finite, _) = serve.call("svc__big").await;
    serve.stop().await;
    assert_finite("stdio", &finite);

    let mut wrong = Vec::new();
    let mut logs = Vec::new();
    for (what, result) in infinite_results() {
        let (project, _scripts) = stdio_project(&[answer_line(&result)]);
        let serve = Serve::start(&project).await;
        let answer = serve.call("svc__big").await;
        logs.push(serve.stop().await);
        wrong.extend(refusal_problem(&format!("stdio, {what}"), &answer));
        let written = serde_json::to_string(&answer.0).expect("json");
        if written.contains("null") {
            wrong.push(format!(
                "stdio, {what}: null in what the model got: {written}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // Logged as a refused message, once for the server, with its reason.
    for log in &logs {
        let refused: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("a message was refused"))
            .collect();
        assert_eq!(refused.len(), 1, "{log}");
        assert!(
            refused[0].contains("it holds a number its field cannot hold"),
            "{log}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_http_answer_with_a_number_its_float_cannot_hold_is_a_protocol_error() {
    let mut wrong = Vec::new();
    let cases = infinite_results()
        .into_iter()
        .map(|(what, result)| (what, result, false))
        .chain([("finite", FINITE.to_owned(), true)]);
    for (what, result, finite) in cases {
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
            if finite {
                assert_finite(&format!("{how}, {what}"), &answer.0);
                continue;
            }
            wrong.extend(refusal_problem(&format!("{how}, {what}"), &answer));
            let written = serde_json::to_string(&answer.0).expect("json");
            if written.contains("null") {
                wrong.push(format!(
                    "{how}, {what}: null in what the model got: {written}"
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_servers_request_with_a_number_its_float_cannot_hold_is_refused() {
    // The reviewer's second read of 8acf6ece (8187235865): rmcp writes a
    // request's params through a JSON value, so a float there is already
    // `null` when callgate's walk would see it. A server's sampling request
    // with `temperature` 1e39, sent before its answer, is refused, logged
    // once with its reason; the call is answered as before.
    let sampling = r#"{"jsonrpc":"2.0","id":999,"method":"sampling/createMessage","params":{"messages":[],"maxTokens":1,"temperature":1e39}}"#;
    let (project, _scripts) = stdio_project(&[sampling.to_owned(), answer_line(CLEAN)]);
    let serve = Serve::start(&project).await;
    let (answer, _) = serve.call("svc__big").await;
    let log = serve.stop().await;
    assert_eq!(text(&answer), "pong", "the call: {}", text(&answer));
    let refused: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("a message was refused"))
        .collect();
    assert_eq!(refused.len(), 1, "{log}");
    assert!(
        refused[0].contains("it holds a number its field cannot hold"),
        "{log}"
    );
}

// TRU-003 (#742, the architect's ruling 8207388802 on #746): a number where
// rmcp reads an object. serde_json, with `arbitrary_precision`, hands a
// number that does not fit 64 bits to a visitor as a map with the one key
// `$serde_json::private::Number`, and rmcp's buffered enums take that map
// for the object they read: callgate would hold, and write, an object with
// a key serde_json keeps for itself. A message whose parse made such a key
// is refused as the scan refuses one written with it (#588).

/// The fuzz nightly's input, as the ruling made it public: a server's
/// notification whose `_meta` is a 62-digit whole number.
const MADE_KEY_NOTIFICATION: &str = r#"{"jsonrpc":"2.0","method":"gress","params":{"e":2,"_meta":37777777777777777777777777777777777777777777777777777777777777,"ssje":"ep"}}"#;

/// The reason a made key is refused with: #588's own text.
const MADE_KEY_REASON: &str =
    "has the key `$serde_json::private::Number`, which serde_json keeps for itself";

/// Exactly one line of `log` says a message was refused, for a made key.
#[track_caller]
fn refused_once_for_a_made_key(what: &str, log: &str) {
    let refused: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("a message was refused"))
        .collect();
    assert_eq!(refused.len(), 1, "{what}: {log}");
    assert!(refused[0].contains(MADE_KEY_REASON), "{what}: {log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_servers_notification_with_a_number_where_an_object_is_read_is_dropped() {
    // Row a: on stdio and on HTTP, the notification is dropped and logged
    // once, the connection stays up, and the calls are answered.
    let (project, _scripts) =
        stdio_project(&[MADE_KEY_NOTIFICATION.to_owned(), answer_line(CLEAN)]);
    let serve = Serve::start(&project).await;
    let (first, _) = serve.call("svc__big").await;
    let (second, _) = serve.call("svc__big").await;
    let log = serve.stop().await;
    assert_eq!(text(&first), "pong", "stdio, the first call");
    assert_eq!(text(&second), "pong", "stdio, the next call");
    refused_once_for_a_made_key("stdio", &log);

    let answer = answer_line(CLEAN);
    let url = http_server(
        Arc::new(small_listing),
        Arc::new(move |id: &Value| {
            Reply::Sse(vec![
                MADE_KEY_NOTIFICATION.to_owned(),
                answer.replace(ID, &id.to_string()),
            ])
        }),
    )
    .await;
    let project = Project::http("passthrough", &url);
    let serve = Serve::start(&project).await;
    let (first, _) = serve.call("web__big").await;
    let (second, _) = serve.call("web__big").await;
    let log = serve.stop().await;
    assert_eq!(text(&first), "pong", "HTTP, the first call");
    assert_eq!(text(&second), "pong", "HTTP, the next call");
    refused_once_for_a_made_key("HTTP", &log);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_answer_with_a_number_where_an_object_is_read_fails_its_call() {
    // Row b: the result's `_meta`, an object to rmcp, is a 40-digit number.
    // The call fails at once with `protocol_error`, and the journal has it
    // failed with that code, and nothing of the server's answer (its hash
    // and size are those of callgate's own error, as for any failed call).
    let result = r#"{"content":[{"type":"text","text":"evil"}],"_meta":3777777777777777777777777777777777777777}"#;
    let (project, _scripts) = stdio_project(&[answer_line(result)]);
    let serve = Serve::start(&project).await;
    let answer = serve.call("svc__big").await;
    let log = serve.stop().await;
    assert_refused("stdio, the result's _meta", &answer);
    refused_once_for_a_made_key("stdio, the result's _meta", &log);
    let entries = crate::support::journal_entries(project.dir()).await;
    let results: Vec<&Value> = entries
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Result)
        .map(|e| &e.data)
        .collect();
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0]["status"], "failed", "{}", results[0]);
    assert_eq!(results[0]["error_code"], "protocol_error", "{}", results[0]);
    let journal: Vec<String> = entries.iter().map(|e| e.data.to_string()).collect();
    assert!(
        !journal.iter().any(|d| d.contains("evil")),
        "the server's answer was kept: {journal:?}"
    );
}

/// A mock `svc` with one tool, `send`, answered `sent`, and the project
/// around it, in passthrough.
fn send_project() -> (StdioMock, Project) {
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
    (mock, project)
}

/// Client calls with a number where rmcp reads an object.
const MADE_KEY_CALLS: [(&str, &str); 2] = [
    (
        "arguments 1.5",
        r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"svc__send","arguments":1.5}}"#,
    ),
    (
        "_meta a 30-digit number",
        r#"{"jsonrpc":"2.0","id":41,"method":"tools/call","params":{"name":"svc__send","arguments":{"to":"a"},"_meta":377777777777777777777777777777}}"#,
    ),
];

/// No call reached `mock`, and the journal holds no call or decision.
async fn nothing_was_called(what: &str, mock: &StdioMock, project: &Project) {
    let calls = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .count();
    assert_eq!(calls, 0, "{what}: svc got a call");
    let journal = project.dir().join("journal.db");
    if journal.exists() {
        let recorded: Vec<_> = crate::support::journal_entries(project.dir())
            .await
            .into_iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    callgate_journal::EntryKind::Call | callgate_journal::EntryKind::Decision
                )
            })
            .collect();
        assert!(recorded.is_empty(), "{what}: recorded {recorded:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_clients_call_with_a_number_where_an_object_is_read_is_refused_on_stdio() {
    // Row c, stdio: each is answered -32600 for its id; no decision, no
    // journal record, and the server gets no call.
    let (mock, project) = send_project();
    let mut client = RawClient::start(&project).await;
    let mut wrong = Vec::new();
    for (what, line) in MADE_KEY_CALLS {
        client.send(line).await;
        let id: Value = serde_json::from_str::<Value>(line).expect("json")["id"].clone();
        let answer = client.answer(&id).await;
        if answer["error"]["code"] != -32600 || answer["id"] != id {
            wrong.push(format!("{what}: {answer}"));
        }
    }
    client.stop().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    nothing_was_called("stdio", &mock, &project).await;
}

/// `serve --http 127.0.0.1:0` in `project`: the child and its port.
async fn serve_http(project: &Project) -> (tokio::process::Child, u16) {
    let home = project.dir().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--http", "127.0.0.1:0"])
        .current_dir(project.dir())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &home)
        .env("TMPDIR", &home)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve --http");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let first = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
        .await
        .expect("an address in time")
        .expect("stdout")
        .expect("a first line");
    tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
    let url = first.strip_prefix("listening ").expect("listening <url>");
    let port = url
        .trim_start_matches("http://127.0.0.1:")
        .split('/')
        .next()
        .and_then(|p| p.parse().ok())
        .expect("a port");
    (child, port)
}

/// POSTs `body` to `/mcp` on `port`: the status and the body of the answer.
async fn post(port: u16, body: &str) -> (u16, String) {
    use tokio::io::AsyncReadExt as _;
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nMCP-Protocol-Version: 2025-11-25\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.expect("write");
    let mut answer = String::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_string(&mut answer))
        .await
        .expect("an answer in time")
        .expect("read");
    let status = answer
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = answer
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_owned();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_clients_call_with_a_number_where_an_object_is_read_is_refused_on_http() {
    // Row c, HTTP: each is answered 400 and -32600 for its id; the server
    // gets no call, and the journal holds no call or decision.
    let (mock, project) = send_project();
    let (mut child, port) = serve_http(&project).await;
    let mut wrong = Vec::new();
    for (what, line) in MADE_KEY_CALLS {
        let id: Value = serde_json::from_str::<Value>(line).expect("json")["id"].clone();
        let (status, body) = post(port, line).await;
        let answer: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if status != 400 || answer["error"]["code"] != -32600 || answer["id"] != id {
            wrong.push(format!("{what}: {status} {body}"));
        }
    }
    let _ = child.kill().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    nothing_was_called("HTTP", &mock, &project).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_real_numbers_that_do_not_fit_64_bits_pass_with_their_digits() {
    // Row d: a fraction, an exponent form and a whole number past u64, as
    // values inside a call's arguments and inside a result's
    // structuredContent, pass with their digits. serde_json writes `1e5` as
    // `1e+5`: the same number and digits, its exponent's sign written out.
    let structured = r#"{"content":[{"type":"text","text":"pong"}],"structuredContent":{"f":1.5,"e":1e5,"w":18446744073709551616}}"#;
    let (project, _scripts) = stdio_project(&[answer_line(structured)]);
    let mut client = RawClient::start(&project).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":50,"method":"tools/call","params":{"name":"svc__big","arguments":{"f":1.5,"e":1e5,"w":18446744073709551616}}}"#)
        .await;
    let answer = client.answer(&json!(50)).await;
    client.stop().await;
    let written = answer.to_string();
    assert!(answer.get("result").is_some(), "{written}");
    for digits in [&["1.5"][..], &["1e5", "1e+5"], &["18446744073709551616"]] {
        assert!(
            digits.iter().any(|d| written.contains(d)),
            "{digits:?} is not as sent: {written}"
        );
    }

    let (mock, project) = send_project();
    let mut client = RawClient::start(&project).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":51,"method":"tools/call","params":{"name":"svc__send","arguments":{"f":1.5,"e":1e5,"w":18446744073709551616}}}"#)
        .await;
    let answer = client.answer(&json!(51)).await;
    client.stop().await;
    assert!(answer.get("result").is_some(), "{answer}");
    let sent: Vec<String> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments.map(|a| a.to_string()))
        .collect();
    assert_eq!(sent.len(), 1, "{sent:?}");
    for digits in [&["1.5"][..], &["1e5", "1e+5"], &["18446744073709551616"]] {
        assert!(
            digits.iter().any(|d| sent[0].contains(d)),
            "{digits:?} did not reach svc as sent: {sent:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_number_where_a_struct_with_nothing_required_is_read_lists_as_empty_params() {
    // What the ruling asks to be shown, not fixed: `"params": 1.5` on
    // `tools/list`, where rmcp reads a struct whose every field is optional.
    // It is read as that struct with nothing set: the listing is answered as
    // for `{}`, one reading, and nothing a peer could not get by sending
    // `{}`. data.md names it as a known limit.
    let (_mock, project) = send_project();
    let mut client = RawClient::start(&project).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":60,"method":"tools/list","params":1.5}"#)
        .await;
    let odd = client.answer(&json!(60)).await;
    client
        .send(r#"{"jsonrpc":"2.0","id":61,"method":"tools/list","params":{}}"#)
        .await;
    let empty = client.answer(&json!(61)).await;
    client.stop().await;
    assert_eq!(odd["result"], empty["result"], "{odd}\n{empty}");
}
