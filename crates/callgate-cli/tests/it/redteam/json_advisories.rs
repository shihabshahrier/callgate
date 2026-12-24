//! TRU-002, #331: `serde_json`'s advisories of December 2026 do not reach
//! callgate, on this lock or on any later one that moves back.
//!
//! - RUSTSEC-2026-0650 (and -0649, the same key): an object nested through
//!   the private key `$serde_json::private::RawValue` got past the parser's
//!   depth limit of 128, so a deep enough one overflowed the stack.
//! - RUSTSEC-2026-0659: a `bool` map key could give an error message that is
//!   not UTF-8.
//!
//! The payloads arrive where callgate reads JSON from outside: a downstream
//! tool's result, an approval answer on the callback, and a meta-tool's
//! arguments from the client. Each is refused with the error that path
//! already gives for input that is too deep or not valid, the process stays
//! up, and the next ordinary call on the same session succeeds. Nothing
//! callgate writes about it (its answers, the journal) holds bytes that are
//! not UTF-8. The same payloads seed the fuzz targets of those inputs
//! (`fuzz/seeds/*/bool_key_not_utf8`, and `*/rawvalue_depth_bomb`, 1,800
//! deep). The two targets behind callgate's scan (`server_messages`,
//! `client_messages`) skip what it refuses, so theirs is
//! `rawvalue_depth_127`: the deepest the scan passes, for serde_json to
//! read.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use crate::approval_flows::{
    answer, call_in_background, callback_setup, free_port, now_s, post, receiver, signature, stop,
    text as answer_text,
};
use crate::message_bound::{AT_ONCE, Project, Serve, text};

/// The private key RUSTSEC-2026-0650's payload nests through.
const RAW_VALUE_KEY: &str = "$serde_json::private::RawValue";
/// How deep the bomb is on stdio: past any stack a worker thread has if the
/// depth limit were not held (about 3.6 MB), and within the 16 MiB a stdio
/// message may have, so it reaches the parser.
const STDIO_DEPTH: usize = 100_000;
/// How deep the bomb is in an approval answer: the deepest that fits the
/// callback's 64 KiB, so it reaches the answer parser.
const CALLBACK_DEPTH: usize = 1_800;

/// An object `depth` objects deep through [`RAW_VALUE_KEY`], `true` at the
/// bottom.
fn raw_value_bomb(depth: usize) -> String {
    let open = format!("{{\"{RAW_VALUE_KEY}\":");
    let mut bomb = String::with_capacity(depth * (open.len() + 1) + 4);
    for _ in 0..depth {
        bomb.push_str(&open);
    }
    bomb.push_str("true");
    for _ in 0..depth {
        bomb.push('}');
    }
    bomb
}

/// RUSTSEC-2026-0659's payload: an object whose key, where a `bool` key
/// would be read, holds a byte that is not UTF-8.
const NOT_UTF8_KEY: &[u8] = b"{\"tr\xffue\":true}";

/// What `serve` wrote to its stderr must show no crash.
#[track_caller]
fn assert_no_crash(what: &str, stderr: &str) {
    for sign in ["panicked", "stack overflow", "has overflowed its stack"] {
        assert!(
            !stderr.contains(sign),
            "{what}: serve's stderr says {sign:?}:\n{stderr}"
        );
    }
}

// --- a downstream tool's result ---------------------------------------------------------

/// The pinned listing of [`raw_server`]: `bomb` and `ping`.
struct RawTools;

fn raw_tool(name: &str) -> Value {
    json!({"name": name, "description": format!("The {name} tool."),
           "inputSchema": {"type": "object"}})
}

impl callgate_testkit::home::Listing for RawTools {
    fn listed_tools(&self) -> Vec<rmcp::model::Tool> {
        ["bomb", "ping"]
            .iter()
            .map(|name| serde_json::from_value(raw_tool(name)).expect("a tool"))
            .collect()
    }
}

/// A `/bin/sh` MCP server in `dir` with the tools of [`RawTools`]: a call
/// to `bomb` is answered with `result`, bytes as they are; a call to
/// `ping` with "pong".
fn raw_server(dir: &Path, result: &[u8]) -> PathBuf {
    let tail = dir.join("bomb-answer");
    let mut answer = b",\"result\":".to_vec();
    answer.extend_from_slice(result);
    answer.extend_from_slice(b"}\n");
    std::fs::write(&tail, answer).expect("write the answer");
    let listing = json!({"tools": [raw_tool("bomb"), raw_tool("ping")]}).to_string();
    let reply = |result: &str| {
        format!("printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":'\"$id\"',\"result\":{result}}}'")
    };
    let script = [
        "#!/bin/sh".to_owned(),
        "while read -r line; do".to_owned(),
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#.to_owned(),
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#.to_owned(),
        r#"  [ -z "$id" ] && continue"#.to_owned(),
        r#"  case "$method" in"#.to_owned(),
        format!(
            "    initialize) {} ;;",
            reply(
                r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"raw","version":"1"}}"#
            )
        ),
        format!("    tools/list) {} ;;", reply(&listing)),
        "    tools/call)".to_owned(),
        r#"      case "$line" in"#.to_owned(),
        format!(
            "        *'\"name\":\"bomb\"'*) printf '%s' '{{\"jsonrpc\":\"2.0\",\"id\":'\"$id\"; cat '{}' ;;",
            tail.display()
        ),
        format!(
            "        *) {} ;;",
            reply(r#"{"content":[{"type":"text","text":"pong"}]}"#)
        ),
        "      esac ;;".to_owned(),
        r#"    *) printf '%s\n' '{"jsonrpc":"2.0","id":'"$id"',"error":{"code":-32601,"message":"Method not found"}}' ;;"#.to_owned(),
        "  esac".to_owned(),
        "done".to_owned(),
        String::new(),
    ]
    .join("\n");
    let path = dir.join("raw-server.sh");
    std::fs::write(&path, script).expect("write the server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// A passthrough project whose server `svc` is [`raw_server`] answering
/// `bomb` with `result`, each request to it limited to `timeout`.
fn raw_project(result: &[u8], timeout: &str) -> (Project, tempfile::TempDir) {
    let scripts = tempfile::tempdir().expect("dir");
    let server = raw_server(scripts.path(), result);
    let project = Project::pinning(
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\ntimeout = {timeout:?}\n",
            server.display().to_string()
        ),
        &[("svc", &RawTools)],
    );
    (project, scripts)
}

/// A `bomb` call answered with `result` fails as a `protocol_error` (the
/// code a server's message callgate cannot read gets), at once; `serve`
/// stays up and the same server's `ping` answers "pong" on the same
/// session. Its stderr shows no crash.
async fn assert_result_refused(what: &str, result: &[u8]) -> Project {
    let (project, _scripts) = raw_project(result, "60s");
    let serve = Serve::start(&project).await;
    let (refused, took) = serve.call("svc__bomb").await;
    let (clean, _) = serve.call("svc__ping").await;
    let stderr = serve.stop().await;
    let structured = refused.structured_content.clone().unwrap_or(Value::Null);
    assert_eq!(
        (refused.is_error, &structured["code"]),
        (Some(true), &json!("protocol_error")),
        "{what}: {} {structured}",
        text(&refused)
    );
    assert!(took < AT_ONCE, "{what}: took {took:?}");
    assert_ne!(clean.is_error, Some(true), "{what}: {}", text(&clean));
    assert_eq!(text(&clean), "pong", "{what}");
    assert_no_crash(what, &stderr);
    project
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_raw_value_depth_bomb_in_a_tool_result_is_refused() {
    // The bomb as the result's `structuredContent`, and as the whole result.
    let bomb = raw_value_bomb(STDIO_DEPTH);
    let structured =
        format!(r#"{{"content":[{{"type":"text","text":"pong"}}],"structuredContent":{bomb}}}"#);
    assert_result_refused("as structuredContent", structured.as_bytes()).await;
    assert_result_refused("as the result", bomb.as_bytes()).await;
}

// --- an approval answer on the callback ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_002_protocol_a_raw_value_depth_bomb_in_an_approval_answer_is_refused() {
    // A signed answer on the callback whose `answer` is the bomb, as deep as
    // the callback's 64 KiB allows: 400 `invalid_answer`, as for any answer
    // that is not the answer form, and the request stays pending. The
    // ordinary answer then approves it, and the call is made once.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\"]", "60s");
    let (child, client) = setup.serve().await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let body = format!(
        r#"{{"id":"{id}","answer":{}}}"#,
        raw_value_bomb(CALLBACK_DEPTH)
    );
    assert!(body.len() <= 64 * 1024, "{} bytes", body.len());
    let signed = signature("answer", now_s(), body.as_bytes());
    let (status, refused) = post(
        &listen,
        &format!("/approvals/{id}"),
        None,
        &[("Callgate-Signature", signed)],
        body.as_bytes(),
    )
    .await;
    let (approved, approved_body) =
        answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    let result = call.await.expect("task");
    stop(child, client).await;
    assert_eq!(
        (status, refused["code"].clone()),
        (400, json!("invalid_answer")),
        "{refused}"
    );
    assert_eq!(approved, 204, "the ordinary answer: {approved_body}");
    assert_eq!(answer_text(&result), "refunded", "{}", answer_text(&result));
    assert_eq!(setup.received("refund"), 1);
}

// --- a meta-tool's arguments from the client ----------------------------------------------

/// A client that writes raw bytes to `serve --stdio` and reads its lines as
/// bytes, so a line that is not UTF-8 is seen as such.
struct Raw {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    stdout: BufReader<tokio::process::ChildStdout>,
}

impl Raw {
    async fn start(project: &Project) -> Raw {
        let mut child = project
            .serve_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let mut raw = Raw {
            child,
            stdin,
            stdout,
        };
        raw.send(
            br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#,
        )
        .await;
        let initialized = raw.answer(&json!(1)).await;
        assert!(initialized.get("result").is_some(), "{initialized}");
        raw.send(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        raw
    }

    async fn send(&mut self, line: &[u8]) {
        self.stdin.write_all(line).await.expect("write");
        self.stdin.write_all(b"\n").await.expect("write");
        self.stdin.flush().await.expect("flush");
    }

    /// The next message with `id` (or a `null` id, for a parse error); each
    /// line read on the way must be UTF-8.
    async fn answer(&mut self, id: &Value) -> Value {
        let deadline = Instant::now() + AT_ONCE;
        loop {
            let message = self.next(id, deadline).await;
            if &message["id"] == id || (message["id"].is_null() && message.get("error").is_some()) {
                return message;
            }
        }
    }

    /// Every message up to and with the one whose id is `id`; each line
    /// must be UTF-8.
    async fn messages_until(&mut self, id: &Value) -> Vec<Value> {
        let deadline = Instant::now() + AT_ONCE;
        let mut messages = Vec::new();
        loop {
            let message = self.next(id, deadline).await;
            let last = &message["id"] == id;
            messages.push(message);
            if last {
                return messages;
            }
        }
    }

    /// The next line, as JSON, by `deadline`; it must be UTF-8.
    async fn next(&mut self, id: &Value, deadline: Instant) -> Value {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut line = Vec::new();
        let read = tokio::time::timeout(left, self.stdout.read_until(b'\n', &mut line))
            .await
            .unwrap_or_else(|_| panic!("no answer to {id} at once"))
            .expect("read");
        assert!(read > 0, "serve closed before answering {id}");
        let text = std::str::from_utf8(&line)
            .unwrap_or_else(|e| panic!("serve wrote a line that is not UTF-8 ({e}): {line:?}"));
        serde_json::from_str(text).expect("a JSON line")
    }

    /// Ends the session; serve's stderr.
    async fn stop(mut self) -> String {
        drop(self.stdin);
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = tokio::time::timeout(Duration::from_secs(30), pipe.read_to_string(&mut stderr))
                .await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(30), self.child.wait()).await;
        stderr
    }
}

/// A code-mode project whose `svc` answers `ping` with "pong".
fn code_project() -> (Project, StdioMock) {
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc",
                    "tools": [{"name": "ping", "description": "Pings.",
                               "inputSchema": {"type": "object"}}],
                    "responses": {"ping": {"text": "pong"}}})
            .to_string(),
        )
        .expect("svc"),
    );
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    let project = Project::new(
        "code",
        &format!(
            "[server.svc]\ncommand = {:?}\nargs = [{}]\ntimeout = \"60s\"\n",
            mock.program().display().to_string(),
            args.join(", ")
        ),
    );
    (project, mock)
}

/// `call_tool` of `svc.ping` as request `id`, its `arguments` given as raw
/// bytes.
fn call_tool_line(id: u64, arguments: &[u8]) -> Vec<u8> {
    let mut line = format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"call_tool","arguments":{{"tool":"svc.ping","arguments":"#
    )
    .into_bytes();
    line.extend_from_slice(arguments);
    line.extend_from_slice(b"}}}");
    line
}

/// Each of `payloads`, as the arguments `call_tool` passes on, is refused
/// with a JSON-RPC parse error (-32700) or invalid-request error (-32600),
/// as any client message callgate cannot read is; `svc` gets none of them;
/// the ordinary call after them answers "pong" on the same session; serve's
/// stderr shows no crash.
async fn assert_arguments_refused(payloads: &[(&str, Vec<u8>)]) -> Project {
    let (project, mock) = code_project();
    let mut client = Raw::start(&project).await;
    let mut wrong = Vec::new();
    for (n, (what, payload)) in payloads.iter().enumerate() {
        let id = 10 + n as u64;
        client.send(&call_tool_line(id, payload)).await;
        let refused = client.answer(&json!(id)).await;
        if !matches!(refused["error"]["code"].as_i64(), Some(-32700 | -32600)) {
            wrong.push(format!("{what}: {refused}"));
        }
    }
    client.send(&call_tool_line(20, b"{}")).await;
    let clean = client.answer(&json!(20)).await;
    let stderr = client.stop().await;
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_ne!(clean["result"]["isError"], json!(true), "{clean}");
    assert!(clean["result"].to_string().contains("pong"), "{clean}");
    let sent: Vec<Value> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert_eq!(sent, [json!({})], "svc got a call it should not have");
    assert_no_crash("meta-tool arguments", &stderr);
    project
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_raw_value_depth_bomb_in_meta_tool_arguments_is_refused() {
    assert_arguments_refused(&[(
        "the bomb as call_tool's arguments",
        raw_value_bomb(STDIO_DEPTH).into_bytes(),
    )])
    .await;
}

// --- RUSTSEC-2026-0659 ----------------------------------------------------------------------

/// Every journal entry's data is UTF-8, read as the bytes the store holds.
async fn assert_journal_utf8(what: &str, dir: &Path) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the journal");
    let rows: Vec<Vec<u8>> = sqlx::query_scalar("SELECT CAST(data AS BLOB) FROM journal_entries")
        .fetch_all(&pool)
        .await
        .expect("the journal's entries");
    pool.close().await;
    for row in &rows {
        assert!(
            std::str::from_utf8(row).is_ok(),
            "{what}: a journal entry is not UTF-8: {row:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_key_that_is_not_utf8_gets_an_answer_in_utf8() {
    // RUSTSEC-2026-0659's payload as call_tool's arguments and as a tool's
    // `structuredContent`. Every line serve writes is UTF-8 (the raw client
    // reads bytes), and so is every journal entry.
    //
    // From the client: a line that is not UTF-8 is not JSON, and rmcp's
    // stdio transport drops a line that is not JSON without an answer
    // (rmcp 3.9, its #938), so the request may get no answer at all; if it
    // gets one, it is a parse or invalid-request error. `svc` gets nothing,
    // and the next call on the session answers "pong".
    let (project, mock) = code_project();
    let mut client = Raw::start(&project).await;
    client.send(&call_tool_line(10, NOT_UTF8_KEY)).await;
    client.send(&call_tool_line(20, b"{}")).await;
    let messages = client.messages_until(&json!(20)).await;
    let stderr = client.stop().await;
    for message in &messages[..messages.len() - 1] {
        assert!(
            matches!(message["error"]["code"].as_i64(), Some(-32700 | -32600))
                && (message["id"] == json!(10) || message["id"].is_null()),
            "the call with a key that is not UTF-8: {message}"
        );
    }
    let clean = messages.last().expect("the clean call's answer");
    assert_ne!(clean["result"]["isError"], json!(true), "{clean}");
    assert!(clean["result"].to_string().contains("pong"), "{clean}");
    let sent: Vec<Value> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert_eq!(sent, [json!({})], "svc got a call it should not have");
    assert_no_crash("meta-tool arguments", &stderr);
    assert_journal_utf8("meta-tool arguments", project.dir()).await;

    // From a server: the answer fails its call, and the same server's next
    // call answers. Which error it fails with is not this case's: today
    // rmcp drops the line, so the call waits out its `timeout` (5 s here).
    let mut result = br#"{"content":[{"type":"text","text":"pong"}],"structuredContent":"#.to_vec();
    result.extend_from_slice(NOT_UTF8_KEY);
    result.push(b'}');
    let (project, _scripts) = raw_project(&result, "5s");
    let serve = Serve::start(&project).await;
    let (refused, _) = serve.call("svc__bomb").await;
    let (clean, _) = serve.call("svc__ping").await;
    let stderr = serve.stop().await;
    assert_eq!(refused.is_error, Some(true), "{}", text(&refused));
    assert_eq!(text(&clean), "pong", "{}", text(&clean));
    assert_no_crash("a tool result", &stderr);
    assert_journal_utf8("a tool result", project.dir()).await;
}

// --- an answer callgate cannot read ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_stdio_answer_callgate_cannot_read_fails_its_call_at_once() {
    // #453, found with #331's 0659 case. A stdio answer whose line is not JSON
    // (a byte that is not UTF-8, or JSON cut short) breaks the protocol
    // (errors.md, `protocol_error`), as an answer the scan refuses does:
    // the call fails with `protocol_error` at once, not after its
    // `timeout` (60 s here) as `timeout`, which says the call "may or may
    // not have taken effect". The same server's next call answers.
    let mut not_utf8 =
        br#"{"content":[{"type":"text","text":"pong"}],"structuredContent":"#.to_vec();
    not_utf8.extend_from_slice(NOT_UTF8_KEY);
    not_utf8.push(b'}');
    let mut wrong = Vec::new();
    for (what, result) in [
        ("a byte that is not UTF-8", not_utf8),
        ("JSON cut short", br#"{"content":["#.to_vec()),
    ] {
        let (project, _scripts) = raw_project(&result, "60s");
        let serve = Serve::start(&project).await;
        let (refused, took) = serve.call("svc__bomb").await;
        let (clean, _) = serve.call("svc__ping").await;
        let stderr = serve.stop().await;
        let structured = refused.structured_content.clone().unwrap_or(Value::Null);
        if structured["code"] != "protocol_error" || took >= AT_ONCE {
            wrong.push(format!(
                "{what}: {} after {took:?}, not protocol_error at once",
                structured["code"]
            ));
        }
        if text(&clean) != "pong" {
            wrong.push(format!("{what}: the next call: {}", text(&clean)));
        }
        assert_no_crash(what, &stderr);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
