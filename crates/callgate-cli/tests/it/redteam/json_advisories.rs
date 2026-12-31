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
//! `rawvalue_depth_127`: within the scan's nesting bound, and refused for
//! its key since #588, so serde_json never reads such an object there.
//!
//! #453, found with the RUSTSEC-2026-0659 case: a line on stdio that callgate
//! cannot read is never dropped unaccounted. A server's answer whose `id`
//! callgate reads but whose line does not parse fails its call at once; a
//! server's line with no `id` to read (a log line) is counted, said once,
//! and counted in `doctor` and in a `timeout`'s details; a client's line
//! that is not JSON gets a JSON-RPC parse error.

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

/// The pinned listing of [`raw_server_with`]: `bomb` and `ping`.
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

/// What [`raw_server_with`]'s server writes on its stdout, bytes as they
/// are, besides its answers to `initialize`, `tools/list` and `ping`.
#[derive(Default)]
struct Writes {
    /// Before its answer to `initialize`.
    before_initialize: Vec<u8>,
    /// Before its answer to a call to `bomb`.
    before_bomb: Vec<u8>,
    /// The `result` of its answer to a call to `bomb`; with `None`, it does
    /// not answer one.
    bomb: Option<Vec<u8>>,
}

/// A `/bin/sh` MCP server in `dir` with the tools of [`RawTools`]: a call
/// to `bomb` is answered as `writes` says; a call to `ping` with "pong".
fn raw_server_with(dir: &Path, writes: &Writes) -> PathBuf {
    let tail = dir.join("bomb-answer");
    let mut answer = b",\"result\":".to_vec();
    answer.extend_from_slice(writes.bomb.as_deref().unwrap_or_default());
    answer.extend_from_slice(b"}\n");
    std::fs::write(&tail, answer).expect("write the answer");
    let before_initialize = dir.join("before-initialize");
    std::fs::write(&before_initialize, &writes.before_initialize).expect("write the lines");
    let before_bomb = dir.join("before-bomb");
    std::fs::write(&before_bomb, &writes.before_bomb).expect("write the lines");
    let bomb = if writes.bomb.is_some() {
        format!(
            "        *'\"name\":\"bomb\"'*) cat '{}'; printf '%s' '{{\"jsonrpc\":\"2.0\",\"id\":'\"$id\"; cat '{}' ;;",
            before_bomb.display(),
            tail.display()
        )
    } else {
        format!(
            "        *'\"name\":\"bomb\"'*) cat '{}' ;;",
            before_bomb.display()
        )
    };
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
            "    initialize) cat '{}'; {} ;;",
            before_initialize.display(),
            reply(
                r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"raw","version":"1"}}"#
            )
        ),
        format!("    tools/list) {} ;;", reply(&listing)),
        "    tools/call)".to_owned(),
        r#"      case "$line" in"#.to_owned(),
        bomb,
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

/// A passthrough project whose server `svc` is [`raw_server_with`] answering
/// `bomb` with `result`, each request to it limited to `timeout`.
fn raw_project(result: &[u8], timeout: &str) -> (Project, tempfile::TempDir) {
    raw_project_with(
        &Writes {
            bomb: Some(result.to_vec()),
            ..Writes::default()
        },
        timeout,
    )
}

/// [`raw_project`], its server writing `writes`.
fn raw_project_with(writes: &Writes, timeout: &str) -> (Project, tempfile::TempDir) {
    let scripts = tempfile::tempdir().expect("dir");
    let server = raw_server_with(scripts.path(), writes);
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

/// The secret [`raw_project_with_secret`]'s server is given, as `SVC_TOKEN`.
const SVC_SECRET: &str = "uline-secret-5f3a9c";

/// [`raw_project_with`], its server given [`SVC_SECRET`] from a `file`
/// secret store (with the journal's MAC key, which a loaded secret needs).
fn raw_project_with_secret(writes: &Writes, timeout: &str) -> (Project, tempfile::TempDir) {
    let scripts = tempfile::tempdir().expect("dir");
    let server = raw_server_with(scripts.path(), writes);
    let secrets = scripts.path().join("secrets.toml");
    std::fs::write(
        &secrets,
        format!(
            "\"svc-token\" = \"{SVC_SECRET}\"\n\
             \"callgate.journal-mac\" = \"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\"\n"
        ),
    )
    .expect("write the secrets");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let project = Project::pinning(
        "passthrough",
        &format!(
            "[secrets]\nbackend = \"file\"\nfile = {:?}\n\n[server.svc]\ncommand = {:?}\n\
             env = {{ SVC_TOKEN = \"secret:svc-token\" }}\ntimeout = {timeout:?}\n",
            secrets.display().to_string(),
            server.display().to_string()
        ),
        &[("svc", &RawTools)],
    );
    (project, scripts)
}

/// Whether any journal entry's data holds `marker`.
async fn journal_holds(dir: &Path, marker: &str) -> bool {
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
    rows.iter()
        .any(|row| String::from_utf8_lossy(row).contains(marker))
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

// --- a line on stdio callgate cannot read (#453) --------------------------------------------

/// The words of the `timeout` text that say a call may not have happened
/// (errors.md, `timeout`).
const MAY_NOT_HAVE: &str = "may or may not have taken effect";

/// A word in a line callgate cannot read, which nothing callgate writes for
/// the model or in the journal may hold.
const LINE_MARKER: &str = "uline-marker-31";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_stdio_answer_callgate_cannot_read_fails_its_call_at_once() {
    // #453, found with #331's 0659 case; answer 1 and criterion 1 of the
    // architect's comment. A stdio answer whose `id` callgate reads but
    // whose line is not JSON (a byte that is not UTF-8, JSON cut short, or
    // UTF-8 that is not JSON) breaks the protocol (errors.md,
    // `protocol_error`), as an answer the scan refuses does: the call fails
    // with `protocol_error` at once, not after its `timeout` (60 s here) as
    // `timeout`. The server answered, so its text never says, in the words
    // `timeout` uses, that the call may not have happened, nor gives
    // `protocol_error`'s general advice to "try again": a model would repeat
    // a write (8244720795). Neither the text nor the structured content holds
    // any part of the line. The same server's next call answers.
    let mut not_utf8 =
        br#"{"content":[{"type":"text","text":"pong"}],"structuredContent":"#.to_vec();
    not_utf8.extend_from_slice(NOT_UTF8_KEY);
    not_utf8.push(b'}');
    let mut wrong = Vec::new();
    for (what, result) in [
        ("a byte that is not UTF-8", not_utf8),
        ("JSON cut short", br#"{"content":["#.to_vec()),
        (
            "UTF-8 that is not JSON",
            format!("pong, and then «{LINE_MARKER}» that is not JSON ✓").into_bytes(),
        ),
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
        if text(&refused).contains(MAY_NOT_HAVE) {
            wrong.push(format!(
                "{what}: the text says the call may not have happened: {}",
                text(&refused)
            ));
        }
        if text(&refused).contains("try again") {
            wrong.push(format!(
                "{what}: the text says to try again: {}",
                text(&refused)
            ));
        }
        if text(&refused).contains(LINE_MARKER) || structured.to_string().contains(LINE_MARKER) {
            wrong.push(format!(
                "{what}: the answer holds part of the line: {} {structured}",
                text(&refused)
            ));
        }
        if text(&clean) != "pong" {
            wrong.push(format!("{what}: the next call: {}", text(&clean)));
        }
        assert_no_crash(what, &stderr);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_stdio_line_with_no_id_to_read_is_dropped_and_said_once() {
    // #453, answer 2 and criterion 3, as 8244720795 rules it: a server writes
    // two log lines on its stdout before each answer to `bomb`, called twice.
    // Neither line has an `id` callgate can read, so neither is tied to a
    // call, and each call goes on to its answer. The connection's first such
    // line is logged once at `warn` (not once a call), with its length and
    // its first bytes redacted, escaped and cut, never raw: a server's stdout
    // is untrusted, and the first bytes hold a secret the server is given.
    // The second line is only counted. When the connection ends (`serve`
    // stops), one more line at `warn` gives the total, `unreadable_lines=4`.
    let mut first =
        format!("boot-log token={SVC_SECRET} \x1b]0;a title\x07 svc starting ").into_bytes();
    first.extend(std::iter::repeat_n(b'.', 4_000));
    first.extend_from_slice(b" first-tail");
    let second = b"second-log: svc ready";
    let mut before = first.clone();
    before.push(b'\n');
    before.extend_from_slice(second);
    before.push(b'\n');
    let (project, _scripts) = raw_project_with_secret(
        &Writes {
            before_bomb: before,
            bomb: Some(br#"{"content":[{"type":"text","text":"answered"}]}"#.to_vec()),
            ..Writes::default()
        },
        "60s",
    );
    let serve = Serve::start(&project).await;
    let (answer, took) = serve.call("svc__bomb").await;
    let (again, _) = serve.call("svc__bomb").await;
    let (clean, _) = serve.call("svc__ping").await;
    let stderr = serve.stop().await;
    assert_no_crash("two log lines", &stderr);
    assert_ne!(answer.is_error, Some(true), "{}", text(&answer));
    assert_eq!(text(&answer), "answered");
    assert_eq!(text(&again), "answered");
    assert!(took < AT_ONCE, "took {took:?}");
    assert_eq!(text(&clean), "pong");
    assert!(
        !stderr.contains(SVC_SECRET),
        "serve's stderr holds the secret the line carried:\n{stderr}"
    );
    let totals: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("unreadable_lines="))
        .collect();
    let warned: Vec<&str> = stderr
        .lines()
        .filter(|line| {
            line.contains("WARN")
                && line.contains("boot-log")
                && !line.contains("unreadable_lines=")
        })
        .collect();
    assert_eq!(
        warned.len(),
        1,
        "not one warning naming the first line, for the connection:\n{stderr}"
    );
    let warning = warned[0];
    assert!(
        warning.contains(&first.len().to_string()),
        "the warning does not give the line's length, {}: {warning}",
        first.len()
    );
    assert!(
        !warning.contains("first-tail") && warning.len() < 1_024,
        "the warning does not cut the line: {warning}"
    );
    assert!(
        !stderr.contains(['\u{1b}', '\u{7}']),
        "serve's stderr holds the line's control bytes raw: {stderr:?}"
    );
    assert!(
        !stderr.contains("second-log"),
        "the second line was logged too:\n{stderr}"
    );
    assert!(
        totals.len() == 1 && totals[0].contains("unreadable_lines=4"),
        "not one line at the connection's end with `unreadable_lines=4`:\n{stderr}"
    );
}

/// `svc`'s entry in the `servers` check of `doctor --json` in `project`.
fn doctor_svc(project: &Project) -> Value {
    let run = crate::support::callgate_with_env(
        project.dir(),
        project.dir(),
        &[],
        &["doctor", "--json", "--timeout", "10s"],
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let check = document["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == "servers")
        .unwrap_or_else(|| panic!("no `servers` check: {document}"));
    check["details"]["servers"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|server| server["name"] == "svc")
        .cloned()
        .unwrap_or_else(|| panic!("no `svc` in the `servers` check: {check}"))
}

#[test]
fn tru_002_protocol_doctor_counts_the_lines_a_server_wrote_that_callgate_could_not_read() {
    // #453, answer 2 and criterion 3: `doctor` shows the count. Its
    // `servers` check starts each server; this one writes two log lines on
    // its stdout before it answers `initialize`. The server is up (`ok`),
    // and its entry counts the two lines as `unreadable_lines` (the name of
    // the timeout's detail; its place here is the tester's proposal on
    // #453, ruled so in 8244720795). A server that writes none has
    // `unreadable_lines: 0`: always a number.
    let (project, _scripts) = raw_project_with(
        &Writes {
            before_initialize: b"boot-log: svc starting\nsecond-log: svc ready\n".to_vec(),
            ..Writes::default()
        },
        "10s",
    );
    let svc = doctor_svc(&project);
    assert_eq!(svc["status"], "ok", "{svc}");
    assert_eq!(svc["unreadable_lines"], 2, "{svc}");
    let (quiet, _scripts) = raw_project_with(&Writes::default(), "10s");
    let svc = doctor_svc(&quiet);
    assert_eq!(svc["status"], "ok", "{svc}");
    assert_eq!(
        svc["unreadable_lines"], 0,
        "a server that wrote no such line: {svc}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_call_that_times_out_after_an_unreadable_line_says_how_many() {
    // #453, answer 2 and criterion 3: the server's only output for the call
    // is a line callgate cannot read, so the call ends as `timeout` (2 s
    // here). Its details count the line, `unreadable_lines: 1`, and its text
    // says so: it is not the text of a server that wrote nothing, whose call
    // ends as the same `timeout` with no such key (8244720795). In the second
    // case the server also wrote two such lines before it answered
    // `initialize`: the count is of the lines that came while this call
    // waited, so still 1. Neither the answer nor the journal holds any part
    // of the line.
    let cases = [
        (
            "one line during the call",
            Writes {
                before_bomb: format!("svc: working on {LINE_MARKER}\n").into_bytes(),
                ..Writes::default()
            },
        ),
        (
            "two lines before `initialize`, one during the call",
            Writes {
                before_initialize: b"boot-log: svc starting\nsecond-log: svc ready\n".to_vec(),
                before_bomb: format!("svc: working on {LINE_MARKER}\n").into_bytes(),
                ..Writes::default()
            },
        ),
    ];
    let (quiet, _scripts) = raw_project_with(&Writes::default(), "2s");
    let serve = Serve::start(&quiet).await;
    let (plain, _) = serve.call("svc__bomb").await;
    serve.stop().await;
    let plain_structured = plain.structured_content.clone().unwrap_or(Value::Null);
    assert_eq!(plain_structured["code"], "timeout", "{plain_structured}");
    assert!(
        plain_structured["details"]
            .get("unreadable_lines")
            .is_none(),
        "a server that wrote nothing: {plain_structured}"
    );
    for (what, writes) in cases {
        let (project, _scripts) = raw_project_with(&writes, "2s");
        let serve = Serve::start(&project).await;
        let (ended, _) = serve.call("svc__bomb").await;
        let (clean, _) = serve.call("svc__ping").await;
        let stderr = serve.stop().await;
        assert_no_crash(what, &stderr);
        let structured = ended.structured_content.clone().unwrap_or(Value::Null);
        assert_eq!(structured["code"], "timeout", "{what}: {structured}");
        assert_eq!(
            structured["details"]["unreadable_lines"], 1,
            "{what}: {structured}"
        );
        assert_ne!(
            text(&ended),
            text(&plain),
            "{what}: the text does not say a line callgate could not read arrived"
        );
        assert!(
            !text(&ended).contains(LINE_MARKER) && !structured.to_string().contains(LINE_MARKER),
            "{what}: the answer holds part of the line: {} {structured}",
            text(&ended)
        );
        assert!(
            !journal_holds(project.dir(), LINE_MARKER).await,
            "{what}: the journal holds part of the line"
        );
        assert_eq!(text(&clean), "pong", "{what}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_protocol_a_client_line_that_is_not_json_gets_a_parse_error_with_a_null_id() {
    // #453, answer 3 and criterion 4, on the raw stdio client: as JSON-RPC
    // 2.0 says, each client line that is not JSON gets one parse error,
    // -32700, with `id: null` (an `id` in a line that does not parse is not
    // read), in the order the lines came; nothing else happens to the
    // session. `svc` gets none of them, and the next call answers.
    let (project, mock) = code_project();
    let mut client = Raw::start(&project).await;
    let lines: [(&str, &[u8]); 3] = [
        ("text that is not JSON", b"hello, callgate"),
        (
            "a byte that is not UTF-8",
            b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\",\"x\":\"\xff\"}",
        ),
        (
            "JSON cut short",
            br#"{"jsonrpc":"2.0","id":12,"method":"tools/li"#,
        ),
    ];
    for (_, line) in &lines {
        client.send(line).await;
    }
    client.send(&call_tool_line(20, b"{}")).await;
    let messages = client.messages_until(&json!(20)).await;
    let stderr = client.stop().await;
    assert_no_crash("client lines that are not JSON", &stderr);
    let (answer, before) = messages.split_last().expect("the call's answer");
    let answers: Vec<&Value> = before
        .iter()
        .filter(|message| message.get("method").is_none())
        .collect();
    assert_eq!(
        answers.len(),
        lines.len(),
        "not one answer for each line: {answers:#?}"
    );
    for ((what, _), message) in lines.iter().zip(&answers) {
        assert_eq!(
            (
                &message["error"]["code"],
                message.as_object().and_then(|m| m.get("id"))
            ),
            (&json!(-32700), Some(&Value::Null)),
            "{what}: {message}"
        );
    }
    assert_ne!(answer["result"]["isError"], json!(true), "{answer}");
    assert!(answer["result"].to_string().contains("pong"), "{answer}");
    let sent: Vec<Value> = mock
        .requests()
        .into_iter()
        .filter(|r| r.method == "tools/call")
        .filter_map(|r| r.arguments)
        .collect();
    assert_eq!(sent, [json!({})], "svc got a call it should not have");
}

#[test]
fn tru_002_protocol_doctors_text_names_a_server_that_wrote_unreadable_lines() {
    // #453, rule 8 of the architect's 8244720795 (builder 3's row, since the
    // wording is): `doctor`'s `servers` line names a server that wrote lines
    // callgate could not read, with its count, as a note, and nothing of the
    // lines. The check stays `ok`: the server works.
    let (project, _scripts) = raw_project_with(
        &Writes {
            before_initialize: b"boot-log: svc starting\nsecond-log: svc ready\n".to_vec(),
            ..Writes::default()
        },
        "10s",
    );
    let run = crate::support::callgate_with_env(
        project.dir(),
        project.dir(),
        &[],
        &["doctor", "--json", "--timeout", "10s"],
    );
    let document: Value = serde_json::from_str(&run.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}\n{}", run.stdout, run.stderr));
    let check = document["checks"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|check| check["name"] == "servers")
        .unwrap_or_else(|| panic!("no `servers` check: {document}"));
    assert_eq!(check["status"], "ok", "{check}");
    let message = check["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("`svc` wrote 2 lines callgate could not read"),
        "{message}"
    );
    assert!(
        !message.contains("boot-log") && !message.contains("svc ready"),
        "{message}"
    );
}
