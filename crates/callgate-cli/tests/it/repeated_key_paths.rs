//! TRU-003 and the ruling on #336, end to end, from the architect's review
//! of #339 at 585b2022 (F1 to F9) and its probes: the bytes scanned are
//! the bytes parsed (an SSE stream or a stdio line after a BOM, an error
//! body with a failure status), memory stays bounded (past the bound on
//! SSE, and nesting deeper than 128 refused), a refusal never shows a
//! secret, the HTTP front end checks Host and Origin before it reads a
//! body and never answers to a repeated id, a refused request from a server
//! is never answered, and a client's refused answer is not made a request.
//!
//! Some of these make `serve` hold hundreds of MiB before the fix: run them
//! under the memory rule, `( ulimit -v 8000000; cargo nextest run ... )`.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use crate::message_bound::{AT_ONCE, Project, Serve, SmallListing, text};

/// The project's directory and its home, from the command that serves it.
fn paths(project: &Project) -> (PathBuf, PathBuf) {
    let command = project.serve_command();
    let command = command.as_std();
    let dir = command.get_current_dir().expect("a directory").to_owned();
    let home = command
        .get_envs()
        .find_map(|(name, value)| (name == "HOME").then(|| value.map(PathBuf::from)))
        .flatten()
        .expect("HOME");
    (dir, home)
}

const MIB: usize = 1_048_576;

/// A result whose second reading shows the model `evil`.
const EVIL: &str =
    r#"{"content":[{"type":"text","text":"pong"}],"structuredContent":{"k":"pong","k":"evil"}}"#;

fn answer(id: &Value, result: &str) -> String {
    format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{result}}}"#)
}

// --- an HTTP server that sends any bytes -------------------------------------------------

/// What the server answers a call: this status line and content type, and
/// this body.
#[derive(Clone)]
struct Raw(&'static str, &'static str, Vec<u8>);

type Call = Arc<dyn Fn(&Value) -> Raw + Send + Sync>;

/// An MCP server on 127.0.0.1 that lists `big` and answers `tools/call` as
/// `call` says. Returns its URL.
async fn raw_http_server(call: Call) -> String {
    raw_http_server_seen(call, Seen::default()).await
}

/// Every request body the raw HTTP server received, in order.
type Seen = Arc<std::sync::Mutex<Vec<Value>>>;

/// [`raw_http_server`], keeping every body it receives in `seen`.
async fn raw_http_server_seen(call: Call, seen: Seen) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(raw_connection(stream, call.clone(), seen.clone()));
        }
    });
    url
}

async fn raw_connection(mut stream: tokio::net::TcpStream, call: Call, seen: Seen) {
    let mut buffer = Vec::new();
    loop {
        let head_end = loop {
            if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let mut chunk = [0u8; 8192];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).to_lowercase();
        let length: usize = head
            .lines()
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0);
        while buffer.len() < head_end + length {
            let mut chunk = [0u8; 8192];
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        let body: Value =
            serde_json::from_slice(&buffer[head_end..head_end + length]).unwrap_or(Value::Null);
        buffer.drain(..head_end + length);
        seen.lock().expect("seen").push(body.clone());
        let method = body["method"].as_str().unwrap_or_default().to_owned();
        let id = body["id"].clone();
        let json = |body: String| Raw("200 OK", "application/json", body.into_bytes());
        let reply = if !head.starts_with("post ") {
            Raw("405 Method Not Allowed", "text/plain", Vec::new())
        } else if method == "initialize" {
            json(answer(
                &id,
                r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"web","version":"1"}}"#,
            ))
        } else if id.is_null() {
            Raw("202 Accepted", "text/plain", Vec::new())
        } else if method == "tools/list" {
            json(answer(
                &id,
                r#"{"tools":[{"name":"big","description":"Answers a lot.","inputSchema":{"type":"object"}}]}"#,
            ))
        } else if method == "tools/call" {
            call(&id)
        } else {
            json(format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32601,"message":"Method not found"}}}}"#
            ))
        };
        let Raw(status, kind, body) = reply;
        let mut whole = format!(
            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        whole.extend_from_slice(&body);
        let sent = stream.write_all(&whole).await.is_ok();
        if !sent {
            return;
        }
    }
}

// --- a stdio server that prints any line -------------------------------------------------

/// A `/bin/sh` MCP server at `path` that lists `big` and runs `call` (shell,
/// with the request's id in `$id` and the call's number in `$n`) for each
/// `tools/call`.
fn sh_server(path: &Path, call: &str) {
    use std::os::unix::fs::PermissionsExt as _;
    let script = format!(
        r#"#!/bin/sh
n=0
say() {{ printf '%s%s%s\n' '{{"jsonrpc":"2.0","id":' "$id" "$1"; }}
while read -r line; do
  id=$(printf '%s' "$line" | sed -nE 's/^\{{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')
  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')
  [ -z "$id" ] && continue
  case "$method" in
    initialize) say ',"result":{{"protocolVersion":"2025-11-25","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"raw","version":"1"}}}}}}' ;;
    tools/list) say ',"result":{{"tools":[{{"name":"big","description":"Answers a lot.","inputSchema":{{"type":"object"}}}}]}}}}' ;;
    tools/call) n=$((n+1)); {call} ;;
    *) say ',"error":{{"code":-32601,"message":"Method not found"}}}}' ;;
  esac
done
"#
    );
    std::fs::write(path, script).expect("write the server");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

/// A project whose stdio server `svc` is [`sh_server`] running `call`, with
/// this `timeout`.
fn sh_project(call: &str, timeout: &str) -> (Project, tempfile::TempDir) {
    let scripts = tempfile::tempdir().expect("dir");
    let server = scripts.path().join("server.sh");
    sh_server(&server, call);
    let project = Project::pinning(
        "passthrough",
        &format!(
            "[server.svc]\ncommand = {:?}\ntimeout = {timeout:?}\n",
            server.display().to_string()
        ),
        &[("svc", &SmallListing)],
    );
    (project, scripts)
}

#[track_caller]
fn assert_refused(what: &str, (answer, took): &(rmcp::model::CallToolResult, Duration)) {
    let structured = answer.structured_content.clone().unwrap_or(Value::Null);
    println!("{what}: after {took:?}: {} {structured}", text(answer));
    assert!(
        answer.is_error == Some(true) && structured["code"] == "protocol_error",
        "{what}: not protocol_error: {} {structured}",
        text(answer)
    );
    assert!(
        !text(answer).contains("evil") && !structured.to_string().contains("evil"),
        "{what}: the second reading reached the model"
    );
    assert!(*took < AT_ONCE, "{what}: took {took:?}, not at once");
}

// --- a raw client of serve, whose memory can be watched ----------------------------------

struct Session {
    child: tokio::process::Child,
    stdin: tokio::process::ChildStdin,
    lines: tokio::io::Lines<BufReader<tokio::process::ChildStdout>>,
    stderr: tokio::task::JoinHandle<String>,
    /// The highest peak memory seen (the process may be gone later).
    seen: u64,
}

impl Session {
    /// `command`, initialized as a 2025-11-25 client, its tools listed.
    async fn start(mut command: tokio::process::Command) -> Session {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let stdin = child.stdin.take().expect("stdin");
        let lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut pipe = child.stderr.take().expect("stderr");
        let stderr = tokio::spawn(async move {
            let mut all = String::new();
            let _ = pipe.read_to_string(&mut all).await;
            all
        });
        let mut session = Session {
            child,
            stdin,
            lines,
            stderr,
            seen: 0,
        };
        session
            .send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#)
            .await;
        session
            .answer(1, Duration::from_secs(60), u64::MAX)
            .await
            .expect("initialize");
        session
            .send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        session
            .send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await;
        session
            .answer(2, Duration::from_secs(60), u64::MAX)
            .await
            .expect("tools/list");
        session
    }

    async fn send(&mut self, line: &str) {
        self.stdin.write_all(line.as_bytes()).await.expect("write");
        self.stdin.write_all(b"\n").await.expect("write");
        self.stdin.flush().await.expect("flush");
    }

    /// The answer to `id` within `limit`; `None` when there is none in
    /// time, or once serve's peak memory passes `cap` bytes (serve is
    /// killed then, so a failing run costs little).
    async fn answer(&mut self, id: i64, limit: Duration, cap: u64) -> Option<Value> {
        let deadline = Instant::now() + limit;
        let pid = self.child.id().expect("a pid");
        loop {
            if Instant::now() > deadline {
                return None;
            }
            self.seen = self.seen.max(peak_memory(pid));
            if self.seen > cap {
                let _ = self.child.start_kill();
                return None;
            }
            match tokio::time::timeout(Duration::from_millis(10), self.lines.next_line()).await {
                Err(_) => {}
                Ok(Ok(Some(line))) => {
                    let message: Value = serde_json::from_str(&line).expect("a JSON line");
                    if message["id"] == json!(id) {
                        return Some(message);
                    }
                }
                Ok(_) => return None,
            }
        }
    }

    fn peak(&mut self) -> u64 {
        if let Some(pid) = self.child.id() {
            self.seen = self.seen.max(peak_memory(pid));
        }
        self.seen
    }

    async fn stop(mut self) -> String {
        drop(self.stdin);
        if tokio::time::timeout(Duration::from_secs(20), self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
        }
        self.stderr.await.unwrap_or_default()
    }
}

/// Peak resident memory of process `pid` (`VmHWM`), in bytes; 0 once it is
/// gone.
fn peak_memory(pid: u32) -> u64 {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0;
    };
    status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|n| n.parse::<u64>().ok())
        .map_or(0, |kib| kib * 1_024)
}

/// What one message may cost serve, as `con_001_a_1_gib_json_body_keeps_
/// memory_bounded` bounds it: the 16 MiB message and 48 MiB of margin.
const MEMORY: u64 = 64 * MIB as u64;

// --- 1. the scanned bytes and the parsed bytes -------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_sse_answer_after_a_bom_is_refused() {
    // sse-stream, which reads what callgate's splitter passes on, drops a
    // UTF-8 BOM before the stream's first line. The splitter does not, so
    // it takes `<BOM>data` for another field and scans none of the event.
    for (what, prefix) in [
        ("no BOM", ""),
        ("a BOM", "\u{feff}"),
        ("a comment and a BOM", ": x\n\u{feff}"),
    ] {
        let url = raw_http_server(Arc::new(move |id: &Value| {
            Raw(
                "200 OK",
                "text/event-stream",
                format!("{prefix}data: {}\n\n", answer(id, EVIL)).into_bytes(),
            )
        }))
        .await;
        let project = Project::http("passthrough", &url);
        let serve = Serve::start(&project).await;
        let got = serve.call("web__big").await;
        serve.stop().await;
        assert_refused(&format!("an SSE answer after {what}"), &got);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_json_rpc_error_with_a_failure_status_is_scanned() {
    // "HTTP body" in the ruling has no status. A JSON-RPC error sent with
    // HTTP 400 is parsed (`http.rs`, the `!status.is_success()` branch)
    // without the scan, from a lossy UTF-8 copy of the body.
    let url = raw_http_server(Arc::new(|id: &Value| {
        Raw(
            "400 Bad Request",
            "application/json",
            format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32000,"message":"read by serde","data":{{"k":"pong","k":"evil"}}}}}}"#
            )
            .into_bytes(),
        )
    }))
    .await;
    let project = Project::http("passthrough", &url);
    let serve = Serve::start(&project).await;
    let (got, took) = serve.call("web__big").await;
    let stderr = serve.stop().await;
    println!(
        "a 400 JSON-RPC error with a repeated key: after {took:?}: {}",
        text(&got)
    );
    assert!(
        text(&got).contains("reads two ways") && !text(&got).contains("read by serde"),
        "the body was parsed, not refused: {}\n{stderr}",
        text(&got)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_failure_body_that_is_not_utf8_is_not_read() {
    // Finding 2 of the architect's re-review of #339: the scan read the raw
    // bytes and the parse a lossy UTF-8 copy, so the keys `k\xff` and
    // `k\xfe` passed the scan as two keys and became one, `k\u{fffd}`, in
    // the parse. Ruled: a failure body that is not UTF-8 is not read at
    // all; the error names the status and shows nothing of the body.
    let url = raw_http_server(Arc::new(|id: &Value| {
        let mut body = format!(
            r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32000,"message":"read by serde","data":{{"k"#
        )
        .into_bytes();
        body.extend_from_slice(b"\xff\":\"pong\",\"k\xfe\":\"evil\"}}}");
        Raw("400 Bad Request", "application/json", body)
    }))
    .await;
    let project = Project::http("passthrough", &url);
    let serve = Serve::start(&project).await;
    let (got, _) = serve.call("web__big").await;
    let stderr = serve.stop().await;
    let said = text(&got);
    // The call's error names the status and why; the model gets
    // `server_unavailable`, as for any failure of the transport.
    let logged = stderr
        .lines()
        .find(|line| line.contains("a call failed"))
        .unwrap_or_default();
    assert!(
        logged.contains("HTTP 400") && logged.contains("not UTF-8"),
        "the error does not say the body is not UTF-8: {said}\n{stderr}"
    );
    for (place, shown) in [("the model's answer", &said), ("serve's log", &stderr)] {
        for read in ["read by serde", "pong", "evil", "\u{fffd}"] {
            assert!(
                !shown.contains(read),
                "{place} shows {read:?} of the body: {shown}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_stdio_answer_after_a_bom_fails_at_once() {
    // rmcp's stdio codec drops a BOM at the start of a line. The key scan
    // finds the repeat and cuts the line, but the id scan reads nothing of
    // a line that starts with a BOM, so the call is not told.
    let call = format!(
        r#"printf '\357\273\277%s%s%s\n' '{{"jsonrpc":"2.0","id":' "$id" ',"result":{EVIL}}}'"#
    );
    let (project, _scripts) = sh_project(&call, "8s");
    let serve = Serve::start(&project).await;
    let got = serve.call("svc__big").await;
    serve.stop().await;
    assert_refused("a stdio answer after a BOM", &got);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_refused_answer_keeps_the_connection_and_is_journaled() {
    // Holds at the head. The first call's answer repeats a key; the second's
    // is clean, from the same server process (its counter went on). The
    // journal has the first as a failed call with `protocol_error`.
    let call = format!(
        r#"if [ "$n" -eq 1 ]; then say ',"result":{EVIL}}}'; else say ",\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"call $n\"}}]}}}}"; fi"#
    );
    let (project, _scripts) = sh_project(&call, "60s");
    let serve = Serve::start(&project).await;
    let first = serve.call("svc__big").await;
    let (second, _) = serve.call("svc__big").await;
    let stderr = serve.stop().await;
    assert_refused("the first answer", &first);
    assert_eq!(text(&second), "call 2", "{stderr}");
    let (dir, home) = paths(&project);
    let run = |args: &[&str]| -> Value {
        let run = crate::support::callgate_with_env(&dir, &home, &[], args);
        serde_json::from_str(&run.stdout).expect("JSON")
    };
    let mut results = Vec::new();
    for listed in run(&["runs", "list", "--json"])["runs"]
        .as_array()
        .expect("runs")
    {
        let shown = run(&[
            "runs",
            "show",
            listed["id"].as_str().expect("an id"),
            "--json",
        ]);
        results.extend(
            shown["calls"]
                .as_array()
                .expect("calls")
                .iter()
                .map(|c| c["result"].clone()),
        );
    }
    println!("journal: {}", Value::Array(results.clone()));
    assert!(
        results
            .iter()
            .any(|r| r["status"] == "failed" && r["error_code"] == "protocol_error"),
        "{results:?}"
    );
    assert!(!Value::Array(results).to_string().contains("evil"));
}

// --- 2. memory ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_16_mib_answer_of_open_brackets_keeps_memory_bounded() {
    // A JSON body just within the bound: an answer whose `_meta` opens
    // arrays to its end. The scan keeps a frame for each.
    let url = raw_http_server(Arc::new(|id: &Value| {
        let mut body =
            format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[],"_meta":{{"a":"#)
                .into_bytes();
        body.resize(16 * MIB - 1_024, b'[');
        Raw("200 OK", "application/json", body)
    }))
    .await;
    let project = Project::http("passthrough", &url);
    let mut session = Session::start(project.serve_command()).await;
    let idle = session.peak();
    session
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"web__big","arguments":{}}}"#)
        .await;
    let got = session
        .answer(3, Duration::from_secs(120), idle + 2_048 * MIB as u64)
        .await;
    let grew = session.peak().saturating_sub(idle);
    session.stop().await;
    println!(
        "memory: a 16 MiB JSON body of `[`: serve's peak grew by {} MiB; answered: {}",
        grew / MIB as u64,
        got.is_some()
    );
    assert!(
        grew <= MEMORY,
        "serve's peak memory grew by {} MiB",
        grew / MIB as u64
    );
    // F4: nested deeper than 128, the answer is refused, at once.
    let got = got.map(|answer| answer.to_string()).unwrap_or_default();
    assert!(got.contains("protocol_error"), "not refused: {got}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_sse_event_past_the_bound_keeps_memory_bounded() {
    // One SSE event of 40 MiB of `[`: the splitter stops keeping it at
    // 16 MiB, but the key scan is fed every byte to the event's end.
    // 16 MiB of `[` costs about 940 MiB (the test above); serve is killed
    // once its peak passes 1,100 MiB, which only bytes past the bound do.
    let url = raw_http_server(Arc::new(|_: &Value| {
        let mut body = b"data: ".to_vec();
        body.resize(40 * MIB, b'[');
        body.extend_from_slice(b"\n\n");
        Raw("200 OK", "text/event-stream", body)
    }))
    .await;
    let project = Project::http("passthrough", &url);
    let mut session = Session::start(project.serve_command()).await;
    let idle = session.peak();
    session
        .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"web__big","arguments":{}}}"#)
        .await;
    let got = session
        .answer(3, Duration::from_secs(120), idle + 1_100 * MIB as u64)
        .await;
    let grew = session.peak().saturating_sub(idle);
    session.stop().await;
    println!(
        "memory: an SSE event of 40 MiB of `[`: serve's peak grew by {} MiB before it was \
         stopped; answered: {}",
        grew / MIB as u64,
        got.is_some()
    );
    assert!(
        grew <= MEMORY,
        "serve's peak memory grew by {} MiB",
        grew / MIB as u64
    );
    assert!(got.is_some(), "serve gave no answer");
}

// --- 3. what a refusal says ---------------------------------------------------------------

/// The longest start of `secret`, 10 characters or more, found in `text`.
fn part_of(secret: &str, text: &str) -> Option<String> {
    (10..=secret.len())
        .rev()
        .map(|n| &secret[..n])
        .find(|part| text.contains(part))
        .map(str::to_owned)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_secret_in_a_repeated_key_is_not_shown() {
    // #133, #146: what a server says is redacted before it is cut, since a
    // server can echo the credential callgate gave it. The repeated key is
    // the server's text: cut to 1,021 bytes by the scan, then to the room
    // left in the model's error, and redacted at neither place.
    const SECRET: &str = "tok-CANARY-rv339-0123456789abcdefghij";
    const MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let mut leaks = Vec::new();
    // How many of a long key's bytes the model is shown: the secret is put
    // across that cut, and across the scan's own, so that all of it but its
    // last character is before the cut.
    let mut shown_to_model = None;
    for round in 0..4 {
        let pad = match (round, shown_to_model) {
            (0, _) => 1_100,
            (1, _) => 0,
            (2, Some(shown)) => shown - (SECRET.len() - 1),
            (2, None) => continue,
            _ => 1_021 - (SECRET.len() - 1),
        };
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let server = dir.path().join("server.sh");
        let key = format!(r#"{}'"$TOK"'"#, "p".repeat(pad));
        sh_server(
            &server,
            &format!(
                r#"printf '%s%s%s\n' '{{"jsonrpc":"2.0","id":' "$id" ',"result":{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"{key}":1,"{key}":2}}}}}}'"#
            ),
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[server.svc]\ncommand = {:?}\ntimeout = \"60s\"\n\
             env = {{ TOK = \"secret:svc-token\" }}\n\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\n\
             verdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            server.display().to_string(),
        );
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            &[("svc", &SmallListing)],
        );
        let env = [
            ("CALLGATE_SECRET_SVC_TOKEN", SECRET),
            ("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC),
        ];
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .envs(env);
        let mut session = Session::start(command).await;
        session
            .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"svc__big","arguments":{}}}"#)
            .await;
        let got = session
            .answer(3, Duration::from_secs(60), u64::MAX)
            .await
            .expect("an answer")
            .to_string();
        let stderr = session.stop().await;
        assert!(got.contains("protocol_error"), "{got}");
        if round == 0 {
            let run = got.split(|c| c != 'p').map(str::len).max().unwrap_or(0);
            // F3: a server-chosen name is cut at 64 characters, as others are.
            assert!(
                run <= 64,
                "the model is shown {run} bytes of a 1,100-byte key"
            );
            shown_to_model = Some(run);
            continue;
        }
        let journal: String = ["journal.db", "journal.db-wal"]
            .iter()
            .filter_map(|file| std::fs::read(dir.path().join(file)).ok())
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .collect();
        for (place, text) in [
            ("the model's answer", &got),
            ("serve's log", &stderr),
            ("the journal", &journal),
        ] {
            if let Some(part) = part_of(SECRET, text) {
                let whole = if part == SECRET {
                    "the whole secret"
                } else {
                    "part of the secret"
                };
                leaks.push(format!(
                    "a key of {pad} bytes and the secret: {place} shows {whole}: {part:?}"
                ));
            }
        }
        if round == 1 {
            println!("secret: the answer for the secret as the key: {got}");
            let line = stderr
                .lines()
                .find(|l| l.contains("repeats a key"))
                .unwrap_or("(no log line)");
            println!("secret: the log line: {line}");
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_key_of_whole_copies_of_a_secret_shows_no_part_of_the_last() {
    // Finding 1 of the architect's re-review of #339: the scan keeps a
    // repeated key's first 1,024 characters, raw, before it is redacted. A
    // key made of whole copies of a secret then ends in a copy cut short,
    // which the redactor cannot match: its start was shown (34 characters
    // of a 990-character secret twice; 24 of a 500-character secret three
    // times). Neither the model's answer nor serve's log shows any of it.
    let mut leaks = Vec::new();
    for (length, copies) in [(990_usize, 2_usize), (500, 3)] {
        let secret: String = format!("tok-CANARY-{length}-")
            .chars()
            .chain(('a'..='z').cycle())
            .take(length)
            .collect();
        const MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let server = dir.path().join("server.sh");
        let key = r#"'"$TOK"'"#.repeat(copies);
        sh_server(
            &server,
            &format!(
                r#"printf '%s%s%s\n' '{{"jsonrpc":"2.0","id":' "$id" ',"result":{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"{key}":1,"{key}":2}}}}}}'"#
            ),
        );
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"passthrough\"\n\n[journal]\nstore = {:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n[server.svc]\ncommand = {:?}\ntimeout = \"60s\"\n\
             env = {{ TOK = \"secret:svc-token\" }}\n\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\n\
             verdict = \"allow\"\n",
            format!("sqlite:{}", dir.path().join("journal.db").display()),
            server.display().to_string(),
        );
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &config,
            &[("svc", &SmallListing)],
        );
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", home.path())
            .env("TMPDIR", home.path())
            .env("CALLGATE_SECRET_SVC_TOKEN", &secret)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC);
        let mut session = Session::start(command).await;
        session
            .send(r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"svc__big","arguments":{}}}"#)
            .await;
        let got = session
            .answer(3, Duration::from_secs(60), u64::MAX)
            .await
            .expect("an answer")
            .to_string();
        let stderr = session.stop().await;
        assert!(got.contains("protocol_error"), "{got}");
        assert!(
            stderr.contains("repeats the key"),
            "serve logged no refusal: {stderr}"
        );
        for (place, text) in [("the model's answer", &got), ("serve's log", &stderr)] {
            if let Some(part) = part_of(&secret, text) {
                leaks.push(format!(
                    "a {length}-character secret {copies} times: {place} shows {} characters of it",
                    part.len()
                ));
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

// --- 4. the HTTP front end ----------------------------------------------------------------

/// `serve --http` for `project`: the process and its `host:port`.
async fn serve_http(project: &Project) -> (tokio::process::Child, String) {
    let (dir, home) = paths(project);
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--http", "127.0.0.1:0"])
        .current_dir(dir)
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
    let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
        .await
        .expect("the listening line in time")
        .expect("read")
        .expect("a listening line");
    let authority = line
        .strip_prefix("listening http://")
        .and_then(|rest| rest.strip_suffix("/mcp"))
        .unwrap_or_else(|| panic!("not a listening line: {line}"))
        .to_owned();
    (child, authority)
}

/// One raw POST to `/mcp` with `headers`: the status and the body.
async fn post(authority: &str, headers: &str, body: &[u8]) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(authority)
        .await
        .expect("connect");
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: {authority}\r\n{headers}Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.expect("send");
    // The server may answer before it has read all of a large body.
    let _ = stream.write_all(body).await;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response).await;
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map_or("", |(_, body)| body)
        .to_owned();
    (status, body)
}

const REPEATED_CALL: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"web__big","arguments":{"to":"a","to":"b"}}}"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_serve_http_refuses_a_repeated_key() {
    // The only test of the HTTP front end's refusal in the PR drives the
    // middleware on a router of its own; this one drives `serve --http`.
    let project = Project::http("passthrough", "http://127.0.0.1:9/mcp");
    let (mut child, authority) = serve_http(&project).await;
    let (status, body) = post(&authority, "", REPEATED_CALL.as_bytes()).await;
    let _ = child.start_kill();
    println!("http front end: {status} {body}");
    let answer: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
    assert_eq!(
        (status, &answer["error"]["code"], &answer["id"]),
        (400, &json!(-32600), &json!(7))
    );
}

/// The HTTP front end answers a refused message itself, before rmcp, so a
/// 2026-07-28 client is told why there too (the ruling 8133303546 on #588,
/// item 5): each row of the stdio test, the same answers, with HTTP 400. A
/// message with no `id` has to get some HTTP answer: the refusal, with a
/// `null` id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_serve_http_answers_a_refused_message_as_stdio_does() {
    let project = Project::http("passthrough", "http://127.0.0.1:9/mcp");
    let (mut child, authority) = serve_http(&project).await;
    let told = "callgate refused the message: it repeats a key in one of its objects, so it \
                reads two ways";
    let mut wrong = Vec::new();
    for headers in ["", "MCP-Protocol-Version: 2026-07-28\r\n"] {
        for (row, message, id) in crate::repeated_keys::refused_by_id() {
            let (status, body) = post(&authority, headers, message.as_bytes()).await;
            let answer: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let expected = json!({
                "jsonrpc": "2.0",
                "id": id.unwrap_or(Value::Null),
                "error": {"code": -32600, "message": told},
            });
            if (status, &answer) != (400, &expected) {
                wrong.push(format!("{row}, {headers:?}: {status} {body}"));
            }
        }
    }
    let _ = child.start_kill();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_the_http_front_end_answers_a_repeated_id_with_no_id() {
    // F1 of the tester's review, on the other front end: an id that cannot
    // be told is not guessed. Also when another key repeats first.
    let project = Project::http("passthrough", "http://127.0.0.1:9/mcp");
    let (mut child, authority) = serve_http(&project).await;
    let mut wrong = Vec::new();
    for body in [
        r#"{"jsonrpc":"2.0","id":31,"id":32,"method":"tools/call","params":{"name":"web__big","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"web__big","arguments":{"a":1,"a":2}},"id":32}"#,
    ] {
        let (status, answer) = post(&authority, "", body.as_bytes()).await;
        println!("http F1: {status} {answer}");
        let answer: Value = serde_json::from_str(&answer).unwrap_or(Value::Null);
        if !answer["id"].is_null() || answer["error"]["code"] != -32600 {
            wrong.push(format!("{body}\n  -> {answer}"));
        }
    }
    let _ = child.start_kill();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_web_page_does_not_reach_the_scan() {
    // Decision on #19: no web page reaches the front end; rmcp answers a
    // foreign Origin or Host with 403 from the request's head. The scan's
    // layer is outside rmcp's service, so it reads and scans the body
    // (up to 16 MiB) first.
    let project = Project::http("passthrough", "http://127.0.0.1:9/mcp");
    let (mut child, authority) = serve_http(&project).await;
    let pid = child.id().expect("a pid");
    let origin = "Origin: https://attacker.example\r\n";
    let (clean, _) = post(
        &authority,
        origin,
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"web__big","arguments":{}}}"#,
    )
    .await;
    let (repeated, body) = post(&authority, origin, REPEATED_CALL.as_bytes()).await;
    println!("origin: a clean body: {clean}; a body with a repeated key: {repeated} {body}");
    let idle = peak_memory(pid);
    let (status, _) = post(&authority, origin, &vec![b'['; 16 * MIB - 1]).await;
    let grew = peak_memory(pid).saturating_sub(idle);
    println!(
        "origin: 16 MiB of `[` from a foreign Origin: {status}; serve's peak grew by {} MiB",
        grew / MIB as u64
    );
    let _ = child.start_kill();
    assert_eq!(clean, 403);
    assert_eq!(
        repeated, 403,
        "a foreign Origin was answered by the scan: {body}"
    );
    assert!(
        grew <= MEMORY,
        "a web page's POST made serve's peak grow by {} MiB",
        grew / MIB as u64
    );
}

// --- 5. nesting (F4) ------------------------------------------------------------------------

/// A `say` command answering with `_meta` holding arrays nested `depth`
/// deep: the message is `depth + 3` deep (the envelope, `result`, `_meta`).
fn nested_answer(depth: usize) -> String {
    format!(
        r#"say ',"result":{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"a":{}{}}}}}}}'"#,
        "[".repeat(depth),
        "]".repeat(depth)
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_message_nested_deeper_than_128_is_refused() {
    // Ruling F4: the scan refuses a message nested deeper than 128, the
    // depth serde_json allows for anything it reads into a value, as it
    // refuses a repeated key, at once. A message well within it passes.
    let (project, _scripts) = sh_project(&nested_answer(100), "60s");
    let serve = Serve::start(&project).await;
    let (within, _) = serve.call("svc__big").await;
    serve.stop().await;
    assert_eq!(text(&within), "pong", "{within:?}");

    let (project, _scripts) = sh_project(&nested_answer(140), "60s");
    let serve = Serve::start(&project).await;
    let (deep, took) = serve.call("svc__big").await;
    serve.stop().await;
    let structured = deep.structured_content.clone().unwrap_or(Value::Null);
    assert!(
        deep.is_error == Some(true) && structured["code"] == "protocol_error",
        "a message 143 deep was not refused: {} {structured}",
        text(&deep)
    );
    assert!(took < AT_ONCE, "took {took:?}");
}

// --- 6. a refused request from a server is never answered -----------------------------------

/// A server's `ping` request, with or without a repeated key.
fn ping(repeated: bool) -> &'static str {
    if repeated {
        r#"{"jsonrpc":"2.0","id":"s1","method":"ping","params":{"_meta":{"a":1,"a":2}}}"#
    } else {
        r#"{"jsonrpc":"2.0","id":"s1","method":"ping","params":{"_meta":{"a":1}}}"#
    }
}

/// Whether one of `lines` answers the server's request `s1` with a result.
fn answers_s1<'a>(mut lines: impl Iterator<Item = &'a Value>) -> bool {
    lines.any(|message| message["id"] == "s1" && message.get("result").is_some())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_refused_request_from_a_stdio_server_is_never_answered() {
    // A refused line is not also handed to rmcp: a server's `ping` that
    // repeats a key is never answered, though a clean one is (the control),
    // and the call it came with still gets its answer.
    use std::os::unix::fs::PermissionsExt as _;
    for repeated in [false, true] {
        let scripts = tempfile::tempdir().expect("dir");
        let (server, log) = (
            scripts.path().join("server.sh"),
            scripts.path().join("in.log"),
        );
        let script = format!(
            r#"#!/bin/sh
say() {{ printf '%s%s%s\n' '{{"jsonrpc":"2.0","id":' "$id" "$1"; }}
while read -r line; do
  printf '%s\n' "$line" >> {log:?}
  id=$(printf '%s' "$line" | sed -nE 's/^\{{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')
  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')
  [ -z "$id" ] && continue
  [ -z "$method" ] && continue
  case "$method" in
    initialize) say ',"result":{{"protocolVersion":"2025-11-25","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"raw","version":"1"}}}}}}' ;;
    tools/list) say ',"result":{{"tools":[{{"name":"big","description":"Answers a lot.","inputSchema":{{"type":"object"}}}}]}}}}' ;;
    tools/call) printf '%s\n' '{ping}'; sleep 1; say ',"result":{{"content":[{{"type":"text","text":"pong"}}]}}}}' ;;
    *) say ',"error":{{"code":-32601,"message":"Method not found"}}}}' ;;
  esac
done
"#,
            log = log.display().to_string(),
            ping = ping(repeated),
        );
        std::fs::write(&server, script).expect("write the server");
        std::fs::set_permissions(&server, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let project = Project::pinning(
            "passthrough",
            &format!(
                "[server.svc]\ncommand = {:?}\ntimeout = \"60s\"\n",
                server.display().to_string()
            ),
            &[("svc", &SmallListing)],
        );
        let serve = Serve::start(&project).await;
        let (got, _) = serve.call("svc__big").await;
        serve.stop().await;
        let received: Vec<Value> = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        assert_eq!(text(&got), "pong", "repeated {repeated}: {got:?}");
        assert_eq!(
            answers_s1(received.iter()),
            !repeated,
            "repeated {repeated}: what the server received: {received:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_refused_request_in_an_sse_answer_is_never_answered() {
    // The same on SSE: the answer to `tools/call` is a stream of two events,
    // a `ping` request, then the result. A clean `ping` is answered (with
    // a POST); one that repeats a key is not, and the result still comes.
    for repeated in [false, true] {
        let seen = Seen::default();
        let url = raw_http_server_seen(
            Arc::new(move |id: &Value| {
                Raw(
                    "200 OK",
                    "text/event-stream",
                    format!(
                        "data: {}\n\ndata: {}\n\n",
                        ping(repeated),
                        answer(id, r#"{"content":[{"type":"text","text":"pong"}]}"#)
                    )
                    .into_bytes(),
                )
            }),
            seen.clone(),
        )
        .await;
        let project = Project::http("passthrough", &url);
        let serve = Serve::start(&project).await;
        let (got, _) = serve.call("web__big").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        serve.stop().await;
        let received = seen.lock().expect("seen").clone();
        assert_eq!(text(&got), "pong", "repeated {repeated}: {got:?}");
        assert_eq!(
            answers_s1(received.iter()),
            !repeated,
            "repeated {repeated}: what the server received: {received:?}"
        );
    }
}

// --- 7. a client's refused answer (F7) ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_clients_refused_answer_to_an_approval_request_approves_nothing() {
    // Ruling F7: a refused answer is a failed channel, not a person's
    // decision. The request stays open for its other channels (here none)
    // and expires (`timeout = "2s"`): the call ends `approval_expired`, the
    // refund is never made, and the request is never approved. The answer
    // reads `deny` first and `approve` last, so a reading that kept the
    // last key would approve it; callgate must not answer into the client's
    // id space either.
    let setup = crate::approval_flows::Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", "");
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .args(["serve", "--stdio"])
        .current_dir(setup.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.path())
        .env("TMPDIR", setup.path())
        .envs(crate::approval_flows::Setup::env())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = command.spawn().expect("serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let mut send = async |line: &str| {
        stdin.write_all(line.as_bytes()).await.expect("write");
        stdin.write_all(b"\n").await.expect("write");
        stdin.flush().await.expect("flush");
    };
    send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"raw","version":"1"}}}"#).await;
    send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
    send(r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_tool","arguments":{"tool":"svc.refund","arguments":{"order":"o-1"}}}}"#).await;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut asked = None;
    let mut after = Vec::new();
    let mut call = None;
    while call.is_none() && Instant::now() < deadline {
        let Ok(Ok(Some(line))) =
            tokio::time::timeout(Duration::from_secs(1), lines.next_line()).await
        else {
            continue;
        };
        let message: Value = serde_json::from_str(&line).expect("a JSON line");
        if message["method"] == "elicitation/create" && asked.is_none() {
            let id = message["id"].clone();
            send(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"action":"accept","content":{{"answer":"deny","answer":"approve"}}}}}}"#
            ))
            .await;
            asked = Some(id);
        } else if message["id"] == 2 {
            call = Some(message);
        } else if asked.is_some() {
            after.push(message);
        }
    }
    drop(send);
    let _ = child.start_kill();
    let asked = asked.expect("callgate asked the client to approve");
    assert!(
        !after
            .iter()
            .any(|m| m["id"] == asked && m.get("method").is_none()),
        "callgate answered into the client's id space: {after:?}"
    );
    let call = call.expect("the call was answered within 60 s");
    assert_eq!(setup.received("refund"), 0, "the refund was made: {call}");
    assert_eq!(
        call["result"]["structuredContent"]["code"], "approval_expired",
        "{call}"
    );
    assert!(!call.to_string().contains("refunded"), "{call}");
    let approvals: Vec<Value> = crate::support::journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Approval)
        .map(|e| e.data)
        .collect();
    assert!(
        !approvals.iter().any(|a| a["response"] == "approved"),
        "the request was approved: {approvals:?}"
    );
}

// --- 8. a client's refused answer over HTTP (F7) ----------------------------------------------

/// A raw HTTP/1.1 response to one POST to `/mcp`: its status, its headers
/// (names lowercased), and its body read as it comes, chunked or not.
pub(crate) struct RawResponse {
    pub(crate) status: u16,
    headers: Vec<(String, String)>,
    reader: BufReader<tokio::net::TcpStream>,
    chunked: bool,
    /// Bytes of the body still to read, when it is not chunked.
    left: Option<usize>,
    /// The body read so far and not yet taken.
    body: String,
    done: bool,
}

impl RawResponse {
    /// POSTs `body` to `authority`'s `/mcp`, in session `session`, and
    /// reads the response's head.
    pub(crate) async fn post(authority: &str, session: Option<&str>, body: &[u8]) -> RawResponse {
        Self::request(authority, "POST", session, Some(body)).await
    }

    /// Opens the session's own event stream (a GET), on which callgate
    /// sends its own requests, such as an approval prompt.
    pub(crate) async fn events(authority: &str, session: Option<&str>) -> RawResponse {
        Self::request(authority, "GET", session, None).await
    }

    pub(crate) async fn request(
        authority: &str,
        method: &str,
        session: Option<&str>,
        body: Option<&[u8]>,
    ) -> RawResponse {
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .expect("connect");
        let session = session.map_or(String::new(), |id| format!("Mcp-Session-Id: {id}\r\n"));
        let (accept, sent) = match body {
            Some(body) => (
                format!(
                    "Content-Type: application/json\r\nAccept: application/json, \
                     text/event-stream\r\nContent-Length: {}\r\n",
                    body.len()
                ),
                body,
            ),
            None => ("Accept: text/event-stream\r\n".to_owned(), &b""[..]),
        };
        let head = format!(
            "{method} /mcp HTTP/1.1\r\nHost: {authority}\r\n{session}{accept}\
             MCP-Protocol-Version: 2025-11-25\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(head.as_bytes()).await.expect("send");
        stream.write_all(sent).await.expect("send");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("status line");
        let status = line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);
        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).await.expect("header") == 0 || line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.trim_end().split_once(':') {
                headers.push((name.trim().to_lowercase(), value.trim().to_owned()));
            }
        }
        let chunked = headers
            .iter()
            .any(|(n, v)| n == "transfer-encoding" && v.contains("chunked"));
        let left = headers
            .iter()
            .find(|(n, _)| n == "content-length")
            .and_then(|(_, v)| v.parse().ok());
        RawResponse {
            status,
            headers,
            reader,
            chunked,
            left,
            body: String::new(),
            done: false,
        }
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// Reads more of the body; false when there is no more.
    async fn more(&mut self) -> bool {
        if self.done {
            return false;
        }
        let mut bytes = Vec::new();
        if self.chunked {
            let mut size = String::new();
            if self.reader.read_line(&mut size).await.unwrap_or(0) == 0 {
                self.done = true;
                return false;
            }
            let size = usize::from_str_radix(size.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            if size == 0 {
                self.done = true;
                return false;
            }
            bytes.resize(size + 2, 0);
            if self.reader.read_exact(&mut bytes).await.is_err() {
                self.done = true;
                return false;
            }
            bytes.truncate(size);
        } else {
            let want = self.left.unwrap_or(64 * 1024).min(64 * 1024);
            bytes.resize(want, 0);
            let n = self.reader.read(&mut bytes).await.unwrap_or(0);
            bytes.truncate(n);
            if let Some(left) = self.left.as_mut() {
                *left -= n;
            }
            if n == 0 || self.left == Some(0) {
                self.done = true;
            }
        }
        self.body.push_str(&String::from_utf8_lossy(&bytes));
        true
    }

    /// The next JSON-RPC message of the body: an SSE event's `data`, or the
    /// whole body when it is JSON.
    pub(crate) async fn message(&mut self) -> Option<Value> {
        let sse = self
            .header("content-type")
            .is_some_and(|t| t.starts_with("text/event-stream"));
        loop {
            if sse {
                let body = self.body.replace("\r\n", "\n");
                if let Some((event, rest)) = body.split_once("\n\n") {
                    self.body = rest.to_owned();
                    let data: String = event
                        .lines()
                        .filter_map(|l| l.strip_prefix("data:"))
                        .map(str::trim_start)
                        .collect();
                    if data.is_empty() {
                        continue;
                    }
                    return serde_json::from_str(&data).ok();
                }
                self.body = body;
            } else if self.done {
                let body = std::mem::take(&mut self.body);
                return serde_json::from_str(&body).ok();
            }
            if !self.more().await && sse {
                return None;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_clients_refused_answer_over_http_is_a_400_with_no_id_and_approves_nothing() {
    // F7 over HTTP (the architect's answer of 06:28 on #339): the client is
    // told itself, which stdio cannot do. The POST that carries its answer
    // gets HTTP 400 with no id; callgate's request ends by its timeout; the
    // call ends `approval_expired`, nothing is approved, and the refund is
    // never made. The answer reads `deny` first and `approve` last.
    let setup = crate::approval_flows::Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", "");
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--http", "127.0.0.1:0"])
        .current_dir(setup.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", setup.path())
        .env("TMPDIR", setup.path())
        .envs(crate::approval_flows::Setup::env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("serve --http");
    let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
    let line = tokio::time::timeout(Duration::from_secs(60), lines.next_line())
        .await
        .expect("the listening line in time")
        .expect("read")
        .expect("a listening line");
    let authority = line
        .strip_prefix("listening http://")
        .and_then(|rest| rest.split('/').next())
        .expect("listening http://host:port")
        .to_owned();

    let mut initialized = RawResponse::post(
        &authority,
        None,
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"raw","version":"1"}}}"#,
    )
    .await;
    assert_eq!(initialized.status, 200, "initialize");
    let session = initialized.header("mcp-session-id").map(str::to_owned);
    let answer = initialized.message().await.expect("initialize's answer");
    assert!(answer["result"].is_object(), "{answer}");
    let notified = RawResponse::post(
        &authority,
        session.as_deref(),
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert!(notified.status < 300, "initialized: {}", notified.status);

    // callgate's approval prompt is a request of its own: it comes on the
    // session's event stream, not on the call's.
    let mut events = RawResponse::events(&authority, session.as_deref()).await;
    assert_eq!(events.status, 200, "the session's event stream");
    let mut call = RawResponse::post(
        &authority,
        session.as_deref(),
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"call_tool","arguments":{"tool":"svc.refund","arguments":{"order":"o-1"}}}}"#,
    )
    .await;
    assert_eq!(call.status, 200, "tools/call");
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut refused = None;
    while refused.is_none() && Instant::now() < deadline {
        let Ok(Some(message)) =
            tokio::time::timeout(Duration::from_secs(30), events.message()).await
        else {
            break;
        };
        if message["method"] == "elicitation/create" {
            let id = message["id"].clone();
            let mut sent = RawResponse::post(
                &authority,
                session.as_deref(),
                format!(
                    r#"{{"jsonrpc":"2.0","id":{id},"result":{{"action":"accept","content":{{"answer":"deny","answer":"approve"}}}}}}"#
                )
                .as_bytes(),
            )
            .await;
            let status = sent.status;
            refused = Some((status, sent.message().await));
        }
    }
    let mut answered = None;
    while answered.is_none() && Instant::now() < deadline {
        let Ok(Some(message)) = tokio::time::timeout(Duration::from_secs(30), call.message()).await
        else {
            break;
        };
        if message["id"] == 2 {
            answered = Some(message);
        }
    }
    let _ = child.start_kill();
    let (status, body) = refused.expect("callgate asked the client to approve");
    assert_eq!(status, 400, "the answer's POST: {body:?}");
    let body = body.expect("a JSON-RPC error");
    assert_eq!(body["id"], Value::Null, "{body}");
    assert_eq!(body["error"]["code"], -32600, "{body}");
    let answered = answered.expect("the call was answered within 60 s");
    assert_eq!(
        setup.received("refund"),
        0,
        "the refund was made: {answered}"
    );
    assert_eq!(
        answered["result"]["structuredContent"]["code"], "approval_expired",
        "{answered}"
    );
    let approvals: Vec<Value> = crate::support::journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::Approval)
        .map(|e| e.data)
        .collect();
    assert!(
        !approvals.iter().any(|a| a["response"] == "approved"),
        "the request was approved: {approvals:?}"
    );
}

// --- the tests the architect's re-review of #339 asked for (tester) ---------------------------
//
// Four single-line mutants passed every test: `MAX_NESTING` changed, `>=`
// for `>` in the depth check, the HTTP 400 naming the answer's id (held by
// the F7 HTTP test), and the front end's body bound raised. The nesting
// tests sat at 103 and 143; these sit on the bound itself.

/// The nested answer to a call, as JSON, `depth + 3` deep ([`nested_answer`]).
fn nested_json(id: &Value, depth: usize) -> String {
    answer(
        id,
        &format!(
            r#"{{"content":[{{"type":"text","text":"pong"}}],"_meta":{{"a":{}{}}}}}"#,
            "[".repeat(depth),
            "]".repeat(depth)
        ),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_stdio_answer_127_deep_is_read_and_128_deep_is_refused() {
    // F4: serde_json reads 127 levels into a value and refuses 128, and so
    // does the scan. A stdio server's answer exactly 127 deep is read; one
    // 128 deep is refused, at once.
    let (project, _scripts) = sh_project(&nested_answer(124), "60s");
    let serve = Serve::start(&project).await;
    let (within, _) = serve.call("svc__big").await;
    serve.stop().await;
    assert_eq!(text(&within), "pong", "127 deep: {within:?}");

    let (project, _scripts) = sh_project(&nested_answer(125), "60s");
    let serve = Serve::start(&project).await;
    let deep = serve.call("svc__big").await;
    serve.stop().await;
    assert_refused("a stdio answer 128 deep", &deep);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_an_http_answer_127_deep_is_read_and_128_deep_is_refused() {
    // The same bound on the HTTP transport, as JSON and as an SSE event.
    for (kind, sse) in [("JSON", false), ("SSE", true)] {
        for (depth, read) in [(124, true), (125, false)] {
            let url = raw_http_server(Arc::new(move |id: &Value| {
                let body = nested_json(id, depth);
                if sse {
                    Raw(
                        "200 OK",
                        "text/event-stream",
                        format!("data: {body}\n\n").into_bytes(),
                    )
                } else {
                    Raw("200 OK", "application/json", body.into_bytes())
                }
            }))
            .await;
            let project = Project::http("passthrough", &url);
            let serve = Serve::start(&project).await;
            let got = serve.call("web__big").await;
            serve.stop().await;
            let what = format!("an HTTP {kind} answer {} deep", depth + 3);
            if read {
                assert_eq!(text(&got.0), "pong", "{what}: {:?}", got.0);
            } else {
                assert_refused(&what, &got);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_the_http_front_end_reads_a_body_at_its_bound_and_refuses_one_byte_over() {
    // F5: the front end reads a client's body only up to rmcp's 4 MiB
    // bound. A body of exactly 4 MiB is read (here a call with a repeated
    // key, which the scan then refuses with 400); one byte more is refused
    // unread with 413 and `-32700`.
    const BOUND: usize = 4 * MIB;
    let project = Project::http("passthrough", "http://127.0.0.1:9/mcp");
    let (mut child, authority) = serve_http(&project).await;
    let body = |len: usize| {
        let head = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"web__big","arguments":{"to":"a","to":"b","pad":""#;
        let tail = r#""}}}"#;
        let mut body = head.as_bytes().to_vec();
        body.resize(len - tail.len(), b'p');
        body.extend_from_slice(tail.as_bytes());
        assert_eq!(body.len(), len);
        body
    };
    let (at_status, at_body) = post(&authority, "", &body(BOUND)).await;
    let (over_status, over_body) = post(&authority, "", &body(BOUND + 1)).await;
    let _ = child.start_kill();
    let at: Value = serde_json::from_str(&at_body).unwrap_or(Value::Null);
    let over: Value = serde_json::from_str(&over_body).unwrap_or(Value::Null);
    assert_eq!(
        (at_status, &at["error"]["code"], &at["id"]),
        (400, &json!(-32600), &json!(7)),
        "a body of exactly 4 MiB is read and scanned: {at_body:.300}"
    );
    assert_eq!(
        (over_status, &over["error"]["code"]),
        (413, &json!(-32700)),
        "a body one byte over 4 MiB: {over_body:.300}"
    );
}

// --- serde_json's own key for a number (#588, criterion 3) --------------------------------

/// Objects that hold the key: first, alone, not first, and escaped. Then
/// serde_json's key for a raw value, and a name it may add: the rule is the
/// prefix (the architect's ruling 8128717952).
const PRIVATE_KEY_OBJECTS: [&str; 6] = [
    r#"{"$serde_json::private::Number":"12"}"#,
    r#"{"$serde_json::private::Number":"12","a":1}"#,
    r#"{"a":1,"$serde_json::private::Number":"x"}"#,
    r#"{"a":1,"\u0024serde_json::private::Number":"12"}"#,
    r#"{"$serde_json::private::RawValue":"[1]"}"#,
    r#"{"a":1,"$serde_json::private::Next":0}"#,
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_servers_answer_with_the_number_key_is_refused_on_each_transport() {
    for object in PRIVATE_KEY_OBJECTS {
        let result = format!(
            r#"{{"content":[{{"type":"text","text":"pong"}}],"structuredContent":{{"k":{object}}}}}"#
        );
        for (what, kind) in [
            ("a JSON body", "application/json"),
            ("an SSE event", "text/event-stream"),
        ] {
            let result = result.clone();
            let url = raw_http_server(Arc::new(move |id: &Value| {
                let answer = answer(id, &result);
                let body = if kind == "text/event-stream" {
                    format!("data: {answer}\n\n")
                } else {
                    answer
                };
                Raw("200 OK", kind, body.into_bytes())
            }))
            .await;
            let project = Project::http("passthrough", &url);
            let serve = Serve::start(&project).await;
            let got = serve.call("web__big").await;
            serve.stop().await;
            assert_refused(&format!("{what}: {object}"), &got);
        }
        // The body goes through a file, so the shell reads none of it.
        let scripts = tempfile::tempdir().expect("dir");
        let file = scripts.path().join("result");
        std::fs::write(&file, &result).expect("write");
        let call = format!(
            r#"printf '%s%s%s%s}}\n' '{{"jsonrpc":"2.0","id":' "$id" ',"result":' "$(cat {})""#,
            file.display()
        );
        let (project, _server) = sh_project(&call, "60s");
        let serve = Serve::start(&project).await;
        let got = serve.call("svc__big").await;
        serve.stop().await;
        assert_refused(&format!("a stdio line: {object}"), &got);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_003_a_clients_call_with_the_number_key_is_refused_on_each_front() {
    let seen = Seen::default();
    let url = raw_http_server_seen(
        Arc::new(|id: &Value| {
            Raw(
                "200 OK",
                "application/json",
                answer(id, r#"{"content":[{"type":"text","text":"pong"}]}"#).into_bytes(),
            )
        }),
        seen.clone(),
    )
    .await;
    let project = Project::http("passthrough", &url);
    let call = |id: usize, object: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"web__big","arguments":{{"to":{object}}}}}}}"#
        )
    };
    let mut wrong = Vec::new();

    let mut session = Session::start(project.serve_command()).await;
    for (n, object) in PRIVATE_KEY_OBJECTS.iter().enumerate() {
        let id = 10 + n;
        session.send(&call(id, object)).await;
        let answer = session
            .answer(i64::try_from(id).expect("small"), AT_ONCE, u64::MAX)
            .await
            .unwrap_or(Value::Null);
        if answer["error"]["code"] != -32600 {
            wrong.push(format!("stdio, {object}: {answer}"));
        }
    }
    // The connection lives on, and a call without the key goes through.
    session.send(&call(99, "12")).await;
    let fine = session.answer(99, AT_ONCE, u64::MAX).await;
    assert!(fine.is_some_and(|a| a["result"].is_object()), "no answer");
    session.stop().await;

    let (mut child, authority) = serve_http(&project).await;
    for object in PRIVATE_KEY_OBJECTS {
        let (status, body) = post(&authority, "", call(7, object).as_bytes()).await;
        let answer: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
        if status != 400 || answer["error"]["code"] != -32600 || answer["id"] != 7 {
            wrong.push(format!("http, {object}: {status} {body}"));
        }
    }
    let _ = child.start_kill();

    let calls = seen
        .lock()
        .expect("seen")
        .iter()
        .filter(|body| body["method"] == "tools/call")
        .count();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(calls, 1, "a refused call reached the server");
}

/// A script's own dict with the key: the script gets a `TypeError` it can
/// catch, the call is not made, and the run goes on (#588, amendment 6: the
/// friendly message is the worker's, the line is the host's decoder).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_002_a_scripts_call_with_the_number_key_is_a_type_error() {
    let seen = Seen::default();
    let url = raw_http_server_seen(
        Arc::new(|id: &Value| {
            Raw(
                "200 OK",
                "application/json",
                answer(id, r#"{"content":[{"type":"text","text":"pong"}]}"#).into_bytes(),
            )
        }),
        seen.clone(),
    )
    .await;
    let project = Project::http("code", &url);
    let serve = Serve::start(&project).await;
    let mut wrong = Vec::new();
    for call in [
        "web.big(to=d)",
        "web.big(to=[1, e])",
        "web.big(**d)",
        "web.big(**e)",
    ] {
        let code = format!(
            "k = '$serde_json::private' + '::Number'\nd = {{k: '12'}}\ne = {{'a': 1, k: 'x'}}\n\
             try:\n    {call}\nexcept TypeError as error:\n    print('caught', error)\n\
             print('went on')\n"
        );
        let said = text(&serve.execute(&code).await);
        if !(said.contains("caught") && said.contains("went on")) {
            wrong.push(format!("{call}: {said}"));
        }
    }
    let stderr = serve.stop().await;
    assert!(wrong.is_empty(), "{}\n{stderr}", wrong.join("\n"));
    let seen = seen.lock().expect("seen");
    assert!(seen.iter().all(|body| body["method"] != "tools/call"));
}
