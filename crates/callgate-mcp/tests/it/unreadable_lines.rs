//! #453: a stdio server's lines that callgate cannot read, through the
//! dispatcher.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use callgate_mcp::{Dispatcher, ServerConfig};
use serde_json::json;

use crate::support::{call, permit, within};

/// A `/bin/sh` MCP server in `dir` with one tool, `slow`: a call to it gets
/// one line on stdout that is not JSON, and no answer.
fn logging_server(dir: &Path) -> PathBuf {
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
                r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"logging","version":"1"}}"#
            )
        ),
        format!(
            "    tools/list) {} ;;",
            reply(r#"{"tools":[{"name":"slow","inputSchema":{"type":"object"}}]}"#)
        ),
        r#"    tools/call) printf '%s\n' "svc: working on call $id" ;;"#.to_owned(),
        r#"    *) printf '%s\n' '{"jsonrpc":"2.0","id":'"$id"',"error":{"code":-32601,"message":"Method not found"}}' ;;"#.to_owned(),
        "  esac".to_owned(),
        "done".to_owned(),
        String::new(),
    ]
    .join("\n");
    let path = dir.join("logging-server.sh");
    std::fs::write(&path, script).expect("write the server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// #453, rule 4 of the architect's 8244720795: the count a `timeout` gives
/// is of the lines callgate could not read between the request's send and
/// its end. Two calls: the first is sent and its server writes a log line;
/// a second later the second is sent and the server writes another. The
/// first waited through two lines, the second through one, and each
/// `timeout` says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_a_timeout_counts_the_lines_between_its_send_and_its_end() {
    let dir = tempfile::tempdir().expect("dir");
    let server =
        ServerConfig::stdio("svc", logging_server(dir.path())).timeout(Duration::from_secs(3));
    let dispatcher = Arc::new(Dispatcher::new(vec![server]).expect("a valid config"));
    // Started and listed first: no line comes before the calls.
    let probed = within(dispatcher.probe("svc")).await.expect("started");
    assert_eq!(probed.unreadable_lines, 0);
    let first = tokio::spawn({
        let dispatcher = Arc::clone(&dispatcher);
        async move {
            let call = call("svc.slow", json!({}));
            let permit = permit(&call).await;
            dispatcher.call(permit, call).await
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = {
        let call = call("svc.slow", json!({}));
        let permit = permit(&call).await;
        within(dispatcher.call(permit, call)).await
    };
    let first = within(first).await.expect("joined");
    let first = first.expect_err("the first call has no answer");
    let second = second.expect_err("the second call has no answer");
    assert_eq!(
        (first.code(), first.unreadable_lines()),
        ("timeout", 2),
        "{first}"
    );
    assert_eq!(
        (second.code(), second.unreadable_lines()),
        ("timeout", 1),
        "{second}"
    );
    within(dispatcher.shutdown()).await;
}

/// #453, criterion 7 of the architect's 8013890575: the `server_messages`
/// fuzz target's `unreadable_*` seeds are its three cases, a byte that is not
/// UTF-8, JSON cut short, and UTF-8 that is not JSON, each after an `id` the
/// scan reads. As a stdio server's line, each is given once, as the answer
/// to the request that waits for its `id`, and rmcp reads no JSON in what
/// passes on.
#[test]
fn tru_002_the_unreadable_seeds_are_given_once_with_their_id() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/server_messages");
    let mut seen = Vec::new();
    for (seed, id) in [
        ("unreadable_not_utf8", 5),
        ("unreadable_cut_short", 6),
        ("unreadable_not_json", 7),
    ] {
        let mut line = std::fs::read(root.join(seed)).expect("read the seed");
        assert!(
            serde_json::from_slice::<serde_json::Value>(&line).is_err(),
            "{seed}"
        );
        line.push(b'\n');
        let scanned = callgate_mcp::scan_stdio_lines(&line, callgate_mcp::MAX_MESSAGE_BYTES);
        assert!(
            scanned.answers.is_empty() && scanned.refused.is_empty(),
            "{seed}"
        );
        assert_eq!(
            scanned.unreadable,
            [(0, Some(rmcp::model::RequestId::Number(id)))],
            "{seed}"
        );
        let passed = scanned
            .passed
            .strip_suffix(b"\n")
            .unwrap_or(&scanned.passed);
        assert!(
            serde_json::from_slice::<serde_json::Value>(passed).is_err(),
            "{seed}"
        );
        seen.push(seed);
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&root)
        .expect("seeds")
        .map(|entry| {
            entry
                .expect("seed")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("unreadable_"))
        .collect();
    on_disk.sort();
    seen.sort_unstable();
    assert_eq!(on_disk, seen);
}

/// A `/bin/sh` MCP server in `dir` whose answer to `initialize` is cut
/// short, and which answers nothing more.
fn cut_short_start(dir: &Path) -> PathBuf {
    let script = [
        "#!/bin/sh",
        "while read -r line; do",
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#,
        r#"  [ -z "$id" ] && continue"#,
        r#"  printf '%s\n' '{"jsonrpc":"2.0","id":'"$id"',"result":{"protocolVersion":"2025-11-25","capabilities":'"#,
        "done",
        "",
    ]
    .join("\n");
    let path = dir.join("cut-short-start.sh");
    std::fs::write(&path, script).expect("write the server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// #453, point 3 of the architect's 8245698866 on #782: an answer to
/// `initialize` callgate cannot read is counted, and the start ends at its
/// `timeout`, saying how many such lines came in that time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_a_start_that_ends_at_its_timeout_says_how_many_lines_came() {
    let dir = tempfile::tempdir().expect("dir");
    let limit = Duration::from_secs(2);
    let server = ServerConfig::stdio("svc", cut_short_start(dir.path())).timeout(limit);
    let dispatcher = Dispatcher::new(vec![server]).expect("a valid config");
    let error = within(dispatcher.probe("svc"))
        .await
        .expect_err("the start ends at its timeout");
    assert_eq!(error.code(), "server_unavailable", "{error}");
    assert_eq!(error.start_timeout(), Some(limit), "{error}");
    assert_eq!(error.unreadable_lines(), 1, "{error}");
    assert!(
        error
            .message()
            .contains("1 line(s) callgate could not read"),
        "{error}"
    );
    within(dispatcher.shutdown()).await;
}

/// What [`cut_sse_server`] does when rmcp asks for its events again.
#[derive(Debug, Clone, Copy)]
enum Again {
    /// It gives the cut event whole.
    Comes,
    /// It refuses the GET: 405.
    Refused,
    /// It answers the GET with an SSE response that ends with nothing.
    Nothing,
}

/// An MCP server over HTTP with one tool, `echo`, whose answer to a call is
/// the reviewer's case on #782 (8246601120): an SSE response with no length,
/// ended by its connection, that ends in the answer cut part way, after a
/// priming event `e1` with `retry: 50`. A GET with `Last-Event-ID` gets
/// `again`; one without it is refused (no standalone stream). Returns its
/// URL and the `Last-Event-ID`s of the GETs it was sent.
async fn cut_sse_server(again: Again) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let call_id = Arc::new(std::sync::Mutex::new(serde_json::Value::Null));
    let heard = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let asked = Arc::clone(&heard);
            let call_id = Arc::clone(&call_id);
            tokio::spawn(async move {
                let _ = answer_cut(stream, again, &asked, &call_id).await;
            });
        }
    });
    (url, asked)
}

/// One HTTP exchange of [`cut_sse_server`].
async fn answer_cut(
    mut stream: tokio::net::TcpStream,
    again: Again,
    asked: &std::sync::Mutex<Vec<String>>,
    call_id: &std::sync::Mutex<serde_json::Value>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        data.extend_from_slice(&chunk[..read]);
    };
    let head = String::from_utf8_lossy(&data[..head_end]).to_ascii_lowercase();
    let header = |name: &str| {
        head.lines()
            .find_map(|line| line.strip_prefix(&format!("{name}:")))
            .map(|value| value.trim().to_owned())
    };
    let length: usize = header("content-length")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    while data.len() < head_end + length {
        let read = stream.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        data.extend_from_slice(&chunk[..read]);
    }
    let body = &data[head_end..(head_end + length).min(data.len())];
    let json = |value: serde_json::Value| {
        let body = value.to_string();
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             connection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let refused =
        "HTTP/1.1 405 Method Not Allowed\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
    let events = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
    let reply = if head.starts_with("post ") {
        let message: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        match (message["method"].as_str(), message.get("id").cloned()) {
            (_, None) => {
                "HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\nconnection: close\r\n\r\n".to_owned()
            }
            (Some("initialize"), Some(id)) => json(json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "cut", "version": "1"}}})),
            (Some("tools/list"), Some(id)) => json(json!({"jsonrpc": "2.0", "id": id, "result": {
                "tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}})),
            (Some("tools/call"), Some(id)) => {
                let cut = format!(
                    "{events}id: e1\nretry: 50\ndata:\n\nid: e2\ndata: \
                     {{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"content\":[{{\"type\":\"text\",\"te"
                );
                *call_id.lock().expect("lock") = id;
                cut
            }
            (_, Some(id)) => json(json!({"jsonrpc": "2.0", "id": id,
                "error": {"code": -32601, "message": "Method not found"}})),
        }
    } else if head.starts_with("get ") {
        match header("last-event-id") {
            None => refused.to_owned(),
            Some(from) => {
                asked.lock().expect("lock").push(from);
                match again {
                    Again::Comes => {
                        let id = call_id.lock().expect("lock").clone();
                        let answer = json!({"jsonrpc": "2.0", "id": id,
                            "result": {"content": [{"type": "text", "text": "pong"}]}});
                        format!("{events}id: e2\ndata: {answer}\n\n")
                    }
                    Again::Refused => refused.to_owned(),
                    Again::Nothing => events.to_owned(),
                }
            }
        }
    } else {
        refused.to_owned()
    };
    stream.write_all(reply.as_bytes()).await?;
    stream.shutdown().await
}

/// #453, point 1 of the architect's 8246628320 on #782 (the reviewer's
/// 8246601120): an SSE answer its response ends in, cut part way after an
/// event with an id, is no event by SSE's rules. rmcp asks for it again
/// with `Last-Event-ID`, once, and the call returns the whole answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_an_sse_answer_its_response_ends_in_comes_when_asked_for_again() {
    let (url, asked) = cut_sse_server(Again::Comes).await;
    let server = ServerConfig::http("cut", url).timeout(Duration::from_secs(10));
    let dispatcher = Dispatcher::new(vec![server]).expect("a valid config");
    let call = call("cut.echo", json!({}));
    let permit = permit(&call).await;
    let answer = within(dispatcher.call(permit, call))
        .await
        .expect("the whole answer");
    let answer = serde_json::to_value(&answer).expect("JSON");
    assert_eq!(answer["content"][0]["text"], "pong", "{answer}");
    assert_eq!(*asked.lock().expect("lock"), ["e1"]);
    within(dispatcher.shutdown()).await;
}

/// #453, point 3 of the architect's 8246628320 on #782: the same cut
/// answer, and asking again brings no answer. Each ending accounts for the
/// event once:
///
/// - the GET is refused (405): rmcp gives up asking and tells the request
///   its response closed before its answer, which callgate knows; the call
///   fails then, as an answer callgate could not read, and nothing is
///   counted;
/// - the GET's stream ends with nothing, each time rmcp asks: callgate
///   cannot know the answer will not come, so the call ends at its
///   `timeout`, with the event in its `unreadable_lines`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_an_sse_answer_asked_for_again_that_does_not_come_is_accounted_once() {
    let limit = Duration::from_secs(10);
    let (url, asked) = cut_sse_server(Again::Refused).await;
    let dispatcher = Dispatcher::new(vec![ServerConfig::http("cut", url).timeout(limit)])
        .expect("a valid config");
    let call_refused = call("cut.echo", json!({}));
    let permit_refused = permit(&call_refused).await;
    let began = std::time::Instant::now();
    let refused = within(dispatcher.call(permit_refused, call_refused))
        .await
        .expect_err("no answer");
    assert!(
        began.elapsed() < limit / 2,
        "it waited {:?}",
        began.elapsed()
    );
    assert_eq!(
        (
            refused.code(),
            refused.unreadable_answer(),
            refused.unreadable_lines()
        ),
        ("protocol_error", true, 0),
        "{refused}"
    );
    assert_eq!(*asked.lock().expect("lock"), ["e1"]);
    within(dispatcher.shutdown()).await;

    let limit = Duration::from_secs(3);
    let (url, asked) = cut_sse_server(Again::Nothing).await;
    let dispatcher = Dispatcher::new(vec![ServerConfig::http("cut", url).timeout(limit)])
        .expect("a valid config");
    let call_nothing = call("cut.echo", json!({}));
    let permit_nothing = permit(&call_nothing).await;
    let nothing = within(dispatcher.call(permit_nothing, call_nothing))
        .await
        .expect_err("no answer");
    assert_eq!(
        (nothing.code(), nothing.unreadable_lines()),
        ("timeout", 1),
        "{nothing}"
    );
    let asked = asked.lock().expect("lock").clone();
    assert!(
        !asked.is_empty() && asked.iter().all(|from| from == "e1"),
        "{asked:?}"
    );
    within(dispatcher.shutdown()).await;
}

/// A child process killed and waited on when dropped, so a row that fails
/// or panics before its end leaves no process behind.
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// #453, the reviewer's 8248180788 on #782, row 1 of the architect's
/// 8248077471 as a client sees it: a server that polls answers the POST
/// with an event with an id and a `retry` and no data (`e1`, `retry: 50`),
/// and closes the response before the answer. The response rmcp asks for
/// again with `Last-Event-ID: e1` ends inside the answer's event; the next
/// one gives it whole. The call gets the whole answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_an_answer_cut_in_a_response_asked_for_again_is_read_on_the_next() {
    let dir = tempfile::tempdir().expect("dir");
    let path = dir.path().join("s.py");
    std::fs::write(&path, r#"
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
last = {}
class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def body(self, status, kind, data):
        self.send_response(status)
        if kind: self.send_header("content-type", kind)
        self.send_header("content-length", str(len(data))); self.send_header("mcp-session-id", "s1")
        self.end_headers(); self.wfile.write(data)
    def sse(self, data):
        # No length: the body ends when the connection closes.
        self.send_response(200); self.send_header("content-type", "text/event-stream")
        self.send_header("connection", "close"); self.end_headers()
        self.wfile.write(data); self.wfile.flush(); self.close_connection = True
    def do_DELETE(self): self.body(200, None, b"")
    def do_GET(self):
        at = self.headers.get("last-event-id")
        print("GET", at, file=sys.stderr, flush=True)
        if at is None: return self.body(405, None, b"")
        last["gets"] = last.get("gets", 0) + 1
        if last["gets"] == 1: return self.sse(b"id: e2\ndata: " + last["answer"][:-20])
        self.sse(b"id: e2\ndata: " + last["answer"] + b"\n\n")
    def do_POST(self):
        m = json.loads(self.rfile.read(int(self.headers["content-length"])))
        if "id" not in m or "method" not in m: return self.body(202, None, b"")
        def ok(r): return json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}).encode()
        k = m["method"]
        if k == "initialize": return self.body(200, "application/json", ok({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "x", "version": "1"}}))
        if k == "tools/list": return self.body(200, "application/json", ok({"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}))
        if k == "tools/call":
            last["answer"] = ok({"content": [{"type": "text", "text": "the whole answer"}]})
            return self.sse(b"id: e1\nretry: 50\ndata:\n\n")
        self.body(200, "application/json", json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -32601, "message": "no"}}).encode())
s = ThreadingHTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1] + ".tmp", "w").write(str(s.server_port))
import os; os.rename(sys.argv[1] + ".tmp", sys.argv[1])
s.serve_forever()
"#).expect("write");
    let port = dir.path().join("port");
    // The server stops when the row ends, however it ends.
    let python = KillOnDrop(
        std::process::Command::new("python3")
            .arg("-I")
            .arg(&path)
            .arg(&port)
            .spawn()
            .expect("python3 on PATH"),
    );
    within(async {
        while !port.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let url = format!(
        "http://127.0.0.1:{}/mcp",
        std::fs::read_to_string(&port).expect("port")
    );
    let server = ServerConfig::http("svc", url).timeout(Duration::from_secs(5));
    let dispatcher = Dispatcher::new(vec![server]).expect("config");
    let call = call("svc.slow", json!({}));
    let permit = permit(&call).await;
    let got = within(dispatcher.call(permit, call)).await;
    within(dispatcher.shutdown()).await;
    drop(python);
    let answer = serde_json::to_value(got.expect("the whole answer")).expect("JSON");
    assert_eq!(answer["content"][0]["text"], "the whole answer", "{answer}");
}
