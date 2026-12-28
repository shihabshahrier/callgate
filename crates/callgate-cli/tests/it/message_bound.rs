//! CON-001 (#170): every downstream message is bounded at 16 MiB, on every
//! transport: a stdio line, an SSE event, an HTTP JSON body and a non-2xx
//! HTTP body. callgate reads an HTTP body in chunks and stops at the bound;
//! a `Content-Length` over it is refused before any of the body is read.
//!
//! What an oversized message does:
//! - a `tools/list` page: the listing fails with `listing_too_large`
//!   (`limit` = `message`), as on stdio since #168;
//! - a call's answer: the call fails at once, not after its timeout, with
//!   the model-facing `unsupported_response`, the text "The answer is over
//!   the 16 MiB bound on one message." and the next sentence "Use another
//!   tool, or ask for less (a narrower query or a smaller page).",
//!   `details` `{"server", "cause": "message_too_large"}`; the journal
//!   records that error, and the result is never stored;
//! - anything else (a notification): dropped, logged once at `warn` naming
//!   the server and the size, and the connection stays up.
//!
//! The HTTP servers here are written by hand on 127.0.0.1, so a test can
//! send any body: an exact size, a status, an SSE event, a `Content-Length`
//! whose body never comes, a chunked body of 1 GiB.
//!
//! Assumed by these tests, for the architect to confirm: "just under" is
//! 1 KiB under the bound (64 KiB for a call's answer, which callgate passes
//! on to its own client, whose line has the same bound); a non-2xx body
//! over the bound on a listing is `listing_too_large` like any oversized
//! listing message; "at once" is within 15 s with the server's timeout at
//! 60 s (the issue says under 1 s; the ruling on #170 set 15 s, clear of
//! load noise on the shared box and still 4x away from the timeout).

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::support::{Run, callgate_with_env};

/// The bound on one message, in bytes.
const BOUND: usize = 16 * 1_048_576;

/// What a test may wait for "at once" (see the module documentation).
pub(crate) const AT_ONCE: Duration = Duration::from_secs(15);

const LIMIT: Duration = Duration::from_secs(120);

/// How long a test waits for a call's answer: past the server's 60 s
/// timeout, so a call that waits it out still gets its `timeout` answer.
const CALL_LIMIT: Duration = Duration::from_secs(70);

// --- a hand-written Streamable HTTP MCP server -----------------------------------------

/// What the server answers to one request.
#[derive(Clone)]
pub(crate) enum Reply {
    /// `200 OK`, `application/json`, this body.
    Json(String),
    /// This status line, `text/plain`, this body.
    Status(&'static str, String),
    /// `200 OK`, `text/event-stream`, these events (each a JSON message).
    Sse(Vec<String>),
    /// `200 OK`, `application/json`, a `Content-Length` of this many bytes,
    /// and then no body at all: the connection stays open.
    NoBody(usize),
    /// This status line, `application/json`, this body sent chunked, with
    /// no `Content-Length`: only reading it shows its size.
    ChunkedBody(&'static str, String),
    /// `200 OK`, `application/json`, chunked: the call result for this id
    /// whose text is `bytes` long, written 1 MiB at a time until the client
    /// goes away.
    Chunked(Value, usize),
}

/// How the server answers `tools/list` and `tools/call`, given the request id.
pub(crate) type Answer = Arc<dyn Fn(&Value) -> Reply + Send + Sync>;

/// A JSON-RPC result for `id`.
fn result(id: &Value, result: Value) -> String {
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

/// The one tool of [`small_listing`].
fn big_tool() -> Value {
    json!({"name": "big", "description": "Answers a lot.", "inputSchema": {"type": "object"}})
}

/// One tool, `big`, listed normally.
pub(crate) fn small_listing(id: &Value) -> Reply {
    Reply::Json(result(id, json!({"tools": [big_tool()]})))
}

/// What [`small_listing`] lists, for the lock that pins it (CON-004): the
/// test kit cannot read a server that is a test's own HTTP handler.
pub(crate) struct SmallListing;

impl callgate_testkit::home::Listing for SmallListing {
    fn listed_tools(&self) -> Vec<rmcp::model::Tool> {
        vec![serde_json::from_value(big_tool()).expect("a tool")]
    }
}

/// A `tools/list` answer for `id` whose JSON is exactly `total` bytes: tools
/// with descriptions of at most 1,000,000 bytes (within `tool_description_kb`
/// at its largest), the last one padded to the size.
fn listing_of(id: &Value, total: usize) -> String {
    let body = |descriptions: &[usize]| {
        let tools: Vec<Value> = descriptions
            .iter()
            .enumerate()
            .map(|(n, bytes)| {
                json!({"name": format!("t{n}"), "description": "d".repeat(*bytes),
                       "inputSchema": {"type": "object"}})
            })
            .collect();
        result(id, json!({"tools": tools}))
    };
    // Each description adds its own length to the JSON, so the sizes are
    // counted with empty descriptions, and the whole body is written once.
    let mut descriptions: Vec<usize> = Vec::new();
    loop {
        descriptions.push(0);
        let empty = body(&vec![0; descriptions.len()]).len();
        let base = empty + descriptions.iter().sum::<usize>();
        let room = total.checked_sub(base).expect("room for the tool");
        if room <= 1_000_000 {
            *descriptions.last_mut().expect("a tool") = room;
            break;
        }
        *descriptions.last_mut().expect("a tool") = 1_000_000;
    }
    let text = body(&descriptions);
    assert_eq!(text.len(), total);
    text
}

/// A `tools/call` answer for `id` whose JSON is exactly `total` bytes.
fn answer_of(id: &Value, total: usize) -> String {
    let body = |bytes: usize| {
        result(
            id,
            json!({"content": [{"type": "text", "text": "a".repeat(bytes)}], "isError": false}),
        )
    };
    let text = body(total - body(0).len());
    assert_eq!(text.len(), total);
    text
}

/// Serves MCP on 127.0.0.1 until the test ends, answering `tools/list` and
/// `tools/call` as `list` and `call` say. Returns the URL.
pub(crate) async fn http_server(list: Answer, call: Answer) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("listen");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(connection(stream, list.clone(), call.clone()));
        }
    });
    url
}

/// Answers the requests on one connection (keep-alive) until it closes.
async fn connection(mut stream: tokio::net::TcpStream, list: Answer, call: Answer) {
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
        let method = body["method"].as_str().unwrap_or_default().to_owned();
        let id = body["id"].clone();
        let reply = if !head.starts_with("post ") {
            Reply::Status("405 Method Not Allowed", String::new())
        } else if method == "initialize" {
            Reply::Json(result(
                &id,
                json!({"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "web", "version": "1"}}),
            ))
        } else if id.is_null() {
            Reply::Status("202 Accepted", String::new())
        } else if method == "tools/list" {
            list(&id)
        } else if method == "tools/call" {
            call(&id)
        } else {
            Reply::Json(
                json!({"jsonrpc": "2.0", "id": id,
                       "error": {"code": -32601, "message": "Method not found"}})
                .to_string(),
            )
        };
        if !send(&mut stream, reply).await {
            return;
        }
    }
}

/// Writes `reply`; false once the connection cannot go on.
async fn send(stream: &mut tokio::net::TcpStream, reply: Reply) -> bool {
    let whole = |status: &str, kind: &str, body: &str| {
        format!(
            "HTTP/1.1 {status}\r\ncontent-type: {kind}\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
    };
    match reply {
        Reply::Json(body) => stream
            .write_all(whole("200 OK", "application/json", &body).as_bytes())
            .await
            .is_ok(),
        Reply::Status(status, body) => stream
            .write_all(whole(status, "text/plain", &body).as_bytes())
            .await
            .is_ok(),
        Reply::Sse(events) => {
            let body: String = events
                .iter()
                .map(|event| format!("event: message\ndata: {event}\n\n"))
                .collect();
            stream
                .write_all(whole("200 OK", "text/event-stream", &body).as_bytes())
                .await
                .is_ok()
        }
        Reply::ChunkedBody(status, body) => {
            let head = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n"
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return false;
            }
            for piece in body.as_bytes().chunks(1_048_576) {
                let mut framed = format!("{:x}\r\n", piece.len()).into_bytes();
                framed.extend_from_slice(piece);
                framed.extend_from_slice(b"\r\n");
                if stream.write_all(&framed).await.is_err() {
                    return false;
                }
            }
            stream.write_all(b"0\r\n\r\n").await.is_ok()
        }
        Reply::NoBody(declared) => {
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {declared}\r\n\r\n"
            );
            if stream.write_all(head.as_bytes()).await.is_err() {
                return false;
            }
            // The body never comes; the connection stays open until the
            // client gives up on it.
            let mut sink = [0u8; 1024];
            while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
            false
        }
        Reply::Chunked(id, bytes) => {
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n";
            let start = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"result":{{"content":[{{"type":"text","text":""#
            );
            let end = r#""}],"isError":false}}"#;
            let chunk = |data: &[u8]| {
                let mut framed = format!("{:x}\r\n", data.len()).into_bytes();
                framed.extend_from_slice(data);
                framed.extend_from_slice(b"\r\n");
                framed
            };
            if stream.write_all(head.as_bytes()).await.is_err()
                || stream.write_all(&chunk(start.as_bytes())).await.is_err()
            {
                return false;
            }
            let filler = vec![b'a'; 1_048_576];
            let mut sent = 0;
            while sent < bytes {
                let n = filler.len().min(bytes - sent);
                if stream.write_all(&chunk(&filler[..n])).await.is_err() {
                    return false;
                }
                sent += n;
            }
            let _ = stream.write_all(&chunk(end.as_bytes())).await;
            let _ = stream.write_all(b"0\r\n\r\n").await;
            false
        }
    }
}

// --- a project around one server -------------------------------------------------------

pub(crate) struct Project {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Project {
    /// The project's directory: its config and its journal.
    pub(crate) fn dir(&self) -> &std::path::Path {
        self.dir.path()
    }

    /// `servers` in `mode`, every listing limit and `result_kb` at its
    /// largest, a journal, and a rule allowing every tool.
    pub(crate) fn new(mode: &str, servers: &str) -> Project {
        Project::pinning(mode, servers, &[])
    }

    /// [`new`](Self::new), the lock pinning what each of `listings` lists.
    pub(crate) fn pinning(
        mode: &str,
        servers: &str,
        listings: &[(&str, &dyn callgate_testkit::home::Listing)],
    ) -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        callgate_testkit::home::write_config_with(
            &dir.path().join("callgate.toml"),
            &format!(
                "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n\
                 [limits]\nlisting_mb = 256\nlisting_tools = 10000\ntool_description_kb = 1024\n\
                 tool_schema_kb = 1024\nresult_kb = 16384\n\n{servers}\n[[rule]]\nid = \"all\"\ntools = [\"*\"]\n\
                 verdict = \"allow\"\n",
                format!("sqlite:{}", dir.path().join("journal.db").display()),
            ),
            listings,
        );
        Project { dir, home }
    }

    /// The HTTP server at `url` as `web`, its lock pinning [`small_listing`]'s
    /// tool.
    pub(crate) fn http(mode: &str, url: &str) -> Project {
        Project::pinning(
            mode,
            &format!("[server.web]\nurl = {url:?}\ntimeout = \"60s\"\n"),
            &[("web", &SmallListing)],
        )
    }

    /// `callgate serve --stdio` in the project, with its home and nothing
    /// else of this process's environment but `PATH`.
    pub(crate) fn serve_command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(self.dir.path())
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("TMPDIR", self.home.path());
        command
    }

    fn callgate(&self, args: &[&str]) -> Run {
        callgate_with_env(self.dir.path(), self.home.path(), &[], args)
    }

    /// `web`'s entry in `tools list --json`, and how long the command took.
    fn listing(&self) -> (Value, Duration) {
        let began = Instant::now();
        let run = self.callgate(&["tools", "list", "--json"]);
        let took = began.elapsed();
        let document: Value = serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
            panic!(
                "not one JSON document ({e}): {}\n{}",
                run.stdout, run.stderr
            )
        });
        let web = document["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .find(|s| s["name"] == "web")
            .cloned()
            .unwrap_or_else(|| panic!("web is not reported: {document}"));
        (web, took)
    }
}

/// `web`'s listing failed over the bound on one message, at once.
#[track_caller]
fn assert_listing_too_large(what: &str, (web, took): &(Value, Duration)) {
    assert_eq!(web["status"], "fail", "{what}: {web}");
    let error = web["error"].as_str().unwrap_or_default();
    assert!(
        error.contains("listing_too_large") && error.contains("16 MiB"),
        "{what}: the error does not say `listing_too_large` and name `16 MiB`: {web}"
    );
    assert!(*took < AT_ONCE, "{what}: took {took:?}");
}

/// `serve --stdio`, connected.
pub(crate) struct Serve {
    child: tokio::process::Child,
    client: callgate_testkit::Client,
}

impl Serve {
    pub(crate) async fn start(project: &Project) -> Serve {
        let mut child = project
            .serve_command()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("serve");
        let transport = rmcp::transport::IntoTransport::<
            rmcp::RoleClient,
            std::io::Error,
            rmcp::transport::async_rw::TransportAdapterAsyncRW,
        >::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle(
                (),
                transport,
                callgate_testkit::Revision::V2026_07_28.lifecycle(),
            ),
        )
        .await
        .expect("handshake in time")
        .expect("handshake");
        Serve { child, client }
    }

    /// Calls `tool` (passthrough), and how long its answer took.
    pub(crate) async fn call(&self, tool: &str) -> (rmcp::model::CallToolResult, Duration) {
        let request = rmcp::model::CallToolRequestParams::new(tool.to_owned());
        let began = Instant::now();
        let answer = tokio::time::timeout(CALL_LIMIT, self.client.call_tool(request))
            .await
            .unwrap_or_else(|_| panic!("{tool}: no answer within {CALL_LIMIT:?}"))
            .expect("an answer");
        (answer, began.elapsed())
    }

    /// Runs `code` with `execute_code` (code mode).
    pub(crate) async fn execute(&self, code: &str) -> rmcp::model::CallToolResult {
        let serde_json::Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        let request =
            rmcp::model::CallToolRequestParams::new("execute_code").with_arguments(arguments);
        tokio::time::timeout(CALL_LIMIT, self.client.call_tool(request))
            .await
            .unwrap_or_else(|_| panic!("execute_code: no answer within {CALL_LIMIT:?}"))
            .expect("an answer")
    }

    /// Ends the session; serve's stderr.
    pub(crate) async fn stop(self) -> String {
        drop(self.client);
        let mut child = self.child;
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = tokio::time::timeout(LIMIT, pipe.read_to_string(&mut stderr)).await;
        }
        let _ = tokio::time::timeout(LIMIT, child.wait()).await;
        stderr
    }
}

pub(crate) fn text(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|c| c.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A call's answer was over the bound: `unsupported_response` at once,
/// saying so, with `details` naming `server`.
#[track_caller]
fn assert_answer_too_large(
    what: &str,
    (answer, took): &(rmcp::model::CallToolResult, Duration),
    server: &str,
) {
    assert_eq!(answer.is_error, Some(true), "{what}: {}", text(answer));
    let structured = answer.structured_content.clone().unwrap_or(Value::Null);
    assert_eq!(
        structured["code"], "unsupported_response",
        "{what}: {structured}"
    );
    assert_eq!(
        structured["details"],
        json!({"server": server, "cause": "message_too_large"}),
        "{what}: {structured}"
    );
    let said = text(answer);
    for sentence in [
        "The answer is over the 16 MiB bound on one message.",
        "Use another tool, or ask for less (a narrower query or a smaller page).",
    ] {
        assert!(
            said.contains(sentence),
            "{what}: the text lacks {sentence:?}: {said}"
        );
    }
    assert!(*took < AT_ONCE, "{what}: took {took:?}, not at once");
}

// --- HTTP: listings --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_json_body_listing_over_16_mib_fails_as_too_large() {
    for (total, over) in [(BOUND - 1_024, false), (BOUND + 1_024, true)] {
        let url = http_server(
            Arc::new(move |id| Reply::Json(listing_of(id, total))),
            Arc::new(|id| Reply::Json(answer_of(id, 100))),
        )
        .await;
        let project = Project::http("code", &url);
        let listing = project.listing();
        let what = format!("a JSON listing of {total} bytes");
        if over {
            assert_listing_too_large(&what, &listing);
        } else {
            assert_eq!(listing.0["status"], "ok", "{what}: {}", listing.0);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_non_2xx_body_over_16_mib_fails_as_too_large() {
    for (total, over) in [(BOUND - 1_024, false), (BOUND + 1_024, true)] {
        let url = http_server(
            Arc::new(move |_| Reply::Status("500 Internal Server Error", "E".repeat(total))),
            Arc::new(|id| Reply::Json(answer_of(id, 100))),
        )
        .await;
        let project = Project::http("code", &url);
        let listing = project.listing();
        let what = format!("a 500 body of {total} bytes");
        if over {
            assert_listing_too_large(&what, &listing);
        } else {
            // An ordinary HTTP error, read whole.
            let web = &listing.0;
            assert_eq!(web["status"], "fail", "{what}: {web}");
            let error = web["error"].as_str().unwrap_or_default();
            assert!(!error.contains("listing_too_large"), "{what}: {web}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_chunked_body_over_16_mib_fails_as_too_large() {
    // Tester's review of #171: with no `Content-Length`, only reading the
    // body shows its size, so these cover the chunked read's own bound (the
    // other listing cases are refused from their heads). A listing, and a
    // JSON 500 body (an HTTP error read for its JSON-RPC error).
    for (status, json_error) in [("200 OK", false), ("500 Internal Server Error", true)] {
        for (total, over) in [(BOUND - 1_024, false), (BOUND + 1_024, true)] {
            let url = http_server(
                Arc::new(move |id| {
                    let body = if json_error {
                        let error = json!({"jsonrpc": "2.0", "id": id,
                                           "error": {"code": -32603, "message": ""}})
                        .to_string();
                        // Padded to `total` bytes in the error message.
                        let pad = total - error.len();
                        json!({"jsonrpc": "2.0", "id": id,
                               "error": {"code": -32603, "message": "e".repeat(pad)}})
                        .to_string()
                    } else {
                        listing_of(id, total)
                    };
                    assert_eq!(body.len(), total);
                    Reply::ChunkedBody(status, body)
                }),
                Arc::new(|id| Reply::Json(answer_of(id, 100))),
            )
            .await;
            let project = Project::http("code", &url);
            let listing = project.listing();
            let what = format!("a chunked {status} body of {total} bytes");
            if over {
                assert_listing_too_large(&what, &listing);
            } else if json_error {
                let web = &listing.0;
                assert_eq!(web["status"], "fail", "{what}: {web}");
                let error = web["error"].as_str().unwrap_or_default();
                assert!(!error.contains("listing_too_large"), "{what}: {web}");
            } else {
                assert_eq!(listing.0["status"], "ok", "{what}: {}", listing.0);
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_content_length_over_the_bound_is_refused_before_the_body() {
    // The head says 17 MiB, and no body ever comes: callgate refuses it from
    // the head, without waiting for the body or the 60 s timeout.
    let url = http_server(
        Arc::new(|_| Reply::NoBody(17 * 1_048_576)),
        Arc::new(|id| Reply::Json(answer_of(id, 100))),
    )
    .await;
    let project = Project::http("code", &url);
    assert_listing_too_large("a 17 MiB Content-Length", &project.listing());
}

// --- calls -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_json_body_call_answer_over_16_mib_fails_at_once() {
    for (total, over) in [(BOUND - 65_536, false), (BOUND + 1_024, true)] {
        let url = http_server(
            Arc::new(small_listing),
            Arc::new(move |id| Reply::Json(answer_of(id, total))),
        )
        .await;
        let project = Project::http("passthrough", &url);
        let serve = Serve::start(&project).await;
        let answer = serve.call("web__big").await;
        let what = format!("a JSON answer of {total} bytes");
        if over {
            assert_answer_too_large(&what, &answer, "web");
        } else {
            assert_ne!(answer.0.is_error, Some(true), "{what}: {}", text(&answer.0));
            assert!(text(&answer.0).len() > BOUND - 2 * 65_536, "{what}");
        }
        serve.stop().await;
        if over {
            assert_journal_has_the_error(&project);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_an_sse_call_answer_over_16_mib_fails_at_once() {
    let url = http_server(
        Arc::new(small_listing),
        Arc::new(|id| Reply::Sse(vec![answer_of(id, BOUND + 1_024)])),
    )
    .await;
    let project = Project::http("passthrough", &url);
    let serve = Serve::start(&project).await;
    let answer = serve.call("web__big").await;
    assert_answer_too_large("an SSE answer over the bound", &answer, "web");
    serve.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_an_oversized_notification_is_dropped_and_the_call_answered() {
    // Before the answer, an SSE event that is no answer (a log notification
    // over the bound): it is dropped, logged once at `warn` with the server
    // and the size, and the call still gets its answer.
    let url = http_server(
        Arc::new(small_listing),
        Arc::new(|id| {
            let notice = json!({"jsonrpc": "2.0", "method": "notifications/message",
                                "params": {"level": "info", "data": "n".repeat(BOUND + 1_024)}});
            Reply::Sse(vec![notice.to_string(), answer_of(id, 100)])
        }),
    )
    .await;
    let project = Project::http("passthrough", &url);
    let serve = Serve::start(&project).await;
    let (answer, _) = serve.call("web__big").await;
    assert_ne!(answer.is_error, Some(true), "{}", text(&answer));
    let stderr = serve.stop().await;
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("WARN") && line.contains("web"))
        .collect();
    assert_eq!(
        warnings.len(),
        1,
        "not one warning naming the server:\n{stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_stdio_call_answer_over_16_mib_fails_at_once() {
    for (bytes, over) in [(BOUND - 65_536, false), (BOUND + 1_024, true)] {
        let mock = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc", "tools": [{"name": "big", "description": "Answers a lot.",
                                                  "inputSchema": {"type": "object"}}],
                        "responses": {"big": {"huge": bytes}}})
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
        let serve = Serve::start(&project).await;
        let answer = serve.call("svc__big").await;
        let what = format!("a stdio answer of {bytes} bytes of text");
        if over {
            assert_answer_too_large(&what, &answer, "svc");
        } else {
            assert_ne!(answer.0.is_error, Some(true), "{what}: {}", text(&answer.0));
        }
        serve.stop().await;
        drop(mock);
    }
}

/// The journal of `project` records the one call's outcome as the error,
/// with no result stored.
fn assert_journal_has_the_error(project: &Project) {
    let list = project.callgate(&["runs", "list", "--json"]);
    let runs: Value = serde_json::from_str(&list.stdout).expect("runs list --json");
    let id = runs["runs"][0]["id"].as_str().expect("a run").to_owned();
    let show = project.callgate(&["runs", "show", &id, "--json"]);
    assert!(
        show.stdout.len() < 100_000,
        "the run holds {} bytes: the result was stored",
        show.stdout.len()
    );
    let run: Value = serde_json::from_str(&show.stdout).expect("runs show --json");
    let call = &run["calls"][0];
    // A call that got no result is `failed` in the journal (`CallStatus`:
    // `ok`, `tool_error`, `failed`, `abandoned`), with the model's code.
    assert_eq!(call["result"]["status"], "failed", "{call}");
    assert_eq!(
        call["result"]["error_code"], "unsupported_response",
        "{call}"
    );
}

// --- memory ----------------------------------------------------------------------------

/// Peak resident memory of process `pid` (`VmHWM`), in bytes.
#[cfg(target_os = "linux")]
fn peak_memory(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    let line = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .expect("VmHWM");
    let kib: u64 = line
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("a number");
    kib * 1_024
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_1_gib_json_body_keeps_memory_bounded() {
    // A call answered with a chunked JSON body of 1 GiB. callgate reads it in
    // chunks and stops at the bound. The bound on serve's peak memory over
    // its idle peak: 16 MiB (the message) + 48 MiB of margin (the HTTP
    // client's buffers and a chunk in flight) = 64 MiB. Reading it whole
    // (main, before #170) holds 1 GiB; the test stops serve as soon as its
    // peak passes the bound, so a failing run costs little.
    const MEMORY: u64 = 64 * 1_048_576;
    let url = http_server(
        Arc::new(small_listing),
        Arc::new(|id| Reply::Chunked(id.clone(), 1_073_741_824)),
    )
    .await;
    let project = Project::http("passthrough", &url);
    let mut serve = std::process::Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.home.path())
        .env("TMPDIR", project.home.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("serve");
    let pid = serve.id();
    let mut stdin = serve.stdin.take().expect("stdin");
    let mut stdout = std::io::BufReader::new(serve.stdout.take().expect("stdout"));
    let mut send = |message: Value| writeln!(stdin, "{message}").expect("write");
    send(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                           "clientInfo": {"name": "memory", "version": "1"}}}));
    let mut line = String::new();
    stdout.read_line(&mut line).expect("the initialize answer");
    send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
    // List first, so the call goes straight to the server.
    send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}));
    line.clear();
    stdout.read_line(&mut line).expect("the tools/list answer");
    assert!(line.contains("web__big"), "{line}");
    let idle = peak_memory(pid);
    send(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "web__big", "arguments": {}}}));
    let (answered, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = stdout.read_line(&mut line);
        let _ = answered.send(line);
    });
    let deadline = Instant::now() + LIMIT;
    let mut peak = idle;
    let outcome = loop {
        peak = peak.max(peak_memory(pid));
        if peak - idle > MEMORY {
            break Err(format!(
                "serve's peak memory grew by {} MiB, past the {} MiB bound",
                (peak - idle) / 1_048_576,
                MEMORY / 1_048_576
            ));
        }
        match answer.recv_timeout(Duration::from_millis(20)) {
            Ok(line) => break Ok(line),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                break Err("serve closed its stdout".to_owned());
            }
        }
        if Instant::now() > deadline {
            break Err("no answer to the call".to_owned());
        }
    };
    let _ = serve.kill();
    let _ = serve.wait();
    let line = outcome.unwrap_or_else(|why| panic!("{why}"));
    assert!(line.contains("unsupported_response"), "{line}");
}

// --- docs ------------------------------------------------------------------------------

#[test]
fn con_001_the_docs_bound_every_message() {
    let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
    let read = |path: &str| std::fs::read_to_string(docs.join(path)).expect(path);
    let data = read("architecture/data.md");
    assert!(
        !data.contains("a JSON body is not yet"),
        "data.md still says a JSON body is not bounded"
    );
    assert!(data.contains("16 MiB"), "data.md does not give the bound");
    let errors = read("reference/errors.md");
    let start = errors
        .find("### unsupported_response")
        .expect("errors.md has an unsupported_response section");
    let section = &errors[start..];
    let section = &section[..section[4..]
        .find("\n#")
        .map_or(section.len(), |end| end + 4)];
    assert!(
        section.contains("over the 16 MiB bound on one message"),
        "errors.md's unsupported_response lacks the message-size rendering:\n{section}"
    );
    let threat = read("security/threat-model.md");
    let row = threat
        .lines()
        .find(|line| line.contains("Resource exhaustion"))
        .expect("a Resource exhaustion row");
    assert!(row.contains("16 MiB"), "the Resource exhaustion row: {row}");
}
