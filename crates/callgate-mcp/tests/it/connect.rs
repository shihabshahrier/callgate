//! CON-001: connect to stdio and Streamable HTTP servers of both protocol
//! generations (2026-07-28 stateless, 2025-era sessions): `tools/list` and
//! `tools/call` succeed, and a 2025-era session is created, reused and
//! replaced by a new connection after it expires (#787).
//!
//! The dispatcher probes with `server/discover` and falls back to
//! `initialize` (data.md, "Downstream connections"; proposal on #16 for
//! stdio). A `legacy_only` mock refuses `server/discover` as a server written
//! before 2026-07-28 does, so the fallback is exercised.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use callgate_mcp::{CallError, Checking, DispatchError, Dispatcher, ServerConfig};
use callgate_testkit::{Outcome, Request};
use rstest::rstest;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::support::{
    call, github_mock, github_process, issue, issue_args, permit, stdio_config, within,
};

/// The revision a request was served under, and whether the connection was
/// opened with `initialize` (2025-era) or `server/discover` (2026-07-28).
fn assert_generation(requests: &[Request], legacy: bool) {
    let calls: Vec<&Request> = requests
        .iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert!(
        !calls.is_empty(),
        "no tools/call reached the server: {requests:#?}"
    );
    let expected = if legacy { "2025-11-25" } else { "2026-07-28" };
    for call in &calls {
        assert_eq!(call.protocol.as_deref(), Some(expected), "{call:?}");
    }
    let initialized = requests.iter().any(|r| r.method == "initialize");
    assert_eq!(
        initialized, legacy,
        "initialize sent: {initialized}\n{requests:#?}"
    );
    if !legacy {
        let discover = requests
            .iter()
            .find(|r| r.method == "server/discover")
            .expect("a 2026-07-28 connection starts with server/discover");
        assert_eq!(discover.outcome, Some(Outcome::Result));
    }
}

async fn list_and_call(dispatcher: &Dispatcher) {
    let tools = within(dispatcher.list_tools("github"))
        .await
        .expect("tools/list");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, ["get_issue", "create_issue"]);

    let call = call("github.get_issue", issue_args());
    let permit = permit(&call).await;
    let result = within(dispatcher.call(permit, call))
        .await
        .expect("tools/call");
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(result.structured_content, Some(issue()));
}

#[rstest]
#[case::stateless_2026(false)]
#[case::session_2025(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_stdio_lists_and_calls_tools(#[case] legacy: bool) {
    let mock = github_process(legacy);
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");

    list_and_call(&dispatcher).await;
    within(dispatcher.shutdown()).await;

    let requests = mock.requests();
    assert_generation(&requests, legacy);
    let recorded = requests
        .iter()
        .find(|r| r.method == "tools/call")
        .expect("the call");
    assert_eq!(recorded.tool.as_deref(), Some("get_issue"));
    assert_eq!(recorded.arguments, Some(issue_args()));
}

#[rstest]
#[case::stateless_2026(false)]
#[case::session_2025(true)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_http_lists_and_calls_tools(#[case] legacy: bool) {
    let server = github_mock(legacy);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    list_and_call(&dispatcher).await;

    let requests = server.recorder().requests();
    assert_generation(&requests, legacy);
    server
        .recorder()
        .assert_called_once_with("get_issue", issue_args());
    if legacy {
        let call = requests
            .iter()
            .find(|r| r.method == "tools/call")
            .expect("the call");
        assert!(call.headers.contains_key("mcp-session-id"), "{call:?}");
    }
}

/// The session id each `tools/call` carried, in order.
fn call_sessions(requests: &[Request]) -> Vec<Option<String>> {
    requests
        .iter()
        .filter(|r| r.method == "tools/call")
        .map(|r| r.headers.get("mcp-session-id").cloned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_http_session_is_created_reused_and_recreated_after_expiry() {
    let server = github_mock(true);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let get_issue = || call("github.get_issue", issue_args());

    for _ in 0..2 {
        let call = get_issue();
        let permit = permit(&call).await;
        within(dispatcher.call(permit, call))
            .await
            .expect("call before expiry");
    }
    let before = server.recorder().requests();
    assert_eq!(
        before.iter().filter(|r| r.method == "initialize").count(),
        1,
        "one session"
    );
    let sessions = call_sessions(&before);
    assert!(sessions[0].is_some(), "{before:#?}");
    assert_eq!(
        sessions[0], sessions[1],
        "the second call reuses the session"
    );

    // #787: a renewed session is a new connection. The call that meets the
    // 404 is sent on it once its tool was checked there: the check is asked
    // for once, after the listing epoch moved, and lists the server.
    let epoch = dispatcher.list_epoch("github").expect("a server");
    assert_eq!(http.expire_sessions().await, 1);
    let checks = AtomicUsize::new(0);
    let recheck = || -> Checking<'_, DispatchError> {
        checks.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(dispatcher.listing("github").await?.epoch_after) })
    };
    let call = get_issue();
    let permit = permit(&call).await;
    let result = within(dispatcher.call_sending(permit, call, None, None, Some(&recheck)))
        .await
        .expect("call after expiry");
    assert_eq!(result.structured_content, Some(issue()));
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    let moved = dispatcher.list_epoch("github").expect("a server");
    assert!(moved > epoch, "{moved}, was {epoch}");

    let after = server.recorder().requests();
    assert_eq!(
        after.iter().filter(|r| r.method == "initialize").count(),
        2,
        "a new session"
    );
    let calls: Vec<&Request> = after.iter().filter(|r| r.method == "tools/call").collect();
    let last = calls.last().expect("calls");
    assert_eq!(last.outcome, Some(Outcome::Result));
    assert_ne!(
        last.headers.get("mcp-session-id"),
        sessions[0].as_ref(),
        "the last call went out on the new session"
    );
    // The expired session refused the first attempt (HTTP 404), so the server
    // processed the call once: exactly one successful call after expiry.
    let answered_after_expiry = calls[2..]
        .iter()
        .filter(|c| c.outcome == Some(Outcome::Result))
        .count();
    assert_eq!(answered_after_expiry, 1, "{calls:#?}");
}

/// #787: a call with nothing to check its tool is not sent again on a new
/// session. It fails, the epoch has moved, and the next call goes out on the
/// new session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_005_a_call_with_no_check_is_not_sent_again() {
    let server = github_mock(true);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let send = async || {
        let call = call("github.get_issue", issue_args());
        let permit = permit(&call).await;
        within(dispatcher.call(permit, call)).await
    };
    send().await.expect("call before expiry");
    let epoch = dispatcher.list_epoch("github").expect("a server");
    assert_eq!(http.expire_sessions().await, 1);
    let met = send().await.expect_err("sent again");
    assert_eq!(met.code(), "listing_changed", "{met}");
    let moved = dispatcher.list_epoch("github").expect("a server");
    assert!(moved > epoch, "{moved}, was {epoch}");
    send().await.expect("the next call");
    let requests = server.recorder().requests();
    let answered = requests
        .iter()
        .filter(|r| r.method == "tools/call" && r.outcome == Some(Outcome::Result));
    assert_eq!(answered.count(), 2, "{requests:#?}");
}

/// #787: the call goes out at the listing epoch its check gave, or not at
/// all: here the server's tools may have changed again since that listing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_005_a_call_whose_epoch_moved_after_its_check_is_not_sent() {
    let server = github_mock(true);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let checked = within(dispatcher.listing("github")).await.expect("listed");
    assert_eq!(http.expire_sessions().await, 1);
    let checks = AtomicUsize::new(0);
    let recheck = || -> Checking<'_, DispatchError> {
        checks.fetch_add(1, Ordering::SeqCst);
        let epoch = checked.epoch_after;
        Box::pin(async move { Ok(epoch) })
    };
    let call = call("github.get_issue", issue_args());
    let permit = permit(&call).await;
    let error = within(dispatcher.call_sending(permit, call, None, None, Some(&recheck)))
        .await
        .expect_err("sent at another epoch");
    let CallError::Dispatch(error) = error else {
        panic!("not the dispatcher's: {error:?}")
    };
    assert_eq!(error.code(), "listing_changed", "{error}");
    assert_eq!(checks.load(Ordering::SeqCst), 1);
    let requests = server.recorder().requests();
    let answered = requests
        .iter()
        .filter(|r| r.method == "tools/call" && r.outcome == Some(Outcome::Result));
    assert_eq!(answered.count(), 0, "{requests:#?}");
}

/// #787: a listing that meets the 404 is asked for once more, on a new
/// connection, and its epoch is that one's. A health check that meets it
/// says what a new connection says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_005_a_listing_and_a_health_check_meet_an_ended_session() {
    let server = github_mock(true);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let first = within(dispatcher.listing("github")).await.expect("listed");

    assert_eq!(http.expire_sessions().await, 1);
    let second = within(dispatcher.listing("github"))
        .await
        .expect("listed on the new session");
    assert_eq!(second.tools.len(), first.tools.len());
    assert!(second.epoch > first.epoch_after, "the epoch did not move");
    assert_eq!(second.epoch, second.epoch_after);

    assert_eq!(http.expire_sessions().await, 1);
    let health = within(dispatcher.health("github")).await.expect("a server");
    assert_eq!(health, callgate_mcp::Health::Healthy);
    list_and_call(&dispatcher).await;
}

/// A 2025-era server over HTTP that ends its first session while it still
/// works on a call it took: a call of `slow` is answered once `answer` is
/// notified, every other call on the first session gets 404.
struct EndsSession {
    url: String,
    /// Notified when `slow` was taken.
    taken: Arc<Notify>,
    answer: Arc<Notify>,
}

impl EndsSession {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let (taken, answer) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let server = Self {
            url,
            taken: taken.clone(),
            answer: answer.clone(),
        };
        let sessions = Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (taken, answer) = (taken.clone(), answer.clone());
                tokio::spawn(one_request(stream, sessions.clone(), taken, answer));
            }
        });
        server
    }
}

/// Answers the one request of a connection, as [`EndsSession`] says.
async fn one_request(
    stream: tokio::net::TcpStream,
    sessions: Arc<AtomicUsize>,
    taken: Arc<Notify>,
    answer: Arc<Notify>,
) {
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};

    let mut stream = tokio::io::BufReader::new(stream);
    let (mut head, mut length) = (String::new(), 0);
    while stream.read_line(&mut head).await.is_ok_and(|read| read > 2) {
        let line = head.lines().last().unwrap_or("").to_lowercase();
        if let Some(value) = line.strip_prefix("content-length:") {
            length = value.trim().parse().expect("a length");
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.expect("the body");
    let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let on_first = head.to_lowercase().contains("mcp-session-id: s1");
    let slow = request["params"]["name"] == "slow";
    let result = |result: Value| {
        json!({"jsonrpc": "2.0", "id": request["id"], "result": result}).to_string()
    };
    let (status, session, body) = match request["method"].as_str() {
        Some("initialize") => {
            let session = sessions.fetch_add(1, Ordering::SeqCst) + 1;
            let result = result(json!({"protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "s", "version": "1"}}));
            ("200 OK", format!("Mcp-Session-Id: s{session}\r\n"), result)
        }
        Some("tools/call") if on_first && !slow => ("404 Not Found", String::new(), String::new()),
        Some("tools/call") => {
            if slow {
                taken.notify_one();
                answer.notified().await;
            }
            let content = json!([{"type": "text", "text": "answered"}]);
            ("200 OK", String::new(), result(json!({"content": content})))
        }
        Some("server/discover") => ("400 Bad Request", String::new(), String::new()),
        Some(_) => ("202 Accepted", String::new(), String::new()),
        None => ("405 Method Not Allowed", String::new(), String::new()),
    };
    let answer = format!(
        "HTTP/1.1 {status}\r\n{session}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // The client may have gone.
    let _ = stream.write_all(answer.as_bytes()).await;
}

/// #787: a call the server took before it ended the session is not cut off
/// by the new connection: it still gets its answer. The dispatcher's
/// shutdown does cut it off, as any call that is out.
#[rstest]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_005_a_call_out_on_an_ended_session_keeps_its_connection(
    #[values(false, true)] shut_down: bool,
) {
    let server = EndsSession::start().await;
    let config = ServerConfig::http("github", &server.url).timeout(Duration::from_secs(600));
    let dispatcher = Arc::new(Dispatcher::new(vec![config]).expect("a valid config"));
    let send = |tool: &str| {
        let (dispatcher, call) = (dispatcher.clone(), call(tool, json!({})));
        tokio::spawn(async move {
            let permit = permit(&call).await;
            dispatcher.call(permit, call).await
        })
    };
    let slow = send("github.slow");
    within(server.taken.notified()).await;
    let met = within(send("github.quick")).await.expect("a task");
    assert_eq!(met.expect_err("sent again").code(), "listing_changed");
    let next = within(send("github.quick")).await.expect("a task");
    next.expect("the call on the new session");

    if shut_down {
        dispatcher.shutdown().await;
        let cut = within(slow).await.expect("a task");
        assert_eq!(cut.expect_err("answered").code(), "server_unavailable");
    } else {
        server.answer.notify_one();
        let answered = within(slow).await.expect("a task");
        answered.expect("the call the server took before");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_tool_error_is_a_result_not_a_dispatch_error() {
    let server = github_mock(false);
    server.set_response(
        "get_issue",
        callgate_testkit::Response::tool_error("rate limited"),
    );
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    let call = call("github.get_issue", issue_args());
    let permit = permit(&call).await;
    let result = within(dispatcher.call(permit, call))
        .await
        .expect("a result");

    assert_eq!(result.is_error, Some(true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_protocol_error_is_a_dispatch_error_naming_the_server() {
    let server = github_mock(false);
    server.set_response(
        "get_issue",
        callgate_testkit::Response::protocol_error(
            rmcp::model::ErrorCode::INVALID_PARAMS,
            "bad owner",
        ),
    );
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    let call = call("github.get_issue", issue_args());
    let permit = permit(&call).await;
    let error = within(dispatcher.call(permit, call))
        .await
        .expect_err("a JSON-RPC error");

    assert_eq!(error.code(), "protocol_error");
    assert_eq!(error.server(), Some("github"));
    assert!(error.to_string().contains("github"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_arguments_reach_the_server_exactly() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let args: serde_json::Value = serde_json::from_str(
        r#"{"owner": "ácme   \"q\"", "repo": "api", "issue_number": 123456789012345678901234567890,
            "labels": ["bug", {"nested": [1.5, -0.25, null, true]}]}"#,
    )
    .expect("json");

    let call = call("github.get_issue", args.clone());
    let permit = permit(&call).await;
    within(dispatcher.call(permit, call))
        .await
        .expect("tools/call");

    let calls = server.recorder().calls_to("get_issue");
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].to_string(),
        args.to_string(),
        "the arguments changed on the way"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_unknown_server_is_an_error() {
    let mock = github_process(false);
    let dispatcher = Dispatcher::new(vec![stdio_config("github", &mock)]).expect("a valid config");

    let listed = within(dispatcher.list_tools("gitlab"))
        .await
        .expect_err("no such server");
    let call = call("gitlab.get_issue", issue_args());
    let permit = permit(&call).await;
    let called = within(dispatcher.call(permit, call))
        .await
        .expect_err("no such server");

    assert_eq!(listed.code(), "unknown_server");
    assert_eq!(called.code(), "unknown_server");
    assert_eq!(called.server(), Some("gitlab"));
    assert!(
        mock.requests().is_empty(),
        "the github process was started for a gitlab call"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_a_command_that_cannot_start_is_server_unavailable() {
    let missing = std::env::temp_dir().join("callgate-no-such-server-binary");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::stdio("broken", missing)]).expect("a valid config");

    let error = within(dispatcher.list_tools("broken"))
        .await
        .expect_err("spawn fails");

    assert_eq!(error.code(), "server_unavailable");
    assert_eq!(error.server(), Some("broken"));
    assert!(error.to_string().contains("broken"), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_an_unreachable_http_server_is_server_unavailable() {
    // A port that was free a moment ago: nothing listens on it.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
    drop(listener);
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("offline", url)]).expect("a valid config");

    let error = within(dispatcher.list_tools("offline"))
        .await
        .expect_err("connection refused");

    assert_eq!(error.code(), "server_unavailable");
    assert_eq!(error.server(), Some("offline"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn con_001_an_http_server_that_never_answers_its_start_is_server_unavailable() {
    // #477, and finding 1 of the architect's read of #612 (8138075864): the
    // start's one limit covers an HTTP server as it does a stdio one. A
    // listener that accepts every connection and never answers: the start
    // ends at its `timeout`, `server_unavailable`, the operator's message
    // with the seconds, and the limit kept for the model's reason.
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
    let limit = std::time::Duration::from_secs(1);
    let dispatcher = Dispatcher::new(vec![ServerConfig::http("deaf", url).timeout(limit)])
        .expect("a valid config");

    let began = std::time::Instant::now();
    let error = within(dispatcher.list_tools("deaf"))
        .await
        .expect_err("no answer");
    let took = began.elapsed();

    assert_eq!(error.code(), "server_unavailable", "{error}");
    assert_eq!(error.server(), Some("deaf"));
    assert!(error.message().contains("within 1 s"), "{error}");
    assert_eq!(error.start_timeout(), Some(limit), "{error}");
    assert!(
        took >= limit && took < limit + std::time::Duration::from_secs(5),
        "the start ended after {took:?}, its limit {limit:?}"
    );
}

#[test]
fn con_001_duplicate_server_names_are_refused() {
    let result = Dispatcher::new(vec![
        ServerConfig::http("github", "http://127.0.0.1:1/mcp"),
        ServerConfig::http("github", "http://127.0.0.1:2/mcp"),
    ]);

    let Err(error) = result else {
        panic!("two servers named github were accepted");
    };
    assert!(error.to_string().contains("github"), "{error}");
}

#[test]
fn con_001_the_dispatcher_and_its_errors_are_send_and_sync() {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<Dispatcher>();
    is_send_sync::<callgate_mcp::DispatchError>();
}

/// A stdio server that answers only `initialize` (2025-11-25) and
/// `tools/list`, and never answers anything else, `server/discover`
/// included: one that does not answer unknown requests as JSON-RPC asks.
const SILENT_SERVER: &str = r#"
import json, sys
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    method = message.get("method")
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "silent", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": [{"name": "ping", "inputSchema": {"type": "object"}}]}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n")
    sys.stdout.flush()
"#;

/// `python3` on `PATH`; the test fails when there is none.
fn python3() -> std::path::PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("python3"))
        .find(|path| path.is_file())
        .expect("python3 on PATH")
}

/// D1 of the architect's review of #300: a stdio server that ignores
/// `server/discover`, with `timeout = "15s"`, still starts within its
/// timeout. Every start fits in `timeout`: the warm-up's patience leaves
/// room for rmcp's own 10 s probe and its fallback to `initialize`.
/// rmcp alone (`main` before #300) starts it at about 10 s.
#[tokio::test(flavor = "multi_thread")]
async fn bench_295_a_server_that_ignores_the_probe_starts_within_a_15s_timeout() {
    let dispatcher = Dispatcher::new(vec![
        ServerConfig::stdio("silent", python3())
            .args(["-I", "-c", SILENT_SERVER])
            .timeout(std::time::Duration::from_secs(15)),
    ])
    .expect("a valid config");
    let began = std::time::Instant::now();
    let tools = dispatcher.list_tools("silent").await;
    let took = began.elapsed();
    dispatcher.shutdown().await;
    let tools = tools.unwrap_or_else(|error| panic!("not started after {took:?}: {error}"));
    assert_eq!(tools.len(), 1);
}
