//! A 2025-era-only mock (`legacy_only`) and expiring HTTP sessions: what
//! CON-001 needs to check that callgate falls back from `server/discover` to
//! `initialize`, and starts a new session after the old one expires.

use std::path::Path;

use callgate_testkit::{Client, MockServer, Outcome, Response, connect_http};
use rmcp::model::{CallToolRequestParams, ProtocolVersion};
use rmcp::service::ClientLifecycleMode;
use rmcp::transport::StreamableHttpClientTransport;
use serde_json::json;

fn github(legacy_only: bool) -> MockServer {
    let mut builder = MockServer::builder("github")
        .tools_from_file(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/github-tools.json"),
        )
        .expect("fixture")
        .respond("get_issue", Response::json(json!({"number": 7})));
    if legacy_only {
        builder = builder.legacy_only();
    }
    builder.build()
}

/// What a client that supports both generations does: probe with
/// `server/discover`, fall back to `initialize`.
fn auto() -> ClientLifecycleMode {
    ClientLifecycleMode::Auto {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
        legacy_version: Some(ProtocolVersion::V_2025_11_25),
    }
}

async fn get_issue(client: &Client) -> rmcp::model::CallToolResult {
    let arguments = json!({"owner": "acme", "repo": "api", "issue_number": 7});
    let serde_json::Value::Object(arguments) = arguments else {
        unreachable!()
    };
    client
        .call_tool(CallToolRequestParams::new("get_issue").with_arguments(arguments))
        .await
        .expect("tools/call")
}

fn methods(server: &MockServer) -> Vec<String> {
    server
        .recorder()
        .requests()
        .into_iter()
        .map(|r| r.method)
        .collect()
}

#[tokio::test]
async fn a_legacy_server_refuses_discover_on_the_pipe_and_the_client_falls_back() {
    let server = github(true);
    let client = rmcp::serve_client_with_lifecycle((), server.serve_pipe(), auto())
        .await
        .expect("fallback to initialize");
    get_issue(&client).await;

    let requests = server.recorder().requests();
    assert_eq!(
        methods(&server),
        [
            "server/discover",
            "initialize",
            "notifications/initialized",
            "tools/call"
        ]
    );
    assert_eq!(
        requests[0].outcome,
        Some(Outcome::Error {
            code: -32601,
            message: "Method not found".into()
        })
    );
    assert_eq!(requests[3].protocol.as_deref(), Some("2025-11-25"));
    assert_eq!(requests[3].outcome, Some(Outcome::Result));
}

#[tokio::test]
async fn a_legacy_server_cannot_be_reached_with_discover_only() {
    let server = github(true);
    let lifecycle = ClientLifecycleMode::Discover {
        preferred_versions: vec![ProtocolVersion::V_2026_07_28],
    };
    let result = rmcp::serve_client_with_lifecycle((), server.serve_pipe(), lifecycle).await;

    assert!(
        result.is_err(),
        "a 2026-only client reached a 2025-only server"
    );
    assert!(!methods(&server).iter().any(|m| m == "tools/call"));
}

#[tokio::test]
async fn a_modern_server_answers_discover() {
    let server = github(false);
    let client = rmcp::serve_client_with_lifecycle((), server.serve_pipe(), auto())
        .await
        .expect("discover");
    get_issue(&client).await;

    let requests = server.recorder().requests();
    assert_eq!(methods(&server), ["server/discover", "tools/call"]);
    assert_eq!(requests[0].outcome, Some(Outcome::Result));
    assert_eq!(requests[1].protocol.as_deref(), Some("2026-07-28"));
}

#[tokio::test]
async fn a_legacy_server_refuses_sessionless_requests_over_http() {
    let server = github(true);
    let http = server.serve_http().await.expect("serve");
    let transport = StreamableHttpClientTransport::from_uri(http.url().to_owned());
    let client = rmcp::serve_client_with_lifecycle((), transport, auto())
        .await
        .expect("fallback to initialize");
    get_issue(&client).await;

    let requests = server.recorder().requests();
    let discover = &requests[0];
    assert_eq!(discover.method, "server/discover");
    let Some(Outcome::Error { code, message }) = &discover.outcome else {
        panic!("discover was answered: {discover:?}");
    };
    assert_eq!(*code, 400);
    assert!(message.contains("No valid session ID"), "{message}");
    let call = requests
        .iter()
        .find(|r| r.method == "tools/call")
        .expect("the call");
    assert_eq!(call.protocol.as_deref(), Some("2025-11-25"));
    assert!(call.headers.contains_key("mcp-session-id"), "{call:?}");
    assert_eq!(call.outcome, Some(Outcome::Result));
}

#[tokio::test]
async fn expired_sessions_get_404_and_the_client_starts_a_new_one() {
    let server = github(false);
    let http = server.serve_http().await.expect("serve");
    let client = connect_http(http.url(), callgate_testkit::Revision::V2025_11_25)
        .await
        .expect("connect");
    get_issue(&client).await;

    assert_eq!(http.expire_sessions().await, 1);
    get_issue(&client).await;

    let requests = server.recorder().requests();
    let session = |r: &callgate_testkit::Request| r.headers.get("mcp-session-id").cloned();
    let calls: Vec<_> = requests
        .iter()
        .filter(|r| r.method == "tools/call")
        .collect();
    assert_eq!(
        calls.len(),
        3,
        "first call, refused retry, new-session retry: {requests:#?}"
    );
    assert_eq!(calls[0].outcome, Some(Outcome::Result));
    assert!(
        matches!(calls[1].outcome, Some(Outcome::Error { code: 404, .. })),
        "{:?}",
        calls[1].outcome
    );
    assert_eq!(
        session(calls[1]),
        session(calls[0]),
        "the expired session was tried first"
    );
    assert_eq!(calls[2].outcome, Some(Outcome::Result));
    assert_ne!(session(calls[2]), session(calls[0]), "a new session");
    assert_eq!(
        requests.iter().filter(|r| r.method == "initialize").count(),
        2
    );
}

#[tokio::test]
async fn expire_sessions_without_sessions_ends_none() {
    let server = github(false);
    let http = server.serve_http().await.expect("serve");
    let client = connect_http(http.url(), callgate_testkit::Revision::V2026_07_28)
        .await
        .expect("connect");
    get_issue(&client).await;

    assert_eq!(
        http.expire_sessions().await,
        0,
        "2026-07-28 requests have no session"
    );
}

#[tokio::test]
async fn a_frozen_server_on_the_pipe_answers_nothing() {
    let server = MockServer::builder("github")
        .tools_from_file(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/github-tools.json"),
        )
        .expect("fixture")
        .freeze_after_calls(0)
        .build();
    let client = server
        .connect(callgate_testkit::Revision::V2026_07_28)
        .await
        .expect("connect");

    let call = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        client.call_tool(CallToolRequestParams::new("get_issue")),
    )
    .await;

    assert!(call.is_err(), "answered: {call:?}");
    assert_eq!(
        server.recorder().calls().len(),
        1,
        "the call is recorded before the freeze"
    );
}
