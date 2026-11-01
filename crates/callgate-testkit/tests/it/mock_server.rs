//! The mock MCP server against a real rmcp client, on both protocol revisions,
//! over the in-process pipe and Streamable HTTP.

use std::path::Path;
use std::time::Duration;

use callgate_testkit::{Client, MockServer, MockTool, Response, Revision, connect_http};
use rmcp::model::{CallToolRequestParams, CallToolResponse, ErrorCode, InputRequiredResult};
use rstest::rstest;
use serde_json::{Map, Value, json};

const FIXTURE: &str = "tests/fixtures/github-tools.json";

fn github() -> MockServer {
    MockServer::builder("github")
        .tools_from_file(Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE))
        .expect("load the tools fixture")
        .respond(
            "get_issue",
            Response::json(json!({"number": 7, "title": "Crash on start", "state": "open"})),
        )
        .build()
}

fn args(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("arguments must be an object, got {other}"),
    }
}

async fn call(
    client: &Client,
    tool: &'static str,
    arguments: Value,
) -> rmcp::model::CallToolResult {
    client
        .call_tool(CallToolRequestParams::new(tool).with_arguments(args(arguments)))
        .await
        .expect("tools/call")
}

/// What the acceptance criterion asks: list and call, check the negotiated
/// revision, and assert on the recorded calls.
async fn list_call_and_record(server: &MockServer, client: &Client, revision: Revision) {
    let negotiated = client
        .peer_info()
        .expect("server info")
        .protocol_version
        .clone();
    assert_eq!(negotiated.as_str(), revision.as_str());

    let tools = client.list_all_tools().await.expect("tools/list");
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(names, ["get_issue", "create_issue"]);

    let result = call(
        client,
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    )
    .await;
    assert_eq!(
        result.structured_content,
        Some(json!({"number": 7, "title": "Crash on start", "state": "open"}))
    );

    let recorder = server.recorder();
    recorder.assert_called_once_with(
        "get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 7}),
    );
    recorder.assert_never_called("create_issue");
    let requests = recorder.requests();
    let opener = match revision {
        Revision::V2025_11_25 => "initialize",
        Revision::V2026_07_28 => "server/discover",
    };
    assert!(
        requests.iter().any(|r| r.method == opener),
        "no {opener} recorded:\n{}",
        recorder.describe()
    );
    let call = requests
        .iter()
        .find(|r| r.is_call_to("get_issue"))
        .expect("the call is recorded");
    assert_eq!(call.protocol.as_deref(), Some(revision.as_str()));
}

#[rstest]
#[case::session(Revision::V2025_11_25)]
#[case::stateless(Revision::V2026_07_28)]
#[tokio::test]
async fn lists_calls_and_records_in_process(#[case] revision: Revision) {
    let server = github();
    let client = server.connect(revision).await.expect("connect");

    list_call_and_record(&server, &client, revision).await;
}

#[rstest]
#[case::session(Revision::V2025_11_25)]
#[case::stateless(Revision::V2026_07_28)]
#[tokio::test]
async fn lists_calls_and_records_over_http(#[case] revision: Revision) {
    let server = github();
    let http = server.serve_http().await.expect("serve http");
    let client = connect_http(http.url(), revision).await.expect("connect");

    list_call_and_record(&server, &client, revision).await;

    drop(client);
    http.shutdown().await;
}

#[tokio::test]
async fn fixture_tools_keep_their_schemas_and_annotations() {
    let fixture: Value = serde_json::from_str(
        &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE))
            .expect("read fixture"),
    )
    .expect("parse fixture");
    let client = github()
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let tools = client.list_all_tools().await.expect("tools/list");

    assert_eq!(
        serde_json::to_value(&tools).expect("serialize"),
        fixture["tools"]
    );
}

#[tokio::test]
async fn tools_defined_in_code() {
    let server = MockServer::builder("notes")
        .tool(
            MockTool::new("search")
                .description("Search notes")
                .input_schema(json!({"type": "object", "properties": {"q": {"type": "string"}}}))
                .output_schema(
                    json!({"type": "object", "properties": {"hits": {"type": "integer"}}}),
                )
                .respond(Response::json(json!({"hits": 2}))),
        )
        .tool(MockTool::new("echo").respond(Response::Echo))
        .build();
    let client = server
        .connect(Revision::V2025_11_25)
        .await
        .expect("connect");

    let tools = client.list_all_tools().await.expect("tools/list");
    assert_eq!(tools[0].description.as_deref(), Some("Search notes"));
    assert!(tools[0].output_schema.is_some());
    assert_eq!(
        call(&client, "search", json!({"q": "x"}))
            .await
            .structured_content,
        Some(json!({"hits": 2}))
    );
    assert_eq!(
        call(&client, "echo", json!({"a": [1, 2]}))
            .await
            .structured_content,
        Some(json!({"a": [1, 2]}))
    );
    server.recorder().assert_calls(&[
        ("search", json!({"q": "x"})),
        ("echo", json!({"a": [1, 2]})),
    ]);
}

#[tokio::test]
async fn sequence_answers_in_order_then_repeats_the_last() {
    let server = MockServer::builder("flaky")
        .tool(MockTool::new("fetch").respond(Response::sequence([
            Response::tool_error("rate limited"),
            Response::text("first"),
            Response::text("second"),
        ])))
        .build();
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let mut seen = Vec::new();
    for _ in 0..4 {
        let result = call(&client, "fetch", json!({})).await;
        let text = result.content[0].as_text().expect("text").text.clone();
        seen.push((result.is_error == Some(true), text));
    }

    assert_eq!(
        seen,
        [
            (true, "rate limited".to_owned()),
            (false, "first".to_owned()),
            (false, "second".to_owned()),
            (false, "second".to_owned()),
        ]
    );
}

#[tokio::test]
async fn protocol_error_and_unknown_tool_are_json_rpc_errors() {
    let server = MockServer::builder("broken")
        .tool(
            MockTool::new("explode")
                .respond(Response::protocol_error(ErrorCode::INTERNAL_ERROR, "boom")),
        )
        .build();
    let client = server
        .connect(Revision::V2025_11_25)
        .await
        .expect("connect");

    let explode = client
        .call_tool(CallToolRequestParams::new("explode"))
        .await
        .expect_err("a JSON-RPC error");
    let missing = client
        .call_tool(CallToolRequestParams::new("missing"))
        .await
        .expect_err("a JSON-RPC error");

    assert!(explode.to_string().contains("boom"), "{explode}");
    assert!(missing.to_string().contains("missing"), "{missing}");
    // Both requests reached the server and are recorded.
    let tools: Vec<String> = server
        .recorder()
        .calls()
        .into_iter()
        .map(|c| c.tool)
        .collect();
    assert_eq!(tools, ["explode", "missing"]);
}

#[tokio::test(start_paused = true)]
async fn delayed_response_waits_on_the_tokio_clock() {
    let server = MockServer::builder("slow")
        .tool(MockTool::new("wait").respond(Response::delayed(
            Duration::from_secs(30),
            Response::text("done"),
        )))
        .build();
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");
    let started = tokio::time::Instant::now();

    let result = call(&client, "wait", json!({})).await;

    assert!(started.elapsed() >= Duration::from_secs(30));
    assert_eq!(result.content[0].as_text().expect("text").text, "done");
}

#[tokio::test]
async fn input_required_then_retry_on_2026() {
    let server = MockServer::builder("mail")
        .tool(MockTool::new("send").respond(Response::sequence([
            Response::input_required(InputRequiredResult::from_request_state("state-1")),
            Response::text("sent"),
        ])))
        .build();
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let first = client
        .call_tool_once(CallToolRequestParams::new("send"))
        .await
        .expect("tools/call");
    let CallToolResponse::InputRequired(required) = first else {
        panic!("expected input_required, got {first:?}");
    };
    assert_eq!(required.request_state.as_deref(), Some("state-1"));

    let mut retry = CallToolRequestParams::new("send");
    retry.request_state = required.request_state.clone();
    let second = client.call_tool_once(retry).await.expect("tools/call");
    assert!(
        matches!(second, CallToolResponse::Complete(_)),
        "{second:?}"
    );

    let requests = server.recorder().requests();
    let calls: Vec<_> = requests.iter().filter(|r| r.is_call_to("send")).collect();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].request_state, None);
    assert_eq!(calls[1].request_state.as_deref(), Some("state-1"));
}

#[tokio::test]
async fn input_required_is_an_error_on_a_2025_session() {
    let server = MockServer::builder("mail")
        .tool(MockTool::new("send").respond(Response::input_required(
            InputRequiredResult::from_request_state("state-1"),
        )))
        .build();
    let client = server
        .connect(Revision::V2025_11_25)
        .await
        .expect("connect");

    let result = client.call_tool(CallToolRequestParams::new("send")).await;

    assert!(result.is_err(), "{result:?}");
}

#[tokio::test]
async fn wait_for_calls_sees_calls_made_by_another_task() {
    let server = github();
    let client = server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect");

    let caller = tokio::spawn(async move {
        call(
            &client,
            "create_issue",
            json!({"owner": "acme", "repo": "api", "title": "t"}),
        )
        .await;
        client
    });
    server
        .recorder()
        .wait_for_calls(1, Duration::from_secs(10))
        .await;
    let _client = caller.await.expect("caller task");

    server.recorder().assert_called_once_with(
        "create_issue",
        json!({"owner": "acme", "repo": "api", "title": "t"}),
    );
}
