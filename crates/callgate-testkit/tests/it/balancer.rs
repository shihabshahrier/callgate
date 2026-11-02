//! The round-robin balancer in front of two mock servers.

use callgate_testkit::balancer::RoundRobin;
use callgate_testkit::{MockServer, MockTool, Response, Revision, connect_http};
use rmcp::model::CallToolRequestParams;
use serde_json::json;

fn mock(name: &str) -> MockServer {
    MockServer::builder(name)
        .tool(MockTool::new("echo").respond(Response::json(json!({"from": name}))))
        .build()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_alternate_between_upstreams() {
    let (a, b) = (mock("a"), mock("b"));
    let (a_http, b_http) = (
        a.serve_http().await.expect("serve"),
        b.serve_http().await.expect("serve"),
    );
    let base = |url: &str| url.trim_end_matches("/mcp").to_owned();
    let balancer = RoundRobin::start(vec![base(a_http.url()), base(b_http.url())])
        .await
        .expect("start");

    let client = connect_http(&balancer.url_for("/mcp"), Revision::V2026_07_28)
        .await
        .expect("connect through the balancer");
    let mut answered_by = Vec::new();
    for _ in 0..4 {
        let result = client
            .call_tool(CallToolRequestParams::new("echo"))
            .await
            .expect("tools/call");
        answered_by.push(result.structured_content.expect("json")["from"].clone());
    }

    let counts = balancer.counts();
    assert!(counts[0] >= 2 && counts[1] >= 2, "{counts:?}");
    assert!(
        answered_by.contains(&json!("a")) && answered_by.contains(&json!("b")),
        "{answered_by:?}"
    );
    assert_eq!(a.recorder().calls().len() + b.recorder().calls().len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_upstream_sees_its_own_host() {
    // Servers that check the Host header (DNS rebinding protection) accept
    // forwarded requests: the balancer does not pass its own Host on.
    let a = mock("a");
    let a_http = a.serve_http().await.expect("serve");
    let balancer = RoundRobin::start(vec![a_http.url().trim_end_matches("/mcp").to_owned()])
        .await
        .expect("start");

    let client = connect_http(&balancer.url_for("/mcp"), Revision::V2025_11_25)
        .await
        .expect("connect");
    client.list_all_tools().await.expect("tools/list");

    let requests = a.recorder().requests();
    let host = requests[0].headers.get("host").expect("a Host header");
    assert!(
        a_http.url().contains(host.as_str()),
        "{host} vs {}",
        a_http.url()
    );
}
