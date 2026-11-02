//! GAT-001, second part (proposed on #30): the dispatcher is the only way to
//! a downstream server, and it sends only the exact call a permit was issued
//! for (data.md, "Dispatcher", step 1; overview.md, "The central invariant").

use callgate_mcp::{Dispatcher, ServerConfig};
use serde_json::json;

use crate::support::{call, github_mock, issue_args, permit, within};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_dispatcher_refuses_a_permit_for_other_arguments() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    let allowed = call("github.get_issue", issue_args());
    let permit = permit(&allowed).await;
    let other = call(
        "github.get_issue",
        json!({"owner": "acme", "repo": "api", "issue_number": 8}),
    );
    let error = within(dispatcher.call(permit, other))
        .await
        .expect_err("arguments differ");

    assert_eq!(error.code(), "args_mismatch");
    server.recorder().assert_never_called("get_issue");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_dispatcher_accepts_the_same_arguments_in_another_key_order() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    let allowed: serde_json::Value =
        serde_json::from_str(r#"{"owner": "acme", "repo": "api", "issue_number": 7}"#)
            .expect("json");
    let reordered: serde_json::Value =
        serde_json::from_str(r#"{"issue_number": 7, "repo": "api", "owner": "acme"}"#)
            .expect("json");
    let permit = permit(&call("github.get_issue", allowed)).await;
    within(dispatcher.call(permit, call("github.get_issue", reordered)))
        .await
        .expect("canonical arguments are equal");

    assert_eq!(server.recorder().calls_to("get_issue").len(), 1);
}

/// Proposed on #30 and #16: a permit for one tool must not dispatch another
/// tool with the same arguments.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gat_001_dispatcher_refuses_a_permit_for_another_tool() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");

    let permit = permit(&call("github.get_issue", issue_args())).await;
    let error = within(dispatcher.call(permit, call("github.create_issue", issue_args())))
        .await
        .expect_err("another tool");

    assert_eq!(error.code(), "tool_mismatch");
    server.recorder().assert_never_called("create_issue");
    server.recorder().assert_never_called("get_issue");
}
