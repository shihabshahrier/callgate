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

/// N1 of the architect's review of #396 at `7f02e192`: a stored one-call
/// run's call whose claim has no time left to send is not sent, even to a
/// server that is free and started. Its claim's time can run out between
/// callgate's last check and the send (during the `allow`'s write, say),
/// and a call sent then could go out after the claim's lease, after
/// another claimer journaled `unknown_outcome`. A timeout polls its future
/// once before its deadline, so a zero wait alone would send to a free
/// server. With time left, the same call is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_002_n1_a_call_with_no_time_left_to_send_is_not_sent() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    // The server is started and free: a first call goes out.
    let warm = call("github.get_issue", issue_args());
    within(dispatcher.call(permit(&warm).await, warm))
        .await
        .expect("a call with no bound is sent");

    let late = call("github.get_issue", issue_args()).send_within(std::time::Duration::ZERO);
    let error = within(dispatcher.call(permit(&late).await, late))
        .await
        .expect_err("no time left to send");
    assert_eq!(error.code(), "not_sent_in_time");
    assert_eq!(
        server.recorder().calls_to("get_issue").len(),
        1,
        "it was sent"
    );

    let timely =
        call("github.get_issue", issue_args()).send_within(std::time::Duration::from_secs(30));
    within(dispatcher.call(permit(&timely).await, timely))
        .await
        .expect("a call with time left is sent");
    assert_eq!(server.recorder().calls_to("get_issue").len(), 2);
}

/// Z of the architect's review of #396 at `d3c445c1`: a call whose answer
/// may be waited for no time at all (a zero bound from N9's stored timeout)
/// is refused before it is sent, as a zero time to send is. A timeout of
/// zero polls its future once, so the call could go out to a free server
/// and then be reported `timeout`, though the server may have acted on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_002_z_a_call_with_a_zero_answer_bound_is_not_sent() {
    let server = github_mock(false);
    let http = server.serve_http().await.expect("serve");
    let dispatcher =
        Dispatcher::new(vec![ServerConfig::http("github", http.url())]).expect("a valid config");
    let warm = call("github.get_issue", issue_args());
    within(dispatcher.call(permit(&warm).await, warm))
        .await
        .expect("a call with no bound is sent");

    let unbounded =
        call("github.get_issue", issue_args()).timeout_within(std::time::Duration::ZERO);
    let error = within(dispatcher.call(permit(&unbounded).await, unbounded))
        .await
        .expect_err("no time to wait for its answer");
    assert_eq!(error.code(), "not_sent_in_time");
    assert_eq!(
        server.recorder().calls_to("get_issue").len(),
        1,
        "it was sent"
    );
}
