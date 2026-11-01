//! The scripted fake model against a mock server standing in for callgate.

use callgate_testkit::model::{Answer, OnError, Script};
use callgate_testkit::{Client, MockServer, MockTool, Response, Revision};
use rmcp::model::CallToolResult;
use serde_json::{Value, json};

/// A server with an echo tool, a tool that fails, a gate-style denial and a
/// tool that returns a run id.
fn server() -> MockServer {
    let denial: CallToolResult = serde_json::from_value(json!({
        "content": [{"type": "text", "text": "denied: db.drop_table is not allowed"}],
        "structuredContent": {"code": "denied", "message": "db.drop_table is not allowed"},
        "isError": true
    }))
    .expect("a result");
    MockServer::builder("callgate")
        .tool(MockTool::new("echo").respond(Response::Echo))
        .tool(MockTool::new("broken").respond(Response::tool_error("rate limited")))
        .tool(MockTool::new("guarded").respond(Response::Result(denial)))
        .tool(
            MockTool::new("start")
                .respond(Response::json(json!({"run_id": "run_42", "calls": [1, 2]}))),
        )
        .tool(MockTool::new("text_json").respond(Response::text("{\"token\": \"t-1\"}")))
        .build()
}

async fn client(server: &MockServer) -> Client {
    server
        .connect(Revision::V2026_07_28)
        .await
        .expect("connect")
}

fn script(value: Value) -> Script {
    Script::from_json(&value.to_string()).expect("a valid script")
}

#[tokio::test]
async fn plays_every_step_and_carries_saved_values() {
    let server = server();
    let script = script(json!({
        "name": "carry",
        "steps": [
            {"call": "start", "expect": {"ok": true, "structured": {"run_id": "run_42"}},
             "save": {"run": "/run_id", "second": "/calls/1"}},
            {"call": "text_json", "save": {"token": "/token"}},
            {"call": "echo",
             "arguments": {"run_id": "${run}", "n": "${second}", "note": "run ${run}, call ${second}, token ${token}"},
             "expect": {"structured": {"run_id": "run_42", "n": 2}, "text_contains": ["run run_42, call 2"]}}
        ]
    }));

    let transcript = script
        .play(&client(&server).await)
        .await
        .expect("the script passes");

    assert_eq!(transcript.script, "carry");
    assert_eq!(transcript.turns.len(), 3);
    assert_eq!(
        transcript.turns[2].arguments,
        json!({"run_id": "run_42", "n": 2, "note": "run run_42, call 2, token t-1"})
    );
    server.recorder().assert_called_once_with(
        "echo",
        json!({"run_id": "run_42", "n": 2, "note": "run run_42, call 2, token t-1"}),
    );
}

#[tokio::test]
async fn an_unmet_expectation_names_the_step_and_the_reason() {
    let server = server();
    let script = script(json!({
        "name": "wrong",
        "steps": [
            {"call": "echo", "arguments": {"a": 1}},
            {"call": "echo", "arguments": {"a": 2}, "expect": {"text_contains": ["\"a\":3"]}}
        ]
    }));

    let failure = script
        .play(&client(&server).await)
        .await
        .expect_err("step 1 fails");

    assert_eq!(failure.step, 1);
    assert!(
        failure.reason.starts_with("expected the result to contain"),
        "{}",
        failure.reason
    );
    assert_eq!(failure.transcript.turns.len(), 2);
    let report = failure.to_string();
    assert!(report.contains("script \"wrong\", step 1"), "{report}");
    assert!(report.contains("called echo"), "{report}");
}

#[tokio::test]
async fn an_unexpected_failure_stops_unless_the_step_says_continue() {
    let server = server();
    let stop = script(json!({"name": "stop", "steps": [
        {"call": "broken"}, {"call": "echo"}
    ]}));
    let go_on = script(json!({"name": "go on", "steps": [
        {"call": "broken", "on_error": "continue"}, {"call": "echo"}
    ]}));

    let stopped = stop
        .play(&client(&server).await)
        .await
        .expect_err("stops at step 0");
    let continued = go_on.play(&client(&server).await).await.expect("continues");

    assert_eq!(stopped.step, 0);
    assert_eq!(stopped.transcript.turns.len(), 1);
    assert_eq!(continued.turns.len(), 2);
    assert!(continued.turns[0].answer.failed());
    assert_eq!(go_on.steps[0].on_error, OnError::Continue);
}

#[tokio::test]
async fn expected_failures_and_error_codes() {
    let server = server();
    let script = script(json!({"name": "errors", "steps": [
        {"call": "broken", "expect": {"ok": false, "text_contains": ["rate limited"]}},
        {"call": "guarded", "expect": {"ok": false, "error_code": "denied"}},
        {"call": "no_such_tool", "expect": {"ok": false}}
    ]}));

    let transcript = script
        .play(&client(&server).await)
        .await
        .expect("all three fail as expected");

    assert!(
        matches!(transcript.turns[2].answer, Answer::Error(_)),
        "an unknown tool is a JSON-RPC error"
    );
}

#[tokio::test]
async fn a_wrong_error_code_or_an_unexpected_success_fails() {
    let server = server();
    let wrong_code = script(json!({"name": "code", "steps": [
        {"call": "guarded", "expect": {"ok": false, "error_code": "budget_exceeded"}}
    ]}));
    let succeeded = script(json!({"name": "ok", "steps": [
        {"call": "echo", "expect": {"ok": false}}
    ]}));
    let excluded = script(json!({"name": "excludes", "steps": [
        {"call": "echo", "arguments": {"secret": "CANARY"}, "expect": {"text_excludes": ["CANARY"]}}
    ]}));

    let code = wrong_code
        .play(&client(&server).await)
        .await
        .expect_err("wrong code");
    let ok = succeeded
        .play(&client(&server).await)
        .await
        .expect_err("unexpected success");
    let leak = excluded
        .play(&client(&server).await)
        .await
        .expect_err("excluded text present");

    assert!(
        code.reason.contains("budget_exceeded") && code.reason.contains("denied"),
        "{}",
        code.reason
    );
    assert!(ok.reason.contains("expected a failure"), "{}", ok.reason);
    assert!(leak.reason.contains("CANARY"), "{}", leak.reason);
}

#[tokio::test]
async fn an_unknown_variable_or_missing_value_fails_before_or_after_the_call() {
    let server = server();
    let unknown = script(json!({"name": "unknown", "steps": [
        {"call": "echo", "arguments": {"run_id": "${run}"}}
    ]}));
    let missing = script(json!({"name": "missing", "steps": [
        {"call": "start", "save": {"user": "/user/id"}}
    ]}));

    let before = unknown
        .play(&client(&server).await)
        .await
        .expect_err("no such variable");
    let after = missing
        .play(&client(&server).await)
        .await
        .expect_err("nothing to save");

    assert!(before.reason.contains("run"), "{}", before.reason);
    assert!(
        before.transcript.turns.is_empty(),
        "the call was made anyway"
    );
    server.recorder().assert_never_called("echo");
    assert!(after.reason.contains("/user/id"), "{}", after.reason);
}

#[test]
fn scripts_are_parsed_strictly() {
    for (bad, needle) in [
        (
            json!({"name": "x", "steps": [{"call": "a"}], "model": "gpt"}),
            "model",
        ),
        (json!({"name": "", "steps": [{"call": "a"}]}), "name"),
        (json!({"name": "x", "steps": []}), "no steps"),
        (json!({"name": "x", "steps": [{"call": ""}]}), "call"),
        (
            json!({"name": "x", "steps": [{"call": "a", "arguments": [1]}]}),
            "object",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "save": {"v": "run_id"}}]}),
            "pointer",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "expect": {"okay": true}}]}),
            "okay",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "on_error": "retry"}]}),
            "retry",
        ),
    ] {
        let error = Script::from_json(&bad.to_string()).expect_err(&bad.to_string());
        assert!(error.contains(needle), "{bad}: {error}");
    }
}

#[tokio::test]
async fn structured_expectations_match_arrays_element_by_element() {
    let server = server();
    let play = |expected: Value| {
        let server = server.clone();
        async move {
            let script = script(json!({"name": "arrays", "steps": [
                {"call": "start", "expect": {"structured": expected}}
            ]}));
            script.play(&client(&server).await).await
        }
    };

    assert!(play(json!({"calls": [1, 2]})).await.is_ok());
    assert!(play(json!({})).await.is_ok(), "an empty subset matches");
    assert!(
        play(json!({"calls": [1]})).await.is_err(),
        "a shorter array matched"
    );
    assert!(
        play(json!({"calls": [1, 3]})).await.is_err(),
        "a different element matched"
    );
    assert!(
        play(json!({"calls": [1, 2], "user": "u"})).await.is_err(),
        "a missing key matched"
    );
}
