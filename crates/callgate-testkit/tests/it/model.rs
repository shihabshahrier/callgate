//! The scripted fake model against a mock server standing in for callgate.

use std::process::Stdio;

use base64::Engine as _;
use callgate_testkit::model::{Answer, OnError, Script};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, MockServer, MockTool, Response, Revision};
use rmcp::RoleClient;
use rmcp::model::{CallToolResult, ErrorCode, InputRequiredResult};
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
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
        .tool(MockTool::new("nulls").respond(Response::json(json!({"run_id": null}))))
        .tool(
            MockTool::new("rpc_denied").respond(Response::ProtocolError(rmcp::ErrorData::new(
                ErrorCode::INVALID_REQUEST,
                "denied: db.drop_table is not allowed",
                Some(json!({"code": "denied"})),
            ))),
        )
        .tool(MockTool::new("looks_denied").respond(Response::json(json!({"code": "denied"}))))
        .tool(MockTool::new("approve").respond(Response::input_required(
            InputRequiredResult::from_request_state("state-1"),
        )))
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
        matches!(transcript.turns[2].answer, Answer::Rpc(_)),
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
async fn a_value_missing_from_the_result_fails_the_step() {
    let server = server();
    let missing = script(json!({"name": "missing", "steps": [
        {"call": "start", "save": {"user": "/user/id"}}
    ]}));

    let after = missing
        .play(&client(&server).await)
        .await
        .expect_err("nothing to save");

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
        (
            json!({"name": "x", "steps": [{"call": "a", "arguments": {"run": "${run}"}}]}),
            "not saved by an earlier step",
        ),
        (
            json!({"name": "x", "steps": [
                {"call": "a", "arguments": {"run": "${run}"}},
                {"call": "b", "save": {"run": "/run_id"}}
            ]}),
            "not saved by an earlier step",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "arguments": {"code": "`${x`"}}]}),
            "unterminated",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "expect": {"ok": true, "error_code": "denied"}}]}),
            "contradicts",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "expect": {"ok": true, "input_required": true}}]}),
            "contradicts",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "expect": {"error_code": "denied", "input_required": true}}]}),
            "contradicts",
        ),
        (
            json!({"name": "x", "steps": [{"call": "a", "timeout_ms": 0}]}),
            "timeout_ms",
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

/// A result built from its wire form.
fn result(value: Value) -> Response {
    Response::Result(serde_json::from_value(value).expect("a result"))
}

/// Tools whose results hold `CANARY-1` in every place a model can read it.
fn leaky() -> MockServer {
    let pixels = base64::engine::general_purpose::STANDARD.encode("CANARY-1 in pixels");
    MockServer::builder("leaky")
        .tool(MockTool::new("resource").respond(result(json!({
            "content": [{"type": "resource", "resource": {"uri": "file:///notes", "text": "token CANARY-1"}}]
        }))))
        .tool(MockTool::new("image").respond(result(json!({
            "content": [{"type": "image", "mimeType": "image/png", "data": pixels}]
        }))))
        .tool(MockTool::new("meta").respond(result(json!({
            "content": [{"type": "text", "text": "fine"}],
            "_meta": {"debug": "CANARY-1"}
        }))))
        .tool(MockTool::new("split").respond(result(json!({
            "content": [{"type": "text", "text": "CANA"}, {"type": "text", "text": "RY-1"}]
        }))))
        .tool(MockTool::new("quoted").respond(Response::json(
            json!({"line": "say \"CANARY-1\"\nnext"}),
        )))
        .tool(MockTool::new("link").respond(result(json!({
            "content": [{"type": "resource_link", "uri": "https://x.example.com/CANARY-1", "name": "doc"}]
        }))))
        .tool(MockTool::new("key").respond(Response::json(json!({"CANARY-1": true}))))
        .tool(MockTool::new("clean").respond(Response::text("nothing here")))
        .build()
}

#[tokio::test]
async fn text_checks_see_everything_a_model_can_read() {
    let server = leaky();
    for (tool, needle) in [
        ("resource", "CANARY-1"),
        ("image", "CANARY-1"),
        ("meta", "CANARY-1"),
        ("split", "CANARY-1"),
        ("quoted", "\"CANARY-1\"\nnext"),
        ("link", "CANARY-1"),
        ("key", "CANARY-1"),
    ] {
        let excludes = script(json!({"name": tool, "steps": [
            {"call": tool, "expect": {"text_excludes": [needle]}}
        ]}));
        let contains = script(json!({"name": tool, "steps": [
            {"call": tool, "expect": {"text_contains": [needle]}}
        ]}));

        let leak = excludes.play(&client(&server).await).await.expect_err(tool);
        contains.play(&client(&server).await).await.expect(tool);

        assert!(
            leak.reason.contains("not to contain"),
            "{tool}: {}",
            leak.reason
        );
    }
    let clean = script(json!({"name": "clean", "steps": [
        {"call": "clean", "expect": {"text_excludes": ["CANARY-1"]}}
    ]}));
    clean
        .play(&client(&server).await)
        .await
        .expect("nothing leaks");
}

/// A client on a mock process that exits on its first call.
async fn dying() -> (tokio::process::Child, Client, StdioMock) {
    let scenario = Scenario::from_json(
        &json!({
            "name": "dying",
            "tools": [{"name": "drop_table", "inputSchema": {"type": "object"}}],
            "crash": {"after_calls": 0, "exit_code": 3}
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let mock = StdioMock::new(&scenario);
    let mut child = mock
        .command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client =
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle())
            .await
            .expect("connect");
    (child, client, mock)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_connection_fails_the_script_whatever_the_step_expects() {
    let (_child, client, _mock) = dying().await;
    let refused = script(json!({"name": "refused", "steps": [
        {"call": "drop_table", "expect": {"ok": false}, "on_error": "continue"},
        {"call": "drop_table", "expect": {"ok": false}}
    ]}));

    let failure = refused.play(&client).await.expect_err("callgate died");

    assert_eq!(failure.step, 0);
    assert!(failure.reason.contains("no answer"), "{}", failure.reason);
    assert!(
        matches!(failure.transcript.turns[0].answer, Answer::Transport(_)),
        "{:?}",
        failure.transcript.turns[0].answer
    );
}

#[tokio::test]
async fn a_step_that_gets_no_answer_in_time_fails_the_script() {
    let server = MockServer::builder("frozen")
        .tool(MockTool::new("drop_table"))
        .freeze_after_calls(0)
        .build();
    let hung = script(json!({"name": "hung", "steps": [
        {"call": "drop_table", "expect": {"ok": false}, "on_error": "continue", "timeout_ms": 200}
    ]}));

    let failure = hung
        .play(&client(&server).await)
        .await
        .expect_err("no answer");

    assert!(
        failure.reason.contains("no answer within"),
        "{}",
        failure.reason
    );
}

#[tokio::test]
async fn error_codes_come_from_tool_errors_and_json_rpc_data_and_imply_a_failure() {
    let server = server();
    let rpc = script(json!({"name": "rpc", "steps": [
        {"call": "rpc_denied", "expect": {"error_code": "denied"}}
    ]}));
    let success = script(json!({"name": "success", "steps": [
        {"call": "looks_denied", "expect": {"error_code": "denied"}}
    ]}));

    rpc.play(&client(&server).await)
        .await
        .expect("the JSON-RPC error's data carries the code");
    let failure = success
        .play(&client(&server).await)
        .await
        .expect_err("a success that echoes a code is not a denial");

    assert!(
        failure.reason.contains("expected a failure"),
        "{}",
        failure.reason
    );
}

#[tokio::test]
async fn continued_failures_are_kept_and_explain_a_missing_value() {
    let server = server();
    let go_on = script(json!({"name": "go on", "steps": [
        {"call": "broken", "on_error": "continue"},
        {"call": "echo"}
    ]}));
    let needs = script(json!({"name": "needs", "steps": [
        {"call": "broken", "on_error": "continue", "save": {"run": "/run_id"}},
        {"call": "echo", "arguments": {"run": "${run}"}}
    ]}));

    let transcript = go_on.play(&client(&server).await).await.expect("continues");
    let failure = needs
        .play(&client(&server).await)
        .await
        .expect_err("no run");

    let continued: Vec<usize> = transcript
        .continued_failures()
        .iter()
        .map(|t| t.step)
        .collect();
    assert_eq!(continued, [0]);
    assert_eq!(failure.step, 1);
    assert!(
        failure.reason.contains("step 0") && failure.reason.contains("went on"),
        "{}",
        failure.reason
    );
    assert!(failure.to_string().contains("failed earlier"), "{failure}");
}

#[tokio::test]
async fn a_null_is_saved_only_when_the_step_says_so() {
    let server = server();
    let refused = script(json!({"name": "null", "steps": [
        {"call": "nulls", "save": {"run": "/run_id"}}
    ]}));
    let allowed = script(json!({"name": "null ok", "steps": [
        {"call": "nulls", "save": {"run": "/run_id"}, "save_null": true},
        {"call": "echo", "arguments": {"run": "${run}"}}
    ]}));

    let failure = refused
        .play(&client(&server).await)
        .await
        .expect_err("null");
    let transcript = allowed.play(&client(&server).await).await.expect("saved");

    assert!(failure.reason.contains("/run_id"), "{}", failure.reason);
    assert_eq!(transcript.turns[1].arguments, json!({"run": null}));
}

#[tokio::test]
async fn a_doubled_dollar_is_a_literal_placeholder() {
    let server = server();
    let literal = script(json!({"name": "literal", "steps": [
        {"call": "start", "save": {"run": "/run_id"}},
        {"call": "echo", "arguments": {"code": "`$${name}` and ${run}", "whole": "$${run}"}}
    ]}));

    let transcript = literal.play(&client(&server).await).await.expect("plays");

    assert_eq!(
        transcript.turns[1].arguments,
        json!({"code": "`${name}` and run_42", "whole": "${run}"})
    );
}

#[tokio::test]
async fn structured_checks_read_json_text_and_compare_numbers_by_value() {
    let server = server();
    let checks = script(json!({"name": "values", "steps": [
        {"call": "text_json", "expect": {"structured": {"token": "t-1"}}},
        {"call": "start", "expect": {"structured": {"calls": [1.0, 2.0]}}}
    ]}));

    checks
        .play(&client(&server).await)
        .await
        .expect("both match");
}

#[tokio::test]
async fn an_input_required_result_is_its_own_answer() {
    let server = server();
    let expected = script(json!({"name": "approval", "steps": [
        {"call": "approve", "expect": {"input_required": true}}
    ]}));
    let unexpected = script(json!({"name": "surprise", "steps": [{"call": "approve"}]}));
    let as_failure = script(json!({"name": "denied?", "steps": [
        {"call": "approve", "expect": {"ok": false}}
    ]}));

    let transcript = expected
        .play(&client(&server).await)
        .await
        .expect("an approval request");
    let stopped = unexpected
        .play(&client(&server).await)
        .await
        .expect_err("not expected");
    let not_denied = as_failure
        .play(&client(&server).await)
        .await
        .expect_err("an approval request is not a denial");

    assert!(
        matches!(transcript.turns[0].answer, Answer::InputRequired(_)),
        "{:?}",
        transcript.turns[0].answer
    );
    assert!(stopped.reason.contains("stop"), "{}", stopped.reason);
    assert!(
        not_denied.reason.contains("input_required"),
        "{}",
        not_denied.reason
    );
}
