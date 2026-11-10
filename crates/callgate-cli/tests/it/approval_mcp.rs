//! APP-005 (#217), criteria 3 and 4: the MCP channel. A client that can
//! answer is asked in the protocol itself.
//!
//! - **2026-07-28** (criterion 3): the call (`call_tool`, a passthrough
//!   call, `execute_code`) returns `input_required` with the request and an
//!   authenticated `requestState`; the client retries with its answer and
//!   the same `requestState`, and the call goes on. A tampered or reused
//!   `requestState` is refused (invariant I7).
//! - **2025-era** (criterion 4): an elicitation request carries the same
//!   text, and its answer decides.
//! - A client that cannot answer (no elicitation capability) is not asked,
//!   and another channel decides.
//!
//! These follow the tester's proposals 2 and 3 on #217 (2026-11-10): one
//! input request keyed `approval`, an `elicitation/create` whose message is
//! APP-003's text; `accept` with `{"answer": …}` is the answer, `decline`
//! is a deny; a tampered `requestState` is `invalid_answer` and a reused
//! one `approval_decided`. A ruling that differs changes them in a
//! `test-change:` commit.

use std::sync::{Arc, Mutex};

use callgate_testkit::Revision;
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, ClientCapabilities, ClientConfig, ElicitRequestParams,
    ElicitResult, ErrorData, Implementation, InputRequiredResult,
};
use rmcp::service::{RequestContext, RunningService};
use serde_json::{Map, Value, json};

use crate::approval_flows::{Setup, stop};

/// Client capabilities that say the client can answer elicitation.
fn can_elicit() -> ClientCapabilities {
    serde_json::from_value(json!({"elicitation": {"form": {}}})).expect("capabilities")
}

/// A 2026-07-28 client that can answer `input_required`.
fn answering_client() -> ClientConfig {
    ClientConfig::new(can_elicit(), Implementation::new("approver", "0"))
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// `name` with `arguments`, once, as it answers.
async fn once<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> CallToolResponse {
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        client.peer().call_tool_once(params),
    )
    .await
    .expect("an answer in time")
    .expect("a tools/call answer")
}

fn input_required(response: CallToolResponse) -> InputRequiredResult {
    match response {
        CallToolResponse::InputRequired(result) => result,
        CallToolResponse::Complete(result) => {
            panic!("the call completed without asking: {result:?}")
        }
        other => panic!("not input_required: {other:?}"),
    }
}

/// The approval input request's message, and the `requestState`.
fn the_request(result: &InputRequiredResult) -> (String, String) {
    let requests = serde_json::to_value(result.input_requests.as_ref().expect("input requests"))
        .expect("json");
    let request = &requests["approval"];
    assert_eq!(request["method"], "elicitation/create", "{requests}");
    let message = request["params"]["message"]
        .as_str()
        .unwrap_or_else(|| panic!("no message: {requests}"))
        .to_owned();
    let state = result.request_state.clone().expect("a requestState");
    (message, state)
}

/// The retry of `params` with `response` to the approval request.
fn retry(mut params: CallToolRequestParams, state: &str, response: Value) -> CallToolRequestParams {
    params.input_responses = Some([("approval".to_owned(), response)].into_iter().collect());
    params.request_state = Some(state.to_owned());
    params
}

fn complete(response: CallToolResponse) -> rmcp::model::CallToolResult {
    match response {
        CallToolResponse::Complete(result) => result,
        other => panic!("not a complete result: {other:?}"),
    }
}

fn texts(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn code(result: &rmcp::model::CallToolResult) -> Option<String> {
    result
        .structured_content
        .as_ref()
        .and_then(|s| s["code"].as_str())
        .map(str::to_owned)
}

fn refund() -> CallToolRequestParams {
    CallToolRequestParams::new("call_tool").with_arguments(object(
        json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
    ))
}

const APPROVE: &str = r#"{"action": "accept", "content": {"answer": "approve"}}"#;

fn approve() -> Value {
    serde_json::from_str(APPROVE).expect("json")
}

// --- 2026-07-28: input_required ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2026_client_answers_input_required_and_the_call_is_made_once() {
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let asked = input_required(once(&client, refund()).await);
    let (message, state) = the_request(&asked);
    assert!(
        message.contains("svc.refund") && message.contains("Refunds need a person."),
        "the request is not APP-003's text: {message}"
    );
    assert_eq!(setup.received("refund"), 0, "made before its answer");

    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(texts(&result), "refunded");
    assert_eq!(setup.received("refund"), 1, "made once");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2026_client_that_declines_gets_approval_denied() {
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, refund()).await));
    let result = complete(
        once(
            &client,
            retry(refund(), &state, json!({"action": "decline"})),
        )
        .await,
    );
    assert_eq!(
        code(&result).as_deref(),
        Some("approval_denied"),
        "{result:?}"
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_tampered_or_reused_request_state_is_refused() {
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, refund()).await));

    // One character changed: refused, and the request stays pending.
    let mut tampered: Vec<char> = state.chars().collect();
    let last = tampered.len() - 1;
    tampered[last] = if tampered[last] == 'A' { 'B' } else { 'A' };
    let tampered: String = tampered.into_iter().collect();
    let result = complete(once(&client, retry(refund(), &tampered, approve())).await);
    assert_eq!(
        code(&result).as_deref(),
        Some("invalid_answer"),
        "{result:?}"
    );
    assert_eq!(setup.received("refund"), 0);
    assert_eq!(
        setup.pending().len(),
        1,
        "a tampered answer decided the request"
    );

    // The real state decides it; reusing it afterwards is refused.
    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(texts(&result), "refunded", "{result:?}");
    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(
        code(&result).as_deref(),
        Some("approval_decided"),
        "{result:?}"
    );
    assert!(texts(&result).contains("mcp"), "{result:?}");
    assert_eq!(
        setup.received("refund"),
        1,
        "a reused requestState made a second call"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_script_and_a_passthrough_call_ask_through_input_required() {
    // `execute_code`: the script stops at the asking call and goes on after
    // the answer, without repeating the call before it.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let script = CallToolRequestParams::new("execute_code").with_arguments(object(
        json!({"code": "print(svc.ping())\nprint(svc.refund(order='o-1'))\n"}),
    ));
    let (_, state) = the_request(&input_required(once(&client, script.clone()).await));
    let result = complete(once(&client, retry(script, &state, approve())).await);
    let output = result
        .structured_content
        .as_ref()
        .and_then(|s| s["output"].as_str())
        .map(str::to_owned);
    assert_eq!(output.as_deref(), Some("pong\nrefunded\n"), "{result:?}");
    assert_eq!(
        setup.received("ping"),
        1,
        "the call before the ask was repeated"
    );
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;

    // Passthrough: `svc__refund` asks the same way.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let config = setup.path().join("callgate.toml");
    let text = std::fs::read_to_string(&config).expect("config");
    std::fs::write(
        &config,
        text.replace("mode = \"code\"", "mode = \"passthrough\""),
    )
    .expect("write");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let direct =
        CallToolRequestParams::new("svc__refund").with_arguments(object(json!({"order": "o-1"})));
    let (_, state) = the_request(&input_required(once(&client, direct.clone()).await));
    let result = complete(once(&client, retry(direct, &state, approve())).await);
    assert_eq!(texts(&result), "refunded", "{result:?}");
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_client_that_cannot_answer_is_not_asked() {
    // No elicitation capability: no `input_required`; the call waits for
    // another channel, here the terminal.
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool_once(refund()).await });
    let pending = setup.one_pending().await;
    let id = pending["id"].as_str().expect("id").to_owned();
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = complete(call.await.expect("task").expect("tools/call"));
    assert_eq!(texts(&result), "refunded", "{result:?}");
    stop(child, client).await;
}

// --- 2025-era: elicitation -----------------------------------------------------------------------

/// A 2025-era client that answers every elicitation with `action` (and,
/// for `accept`, `{"answer": "approve"}`), and keeps each message.
#[derive(Clone)]
struct Elicitor {
    action: &'static str,
    seen: Arc<Mutex<Vec<String>>>,
}

impl ClientHandler for Elicitor {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("elicitor", "0"))
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        let request = serde_json::to_value(&request).expect("json");
        self.seen
            .lock()
            .expect("lock")
            .push(request["message"].as_str().unwrap_or_default().to_owned());
        let result = match self.action {
            "accept" => json!({"action": "accept", "content": {"answer": "approve"}}),
            other => json!({"action": other}),
        };
        Ok(serde_json::from_value(result).expect("an elicit result"))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_client_answers_elicitation() {
    for (action, expect) in [("accept", None), ("decline", Some("approval_denied"))] {
        let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let elicitor = Elicitor {
            action,
            seen: seen.clone(),
        };
        let (child, client) = setup.serve_with(elicitor, Revision::V2025_11_25).await;
        let result = complete(once(&client, refund()).await);
        let messages = seen.lock().expect("lock").clone();
        assert_eq!(messages.len(), 1, "{action}: {messages:?}");
        assert!(
            messages[0].contains("svc.refund") && messages[0].contains("Refunds need a person."),
            "{action}: not APP-003's text: {}",
            messages[0]
        );
        match expect {
            None => {
                assert_eq!(texts(&result), "refunded", "{action}: {result:?}");
                assert_eq!(setup.received("refund"), 1);
            }
            Some(code_wanted) => {
                assert_eq!(
                    code(&result).as_deref(),
                    Some(code_wanted),
                    "{action}: {result:?}"
                );
                assert_eq!(setup.received("refund"), 0);
            }
        }
        stop(child, client).await;
    }
}
