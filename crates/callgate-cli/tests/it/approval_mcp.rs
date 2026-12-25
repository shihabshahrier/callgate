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
pub(crate) fn can_elicit() -> ClientCapabilities {
    serde_json::from_value(json!({"elicitation": {"form": {}}})).expect("capabilities")
}

/// A 2026-07-28 client that can answer `input_required`.
pub(crate) fn answering_client() -> ClientConfig {
    ClientConfig::new(can_elicit(), Implementation::new("approver", "0"))
}

pub(crate) fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

/// `name` with `arguments`, once, as it answers.
pub(crate) async fn once<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> CallToolResponse {
    once_within(client, params, std::time::Duration::from_secs(60)).await
}

/// [`once`] with its own bound, for a call whose work grows with the test's
/// size (#497): the bound only stops a hang.
pub(crate) async fn once_within<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
    limit: std::time::Duration,
) -> CallToolResponse {
    tokio::time::timeout(limit, client.peer().call_tool_once(params))
        .await
        .expect("an answer in time")
        .expect("a tools/call answer")
}

pub(crate) fn input_required(response: CallToolResponse) -> InputRequiredResult {
    match response {
        CallToolResponse::InputRequired(result) => result,
        CallToolResponse::Complete(result) => {
            panic!("the call completed without asking: {result:?}")
        }
        other => panic!("not input_required: {other:?}"),
    }
}

/// The approval input request's message, and the `requestState`.
pub(crate) fn the_request(result: &InputRequiredResult) -> (String, String) {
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
pub(crate) fn retry(
    mut params: CallToolRequestParams,
    state: &str,
    response: Value,
) -> CallToolRequestParams {
    params.input_responses = Some([("approval".to_owned(), response)].into_iter().collect());
    params.request_state = Some(state.to_owned());
    params
}

pub(crate) fn complete(response: CallToolResponse) -> rmcp::model::CallToolResult {
    match response {
        CallToolResponse::Complete(result) => result,
        other => panic!("not a complete result: {other:?}"),
    }
}

pub(crate) fn texts(result: &rmcp::model::CallToolResult) -> String {
    result
        .content
        .iter()
        .filter_map(|block| block.as_text().map(|t| t.text.clone()))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn code(result: &rmcp::model::CallToolResult) -> Option<String> {
    result
        .structured_content
        .as_ref()
        .and_then(|s| s["code"].as_str())
        .map(str::to_owned)
}

pub(crate) fn refund() -> CallToolRequestParams {
    CallToolRequestParams::new("call_tool").with_arguments(object(
        json!({"tool": "svc.refund", "arguments": {"order": "o-1"}}),
    ))
}

const APPROVE: &str = r#"{"action": "accept", "content": {"answer": "approve"}}"#;

pub(crate) fn approve() -> Value {
    serde_json::from_str(APPROVE).expect("json")
}

/// Waits until stored run `run_id` in the store at `store` is free: its
/// row is there with `live_until_ms = 0`, so no process may still run it,
/// and a retry, a `resume_run`, the identical script or a kill acts on the
/// stored run. The MCP channel answers `input_required` on its timer,
/// before the run's task has marked the row, so a test that acts at once
/// can meet the teardown (#291's 200-pass stress run; the architect's
/// ruling 7953257466 there). #405 makes the answer wait for the row, and
/// its criterion 6 removes every use of this helper. `last` is the answer the client last had: on
/// the time limit, the panic says it and what the row held.
pub(crate) async fn wait_until_stored_and_free(
    store: &std::path::Path,
    run_id: &str,
    last: &impl std::fmt::Debug,
) {
    const FREE_LIMIT: std::time::Duration = std::time::Duration::from_secs(20);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(store)
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let deadline = std::time::Instant::now() + FREE_LIMIT;
    let held = loop {
        let row: Option<(i64, i64, i64, String, bool)> = sqlx::query_as(
            "SELECT taken, live_until_ms, lease_until_ms, approval_id, answer IS NOT NULL
             FROM suspended WHERE run_id = ?",
        )
        .bind(run_id)
        .fetch_optional(&pool)
        .await
        .expect("read the stored run");
        if matches!(row, Some((_, 0, _, _, _))) {
            pool.close().await;
            return;
        }
        if std::time::Instant::now() >= deadline {
            break row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    pool.close().await;
    let held = match held {
        None => "no row".to_owned(),
        Some((taken, live_until_ms, lease_until_ms, approval_id, answered)) => format!(
            "taken {taken}, live_until_ms {live_until_ms}, lease_until_ms {lease_until_ms}, \
             approval_id {approval_id}, answered {answered}"
        ),
    };
    panic!(
        "run {run_id} was not stored and free within {FREE_LIMIT:?}: its row held {held}; \
         the last answer was {last:?}"
    );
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
    let run_id = setup.one_pending().await["run_id"]
        .as_str()
        .expect("run_id")
        .to_owned();

    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(texts(&result), "refunded");
    assert_eq!(setup.received("refund"), 1, "made once");
    stop(child, client).await;

    // Ruling 5 of 2026-11-10 on #217: the channel is `mcp`, and the approver
    // the local user until team mode.
    let approvals = setup.approvals_of(&run_id);
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0]["channel"], "mcp", "{approvals:?}");
    assert_eq!(approvals[0]["approver"], "local", "{approvals:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tru_003_a_request_state_over_2048_characters_is_invalid_answer() {
    // N2 of the design review of #370: a `requestState` longer than
    // `MAX_REQUEST_STATE_CHARS` (2,048) is refused before it is decoded. A
    // state callgate wrote, padded past the bound, gets `invalid_answer`,
    // makes no call, and leaves the request waiting: the retry with the
    // state as written is answered as usual, and the call is made once.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let asked = input_required(once(&client, refund()).await);
    let (_, state) = the_request(&asked);
    let padded = format!("{state}{}", "A".repeat(2_049 - state.len().min(2_048)));
    assert!(
        padded.len() > callgate::MAX_REQUEST_STATE_CHARS,
        "{}",
        padded.len()
    );

    let refused = complete(once(&client, retry(refund(), &padded, approve())).await);
    assert_eq!(
        code(&refused).as_deref(),
        Some("invalid_answer"),
        "{refused:?}"
    );
    assert_eq!(setup.received("refund"), 0, "made on a refused state");
    setup.one_pending().await;

    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_ne!(result.is_error, Some(true), "{result:?}");
    assert_eq!(texts(&result), "refunded");
    assert_eq!(setup.received("refund"), 1, "made once");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_mcp_request_asks_for_the_answer_in_a_flat_form() {
    // Ruling 2 of 2026-11-10 on #217: `requestedSchema` is interface.md's
    // answer form. MCP allows an elicitation schema only flat, primitive
    // properties (string, number, integer, boolean, enum): a client refuses
    // anything else. `answer` is required and offers approve, deny and grant.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let asked = input_required(once(&client, refund()).await);
    let requests =
        serde_json::to_value(asked.input_requests.as_ref().expect("input requests")).expect("json");
    let keys: Vec<&String> = requests.as_object().expect("an object").keys().collect();
    assert_eq!(keys, ["approval"], "one input request: {requests}");
    let schema = &requests["approval"]["params"]["requestedSchema"];
    assert_eq!(schema["type"], "object", "{schema}");
    let properties = schema["properties"].as_object().expect("properties");
    for (name, property) in properties {
        let kind = property["type"].as_str().unwrap_or_default();
        assert!(
            ["string", "number", "integer", "boolean"].contains(&kind),
            "{name} is not a primitive property: {schema}"
        );
    }
    // An enum is `enum`, or `oneOf` with a `const` and a `title` each.
    let answer = &properties["answer"];
    let mut answers: Vec<&str> = match (answer["enum"].as_array(), answer["oneOf"].as_array()) {
        (Some(values), _) => values.iter().filter_map(Value::as_str).collect(),
        (None, Some(options)) => options.iter().filter_map(|o| o["const"].as_str()).collect(),
        (None, None) => panic!("`answer` is not an enum: {schema}"),
    };
    answers.sort_unstable();
    assert_eq!(answers, ["approve", "deny", "grant"], "{schema}");
    let required: Vec<&str> = schema["required"]
        .as_array()
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(required, ["answer"], "{schema}");
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_mcp_answer_is_parsed_strictly() {
    // Ruling 2 of 2026-11-10 on #217: answer content is untrusted, parsed
    // strictly and bounded, and an unknown field is refused. Each refusal
    // is `invalid_answer`, as for a tampered `requestState` (ruling 3): the
    // request stays pending and the same `requestState` still answers it.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, refund()).await));
    for (what, response) in [
        (
            "an unknown field",
            json!({"action": "accept", "content": {"answer": "approve", "note": "fine"}}),
        ),
        (
            "an answer not in the form",
            json!({"action": "accept", "content": {"answer": "maybe"}}),
        ),
        ("accept with no content", json!({"action": "accept"})),
        (
            "an answer of 70 KiB",
            json!({"action": "accept", "content": {"answer": "x".repeat(70 * 1024)}}),
        ),
        (
            "an action MCP does not have",
            json!({"action": "approve", "content": {"answer": "approve"}}),
        ),
    ] {
        let result = complete(once(&client, retry(refund(), &state, response)).await);
        assert_eq!(
            code(&result).as_deref(),
            Some("invalid_answer"),
            "{what}: {result:?}"
        );
        assert_eq!(setup.received("refund"), 0, "{what}");
        assert_eq!(setup.pending().len(), 1, "{what} decided the request");
    }
    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(texts(&result), "refunded", "{result:?}");
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_cancelled_mcp_answer_leaves_the_request_to_other_channels() {
    // Ruling 2 of 2026-11-10 on #217: `cancel` leaves the request pending
    // until `timeout`, so another channel can still answer. A 2025-era
    // client's call waits on; a 2026-07-28 client's retry with `cancel`
    // waits live too, as for a client that cannot answer (the tester's
    // proposal of 2026-11-10 on #217). The terminal then decides.
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let elicitor = Elicitor {
        action: "cancel",
        seen: seen.clone(),
    };
    let (child, client) = setup.serve_with(elicitor, Revision::V2025_11_25).await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool_once(refund()).await });
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while seen.lock().expect("lock").is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(seen.lock().expect("lock").len(), 1, "never elicited");
    assert_eq!(setup.pending().len(), 1, "cancel decided the request");
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = complete(call.await.expect("task").expect("tools/call"));
    assert_eq!(texts(&result), "refunded", "2025: {result:?}");
    assert_eq!(setup.received("refund"), 1);
    stop(child, client).await;

    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, refund()).await));
    let peer = client.peer().clone();
    let cancelled = retry(refund(), &state, json!({"action": "cancel"}));
    let call = tokio::spawn(async move { peer.call_tool_once(cancelled).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(!call.is_finished(), "the cancelled retry did not wait");
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = complete(call.await.expect("task").expect("tools/call"));
    assert_eq!(texts(&result), "refunded", "2026: {result:?}");
    assert_eq!(setup.received("refund"), 1);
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
pub(crate) struct Elicitor {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_retry_after_another_channel_answered_gets_the_result() {
    // The first answer decides (criterion 8). When the terminal approves a
    // call that asked a 2026-07-28 client through `input_required`, the call
    // is made, and the client's retry is the only way its result reaches
    // the model: the retry gets the result, not `approval_decided`, as long
    // as the request is unexpired. A second retry reuses the requestState
    // after the result went out, and is `approval_decided`, naming the
    // terminal (ruling 3 on #217).
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let (_, state) = the_request(&input_required(once(&client, refund()).await));
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while setup.received("refund") == 0 && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(
        setup.received("refund"),
        1,
        "the approved call was not made"
    );
    // Long enough for the call to end before the client retries.
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;

    let result = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(
        texts(&result),
        "refunded",
        "the result of a call that was made did not reach the client: {result:?}"
    );
    let again = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(
        code(&again).as_deref(),
        Some("approval_decided"),
        "{again:?}"
    );
    assert!(texts(&again).contains("terminal"), "{again:?}");
    assert_eq!(setup.received("refund"), 1, "made twice");
    stop(child, client).await;
}

/// A 2025-era client whose person never answers: it notes each
/// elicitation's request id, and each `notifications/cancelled` it gets.
#[derive(Clone)]
struct Abandoned {
    asked: Arc<Mutex<Vec<String>>>,
    cancelled: Arc<Mutex<Vec<String>>>,
}

impl ClientHandler for Abandoned {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("abandoned", "0"))
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        self.asked
            .lock()
            .expect("lock")
            .push(format!("{:?}", context.id));
        // The dialog stays open: nobody answers it.
        tokio::time::sleep(std::time::Duration::from_secs(120)).await;
        Err(ErrorData::internal_error("nobody answered", None))
    }

    async fn on_cancelled(
        &self,
        params: rmcp::model::CancelledNotificationParam,
        _context: rmcp::service::NotificationContext<RoleClient>,
    ) {
        self.cancelled
            .lock()
            .expect("lock")
            .push(format!("{:?}", params.request_id));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_dialog_is_cancelled_once_another_channel_decides() {
    // Finding 12 of the architect's review of #273: when another channel
    // (here the terminal) decides a request a 2025-era client was asked
    // through elicitation, callgate sends `notifications/cancelled` for the
    // open elicitation, so the client closes its dialog instead of showing
    // one whose answer would be dropped.
    let setup = Setup::new("channels = [\"mcp\", \"terminal\"]\ntimeout = \"60s\"", "");
    let handler = Abandoned {
        asked: Arc::new(Mutex::new(Vec::new())),
        cancelled: Arc::new(Mutex::new(Vec::new())),
    };
    let (child, client) = setup
        .serve_with(handler.clone(), Revision::V2025_11_25)
        .await;
    let peer = client.peer().clone();
    let call = tokio::spawn(async move { peer.call_tool(refund()).await });
    let id = setup.one_pending().await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while handler.asked.lock().expect("lock").is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let asked = handler.asked.lock().expect("lock").clone();
    assert_eq!(asked.len(), 1, "the client was not asked: {asked:?}");

    assert_eq!(setup.callgate(&["approvals", "approve", &id]).code, Some(0));
    let result = tokio::time::timeout(std::time::Duration::from_secs(30), call)
        .await
        .expect("the call ended")
        .expect("task")
        .expect("a result");
    assert_eq!(texts(&result), "refunded", "{result:?}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while handler.cancelled.lock().expect("lock").is_empty() && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let cancelled = handler.cancelled.lock().expect("lock").clone();
    assert_eq!(
        cancelled,
        [format!("Some({})", asked[0])],
        "the open dialog was not cancelled"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_dialog_is_cancelled_at_the_timeout() {
    // Finding 12: the timeout decides too. Nobody answers within `timeout`
    // (2 s); the call ends `approval_expired`, and the open elicitation is
    // cancelled at the client.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", "");
    let handler = Abandoned {
        asked: Arc::new(Mutex::new(Vec::new())),
        cancelled: Arc::new(Mutex::new(Vec::new())),
    };
    let (child, client) = setup
        .serve_with(handler.clone(), Revision::V2025_11_25)
        .await;
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        client.peer().call_tool(refund()),
    )
    .await
    .expect("the call ended")
    .expect("a result");
    assert_eq!(
        code(&result).as_deref(),
        Some("approval_expired"),
        "{result:?}"
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while handler.cancelled.lock().expect("lock").is_empty() && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let asked = handler.asked.lock().expect("lock").clone();
    let cancelled = handler.cancelled.lock().expect("lock").clone();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(
        cancelled,
        [format!("Some({})", asked[0])],
        "the open dialog was not cancelled"
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}
