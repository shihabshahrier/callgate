//! APP-005 (#217), criterion 1 and the architect's review of #273 at
//! `3b184df`: a request nobody answers ends at `[approvals] timeout` on every
//! channel, an ask never waits on a client that does not retry, and every
//! answer that comes too late is told the truth.
//!
//! - **Finding 1:** a 2026-07-28 client's script with several asks and no
//!   retry ends within its timeouts, and its worker goes on.
//! - **Ruling (a):** a `requestState` whose MAC verifies but whose time has
//!   passed gets its call's result (`approval_expired`) while the call is
//!   kept, and otherwise `approval_decided`, saying it expired, never
//!   `invalid_answer` ("the request stays pending" is false by then).
//! - **Finding 3:** criterion 1's timeout through MCP (both revisions) and
//!   through the callback.
//! - **Finding 8:** a pending row past its expiry that no process has marked
//!   expired reads as expired in the terminal's and the callback's answers.
//!
//! Every wait has a margin of several seconds over the timeout it checks:
//! the CI runner is loaded (#267).

use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::{
    CallToolRequestParams, ClientConfig, ElicitRequestParams, ElicitResult, ErrorData,
};
use rmcp::service::RequestContext;
use serde_json::json;

use crate::approval_flows::{
    Setup, answer, call_in_background, callback_setup, free_port, id_of, receiver, stop, text,
};
use crate::approval_mcp::{
    answering_client, approve, code, complete, input_required, object, once, refund, retry, texts,
};

/// Waits up to `limit` for `done`.
async fn until(limit: Duration, done: impl Fn() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// --- finding 1: an ask never blocks on the client ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_script_whose_asks_nobody_answers_ends_within_its_timeouts() {
    // A 2026-07-28 client gets `input_required` for the script's first ask
    // and does not retry yet. Nobody answers anywhere, so each of the three
    // asks ends at `timeout` (3 s), each refusal is caught, and the script
    // reaches `svc.ping()` in about 9 s. Before APP-005's fix (#217) the
    // third ask blocked on the full input channel, before its wait, with
    // wall time paused, so neither `timeout` nor `wall_ms` ended it and the
    // ping never came.
    //
    // `wall_ms` holds the asks to pausing the run's wall time: 9 s of waits
    // would pass 8 s by 1 s if they counted. The waits are timers, so that
    // side does not move with the box's load; the room goes to the side
    // that does. What the script does outside its asks has 8 s, of which it
    // uses about half a second on a quiet box (#497, the rule of #488).
    // With 1 s asks and `wall_ms = 1500` it failed at load 37 to 44.
    let setup = Setup::new(
        "channels = [\"mcp\"]\ntimeout = \"3s\"",
        "[execute.limits]\nwall_ms = 8000\n",
    );
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let script = CallToolRequestParams::new("execute_code").with_arguments(object(json!({
        "code": "for i in range(3):\n    try:\n        svc.refund(order='o-1')\n    except PermissionError:\n        print('refused', i)\nprint(svc.ping())\n"
    })));
    // The plan's `input_required` comes first; the client approves it at
    // once by its retry. The refund is in a loop, so the plan does not
    // approve it, and each pass asks when it runs (APP-001, ruling on #288).
    let plan = input_required(once(&client, script.clone()).await);
    let plan_state = plan.request_state.clone().expect("the plan's requestState");
    let asked = input_required(once(&client, retry(script.clone(), &plan_state, approve())).await);
    let state = asked.request_state.clone().expect("a requestState");
    // A stop for a hang only: the ping comes after about 9 s.
    until(Duration::from_secs(40), || setup.received("ping") == 1).await;
    assert_eq!(
        setup.received("ping"),
        1,
        "the script never got past its asks (timeout 3 s each, wall_ms 8000)"
    );
    assert_eq!(setup.received("refund"), 0);

    // The client retries late, with its only requestState: the script has
    // ended, and the retry gets its result (ruling a), never a question
    // about a request that is already decided.
    let late = complete(once(&client, retry(script, &state, approve())).await);
    let output = late
        .structured_content
        .as_ref()
        .and_then(|s| s["output"].as_str())
        .unwrap_or_default()
        .to_owned();
    assert!(
        output.contains("refused 2") && output.contains("pong"),
        "the late retry did not get the script's result: {late:?}"
    );
    stop(child, client).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_001_a_plan_nobody_answers_ends_its_run_with_no_call() {
    // The plan path (APP-001): a 2026-07-28 client gets the plan's
    // `input_required` and never retries, and nobody answers on any other
    // channel. The plan's request ends at `timeout` (1 s), the run ends
    // `denied` with no call made, and the client's late retry gets the
    // run's result, `approval_expired`, not a question.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"1s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let script = CallToolRequestParams::new("execute_code").with_arguments(object(json!({
        "code": "print(svc.ping())\nprint(svc.refund(order='o-1'))\n"
    })));
    let plan = input_required(once(&client, script.clone()).await);
    let state = plan.request_state.clone().expect("a requestState");
    until(Duration::from_secs(20), || setup.pending().is_empty()).await;
    assert!(setup.pending().is_empty(), "the plan never expired");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let late = complete(once(&client, retry(script, &state, approve())).await);
    stop(child, client).await;
    assert_eq!(code(&late).as_deref(), Some("approval_expired"), "{late:?}");
    assert_eq!(setup.received("ping") + setup.received("refund"), 0);
}

// --- ruling (a) and finding 3: MCP's timeout, 2026-07-28 -----------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2026_answer_after_the_timeout_gets_approval_expired() {
    // Criterion 1 through the MCP channel: nobody answers within `timeout`
    // (2 s), so the call ends `approval_expired`. The client's retry comes
    // after that. Its requestState's MAC verifies but its time has passed,
    // so whatever the retry carries (here an answer the form does not have),
    // it gets the call's result, `approval_expired`, and not
    // `invalid_answer`: the request no longer "stays pending". Taking the
    // expired state as live would read the answer and refuse it. A second
    // retry finds no call kept, and is `approval_decided`, saying it expired.
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", "");
    let (child, client) = setup
        .serve_with(answering_client(), Revision::V2026_07_28)
        .await;
    let asked = input_required(once(&client, refund()).await);
    let state = asked.request_state.clone().expect("a requestState");
    tokio::time::sleep(Duration::from_secs(4)).await;

    let first = complete(
        once(
            &client,
            retry(
                refund(),
                &state,
                json!({"action": "accept", "content": {"answer": "maybe"}}),
            ),
        )
        .await,
    );
    assert_eq!(
        code(&first).as_deref(),
        Some("approval_expired"),
        "{}",
        texts(&first)
    );
    let again = complete(once(&client, retry(refund(), &state, approve())).await);
    assert_eq!(
        code(&again).as_deref(),
        Some("approval_decided"),
        "{}",
        texts(&again)
    );
    let said = texts(&again).to_lowercase();
    assert!(
        said.contains("expired") && !said.contains("stays pending"),
        "{said}"
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

// --- finding 3: MCP's timeout, 2025-era -----------------------------------------------------------

/// A 2025-era client whose person never answers: each elicitation stays
/// open for a minute.
#[derive(Clone)]
struct Silent;

impl ClientHandler for Silent {
    fn get_info(&self) -> ClientConfig {
        answering_client()
    }

    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Err(ErrorData::internal_error("nobody answered", None))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_elicitation_nobody_answers_expires_at_the_timeout() {
    let setup = Setup::new("channels = [\"mcp\"]\ntimeout = \"2s\"", "");
    let (child, client) = setup.serve_with(Silent, Revision::V2025_11_25).await;
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(30), client.peer().call_tool(refund()))
        .await
        .expect("an answer within 30 s")
        .expect("a result");
    assert_eq!(
        result
            .structured_content
            .as_ref()
            .and_then(|s| s["code"].as_str()),
        Some("approval_expired"),
        "{result:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

// --- finding 3: the callback's timeout ------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_callback_nobody_answers_expires_at_the_timeout() {
    // The receiver is down, so every delivery fails and is retried; nobody
    // answers, and the call ends `approval_expired` near the timeout.
    let setup = Setup::new(
        "channels = [\"callback\"]\ntimeout = \"2s\"",
        &format!(
            "[approvals.callback]\nurl = \"http://127.0.0.1:{}/approvals\"\nlisten = \"127.0.0.1:{}\"\nsecret = \"secret:approvals-callback\"\n",
            free_port(),
            free_port()
        ),
    );
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let started = Instant::now();
    let answer = call_in_background(&client, "refund").await.expect("task");
    assert_eq!(
        answer.error_code().as_deref(),
        Some("approval_expired"),
        "{}",
        text(&answer)
    );
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child, client).await;
}

// --- finding 8: an expired row reads as expired --------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_answer_after_the_expiry_says_it_expired() {
    // Serve B asks and goes away with its request pending (a crash, a client
    // closed), so no process marks the row expired. Past its expiry, the
    // terminal's answer and the callback's are refused as expired, not as
    // "decided … through the unknown channel".
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\", \"terminal\"]", "2s");
    let (mut child_b, client_b) = setup.serve_with((), Revision::V2026_07_28).await;
    let _call = call_in_background(&client_b, "refund");
    let id = id_of(&setup.one_pending().await);
    child_b.start_kill().expect("kill serve B");
    let _ = child_b.wait().await;
    drop(client_b);
    tokio::time::sleep(Duration::from_secs(4)).await;

    let run = setup.callgate(&["approvals", "approve", &id]);
    assert_eq!(run.code, Some(1), "{}", run.stderr);
    let said = run.stderr.to_lowercase();
    assert!(
        said.contains("expired") && !said.contains("unknown channel"),
        "{}",
        run.stderr
    );

    // The callback's listener, in a serve started now on the same store.
    let (child_a, client_a) = setup.serve_with((), Revision::V2026_07_28).await;
    // `answer` retries the connection until the listener is up.
    let (status, body) = answer(&listen, &id, &json!({"id": id, "answer": "approve"})).await;
    assert_eq!(
        (status, body["code"].clone()),
        (409, json!("approval_decided")),
        "{body}"
    );
    let message = body["message"].as_str().unwrap_or_default().to_lowercase();
    assert!(
        message.contains("expired") && !message.contains("unknown"),
        "{body}"
    );
    assert_eq!(setup.received("refund"), 0);
    stop(child_a, client_a).await;
}
