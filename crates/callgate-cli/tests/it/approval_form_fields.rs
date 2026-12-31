//! APP-005 (#676): an approve or a deny from a client's form that also sends
//! the grant fields the person left alone.
//!
//! The MCP channel's form has `answer` and, for a grant, `scope`, `expires`
//! and a `keep.<key>` per constraint, or `items` on a request of several
//! items (interface.md, "The MCP channel"). What a client sends for a field
//! left alone is its own choice. These rows hold the issue's criteria 1 to
//! 4, builder 2's design note (8242015928) as the architect accepted it in
//! 8242063261, and the rows that ruling lists:
//!
//! - **Criterion 1:** `approve` and `deny` with `expires: ""`, with `scope`
//!   empty or any value the form offers, and with both (and `items: ""` on a
//!   request of several items) decide as the bare answer does, for both
//!   client eras, a passthrough call and scripts.
//! - **Criterion 2:** a typed `expires` or `items` with `approve` or `deny`
//!   is refused, and the request stays pending.
//! - **Criterion 3:** `grant` reads every field; an empty `expires` or
//!   `scope` reads as absent (sharpening 2).
//! - **Criterion 4:** no answer but `grant` stores a grant.
//! - Section 2: only the empty string is a field left alone (sharpening 1);
//!   a key the form does not have is refused even empty (2b); a `scope` the
//!   form does not offer is refused (2c). The terminal and the callback are
//!   unchanged.
//! - Section 3: a 2025-era client whose `accept` callgate read and refused
//!   is asked once more, with the reason first and no part of its answer,
//!   at most once, only while the call waits and the request is pending;
//!   the second answer is read alone; `decline` and `cancel` are never
//!   asked again.
//!
//! A refusal reaches a 2026-07-28 client as `invalid_answer`; a 2025-era
//! client is told nothing, so for it a refusal is seen in the journal, as
//! an `approval_delivery_failed` record ("the answer was refused"). Each
//! setup also has the terminal channel, so a row can decide a request the
//! MCP answer left pending and see what happened to it.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_journal::EntryKind;
use callgate_testkit::Revision;
use callgate_testkit::stdio::Scenario;
use rmcp::RoleClient;
use rmcp::handler::client::ClientHandler;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ClientConfig, ClientRequest,
    ElicitRequestParams, ElicitResult, ErrorData, Implementation, MetaObject, Request,
    RequestMetaObject,
};
use rmcp::service::{PeerRequestOptions, RequestContext, RunningService};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::approval_flows::{
    Setup, answer as callback_answer, call_in_background, callback_setup, free_port, receiver, stop,
};
use crate::approval_mcp::{answering_client, can_elicit, code, complete, object, retry, texts};
use crate::support::journal_entries;

/// How long a call, a refusal or a record may take to come.
const LIMIT: Duration = Duration::from_secs(60);
/// How long a row waits to see that something does not come: a third
/// dialog, a second ask after a decision.
const QUIET: Duration = Duration::from_secs(3);
/// `[approvals]` for every row but the one on the call's wait.
const APPROVALS: &str = "channels = [\"mcp\", \"terminal\"]\ntimeout = \"120s\"";
/// A value typed in `expires` that is a duration.
const TYPED: &str = "13h";
/// A value typed in `expires` that is no duration, and that no message
/// callgate writes holds.
const NOT_A_DURATION: &str = "zq7-soonish";

// --- What a row calls ------------------------------------------------------------------------------

/// What the asking call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Surface {
    /// `svc__refund` in passthrough mode: one item, `scope` offers
    /// `conversation`.
    Passthrough,
    /// A script with one refund: its plan asks, one item, `scope` offers
    /// `run` and `conversation`.
    Script,
    /// A script with two refunds: a plan of two items, with `items`.
    TwoCalls,
    /// A script whose refund's literal the plan's line cuts: its site offers
    /// no grant, so the form has only `answer`.
    NoGrant,
    /// A script with one refund of two arguments, `order` and `note` (a
    /// `refund` that takes both): its plan's one site offers two
    /// constraints.
    TwoKeys,
}

impl Surface {
    /// The refunds an approval of the request makes.
    fn refunds(self) -> usize {
        match self {
            Surface::TwoCalls => 2,
            _ => 1,
        }
    }

    /// The call, for an order `order`, in a conversation of that order's
    /// own: a conversation refuses every call after five denials (APP-008),
    /// and the rows deny many requests.
    fn call(self, order: &str) -> CallToolRequestParams {
        let script = |code: String| {
            CallToolRequestParams::new("execute_code").with_arguments(object(json!({"code": code})))
        };
        let params = match self {
            Surface::Passthrough => CallToolRequestParams::new("svc__refund")
                .with_arguments(object(json!({"order": order}))),
            Surface::Script => script(format!("print(svc.refund(order='{order}'))\n")),
            Surface::TwoCalls => script(format!(
                "print(svc.refund(order='{order}-a'))\nprint(svc.refund(order='{order}-b'))\n"
            )),
            Surface::NoGrant => script(format!(
                "print(svc.refund(order='{order}-{}'))\n",
                "x".repeat(400)
            )),
            Surface::TwoKeys => script(format!(
                "print(svc.refund(order='{order}', note='n-{order}'))\n"
            )),
        };
        in_conversation(params, &format!("c-{order}"))
    }

    fn setup(self, approvals: &str) -> Setup {
        let setup = if self == Surface::TwoKeys {
            Setup::with_scenario(approvals, "", &two_keys())
        } else {
            Setup::new(approvals, "")
        };
        if self == Surface::Passthrough {
            let config = setup.path().join("callgate.toml");
            let text = std::fs::read_to_string(&config).expect("config");
            let passthrough = text.replace("mode = \"code\"", "mode = \"passthrough\"");
            assert_ne!(passthrough, text, "the config has no code mode");
            std::fs::write(&config, passthrough).expect("write the config");
        }
        setup
    }
}

/// `svc` as `approval_flows` has it, with a `refund` that takes `order` and
/// `note`.
fn two_keys() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "refund", "description": "Refunds an order.",
                 "inputSchema": {"type": "object", "properties": {
                     "order": {"type": "string"}, "note": {"type": "string"}}}},
                {"name": "ping", "description": "Answers pong.",
                 "inputSchema": {"type": "object", "properties": {}}}
            ],
            "responses": {"refund": {"text": "refunded"}, "ping": {"text": "pong"}}
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

/// `params` in `conversation`, as a client names it in `_meta`.
fn in_conversation(mut params: CallToolRequestParams, conversation: &str) -> CallToolRequestParams {
    let mut meta = Map::new();
    meta.insert("io.callgate/conversation".into(), json!(conversation));
    params.meta = Some(RequestMetaObject(MetaObject::from(meta)));
    params
}

/// An MCP `accept` with `content`.
fn accept(content: Value) -> Value {
    json!({"action": "accept", "content": content})
}

/// `{"answer": answer}` with `fields`.
fn content(answer: &str, fields: &Value) -> Value {
    let mut content = json!({"answer": answer});
    for (key, value) in fields.as_object().expect("fields") {
        content[key] = value.clone();
    }
    content
}

/// How a call ended: its error code, or `ok` and what it gave.
fn outcome(result: &CallToolResult) -> String {
    match code(result) {
        Some(code) => code,
        None => {
            let output = result
                .structured_content
                .as_ref()
                .and_then(|s| s["output"].as_str())
                .map(str::to_owned);
            format!("ok {}", output.unwrap_or_else(|| texts(result)))
        }
    }
}

/// The scopes `schema`'s `scope` offers.
fn scopes(schema: &Value) -> Vec<String> {
    schema["properties"]["scope"]["enum"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect()
}

fn has(schema: &Value, field: &str) -> bool {
    schema["properties"].get(field).is_some()
}

// --- The journal -----------------------------------------------------------------------------------

/// The data of the journal's records of `kind`, in the order written.
async fn records(setup: &Setup, kind: EntryKind) -> Vec<Value> {
    // Before the first `serve` the journal does not exist yet.
    if !setup.path().join("journal.db").exists() {
        return Vec::new();
    }
    journal_entries(setup.path())
        .await
        .into_iter()
        .filter(|entry| entry.kind == kind)
        .map(|entry| entry.data)
        .collect()
}

/// Waits until the journal has more than `before` records of `kind`, and
/// says whether it came within `within`.
async fn journaled(setup: &Setup, kind: EntryKind, before: usize, within: Duration) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if records(setup, kind).await.len() > before {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The counts a case is measured from.
struct Mark {
    refunds: usize,
    approvals: usize,
    failures: usize,
    grants: usize,
}

async fn mark(setup: &Setup) -> Mark {
    Mark {
        refunds: setup.received("refund"),
        approvals: records(setup, EntryKind::Approval).await.len(),
        failures: records(setup, EntryKind::ApprovalDeliveryFailed)
            .await
            .len(),
        grants: records(setup, EntryKind::Grant).await.len(),
    }
}

/// What a case did, since `from`.
#[derive(Debug, Clone, PartialEq)]
struct Did {
    outcome: String,
    refunds: usize,
    /// The `response` of the one `approval` record the case wrote.
    response: Value,
    failures: usize,
    grants: usize,
}

async fn did(setup: &Setup, from: &Mark, outcome: String) -> Did {
    journaled(setup, EntryKind::Approval, from.approvals, LIMIT).await;
    let approvals = records(setup, EntryKind::Approval).await;
    let response = match &approvals[from.approvals.min(approvals.len())..] {
        [one] => one["response"].clone(),
        other => json!(format!("{} approval records", other.len())),
    };
    Did {
        outcome,
        refunds: setup.received("refund") - from.refunds,
        response,
        failures: records(setup, EntryKind::ApprovalDeliveryFailed)
            .await
            .len()
            - from.failures,
        grants: records(setup, EntryKind::Grant).await.len() - from.grants,
    }
}

/// The terminal's `verb` (`approve` or `deny`) on the one pending request.
async fn decide(setup: &Setup, verb: &str) {
    let pending = setup.one_pending().await;
    let id = pending["id"].as_str().expect("an id").to_owned();
    let run = setup.callgate(&["approvals", verb, &id]);
    assert_eq!(run.code, Some(0), "approvals {verb}: {}", run.stderr);
}

// --- A 2026-07-28 client ---------------------------------------------------------------------------

/// The call, asked: its form's schema, its message and its `requestState`;
/// or how it ended without asking.
async fn ask<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> Result<(Value, String, String), String> {
    let response = tokio::time::timeout(LIMIT, client.peer().call_tool_once(params))
        .await
        .expect("an answer in time")
        .expect("a tools/call answer");
    let asked = match response {
        CallToolResponse::InputRequired(asked) => asked,
        CallToolResponse::Complete(result) => {
            return Err(format!("it did not ask: {}", outcome(&result)));
        }
        other => return Err(format!("neither asked nor complete: {other:?}")),
    };
    let requests =
        serde_json::to_value(asked.input_requests.as_ref().expect("input requests")).expect("json");
    let request = &requests["approval"]["params"];
    let state = asked.request_state.clone().expect("a requestState");
    Ok((
        request["requestedSchema"].clone(),
        request["message"].as_str().unwrap_or_default().to_owned(),
        state,
    ))
}

/// The retry of `params` with `response`. A retry that is asked again (the
/// answer was taken, and the call asks anew) is given back as an error
/// result with the code `input_required`, so that a row says what it
/// expected instead of stopping here.
async fn respond<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
    state: &str,
    response: Value,
) -> CallToolResult {
    let response = tokio::time::timeout(
        LIMIT,
        client.peer().call_tool_once(retry(params, state, response)),
    )
    .await
    .expect("an answer in time")
    .expect("a tools/call answer");
    if let CallToolResponse::InputRequired(_) = response {
        return serde_json::from_value(json!({
            "content": [{"type": "text", "text": "asked again"}],
            "structuredContent": {"code": "input_required"},
            "isError": true,
        }))
        .expect("a result");
    }
    complete(response)
}

// --- A 2025-era client -----------------------------------------------------------------------------

/// How the person answers one dialog.
#[derive(Clone)]
enum Reply {
    /// At once, with this `ElicitResult`.
    Now(Value),
    /// With this `ElicitResult`, once the row releases it.
    Held(Value, Arc<Notify>),
    /// Never.
    Never,
}

/// A 2025-era client: answers each dialog with its next reply (`cancel`
/// when it has none left), and keeps each dialog's message and form.
#[derive(Clone, Default)]
struct Person {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    asked: Arc<Mutex<Vec<Value>>>,
}

impl Person {
    fn will(&self, reply: Reply) {
        self.replies.lock().expect("lock").push_back(reply);
    }

    fn answers(&self, response: Value) {
        self.will(Reply::Now(response));
    }

    /// Each dialog's message, in order.
    fn messages(&self) -> Vec<String> {
        self.asked
            .lock()
            .expect("lock")
            .iter()
            .map(|asked| asked["message"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    fn schema(&self, n: usize) -> Value {
        self.asked.lock().expect("lock")[n]["requestedSchema"].clone()
    }

    /// Whether `n` dialogs have come within `within`.
    async fn asked_at_least(&self, n: usize, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            if self.asked.lock().expect("lock").len() >= n {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl ClientHandler for Person {
    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(can_elicit(), Implementation::new("person", "0"))
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, ErrorData> {
        let request = serde_json::to_value(&request).expect("json");
        self.asked.lock().expect("lock").push(request);
        let reply = self.replies.lock().expect("lock").pop_front();
        let response = match reply.unwrap_or(Reply::Now(json!({"action": "cancel"}))) {
            Reply::Now(response) => response,
            Reply::Held(response, release) => {
                release.notified().await;
                response
            }
            Reply::Never => std::future::pending().await,
        };
        Ok(serde_json::from_value(response).expect("an elicit result"))
    }
}

/// `params`, on a task of its own.
fn start<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> JoinHandle<CallToolResult> {
    let peer = client.peer().clone();
    tokio::spawn(async move {
        let response = tokio::time::timeout(LIMIT, peer.call_tool_once(params))
            .await
            .expect("an answer in time")
            .expect("a tools/call answer");
        complete(response)
    })
}

/// A 2025-era call whose dialog the person answers with `response`: how it
/// ended, or, when the answer was refused, `Err` with what the call ended
/// with after the terminal denied the request.
async fn old_case(
    setup: &Setup,
    client: &RunningService<RoleClient, Person>,
    person: &Person,
    params: CallToolRequestParams,
    response: Value,
) -> Result<String, String> {
    let failures = records(setup, EntryKind::ApprovalDeliveryFailed)
        .await
        .len();
    person.answers(response);
    let call = start(client, params);
    let deadline = Instant::now() + LIMIT;
    loop {
        if call.is_finished() {
            return Ok(outcome(&call.await.expect("the call's task")));
        }
        if records(setup, EntryKind::ApprovalDeliveryFailed)
            .await
            .len()
            > failures
        {
            decide(setup, "deny").await;
            return Err(outcome(&call.await.expect("the call's task")));
        }
        assert!(
            Instant::now() < deadline,
            "the call neither ended nor was refused"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// A 2026-07-28 call answered with `response`: how it ended, or, when the
/// answer was refused (`invalid_answer`), `Err` with the refusal's text after
/// a bare deny ended the request.
async fn new_case<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
    response: Value,
) -> Result<Result<String, String>, String> {
    let (_, _, state) = ask(client, params.clone()).await?;
    let result = respond(client, params.clone(), &state, response).await;
    if code(&result).as_deref() == Some("invalid_answer") {
        let refused = texts(&result);
        respond(client, params, &state, accept(json!({"answer": "deny"}))).await;
        return Ok(Err(refused));
    }
    Ok(Ok(outcome(&result)))
}

#[derive(Clone, Copy, Debug)]
enum Era {
    Y2026,
    Y2025,
}

// --- Criterion 1 -----------------------------------------------------------------------------------

/// The grant fields a form left alone may send, for `schema`: `expires: ""`,
/// `scope` empty and each offered value, each with `expires: ""` too, and
/// `items: ""` on a form that has it.
fn untouched(schema: &Value) -> Vec<Value> {
    let mut fields = vec![json!({"expires": ""}), json!({"scope": ""})];
    for scope in scopes(schema) {
        fields.push(json!({"scope": scope}));
        fields.push(json!({"scope": scope, "expires": ""}));
    }
    if has(schema, "items") {
        fields.push(json!({"items": ""}));
        fields.push(json!({"items": "", "scope": "", "expires": ""}));
    }
    fields
}

/// Criterion 1 for one era and surface: each answer with each set of
/// untouched fields against the bare answer.
async fn untouched_fields(era: Era, surface: Surface) -> Vec<String> {
    let setup = surface.setup(APPROVALS);
    let mut problems = Vec::new();
    let mut order = 0;
    let mut next = || {
        order += 1;
        format!("o-{order}")
    };
    match era {
        Era::Y2026 => {
            let (child, client) = setup
                .serve_with(answering_client(), Revision::V2026_07_28)
                .await;
            let (schema, _, state) = ask(&client, surface.call("o-form"))
                .await
                .expect("the form");
            // Denied in band: a terminal answer to a 2026-07-28 request is
            // journaled later, and would be counted in the next case.
            respond(
                &client,
                surface.call("o-form"),
                &state,
                accept(json!({"answer": "deny"})),
            )
            .await;
            for answer in ["approve", "deny"] {
                let from = mark(&setup).await;
                let bare = match new_case(
                    &client,
                    surface.call(&next()),
                    accept(json!({"answer": answer})),
                )
                .await
                {
                    Ok(Ok(outcome)) => did(&setup, &from, outcome).await,
                    other => panic!("{era:?} {surface:?}: the bare {answer}: {other:?}"),
                };
                check_bare(&mut problems, era, surface, answer, &bare);
                for fields in untouched(&schema) {
                    let from = mark(&setup).await;
                    let response = accept(content(answer, &fields));
                    match new_case(&client, surface.call(&next()), response).await {
                        Ok(Ok(outcome)) => {
                            let case = did(&setup, &from, outcome).await;
                            compare(&mut problems, era, surface, answer, &fields, &bare, &case);
                        }
                        Ok(Err(refused)) => problems.push(format!(
                            "{era:?} {surface:?}: {answer} with {fields} was refused: {refused}"
                        )),
                        Err(asked) => problems.push(format!(
                            "{era:?} {surface:?}: {answer} with {fields}: {asked}"
                        )),
                    }
                }
            }
            stop(child, client).await;
        }
        Era::Y2025 => {
            let person = Person::default();
            let (child, client) = setup
                .serve_with(person.clone(), Revision::V2025_11_25)
                .await;
            let mut schema = Value::Null;
            for answer in ["approve", "deny"] {
                let from = mark(&setup).await;
                let response = accept(json!({"answer": answer}));
                let bare = match old_case(&setup, &client, &person, surface.call(&next()), response)
                    .await
                {
                    Ok(outcome) => did(&setup, &from, outcome).await,
                    Err(denied) => {
                        panic!("{era:?} {surface:?}: the bare {answer} was refused: {denied}")
                    }
                };
                check_bare(&mut problems, era, surface, answer, &bare);
                if schema.is_null() {
                    schema = person.schema(0);
                }
                for fields in untouched(&schema) {
                    let from = mark(&setup).await;
                    let response = accept(content(answer, &fields));
                    match old_case(&setup, &client, &person, surface.call(&next()), response).await
                    {
                        Ok(outcome) => {
                            let case = did(&setup, &from, outcome).await;
                            compare(&mut problems, era, surface, answer, &fields, &bare, &case);
                        }
                        Err(_) => problems.push(format!(
                            "{era:?} {surface:?}: {answer} with {fields} was refused (an \
                             `approval_delivery_failed` record)"
                        )),
                    }
                }
            }
            stop(child, client).await;
        }
    }
    problems
}

fn check_bare(problems: &mut Vec<String>, era: Era, surface: Surface, answer: &str, bare: &Did) {
    let made = if answer == "approve" {
        surface.refunds()
    } else {
        0
    };
    let right = bare.refunds == made
        && bare.failures == 0
        && bare.grants == 0
        && bare.outcome.starts_with("ok") == (answer == "approve");
    if !right {
        problems.push(format!(
            "{era:?} {surface:?}: the bare {answer} did {bare:?}"
        ));
    }
}

fn compare(
    problems: &mut Vec<String>,
    era: Era,
    surface: Surface,
    answer: &str,
    fields: &Value,
    bare: &Did,
    case: &Did,
) {
    // The outcome names the call's own order, so only its kind is compared.
    let kind = |outcome: &str| {
        outcome
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    if kind(&case.outcome) != kind(&bare.outcome)
        || case.refunds != bare.refunds
        || case.response != bare.response
        || case.failures != 0
        || case.grants != 0
    {
        problems.push(format!(
            "{era:?} {surface:?}: {answer} with {fields} did {case:?}, the bare {answer} {bare:?}"
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_approve_or_deny_with_untouched_grant_fields_decides_as_the_bare_answer() {
    let mut problems = Vec::new();
    for era in [Era::Y2026, Era::Y2025] {
        for surface in [Surface::Passthrough, Surface::Script, Surface::TwoCalls] {
            problems.extend(untouched_fields(era, surface).await);
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

// --- Refusals --------------------------------------------------------------------------------------

/// Answers a call of `surface` with each of `responses`, each of which must
/// be refused and leave the request pending; a bare `deny`, through the
/// channel the era has, then decides. For a 2026-07-28 client, the refusal's
/// text must hold `reason` when it is given.
async fn refused(
    era: Era,
    surface: Surface,
    responses: &[Value],
    reason: Option<&str>,
) -> Vec<String> {
    let setup = surface.setup(APPROVALS);
    let mut problems = Vec::new();
    match era {
        Era::Y2026 => {
            let (child, client) = setup
                .serve_with(answering_client(), Revision::V2026_07_28)
                .await;
            let params = surface.call("o-1");
            let (schema, _, state) = ask(&client, params.clone()).await.expect("asked");
            if surface == Surface::NoGrant {
                assert!(
                    !has(&schema, "scope") && !has(&schema, "expires"),
                    "the cut literal's form offers a grant: {schema}"
                );
            }
            for response in responses {
                let result = respond(&client, params.clone(), &state, response.clone()).await;
                let text = texts(&result);
                if code(&result).as_deref() != Some("invalid_answer")
                    || reason.is_some_and(|reason| !text.contains(reason))
                {
                    problems.push(format!(
                        "{era:?} {surface:?}: {response} was not refused as \
                                           wanted: {}",
                        outcome(&result)
                    ));
                    break;
                }
                if setup.pending().len() != 1 || setup.received("refund") != 0 {
                    problems.push(format!(
                        "{era:?} {surface:?}: {response} decided the request"
                    ));
                    break;
                }
            }
            let result = respond(&client, params, &state, accept(json!({"answer": "deny"}))).await;
            if code(&result).as_deref() != Some("approval_denied") {
                problems.push(format!(
                    "{era:?} {surface:?}: the deny after: {}",
                    outcome(&result)
                ));
            }
            stop(child, client).await;
        }
        Era::Y2025 => {
            let person = Person::default();
            let (child, client) = setup
                .serve_with(person.clone(), Revision::V2025_11_25)
                .await;
            for (n, response) in responses.iter().enumerate() {
                let from = mark(&setup).await;
                let params = surface.call(&format!("o-{n}"));
                match old_case(&setup, &client, &person, params, response.clone()).await {
                    Ok(ended) => problems.push(format!(
                        "{era:?} {surface:?}: {response} was taken: {ended}"
                    )),
                    Err(ended) => {
                        let case = did(&setup, &from, ended).await;
                        if case.refunds != 0 || case.outcome != "approval_denied" {
                            problems.push(format!(
                                "{era:?} {surface:?}: {response}, refused, then the terminal's \
                                 deny: {case:?}"
                            ));
                        }
                    }
                }
            }
            stop(child, client).await;
        }
    }
    problems
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_typed_expiry_or_items_with_approve_or_deny_is_refused_and_stays_pending() {
    // Criterion 2: what a person typed still counts, and an answer that
    // contradicts itself is refused as today. The request stays pending:
    // nothing is sent, and the terminal decides it after.
    let mut problems = Vec::new();
    for era in [Era::Y2026, Era::Y2025] {
        let typed: Vec<Value> = ["approve", "deny"]
            .iter()
            .flat_map(|answer| {
                [
                    accept(content(answer, &json!({"expires": TYPED}))),
                    accept(content(
                        answer,
                        &json!({"expires": TYPED, "scope": "conversation"}),
                    )),
                ]
            })
            .collect();
        problems.extend(refused(era, Surface::Passthrough, &typed, None).await);
        let items: Vec<Value> = ["approve", "deny"]
            .iter()
            .flat_map(|answer| {
                [
                    accept(content(answer, &json!({"items": "1"}))),
                    accept(content(answer, &json!({"items": "1,2", "scope": "run"}))),
                ]
            })
            .collect();
        problems.extend(refused(era, Surface::TwoCalls, &items, None).await);
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_an_empty_field_the_form_does_not_have_is_refused() {
    // 2b of the design note: only a key the form has can be a field left
    // alone. A request whose item offers no grant has a form with only
    // `answer`; one of one item has no `items`. Sharpening 3: the key is
    // looked at before its emptiness.
    let mut problems = Vec::new();
    let not_on_the_form = "a key the form does not have";
    for era in [Era::Y2026, Era::Y2025] {
        let no_grant: Vec<Value> = ["approve", "deny"]
            .iter()
            .flat_map(|answer| {
                [
                    accept(content(answer, &json!({"expires": ""}))),
                    accept(content(answer, &json!({"scope": ""}))),
                ]
            })
            .collect();
        problems.extend(refused(era, Surface::NoGrant, &no_grant, Some(not_on_the_form)).await);
        let one_item: Vec<Value> = ["approve", "deny", "grant"]
            .iter()
            .map(|answer| accept(content(answer, &json!({"items": ""}))))
            .collect();
        problems.extend(refused(era, Surface::Script, &one_item, Some(not_on_the_form)).await);
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_scope_the_form_does_not_offer_is_refused() {
    // 2c: with `approve` or `deny`, `scope` is checked, then not read. A
    // value the form does not offer was selected by no form. A passthrough
    // call's form offers `conversation` alone.
    let mut problems = Vec::new();
    for era in [Era::Y2026, Era::Y2025] {
        let responses: Vec<Value> = ["approve", "deny"]
            .iter()
            .flat_map(|answer| {
                ["run", "forever", "Conversation"]
                    .map(|scope| accept(content(answer, &json!({"scope": scope}))))
            })
            .collect();
        problems.extend(refused(era, Surface::Passthrough, &responses, None).await);
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_only_the_empty_string_is_a_field_left_alone() {
    // Sharpening 1 of 8242063261: a value that is not a string, and a string
    // of spaces, in `scope`, `expires` or `items`, is refused with every
    // answer. The mutant: anything falsy is a field left alone.
    let values = [
        json!(null),
        json!(0),
        json!(false),
        json!([]),
        json!({}),
        json!(" "),
        json!("  "),
    ];
    let mut problems = Vec::new();
    for era in [Era::Y2026, Era::Y2025] {
        let mut one_item = Vec::new();
        let mut several = Vec::new();
        for answer in ["approve", "deny", "grant"] {
            for value in &values {
                for field in ["scope", "expires"] {
                    one_item.push(accept(content(answer, &json!({field: value}))));
                }
                several.push(accept(content(answer, &json!({"items": value}))));
            }
        }
        problems.extend(refused(era, Surface::Passthrough, &one_item, None).await);
        problems.extend(refused(era, Surface::TwoCalls, &several, None).await);
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

// --- Criteria 3 and 4: grants ----------------------------------------------------------------------

/// The `grant` records of the journal since `from`.
async fn grants_since(setup: &Setup, from: &Mark) -> Vec<Value> {
    records(setup, EntryKind::Grant).await[from.grants..].to_vec()
}

/// A grant: its record, and when the request that made it was decided.
type Granted = (Value, i64);

/// A grant's scope, constraints, and how long it lasts from the decision
/// (`None` when its record has no expiry of its own).
fn grant_shape((grant, decided): &Granted) -> (Value, Value, Option<i64>) {
    let lasts = grant["expires_at_ms"].as_i64().map(|ends| ends - decided);
    (grant["scope"].clone(), grant["constraints"].clone(), lasts)
}

/// The grant the case since `from` made, with when its request was decided.
async fn granted_since(setup: &Setup, from: &Mark) -> Result<Granted, String> {
    let grants = grants_since(setup, from).await;
    let approvals = records(setup, EntryKind::Approval).await;
    match (
        grants.as_slice(),
        &approvals[from.approvals.min(approvals.len())..],
    ) {
        ([grant], [approval]) => Ok((
            grant.clone(),
            approval["at_ms"].as_i64().expect("the approval's at_ms"),
        )),
        (grants, approvals) => Err(format!(
            "{} grant records and {} approval records: {grants:?}",
            grants.len(),
            approvals.len()
        )),
    }
}

/// Whether two lengths of a grant are the same, give or take the time it
/// took to write the record.
fn same_length(one: Option<i64>, other: Option<i64>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => (one - other).abs() < 10_000,
        (None, None) => true,
        _ => false,
    }
}

/// Grants a call of `surface` with `fields`, in a conversation of its own,
/// and gives the grant record it wrote, or what happened instead.
async fn grant_with(
    era: Era,
    surface: Surface,
    fields: &Value,
    n: usize,
) -> Result<Granted, String> {
    let setup = surface.setup(APPROVALS);
    let params = surface.call(&format!("o-{n}"));
    let response = accept(content("grant", fields));
    let from = mark(&setup).await;
    let ended = match era {
        Era::Y2026 => {
            let (child, client) = setup
                .serve_with(answering_client(), Revision::V2026_07_28)
                .await;
            let ended = new_case(&client, params, response).await;
            stop(child, client).await;
            match ended {
                Ok(Ok(outcome)) => outcome,
                Ok(Err(refused)) => return Err(format!("refused: {refused}")),
                Err(asked) => return Err(asked),
            }
        }
        Era::Y2025 => {
            let person = Person::default();
            let (child, client) = setup
                .serve_with(person.clone(), Revision::V2025_11_25)
                .await;
            let ended = old_case(&setup, &client, &person, params, response).await;
            stop(child, client).await;
            match ended {
                Ok(outcome) => outcome,
                Err(_) => return Err("refused (an `approval_delivery_failed` record)".to_owned()),
            }
        }
    };
    if !ended.starts_with("ok") || setup.received("refund") != surface.refunds() {
        return Err(format!(
            "the call: {ended}, {} refunds",
            setup.received("refund")
        ));
    }
    granted_since(&setup, &from).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_grant_reads_every_field_and_an_empty_one_as_absent() {
    // Criterion 3: `grant` reads every field as today, and `expires: ""`
    // means no expiry was given. Sharpening 2: an empty `scope` with `grant`
    // is an absent one, and gets what an absent one gets today (the first
    // scope the form offers), never a wider default. A bare grant keeps the
    // whole offer. `keep.order: false` drops the constraint on a direct
    // call; a plan's request has no `keep.` box, so there it is a key the
    // form does not have, and refused (#779, ruled in 8244976984).
    let mut problems = Vec::new();
    let mut n = 0;
    for era in [Era::Y2026, Era::Y2025] {
        for surface in [Surface::Passthrough, Surface::Script] {
            n += 1;
            let control = match grant_with(era, surface, &json!({}), n).await {
                Ok(grant) => grant_shape(&grant),
                Err(why) => panic!("{era:?} {surface:?}: a bare grant: {why}"),
            };
            // The first scope each form offers (the forms' probe on
            // `8aa452ee`): a direct call's conversation, a script's run.
            let first = match surface {
                Surface::Passthrough => "conversation",
                _ => "run",
            };
            if control.0 != json!(first) {
                problems.push(format!(
                    "{era:?} {surface:?}: a grant naming no scope got {control:?}, not `{first}`"
                ));
            }
            if control.1 != json!({"order": format!("o-{n}")}) {
                problems.push(format!(
                    "{era:?} {surface:?}: a bare grant did not keep the whole offer: {control:?}"
                ));
            }
            for (fields, wanted) in [
                (json!({"expires": ""}), control.clone()),
                (json!({"scope": ""}), control.clone()),
                (json!({"scope": "", "expires": ""}), control.clone()),
                (
                    json!({"scope": "conversation", "expires": "30m"}),
                    (json!("conversation"), control.1.clone(), Some(1_800_000)),
                ),
                (
                    json!({"keep.order": false}),
                    (control.0.clone(), json!({}), control.2),
                ),
            ] {
                let plan_keep = surface == Surface::Script && fields.get("keep.order").is_some();
                n += 1;
                match grant_with(era, surface, &fields, n).await {
                    Ok(grant) if plan_keep => problems.push(format!(
                        "{era:?} {surface:?}: grant with {fields}, which a plan's form does not \
                         have, was taken: {:?}",
                        grant_shape(&grant)
                    )),
                    Err(why) if plan_keep => {
                        if !why.starts_with("refused") {
                            problems.push(format!(
                                "{era:?} {surface:?}: grant with {fields}: {why}, not refused"
                            ));
                        }
                    }
                    Ok(grant) => {
                        let (scope, constraints, lasts) = grant_shape(&grant);
                        let constraints_right = if fields.get("keep.order").is_some() {
                            constraints == wanted.1
                        } else {
                            constraints
                                .as_object()
                                .is_some_and(|c| c.contains_key("order"))
                        };
                        if scope != wanted.0 || !constraints_right || !same_length(lasts, wanted.2)
                        {
                            problems.push(format!(
                                "{era:?} {surface:?}: grant with {fields}: {:?}, not like \
                                 {wanted:?}",
                                grant_shape(&grant)
                            ));
                        }
                    }
                    Err(why) => {
                        problems.push(format!("{era:?} {surface:?}: grant with {fields}: {why}"))
                    }
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

/// The form a call of `surface` is asked with, in `era`. The request is
/// then denied in band.
async fn form_of(era: Era, surface: Surface) -> Value {
    let setup = surface.setup(APPROVALS);
    let params = surface.call("o-form");
    match era {
        Era::Y2026 => {
            let (child, client) = setup
                .serve_with(answering_client(), Revision::V2026_07_28)
                .await;
            let (schema, _, state) = ask(&client, params.clone()).await.expect("asked");
            respond(&client, params, &state, accept(json!({"answer": "deny"}))).await;
            stop(child, client).await;
            schema
        }
        Era::Y2025 => {
            let person = Person::default();
            let (child, client) = setup
                .serve_with(person.clone(), Revision::V2025_11_25)
                .await;
            person.answers(accept(json!({"answer": "deny"})));
            let ended = outcome(&start(&client, params).await.expect("task"));
            stop(child, client).await;
            assert_eq!(
                ended, "approval_denied",
                "{era:?} {surface:?}: the form's deny"
            );
            person.schema(0)
        }
    }
}

/// The `keep.<key>` boxes of `schema`.
fn keep_boxes(schema: &Value) -> Vec<String> {
    schema["properties"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key.clone())
        .filter(|key| key.starts_with("keep."))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_plans_request_shows_no_keep_box() {
    // #779, ruled in 8244976984: a plan's item takes its whole offer or none
    // (interface.md), so a plan's request has no `keep.<key>` box, of one
    // item or of several; a call's request has them. On a script's plan of
    // one site, with one constraint offered or two: the form offers a grant
    // and no `keep.` box, a bare `grant` stores the site's whole offer, and
    // a `keep.<key>` sent to that form, `true` or `false`, with any answer,
    // is a key the form does not have: refused, and the request stays
    // pending. With two constraints, one kept and one dropped is the case
    // that could only fail. The direct call's form keeps its box.
    let not_on_the_form = "a key the form does not have";
    let mut problems = Vec::new();
    let mut n = 100;
    for era in [Era::Y2026, Era::Y2025] {
        let direct = form_of(era, Surface::Passthrough).await;
        if keep_boxes(&direct) != ["keep.order"] {
            problems.push(format!(
                "{era:?}: the direct call's form lost its box: {direct}"
            ));
        }
        // The whole offer of the call of order `o-{n}`.
        let one: fn(usize) -> Value = |n| json!({"order": format!("o-{n}")});
        let two: fn(usize) -> Value =
            |n| json!({"order": format!("o-{n}"), "note": format!("n-o-{n}")});
        for (surface, whole, keeps) in [
            (
                Surface::Script,
                one,
                vec![json!({"keep.order": true}), json!({"keep.order": false})],
            ),
            (
                Surface::TwoKeys,
                two,
                vec![
                    json!({"keep.order": true, "keep.note": false}),
                    json!({"keep.order": false}),
                    json!({"keep.order": true, "keep.note": true}),
                ],
            ),
        ] {
            let schema = form_of(era, surface).await;
            if !has(&schema, "scope") || !keep_boxes(&schema).is_empty() {
                problems.push(format!(
                    "{era:?} {surface:?}: not a form with a grant and no `keep.` box: {schema}"
                ));
            }
            n += 1;
            let whole = whole(n);
            match grant_with(era, surface, &json!({}), n).await {
                Ok(grant) if grant_shape(&grant).1 == whole => {}
                Ok(grant) => problems.push(format!(
                    "{era:?} {surface:?}: a bare grant did not store the whole offer {whole}: {:?}",
                    grant_shape(&grant)
                )),
                Err(why) => problems.push(format!("{era:?} {surface:?}: a bare grant: {why}")),
            }
            let responses: Vec<Value> = ["approve", "deny", "grant"]
                .iter()
                .flat_map(|answer| keeps.iter().map(|keep| accept(content(answer, keep))))
                .collect();
            problems.extend(refused(era, surface, &responses, Some(not_on_the_form)).await);
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

/// Whether the same call, made again in its conversation, asks: `Ok(true)`
/// when it asks (the request is then denied), `Ok(false)` when it is made
/// without asking.
async fn asks_again_2026<H: ClientHandler>(
    setup: &Setup,
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> Result<bool, String> {
    let refunds = setup.received("refund");
    match ask(client, params.clone()).await {
        Ok((_, _, state)) => {
            respond(client, params, &state, json!({"action": "decline"})).await;
            Ok(true)
        }
        Err(ended) if ended.starts_with("it did not ask: ok") => {
            if setup.received("refund") == refunds + 1 {
                Ok(false)
            } else {
                Err(format!("made without asking, but not once: {ended}"))
            }
        }
        Err(ended) => Err(ended),
    }
}

async fn asks_again_2025(
    setup: &Setup,
    client: &RunningService<RoleClient, Person>,
    person: &Person,
    params: CallToolRequestParams,
) -> Result<bool, String> {
    let refunds = setup.received("refund");
    let dialogs = person.messages().len();
    person.answers(json!({"action": "decline"}));
    let ended = outcome(&start(client, params).await.expect("the call's task"));
    let asked = person.messages().len() > dialogs;
    if !asked {
        // The decline was not used: take it back.
        person.replies.lock().expect("lock").clear();
    }
    match (
        asked,
        ended.starts_with("ok"),
        setup.received("refund") - refunds,
    ) {
        (true, false, 0) => Ok(true),
        (false, true, 1) => Ok(false),
        other => Err(format!("{other:?}: {ended}")),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_no_answer_but_grant_stores_a_grant() {
    // Criterion 4, the rule that matters most: after an `approve` (or a
    // `deny`) with `scope`, every `keep.<key>` and an empty `expires`, the
    // same call in the same conversation asks again, and no grant is
    // written. A `grant` then makes the same call go without asking, which
    // shows the row sees a grant when there is one.
    let mut problems = Vec::new();
    let all_kept = json!({"scope": "conversation", "keep.order": true, "expires": ""});
    for era in [Era::Y2026, Era::Y2025] {
        let setup = Surface::Passthrough.setup(APPROVALS);
        let params = Surface::Passthrough.call("o-1");
        match era {
            Era::Y2026 => {
                let (child, client) = setup
                    .serve_with(answering_client(), Revision::V2026_07_28)
                    .await;
                for answer in ["approve", "deny"] {
                    let from = mark(&setup).await;
                    match new_case(&client, params.clone(), accept(content(answer, &all_kept)))
                        .await
                    {
                        Ok(Ok(_)) => {}
                        other => {
                            problems.push(format!("{era:?}: {answer} with {all_kept}: {other:?}"))
                        }
                    }
                    match asks_again_2026(&setup, &client, params.clone()).await {
                        Ok(true) => {}
                        other => problems.push(format!(
                            "{era:?}: after {answer} with {all_kept}, the same call: {other:?}"
                        )),
                    }
                    let grants = grants_since(&setup, &from).await;
                    if !grants.is_empty() {
                        problems.push(format!(
                            "{era:?}: {answer} with {all_kept} wrote {grants:?}"
                        ));
                    }
                }
                let granted = new_case(
                    &client,
                    params.clone(),
                    accept(json!({"answer": "grant", "scope": "conversation"})),
                )
                .await;
                let again = asks_again_2026(&setup, &client, params.clone()).await;
                assert!(
                    matches!((&granted, &again), (Ok(Ok(_)), Ok(false))),
                    "{era:?}: the control: a grant, then the same call: {granted:?}, {again:?}"
                );
                stop(child, client).await;
            }
            Era::Y2025 => {
                let person = Person::default();
                let (child, client) = setup
                    .serve_with(person.clone(), Revision::V2025_11_25)
                    .await;
                for answer in ["approve", "deny"] {
                    let from = mark(&setup).await;
                    match old_case(
                        &setup,
                        &client,
                        &person,
                        params.clone(),
                        accept(content(answer, &all_kept)),
                    )
                    .await
                    {
                        Ok(_) => {}
                        Err(_) => {
                            problems.push(format!("{era:?}: {answer} with {all_kept} was refused"))
                        }
                    }
                    match asks_again_2025(&setup, &client, &person, params.clone()).await {
                        Ok(true) => {}
                        other => problems.push(format!(
                            "{era:?}: after {answer} with {all_kept}, the same call: {other:?}"
                        )),
                    }
                    let grants = grants_since(&setup, &from).await;
                    if !grants.is_empty() {
                        problems.push(format!(
                            "{era:?}: {answer} with {all_kept} wrote {grants:?}"
                        ));
                    }
                }
                let granted = old_case(
                    &setup,
                    &client,
                    &person,
                    params.clone(),
                    accept(json!({"answer": "grant", "scope": "conversation"})),
                )
                .await;
                let again = asks_again_2025(&setup, &client, &person, params.clone()).await;
                assert!(
                    matches!((&granted, &again), (Ok(_), Ok(false))),
                    "{era:?}: the control: a grant, then the same call: {granted:?}, {again:?}"
                );
                stop(child, client).await;
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}

// --- The terminal and the callback -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_terminal_and_the_callback_still_refuse_grant_fields_with_approve_or_deny() {
    // The issue's point 4: the terminal's and the callback's answers are not
    // a form's, and nothing changes for them. Each answer below is refused by
    // the callback (400, `invalid_answer`) and by `watch --json`, and leaves
    // the request pending; a deny then decides it, and nothing is sent.
    let receiver = receiver(0).await;
    let listen = format!("127.0.0.1:{}", free_port());
    let setup = callback_setup(&receiver, &listen, "[\"callback\", \"terminal\"]", "120s");
    let (child, client) = setup.serve_with((), Revision::V2026_07_28).await;
    let call = call_in_background(&client, "refund");
    let request: Value =
        serde_json::from_slice(&receiver.delivery(1).await.body).expect("a JSON request");
    let id = request["id"].as_str().expect("id").to_owned();
    let answers = [
        json!({"id": id, "answer": "approve", "scope": "conversation"}),
        json!({"id": id, "answer": "approve", "expires": ""}),
        json!({"id": id, "answer": "approve", "scope": ""}),
        json!({"id": id, "answer": "deny", "scope": "conversation"}),
        json!({"id": id, "answer": "deny", "expires": ""}),
        json!({"id": id, "answer": "approve", "items": ""}),
        json!({"id": id, "answer": "grant", "item": 1, "scope": "conversation",
               "constraints": {}, "expires": ""}),
        json!({"id": id, "answer": "grant", "item": 1, "scope": "",
               "constraints": {}}),
    ];
    let mut problems = Vec::new();
    for answer in &answers {
        let (status, body) = callback_answer(&listen, &id, answer).await;
        if (status, body["code"].clone()) != (400, json!("invalid_answer")) {
            problems.push(format!("the callback took {answer}: {status} {body}"));
        }
    }
    // An answer the callback took decided the request: `watch` would have
    // nothing to show.
    assert!(problems.is_empty(), "{problems:#?}");
    let mut watch = setup.watch(&["--json"]);
    let mut lines = tokio::io::BufReader::new(watch.stdout.take().expect("stdout")).lines();
    let mut stdin = watch.stdin.take().expect("stdin");
    let shown = tokio::time::timeout(LIMIT, lines.next_line())
        .await
        .expect("a request in time")
        .expect("read")
        .expect("watch printed a line");
    assert!(shown.contains(&id), "{shown}");
    for answer in &answers {
        stdin
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .expect("an answer line");
    }
    stdin
        .write_all(format!("{}\n", json!({"id": id, "answer": "deny"})).as_bytes())
        .await
        .expect("the deny");
    let answer = call.await.expect("the call's task");
    if answer.error_code().as_deref() != Some("approval_denied") {
        problems.push(format!(
            "an answer above decided the request: {}",
            crate::approval_flows::text(&answer)
        ));
    }
    if setup.received("refund") != 0 {
        problems.push("the refund was made".to_owned());
    }
    drop(stdin);
    let _ = watch.start_kill();
    let _ = watch.wait().await;
    stop(child, client).await;
    assert!(problems.is_empty(), "{problems:#?}");
}

// --- Section 3: a 2025-era client is asked once more ----------------------------------------------

/// A 2025-era client of `surface`, serving.
async fn person_serving(
    surface: Surface,
    approvals: &str,
) -> (
    Setup,
    Person,
    tokio::process::Child,
    RunningService<RoleClient, Person>,
) {
    let setup = surface.setup(approvals);
    let person = Person::default();
    let (child, client) = setup
        .serve_with(person.clone(), Revision::V2025_11_25)
        .await;
    (setup, person, child, client)
}

/// The first line the second dialog's message adds to the first's, when the
/// second is the first with lines before it.
fn added(first: &str, second: &str) -> Option<String> {
    let before = second.strip_suffix(first)?;
    (!before.trim().is_empty()).then(|| before.trim().to_owned())
}

/// The `approve` that typed an expiry, which is refused.
fn typed_approve() -> Value {
    accept(json!({"answer": "approve", "expires": TYPED}))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_client_is_asked_once_more_with_the_reason_first() {
    // Builder 2's first row: an `approve` with a typed expiry is refused; the
    // person is asked once more, and the message begins with the reason and
    // holds nothing of the answer; an `approve` there makes the call once.
    let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
    person.answers(typed_approve());
    person.answers(accept(json!({"answer": "approve"})));
    let from = mark(&setup).await;
    let ended = outcome(
        &start(&client, Surface::Passthrough.call("o-1"))
            .await
            .expect("task"),
    );
    let case = did(&setup, &from, ended).await;
    let messages = person.messages();
    stop(child, client).await;
    assert_eq!(messages.len(), 2, "not asked once more: {messages:#?}");
    let reason = added(&messages[0], &messages[1]).unwrap_or_else(|| {
        panic!("the second message is not the first with the reason before it: {messages:#?}")
    });
    assert!(
        !reason.contains(TYPED),
        "the reason holds the typed value: {reason}"
    );
    assert_eq!(
        (
            case.outcome.as_str(),
            case.refunds,
            case.failures,
            case.grants
        ),
        ("ok refunded", 1, 1, 0),
        "{case:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_client_is_asked_once_more_at_most() {
    // Builder 2's second row: a second refused answer brings no third dialog.
    // Both refusals are recorded, nothing is sent, and the request stays
    // pending for the other channels: the terminal then approves it, and
    // the call is made once.
    let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
    person.answers(typed_approve());
    person.answers(typed_approve());
    person.answers(accept(json!({"answer": "approve"})));
    let from = mark(&setup).await;
    let call = start(&client, Surface::Passthrough.call("o-1"));
    assert!(
        person.asked_at_least(2, LIMIT).await,
        "not asked once more: {:#?}",
        person.messages()
    );
    assert!(
        journaled(
            &setup,
            EntryKind::ApprovalDeliveryFailed,
            from.failures + 1,
            LIMIT
        )
        .await,
        "the second refusal was not recorded"
    );
    let third = person.asked_at_least(3, QUIET).await;
    let pending = setup.pending().len();
    let refunds = setup.received("refund");
    // The third reply approves: a third dialog would have decided the
    // request, leaving the terminal nothing to decide.
    assert!(!third, "a third dialog: {:#?}", person.messages());
    decide(&setup, "approve").await;
    let ended = outcome(&call.await.expect("task"));
    let case = did(&setup, &from, ended).await;
    stop(child, client).await;
    assert!(!third, "a third dialog: {:#?}", person.messages());
    assert_eq!(
        (pending, refunds),
        (1, 0),
        "the request did not stay pending"
    );
    assert_eq!(
        (case.outcome.as_str(), case.refunds, case.failures),
        ("ok refunded", 1, 2),
        "{case:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_2025_client_is_not_asked_again_once_the_request_is_decided() {
    // Builder 2's third row: the terminal denies while the dialog is open,
    // and the dialog's refused answer comes after: no second dialog, and the
    // call is the terminal's deny.
    let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
    let release = Arc::new(Notify::new());
    person.will(Reply::Held(typed_approve(), release.clone()));
    let from = mark(&setup).await;
    let call = start(&client, Surface::Passthrough.call("o-1"));
    assert!(person.asked_at_least(1, LIMIT).await, "never asked");
    decide(&setup, "deny").await;
    assert!(
        journaled(&setup, EntryKind::Approval, from.approvals, LIMIT).await,
        "not decided"
    );
    release.notify_one();
    let ended = outcome(&call.await.expect("task"));
    let second = person.asked_at_least(2, QUIET).await;
    let refunds = setup.received("refund");
    stop(child, client).await;
    assert!(
        !second,
        "asked again after the decision: {:#?}",
        person.messages()
    );
    assert_eq!((ended.as_str(), refunds), ("approval_denied", 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_the_second_answer_is_read_alone() {
    // 8242063261, section 3: a `grant` whose expiry is no duration is asked
    // once more, with the reason first and no part of the answer. The second
    // answer is read alone: its grant has the second answer's fields only.
    // On a script's plan, the first named the scope `conversation`; the
    // second names none, so its grant is for the first scope offered
    // (`run`). A plan's form has no `keep.` box (#779), so `keep` is held on
    // a direct call after: the first answer unticked `order`, the second did
    // not, and its grant keeps `order`.
    let control = grant_with(Era::Y2025, Surface::Script, &json!({"expires": "30m"}), 0)
        .await
        .map(|grant| grant_shape(&grant))
        .expect("the control: a grant for 30m");
    let (setup, person, child, client) = person_serving(Surface::Script, APPROVALS).await;
    person.answers(accept(json!({"answer": "grant", "scope": "conversation",
                                 "expires": NOT_A_DURATION})));
    person.answers(accept(json!({"answer": "grant", "expires": "30m"})));
    let from = mark(&setup).await;
    let ended = outcome(
        &start(&client, Surface::Script.call("o-1"))
            .await
            .expect("task"),
    );
    let granted = granted_since(&setup, &from).await;
    let messages = person.messages();
    let refunds = setup.received("refund");
    stop(child, client).await;
    assert_eq!(messages.len(), 2, "not asked once more: {messages:#?}");
    let reason = added(&messages[0], &messages[1]).unwrap_or_else(|| {
        panic!("the second message is not the first with the reason before it: {messages:#?}")
    });
    assert!(
        !reason.contains(NOT_A_DURATION),
        "the reason holds `{NOT_A_DURATION}`, which was sent: {reason}"
    );
    assert!(
        ended.starts_with("ok") && refunds == 1,
        "{ended}, {refunds} refunds"
    );
    let granted = granted.unwrap_or_else(|why| panic!("{why}"));
    let (scope, constraints, lasts) = grant_shape(&granted);
    assert_eq!(
        scope,
        json!("run"),
        "the first answer's scope was kept: {granted:?}"
    );
    assert_eq!(
        constraints,
        json!({"order": "o-1"}),
        "not the whole offer: {granted:?}"
    );
    assert_eq!(control.0, scope, "the control's scope: {control:?}");
    assert!(
        same_length(lasts, control.2),
        "not the second answer's 30m: {granted:?}, the control {control:?}"
    );

    let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
    person.answers(accept(json!({"answer": "grant", "expires": NOT_A_DURATION,
                                 "keep.order": false})));
    person.answers(accept(json!({"answer": "grant", "expires": "30m"})));
    let from = mark(&setup).await;
    let call = start(&client, Surface::Passthrough.call("o-2"));
    let ended = outcome(&call.await.expect("task"));
    let granted = granted_since(&setup, &from).await;
    let messages = person.messages();
    stop(child, client).await;
    assert_eq!(messages.len(), 2, "not asked once more: {messages:#?}");
    assert!(ended.starts_with("ok"), "{ended}");
    let (_, constraints, _) = grant_shape(&granted.unwrap_or_else(|why| panic!("{why}")));
    assert_eq!(
        constraints,
        json!({"order": "o-2"}),
        "the first answer's `keep.order: false` was kept"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_decline_and_cancel_are_never_asked_again() {
    // Section 3, rule 5: only an `accept` that was read and refused is asked
    // again. A `decline` or a `cancel`, on the first dialog or on the second,
    // is what it always is (a denial; left to the other channels), and no
    // dialog follows it.
    for (first, second) in [
        (Some(json!({"action": "decline"})), None),
        (Some(json!({"action": "cancel"})), None),
        (None, Some(json!({"action": "decline"}))),
        (None, Some(json!({"action": "cancel"}))),
    ] {
        let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
        let (last, dialogs) = match (&first, &second) {
            (Some(first), None) => (first.clone(), 1),
            (None, Some(second)) => {
                person.answers(typed_approve());
                (second.clone(), 2)
            }
            _ => unreachable!("one of the two"),
        };
        person.answers(last.clone());
        // Anything after that would be a dialog too many: it is approved, so
        // that it shows.
        person.answers(accept(json!({"answer": "approve"})));
        let call = start(&client, Surface::Passthrough.call("o-1"));
        assert!(
            person.asked_at_least(dialogs, LIMIT).await,
            "{last}: {:#?}",
            person.messages()
        );
        let more = person.asked_at_least(dialogs + 1, QUIET).await;
        if last["action"] == "cancel" {
            decide(&setup, "deny").await;
        }
        let ended = outcome(&call.await.expect("task"));
        let refunds = setup.received("refund");
        stop(child, client).await;
        assert!(
            !more,
            "{last} on dialog {dialogs} was asked again: {:#?}",
            person.messages()
        );
        assert_eq!(
            (ended.as_str(), refunds),
            ("approval_denied", 0),
            "{last} on dialog {dialogs}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_client_that_goes_away_during_the_second_ask_is_a_delivery_failure() {
    // Section 3, rule 5: the client gives up its call (`notifications/
    // cancelled`) while the second dialog is open. That is one more
    // `approval_delivery_failed` record ("the client went away"), as on the
    // first ask; no third dialog comes, nothing is sent, and the request
    // stays pending for the other channels. (A second ask that cannot be
    // sent at all is no case an end-to-end test can cause, as #350's unit
    // test in `approvals/mcp.rs` says of the first.)
    let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
    person.answers(typed_approve());
    person.will(Reply::Never);
    let from = mark(&setup).await;
    let call = client
        .peer()
        .send_cancellable_request(
            ClientRequest::CallToolRequest(Request::new(Surface::Passthrough.call("o-1"))),
            PeerRequestOptions::no_options(),
        )
        .await
        .expect("sent");
    assert!(
        person.asked_at_least(2, LIMIT).await,
        "no second dialog: {:#?}",
        person.messages()
    );
    call.cancel(Some("the client gave up".to_owned()))
        .await
        .expect("cancelled");
    let both = journaled(
        &setup,
        EntryKind::ApprovalDeliveryFailed,
        from.failures + 1,
        LIMIT,
    )
    .await;
    let third = person.asked_at_least(3, QUIET).await;
    let failures: Vec<Value> =
        records(&setup, EntryKind::ApprovalDeliveryFailed).await[from.failures..].to_vec();
    let pending = setup.pending();
    let refunds = setup.received("refund");
    stop(child, client).await;
    let errors: Vec<&Value> = failures.iter().map(|failure| &failure["error"]).collect();
    assert!(both, "no second delivery failure: {failures:?}");
    assert_eq!(
        errors,
        [
            &json!("the answer was refused"),
            &json!("the client went away")
        ],
        "{failures:?}"
    );
    assert!(!third, "a third dialog: {:#?}", person.messages());
    assert_eq!(
        pending.len(),
        1,
        "the request did not stay pending: {pending:?}"
    );
    assert_eq!(refunds, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_a_second_dialog_answered_after_another_channel_decides_nothing() {
    // Section 3: the terminal decides while the second dialog is open, and
    // that dialog's answer comes after. It decides nothing: the call is the
    // terminal's decision, made once or never as it says.
    for (terminal, dialog, wanted, made) in [
        ("deny", "approve", "approval_denied", 0),
        ("approve", "deny", "ok refunded", 1),
    ] {
        let (setup, person, child, client) = person_serving(Surface::Passthrough, APPROVALS).await;
        let release = Arc::new(Notify::new());
        person.answers(typed_approve());
        person.will(Reply::Held(
            accept(json!({"answer": dialog})),
            release.clone(),
        ));
        let from = mark(&setup).await;
        let call = start(&client, Surface::Passthrough.call("o-1"));
        assert!(
            person.asked_at_least(2, LIMIT).await,
            "no second dialog: {:#?}",
            person.messages()
        );
        decide(&setup, terminal).await;
        assert!(
            journaled(&setup, EntryKind::Approval, from.approvals, LIMIT).await,
            "not decided"
        );
        release.notify_one();
        let ended = outcome(&call.await.expect("task"));
        tokio::time::sleep(QUIET).await;
        let case = did(&setup, &from, ended).await;
        stop(child, client).await;
        assert_eq!(
            (case.outcome.as_str(), case.refunds),
            (wanted, made),
            "the terminal's {terminal}, the dialog's {dialog} after: {case:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn app_005_no_second_ask_after_the_calls_wait_has_ended() {
    // Section 3, rule 5: where runs are stored, a call's wait ends at the
    // short wait (1 s here), and the call answers `approval_pending`. The
    // person answers only after that, with an answer that is refused: no
    // second dialog is sent for a call that no longer waits.
    let approvals = "channels = [\"mcp\", \"terminal\"]\ntimeout = \"120s\"\nshort_wait = \"1s\"";
    let (setup, person, child, client) = person_serving(Surface::Passthrough, approvals).await;
    let release = Arc::new(Notify::new());
    person.will(Reply::Held(typed_approve(), release.clone()));
    let ended = outcome(
        &start(&client, Surface::Passthrough.call("o-1"))
            .await
            .expect("task"),
    );
    release.notify_one();
    let second = person.asked_at_least(2, QUIET).await;
    let pending = setup.pending().len();
    let refunds = setup.received("refund");
    stop(child, client).await;
    assert_eq!(
        ended, "approval_pending",
        "the call's wait did not end at the short wait"
    );
    assert!(
        !second,
        "asked again after the call's wait ended: {:#?}",
        person.messages()
    );
    assert_eq!((pending, refunds), (1, 0));
}
