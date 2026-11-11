//! The MCP channel (APP-005, criteria 3 and 4; rulings 2 and 3 on #217): a
//! client that declared elicitation is asked in the protocol itself.
//!
//! - **2026-07-28.** The call returns `input_required`, with one input
//!   request, `approval`: an `elicitation/create` whose `message` is
//!   APP-003's text and whose `requestedSchema` is the answer form, flat
//!   ([`requested_schema`]), and an authenticated `requestState`. The call
//!   waits on, live. The client retries with its answer and the same
//!   `requestState` ([`Approver::respond`]): the answer goes into the store
//!   and the retry gets the call's result, or the next `input_required`.
//! - **2025-era.** callgate sends the client the same `elicitation/create`
//!   while the call waits, and takes its answer.
//! - **The answer.** `accept` with content is the answer, in the flat form;
//!   `decline` is a denial; `cancel` leaves the request to the other
//!   channels until its timeout. The content is the client's: parsed
//!   strictly, at most 64 KiB, with only the form's keys, each of its type.
//! - **A bad `requestState`** is a tool result with `isError`: one that does
//!   not verify, or has expired, is `invalid_answer` and the request stays
//!   pending. One whose request was decided elsewhere gets the call's
//!   result, until its request expires; once a retry has had the result, or
//!   when no call waits, it is `approval_decided`, naming the channel that
//!   decided it. Nothing goes downstream again either way.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use callgate_journal::{ApprovalRow, ApprovalState};
use callgate_mcp::{CallContext, ClientAsk, Retry, error_result};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::ErrorData;
use rmcp::model::{CallToolResponse, CallToolResult, InputRequest, InputRequiredResult};
use serde_json::{Map, Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::answer::{AnswerForm, CONVERSATION_TTL, MAX_ANSWER_BYTES, Verdict, offer};
use super::ask::{Approver, now_ms};
use super::{Answer, AnswerError};

/// Who answers through the client, until team mode (ruling 5 on #217).
const APPROVER: &str = "local";

/// The channel, as the journal names it.
const CHANNEL: &str = "mcp";

/// The input request's key in `inputRequests` and `inputResponses`.
const KEY: &str = "approval";

/// What a `requestState` is signed for.
const PURPOSE: &str = "mcp_request_state";

/// The longest constraint key the flat form offers: a plain word of at
/// most this many characters (the other channels offer every one).
const MAX_FORM_KEY_CHARS: usize = 64;

/// A call waiting for a 2026-07-28 client's answer: its task, and where
/// it hands its next input request.
pub(crate) struct Waiting {
    task: JoinHandle<Result<CallToolResult, ErrorData>>,
    input: mpsc::Receiver<InputRequiredResult>,
    /// Set when the call has ended. A retry still gets its result until
    /// `expires_at_ms`.
    done: Arc<AtomicBool>,
    /// When the request it asked expires, and its `requestState` with it.
    expires_at_ms: u64,
}

/// The calls waiting for their client's answer, by request.
#[derive(Default)]
pub(crate) struct McpChannel {
    waiting: Mutex<HashMap<String, Waiting>>,
}

impl std::fmt::Debug for McpChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpChannel").finish_non_exhaustive()
    }
}

impl McpChannel {
    /// Drops every call that has ended and that no retry can use any more:
    /// its request has expired by `now_ms`, so its `requestState` does not
    /// verify (finding 1 and R1 of the reviews of #273). A call that has
    /// ended keeps its result for the client's retry until then.
    pub(crate) fn sweep(&self, now_ms: u64) {
        lock(&self.waiting).retain(|_, waiting| {
            !waiting.done.load(Ordering::SeqCst) || waiting.expires_at_ms > now_ms
        });
    }

    /// How many calls wait for their client's retry.
    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.waiting).len()
    }

    /// How many of them have ended.
    #[cfg(test)]
    fn ended(&self) -> usize {
        lock(&self.waiting)
            .values()
            .filter(|waiting| waiting.done.load(Ordering::SeqCst))
            .count()
    }
}

/// What a `requestState` holds, signed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    approval_id: String,
    expires_at_ms: u64,
}

impl Approver {
    /// The answer to a `tools/call` from `from`, made by `call`: a retry
    /// with a `requestState` answers its waiting call; a 2026-07-28 client
    /// that can be asked runs the call as a task, which returns
    /// `input_required` when it asks; any other call is made as it is.
    pub(crate) async fn respond<F, Fut>(
        self: &Arc<Self>,
        from: &CallContext,
        call: F,
    ) -> Result<CallToolResponse, ErrorData>
    where
        F: FnOnce(CallContext) -> Fut,
        Fut: Future<Output = Result<CallToolResult, ErrorData>> + Send + 'static,
    {
        let Some(mcp) = self.mcp() else {
            return call(from.clone()).await.map(Into::into);
        };
        if let Some(retry) = from.retry() {
            return self.retry(mcp, retry).await;
        }
        if !matches!(from.ask(), Some(ClientAsk::InputRequired)) {
            return call(from.clone()).await.map(Into::into);
        }
        let (sender, input) = mpsc::channel(1);
        let done = Arc::new(AtomicBool::new(false));
        let ended = done.clone();
        let approver = self.clone();
        let call = call(from.clone().with_input(sender));
        let task = tokio::spawn(async move {
            let result = call.await;
            // A call ended by its timeout leaves nothing waiting; one answered
            // through another channel waits for its retry until it expires.
            ended.store(true, Ordering::SeqCst);
            if let Some(mcp) = approver.mcp() {
                mcp.sweep(now_ms());
            }
            result
        });
        let waiting = Waiting {
            task,
            input,
            done,
            expires_at_ms: 0,
        };
        self.drive(mcp, waiting).await
    }

    /// The retry of a call that returned `input_required`.
    async fn retry(
        self: &Arc<Self>,
        mcp: &McpChannel,
        retry: &Retry,
    ) -> Result<CallToolResponse, ErrorData> {
        let Some(state) = self.verified(&retry.state) else {
            return Ok(refusal("the requestState does not verify, or has expired").into());
        };
        let id = state.approval_id;
        let waiting = lock(&mcp.waiting).remove(&id);
        let Some(waiting) = waiting else {
            // No call waits here for this answer: the request was decided.
            return Ok(match self.engine().row(&id).await {
                Ok(Some(row)) if row.state != ApprovalState::Pending => decided(&row).into(),
                _ => refusal("no call waits for this answer").into(),
            });
        };
        if let Err(refused) = self.take(&id, retry.responses.get(KEY)).await {
            lock(&mcp.waiting).insert(id, waiting);
            return Ok(refused.into());
        }
        self.drive(mcp, waiting).await
    }

    /// The call's result, or `input_required` as soon as it asks.
    async fn drive(
        self: &Arc<Self>,
        mcp: &McpChannel,
        mut waiting: Waiting,
    ) -> Result<CallToolResponse, ErrorData> {
        tokio::select! {
            joined = &mut waiting.task => match joined {
                Ok(result) => result.map(Into::into),
                Err(error) => {
                    tracing::warn!(panicked = error.is_panic(), "a waiting call's task ended");
                    Ok(error_result(&ModelError::new(
                        ErrorCode::InternalError,
                        "The call failed inside callgate.",
                        "This is not caused by the call.",
                        "Tell the user; callgate's log has the details.",
                    ))
                    .into())
                }
            },
            Some(asked) = waiting.input.recv() => {
                let state = asked
                    .request_state
                    .as_deref()
                    .and_then(|state| self.verified(state));
                if let Some(state) = state {
                    waiting.expires_at_ms = state.expires_at_ms;
                    lock(&mcp.waiting).insert(state.approval_id, waiting);
                    // Calls past their request's expiry go as one is added,
                    // so the map holds only calls a retry can still use.
                    mcp.sweep(now_ms());
                }
                Ok(CallToolResponse::InputRequired(asked))
            }
        }
    }

    /// The `input_required` result that asks about `row` (2026-07-28).
    pub(crate) fn input_required(&self, row: &ApprovalRow) -> Option<InputRequiredResult> {
        let request: InputRequest = serde_json::from_value(json!({
            "method": "elicitation/create",
            "params": elicitation(row),
        }))
        .ok()?;
        let requests = [(KEY.to_owned(), request)].into_iter().collect();
        Some(InputRequiredResult::new(
            Some(requests),
            Some(self.state(row)),
        ))
    }

    /// Asks a 2025-era client about `row`, and takes its answer.
    pub(crate) async fn elicit(
        self: Arc<Self>,
        peer: rmcp::Peer<rmcp::RoleServer>,
        row: ApprovalRow,
    ) {
        let Ok(params) = serde_json::from_value(elicitation(&row)) else {
            return;
        };
        match peer.create_elicitation(params).await {
            Ok(result) => {
                let response = serde_json::to_value(&result).unwrap_or(Value::Null);
                if let Err(refused) = self.take(&row.approval_id, Some(&response)).await {
                    tracing::warn!(approval_id = %row.approval_id, refused = ?refused.structured_content, "a client's answer was refused");
                }
            }
            Err(error) => {
                tracing::warn!(approval_id = %row.approval_id, error = %error, "a client was not asked");
            }
        }
    }

    /// Takes `response`, the client's answer to the `approval` input
    /// request, for request `id`: the answer is stored, or a `cancel`
    /// leaves the request pending. `Err` is the refusal to return.
    async fn take(&self, id: &str, response: Option<&Value>) -> Result<(), CallToolResult> {
        let response =
            response.ok_or_else(|| refusal("the retry carries no answer to `approval`"))?;
        if response.to_string().len() > MAX_ANSWER_BYTES {
            return Err(refusal("the answer is over 64 KiB"));
        }
        let object = response
            .as_object()
            .ok_or_else(|| refusal("the answer is not an object"))?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "action" | "content" | "_meta"))
        {
            return Err(refusal("the answer has a key elicitation does not have"));
        }
        let engine = self.engine();
        let row = match engine.row(id).await {
            Ok(Some(row)) => row,
            _ => return Err(refusal("there is no approval with that id")),
        };
        let answer = match object.get("action").and_then(Value::as_str) {
            Some("accept") => {
                let content = object
                    .get("content")
                    .and_then(Value::as_object)
                    .ok_or_else(|| refusal("an accepted answer has no content"))?;
                let form = form(&row, content).map_err(|message| refusal(&message))?;
                form.check(&row, CONVERSATION_TTL)
                    .map_err(|refused| refusal(refused.message()))?;
                match form.verdict {
                    Verdict::Approve(_) => Answer::Approve,
                    Verdict::Deny => Answer::Deny,
                }
            }
            Some("decline") => Answer::Deny,
            // Left to the other channels, until the timeout (ruling 2).
            Some("cancel") => return Ok(()),
            _ => {
                return Err(refusal(
                    "the answer's `action` is not accept, decline or cancel",
                ));
            }
        };
        match engine.answer(id, answer, APPROVER, CHANNEL, now_ms()).await {
            Ok(()) => {
                self.answered(id);
                Ok(())
            }
            // Another channel decided first: the call goes on with that.
            Err(AnswerError::Decided(_) | AnswerError::Expired) => Ok(()),
            Err(AnswerError::Unknown) => Err(refusal("there is no approval with that id")),
            Err(AnswerError::Invalid(_)) => Err(refusal(
                "the request was changed in the store, so it takes no answer",
            )),
            Err(AnswerError::Store(error)) => {
                tracing::warn!(error = %error, "an answer could not be stored");
                Err(refusal("callgate could not store the answer"))
            }
        }
    }

    /// `row`'s `requestState`: its claims, base64url, a dot, and their token
    /// under the approval key ring.
    fn state(&self, row: &ApprovalRow) -> String {
        let claims = claims(&row.approval_id, row.expires_at_ms);
        let token = self.engine().sign_for(PURPOSE, &claims);
        format!("{}.{token}", URL_SAFE_NO_PAD.encode(claims))
    }

    /// The claims of `state`, if it is one [`state`](Self::state) made and
    /// it has not expired.
    fn verified(&self, state: &str) -> Option<State> {
        let (claims, token) = state.split_once('.')?;
        let claims = String::from_utf8(URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
        let parsed: Value = serde_json::from_str(&claims).ok()?;
        let approval_id = parsed["approval_id"].as_str()?.to_owned();
        let expires_at_ms = parsed["expires_at_ms"].as_u64()?;
        // Only what this code writes: the same claims, in the same form.
        if claims != self::claims(&approval_id, expires_at_ms) {
            return None;
        }
        let now = now_ms();
        self.engine().check_for(PURPOSE, token, &claims, now).ok()?;
        (expires_at_ms > now).then_some(State {
            approval_id,
            expires_at_ms,
        })
    }
}

fn claims(approval_id: &str, expires_at_ms: u64) -> String {
    json!({"approval_id": approval_id, "expires_at_ms": expires_at_ms}).to_string()
}

/// The `elicitation/create` params that ask about `row`: APP-003's text,
/// and the flat answer form.
fn elicitation(row: &ApprovalRow) -> Value {
    json!({"message": row.text, "requestedSchema": requested_schema(row)})
}

/// The answer form, flat, as MCP allows an elicitation schema (ruling 2
/// on #217, the tester's proposal of 2026-11-10): `answer`, required, one
/// of `approve`, `deny` and `grant`; for a grant, `scope` (`run` or
/// `conversation`) and `expires`; and a boolean per offered constraint,
/// true by default, to keep it. `grants`, several in one answer, is the
/// terminal's and the callback's.
pub(crate) fn requested_schema(row: &ApprovalRow) -> Value {
    let mut properties = Map::new();
    properties.insert(
        "answer".into(),
        json!({"type": "string", "title": "Answer", "enum": ["approve", "deny", "grant"]}),
    );
    properties.insert(
        "scope".into(),
        json!({"type": "string", "title": "For a grant: how long it lasts",
               "enum": ["run", "conversation"]}),
    );
    properties.insert(
        "expires".into(),
        json!({"type": "string", "title": "For a grant: when it ends, such as 1h"}),
    );
    for (key, value) in form_offer(row) {
        properties.insert(
            format!("keep.{key}"),
            json!({"type": "boolean", "default": true,
                   "title": format!("For a grant: keep {key} = {}",
                                     callgate_gate::approvals::shown_arguments(&value))}),
        );
    }
    json!({"type": "object", "properties": properties, "required": ["answer"]})
}

/// The constraints the flat form offers: those of the first item whose key
/// is a plain word.
fn form_offer(row: &ApprovalRow) -> Vec<(String, Value)> {
    let Some(item) = row.items.first() else {
        return Vec::new();
    };
    offer(&item.detail["arguments"])
        .into_iter()
        .filter(|(key, _)| {
            !key.is_empty()
                && key.chars().count() <= MAX_FORM_KEY_CHARS
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
        .collect()
}

/// `content`, the flat form's answer, as the answer it is: only the form's
/// keys, each of its type. A grant keeps every constraint offered, and drops
/// only one the form shows and the person unticked: a constraint the form
/// cannot show stays in, so no grant made through it is broader than what
/// was offered and shown (finding 2 of the review of #273).
fn form(row: &ApprovalRow, content: &Map<String, Value>) -> Result<AnswerForm, String> {
    let offered = form_offer(row);
    let mut constraints = row
        .items
        .first()
        .map(|item| offer(&item.detail["arguments"]))
        .unwrap_or_default();
    for (key, value) in content {
        match key.as_str() {
            "answer" | "scope" | "expires" if value.is_string() => {}
            name => match name.strip_prefix("keep.") {
                Some(kept) if offered.iter().any(|(key, _)| key == kept) => {
                    let Value::Bool(keep) = value else {
                        return Err("a `keep.` key is not a boolean".to_owned());
                    };
                    if !keep {
                        constraints.remove(kept);
                    }
                }
                _ => return Err("the answer has a key the form does not have".to_owned()),
            },
        }
    }
    let answer = content.get("answer").and_then(Value::as_str);
    let mut value = match answer {
        Some("approve") => json!({"id": row.approval_id, "answer": "approve"}),
        Some("deny") => json!({"id": row.approval_id, "answer": "deny"}),
        Some("grant") => json!({"id": row.approval_id, "answer": "grant", "item": 1,
                                "scope": content.get("scope").cloned().unwrap_or(json!("run")),
                                "constraints": constraints}),
        _ => return Err("`answer` is not one of approve, deny and grant".to_owned()),
    };
    if answer == Some("grant") {
        if let Some(expires) = content.get("expires") {
            value["expires"] = expires.clone();
        }
    } else if content.contains_key("scope") || content.contains_key("expires") {
        return Err("`scope` and `expires` are for a grant".to_owned());
    }
    AnswerForm::from_value(&value).map_err(|refused| refused.message().to_owned())
}

/// `invalid_answer`, as a tool result with `isError` (ruling 3).
fn refusal(message: &str) -> CallToolResult {
    let mut chars = message.chars();
    let reason: String = chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default();
    error_result(&ModelError::new(
        ErrorCode::InvalidAnswer,
        "The approval answer was refused.",
        format!("{reason}; the request stays pending."),
        "Answer again with the same requestState, or answer through another channel.",
    ))
}

/// `approval_decided`, naming how and through which channel.
fn decided(row: &ApprovalRow) -> CallToolResult {
    let how = match (row.state, row.channel.as_deref()) {
        (ApprovalState::Expired, _) => "It expired.".to_owned(),
        (state, Some(channel)) => {
            format!("It was {} through the {channel} channel.", state.as_str())
        }
        (state, None) => format!("It is {}.", state.as_str()),
    };
    error_result(&ModelError::new(
        ErrorCode::ApprovalDecided,
        "The approval request was decided already, so this answer was not taken.",
        how,
        "Do not answer it again; the call went on with its decision.",
    ))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use callgate_journal::ApprovalItem;

    use super::*;
    use crate::approvals::answer::Grant;

    fn row() -> ApprovalRow {
        ApprovalRow {
            approval_id: "apr_1".into(),
            run_id: "run_1".into(),
            user: "local".into(),
            kind: "call".into(),
            text: "Approval needed".into(),
            created_ms: 0,
            expires_at_ms: u64::MAX,
            items: vec![ApprovalItem {
                item: 1,
                tool: "svc.refund".into(),
                args: String::new(),
                seal: String::new(),
                detail: json!({"verdict": "ask", "arguments": {
                    "order": "o-1", "n": 2, "odd key": "x", "token": "[REDACTED:t]"}}),
            }],
            state: ApprovalState::Pending,
            tokens: Default::default(),
            approver: None,
            channel: None,
            decided_ms: None,
        }
    }

    fn content(value: Value) -> Map<String, Value> {
        value.as_object().cloned().expect("an object")
    }

    /// Ruling 2 on #217: the form is flat, primitive properties only, with
    /// `answer` required, and a `keep.` boolean for each offered constraint
    /// whose key is a plain word.
    #[test]
    fn app_005_the_flat_form_offers_plain_constraints() {
        let schema = requested_schema(&row());
        assert_eq!(schema["required"], json!(["answer"]));
        let properties = schema["properties"].as_object().expect("properties");
        let mut names: Vec<&str> = properties.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["answer", "expires", "keep.n", "keep.order", "scope"]
        );
        for property in properties.values() {
            assert!(
                ["string", "boolean"].contains(&property["type"].as_str().unwrap_or_default()),
                "{property}"
            );
        }
    }

    #[test]
    fn app_005_the_flat_answer_maps_onto_the_answer_form() {
        let row = row();
        let approve = form(&row, &content(json!({"answer": "approve"}))).expect("approve");
        assert_eq!(approve.verdict, Verdict::Approve(Vec::new()));
        let deny = form(&row, &content(json!({"answer": "deny"}))).expect("deny");
        assert_eq!(deny.verdict, Verdict::Deny);
        let grant = form(
            &row,
            &content(
                json!({"answer": "grant", "scope": "conversation", "expires": "1h",
                            "keep.n": false}),
            ),
        )
        .expect("grant");
        let Verdict::Approve(grants) = &grant.verdict else {
            panic!("{grant:?}")
        };
        let Grant {
            item, constraints, ..
        } = &grants[0];
        assert_eq!(*item, 1);
        // `n` is unticked; `odd key` has no box, so it stays.
        assert_eq!(
            Value::Object(constraints.clone()),
            json!({"order": "o-1", "odd key": "x"})
        );
        grant.check(&row, CONVERSATION_TTL).expect("offered");
        for refused in [
            json!({}),
            json!({"answer": "maybe"}),
            json!({"answer": "approve", "note": "x"}),
            json!({"answer": "approve", "scope": "run"}),
            json!({"answer": "grant", "keep.order": "no"}),
            json!({"answer": "grant", "keep.token": true}),
            json!({"answer": 1}),
        ] {
            assert!(form(&row, &content(refused.clone())).is_err(), "{refused}");
        }
    }

    fn approver() -> Arc<Approver> {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{Journal, JournalConfig, MemoryStore};

        let keys =
            callgate_gate::approvals::KeyRing::parse(&STANDARD.encode([7u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            Arc::new(MemoryStore::new()),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        Arc::new(Approver::new(Arc::new(engine), journal).asking_clients())
    }

    /// A call that asks about `row` through `input_required`, and ends when
    /// the returned sender is used.
    async fn asking(
        approver: &Arc<Approver>,
        row: &ApprovalRow,
    ) -> tokio::sync::oneshot::Sender<()> {
        let asked = approver.input_required(row).expect("an input request");
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send(asked).await.expect("asked");
                let _ = released.await;
                Ok(CallToolResult::success(Vec::new()))
            })
            .await
            .expect("a response");
        assert!(matches!(response, CallToolResponse::InputRequired(_)));
        release
    }

    /// Waits up to 5 s for `what`, the margin #267 gives every wait of this
    /// kind on the loaded CI runner.
    async fn until(what: impl Fn() -> bool) {
        for _ in 0..500 {
            if what() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Finding 1 and R1 of the reviews of #273: a call that returned
    /// `input_required` keeps its result for the client's retry until its
    /// request expires, even once it has ended; after that, nothing of it
    /// waits. It goes when a call is added past its expiry, or when it ends
    /// past its expiry (its timeout).
    #[tokio::test]
    async fn app_005_a_call_no_client_retries_leaves_nothing_waiting() {
        // The request's lifetime: step 1 needs the call added and its end
        // swept within it, so 5 s, as #267 widened every such margin.
        const TTL_MS: u64 = 5_000;
        let approver = approver();
        let mcp = approver.mcp().expect("the MCP channel");

        let first = ApprovalRow {
            expires_at_ms: now_ms() + TTL_MS,
            ..row()
        };
        let release = asking(&approver, &first).await;
        assert_eq!(mcp.len(), 1, "the call waits for its retry");
        release.send(()).expect("released");
        until(|| mcp.ended() == 1).await;
        assert_eq!(mcp.ended(), 1, "the call did not end");
        assert_eq!(
            mcp.len(),
            1,
            "an ended call lost its result before its request expired"
        );

        // Past the first request's expiry, adding a call sweeps it.
        tokio::time::sleep(std::time::Duration::from_millis(TTL_MS + 100)).await;
        let second = ApprovalRow {
            approval_id: "apr_2".into(),
            expires_at_ms: now_ms() + TTL_MS,
            ..row()
        };
        let release = asking(&approver, &second).await;
        assert_eq!(
            mcp.len(),
            1,
            "a call past its request's expiry is still waiting"
        );
        assert_eq!(mcp.ended(), 0);

        // A call that ends past its request's expiry sweeps itself.
        tokio::time::sleep(std::time::Duration::from_millis(TTL_MS + 100)).await;
        release.send(()).expect("released");
        until(|| mcp.len() == 0).await;
        assert_eq!(
            mcp.len(),
            0,
            "a call that ended past its expiry is still waiting"
        );
    }

    /// A grant is never broader than the person could see. The flat form
    /// shows a `keep.` box only for a constraint whose key is a plain word,
    /// so a constraint it cannot show (`odd key`) is one the person cannot
    /// drop: a grant through the form keeps it, or the form takes no grant.
    #[test]
    fn app_005_a_flat_grant_keeps_what_the_form_cannot_show() {
        let row = row();
        for answer in [
            json!({"answer": "grant"}),
            json!({"answer": "grant", "keep.order": true, "keep.n": true}),
            json!({"answer": "grant", "keep.n": false}),
        ] {
            let Ok(grant) = form(&row, &content(answer.clone())) else {
                continue;
            };
            let Verdict::Approve(grants) = &grant.verdict else {
                panic!("{answer}: {grant:?}")
            };
            for granted in grants {
                assert_eq!(
                    granted.constraints.get("odd key"),
                    Some(&json!("x")),
                    "{answer}: a constraint the form does not show was dropped: {:?}",
                    granted.constraints
                );
            }
        }
    }
}
