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
//! - **A `requestState`** that does not verify is `invalid_answer`, a tool
//!   result with `isError`, and the request stays pending. One that
//!   verifies gets its call's result while the call is kept: a call that
//!   has ended is kept until the later of its request's expiry and
//!   [`KEEP_ENDED`] after it ended. A retry past the request's expiry takes
//!   no answer (ruling (a) of the architect's review of #273). Once a retry
//!   has had the result, or when no call is kept here, a decided or expired
//!   request is `approval_decided`, saying how it was decided. Nothing goes
//!   downstream again either way.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use callgate_journal::{ApprovalRow, ApprovalState};
use callgate_mcp::{CallContext, ClientAsk, Retry, error_result};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::ErrorData;
use rmcp::model::{CallToolResponse, CallToolResult, InputRequest, InputRequiredResult};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use super::answer::{AnswerForm, CONVERSATION_TTL, MAX_ANSWER_BYTES, Verdict, offer};
use super::ask::Approver;
use super::{Answer, AnswerError, decided_how};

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

/// How long a call that has ended is kept for its client's retry, at
/// least: a request that expired while the call ran still gives the client
/// its result (ruling (a) of the architect's review of #273).
const KEEP_ENDED: u64 = 60_000;

/// A call waiting for a 2026-07-28 client's answer: its task, and where
/// it hands its next input request.
pub(crate) struct Waiting {
    task: JoinHandle<Result<CallToolResult, ErrorData>>,
    input: watch::Receiver<Option<InputRequiredResult>>,
    /// When the call ended, in milliseconds since 1970; 0 while it runs.
    ended_ms: Arc<AtomicU64>,
    /// When the request it asked expires, and its `requestState` with it.
    expires_at_ms: u64,
}

impl Waiting {
    /// Whether a retry can still use this call at `now_ms`: it runs, or it
    /// ended and is kept, for `keep_ended` after it ended at least
    /// (ruling (a)).
    fn kept(&self, now_ms: u64, keep_ended: u64) -> bool {
        match self.ended_ms.load(Ordering::SeqCst) {
            0 => true,
            ended => now_ms < self.expires_at_ms.max(ended.saturating_add(keep_ended)),
        }
    }
}

/// The calls waiting for their client's answer, by request.
pub(crate) struct McpChannel {
    waiting: Mutex<HashMap<String, Waiting>>,
    /// How long a call that has ended is kept at least: [`KEEP_ENDED`].
    keep_ended: u64,
}

impl Default for McpChannel {
    fn default() -> Self {
        Self {
            waiting: Mutex::default(),
            keep_ended: KEEP_ENDED,
        }
    }
}

impl std::fmt::Debug for McpChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpChannel").finish_non_exhaustive()
    }
}

impl McpChannel {
    /// Drops every call that has ended and is no longer kept at `now_ms`
    /// (R1 and ruling (a) of the reviews of #273): a call that has ended
    /// keeps its result for the client's retry until the later of its
    /// request's expiry and [`KEEP_ENDED`] after it ended.
    pub(crate) fn sweep(&self, now_ms: u64) {
        lock(&self.waiting).retain(|_, waiting| waiting.kept(now_ms, self.keep_ended));
    }

    /// The channel, keeping a call that has ended for `keep_ended` at least.
    #[cfg(test)]
    pub(crate) fn keeping(keep_ended: u64) -> Self {
        Self {
            keep_ended,
            ..Self::default()
        }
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
            .filter(|waiting| waiting.ended_ms.load(Ordering::SeqCst) != 0)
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
        let (sender, input) = watch::channel(None);
        let ended_ms = Arc::new(AtomicU64::new(0));
        let ended = ended_ms.clone();
        let approver = self.clone();
        let call = call(from.clone().with_input(sender));
        let task = tokio::spawn(async move {
            let result = call.await;
            // Kept for its retry a while yet; calls no longer kept go.
            let now = approver.engine().now_ms();
            ended.store(now.max(1), Ordering::SeqCst);
            if let Some(mcp) = approver.mcp() {
                mcp.sweep(now);
            }
            result
        });
        let waiting = Waiting {
            task,
            input,
            ended_ms,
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
            return Ok(refusal("the requestState does not verify").into());
        };
        let id = state.approval_id;
        let now = self.engine().now_ms();
        let waiting = lock(&mcp.waiting).remove(&id);
        if state.expires_at_ms <= now {
            // Too late to answer: the call's result while it is kept, and
            // how its request ended otherwise (ruling (a)).
            return match waiting {
                Some(waiting) => self.drive(mcp, waiting).await,
                None => Ok(self.ended(&id, now).await.into()),
            };
        }
        let Some(waiting) = waiting else {
            // No call of this process waits: the answer is stored all the
            // same, and the process whose call waits takes it from there
            // (finding 4).
            return Ok(match self.take(&id, retry.responses.get(KEY)).await {
                Ok(Took::Stored) => stored_elsewhere().into(),
                Ok(Took::Left) => left_elsewhere().into(),
                Ok(Took::Decided) => self.ended(&id, now).await.into(),
                Err(refused) => refused.into(),
            });
        };
        if let Err(refused) = self.take(&id, retry.responses.get(KEY)).await {
            lock(&mcp.waiting).insert(id, waiting);
            return Ok(refused.into());
        }
        self.drive(mcp, waiting).await
    }

    /// How request `id` ended, for a retry no call is kept for at `now_ms`:
    /// `approval_decided`, or `unknown_approval` when there is no such
    /// request.
    async fn ended(&self, id: &str, now_ms: u64) -> CallToolResult {
        match self.engine().row(id).await {
            Ok(Some(row)) if row.state != ApprovalState::Pending || row.expires_at_ms <= now_ms => {
                decided(&row, now_ms)
            }
            Ok(Some(_)) => refusal("no call waits for this answer"),
            Ok(None) => unknown(),
            Err(error) => {
                tracing::warn!(error = %error, "an approval request cannot be read");
                refusal("callgate cannot read the request")
            }
        }
    }

    /// The call's result, or `input_required` as soon as it asks about a
    /// request that is still pending. An input request whose request was
    /// decided or expired meanwhile is skipped, so the client is never asked
    /// about a decided request (finding 1).
    async fn drive(
        self: &Arc<Self>,
        mcp: &McpChannel,
        mut waiting: Waiting,
    ) -> Result<CallToolResponse, ErrorData> {
        let mut asking = true;
        loop {
            tokio::select! {
                biased;
                joined = &mut waiting.task => return match joined {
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
                changed = waiting.input.changed(), if asking => {
                    if changed.is_err() {
                        // The call can ask no more; its result comes.
                        asking = false;
                        continue;
                    }
                    let Some(asked) = waiting.input.borrow_and_update().clone() else {
                        continue;
                    };
                    let Some(state) = asked
                        .request_state
                        .as_deref()
                        .and_then(|state| self.verified(state))
                    else {
                        continue;
                    };
                    let now = self.engine().now_ms();
                    let pending = matches!(
                        self.engine().row(&state.approval_id).await,
                        Ok(Some(row)) if row.state == ApprovalState::Pending && row.expires_at_ms > now
                    );
                    if !pending {
                        continue;
                    }
                    waiting.expires_at_ms = state.expires_at_ms;
                    lock(&mcp.waiting).insert(state.approval_id, waiting);
                    // Calls no longer kept go as one is added.
                    mcp.sweep(now);
                    return Ok(CallToolResponse::InputRequired(asked));
                }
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
    /// Asks a 2025-era client about `row`, and takes its answer. When
    /// `decided` is notified first (another channel answered, or the
    /// request expired), the client is sent `notifications/cancelled` for
    /// the elicitation, so it closes its dialog (finding 12 of the
    /// architect's review of #273).
    pub(crate) async fn elicit(
        self: Arc<Self>,
        peer: rmcp::Peer<rmcp::RoleServer>,
        row: ApprovalRow,
        decided: Arc<tokio::sync::Notify>,
    ) {
        let Ok(params) = serde_json::from_value(elicitation(&row)) else {
            return;
        };
        let request = rmcp::model::ServerRequest::ElicitRequest(rmcp::model::Request::new(params));
        let mut handle = match peer
            .send_cancellable_request(request, rmcp::service::PeerRequestOptions::no_options())
            .await
        {
            Ok(handle) => handle,
            Err(error) => {
                tracing::warn!(approval_id = %row.approval_id, error = %error, "a client was not asked");
                return;
            }
        };
        tokio::select! {
            biased;
            () = decided.notified() => {
                let reason = Some("the approval request was decided".to_owned());
                if let Err(error) = handle.cancel(reason).await {
                    tracing::warn!(approval_id = %row.approval_id, error = %error, "a client's dialog was not cancelled");
                }
            }
            answered = &mut handle.rx => match answered {
                Ok(Ok(rmcp::model::ClientResult::ElicitResult(result))) => {
                    let response = serde_json::to_value(&result).unwrap_or(Value::Null);
                    if let Err(refused) = self.take(&row.approval_id, Some(&response)).await {
                        tracing::warn!(approval_id = %row.approval_id, refused = ?refused.structured_content, "a client's answer was refused");
                    }
                }
                Ok(Ok(_)) => {
                    tracing::warn!(approval_id = %row.approval_id, "a client answered an elicitation with another result");
                }
                Ok(Err(error)) => {
                    tracing::warn!(approval_id = %row.approval_id, error = %error, "a client was not asked");
                }
                Err(_) => {
                    tracing::warn!(approval_id = %row.approval_id, "a client went away before it answered");
                }
            },
        }
    }

    /// Takes `response`, the client's answer to the `approval` input
    /// request, for request `id`: what became of it, or the refusal to
    /// return.
    async fn take(&self, id: &str, response: Option<&Value>) -> Result<Took, CallToolResult> {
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
            Ok(None) => return Err(unknown()),
            Err(error) => {
                tracing::warn!(error = %error, "an approval request cannot be read");
                return Err(refusal("callgate cannot read the request"));
            }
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
            Some("cancel") => return Ok(Took::Left),
            _ => {
                return Err(refusal(
                    "the answer's `action` is not accept, decline or cancel",
                ));
            }
        };
        match engine
            .answer(id, answer, APPROVER, CHANNEL, engine.now_ms())
            .await
        {
            Ok(()) => {
                self.answered(id);
                Ok(Took::Stored)
            }
            // Another channel decided first: the call goes on with that.
            Err(AnswerError::Decided(_) | AnswerError::Expired) => Ok(Took::Decided),
            Err(AnswerError::Unknown) => Err(unknown()),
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

    /// The claims of `state`, if it is one [`state`](Self::state) made,
    /// expired or not: the caller decides what an expired one gets
    /// (ruling (a)).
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
        self.engine()
            .check_for(PURPOSE, token, &claims, self.engine().now_ms())
            .ok()?;
        Some(State {
            approval_id,
            expires_at_ms,
        })
    }
}

/// What became of a client's answer.
enum Took {
    /// It decided the request.
    Stored,
    /// A `cancel`: the request stays pending, for the other channels.
    Left,
    /// Another channel, or the timeout, decided the request first.
    Decided,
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
    offer(&item.detail)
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
        .map(|item| offer(&item.detail))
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

/// `unknown_approval`: the answer names no request in the store (ruling of
/// 2026-11-11 on #217).
fn unknown() -> CallToolResult {
    error_result(&ModelError::new(
        ErrorCode::UnknownApproval,
        "There is no approval request with that id, so this answer was not taken.",
        "The request may be from another callgate store.",
        "Answer the request through the channel that showed it.",
    ))
}

/// `approval_decided`, saying how `row` was decided at `now_ms`.
fn decided(row: &ApprovalRow, now_ms: u64) -> CallToolResult {
    let how = decided_how(row, now_ms);
    let mut chars = how.chars();
    let how: String = chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default();
    error_result(&ModelError::new(
        ErrorCode::ApprovalDecided,
        "The approval request was decided already, so this answer was not taken.",
        format!("{how}."),
        "Do not answer it again; the call went on with its decision.",
    ))
}

/// A retry whose answer was stored, with no call of this process waiting
/// for it (finding 4): the process whose call waits takes it from the store.
fn stored_elsewhere() -> CallToolResult {
    CallToolResult::success(vec![rmcp::model::ContentBlock::text(
        "The approval answer was stored. The call that asked waits in another callgate \
         process, and goes on there with it; its result does not come back through this retry.",
    )])
}

/// A `cancel` retry with no call of this process waiting: nothing changed.
fn left_elsewhere() -> CallToolResult {
    CallToolResult::success(vec![rmcp::model::ContentBlock::text(
        "The approval request stays pending for the other channels until its timeout. The \
         call that asked waits in another callgate process.",
    )])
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
                detail: json!({"verdict": "ask", "redacted": ["token"], "arguments": {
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

    /// An approver asking clients, whose ended calls are kept for
    /// `keep_ended` at least, and its store of requests.
    fn approver(keep_ended: u64) -> (Arc<Approver>, Arc<callgate_journal::MemoryStore>) {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{Journal, JournalConfig, MemoryStore};

        let keys =
            callgate_gate::approvals::KeyRing::parse(&STANDARD.encode([7u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let store = Arc::new(MemoryStore::new());
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver =
            Approver::new(Arc::new(engine), journal).asking(McpChannel::keeping(keep_ended));
        (Arc::new(approver), store)
    }

    /// A call that asks about `row`, stored pending, through
    /// `input_required`, and ends when the returned sender is used.
    async fn asking(
        approver: &Arc<Approver>,
        store: &callgate_journal::MemoryStore,
        row: &ApprovalRow,
    ) -> tokio::sync::oneshot::Sender<()> {
        use callgate_journal::ApprovalStore as _;

        store.insert_approval(row).await.expect("stored");
        let asked = approver.input_required(row).expect("an input request");
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked));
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

    /// Finding 1 and R1 of the reviews of #273, and ruling (a): a call that
    /// returned `input_required` keeps its result for the client's retry
    /// until the later of its request's expiry and a while after it ended
    /// (a minute; a second here); after that, nothing of it waits. It goes
    /// when a call is added then.
    #[tokio::test]
    async fn app_005_a_call_no_client_retries_leaves_nothing_waiting() {
        // The request's lifetime: step 1 needs the call added and its end
        // seen within it, so 5 s, as #267 widened every such margin.
        const TTL_MS: u64 = 5_000;
        const KEEP_MS: u64 = 1_000;
        let (approver, store) = approver(KEEP_MS);
        let mcp = approver.mcp().expect("the MCP channel");
        let sleep = |ms: u64| tokio::time::sleep(std::time::Duration::from_millis(ms));
        let row_of = |id: &str| ApprovalRow {
            approval_id: id.into(),
            expires_at_ms: crate::clock::now_ms(&crate::clock::SystemClock) + TTL_MS,
            ..row()
        };

        // 1. Ended before its request expired: kept.
        let release = asking(&approver, &store, &row_of("apr_1")).await;
        assert_eq!(mcp.len(), 1, "the call waits for its retry");
        release.send(()).expect("released");
        until(|| mcp.ended() == 1).await;
        assert_eq!(mcp.ended(), 1, "the call did not end");
        assert_eq!(
            mcp.len(),
            1,
            "an ended call lost its result before its request expired"
        );

        // 2. Past its request's expiry and the keep, adding a call sweeps it.
        sleep(TTL_MS + 100).await;
        let release = asking(&approver, &store, &row_of("apr_2")).await;
        assert_eq!(mcp.len(), 1, "a call no longer kept is still waiting");
        assert_eq!(mcp.ended(), 0);

        // 3. Ended past its request's expiry (its timeout): kept a while,
        // for a late retry to learn how it ended.
        sleep(TTL_MS + 100).await;
        release.send(()).expect("released");
        until(|| mcp.ended() == 1).await;
        assert_eq!(
            mcp.len(),
            1,
            "a call that ended past its expiry was not kept for a late retry"
        );

        // 4. Past the keep, adding a call sweeps it.
        sleep(KEEP_MS + 100).await;
        let _release = asking(&approver, &store, &row_of("apr_3")).await;
        assert_eq!(mcp.len(), 1, "a call past its keep is still waiting");
        assert_eq!(mcp.ended(), 0);
    }

    /// The answer code ruling of 2026-11-11 on #217: a retry whose
    /// `requestState` verifies for a request the store does not hold, before
    /// or past its expiry, is `unknown_approval`, never `invalid_answer`.
    #[tokio::test]
    async fn app_005_a_retry_for_no_stored_request_is_unknown_approval() {
        let (approver, _store) = approver(KEEP_ENDED);
        for expires_at_ms in [
            crate::clock::now_ms(&crate::clock::SystemClock) + 60_000,
            crate::clock::now_ms(&crate::clock::SystemClock).saturating_sub(1),
        ] {
            let gone = ApprovalRow {
                expires_at_ms,
                ..row()
            };
            let state = approver.state(&gone);
            let retry = Retry {
                state,
                responses: [(
                    KEY.to_owned(),
                    json!({"action": "accept", "content": {"answer": "approve"}}),
                )]
                .into_iter()
                .collect(),
            };
            let from = CallContext::new()
                .with_ask(ClientAsk::InputRequired)
                .with_retry(retry);
            let response = approver
                .respond(&from, |_| async { panic!("no call is made") })
                .await
                .expect("a response");
            let CallToolResponse::Complete(result) = response else {
                panic!("not a result: {response:?}")
            };
            assert_eq!(
                result
                    .structured_content
                    .as_ref()
                    .map(|s| s["code"].clone()),
                Some(json!("unknown_approval")),
                "{result:?}"
            );
        }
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
