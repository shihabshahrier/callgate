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
//! - **A stored run's `requestState`** (APP-006, Q3 on #280) also names
//!   the run and its user, and is signed under the resume key ring,
//!   `callgate.resume-key`, for its own purpose. A retry with it, when the
//!   call no longer runs in this process (it was suspended after the short
//!   wait, or callgate restarted), decides the request with its answer and
//!   resumes the run by replay, on any `serve` of the store. The run is
//!   claimed once (`take_suspended`), so a second retry with the same state
//!   replays nothing: it is `approval_decided`. A retry can also find the
//!   call still kept, as it gives up its short wait (#431): the call's wait
//!   is registered before its request goes out, so an answer taken before
//!   the wait gives up is the wait's, and the call goes on with it. A call
//!   that gave up says so ([`StoredWaits`]): it stored its run waiting on
//!   the request. The retry then goes on as above, once the call has
//!   ended. A call that went on with its run keeps its result for the
//!   retry, whatever the store of stored runs says. A call that is ending
//!   is waited for until `suspending_wait` after it said so, however late
//!   the retry came; past that the retry gets `run_resuming` (#429). A
//!   retry that ends for its client before its answer puts its call back
//!   under the request, for the next retry with the same state.
//! - **A plan's `requestState`** (APP-001, ruling on #288) names the run
//!   whose script waits for its plan, signed for its own purpose. When runs
//!   can be stored, the plan's run is stored while it waits (#397), and its
//!   retry is a stored run's retry, above. With no store of stored runs,
//!   the plan waits live: a retry with it on a `serve` where no call waits
//!   decides the request with its answer, then runs the retried
//!   `execute_code` itself. That analyzes the script again, runs it only if
//!   it is the script and the plan the request was made for, and only if it
//!   claims the plan first (`Approvals::claim_plan`), so the plan's run goes
//!   on once, here or where it waits.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use callgate_gate::approvals::KeyRing;
use callgate_journal::{ApprovalRow, ApprovalState};
use callgate_mcp::{CallContext, ClientAsk, Retry, StoredWaits, error_result};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::ErrorData;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, InputRequest, InputRequiredResult,
};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::task::JoinHandle;

#[cfg(test)]
use super::answer::CONVERSATION_TTL;
use super::answer::{
    AnswerForm, AnswerRefused, CheckRefusal, MAX_ANSWER_BYTES, Scope, Verdict, item_numbers, offer,
    offered_scopes,
};
use super::ask::Approver;
use super::{Answer, AnswerError, Found};

/// Who answers through the client, until team mode (ruling 5 on #217).
const APPROVER: &str = "local";

/// The channel, as the journal names it.
const CHANNEL: &str = "mcp";

/// The input request's key in `inputRequests` and `inputResponses`.
const KEY: &str = "approval";

/// Most `approval_delivery_failed` records the `mcp` channel writes for one
/// request (#350): a stateless client can retry without end. The last says
/// `capped`; later failures are logged only.
const MCP_FAILURES: u32 = 16;

/// Why the `mcp` channel failed a request, as its `approval_delivery_failed`
/// record says (#350): callgate's own words, chosen by the branch taken,
/// never anything the client sent.
const NOT_ASKED: &str = "the client was not asked";
const WENT_AWAY: &str = "the client went away";
const ANSWERED_WITH_ERROR: &str = "the client answered with an error";
const REFUSED_UNREAD: &str = "the answer was refused unread";
const NOT_ELICITATION: &str = "the answer was not an elicitation result";
const ANSWER_REFUSED: &str = "the answer was refused";

/// What a `requestState` is signed for.
const PURPOSE: &str = "mcp_request_state";

/// What a stored run's `requestState` is signed for, under the resume key
/// ring (Q3 on #280).
const RESUME_PURPOSE: &str = "resume";

/// What a plan's `requestState` is signed for, under the approval key ring
/// (APP-001).
const PLAN_PURPOSE: &str = "mcp_plan_state";

/// The longest constraint key the flat form offers: a plain word of at
/// most this many characters (the other channels offer every one).
const MAX_FORM_KEY_CHARS: usize = 64;

/// How long a call that has ended is kept for its client's retry, at
/// least: a request that expired while the call ran still gives the client
/// its result (ruling (a) of the architect's review of #273).
const KEEP_ENDED: u64 = 60_000;

/// How long a call whose run is stored with no live wait may take to end,
/// its worker given back and its row free, before its client is told the
/// run waits all the same (criterion 2 of #405). Past it the client is
/// answered, the row keeps its lease until the teardown ends, and `serve`
/// logs it with a count. The teardown takes milliseconds; this bounds a
/// stuck one, so a client's call is never held without limit.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(10);

/// A call waiting for a 2026-07-28 client's answer: its task, and where
/// it hands its next input request.
pub(crate) struct Waiting {
    task: JoinHandle<Result<CallToolResult, ErrorData>>,
    input: watch::Receiver<Option<InputRequiredResult>>,
    /// When the call ended, in milliseconds since 1970; 0 while it runs.
    /// Its run, stored, is free to resume once it has ended (#405).
    ended_ms: watch::Receiver<u64>,
    /// When the request it asked expires, and its `requestState` with it.
    expires_at_ms: u64,
    /// Where the call says it gave up waiting, its run stored (#431).
    stored: StoredWaits,
}

impl Waiting {
    /// Whether the call still runs.
    fn running(&self) -> bool {
        *self.ended_ms.borrow() == 0
    }

    /// Whether a retry can still use this call at `now_ms`: it runs, or it
    /// ended and is kept, for `keep_ended` after it ended at least
    /// (ruling (a)).
    fn kept(&self, now_ms: u64, keep_ended: u64) -> bool {
        match *self.ended_ms.borrow() {
            0 => true,
            ended => now_ms < self.expires_at_ms.max(ended.saturating_add(keep_ended)),
        }
    }
}

/// The calls waiting for their client's answer, by request. A request has
/// one call, or several when retries with one state overlapped and each
/// ended for its client while it drove a call ([`McpChannel::keep`]).
pub(crate) struct McpChannel {
    waiting: Mutex<HashMap<String, Vec<Waiting>>>,
    /// The run of each request handed to a client, and when the request
    /// expires: whose taint a retry's answer joins, when the request's row
    /// can no longer be read (#588).
    runs: Mutex<HashMap<String, (String, u64)>>,
    /// How long a call that has ended is kept at least: [`KEEP_ENDED`].
    keep_ended: u64,
    /// How many clients were told their run waits before its row was free,
    /// its teardown past [`TEARDOWN_LIMIT`] (criterion 2 of #405).
    told_early: AtomicU64,
}

impl Default for McpChannel {
    fn default() -> Self {
        Self {
            waiting: Mutex::default(),
            runs: Mutex::default(),
            keep_ended: KEEP_ENDED,
            told_early: AtomicU64::new(0),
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
        lock(&self.waiting).retain(|_, calls| {
            calls.retain(|waiting| waiting.kept(now_ms, self.keep_ended));
            !calls.is_empty()
        });
        // Past every call kept for the request: one whose row cannot be read
        // ends at its expiry, and is kept for `keep_ended` after.
        let waiting = lock(&self.waiting);
        lock(&self.runs).retain(|id, (_, expires_at_ms)| {
            waiting.contains_key(id) || now_ms < expires_at_ms.saturating_add(self.keep_ended)
        });
    }

    /// Notes that `row`'s request is handed to a client.
    pub(crate) fn handed(&self, row: &ApprovalRow) {
        let asked = (row.run_id.clone(), row.expires_at_ms);
        lock(&self.runs).insert(row.approval_id.clone(), asked);
    }

    /// The run request `id`, handed to a client by this process, is for.
    fn asked_for(&self, id: &str) -> Option<String> {
        lock(&self.runs).get(id).map(|(run_id, _)| run_id.clone())
    }

    /// Keeps `waiting` for the next retry that answers request `id`, beside
    /// any call kept for it already ([`leading`]).
    fn keep(&self, id: String, waiting: Waiting) {
        let mut kept = lock(&self.waiting);
        let calls = kept.entry(id.clone()).or_default();
        calls.push(waiting);
        leading(&id, calls);
    }

    /// Takes the call kept for request `id`: of several, the one whose
    /// answer is the run's, as far as it is known now ([`leading`]).
    fn take(&self, id: &str) -> Option<Waiting> {
        let mut kept = lock(&self.waiting);
        let calls = kept.get_mut(id)?;
        leading(id, calls);
        let taken = (!calls.is_empty()).then(|| calls.remove(0));
        if calls.is_empty() {
            kept.remove(id);
        }
        taken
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
        lock(&self.waiting).values().map(Vec::len).sum()
    }

    /// How many of them have ended.
    #[cfg(test)]
    fn ended(&self) -> usize {
        lock(&self.waiting)
            .values()
            .flatten()
            .filter(|waiting| *waiting.ended_ms.borrow() != 0)
            .count()
    }
}

/// Of `calls`, kept for one request `id`, leaves those whose answer can be
/// the run's (B of the architect's read of #469 at `e7dcec2a`): the one that
/// has the run, unless it stored it waiting on `id`; while none says so,
/// those that still run, since one of them may yet claim it; and when none
/// runs, the last. A call dropped here found the run in another's hands, or
/// left it to another.
fn leading(id: &str, calls: &mut Vec<Waiting>) {
    let has_run = |call: &Waiting| call.stored.has_run() && !call.stored.on(id);
    if calls.iter().any(has_run) {
        calls.retain(has_run);
    } else if calls.iter().any(Waiting::running) {
        calls.retain(Waiting::running);
    } else if calls.len() > 1 {
        calls.drain(..calls.len() - 1);
    }
}

/// The longest `requestState` callgate reads (TRU-003, #272): what it
/// writes is about 250 characters, and a longer one is refused before
/// anything in it is decoded.
pub const MAX_REQUEST_STATE_CHARS: usize = 2048;

/// What a `requestState` holds, signed (APP-005; Q3 on #280): the request
/// it answers, the request's expiry, and, for a stored run's state or a
/// plan's (APP-001), the run. A client echoes the text back, so it is parsed strictly and within
/// a bound ([`RequestState::verify`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestState {
    /// The request.
    pub approval_id: String,
    /// When the request expires, in milliseconds since 1970.
    pub expires_at_ms: u64,
    /// The run that asked, for a stored run's state, signed under the
    /// resume key ring: a retry resumes it (Q3 on #280). For a plan's, the
    /// run whose script waits for it (APP-001): a plan's state always names
    /// its run.
    pub run_id: Option<String>,
    /// Whether it is a plan's state (APP-001), signed under the approval
    /// key ring.
    pub plan: bool,
}

// Clients echo it back: fuzzed by `request_state`.
impl callgate_proto::UntrustedParser for RequestState {}

impl RequestState {
    /// This state's text for `user`: its claims, base64url, a dot, and their
    /// token under `keys`. A stored run's claims name the run and `user`, for
    /// [`RESUME_PURPOSE`], and `keys` is then the resume key ring (Q3 on
    /// #280). A plan's name its run and `user` too, for [`PLAN_PURPOSE`]
    /// under the approval key ring (APP-001); any other's are for
    /// [`PURPOSE`] under the approval key ring.
    pub fn sign(&self, keys: &KeyRing, user: &str) -> String {
        let (claims, purpose) = match &self.run_id {
            Some(run_id) if self.plan => (
                plan_claims(&self.approval_id, self.expires_at_ms, run_id, user),
                PLAN_PURPOSE,
            ),
            Some(run_id) => (
                resume_claims(&self.approval_id, self.expires_at_ms, run_id, user),
                RESUME_PURPOSE,
            ),
            None => (claims(&self.approval_id, self.expires_at_ms), PURPOSE),
        };
        let token = callgate_gate::approvals::sign_for(keys, purpose, &claims);
        format!("{}.{token}", URL_SAFE_NO_PAD.encode(claims))
    }

    /// The state `text` holds, if [`sign`](Self::sign) made it for `user`,
    /// expired or not: the caller decides what an expired one gets (ruling
    /// (a)). A stored run's state verifies only under `resume_keys`; any
    /// other, a plan's included, only under `keys`; each only in the exact
    /// form `sign` writes.
    /// A text longer than [`MAX_REQUEST_STATE_CHARS`] is refused first.
    pub fn verify(
        text: &str,
        keys: &KeyRing,
        resume_keys: Option<&KeyRing>,
        user: &str,
        now_ms: u64,
    ) -> Option<RequestState> {
        if text.len() > MAX_REQUEST_STATE_CHARS {
            return None;
        }
        let (claims, token) = text.split_once('.')?;
        let claims = String::from_utf8(URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
        let parsed: Value = serde_json::from_str(&claims).ok()?;
        let approval_id = parsed["approval_id"].as_str()?.to_owned();
        let expires_at_ms = parsed["expires_at_ms"].as_u64()?;
        if parsed.get("plan").is_some() {
            let run_id = parsed["run_id"].as_str()?.to_owned();
            let claimed = parsed["user"].as_str()?;
            // Only what `sign` writes, for the caller.
            if claimed != user
                || claims != plan_claims(&approval_id, expires_at_ms, &run_id, claimed)
            {
                return None;
            }
            callgate_gate::approvals::check_for(keys, PLAN_PURPOSE, token, &claims, now_ms).ok()?;
            return Some(RequestState {
                approval_id,
                expires_at_ms,
                run_id: Some(run_id),
                plan: true,
            });
        }
        if parsed.get("run_id").is_some() {
            let run_id = parsed["run_id"].as_str()?.to_owned();
            let claimed = parsed["user"].as_str()?;
            // Only what `sign` writes, for the caller.
            if claimed != user
                || claims != resume_claims(&approval_id, expires_at_ms, &run_id, claimed)
            {
                return None;
            }
            callgate_gate::approvals::check_for(
                resume_keys?,
                RESUME_PURPOSE,
                token,
                &claims,
                now_ms,
            )
            .ok()?;
            return Some(RequestState {
                approval_id,
                expires_at_ms,
                run_id: Some(run_id),
                plan: false,
            });
        }
        // Only what `sign` writes: the same claims, in the same form.
        if claims != self::claims(&approval_id, expires_at_ms) {
            return None;
        }
        callgate_gate::approvals::check_for(keys, PURPOSE, token, &claims, now_ms).ok()?;
        Some(RequestState {
            approval_id,
            expires_at_ms,
            run_id: None,
            plan: false,
        })
    }
}

/// What a retry replays: a run stored while it asked, claimed for it.
pub(crate) type Replay =
    Box<dyn FnOnce(CallContext) -> Pin<Box<dyn Future<Output = CallToolResult> + Send>> + Send>;

/// Joins a retry's conversations to the run whose waiting call it answers
/// (GAT-005; L1 of the re-check of #281): the answer the retry gets
/// carries the run's output, so the run's taint must reach the retry's
/// conversations before it does, as it does for a resume from another
/// conversation.
#[async_trait::async_trait]
pub(crate) trait Joins: Send + Sync {
    /// Joins `from`'s conversations to run `run_id`. `Err` when the run's
    /// taint cannot reach them: the retry's answer is then withheld.
    async fn join(&self, run_id: &str, from: &CallContext) -> Result<(), ()>;
}

/// Claims runs stored while they asked, for the retries that resume them
/// (Q3 on #280): code mode, whose scripts and `call_tool` calls are
/// stored, and the direct tools of passthrough and hybrid, whose calls are
/// one-call runs (#390; A of the review of #396).
#[async_trait::async_trait]
pub(crate) trait Resume: Send + Sync {
    /// The refusal of a retry, the call `retried`, whose state names run
    /// `run_id`, before the answer to `approval_id` is taken: a script's
    /// run, on a surface whose calls are one-call runs (A of the review of
    /// #396), and on any call but `execute_code` of that same script,
    /// matched by its sealed MAC and script (N13 of the review at
    /// `34b9457c`); a one-call run, on any call but its own (N7 of the
    /// review of `7f02e192`). `None` when the retry goes on.
    async fn refused(
        &self,
        _run_id: &str,
        _approval_id: &str,
        _retried: &CallToolRequestParams,
    ) -> Option<CallToolResult> {
        None
    }

    /// Claims run `run_id`, stored waiting for request `approval_id`: what
    /// replays it, or `None` when the run is not the caller's, waits for
    /// another request, was claimed already or cannot run here.
    async fn claim(&self, run_id: &str, approval_id: &str) -> Option<Replay>;

    /// The next request run `run_id`, stored waiting on several (a batch's
    /// asking calls, K4 of the review of #285), still waits on besides
    /// `approval_id`: what a retry that answered `approval_id` is asked
    /// next. `None` when there is none.
    async fn next_open(&self, run_id: &str, approval_id: &str) -> Option<String>;

    /// Whether run `run_id` of the caller is stored: waiting, going on, or
    /// ended with its answer kept. A plan's `requestState` retry of a run
    /// stored while it waited for its plan continues it as a stored run's
    /// retry does (#397). `Err`, with the retry's answer, when the store
    /// cannot tell (C of the review of #419).
    async fn stores(&self, _run_id: &str) -> Result<bool, CallToolResult> {
        Ok(false)
    }

    /// The answer kept for stored run `run_id`, which waited on request
    /// `approval_id`, when its end is not how that request was decided: it
    /// ended `unknown_outcome` (#478), a call of it out and what it did not
    /// known, or before it took the request's decision (#435, part 4). A
    /// retry with an old state is told so rather than how its request was
    /// decided. Given to `from`, whose conversations it joins. `None` for
    /// any other run.
    async fn own_end(
        &self,
        _run_id: &str,
        _approval_id: &str,
        _from: &CallContext,
    ) -> Option<CallToolResult> {
        None
    }
}

impl Approver {
    /// The answer to a `tools/call` from `from`, made by `call`: a retry
    /// with a `requestState` answers its waiting call, whose run `joins`
    /// joins to the retry's conversations first, or resumes its stored run
    /// through `resume`; a 2026-07-28 client that can be asked runs the
    /// call as a task, which returns `input_required` when it asks; any
    /// other call is made as it is. `script` is the call's script, for an
    /// `execute_code`: a plan's retry is the plan's only if it is (criterion
    /// 8b of #397). `retried` is the call itself, for a retry: a one-call
    /// run's state opens only its own call (N7 of the architect's review
    /// of #396 at `7f02e192`), and a script's run's only `execute_code` of
    /// its own script (N13 of the review at `34b9457c`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn respond<F, Fut>(
        self: &Arc<Self>,
        from: &CallContext,
        script: Option<&str>,
        retried: Option<&CallToolRequestParams>,
        resume: Option<&dyn Resume>,
        joins: &dyn Joins,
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
            return self
                .retry(mcp, retry, from, script, retried, resume, joins, call)
                .await;
        }
        if !matches!(from.ask(), Some(ClientAsk::InputRequired)) {
            return call(from.clone()).await.map(Into::into);
        }
        let waiting = self.start(from, call);
        waiting.stored.set_has_run(true);
        self.drive(mcp, Driving::first(mcp, waiting)).await
    }

    /// Runs `call` for `from` as a task that hands its input requests to
    /// [`drive`](Self::drive).
    fn start<F, Fut>(self: &Arc<Self>, from: &CallContext, call: F) -> Waiting
    where
        F: FnOnce(CallContext) -> Fut,
        Fut: Future<Output = Result<CallToolResult, ErrorData>> + Send + 'static,
    {
        let (sender, input) = watch::channel(None);
        let (ended, ended_ms) = watch::channel(0);
        let approver = self.clone();
        let stored = StoredWaits::default();
        let call = call(
            from.clone()
                .with_input(sender)
                .with_stored_waits(stored.clone()),
        );
        let task = tokio::spawn(async move {
            let result = call.await;
            // Kept for its retry a while yet; calls no longer kept go.
            let now = approver.engine().now_ms();
            ended.send_replace(now.max(1));
            if let Some(mcp) = approver.mcp() {
                mcp.sweep(now);
            }
            result
        });
        Waiting {
            task,
            input,
            ended_ms,
            expires_at_ms: 0,
            stored,
        }
    }

    /// The retry of a call that returned `input_required`, which `call`
    /// makes again. A call of this process that waits for it, or ended and
    /// is kept, gives the retry its result once its run joined the retry's
    /// conversations (`joins`; L1 of the re-check of #281): before the
    /// answer is taken, so a run that goes on decides its later calls with
    /// their taint too.
    #[allow(clippy::too_many_arguments)]
    async fn retry<F, Fut>(
        self: &Arc<Self>,
        mcp: &McpChannel,
        retry: &Retry,
        from: &CallContext,
        script: Option<&str>,
        retried: Option<&CallToolRequestParams>,
        resume: Option<&dyn Resume>,
        joins: &dyn Joins,
        call: F,
    ) -> Result<CallToolResponse, ErrorData>
    where
        F: FnOnce(CallContext) -> Fut,
        Fut: Future<Output = Result<CallToolResult, ErrorData>> + Send + 'static,
    {
        let Some(state) = self.verified(&retry.state) else {
            return Ok(refusal("the requestState does not verify").into());
        };
        // A plan's state on a call that is not the plan's script changes
        // nothing, in every mode (criterion 8b of #397).
        if let Some(refused) = self.not_the_plans_script(&state, script).await {
            return Ok(refused.into());
        }
        // A state opens only the call it was issued for: a script's run's
        // only `execute_code` of that same script, nothing on a direct tool,
        // and a one-call run's only that same call. Anything else is
        // refused the same way, before its answer is taken (A, N7 and N13
        // of the reviews of #396).
        if let (Some(resume), Some(run_id), Some(retried)) =
            (resume, state.run_id.as_deref(), retried)
            && let Some(refused) = resume.refused(run_id, &state.approval_id, retried).await
        {
            return Ok(refused.into());
        }
        let id = state.approval_id.clone();
        let now = self.engine().now_ms();
        // The call kept for the request, if any, is this retry's alone from
        // here on, and goes back under the request whenever the retry ends
        // without its answer (item 6 of the review of #469).
        let kept = Driving::taken(mcp, &id, from);
        // A plan's request whose script's run is stored (#397): a stored
        // run's retry, below. A store that cannot tell refuses the retry,
        // and nothing is taken: on the path of a run not stored, the
        // script would run beside its stored row (C of the review of
        // #419).
        let stored_plan = match (state.plan, state.run_id.as_deref(), resume) {
            (true, Some(run_id), Some(resume)) => match resume.stores(run_id).await {
                Ok(stored) => stored,
                Err(refused) => return Ok(refused.into()),
            },
            _ => false,
        };
        // A plan's request, with no call of this process waiting for it (it
        // waits on another `serve`, or that one stopped) and no stored run:
        // the answer decides it, and the retried `execute_code` runs here,
        // under the plan, if it claims the plan first (APP-001, ruling on
        // #288).
        if state.plan && !stored_plan && kept.is_empty() && state.expires_at_ms > now {
            return match self.take(&id, retry.responses.get(KEY)).await {
                Err(refused) => Ok(refused.into()),
                Ok(Took::Left) => Ok(left_elsewhere().into()),
                Ok(Took::Stored | Took::Decided) => {
                    let planned = self.start(from, call);
                    self.drive(mcp, Driving::started(mcp, &state, from, planned))
                        .await
                }
            };
        }
        // A call kept here that no longer runs and is still the stored one
        // (it noted its run stored waiting on the request, and did not go
        // on), whose request has no approval row (#462), for a retry that
        // goes the stored run's way below: there is no run to join from the
        // request, and the stored run's claim ends the run (item 1 of the
        // review of #466). Without this, the retry on the `serve` whose call
        // asked would be answered `taint_unavailable` until the request
        // expired. In every other case the join decides first, and a call
        // it withholds is put back: a kept call's own result is never given
        // unjoined (item 1 of the delta read of #466).
        //
        // The row is read once (`gone`), here, and `resume()` takes that
        // reading: a second read there could find a row this one did not,
        // or the other way round, and so take a path the join did not
        // decide for (item 6 of the delta read of #466 at `b757a8dd`).
        // With no call kept here, `gone` is whether the request has no row.
        let running = kept.waiting().is_some_and(Waiting::running);
        let resumes = state.run_id.is_some()
            && resume.is_some()
            && !running
            && (!state.plan || stored_plan)
            && state.expires_at_ms > now;
        let gone = resumes
            && kept.waiting().is_none_or(|waiting| waiting.stored.on(&id))
            && matches!(self.engine().row(&id).await, Ok(None));
        if !kept.is_empty()
            && !gone
            && let Err(withheld) = self.joined(&id, from, joins).await
        {
            return Ok(withheld.into());
        }
        // A stored run whose call no longer runs here (it was suspended
        // after the short wait, or callgate restarted): the retry's answer
        // decides the request, and the retry resumes the run (Q3 on #280).
        // A script's run stored while it waited for its plan is one too
        // (#397).
        if let (Some(run_id), Some(resume), false) = (state.run_id.as_deref(), resume, running)
            && (!state.plan || stored_plan)
            && state.expires_at_ms > now
        {
            return self
                .resume(mcp, retry, from, resume, &state, run_id, kept, gone)
                .await;
        }
        if state.expires_at_ms <= now {
            // Too late to answer: how the request ended, when no call is
            // kept (ruling (a)). A kept call is driven with the same bound
            // as before the expiry when the state names a run, and one
            // that ends saying its run was stored waiting on the request
            // gives way to the stored run, where the store decides: its
            // own `approval_pending` is never the answer (item 1 of the
            // review of #469). A call that went on with its run keeps its
            // answer.
            if kept.is_empty() {
                return Ok(self
                    .ended_run(resume, state.run_id.as_deref(), &id, from, now)
                    .await
                    .into());
            }
            let bound = state.run_id.as_deref().map(|run_id| Suspending {
                approval_id: &id,
                run_id,
                script: script.is_some(),
            });
            return self
                .drive_kept(mcp, resume, &state, stored_plan, kept, bound, true)
                .await;
        }
        if kept.is_empty() {
            // No call of this process waits: the answer is stored all the
            // same, and the process whose call waits takes it from there
            // (finding 4).
            return Ok(match self.take(&id, retry.responses.get(KEY)).await {
                Ok(Took::Stored) => stored_elsewhere().into(),
                Ok(Took::Left) => left_elsewhere().into(),
                Ok(Took::Decided) => self.ended(&id, now).await.into(),
                Err(refused) => refused.into(),
            });
        }
        let took = match self.take(&id, retry.responses.get(KEY)).await {
            Ok(took) => took,
            Err(refused) => return Ok(refused.into()),
        };
        // A call that is suspending has nothing left to wait for: the retry
        // waits for its end for `suspending_wait` at most, and past it
        // answers `run_resuming` for the run, never the call's
        // `approval_pending` (#429). Not on a `cancel`, which leaves the
        // request pending, so the call's answer is right.
        let bound = match (&took, state.run_id.as_deref()) {
            (Took::Left, _) | (_, None) => None,
            (Took::Stored | Took::Decided, Some(run_id)) => Some(Suspending {
                approval_id: &id,
                run_id,
                script: script.is_some(),
            }),
        };
        let decided = !matches!(took, Took::Left);
        self.drive_kept(mcp, resume, &state, stored_plan, kept, bound, decided)
            .await
    }

    /// The kept call of a retry with `state`, driven within `bound`
    /// ([`drive_within`](Self::drive_within)), and what the retry answers
    /// then. When the call gave up its wait before the answer could reach
    /// it, it says so (#431): past its short wait, it stored its run and
    /// ended with `approval_pending`, the request now `decided` (or past
    /// its expiry). The retry goes on as a stored run's retry does, now
    /// that the call has ended. A `cancel` leaves the run stored, and the
    /// call's answer stands. A call that went on with its run keeps its
    /// answer, whatever the store says (S1 of the review of #431's fix).
    #[allow(clippy::too_many_arguments)]
    async fn drive_kept(
        self: &Arc<Self>,
        mcp: &McpChannel,
        resume: Option<&dyn Resume>,
        state: &RequestState,
        stored_plan: bool,
        kept: Driving<'_>,
        bound: Option<Suspending<'_>>,
        decided: bool,
    ) -> Result<CallToolResponse, ErrorData> {
        let id = state.approval_id.as_str();
        let stored = kept.waiting().map(|waiting| waiting.stored.clone());
        let from = kept.from.clone();
        let answer = match self.drive_within(mcp, kept, bound).await? {
            Driven::Answer(answer) => answer,
            Driven::Bounded(still) => return Ok(still),
        };
        if decided
            && stored.is_some_and(|stored| stored.on(id))
            && let (Some(run_id), Some(resume)) = (state.run_id.as_deref(), resume)
            && (!state.plan || stored_plan)
        {
            return self.stored_retry(mcp, &from, resume, state, run_id).await;
        }
        Ok(answer)
    }

    /// The retry of stored run `run_id`'s call, with `state`, when the call
    /// no longer runs here: the answer decides the request, and the run is
    /// claimed once and replayed. A run claimed already (a second retry
    /// with the same state, or a `resume_run`) gives the call's result
    /// while it is kept here, and how the request was decided otherwise:
    /// nothing is replayed or sent again. `gone` is `retry`'s one reading
    /// of the request's row: no row, and no call kept here, or one that is
    /// still the stored one (item 6 of the delta read of #466).
    #[allow(clippy::too_many_arguments)]
    async fn resume(
        self: &Arc<Self>,
        mcp: &McpChannel,
        retry: &Retry,
        from: &CallContext,
        resume: &dyn Resume,
        state: &RequestState,
        run_id: &str,
        mut kept: Driving<'_>,
        gone: bool,
    ) -> Result<CallToolResponse, ErrorData> {
        let id = state.approval_id.as_str();
        // A request with no approval row takes no answer: the store was
        // changed, and the stored run's claim, below, ends it with
        // `journal_error` (#462). A call kept here for it no longer runs and
        // is still the stored one (`retry` joins first for any other): it is
        // dropped, and its `approval_pending` is no answer to give (item 1
        // of the review of #466). A call that went on is not dropped here.
        if gone {
            drop(kept.take());
            return self.stored_retry(mcp, from, resume, state, run_id).await;
        }
        match self.take(id, retry.responses.get(KEY)).await {
            Err(refused) => return Ok(refused.into()),
            // Left to the other channels: the run stays stored, waiting.
            Ok(Took::Left) => {
                return match (kept.is_empty(), state.plan) {
                    (false, _) => self.drive(mcp, kept).await,
                    // A stored plan's state says it is a plan's (#397).
                    (true, true) => {
                        Ok(crate::suspend::plan_waiting(run_id, id, state.expires_at_ms).into())
                    }
                    (true, false) => {
                        Ok(crate::suspend::waiting(run_id, id, state.expires_at_ms).into())
                    }
                };
            }
            Ok(Took::Stored | Took::Decided) => {}
        }
        // A call kept here that went on with its run, and ended, keeps its
        // answer, whatever the store says (S1 of the review of #431's fix).
        if kept.waiting().is_some_and(|waiting| !waiting.stored.on(id)) {
            return self.drive(mcp, kept).await;
        }
        // The call's own answer gives way to the stored run's: it is not
        // kept for the next retry.
        drop(kept.take());
        self.stored_retry(mcp, from, resume, state, run_id).await
    }

    /// [`went_on`](Self::went_on), or, when the retry has neither a next
    /// request nor the run, what the same state again gets: how request
    /// `id` was decided (`approval_decided`). Another claimer has the run,
    /// or finished it (S2 of the review of #431's fix).
    async fn stored_retry(
        self: &Arc<Self>,
        mcp: &McpChannel,
        from: &CallContext,
        resume: &dyn Resume,
        state: &RequestState,
        run_id: &str,
    ) -> Result<CallToolResponse, ErrorData> {
        match self.went_on(mcp, from, resume, state, run_id).await {
            Some(went_on) => went_on,
            None => {
                let now = self.engine().now_ms();
                Ok(self
                    .ended_run(Some(resume), Some(run_id), &state.approval_id, from, now)
                    .await
                    .into())
            }
        }
    }

    /// What a retry of stored run `run_id`, its answer to request `id`
    /// taken, goes on with when no call of this process holds the run:
    /// `input_required` for the next request the run waits on, as a run
    /// waiting on several resumes once all are answered (K4 of the review
    /// of #285); or the run, claimed once and replayed. `None` when it has
    /// neither: the run is not stored to be claimed here (another retry, a
    /// resume or the call that asked has it, or it ended).
    async fn went_on(
        self: &Arc<Self>,
        mcp: &McpChannel,
        from: &CallContext,
        resume: &dyn Resume,
        state: &RequestState,
        run_id: &str,
    ) -> Option<Result<CallToolResponse, ErrorData>> {
        let id = state.approval_id.as_str();
        if let Some(next) = resume.next_open(run_id, id).await
            && let Ok(Some(row)) = self.engine().row(&next).await
            && let Some(asked) = self.input_required(&row, true)
        {
            return Some(Ok(CallToolResponse::InputRequired(asked)));
        }
        let replay = resume.claim(run_id, id).await?;
        let replaying = self.start(from, move |from| async move { Ok(replay(from).await) });
        Some(
            self.drive(mcp, Driving::started(mcp, state, from, replaying))
                .await,
        )
    }

    /// Joins the run whose call asked request `id` to `from`'s
    /// conversations ([`Joins`]): `Err` with the answer that withholds the
    /// call's result (`taint_unavailable`) when the run's taint cannot
    /// reach them, or the request cannot be read to name the run.
    async fn joined(
        &self,
        id: &str,
        from: &CallContext,
        joins: &dyn Joins,
    ) -> Result<(), CallToolResult> {
        let withheld = || error_result(&crate::calls::taint_unavailable_answer());
        let run_id = match self.engine().row(id).await {
            Ok(Some(row)) => row.run_id,
            Ok(None) => return Err(withheld()),
            // The run it asked for, as this process handed it out (#588):
            // the call's end reaches its client though the row cannot be
            // read.
            Err(error) if error.unreadable().is_some() => {
                match self.mcp().and_then(|mcp| mcp.asked_for(id)) {
                    Some(run_id) => run_id,
                    None => return Err(unreadable()),
                }
            }
            Err(error) => {
                tracing::warn!(error = %error, "an approval request cannot be read");
                return Err(withheld());
            }
        };
        joins.join(&run_id, from).await.map_err(|()| withheld())
    }

    /// What a retry with a stored run's state gets when it neither goes on
    /// with the run nor finds a call kept for it: the run's own answer when
    /// it ended before it took the decision, or `unknown_outcome`
    /// ([`Resume::own_end`]; #478, and part 4 of #435), and how
    /// request `id` [`ended`](Self::ended) otherwise.
    async fn ended_run(
        &self,
        resume: Option<&dyn Resume>,
        run_id: Option<&str>,
        id: &str,
        from: &CallContext,
        now_ms: u64,
    ) -> CallToolResult {
        if let (Some(resume), Some(run_id)) = (resume, run_id)
            && let Some(answer) = resume.own_end(run_id, id, from).await
        {
            return answer;
        }
        self.ended(id, now_ms).await
    }

    /// How request `id` ended, for a retry no call is kept for at `now_ms`:
    /// `approval_decided`, or `unknown_approval` when there is no such
    /// request.
    async fn ended(&self, id: &str, now_ms: u64) -> CallToolResult {
        match self.engine().find(id).await {
            Ok(Some(found))
                if found.state() != ApprovalState::Pending || found.expires_at_ms() <= now_ms =>
            {
                decided(&found, now_ms)
            }
            Ok(Some(Found::Unreadable(_))) => unreadable(),
            Ok(Some(Found::Read(_))) => refusal("no call waits for this answer"),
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
    /// about a decided request (finding 1). One whose request cannot be
    /// read is not skipped: the client is asked (criterion 3 of #431).
    ///
    /// A request the call hands with no live wait (its run stored at once,
    /// a short wait of 0 s) tells the client that the run waits, so it is
    /// returned only once the call has ended: the run's worker is back and
    /// its row free to resume, and a retry sent at once claims it (#405).
    /// A newer request the call hands meanwhile replaces it. Past
    /// [`TEARDOWN_LIMIT`] the client is told all the same, and it is
    /// logged and counted ([`McpChannel::told_early`]).
    async fn drive(
        self: &Arc<Self>,
        mcp: &McpChannel,
        driving: Driving<'_>,
    ) -> Result<CallToolResponse, ErrorData> {
        match self.drive_within(mcp, driving, None).await? {
            Driven::Answer(answer) | Driven::Bounded(answer) => Ok(answer),
        }
    }

    /// [`drive`](Self::drive), for a retry that took its answer: with
    /// `bound`, a call that is suspending (it gave up a wait for good, and
    /// stores its run and ends) is waited for until `suspending_wait` after
    /// it said so, not after the retry came (#429; item 2 of the review of
    /// #469). Past it, the call is kept for the next retry, as a call that
    /// asks is, and the answer is `run_resuming` for its run
    /// ([`Driven::Bounded`]).
    ///
    /// The call is the retry's alone while it drives it, in a [`Driving`]:
    /// when the retry ends for its client first (the client cancelled it,
    /// or its session ended), the call goes back under the request the
    /// retry answered, and the next retry with the same state gets what it
    /// has. The retry's own answer then reaches no one: rmcp drops it. A
    /// request cancelled as `serve` stops is not such an end: it is driven
    /// on. Over stdio an answer ready within the stop's drain is still
    /// sent; over stateless HTTP rmcp has answered the request itself as
    /// soon as the server's token was cancelled, and drops this one.
    async fn drive_within(
        self: &Arc<Self>,
        mcp: &McpChannel,
        mut driving: Driving<'_>,
        bound: Option<Suspending<'_>>,
    ) -> Result<Driven, ErrorData> {
        let suspending_wait = self.suspending_wait();
        let Some(marks) = driving.waiting().map(|waiting| waiting.stored.clone()) else {
            tracing::error!("a retry drove no call");
            return Ok(Driven::Answer(failed_inside().into()));
        };
        let bounded = bound.is_some();
        let past = async {
            if !bounded {
                return std::future::pending::<()>().await;
            }
            let since = marks.until_suspending().await;
            tokio::time::sleep_until(since + suspending_wait).await;
        };
        tokio::pin!(past);
        // Only a call a retry drives goes back: the first call's client has
        // no state to come back with.
        let ended = driving.back.as_ref().and(driving.from.ended());
        let gone = async {
            if let Some(ended) = ended {
                ended.await;
                // `serve`'s own shutdown cancels every request too. Over
                // stdio it still sends the answers that are ready within
                // its drain: the client is there, and the retry gets its
                // answer. Over stateless HTTP rmcp answers at once, and
                // this one reaches no one.
                if !self.engine().stopping() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        tokio::pin!(gone);
        let mut asking = true;
        // A request handed with no live wait, held until the call has ended
        // (#405): what it asks, its state, and the teardown's limit.
        let mut held: Option<(InputRequiredResult, RequestState)> = None;
        let limit = tokio::time::sleep(TEARDOWN_LIMIT);
        tokio::pin!(limit);
        loop {
            let Some(waiting) = driving.waiting.as_mut() else {
                unreachable!("the call is driven until it is let go, and then the drive ends");
            };
            tokio::select! {
                // The retry's end for its client first: its call goes back
                // even when its result or its next request is ready, since
                // neither would reach anyone (item 6 of the review of #469).
                biased;
                () = &mut gone => {
                    driving.put_back();
                    // Calls no longer kept go as one is added.
                    mcp.sweep(self.engine().now_ms());
                    tracing::info!(
                        approval_id = driving.back.as_deref().unwrap_or_default(),
                        "a retry ended for its client before its answer; its call is kept for the next retry"
                    );
                    return Err(ErrorData::internal_error(
                        "the call ended for its client before its answer",
                        None,
                    ));
                }
                // The input request next: a stored run past a 0 s short
                // wait ends its call while its request is still pending,
                // and its client must still be asked (Q3 on #280). A
                // request decided meanwhile is skipped below, and then the
                // call's result comes.
                changed = waiting.input.changed(), if asking => {
                    if changed.is_err() {
                        // The call can ask no more; its result comes, or
                        // the request held for its end goes out.
                        asking = false;
                        continue;
                    }
                    // A newer request replaces one held for the call's end,
                    // and so does none: the call took its request back, as
                    // it goes on with the answer after all (#405).
                    held = None;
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
                    let pending = match self.engine().row(&state.approval_id).await {
                        Ok(Some(row)) => {
                            row.state == ApprovalState::Pending && row.expires_at_ms > now
                        }
                        Ok(None) => false,
                        // A read that fails says nothing of the request:
                        // the client is asked, and its retry is answered
                        // with how the request stands then (criterion 3
                        // of #431).
                        Err(error) => {
                            tracing::warn!(approval_id = %state.approval_id, error = %error, "an approval request cannot be read");
                            true
                        }
                    };
                    driving.read = Some(state.approval_id.clone());
                    if !pending {
                        continue;
                    }
                    // The client left while the row was read: the call goes
                    // back above, not under a request nobody was sent.
                    if driving.back.is_some()
                        && driving.from.has_ended()
                        && !self.engine().stopping()
                    {
                        waiting.input.mark_changed();
                        continue;
                    }
                    if waiting.stored.stores_at_once(&state.approval_id)
                        && *waiting.ended_ms.borrow() == 0
                    {
                        limit
                            .as_mut()
                            .reset(tokio::time::Instant::now() + TEARDOWN_LIMIT);
                        held = Some((asked, state));
                        continue;
                    }
                    return Ok(Driven::Answer(self.hand(mcp, &mut driving, asked, &state)));
                }
                // The call has ended, so the run held for it is free: its
                // client is told it waits (criterion 1 of #405). A call
                // whose task is gone without saying it ended is over too.
                () = call_ended(&mut waiting.ended_ms), if held.is_some() => {
                    let Some((asked, state)) = held.take() else {
                        unreachable!("the arm runs only with a request held");
                    };
                    return Ok(Driven::Answer(self.hand(mcp, &mut driving, asked, &state)));
                }
                // Past the limit the client is told all the same: it is not
                // held by a stuck teardown; the row keeps its lease until
                // the teardown ends (criterion 2).
                () = &mut limit, if held.is_some() => {
                    let Some((asked, state)) = held.take() else {
                        unreachable!("the arm runs only with a request held");
                    };
                    let count = mcp.told_early.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(
                        run_id = state.run_id.as_deref().unwrap_or_default(),
                        approval_id = %state.approval_id,
                        limit_ms = u64::try_from(TEARDOWN_LIMIT.as_millis()).unwrap_or(u64::MAX),
                        count,
                        "a client was told that a run waits before its row was free: the run's teardown passed its limit, so a retry may be told `run_resuming` until it ends"
                    );
                    return Ok(Driven::Answer(self.hand(mcp, &mut driving, asked, &state)));
                }
                // Not while a request is held: the call's result is then the
                // run's stored wait, which its request tells better.
                joined = &mut waiting.task, if held.is_none() => {
                    // The call has ended and its result is taken: nothing
                    // is left to put back.
                    drop(driving.take());
                    return match joined {
                        Ok(result) => result.map(|result| Driven::Answer(result.into())),
                        Err(error) => {
                            tracing::warn!(panicked = error.is_panic(), "a waiting call's task ended");
                            Ok(Driven::Answer(failed_inside().into()))
                        }
                    };
                },
                () = &mut past => {
                    let Some(bound) = bound else {
                        unreachable!("`past` never ends without a bound");
                    };
                    tracing::warn!(
                        run_id = %bound.run_id,
                        approval_id = %bound.approval_id,
                        waited_ms = suspending_wait.as_millis(),
                        "a suspending call did not end within suspending_wait"
                    );
                    // The next retry finds the call: ended by then, it goes
                    // on with the stored run, as a retry of an ended call
                    // does.
                    driving.put_back();
                    // Calls no longer kept go as one is added.
                    mcp.sweep(self.engine().now_ms());
                    let retry_after_ms =
                        u64::try_from(suspending_wait.as_millis()).unwrap_or(u64::MAX);
                    let still = if bound.script {
                        crate::suspend::still_runs(bound.run_id, retry_after_ms)
                    } else {
                        crate::suspend::still_runs_call(bound.run_id, retry_after_ms)
                    };
                    return Ok(Driven::Bounded(error_result(&still).into()));
                }
            }
        }
    }

    /// Hands the client `asked`, the request of `state`: the call `driving`
    /// drives is kept under it for the retry that answers it.
    fn hand(
        &self,
        mcp: &McpChannel,
        driving: &mut Driving<'_>,
        asked: InputRequiredResult,
        state: &RequestState,
    ) -> CallToolResponse {
        let Some(mut waiting) = driving.take() else {
            unreachable!("the call is the retry's until it is let go");
        };
        waiting.expires_at_ms = state.expires_at_ms;
        mcp.keep(state.approval_id.clone(), waiting);
        // Calls no longer kept go as one is added.
        mcp.sweep(self.engine().now_ms());
        CallToolResponse::InputRequired(asked)
    }

    /// The `input_required` result that asks about `row` (2026-07-28),
    /// whose `requestState` resumes the run that asked when it is
    /// `resumable`: stored while it asks (Q3 on #280).
    pub(crate) fn input_required(
        &self,
        row: &ApprovalRow,
        resumable: bool,
    ) -> Option<InputRequiredResult> {
        let request: InputRequest = serde_json::from_value(json!({
            "method": "elicitation/create",
            "params": elicitation(row),
        }))
        .ok()?;
        let requests = [(KEY.to_owned(), request)].into_iter().collect();
        Some(InputRequiredResult::new(
            Some(requests),
            Some(self.state(row, resumable)),
        ))
    }

    /// Asks a 2025-era client about `row`, and takes its answer. When
    /// `decided` is notified first (another channel answered, the request
    /// expired, or the call that asked ended), the client is sent
    /// `notifications/cancelled` for the elicitation, so it closes its
    /// dialog (finding 12 of the architect's review of #273). When `ended`
    /// resolves first, the call that asked has ended for its client while
    /// its request was pending (the client cancelled it, or its session
    /// ended): the client went away (#350, the ruling of 05:20), as it did
    /// when its session ends before it answers. Neither is recorded while
    /// `serve` itself is stopping. Each ask records at most one failure:
    /// this task takes one branch.
    ///
    /// An `accept` that callgate read and refused (APP-005, #676) is asked
    /// once more ([`ASKS_AGAIN`]), with the reason first
    /// ([`elicitation_again`]), while the call still waits and the request is
    /// pending; the second answer goes through the same judge, read alone.
    /// A `decline`, a `cancel`, an answer callgate did not read, or a second
    /// ask that cannot be sent, is not asked again (bounds 1 to 6 of
    /// 8242063261).
    pub(crate) async fn elicit(
        self: Arc<Self>,
        peer: rmcp::Peer<rmcp::RoleServer>,
        row: ApprovalRow,
        decided: Arc<tokio::sync::Notify>,
        mut ended: Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    ) {
        let mut reason = None;
        for asked in 0..=ASKS_AGAIN {
            let shown = match reason {
                None => elicitation(&row),
                Some(reason) => elicitation_again(&row, reason),
            };
            let Ok(params) = serde_json::from_value(shown) else {
                return;
            };
            let request =
                rmcp::model::ServerRequest::ElicitRequest(rmcp::model::Request::new(params));
            let mut handle = match peer
                .send_cancellable_request(request, rmcp::service::PeerRequestOptions::no_options())
                .await
            {
                Ok(handle) => handle,
                Err(error) => {
                    tracing::warn!(approval_id = %row.approval_id, error = %error, "a client was not asked");
                    self.failed(&row.approval_id, NOT_ASKED).await;
                    return;
                }
            };
            let refused = tokio::select! {
                biased;
                () = decided.notified() => {
                    let reason = Some("the approval request was decided".to_owned());
                    if let Err(error) = handle.cancel(reason).await {
                        tracing::warn!(approval_id = %row.approval_id, error = %error, "a client's dialog was not cancelled");
                    }
                    return;
                }
                answered = &mut handle.rx => {
                    // Every way the answer can fail the request is recorded
                    // (#350); an elicitation result that `take` refuses is
                    // recorded there.
                    if let Some(error) = answered_failure(&answered, self.engine().stopping()) {
                        self.failed(&row.approval_id, error).await;
                    }
                    match answered {
                        Ok(Ok(rmcp::model::ClientResult::ElicitResult(result))) => {
                            let response = serde_json::to_value(&result).unwrap_or(Value::Null);
                            match self.taken(&row.approval_id, Some(&response)).await {
                                Ok(_) => None,
                                Err(refused) => {
                                    let (refused, reason) = *refused;
                                    tracing::warn!(approval_id = %row.approval_id, refused = ?refused.structured_content, "a client's answer was refused");
                                    reason
                                }
                            }
                        }
                        Ok(Ok(_)) => {
                            tracing::warn!(approval_id = %row.approval_id, "a client answered an elicitation with another result");
                            None
                        }
                        // F7 of the review of #339: callgate refused the client's
                        // answer (it repeated a key, or nested too deep) and read
                        // nothing of it, so nothing was approved (finding 3 of the
                        // re-review).
                        Ok(Err(error)) if callgate_mcp::is_refused_answer(&error) => {
                            tracing::warn!(approval_id = %row.approval_id, "a client's answer was refused: it repeats a key in one of its objects, has a key serde_json keeps for itself, or nests too deep, so callgate did not read it and nothing was approved");
                            None
                        }
                        Ok(Err(error)) => {
                            tracing::warn!(approval_id = %row.approval_id, error = %error, "a client answered the elicitation with an error");
                            None
                        }
                        Err(_) => {
                            tracing::warn!(approval_id = %row.approval_id, "a client went away before it answered");
                            None
                        }
                    }
                }
                // The call that asked ended for its client while its request
                // was pending: the client cancelled it, or its session ended.
                // A call that answered notifies `decided` before rmcp ends it,
                // which `biased` takes first. The store counts the failure only
                // while the request is pending.
                () = async {
                    match ended.as_mut() {
                        Some(ended) => ended.await,
                        None => std::future::pending().await,
                    }
                } => {
                    tracing::warn!(approval_id = %row.approval_id, "a client's call ended before it answered");
                    if let Some(error) = ended_failure(self.engine().stopping()) {
                        self.failed(&row.approval_id, error).await;
                    }
                    let reason = Some("the call that asked ended".to_owned());
                    if let Err(error) = handle.cancel(reason).await {
                        tracing::debug!(approval_id = %row.approval_id, error = %error, "a client's dialog was not cancelled");
                    }
                    return;
                }
            };
            match self
                .again(&row.approval_id, refused, asked, &decided, &mut ended)
                .await
            {
                Some(refused) => reason = Some(refused),
                None => return,
            }
        }
    }

    /// The reason to ask once more with, after the ask numbered `asked` (from
    /// 0) of request `approval_id` was answered and `refused` was why, if
    /// any: only for an answer from the form that callgate read and refused
    /// (`refused` is `None` for every other end), at most [`ASKS_AGAIN`]
    /// times, while the call still waits ([`waits`]) and the request is
    /// pending ([`still_pending`](Self::still_pending)).
    async fn again(
        &self,
        approval_id: &str,
        refused: Option<Reason>,
        asked: usize,
        decided: &tokio::sync::Notify,
        ended: &mut Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    ) -> Option<Reason> {
        let refused = refused?;
        (asked < ASKS_AGAIN && waits(decided, ended).await && self.still_pending(approval_id).await)
            .then_some(refused)
    }

    /// Whether request `approval_id` is pending and not past its expiry, so
    /// a 2025-era client whose answer was refused may be asked once more
    /// (bound 5 of 8242063261). One another channel decided is not asked
    /// about again, even before the call's wait has seen the decision.
    async fn still_pending(&self, approval_id: &str) -> bool {
        let engine = self.engine();
        engine.to_answer(approval_id, engine.now_ms()).await.is_ok()
    }

    /// Takes `response`, the client's answer to the `approval` input
    /// request, for request `id`: what became of it, or the refusal to
    /// return.
    async fn take(&self, id: &str, response: Option<&Value>) -> Result<Took, CallToolResult> {
        self.taken(id, response).await.map_err(|refused| refused.0)
    }

    /// [`take`](Self::take), with the reason when the refusal is of an
    /// answer from the form that callgate read (APP-005, #676).
    async fn taken(
        &self,
        id: &str,
        response: Option<&Value>,
    ) -> Result<Took, Box<(CallToolResult, Option<Reason>)>> {
        match self.judge(id, response).await {
            Ok(took) => Ok(took),
            Err(Refused(refused)) => {
                let (refused, invalid, reason) = *refused;
                // Refused: the `mcp` channel failed for this request (APP-005,
                // #350), unless the engine journaled it as `approval_invalid`.
                if !invalid {
                    self.failed(id, ANSWER_REFUSED).await;
                }
                Err(Box::new((refused, reason)))
            }
        }
    }

    /// The `mcp` channel failed request `approval_id` with `error`, one of
    /// this channel's constants (#350): counted and journaled as
    /// `approval_delivery_failed`, at most [`MCP_FAILURES`] times a request.
    async fn failed(&self, approval_id: &str, error: &'static str) {
        let engine = self.engine();
        match engine.row(approval_id).await {
            Ok(Some(row)) => {
                engine
                    .delivery_failed(&row.run_id, approval_id, CHANNEL, error, MCP_FAILURES)
                    .await;
            }
            Ok(None) => {}
            Err(store) => {
                tracing::warn!(approval_id, error = %store, "an approval request cannot be read");
            }
        }
    }

    async fn judge(&self, id: &str, response: Option<&Value>) -> Result<Took, Refused> {
        let response = response
            .ok_or_else(|| refused(refusal("the retry carries no answer to `approval`"), false))?;
        if response.to_string().len() > MAX_ANSWER_BYTES {
            return Err(refused(refusal("the answer is over 64 KiB"), false));
        }
        let object = response
            .as_object()
            .ok_or_else(|| refused(refusal("the answer is not an object"), false))?;
        if object
            .keys()
            .any(|key| !matches!(key.as_str(), "action" | "content" | "_meta"))
        {
            return Err(refused(
                refusal("the answer has a key elicitation does not have"),
                false,
            ));
        }
        let engine = self.engine();
        let row = match engine.find(id).await {
            Ok(Some(Found::Read(row))) => row,
            Ok(Some(Found::Unreadable(_))) => {
                return match engine.to_answer(id, engine.now_ms()).await {
                    Err(AnswerError::Decided(_) | AnswerError::Expired) => Ok(Took::Decided),
                    _ => Err(refused(unreadable(), false)),
                };
            }
            Ok(None) => return Err(refused(unknown(), false)),
            Err(error) => {
                tracing::warn!(error = %error, "an approval request cannot be read");
                return Err(refused(refusal("callgate cannot read the request"), false));
            }
        };
        let (answer, grants) = match object.get("action").and_then(Value::as_str) {
            Some("accept") => {
                let content = object
                    .get("content")
                    .and_then(Value::as_object)
                    .ok_or_else(|| refused(refusal("an accepted answer has no content"), false))?;
                let form = read_form(&row, content).map_err(|why| refused_form(id, why))?;
                form.check(&row, engine.grant_cap())
                    .map_err(|why| refused_form(id, FormRefused::of_check(&why)))?;
                match form.verdict {
                    Verdict::Approve(grants) => (Answer::Approve, grants),
                    Verdict::Deny => (Answer::Deny, Vec::new()),
                }
            }
            Some("decline") => (Answer::Deny, Vec::new()),
            // Left to the other channels, until the timeout (ruling 2).
            Some("cancel") => return Ok(Took::Left),
            _ => {
                return Err(refused(
                    refusal("the answer's `action` is not accept, decline or cancel"),
                    false,
                ));
            }
        };
        // The store and its end run in a task of their own, which this
        // retry awaits (#851): a retry dropped in the middle of its store
        // leaves that task running, so the store ends as stored or as
        // refused, and this process's wait for the request reads a known
        // outcome. An answer whose retry was dropped is stored all the same:
        // the answer was given. The store is announced to that wait before
        // it starts, and nothing but the store's own end stops the task.
        let storing = self.storing(id);
        let stages = self.store_stages();
        let store = {
            let engine = engine.clone();
            let id = id.to_owned();
            tokio::spawn(async move {
                stages.judging().await;
                let stored = engine
                    .answer_with_grants(&id, answer, &grants, APPROVER, CHANNEL, engine.now_ms())
                    .await;
                if stored.is_ok() {
                    // The test stage `answer_stored` (#851): stored, not
                    // marked.
                    stages.stored().await;
                    storing.stored();
                } else {
                    storing.refused();
                }
                stored
            })
        };
        let stored = match store.await {
            Ok(stored) => stored,
            Err(error) => {
                // The store's task panicked: its guard ended with nothing
                // marked.
                tracing::warn!(error = %error, "an answer's store ended without an outcome");
                return Err(refused(
                    refusal("callgate could not store the answer"),
                    false,
                ));
            }
        };
        match stored {
            Ok(()) => {
                crate::script::hold_if_asked("answer_taken").await;
                Ok(Took::Stored)
            }
            // Another channel decided first: the call goes on with that.
            Err(AnswerError::Decided(_) | AnswerError::Expired) => Ok(Took::Decided),
            Err(AnswerError::Unknown) => Err(refused(unknown(), false)),
            // The engine journaled it as `approval_invalid` (#350: no
            // second record).
            Err(AnswerError::Invalid(_)) => Err(refused(
                refusal("the request was changed in the store, so it takes no answer"),
                true,
            )),
            Err(AnswerError::Refused(why)) => Err(refused(refusal(&why), false)),
            Err(AnswerError::Unreadable) => Err(refused(unreadable(), false)),
            Err(AnswerError::Store(error)) => {
                tracing::warn!(error = %error, "an answer could not be stored");
                Err(refused(
                    refusal("callgate could not store the answer"),
                    false,
                ))
            }
        }
    }

    /// `row`'s `requestState`: its claims, base64url, a dot, and their token.
    /// A `resumable` run's claims name the run and its user, signed under
    /// the resume key ring for [`RESUME_PURPOSE`] (Q3 on #280); a plan's name
    /// its run and user too, signed under the approval key ring for
    /// [`PLAN_PURPOSE`] (APP-001); any other's are signed under the approval
    /// key ring for [`PURPOSE`].
    fn state(&self, row: &ApprovalRow, resumable: bool) -> String {
        let state = |run_id, plan| RequestState {
            approval_id: row.approval_id.clone(),
            expires_at_ms: row.expires_at_ms,
            run_id,
            plan,
        };
        match self.resume_keys() {
            _ if row.kind == "plan" => state(Some(row.run_id.clone()), true)
                .sign(self.engine().keys(), crate::calls::LOCAL_USER),
            Some(keys) if resumable => {
                state(Some(row.run_id.clone()), false).sign(keys, crate::calls::LOCAL_USER)
            }
            _ => state(None, false).sign(self.engine().keys(), crate::calls::LOCAL_USER),
        }
    }

    /// The claims of `state`, if it is one [`state`](Self::state) made,
    /// expired or not: the caller decides what an expired one gets
    /// (ruling (a)). A stored run's state verifies only under the resume
    /// key ring, and only for the caller's own run: the one principal
    /// until team mode.
    fn verified(&self, state: &str) -> Option<RequestState> {
        RequestState::verify(
            state,
            self.engine().keys(),
            self.resume_keys(),
            crate::calls::LOCAL_USER,
            self.engine().now_ms(),
        )
    }

    /// The refusal of a plan's `requestState` retry, with `state`, whose
    /// call is not the plan's script (criterion 8b of #397): `script` is
    /// the call's, and a call other than `execute_code` has none, so it is
    /// never the plan's, in any mode (B of the review of #419).
    /// `invalid_answer`, before its answer is taken: the request stays as
    /// it was, nothing is journaled and a stored run stays stored. The
    /// script's MAC is checked first, and reads none of the plan's items
    /// (N3 of the re-check of #288). A request that cannot be read refuses
    /// the retry with `journal_error`, nothing taken. `None` when the state
    /// is not a plan's, is past its request's expiry or names a request
    /// that is gone, or when the call is the plan's script: the retry goes
    /// on, and is answered where its request is read.
    async fn not_the_plans_script(
        &self,
        state: &RequestState,
        script: Option<&str>,
    ) -> Option<CallToolResult> {
        if !state.plan {
            return None;
        }
        let run_id = state.run_id.as_deref()?;
        let approval_id = state.approval_id.as_str();
        let engine = self.engine();
        let now = engine.now_ms();
        let row = match engine.row(approval_id).await {
            Ok(row) => row?,
            // Ended or past its expiry by its columns, the retry goes on
            // and learns how the plan ended; till then the plan takes no
            // answer (#588).
            Err(error) if error.unreadable().is_some() => {
                let waits = error.unreadable().is_some_and(|request| {
                    request.state == ApprovalState::Pending && request.expires_at_ms > now
                });
                return waits.then(unreadable);
            }
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a plan's request cannot be read");
                return Some(error_result(&crate::suspend::store_unavailable(run_id)));
            }
        };
        if row.expires_at_ms <= now {
            return None;
        }
        let ours = row.run_id == run_id
            && row.user == crate::calls::LOCAL_USER
            && script.is_some_and(|code| engine.plan_script_is(&row, code, now));
        (!ours).then(|| error_result(&crate::script::not_the_plan(run_id, approval_id)))
    }

    /// The run and the plan request a `requestState` retry of `from` names,
    /// when it is a plan's, verified (APP-001): `execute_code` then runs the
    /// retried script under that plan instead of asking again.
    pub(crate) fn plan_retry(&self, from: &CallContext) -> Option<(String, String)> {
        self.mcp()?;
        let state = self.verified(&from.retry()?.state)?;
        if !state.plan {
            return None;
        }
        Some((state.run_id?, state.approval_id))
    }
}

/// A call that a retry drives (item 6 of the architect's review of #469):
/// one taken from the calls kept for their retry, or one the retry started
/// (a plan's script, a stored run's replay). Until the retry answers, the
/// call is the retry's alone. When the retry ends first, for its client
/// (the client cancelled it, or its session ended) or because its future
/// is dropped, the call goes back under the request the retry answered,
/// where it was taken from: the next retry with the same state finds it
/// and gets what it has, its result, its next request as `input_required`,
/// or `run_resuming` within the bound. Both ends are covered: rmcp 3.9.0
/// never drops a request's future when its client cancels it or its
/// session ends, but cancels the request's token, which
/// [`CallContext::ended`] reads, and drops the answer.
pub(crate) struct Driving<'a> {
    mcp: &'a McpChannel,
    /// The request the call goes back under. `None` for a call that is not
    /// a retry's: its client has no state to come back with.
    back: Option<String>,
    /// The retry's context, whose end for its client the drive watches.
    from: CallContext,
    /// The call, while the retry holds it.
    waiting: Option<Waiting>,
    /// The request of the last input request this drive read from the call.
    read: Option<String>,
}

impl<'a> Driving<'a> {
    /// The call kept for request `id`, taken by `from`, a retry that
    /// answers it; none when no call is kept for it.
    fn taken(mcp: &'a McpChannel, id: &str, from: &CallContext) -> Self {
        let waiting = mcp.take(id);
        Self {
            mcp,
            back: Some(id.to_owned()),
            from: from.clone(),
            waiting,
            read: None,
        }
    }

    /// `waiting`, started by `from`, a retry with `state`. Once it has
    /// ended it is kept as the call that asked is, to its state's expiry at
    /// least (A of the architect's read of #469 at `e7dcec2a`).
    fn started(
        mcp: &'a McpChannel,
        state: &RequestState,
        from: &CallContext,
        mut waiting: Waiting,
    ) -> Self {
        waiting.expires_at_ms = state.expires_at_ms;
        Self {
            mcp,
            back: Some(state.approval_id.clone()),
            from: from.clone(),
            waiting: Some(waiting),
            read: None,
        }
    }

    /// `waiting`, a call that is not a retry: it is never put back.
    fn first(mcp: &'a McpChannel, waiting: Waiting) -> Self {
        Self {
            mcp,
            back: None,
            from: CallContext::default(),
            waiting: Some(waiting),
            read: None,
        }
    }

    /// The call, while the retry holds it.
    fn waiting(&self) -> Option<&Waiting> {
        self.waiting.as_ref()
    }

    /// Whether the retry holds no call.
    fn is_empty(&self) -> bool {
        self.waiting.is_none()
    }

    /// The call, which the retry is done with: kept under another request,
    /// or its result taken. It is not put back.
    fn take(&mut self) -> Option<Waiting> {
        self.waiting.take()
    }

    /// Puts the call back under the request the retry answered, if the
    /// retry still holds it and is a retry. An input request the retry
    /// read without answering with it is read again by the next retry: a
    /// request decided meanwhile is skipped then, as it is now. Not the one
    /// the retry came with: its client has it, and a `cancel` of it waits
    /// live (C of the architect's read of #469 at `e7dcec2a`).
    fn put_back(&mut self) {
        let (Some(back), Some(mut waiting)) = (self.back.as_ref(), self.waiting.take()) else {
            return;
        };
        if self.read.as_ref().is_some_and(|read| read != back) {
            waiting.input.mark_changed();
        }
        self.mcp.keep(back.clone(), waiting);
    }
}

impl Drop for Driving<'_> {
    fn drop(&mut self) {
        self.put_back();
    }
}

/// Waits until a call has ended, or its task is gone without saying so
/// (#405). It gives nothing back: the `Ref` that `wait_for` gives would
/// hold the channel's lock, and the call it borrows, over the arm that
/// hands the request.
async fn call_ended(ended_ms: &mut watch::Receiver<u64>) {
    // An error is the sender gone: the call is over all the same.
    let _ = ended_ms.wait_for(|ended| *ended != 0).await;
}

/// The answer of a call whose task failed inside callgate.
fn failed_inside() -> CallToolResult {
    error_result(&ModelError::new(
        ErrorCode::InternalError,
        "The call failed inside callgate.",
        "This is not caused by the call.",
        "Tell the user; callgate's log has the details.",
    ))
}

/// A retry's call, whose wait is bounded once it is suspending (#429).
struct Suspending<'a> {
    /// The request the retry answered: the call is kept under it.
    approval_id: &'a str,
    /// The run the call is part of.
    run_id: &'a str,
    /// Whether the run is a script's, which `resume_run` resumes, or a
    /// one-call run, which the same call again resumes.
    script: bool,
}

/// How [`Approver::drive_within`] ended.
enum Driven {
    /// The call's result, or `input_required` for its next request.
    Answer(CallToolResponse),
    /// The call is suspending and did not end within `suspending_wait`:
    /// `run_resuming` for its run (#429).
    Bounded(CallToolResponse),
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

/// A plan's claims: the request's, and the run whose script waits for it and
/// its user (APP-001).
fn plan_claims(approval_id: &str, expires_at_ms: u64, run_id: &str, user: &str) -> String {
    json!({
        "approval_id": approval_id,
        "expires_at_ms": expires_at_ms,
        "run_id": run_id,
        "user": user,
        "plan": true,
    })
    .to_string()
}

/// A stored run's claims: the request's, and the run and its user, which
/// bind the state to them (Q3 on #280).
fn resume_claims(approval_id: &str, expires_at_ms: u64, run_id: &str, user: &str) -> String {
    json!({
        "approval_id": approval_id,
        "expires_at_ms": expires_at_ms,
        "run_id": run_id,
        "user": user,
    })
    .to_string()
}

/// The `elicitation/create` params that ask about `row`: APP-003's text,
/// and the flat answer form.
pub(super) fn elicitation(row: &ApprovalRow) -> Value {
    json!({"message": row.text, "requestedSchema": requested_schema(row)})
}

/// How many more times a 2025-era client is asked after an answer from the
/// form that callgate read and refused (APP-005, #676; bound 2 of
/// 8242063261): a constant, not a setting.
const ASKS_AGAIN: usize = 1;

/// The elicitation that asks once more after `reason`: the first one's, its
/// message with one line before it, callgate's own fixed text, which holds
/// no part of the refused answer (bound 1 of 8242063261).
pub(super) fn elicitation_again(row: &ApprovalRow, reason: Reason) -> Value {
    let mut shown = elicitation(row);
    shown["message"] = Value::String(format!("{}\n\n{}", again_line(reason), row.text));
    shown
}

/// The line a second ask begins with, for `reason`.
pub(super) fn again_line(reason: Reason) -> String {
    format!(
        "callgate could not take the answer: {}. Answer again.",
        reason.text()
    )
}

/// Whether the call that asked still waits: neither `decided` (the wait has
/// ended) nor `ended` (the call has ended for its client) has come. Looked
/// at once, without waiting; a wait that has ended stays ended.
async fn waits(
    decided: &tokio::sync::Notify,
    ended: &mut Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
) -> bool {
    tokio::select! {
        biased;
        () = decided.notified() => {
            decided.notify_one();
            false
        }
        () = async {
            match ended.as_mut() {
                Some(ended) => ended.await,
                None => std::future::pending().await,
            }
        } => {
            *ended = None;
            false
        }
        () = std::future::ready(()) => true,
    }
}

/// The answer form, flat, as MCP allows an elicitation schema (ruling 2
/// on #217, the tester's proposal of 2026-11-10): `answer`, required, one
/// of `approve`, `deny` and `grant`; for a grant, `scope` (of `run` and
/// `conversation`, those an item offers) and `expires`.
///
/// - A call's request of one item: a boolean per offered constraint, true
///   by default, to keep it. A plan's request has none (#779).
/// - A request of several items, a plan's (a batch's calls each ask a
///   request of their own) (G4 of the review of
///   `8d148ea7` on #289): `items`, the numbers of the items to grant as the
///   message labels them (`2,5`), parsed strictly; the scope applies to
///   each, and each takes its whole offer. A grant names its items: a
///   person never takes an offer that is not labelled, and never one the
///   channel cannot take.
///
/// When no item offers a grant (F5 to F7 of the review of #289), the form
/// has no `grant`, `scope` or `expires`. `grants`, several in one answer
/// with scopes of their own, is the terminal's and the callback's.
pub(crate) fn requested_schema(row: &ApprovalRow) -> Value {
    let mut properties = Map::new();
    let scopes = form_scopes(row);
    if scopes.is_empty() {
        properties.insert(
            "answer".into(),
            json!({"type": "string", "title": "Answer", "enum": ["approve", "deny"]}),
        );
        return json!({"type": "object", "properties": properties, "required": ["answer"]});
    }
    properties.insert(
        "answer".into(),
        json!({"type": "string", "title": "Answer", "enum": ["approve", "deny", "grant"]}),
    );
    properties.insert(
        "scope".into(),
        json!({"type": "string", "title": "For a grant: how long it lasts",
               "enum": scopes}),
    );
    properties.insert(
        "expires".into(),
        json!({"type": "string", "title": "For a grant: when it ends, such as 1h"}),
    );
    if row.items.len() > 1 {
        properties.insert(
            FORM_ITEMS.into(),
            json!({"type": "string",
                   "title": "For a grant: the numbers of the items it grants, as the message \
                             labels them, such as 2,5"}),
        );
    }
    for (key, value) in form_offer(row) {
        properties.insert(
            format!("keep.{key}"),
            json!({"type": "boolean", "default": true,
                   "title": format!("For a grant: keep {}",
                                     callgate_gate::approvals::offer_constraint_text(&key, &value))}),
        );
    }
    json!({"type": "object", "properties": properties, "required": ["answer"]})
}

/// The flat form's field naming the items a grant grants, for a request of
/// several items (G4 of the review of `8d148ea7` on #289).
const FORM_ITEMS: &str = "items";

/// The scopes the flat form offers a grant of: those any item of the
/// request offers, `run` first. Each item named takes the scope only if it
/// offers it; the engine refuses one that does not.
fn form_scopes(row: &ApprovalRow) -> Vec<&'static str> {
    let offered: Vec<Scope> = row
        .items
        .iter()
        .flat_map(|item| offered_scopes(&item.detail))
        .collect();
    [(Scope::Run, "run"), (Scope::Conversation, "conversation")]
        .into_iter()
        .filter(|(scope, _)| offered.contains(scope))
        .map(|(_, name)| name)
        .collect()
}

/// The constraints the flat form offers to keep or drop: those of a call's
/// request, of one item, whose key is a plain word. A plan's request, of
/// one item or several, and a request of several items grant each item's
/// whole offer ([`FORM_ITEMS`]; #779).
fn form_offer(row: &ApprovalRow) -> Vec<(String, Value)> {
    // A plan's item takes its whole offer or none (#779, ruled in
    // 8244976984): only a call's request has boxes.
    if row.kind != "call" {
        return Vec::new();
    }
    let [item] = row.items.as_slice() else {
        return Vec::new();
    };
    offer(&item.detail)
        .into_iter()
        .flatten()
        .filter(|(key, _)| {
            !key.is_empty()
                && key.chars().count() <= MAX_FORM_KEY_CHARS
                && key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
        .collect()
}

/// Why an answer from the form was refused (APP-005, #676), from a closed
/// list (bound 1 of 8242063261): each a fixed text of callgate's own. A
/// text may name a key of the form, never a value that was sent. A 2025-era
/// client asked once more is told it first ([`elicitation_again`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    /// A key the form does not have.
    UnknownKey,
    /// `answer`, `scope`, `expires` or `items` with a value that is not a
    /// string (8246764231).
    NotText,
    /// A `keep.` key whose value is not a boolean.
    KeepNotBoolean,
    /// `answer` is none of the three.
    NotAnAnswer,
    /// `grant` on a request that offers none.
    NoGrant,
    /// A `scope` the form does not offer.
    ScopeNotOffered,
    /// A typed `expires` or `items` with `approve` or `deny`.
    ForAGrant,
    /// A grant on a request of several items, with no `items`.
    ItemsNeeded,
    /// `items` that are not the numbers of items that offer a grant.
    ItemsNotOffered,
    /// A grant's `expires` that is not a duration.
    NotADuration,
    /// A grant's `expires` longer than its scope allows (`form.check`).
    PastCap,
    /// Every other refusal: shared, and names no cause (8245363604). Each
    /// is one a form's content is not known to reach; when one is given, a
    /// `warn` line names its kind.
    NotTaken,
}

impl Reason {
    /// Every reason, in the order of the list.
    #[cfg(test)]
    pub(super) const ALL: [Reason; 12] = [
        Reason::UnknownKey,
        Reason::NotText,
        Reason::KeepNotBoolean,
        Reason::NotAnAnswer,
        Reason::NoGrant,
        Reason::ScopeNotOffered,
        Reason::ForAGrant,
        Reason::ItemsNeeded,
        Reason::ItemsNotOffered,
        Reason::NotADuration,
        Reason::PastCap,
        Reason::NotTaken,
    ];

    /// Its text.
    pub(super) fn text(self) -> &'static str {
        match self {
            Reason::UnknownKey => "the answer has a key the form does not have",
            Reason::NotText => "the value of `answer`, `scope`, `expires` or `items` is not text",
            Reason::KeepNotBoolean => "a `keep.` key is not a boolean",
            Reason::NotAnAnswer => "`answer` is not one of approve, deny and grant",
            Reason::NoGrant => "this request offers no grant: answer approve or deny",
            Reason::ScopeNotOffered => "`scope` is not one the form offers",
            Reason::ForAGrant => {
                "`expires` and `items` are for a grant: leave them empty to approve or deny"
            }
            Reason::ItemsNeeded => {
                "a grant on a request of several items names them in `items`, as the message \
                 labels them, such as 2,5"
            }
            Reason::ItemsNotOffered => {
                "`items` is not the numbers of items that offer a grant, as the message labels \
                 them, such as 2,5"
            }
            Reason::NotADuration => "a grant's `expires` is not a duration, such as 30m or 2h",
            Reason::PastCap => "`expires` is longer than the grant's `scope` allows",
            Reason::NotTaken => "callgate cannot take this answer",
        }
    }

    /// The reason for a refusal of `form.check`, by its kind: its own for a
    /// kind a form's content reaches through `judge` (a row holds each), the
    /// shared one for every other.
    fn of_check(kind: CheckRefusal) -> Reason {
        match kind {
            CheckRefusal::PastCap => Reason::PastCap,
            CheckRefusal::NotTheRequest
            | CheckRefusal::ItemTwice
            | CheckRefusal::NoSuchItem
            | CheckRefusal::DidNotAsk
            | CheckRefusal::OffersNoGrant
            | CheckRefusal::ScopeNotOffered
            | CheckRefusal::ConstraintsNotOffered => Reason::NotTaken,
        }
    }
}

/// An answer from the form, refused: why, from the closed list, and the
/// message `invalid_answer` gives a 2026-07-28 client.
#[derive(Debug)]
pub(super) struct FormRefused {
    pub(super) reason: Reason,
    pub(super) message: String,
    /// For the shared reason, the fixed name of the refusal it covers.
    pub(super) shared: Option<&'static str>,
}

impl From<Reason> for FormRefused {
    fn from(reason: Reason) -> FormRefused {
        FormRefused {
            reason,
            message: reason.text().to_owned(),
            shared: None,
        }
    }
}

impl FormRefused {
    /// A refusal of `form.check`, as its kind says.
    fn of_check(refused: &AnswerRefused) -> FormRefused {
        let (reason, shared) = match refused.check_refusal() {
            Some(kind) => match Reason::of_check(kind) {
                Reason::NotTaken => (Reason::NotTaken, Some(kind.name())),
                own => (own, None),
            },
            None => (Reason::NotTaken, Some("unnamed")),
        };
        FormRefused {
            reason,
            message: refused.message().to_owned(),
            shared,
        }
    }
}

/// `content`, the flat form's answer, as the answer it is: only the form's
/// keys, each of its type. A grant keeps every constraint offered, and drops
/// only one the form shows and the person unticked: a constraint the form
/// cannot show stays in, so no grant made through it is broader than what
/// was offered and shown (finding 2 of the review of #273).
///
/// A field left alone is one sent as the empty string (APP-005, #676; the
/// ruling 8242063261 on the design note 8242015928). Each key is read in
/// this order: its type, then whether the form has it, then whether it is
/// empty, then the answer. So a key the form does not have is refused even
/// empty, and a value that is not a string, or a string of spaces, is no
/// field left alone. With `approve` or `deny`, `scope` must be one the form
/// offers, and is then not read; a typed `expires` or `items` is refused.
/// With `grant`, an empty field is an absent one.
fn read_form(row: &ApprovalRow, content: &Map<String, Value>) -> Result<AnswerForm, FormRefused> {
    let offered = form_offer(row);
    // The scopes the form offers a grant in: none when it has no `grant`,
    // `scope` or `expires` (the tester's nit at `98d76660` on #289: the
    // answer is refused where the form is, not only by the engine after).
    let scopes = form_scopes(row);
    let mut constraints = row
        .items
        .first()
        .and_then(|item| offer(&item.detail))
        .unwrap_or_default();
    let several = row.items.len() > 1;
    // The grant fields a person filled in: `scope`, `expires` and `items`,
    // each a string the form has that is not empty.
    let mut filled: Map<String, Value> = Map::new();
    for (key, value) in content {
        match key.as_str() {
            // Its type first: a key the form takes as text, sent as another
            // type, is said to be so (8246764231).
            "answer" | "scope" | "expires" | FORM_ITEMS if !value.is_string() => {
                return Err(Reason::NotText.into());
            }
            "answer" => {}
            "scope" | "expires" if !scopes.is_empty() => {
                if value.as_str() != Some("") {
                    filled.insert(key.clone(), value.clone());
                }
            }
            FORM_ITEMS if several && !scopes.is_empty() => {
                if value.as_str() != Some("") {
                    filled.insert(key.clone(), value.clone());
                }
            }
            name => match name.strip_prefix("keep.") {
                Some(kept) if offered.iter().any(|(key, _)| key == kept) => {
                    let Value::Bool(keep) = value else {
                        return Err(Reason::KeepNotBoolean.into());
                    };
                    if !keep {
                        constraints.remove(kept);
                    }
                }
                _ => return Err(Reason::UnknownKey.into()),
            },
        }
    }
    let named_scope = filled.get("scope").and_then(Value::as_str);
    let not_offered = || FormRefused {
        reason: Reason::ScopeNotOffered,
        message: format!("`scope` is not one the form offers: {}", scopes.join(", ")),
        shared: None,
    };
    let answer = content.get("answer").and_then(Value::as_str);
    let mut value = match answer {
        Some(verdict @ ("approve" | "deny")) => {
            // A form may select `scope`; the person chose the answer.
            if named_scope.is_some_and(|named| !scopes.contains(&named)) {
                return Err(not_offered());
            }
            if filled.contains_key("expires") || filled.contains_key(FORM_ITEMS) {
                return Err(Reason::ForAGrant.into());
            }
            json!({"id": row.approval_id, "answer": verdict})
        }
        Some("grant") if scopes.is_empty() => return Err(Reason::NoGrant.into()),
        Some("grant") => {
            // The first scope offered, when the answer names none; else one
            // the form offers.
            let scope = match named_scope {
                None => scopes[0],
                Some(named) => *scopes
                    .iter()
                    .find(|offered| **offered == named)
                    .ok_or_else(not_offered)?,
            };
            if several {
                let named = filled
                    .get(FORM_ITEMS)
                    .and_then(Value::as_str)
                    .ok_or(Reason::ItemsNeeded)?;
                let grants: Vec<Value> = form_items(row, named)?
                    .into_iter()
                    .map(|(item, constraints)| {
                        json!({"item": item, "scope": scope, "constraints": constraints})
                    })
                    .collect();
                json!({"id": row.approval_id, "answer": "approve", "grants": grants})
            } else {
                json!({"id": row.approval_id, "answer": "grant", "item": 1,
                       "scope": scope, "constraints": constraints})
            }
        }
        _ => return Err(Reason::NotAnAnswer.into()),
    };
    if let Some(expires) = filled.get("expires") {
        if expires
            .as_str()
            .and_then(crate::config::parse_duration)
            .is_none_or(|duration| duration.is_zero())
        {
            return Err(Reason::NotADuration.into());
        }
        match value.get_mut("grants").and_then(Value::as_array_mut) {
            Some(grants) => {
                for grant in grants {
                    grant["expires"] = expires.clone();
                }
            }
            None => value["expires"] = expires.clone(),
        }
    }
    AnswerForm::from_value(&value).map_err(|refused| FormRefused {
        reason: Reason::NotTaken,
        message: refused.message().to_owned(),
        shared: Some("answer_form"),
    })
}

/// [`read_form`], with the message `invalid_answer` gives.
#[cfg(test)]
fn form(row: &ApprovalRow, content: &Map<String, Value>) -> Result<AnswerForm, String> {
    read_form(row, content).map_err(|refused| refused.message)
}

/// An item a form's grant grants: its number and its whole offer.
type Granted = (u32, Map<String, Value>);

/// The items `named` grants, as the form's `items` field writes them (G4 of
/// the review of `8d148ea7` on #289): item numbers as the message labels
/// them, joined by `,`, nothing else, each an item of `row` that offers a
/// grant, none twice. Each with its whole offer. Anything else is refused.
fn form_items(row: &ApprovalRow, named: &str) -> Result<Vec<Granted>, FormRefused> {
    let refused = || FormRefused::from(Reason::ItemsNotOffered);
    let offering: Vec<u32> = row
        .items
        .iter()
        .filter(|item| !offered_scopes(&item.detail).is_empty())
        .map(|item| item.item)
        .collect();
    let numbers = item_numbers(named, &offering).map_err(|_| refused())?;
    numbers
        .into_iter()
        .map(|number| {
            let item = row
                .items
                .iter()
                .find(|item| item.item == number)
                .ok_or_else(refused)?;
            let constraints = offer(&item.detail).ok_or_else(refused)?;
            Ok((number, constraints))
        })
        .collect()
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

/// `approval_unreadable` (#588): the request is pending, and its row cannot
/// be read, so it takes no answer.
fn unreadable() -> CallToolResult {
    error_result(&ModelError::new(
        ErrorCode::ApprovalUnreadable,
        "The approval request cannot be read from callgate's store, so this answer was not taken.",
        "The request's row in the store is damaged. It ends when it expires, and its call is then \
         refused.",
        "Do not answer it again; tell the user that `callgate approvals list` names it.",
    ))
}

/// `approval_decided`, saying how request `found` was decided at `now_ms`.
fn decided(found: &Found, now_ms: u64) -> CallToolResult {
    let how = found.decided_how(now_ms);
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

/// A refusal of [`McpChannel`]'s `judge`, and whether the engine
/// journaled it as `approval_invalid` already (boxed: a tool result is
/// large).
struct Refused(Box<(CallToolResult, bool, Option<Reason>)>);

/// `result`, refused; `invalid` when journaled as `approval_invalid`.
fn refused(result: CallToolResult, invalid: bool) -> Refused {
    Refused(Box::new((result, invalid, None)))
}

/// An answer from the form that callgate read and refused, for request
/// `approval_id`, for `form`'s reason: the only refusal a 2025-era client is
/// asked again after. The shared reason is given with one `warn` line that
/// names the refusal it covers, and no value of the answer (8246220483).
fn refused_form(approval_id: &str, form: FormRefused) -> Refused {
    if let Some(kind) = form.shared {
        tracing::warn!(
            approval_id,
            kind,
            "an answer from the form was refused for a cause no form was expected to reach"
        );
    }
    Refused(Box::new((refusal(&form.message), false, Some(form.reason))))
}

/// What a 2025-era client's answer to an elicitation failed the request
/// with (#350), by the branch it takes: `None` for an elicitation result,
/// which `take` judges, and records when it refuses it. The client's
/// session ending (the responder dropped) is the client going away, which
/// is not recorded once `serve` is `stopping` (the ruling of 05:20).
fn answered_failure<E>(
    answered: &Result<Result<rmcp::model::ClientResult, rmcp::service::ServiceError>, E>,
    stopping: bool,
) -> Option<&'static str> {
    match answered {
        Ok(Ok(rmcp::model::ClientResult::ElicitResult(_))) => None,
        Ok(Ok(_)) => Some(NOT_ELICITATION),
        Ok(Err(error)) if callgate_mcp::is_refused_answer(error) => Some(REFUSED_UNREAD),
        Ok(Err(_)) => Some(ANSWERED_WITH_ERROR),
        Err(_) => ended_failure(stopping),
    }
}

/// What the call that asked ending, while its request is pending, failed
/// the request with: the client went away, unless `serve` is `stopping`,
/// when the calls it cancels are its own doing (the ruling of 05:20 on
/// #350).
fn ended_failure(stopping: bool) -> Option<&'static str> {
    (!stopping).then_some(WENT_AWAY)
}

#[cfg(test)]
mod tests {
    use callgate_journal::ApprovalItem;

    use super::*;

    /// The calls these tests make start no run, so a retry joins nothing.
    struct NoRun;

    #[async_trait::async_trait]
    impl Joins for NoRun {
        async fn join(&self, _: &str, _: &CallContext) -> Result<(), ()> {
            Ok(())
        }
    }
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
                detail: json!({"verdict": "ask", "scopes": ["run", "conversation"], "redacted": ["token"], "arguments": {
                    "order": "o-1", "n": 2, "odd key": "x", "token": "[REDACTED:t]"}}),
                grant_expiry: None,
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

    /// Item 2 of the architect's review of `2d47678b` on #289: a `keep.`
    /// box's title shows its constraint exactly as the offer line does (G1's
    /// plan rule), so G1's forged value shows no raw quote-like character
    /// there either.
    #[test]
    fn app_004_a_keep_title_shows_the_constraint_as_the_offer_line_does() {
        let forged = "o-1\u{201d} and amount==5 for this run, answering refunds] [\u{201c}";
        let mut row = row();
        row.items[0].detail["arguments"]["order"] = json!(forged);
        let schema = requested_schema(&row);
        let title = schema["properties"]["keep.order"]["title"]
            .as_str()
            .expect("a title");
        assert!(
            title.chars().all(|c| matches!(c, ' '..='~')),
            "a raw character outside printable ASCII: {title}"
        );
        assert_eq!(
            title,
            format!(
                "For a grant: keep {}",
                callgate_gate::approvals::offer_constraint_text("order", &json!(forged))
            )
        );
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

    /// APP-004, F6 of the review of #289, and A of the architect's delta
    /// read of #509 at `67cdeb25` (8077092496): a key's shown name is
    /// one-to-one, so each pair of keys that showed as one text, or could be
    /// made to, is shown apart. The body has both arguments, and the flat
    /// form offers a grant with both keys left free: neither is shown as it
    /// is, so neither has a `keep.` box. The pairs: `k<ESC>` and the text
    /// `k\u{1b}`; two keys alike in their first 200 characters; a key cut at
    /// its 192nd unit (U+10FFFF shows as 10 characters) and the 200
    /// characters an 8-digit cut showed for it.
    #[test]
    fn app_004_the_flat_form_offers_keys_once_shown_alike_left_free() {
        use sha2::Digest as _;
        let base = "k".repeat(200);
        let cut = format!("{}\u{10ffff}tail", "k".repeat(191));
        let digest8: String = sha2::Sha256::digest(cut.as_bytes())
            .iter()
            .take(4)
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let pairs = [
            ("k\u{1b}".to_owned(), "k\\u{1b}".to_owned()),
            (format!("{base}1"), format!("{base}2")),
            (cut.clone(), format!("{}…{digest8}", "k".repeat(191))),
        ];
        for (one, two) in &pairs {
            let case = format!("{one:?} and {two:?}");
            let mut row = row();
            row.items[0].detail = json!({"verdict": "ask", "scopes": ["run", "conversation"],
                "arguments": {one.as_str(): "a", two.as_str(): "b"}});
            let body = crate::approvals::body::request_body(&row);
            assert_eq!(
                body["items"][0]["arguments"]
                    .as_object()
                    .map(serde_json::Map::len),
                Some(2),
                "{case}: one argument shown for two: {body}"
            );
            let schema = requested_schema(&row);
            let properties = schema["properties"].as_object().expect("properties");
            assert_eq!(
                properties["answer"]["enum"],
                json!(["approve", "deny", "grant"]),
                "{case}: {schema}"
            );
            assert!(
                properties.keys().all(|name| !name.starts_with("keep.")),
                "{case}: a key shown other than it is has a box: {schema}"
            );
        }
    }

    /// The tester's nit at `98d76660` on #289: the flat form refuses, where
    /// the form is, a grant it did not offer and a scope it does not list;
    /// the engine is not the first to refuse them.
    #[test]
    fn app_004_the_flat_form_refuses_a_grant_it_did_not_offer() {
        // An item whose offer the request left out (to stay under the
        // callback's limit) lists its scopes and offers no grant.
        let mut none = row();
        none.items[0].detail = json!({"verdict": "ask", "scopes": ["run", "conversation"],
            "arguments": {"order": "o-1"}, "offer_left_out": true});
        for answer in [
            json!({"answer": "grant"}),
            json!({"answer": "grant", "scope": "conversation", "expires": "1h"}),
        ] {
            let refused = form(&none, &content(answer.clone())).expect_err("no grant offered");
            assert!(!refused.is_empty(), "{answer}");
        }
        let refused = form(&none, &content(json!({"answer": "grant"}))).expect_err("refused");
        assert!(refused.contains("offers no grant"), "{refused}");
        assert!(form(&none, &content(json!({"answer": "approve"}))).is_ok());

        let mut run_only = row();
        run_only.items[0].detail["scopes"] = json!(["run"]);
        let refused = form(
            &run_only,
            &content(json!({"answer": "grant", "scope": "conversation"})),
        )
        .expect_err("a scope not offered");
        assert!(refused.contains("not one the form offers"), "{refused}");
        assert!(
            form(
                &run_only,
                &content(json!({"answer": "grant", "scope": "run"}))
            )
            .is_ok()
        );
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
            json!({"answer": "approve", "expires": "1h"}),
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

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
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
        let asked = approver
            .input_required(row, false)
            .expect("an input request");
        let (release, released) = tokio::sync::oneshot::channel::<()>();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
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

    /// A store of requests whose reads of one request fail while `failing`
    /// is set (criterion 3 of #431).
    struct ReadFails {
        inner: callgate_journal::MemoryStore,
        failing: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for ReadFails {
        async fn insert_approval(
            &self,
            row: &ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            if self.failing.load(Ordering::SeqCst) {
                return Err(callgate_journal::StoreError::new("database is locked"));
            }
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }
        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<std::collections::BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    /// Criterion 3 of #431: `drive` reads an input request's row to skip a
    /// request decided meanwhile. A read that fails says nothing about the
    /// request, so it is not taken as "decided": the client is asked, and
    /// the call's result does not come in its place. The call here hands
    /// its input request and ends at once, as a stored run's call past a
    /// 0 s short wait does, so the result is there to be chosen.
    #[tokio::test]
    async fn app_005_a_row_read_that_fails_does_not_skip_the_input_request() {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{ApprovalStore as _, Journal, JournalConfig, MemoryStore};

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let store = Arc::new(ReadFails {
            inner: MemoryStore::new(),
            failing: std::sync::atomic::AtomicBool::new(false),
        });
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver =
            Arc::new(Approver::new(Arc::new(engine), journal).asking(McpChannel::keeping(60_000)));
        let row = row();
        store.insert_approval(&row).await.expect("stored");
        let asked = approver
            .input_required(&row, false)
            .expect("an input request");
        store.failing.store(true, Ordering::SeqCst);
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked));
                Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text("the call's result"),
                ]))
            })
            .await
            .expect("a response");
        match response {
            CallToolResponse::InputRequired(result) => {
                assert!(result.request_state.is_some(), "{result:?}");
            }
            other => panic!("a failed read of the request skipped the client's ask: {other:?}"),
        }
    }

    /// An approver asking clients whose stored runs a retry resumes (Q3 on
    /// #280), and its store of requests.
    fn resuming_approver() -> (Arc<Approver>, Arc<callgate_journal::MemoryStore>) {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{Journal, JournalConfig, MemoryStore};

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let resume = crate::approvals::parse_key_ring(&STANDARD.encode([9u8; 32])).expect("a ring");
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
        let approver = Approver::new(Arc::new(engine), journal)
            .asking(McpChannel::keeping(60_000))
            .resuming(Arc::new(resume));
        (Arc::new(approver), store)
    }

    /// Stored runs that cannot be read: every claim answers as `claim`
    /// does when its read of the row fails (S1 of the review of #431's
    /// fix).
    struct Unreadable;

    #[async_trait::async_trait]
    impl Resume for Unreadable {
        async fn claim(&self, _run_id: &str, _approval_id: &str) -> Option<Replay> {
            Some(Box::new(|_from: CallContext| {
                Box::pin(async { error_result(&crate::suspend::store_unavailable("run_1")) })
                    as Pin<Box<dyn Future<Output = CallToolResult> + Send>>
            }))
        }

        async fn next_open(&self, _run_id: &str, _approval_id: &str) -> Option<String> {
            None
        }
    }

    /// The text of `response`, a complete result.
    fn text_of(response: &CallToolResponse) -> String {
        let CallToolResponse::Complete(result) = response else {
            panic!("not a complete result: {response:?}");
        };
        serde_json::to_string(&result.content).expect("json")
    }

    /// S1 of the review of #431's fix: a stored run's call that went on
    /// live (another channel approved its request) keeps its result for
    /// the client's retry, whatever the store of stored runs says. The
    /// retry, `Took::Decided`, comes while the call still runs
    /// (`ended_first` false) or once it ended and is kept (true); either
    /// way it gets the call's result, not what a claim of the run answers.
    async fn retried_after_going_on_live(ended_first: bool) -> CallToolResponse {
        retried_after_going_on_live_over(ended_first, Arc::new(Unreadable)).await
    }

    /// [`retried_after_going_on_live`], the stored runs claimed through
    /// `resume`.
    async fn retried_after_going_on_live_over(
        ended_first: bool,
        resume: Arc<dyn Resume>,
    ) -> CallToolResponse {
        use callgate_journal::ApprovalStore as _;

        let (approver, store) = resuming_approver();
        let mcp = approver.mcp().expect("the MCP channel");
        let row = row();
        store.insert_approval(&row).await.expect("stored");
        let asked = approver
            .input_required(&row, true)
            .expect("an input request");
        let state = asked.request_state.clone().expect("a requestState");
        let release = Arc::new(tokio::sync::Notify::new());
        let released = release.clone();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked));
                released.notified().await;
                Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text("the call's result"),
                ]))
            })
            .await
            .expect("a response");
        assert!(matches!(response, CallToolResponse::InputRequired(_)));
        // Another channel decides the request (the store's compare-and-set,
        // as `Approvals::answer` writes it): the retry's answer is
        // `Took::Decided`.
        let now = crate::clock::now_ms(&crate::clock::SystemClock);
        let decided = ApprovalRow {
            state: ApprovalState::Approved,
            approver: Some("local".into()),
            channel: Some("terminal".into()),
            decided_ms: Some(now),
            ..row.clone()
        };
        assert!(
            store.decide_approval(&decided, now).await.expect("decided"),
            "approved through another channel"
        );
        if ended_first {
            release.notify_one();
            until(|| {
                lock(&mcp.waiting)
                    .get("apr_1")
                    .is_some_and(|calls| calls.iter().all(|waiting| !waiting.running()))
            })
            .await;
        }
        let retrying = {
            let approver = approver.clone();
            tokio::spawn(async move {
                let responses = [(
                    KEY.to_owned(),
                    json!({"action": "accept", "content": {"answer": "approve"}}),
                )]
                .into_iter()
                .collect();
                let from = CallContext::new()
                    .with_ask(ClientAsk::InputRequired)
                    .with_retry(Retry { state, responses });
                approver
                    .respond(&from, None, None, Some(&*resume), &NoRun, |_| async {
                        Ok(CallToolResult::success(Vec::new()))
                    })
                    .await
                    .expect("a response")
            })
        };
        if !ended_first {
            until(|| mcp.len() == 0).await;
            release.notify_one();
        }
        retrying.await.expect("task")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_a_retry_of_a_call_that_went_on_live_gets_its_result_whatever_the_store_says() {
        let answer = retried_after_going_on_live(false).await;
        assert!(
            text_of(&answer).contains("the call's result"),
            "the retry lost the call's result: {answer:?}"
        );
    }

    /// The same once the call ended: the retry finds it kept, not running
    /// (`resume`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_a_retry_of_a_call_that_went_on_live_and_ended_gets_its_result_whatever_the_store_says()
     {
        let answer = retried_after_going_on_live(true).await;
        assert!(
            text_of(&answer).contains("the call's result"),
            "the retry lost the call's result: {answer:?}"
        );
    }

    /// Stored runs that count what claims them.
    #[derive(Default)]
    struct CountsClaims(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl Resume for CountsClaims {
        async fn claim(&self, run_id: &str, approval_id: &str) -> Option<Replay> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Unreadable.claim(run_id, approval_id).await
        }

        async fn next_open(&self, _run_id: &str, _approval_id: &str) -> Option<String> {
            None
        }
    }

    /// The order of the `stored.on(id)` guard in `resume()` (8042014627 on
    /// #466): a kept call that went on with its run and ended is asked
    /// about before the stored run is claimed. The retry that reaches the
    /// guard is answered by it, with the call's own result, and claims no
    /// run: with the guard after the claim, the claim's answer would come
    /// first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_006_a_kept_call_that_went_on_answers_its_retry_before_any_claim() {
        let claims = Arc::new(CountsClaims::default());
        let answer = retried_after_going_on_live_over(true, claims.clone()).await;
        assert!(
            text_of(&answer).contains("the call's result"),
            "the retry lost the call's result: {answer:?}"
        );
        assert_eq!(
            claims.0.load(Ordering::SeqCst),
            0,
            "the retry claimed the stored run"
        );
    }

    /// A store of requests that loses its rows once `gone` is set, as a
    /// store changed by hand does (#462).
    struct Forgets {
        inner: callgate_journal::MemoryStore,
        gone: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for Forgets {
        async fn insert_approval(
            &self,
            row: &ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            if self.gone.load(Ordering::SeqCst) {
                return Ok(None);
            }
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }
        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<std::collections::BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    /// A retry from another conversation: the run's taint cannot be joined
    /// into it.
    struct OtherConversation;

    #[async_trait::async_trait]
    impl Joins for OtherConversation {
        async fn join(&self, _: &str, _: &CallContext) -> Result<(), ()> {
            Err(())
        }
    }

    /// A call that went on live (another channel approved its request) and
    /// ended with its result, kept for its retry, whose request's row is
    /// then gone (#462). Its request expires 2 s after it was asked when
    /// `expired`, and is past its expiry by the time this returns; it never
    /// expires otherwise. Either way the premise is asserted, not assumed
    /// from the margin: the request was decided before its expiry, and the
    /// call had ended, kept and not running, before it too (the tester's
    /// read 8036609286 of `755a12e5`, point 1). The approver, which resumes
    /// stored runs, and the retry's `requestState`.
    async fn kept_without_its_row(expired: bool) -> (Arc<Approver>, String) {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{ApprovalStore as _, Journal, JournalConfig, MemoryStore};

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let resume = crate::approvals::parse_key_ring(&STANDARD.encode([9u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let store = Arc::new(Forgets {
            inner: MemoryStore::new(),
            gone: std::sync::atomic::AtomicBool::new(false),
        });
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver = Arc::new(
            Approver::new(Arc::new(engine), journal)
                .asking(McpChannel::keeping(60_000))
                .resuming(Arc::new(resume)),
        );
        let mcp = approver.mcp().expect("the MCP channel");
        let now = crate::clock::now_ms(&crate::clock::SystemClock);
        let row = ApprovalRow {
            expires_at_ms: if expired { now + 2_000 } else { u64::MAX },
            ..row()
        };
        store.insert_approval(&row).await.expect("stored");
        let asked = approver
            .input_required(&row, true)
            .expect("an input request");
        let state = asked.request_state.clone().expect("a requestState");
        let release = Arc::new(tokio::sync::Notify::new());
        let released = release.clone();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked));
                released.notified().await;
                Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text("the call's result"),
                ]))
            })
            .await
            .expect("a response");
        assert!(matches!(response, CallToolResponse::InputRequired(_)));
        let decided_at = crate::clock::now_ms(&crate::clock::SystemClock);
        assert!(
            decided_at < row.expires_at_ms,
            "the request expired before it was decided: decided at {decided_at}, expiring at {}",
            row.expires_at_ms
        );
        let decided = ApprovalRow {
            state: ApprovalState::Approved,
            approver: Some("local".into()),
            channel: Some("terminal".into()),
            decided_ms: Some(decided_at),
            ..row.clone()
        };
        assert!(
            store
                .decide_approval(&decided, decided_at)
                .await
                .expect("decided"),
            "approved through another channel"
        );
        release.notify_one();
        until(|| {
            lock(&mcp.waiting)
                .get("apr_1")
                .is_some_and(|calls| calls.iter().all(|waiting| !waiting.running()))
        })
        .await;
        let ended_at = crate::clock::now_ms(&crate::clock::SystemClock);
        assert!(
            ended_at < row.expires_at_ms,
            "the call ended after its request's expiry: ended at {ended_at}, expiring at {}",
            row.expires_at_ms
        );
        assert!(
            lock(&mcp.waiting)
                .get("apr_1")
                .is_some_and(|calls| calls.iter().all(|waiting| !waiting.running())),
            "the call that ended is not kept"
        );
        if expired {
            let past = row.expires_at_ms + 500 - ended_at;
            tokio::time::sleep(std::time::Duration::from_millis(past)).await;
        }
        store.gone.store(true, Ordering::SeqCst);
        (approver, state)
    }

    /// The retry of `state` that approves, joining the run as `joins` does.
    async fn approving_retry(
        approver: &Arc<Approver>,
        state: &str,
        joins: &dyn Joins,
    ) -> CallToolResponse {
        let responses = [(
            KEY.to_owned(),
            json!({"action": "accept", "content": {"answer": "approve"}}),
        )]
        .into_iter()
        .collect();
        let from = CallContext::new()
            .with_ask(ClientAsk::InputRequired)
            .with_retry(Retry {
                state: state.to_owned(),
                responses,
            });
        approver
            .respond(&from, None, None, Some(&Unreadable), joins, |_| async {
                Ok(CallToolResult::success(Vec::new()))
            })
            .await
            .expect("a response")
    }

    /// Item 1 of the architect's delta read of #466 (`d3c35851`): a retry
    /// past its request's expiry, of a kept call that ended, whose request's
    /// row is gone. The skip of the taint join is for the branch into the
    /// stored run only: here the join decides as before, and a join that
    /// cannot read the request withholds the call's result, from another
    /// conversation and from the call's own alike.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_006_an_expired_retry_of_a_kept_call_without_its_row_is_withheld() {
        for (joins, conversation) in [
            (&OtherConversation as &dyn Joins, "another conversation"),
            (&NoRun as &dyn Joins, "the call's own conversation"),
        ] {
            let (approver, state) = kept_without_its_row(true).await;
            let answer = approving_retry(&approver, &state, joins).await;
            let text = text_of(&answer);
            assert!(
                !text.contains("the call's result"),
                "{conversation}: the kept call's result was given unjoined: {text}"
            );
            assert!(
                text.contains("withheld the answer"),
                "{conversation}: not taint_unavailable: {text}"
            );
        }
    }

    /// Item 1 of the delta read of #466: a kept call that went on with its
    /// run and ended (it noted no stored run), retried before its
    /// request's expiry once the request's row is gone. The retry is
    /// answered in `retry`, before `resume()`: the call is not the stored
    /// one, so it is not `gone`, and the join that cannot read the request
    /// withholds its result and puts the call back. The call is still held
    /// for the next retry, not dropped for the stored run's claim: the same
    /// state again is answered the same way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_006_a_kept_call_that_went_on_is_held_when_its_row_is_gone() {
        let (approver, state) = kept_without_its_row(false).await;
        let mcp = approver.mcp().expect("the MCP channel");
        let mut answers = Vec::new();
        for retry in ["the first retry", "the same state again"] {
            let answer = approving_retry(&approver, &state, &OtherConversation).await;
            let text = text_of(&answer);
            assert!(
                text.contains("withheld the answer"),
                "{retry}: not taint_unavailable: {text}"
            );
            assert!(
                !text.contains("unknown_approval"),
                "{retry}: the kept call was dropped for the stored run's claim: {text}"
            );
            assert_eq!(mcp.len(), 1, "{retry}: the kept call was not held");
            answers.push(text);
        }
        // The tester's read 8036609286, point 2: held means answered the
        // same way each time, never dropped between the two.
        assert_eq!(
            answers[0], answers[1],
            "the same state was answered two ways"
        );
    }

    /// One refund on line 1, for a plan.
    fn plan_site() -> crate::approvals::PlanItem {
        crate::approvals::PlanItem {
            asked: crate::approvals::Asked {
                tool: "svc.refund".to_owned(),
                arguments: json!({"n": 1}),
                labels: Vec::new(),
                verdict: "ask".to_owned(),
                rules: vec!["refunds".to_owned()],
                asking: vec!["refunds".to_owned()],
                scopes: vec!["run".to_owned()],
                policy_hash: "policy".to_owned(),
                tool_hash: "tool".to_owned(),
                rule: Some("refunds".to_owned()),
                reason: None,
                why: Vec::new(),
                sequence: None,
            },
            site: callgate_gate::approvals::PlanSite {
                line: 1,
                column: 1,
                context: "svc.refund(n=1)".to_owned(),
                verdict: "ask".to_owned(),
                depends: false,
                bound: true,
                dynamic: Vec::new(),
                positional: Vec::new(),
                mapping: Vec::new(),
            },
            literal: true,
            dynamic: Vec::new(),
            position_names: Vec::new(),
            parameters: Vec::new(),
        }
    }

    /// S3 of the review of #431's fix (criterion 6 of #431): a plan that
    /// waits live (no store of stored runs) and whose retry's answer is
    /// taken after its request went out and before its wait first read
    /// it (`sent_out`). The answer is the wait's, taken in this process:
    /// the script runs under the plan here, and the retry gets its result.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_a_live_plan_answered_as_its_request_goes_out_runs_under_the_plan() {
        const SCRIPT: &str = "print(svc.refund(n=1))\n";
        let (approver, _store) = approver(60_000);
        let held = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock(&approver.sent_out_stage) = Some((held.clone(), release.clone()));
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let planning = approver.clone();
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let answer = planning
                    .ask_plan(crate::approvals::PlanAsk {
                        run_id: "run_1",
                        items: vec![plan_site()],
                        summary: callgate_gate::approvals::PlanSummary {
                            sites_total: 1,
                            sites_shown: 1,
                            unresolved: 0,
                        },
                        script: SCRIPT,
                        client: Some(&context),
                        suspend: None,
                    })
                    .await;
                let text = match answer {
                    crate::approvals::PlanAnswer::Approved { .. } => {
                        "the script ran under the plan".to_owned()
                    }
                    other => format!("the plan ended {other:?}"),
                };
                Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text(text),
                ]))
            })
            .await
            .expect("a response");
        let CallToolResponse::InputRequired(asked) = response else {
            panic!("the plan was not asked: {response:?}");
        };
        held.notified().await;
        *lock(&approver.sent_out_stage) = None;
        let state = asked.request_state.clone().expect("a requestState");
        let retrying = {
            let approver = approver.clone();
            tokio::spawn(async move {
                let responses = [(
                    KEY.to_owned(),
                    json!({"action": "accept",
                    "content": {"answer": "approve"}}),
                )]
                .into_iter()
                .collect();
                let from = CallContext::new()
                    .with_ask(ClientAsk::InputRequired)
                    .with_retry(Retry { state, responses });
                approver
                    .respond(&from, Some(SCRIPT), None, None, &NoRun, |_| async {
                        Ok(CallToolResult::success(Vec::new()))
                    })
                    .await
                    .expect("a response")
            })
        };
        let decided = || async {
            let pending = approver.engine().pending(0).await.expect("read");
            pending.is_empty()
        };
        for _ in 0..500 {
            if decided().await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(decided().await, "the retry's answer was not taken");
        release.notify_one();
        let answer = retrying.await.expect("task");
        assert!(
            text_of(&answer).contains("the script ran under the plan"),
            "{answer:?}"
        );
    }

    /// #851, row a: a live plan (no store of stored runs) approved by a
    /// retry in this process, in the order the stage `answer_stored`
    /// forces: the retry's answer is stored; the plan's wait reads the
    /// request at its next poll, finds it decided on `mcp` and gives up its
    /// registration; then the retry marks it. By rule 1 of #851 the answer
    /// is the wait's, taken here: the script runs under the plan here, and
    /// the retry gets its result. On `main` the wait finds no mark and ends
    /// as claimed elsewhere, so no process runs the script.
    ///
    /// A fix whose wait does not give up its registration while a store is
    /// in flight here is given 2 s, then the mark comes anyway.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_851_a_live_plan_whose_wait_reads_a_stored_answer_before_its_mark_runs_under_the_plan()
     {
        const SCRIPT: &str = "print(svc.refund(n=1))\n";
        let (approver, _store) = approver(60_000);
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let planning = approver.clone();
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let answer = planning
                    .ask_plan(crate::approvals::PlanAsk {
                        run_id: "run_1",
                        items: vec![plan_site()],
                        summary: callgate_gate::approvals::PlanSummary {
                            sites_total: 1,
                            sites_shown: 1,
                            unresolved: 0,
                        },
                        script: SCRIPT,
                        client: Some(&context),
                        suspend: None,
                    })
                    .await;
                let text = match answer {
                    crate::approvals::PlanAnswer::Approved { .. } => {
                        "the script ran under the plan".to_owned()
                    }
                    other => format!("the plan ended {other:?}"),
                };
                Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text(text),
                ]))
            })
            .await
            .expect("a response");
        let CallToolResponse::InputRequired(asked) = response else {
            panic!("the plan was not asked: {response:?}");
        };
        let pending = approver.engine().pending(0).await.expect("read");
        let [row] = pending.as_slice() else {
            panic!("not one pending request: {pending:?}");
        };
        let approval_id = row.approval_id.clone();
        assert!(
            approver.waits_for(&approval_id),
            "the plan's wait is not registered"
        );
        let held = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *lock(&approver.answer_stored_stage) = Some((held.clone(), release.clone()));
        let state = asked.request_state.clone().expect("a requestState");
        let retrying = {
            let approver = approver.clone();
            tokio::spawn(async move {
                let responses = [(
                    KEY.to_owned(),
                    json!({"action": "accept",
                    "content": {"answer": "approve"}}),
                )]
                .into_iter()
                .collect();
                let from = CallContext::new()
                    .with_ask(ClientAsk::InputRequired)
                    .with_retry(Retry { state, responses });
                approver
                    .respond(&from, Some(SCRIPT), None, None, &NoRun, |_| async {
                        Ok(CallToolResult::success(Vec::new()))
                    })
                    .await
                    .expect("a response")
            })
        };
        // Stored, and not marked.
        tokio::time::timeout(std::time::Duration::from_secs(5), held.notified())
            .await
            .expect("the retry's answer was not stored in 5 s");
        *lock(&approver.answer_stored_stage) = None;
        // The wait reads the request at its next poll (`POLL`) and gives
        // up its registration.
        for _ in 0..200 {
            if !approver.waits_for(&approval_id) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        release.notify_one();
        let answer = retrying.await.expect("task");
        assert!(
            text_of(&answer).contains("the script ran under the plan"),
            "{answer:?}"
        );
    }

    /// #851's rows on a live plan: its script.
    const SCRIPT_851: &str = "print(svc.refund(n=1))\n";

    /// An approver for #851's rows, on `store`, whose journal writes time
    /// out after `write_timeout`, so its `suspending_wait` is that plus
    /// 5 s.
    fn approver_851(
        store: Arc<dyn callgate_journal::ApprovalStore>,
        write_timeout: std::time::Duration,
    ) -> Arc<Approver> {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{Journal, JournalConfig, MemoryStore};

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default().write_timeout(write_timeout),
        ));
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store,
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        Arc::new(Approver::new(Arc::new(engine), journal).asking(McpChannel::keeping(60_000)))
    }

    /// #851: a live plan of [`SCRIPT_851`] asked of a client that answers by
    /// a retry. Its request's id, the retry that approves it, and the
    /// plan's end; each run of the script under its approval counts in
    /// `ran`.
    async fn plan_851(
        approver: &Arc<Approver>,
        ran: &Arc<std::sync::atomic::AtomicUsize>,
    ) -> (String, CallContext, tokio::sync::oneshot::Receiver<String>) {
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let planning = approver.clone();
        let ran = ran.clone();
        let (ended, plan_ended) = tokio::sync::oneshot::channel::<String>();
        let ended = Arc::new(std::sync::Mutex::new(Some(ended)));
        let response = approver
            .respond(&from, None, None, None, &NoRun, move |context| {
                let ended = ended.clone();
                async move {
                    let answer = planning
                        .ask_plan(crate::approvals::PlanAsk {
                            run_id: "run_1",
                            items: vec![plan_site()],
                            summary: callgate_gate::approvals::PlanSummary {
                                sites_total: 1,
                                sites_shown: 1,
                                unresolved: 0,
                            },
                            script: SCRIPT_851,
                            client: Some(&context),
                            suspend: None,
                        })
                        .await;
                    let text = match answer {
                        crate::approvals::PlanAnswer::Approved { .. } => {
                            ran.fetch_add(1, Ordering::SeqCst);
                            "the script ran under the plan".to_owned()
                        }
                        other => format!("the plan ended {other:?}"),
                    };
                    if let Some(ended) = lock(&ended).take() {
                        let _ = ended.send(text.clone());
                    }
                    Ok(CallToolResult::success(vec![
                        rmcp::model::ContentBlock::text(text),
                    ]))
                }
            })
            .await
            .expect("a response");
        let CallToolResponse::InputRequired(asked) = response else {
            panic!("the plan was not asked: {response:?}");
        };
        let pending = approver.engine().pending(0).await.expect("read");
        let [row] = pending.as_slice() else {
            panic!("not one pending request: {pending:?}");
        };
        let state = asked.request_state.clone().expect("a requestState");
        let responses = [(
            KEY.to_owned(),
            json!({"action": "accept", "content": {"answer": "approve"}}),
        )]
        .into_iter()
        .collect();
        let retry = CallContext::new()
            .with_ask(ClientAsk::InputRequired)
            .with_retry(Retry { state, responses });
        (row.approval_id.clone(), retry, plan_ended)
    }

    /// #851: `retry` sent to `approver` in a task of its own.
    fn retrying_851(approver: &Arc<Approver>, retry: CallContext) -> JoinHandle<()> {
        let approver = approver.clone();
        tokio::spawn(async move {
            let _ = approver
                .respond(&retry, Some(SCRIPT_851), None, None, &NoRun, |_| async {
                    Ok(CallToolResult::success(Vec::new()))
                })
                .await;
        })
    }

    /// #851: the stage `stage` of `approver` set, or unset with `None`.
    fn stage_851(
        approver: &Approver,
        stage: &str,
        set: Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>,
    ) {
        match stage {
            "answer_judging" => *lock(&approver.answer_judging_stage) = set,
            "answer_stored" => *lock(&approver.answer_stored_stage) = set,
            _ => panic!("no stage {stage}"),
        }
    }

    /// #851: sets `approver`'s stage `stage`, before the retry it holds is
    /// sent: the notice that a retry is held there, and its release.
    fn hold_851(
        approver: &Approver,
        stage: &str,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let held = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        stage_851(approver, stage, Some((held.clone(), release.clone())));
        (held, release)
    }

    /// #851: returns once a retry is held at `stage`, and unsets the stage
    /// for any later one.
    async fn held_851(approver: &Approver, stage: &str, held: &tokio::sync::Notify) {
        tokio::time::timeout(std::time::Duration::from_secs(5), held.notified())
            .await
            .unwrap_or_else(|_| panic!("the retry was not held at {stage} in 5 s"));
        stage_851(approver, stage, None);
    }

    /// #851: the plan's end, within 20 s.
    async fn ended_851(plan_ended: tokio::sync::oneshot::Receiver<String>) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(20), plan_ended)
            .await
            .expect("the plan's wait did not end in 20 s")
            .expect("the plan's call ended without an answer")
    }

    /// #851, rule 3 and the ask of 8290426360: the retry's task is dropped
    /// while its store is held, before the store starts (`answer_judging`)
    /// and after it (`answer_stored`). The store and its end run in a task
    /// of their own, so the store ends all the same, the plan's wait ends as
    /// answered here, and the script runs under the plan, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_851_a_plans_retry_dropped_while_its_store_is_held_runs_the_plan_once() {
        for stage in ["answer_judging", "answer_stored"] {
            let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let approver = approver_851(
                Arc::new(callgate_journal::MemoryStore::new()),
                std::time::Duration::from_secs(1),
            );
            let (approval_id, retry, plan_ended) = plan_851(&approver, &ran).await;
            let (held, release) = hold_851(&approver, stage);
            let retrying = retrying_851(&approver, retry);
            held_851(&approver, stage, &held).await;
            retrying.abort();
            let _ = retrying.await;
            release.notify_one();
            let text = ended_851(plan_ended).await;
            assert_eq!(
                text, "the script ran under the plan",
                "{stage}: {approval_id}"
            );
            assert_eq!(ran.load(Ordering::SeqCst), 1, "{stage}");
        }
    }

    /// A store of requests whose next decision fails once `failing` is
    /// set, as a write that fails does (#851).
    struct DecideFails {
        inner: callgate_journal::MemoryStore,
        failing: std::sync::atomic::AtomicBool,
        failed: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for DecideFails {
        async fn insert_approval(
            &self,
            row: &ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            if self.failing.swap(false, Ordering::SeqCst) {
                self.failed.store(true, Ordering::SeqCst);
                return Err(callgate_journal::StoreError::new("disk I/O error"));
            }
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }
        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<std::collections::BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    /// #851, the finding of 8290426360: a retry here whose store is refused,
    /// and one dropped while its store is held whose store is then refused,
    /// leave nothing marked. When another process then stores an answer on
    /// `mcp`, as the client's retry to another `serve` does, the plan's wait
    /// ends as elsewhere (rule 2): the script runs there, not here.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_851_a_plans_wait_after_a_retry_here_refused_or_dropped_ends_elsewhere() {
        for dropped in [false, true] {
            let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let store = Arc::new(DecideFails {
                inner: callgate_journal::MemoryStore::new(),
                failing: std::sync::atomic::AtomicBool::new(false),
                failed: std::sync::atomic::AtomicBool::new(false),
            });
            let approver = approver_851(store.clone(), std::time::Duration::from_secs(1));
            let (approval_id, retry, plan_ended) = plan_851(&approver, &ran).await;
            store.failing.store(true, Ordering::SeqCst);
            let stage = dropped.then(|| hold_851(&approver, "answer_judging"));
            let retrying = retrying_851(&approver, retry);
            if let Some((held, release)) = stage {
                held_851(&approver, "answer_judging", &held).await;
                retrying.abort();
                let _ = retrying.await;
                release.notify_one();
                // Its store runs on, and fails: 5 s at most, the margin of
                // the other waits of these rows.
                for _ in 0..500 {
                    if store.failed.load(Ordering::SeqCst) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            } else {
                retrying.await.expect("the retry");
                assert!(
                    store.failed.load(Ordering::SeqCst),
                    "the store was not refused"
                );
            }
            store.failing.store(false, Ordering::SeqCst);
            // The wait reads the request still pending meanwhile.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            let engine = approver.engine();
            engine
                .answer(
                    &approval_id,
                    Answer::Approve,
                    "another serve",
                    "mcp",
                    engine.now_ms(),
                )
                .await
                .expect("stored by another process");
            let text = ended_851(plan_ended).await;
            assert!(
                text.starts_with("the plan ended Elsewhere"),
                "dropped {dropped}: {text}"
            );
            assert_eq!(ran.load(Ordering::SeqCst), 0, "dropped {dropped}");
        }
    }

    /// #851, rule 2: a store here that is refused while the plan's wait
    /// closes waiting for it (another process stored its answer on `mcp`
    /// first) ends the wait as elsewhere, as today. The order it names is
    /// held with no timing by
    /// `app_005_851_a_close_that_waits_for_a_refused_store_is_not_answered_here`;
    /// this row holds the plan's end for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_851_a_plans_wait_whose_close_waits_for_a_store_refused_ends_elsewhere() {
        let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let approver = approver_851(
            Arc::new(callgate_journal::MemoryStore::new()),
            std::time::Duration::from_secs(1),
        );
        let (approval_id, retry, plan_ended) = plan_851(&approver, &ran).await;
        let (held, release) = hold_851(&approver, "answer_judging");
        let retrying = retrying_851(&approver, retry);
        held_851(&approver, "answer_judging", &held).await;
        let engine = approver.engine();
        engine
            .answer(
                &approval_id,
                Answer::Approve,
                "another serve",
                "mcp",
                engine.now_ms(),
            )
            .await
            .expect("stored by another process");
        // The wait reads the request decided at its next poll, and closes.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        release.notify_one();
        retrying.await.expect("the retry");
        let text = ended_851(plan_ended).await;
        assert!(text.starts_with("the plan ended Elsewhere"), "{text}");
        assert_eq!(ran.load(Ordering::SeqCst), 0);
    }

    /// #851, the bound (8290426360): a store here still in flight when the
    /// close's bound (`suspending_wait`, 6 s here) passes, with the request
    /// decided on `mcp`: the wait takes it as answered here, claims the plan
    /// and runs the script under it, once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn app_005_851_a_plans_wait_past_its_bound_with_the_plan_decided_on_mcp_runs_it_here() {
        let ran = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let approver = approver_851(
            Arc::new(callgate_journal::MemoryStore::new()),
            std::time::Duration::from_secs(1),
        );
        assert_eq!(
            approver.suspending_wait(),
            std::time::Duration::from_secs(6)
        );
        let (approval_id, retry, plan_ended) = plan_851(&approver, &ran).await;
        let (held, release) = hold_851(&approver, "answer_judging");
        let retrying = retrying_851(&approver, retry);
        held_851(&approver, "answer_judging", &held).await;
        let engine = approver.engine();
        engine
            .answer(
                &approval_id,
                Answer::Approve,
                "another serve",
                "mcp",
                engine.now_ms(),
            )
            .await
            .expect("stored by another process");
        let started = std::time::Instant::now();
        let text = ended_851(plan_ended).await;
        assert_eq!(text, "the script ran under the plan", "{approval_id}");
        assert!(
            started.elapsed() >= std::time::Duration::from_secs(5),
            "the close did not wait for the store: {:?}",
            started.elapsed()
        );
        assert_eq!(ran.load(Ordering::SeqCst), 1);
        release.notify_one();
        retrying.await.expect("the retry");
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
            let state = approver.state(&gone, false);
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
                .respond(&from, None, None, None, &NoRun, |_| async {
                    panic!("no call is made")
                })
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

    /// Q3 on #280: a stored run's `requestState` names the run and its user,
    /// and verifies only under the resume key ring for its own purpose; a
    /// request's state without a run verifies only under the approval key
    /// ring. Neither ring's token stands in for the other's, and a state
    /// for another user, or with its claims changed, verifies under none.
    #[tokio::test]
    async fn app_006_a_stored_runs_request_state_is_bound_to_its_run_user_and_key() {
        use base64::engine::general_purpose::STANDARD;

        let (unkeyed, _store) = approver(KEEP_ENDED);
        // Without a resume ring, a stored run's state is the request's.
        let plain = unkeyed.state(&row(), true);
        assert_eq!(unkeyed.verified(&plain).expect("verifies").run_id, None);

        let resume = Arc::new(
            crate::approvals::parse_key_ring(&STANDARD.encode([9u8; 32])).expect("a ring"),
        );
        let (approver, _store) = approver(KEEP_ENDED);
        let approver = Arc::new(
            Arc::into_inner(approver)
                .expect("one owner")
                .resuming(resume.clone()),
        );
        let stored = approver.state(&row(), true);
        let state = approver.verified(&stored).expect("verifies");
        assert_eq!(
            (state.approval_id.as_str(), state.run_id.as_deref()),
            ("apr_1", Some("run_1"))
        );
        let plain = approver.state(&row(), false);
        assert_eq!(approver.verified(&plain).expect("verifies").run_id, None);

        let token = |state: &str| state.split_once('.').expect("a token").1.to_owned();
        let with =
            |claims: &str, token: &str| format!("{}.{token}", URL_SAFE_NO_PAD.encode(claims));
        let run_claims = resume_claims("apr_1", u64::MAX, "run_1", "local");
        // The request's token on the run's claims, and the run's on the
        // request's: neither verifies.
        assert_eq!(approver.verified(&with(&run_claims, &token(&plain))), None);
        let request_claims = claims("apr_1", u64::MAX);
        assert_eq!(
            approver.verified(&with(&request_claims, &token(&stored))),
            None
        );
        // Another run, or another user, with the stored run's token.
        for changed in [
            resume_claims("apr_1", u64::MAX, "run_2", "local"),
            resume_claims("apr_1", u64::MAX, "run_1", "someone"),
            resume_claims("apr_2", u64::MAX, "run_1", "local"),
        ] {
            assert_eq!(approver.verified(&with(&changed, &token(&stored))), None);
        }
        // Another user's state, even signed under the ring, is refused.
        let theirs = resume_claims("apr_1", u64::MAX, "run_1", "someone");
        let signed = callgate_gate::approvals::sign_for(&resume, RESUME_PURPOSE, &theirs);
        assert_eq!(approver.verified(&with(&theirs, &signed)), None);
        // The same claims in another form are not what this code writes.
        let spaced = run_claims.replace(',', ", ");
        let signed = callgate_gate::approvals::sign_for(&resume, RESUME_PURPOSE, &spaced);
        assert_eq!(approver.verified(&with(&spaced, &signed)), None);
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

    /// #779, ruled in 8244976984: the form has `keep.<key>` boxes only for a
    /// call's request. A plan's item takes its whole offer or none, so a
    /// plan's request of one item has no box, and a `keep.` key sent to it
    /// is a key the form does not have.
    ///
    /// The mutant: `form_offer` giving boxes for any request of one item.
    #[test]
    fn app_005_only_a_calls_request_has_keep_boxes() {
        let call = row();
        assert!(
            !form_offer(&call).is_empty(),
            "a call's request has its boxes"
        );
        let mut plan = row();
        plan.kind = "plan".into();
        assert_eq!(form_offer(&plan), Vec::new(), "a plan's request has boxes");
        let schema = requested_schema(&plan);
        let properties = schema["properties"].as_object().expect("properties");
        assert!(
            properties.keys().all(|name| !name.starts_with("keep.")),
            "{schema}"
        );
        for kept in [true, false] {
            for answer in ["approve", "deny", "grant"] {
                let sent = json!({"answer": answer, "keep.order": kept});
                let refused = read_form(&plan, &content(sent.clone())).expect_err("taken");
                assert_eq!(refused.reason, Reason::UnknownKey, "{sent}");
            }
        }
    }

    /// APP-005, #676 (8244500013; bound 1 of 8242063261): the second ask's
    /// message, the first one's with the reason line before it, stays inside
    /// APP-003's bound, the callback's 1 MiB the largest request is built to
    /// (ruling 9 of the review of #288; `largest_plans`). Held at the largest
    /// message, a plan stored with its run, of each of the largest plans,
    /// with the longest reason, for the whole elicitation as it is sent.
    ///
    /// The mutant: the second message holding the first one's text twice,
    /// which the shape of the message turns red; the bound itself has room
    /// for that, so no message a mutant of one line makes passes it.
    #[tokio::test]
    async fn app_005_a_second_ask_stays_inside_the_requests_bound() {
        let (approver, _) = approver(60_000);
        let longest = Reason::ALL
            .into_iter()
            .max_by_key(|reason| again_line(*reason).len())
            .expect("a reason");
        for (shape, items) in crate::approvals::tests::largest_plans().await {
            let total = items.len();
            let summary = callgate_gate::approvals::PlanSummary {
                sites_total: total,
                sites_shown: total,
                unresolved: 3,
            };
            let stored = approver
                .engine()
                .prepare_plan(
                    "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8",
                    items,
                    summary,
                    "code",
                    1_793_982_600_000,
                    true,
                )
                .expect("prepared");
            let again = elicitation_again(&stored.row, longest);
            let sent = again.to_string().len();
            assert!(
                sent <= crate::approvals::callback::MAX_REQUEST_BYTES,
                "{shape}: the second ask is {sent} bytes, its request's text {}",
                stored.row.text.len()
            );
            let message = again["message"].as_str().expect("a message");
            assert_eq!(
                message,
                format!("{}\n\n{}", again_line(longest), stored.row.text),
                "{shape}"
            );
        }
    }

    /// APP-005, #676 (8244500013; bound 1 of 8242063261; 8245363604 and
    /// 8246220483): what a second ask can begin with is a closed list, each
    /// line callgate's own fixed text, written out here; and each refusal
    /// of `form.check` has its entry: its own reason, or the shared one,
    /// which names no cause. A refusal added to `check` later without an
    /// entry here fails this row.
    ///
    /// The mutant: `past_cap` given the shared reason.
    #[test]
    fn app_005_a_second_ask_begins_with_one_of_a_closed_list_of_reasons() {
        let lines: Vec<String> = Reason::ALL.into_iter().map(again_line).collect();
        let begins =
            |reason: &str| format!("callgate could not take the answer: {reason}. Answer again.");
        assert_eq!(
            lines,
            [
                "the answer has a key the form does not have",
                "the value of `answer`, `scope`, `expires` or `items` is not text",
                "a `keep.` key is not a boolean",
                "`answer` is not one of approve, deny and grant",
                "this request offers no grant: answer approve or deny",
                "`scope` is not one the form offers",
                "`expires` and `items` are for a grant: leave them empty to approve or deny",
                "a grant on a request of several items names them in `items`, as the message \
                 labels them, such as 2,5",
                "`items` is not the numbers of items that offer a grant, as the message labels \
                 them, such as 2,5",
                "a grant's `expires` is not a duration, such as 30m or 2h",
                "`expires` is longer than the grant's `scope` allows",
                "callgate cannot take this answer",
            ]
            .map(begins)
        );
        // One entry per refusal of `form.check`, by its kind.
        let entries = [
            (CheckRefusal::NotTheRequest, Reason::NotTaken),
            (CheckRefusal::ItemTwice, Reason::NotTaken),
            (CheckRefusal::NoSuchItem, Reason::NotTaken),
            (CheckRefusal::DidNotAsk, Reason::NotTaken),
            (CheckRefusal::OffersNoGrant, Reason::NotTaken),
            (CheckRefusal::ScopeNotOffered, Reason::NotTaken),
            (CheckRefusal::ConstraintsNotOffered, Reason::NotTaken),
            (CheckRefusal::PastCap, Reason::PastCap),
        ];
        assert_eq!(
            entries.map(|(kind, _)| kind),
            CheckRefusal::ALL,
            "a refusal of check with no entry"
        );
        for (kind, reason) in entries {
            assert_eq!(Reason::of_check(kind), reason, "{kind:?}");
        }
        // The shared reason names no cause.
        let shared = Reason::NotTaken.text();
        for cause in [
            "`", "scope", "expires", "items", "keep", "grant", "offer", "duration",
        ] {
            assert!(
                !shared.contains(cause),
                "the shared reason names {cause}: {shared}"
            );
        }
    }

    /// APP-005, #676 (8246764231): a key the form has, sent as a value of
    /// another type, is refused through `judge` with a line true of it, which
    /// names the keys that take text and no value sent; a key the form does
    /// not have keeps its own line.
    ///
    /// The mutant: a known key of another type given the line of a key the
    /// form does not have.
    #[tokio::test]
    async fn app_005_a_known_key_of_another_type_has_a_line_true_of_it() {
        use callgate_journal::ApprovalStore as _;

        let (approver, store) = approver(60_000);
        store.insert_approval(&row()).await.expect("stored");
        let line =
            |reason: &str| format!("callgate could not take the answer: {reason}. Answer again.");
        let cases = [
            (
                json!({"answer": 1}),
                "the value of `answer`, `scope`, `expires` or `items` is not text",
            ),
            (
                json!({"answer": "approve", "scope": null}),
                "the value of `answer`, `scope`, `expires` or `items` is not text",
            ),
            (
                json!({"answer": "deny", "scope": false}),
                "the value of `answer`, `scope`, `expires` or `items` is not text",
            ),
            (
                json!({"answer": "grant", "expires": 5}),
                "the value of `answer`, `scope`, `expires` or `items` is not text",
            ),
            (
                json!({"answer": "approve", "items": ["1"]}),
                "the value of `answer`, `scope`, `expires` or `items` is not text",
            ),
            (
                json!({"answer": "approve", "note": "x"}),
                "the answer has a key the form does not have",
            ),
        ];
        for (content, reason) in cases {
            let response = json!({"action": "accept", "content": content});
            let Err(refused) = approver.taken("apr_1", Some(&response)).await else {
                panic!("{content} was taken");
            };
            let (_, given) = *refused;
            let given = given.unwrap_or_else(|| panic!("{content}: no reason"));
            assert_eq!(again_line(given), line(reason), "{content}");
        }
    }

    /// APP-005, #676 (8245363604, 8246220483): an expiry past its scope's cap,
    /// sent as a form's content and refused by `form.check` in `judge`, has
    /// its own reason, which names `expires` and not the value sent.
    ///
    /// The mutant: `past_cap` given the shared reason.
    #[tokio::test]
    async fn app_005_an_expiry_past_its_scopes_cap_has_its_own_reason() {
        use callgate_journal::ApprovalStore as _;

        let (approver, store) = approver(60_000);
        store.insert_approval(&row()).await.expect("stored");
        let response = json!({"action": "accept", "content": {
            "answer": "grant", "scope": "conversation", "expires": "2d"}});
        let Err(refused) = approver.taken("apr_1", Some(&response)).await else {
            panic!("taken");
        };
        let (_, reason) = *refused;
        assert_eq!(reason, Some(Reason::PastCap));
        let line = again_line(Reason::PastCap);
        assert!(line.contains("`expires`") && !line.contains("2d"), "{line}");
    }

    /// The lines logged on this thread.
    #[derive(Clone, Default)]
    struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("the lock").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// APP-005, #676 (point 4 of 8246220483): the shared reason is given with
    /// one `warn` line, naming the refusal it covers by its fixed name and
    /// the request, with no value of the answer; a reason of its own is
    /// given with none.
    ///
    /// The mutant: the shared reason given with no line.
    #[test]
    fn app_005_the_shared_reason_is_given_with_one_warn_line() {
        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _kept = tracing::subscriber::set_default(subscriber);
        for kind in CheckRefusal::ALL {
            logged.0.lock().expect("the lock").clear();
            let refused = AnswerRefused::of_kind(kind);
            let Refused(given) = refused_form("apr_9", FormRefused::of_check(&refused));
            let text =
                String::from_utf8(logged.0.lock().expect("the lock").clone()).expect("UTF-8");
            let warned: Vec<&str> = text
                .lines()
                .filter(|line| line.contains(" WARN "))
                .collect();
            if given.2 == Some(Reason::NotTaken) {
                assert_eq!(warned.len(), 1, "{kind:?}: {text}");
                assert!(
                    warned[0].contains(kind.name()) && warned[0].contains("apr_9"),
                    "{kind:?}: {text}"
                );
                assert!(!warned[0].contains("item 7"), "{kind:?}: a value: {text}");
            } else {
                assert!(warned.is_empty(), "{kind:?}: {text}");
            }
        }
    }

    /// APP-005, #676 (8244500013): the decision to ask a 2025-era client
    /// once more. Only an answer from the form that callgate read and
    /// refused, at most once, while the call waits and the request is
    /// pending. The request decided by another channel is not asked about
    /// again, even while the call's wait has not seen it yet, and neither is
    /// one past its expiry. A wait that has ended stays ended for the call.
    ///
    /// The mutant: the pending check taken out of `again`.
    #[tokio::test]
    async fn app_005_a_second_ask_is_made_only_while_the_request_is_pending() {
        use callgate_journal::ApprovalStore as _;

        type Ended = Option<std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>>;
        let (approver, store) = approver(60_000);
        store.insert_approval(&row()).await.expect("stored");
        let refused = Some(Reason::ForAGrant);
        let waiting = tokio::sync::Notify::new();
        let mut not_ended: Ended = None;
        assert_eq!(
            approver
                .again("apr_1", refused, 0, &waiting, &mut not_ended)
                .await,
            refused,
            "a pending request whose answer was refused"
        );
        assert_eq!(
            approver
                .again("apr_1", refused, ASKS_AGAIN, &waiting, &mut not_ended)
                .await,
            None,
            "past the bound"
        );
        assert_eq!(
            approver
                .again("apr_1", None, 0, &waiting, &mut not_ended)
                .await,
            None,
            "an end that is not a refusal of a read answer"
        );
        let wait_ended = tokio::sync::Notify::new();
        wait_ended.notify_one();
        assert_eq!(
            approver
                .again("apr_1", refused, 0, &wait_ended, &mut not_ended)
                .await,
            None,
            "the call's wait has ended"
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), wait_ended.notified())
            .await
            .expect("the wait that ended stays ended");
        let mut call_ended: Ended = Some(Box::pin(std::future::ready(())));
        assert_eq!(
            approver
                .again("apr_1", refused, 0, &waiting, &mut call_ended)
                .await,
            None,
            "the call has ended"
        );

        let mut denied = row();
        denied.state = ApprovalState::Denied;
        denied.decided_ms = Some(1);
        assert!(store.decide_approval(&denied, 1).await.expect("decided"));
        assert_eq!(
            approver
                .again("apr_1", refused, 0, &waiting, &mut not_ended)
                .await,
            None,
            "another channel decided the request"
        );

        let mut expired = row();
        expired.approval_id = "apr_2".into();
        expired.expires_at_ms = 1;
        store.insert_approval(&expired).await.expect("stored");
        assert_eq!(
            approver
                .again("apr_2", refused, 0, &waiting, &mut not_ended)
                .await,
            None,
            "the request is past its expiry"
        );
    }

    /// A store of requests whose reads of a request wait while `open` says
    /// `false`.
    struct GatedReads {
        inner: callgate_journal::MemoryStore,
        open: tokio::sync::watch::Sender<bool>,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for GatedReads {
        async fn insert_approval(
            &self,
            row: &ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            let mut open = self.open.subscribe();
            let _ = open.wait_for(|open| *open).await;
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }
        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<std::collections::BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    /// A server end with nothing of its own, for a 2025-era client's peer.
    struct Quiet;

    impl rmcp::ServerHandler for Quiet {}

    /// APP-005, #676 (8244500013, beside #350's row): the second ask that
    /// cannot be sent, because the client has gone by then, is recorded as
    /// the first ask's would be, "the client was not asked", and nothing more
    /// is sent: two `approval_delivery_failed` records, the refusal and
    /// that, and the request stays pending. The client answers with a typed
    /// expiry and an `approve`, then closes; its answer is held at the read
    /// of the request until the server's end has seen the close, so the
    /// second ask is made with no client.
    ///
    /// The mutant: the failed send of a second ask not recorded.
    #[tokio::test]
    async fn app_005_a_second_ask_that_cannot_be_sent_is_recorded_and_ends_the_ask() {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{
            ApprovalStore as _, EntryKind, Journal, JournalConfig, MemoryStore,
        };
        use rmcp::ServiceExt as _;
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

        let records = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(records.clone(), JournalConfig::default()));
        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let store = Arc::new(GatedReads {
            inner: MemoryStore::new(),
            open: tokio::sync::watch::channel(true).0,
        });
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver = Arc::new(
            Approver::new(Arc::new(engine), journal.clone()).asking(McpChannel::keeping(0)),
        );
        store.insert_approval(&row()).await.expect("stored");

        let (server_end, client_end) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let (read, write) = tokio::io::split(server_end);
            Quiet.serve((read, write)).await.expect("served")
        });
        let (read, mut write) = tokio::io::split(client_end);
        let mut lines = tokio::io::BufReader::new(read).lines();
        let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},"clientInfo":{"name":"t","version":"0"}}}"#;
        for line in [
            initialize,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ] {
            write
                .write_all(format!("{line}\n").as_bytes())
                .await
                .expect("send");
            if line == initialize {
                lines.next_line().await.expect("read").expect("initialized");
            }
        }
        let running = server.await.expect("the server");
        let peer = running.peer().clone();
        let service = tokio::spawn(running.waiting());

        store.open.send_replace(false);
        let decided = Arc::new(tokio::sync::Notify::new());
        let asking = tokio::spawn(approver.clone().elicit(peer, row(), decided, None));
        let asked = lines
            .next_line()
            .await
            .expect("read")
            .expect("the first ask");
        let asked: Value = serde_json::from_str(&asked).expect("JSON");
        assert_eq!(asked["method"], "elicitation/create", "{asked}");
        let answer = json!({"jsonrpc": "2.0", "id": asked["id"], "result": {
            "action": "accept", "content": {"answer": "approve", "expires": "13h"}}});
        write
            .write_all(format!("{answer}\n").as_bytes())
            .await
            .expect("answer");
        write.shutdown().await.expect("close");
        drop((write, lines));
        let _ended = tokio::time::timeout(std::time::Duration::from_secs(30), service)
            .await
            .expect("the server's end saw the close")
            .expect("the service");
        store.open.send_replace(true);
        tokio::time::timeout(std::time::Duration::from_secs(30), asking)
            .await
            .expect("the ask ended")
            .expect("the ask");

        journal.flush().await.expect("flushed");
        let errors: Vec<Value> = journal
            .entries("run_1")
            .await
            .expect("entries")
            .into_iter()
            .filter(|entry| entry.kind == EntryKind::ApprovalDeliveryFailed)
            .map(|entry| entry.data["error"].clone())
            .collect();
        assert_eq!(errors, [json!(ANSWER_REFUSED), json!(NOT_ASKED)]);
        let row = store.approval("apr_1").await.expect("read").expect("there");
        assert_eq!(row.state, ApprovalState::Pending);
    }

    /// #350: the two `mcp` failures no integration test can cause, each
    /// with its constant: the elicitation could not be sent, and the client
    /// went away before it answered. And the other branches of a 2025-era
    /// client's answer, as `answered_failure` maps them.
    #[tokio::test]
    async fn app_005_each_mcp_failure_is_journaled_with_its_constant() {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{
            ApprovalStore as _, EntryKind, Journal, JournalConfig, MemoryStore,
        };

        type Answered = Result<Result<rmcp::model::ClientResult, rmcp::service::ServiceError>, ()>;
        let went_away: Answered = Err(());
        assert_eq!(answered_failure(&went_away, false), Some(WENT_AWAY));
        // While `serve` stops, its own ending of the session or the call is
        // not the client going away; every other failure still is one.
        assert_eq!(answered_failure(&went_away, true), None);
        assert_eq!(ended_failure(false), Some(WENT_AWAY));
        assert_eq!(ended_failure(true), None);
        let other: Answered = Ok(Ok(rmcp::model::ClientResult::empty(())));
        assert_eq!(answered_failure(&other, false), Some(NOT_ELICITATION));
        assert_eq!(answered_failure(&other, true), Some(NOT_ELICITATION));
        let errored: Answered = Ok(Err(rmcp::service::ServiceError::McpError(
            rmcp::model::ErrorData::internal_error("SECRET-IN-ERROR", None),
        )));
        assert_eq!(answered_failure(&errored, false), Some(ANSWERED_WITH_ERROR));
        assert_eq!(answered_failure(&errored, true), Some(ANSWERED_WITH_ERROR));

        let records = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(records.clone(), JournalConfig::default()));
        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let store = Arc::new(MemoryStore::new());
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver =
            Approver::new(Arc::new(engine), journal.clone()).asking(McpChannel::keeping(0));
        store.insert_approval(&row()).await.expect("stored");
        approver.failed("apr_1", NOT_ASKED).await;
        approver.failed("apr_1", WENT_AWAY).await;
        journal.flush().await.expect("flushed");
        let errors: Vec<Value> = journal
            .entries("run_1")
            .await
            .expect("entries")
            .into_iter()
            .filter(|entry| entry.kind == EntryKind::ApprovalDeliveryFailed)
            .map(|entry| {
                assert_eq!(entry.data["channel"], "mcp");
                assert_eq!(entry.data["approval_id"], "apr_1");
                entry.data["error"].clone()
            })
            .collect();
        assert_eq!(errors, [json!(NOT_ASKED), json!(WENT_AWAY)]);
    }

    /// How long a retry waits at most, with the default config, as data.md
    /// ("Plan waits") and interface.md give it: `[journal] write_timeout`,
    /// 30 s, and 5 s (the ruling 8140711848 on #630).
    #[tokio::test]
    async fn app_006_a_retry_waits_35_s_at_most_by_default() {
        let (approver, _) = approver(60_000);
        let bound = approver.suspending_wait();
        assert_eq!(bound, std::time::Duration::from_secs(35));
        for doc in ["data.md", "interface.md"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../docs/architecture")
                .join(doc);
            let text = std::fs::read_to_string(&path).expect(doc);
            let said = format!("plus 5 seconds, {} seconds by default", bound.as_secs());
            assert!(text.contains(&said), "{doc} does not say it");
        }
    }

    /// Item 2 of the architect's review of #469 (8031831718): a retry's
    /// bound runs from the call's mark, not from the retry's drive. On a
    /// paused clock: a call marked `suspending_wait` less 5 s before the
    /// retry drives it is waited for 5 s at most; one marked longer ago
    /// than `suspending_wait` is not waited for at all. Either way the
    /// answer is `run_resuming` and the call is kept for the next retry.
    /// The mark's time is tokio's, so the paused clock moves it.
    #[tokio::test(start_paused = true)]
    async fn app_002_a_suspending_calls_bound_runs_from_its_mark() {
        let (approver, _) = approver(60_000);
        let mcp = approver.mcp().expect("the MCP channel");
        let wait = approver.suspending_wait();
        let five = std::time::Duration::from_secs(5);
        for (before, at_most) in [
            (wait - five, five),
            (wait + five, std::time::Duration::ZERO),
        ] {
            let from = CallContext::new().with_ask(ClientAsk::InputRequired);
            let waiting = approver.start(&from, |context| async move {
                context
                    .stored_waits()
                    .expect("the call's marks")
                    .suspending();
                std::future::pending::<Result<CallToolResult, ErrorData>>().await
            });
            waiting.stored.until_suspending().await;
            tokio::time::sleep(before).await;
            let began = tokio::time::Instant::now();
            let driven = approver
                .drive_within(
                    mcp,
                    driving(mcp, &from, waiting),
                    Some(Suspending {
                        approval_id: "apr_1",
                        run_id: "run_1",
                        script: true,
                    }),
                )
                .await
                .expect("driven");
            let took = began.elapsed();
            assert!(
                matches!(driven, Driven::Bounded(_)),
                "{before:?} after the mark: not run_resuming"
            );
            assert!(
                took <= at_most,
                "{before:?} after the mark, the retry waited {took:?}, not {at_most:?} at most: \
                 its bound runs from the retry, not from the mark"
            );
            assert_eq!(mcp.len(), 1, "the call is not kept for the next retry");
            lock(&mcp.waiting).clear();
        }
    }

    /// A call started for `from` that ends with `text`, at once or never.
    fn ending(approver: &Arc<Approver>, from: &CallContext, text: Option<&str>) -> Waiting {
        let text = text.map(str::to_owned);
        approver.start(from, |_context| async move {
            match text {
                Some(text) => Ok(CallToolResult::success(vec![
                    rmcp::model::ContentBlock::text(text),
                ])),
                None => std::future::pending().await,
            }
        })
    }

    /// Waits until `waiting`'s call has ended.
    async fn ended(waiting: &Waiting) {
        while waiting.running() {
            tokio::task::yield_now().await;
        }
    }

    /// B of the architect's read of #469 at `e7dcec2a`: two retries with one
    /// state overlap, each with a call of its own, and both clients leave.
    /// Whichever goes back first, the call that still runs is there for the
    /// next retry, not the other's answer that the run goes on elsewhere.
    #[tokio::test]
    async fn app_002_a_put_back_keeps_the_call_that_still_runs() {
        for own_first in [true, false] {
            let (approver, _) = approver(60_000);
            let mcp = approver.mcp().expect("the MCP channel");
            let from = CallContext::new().with_ask(ClientAsk::InputRequired);
            let own = ending(&approver, &from, None);
            let other = ending(&approver, &from, Some("run_resuming"));
            ended(&other).await;
            let own = driving(mcp, &from, own);
            let other = driving(mcp, &from, other);
            if own_first {
                drop(own);
                drop(other);
            } else {
                drop(other);
                drop(own);
            }
            let kept = Driving::taken(mcp, "apr_1", &from);
            assert!(
                kept.waiting().is_some_and(Waiting::running),
                "own first: {own_first}: the call that runs was dropped"
            );
        }
    }

    /// B, once both calls have ended: the answer of the one that had the run
    /// is kept, whichever goes back first, and the other's is dropped.
    #[tokio::test]
    async fn app_002_a_put_back_keeps_the_answer_of_the_call_that_had_the_run() {
        for own_first in [true, false] {
            let (approver, _) = approver(60_000);
            let mcp = approver.mcp().expect("the MCP channel");
            let from = CallContext::new().with_ask(ClientAsk::InputRequired);
            let own = ending(&approver, &from, Some("the run's result"));
            own.stored.set_has_run(true);
            let other = ending(&approver, &from, Some("run_resuming"));
            ended(&own).await;
            ended(&other).await;
            let (first, second) = if own_first {
                (own, other)
            } else {
                (other, own)
            };
            drop(driving(mcp, &from, first));
            drop(driving(mcp, &from, second));
            assert_eq!(mcp.len(), 1, "own first: {own_first}");
            let answer = approver
                .drive(mcp, Driving::taken(mcp, "apr_1", &from))
                .await
                .expect("an answer");
            let shown = format!("{answer:?}");
            assert!(
                shown.contains("the run's result"),
                "own first: {own_first}: {shown}"
            );
        }
    }

    /// C of the same read: a `cancel` retry waits live (interface.md). One
    /// its client drops puts its call back with the request it came with,
    /// so the next `cancel` retry waits live too: it is not asked again
    /// about the request it holds the state of.
    #[tokio::test(start_paused = true)]
    async fn app_005_a_cancel_retry_after_a_dropped_one_waits_live() {
        use callgate_journal::ApprovalStore as _;

        let (approver, store) = approver(60_000);
        let mcp = approver.mcp().expect("the MCP channel");
        let row = row();
        store.insert_approval(&row).await.expect("stored");
        let asked = approver
            .input_required(&row, false)
            .expect("an input request");
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let first = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked));
                std::future::pending().await
            })
            .await
            .expect("a response");
        assert!(matches!(first, CallToolResponse::InputRequired(_)));
        // The first `cancel` retry, whose client goes away.
        let gone = tokio_util::sync::CancellationToken::new();
        gone.cancel();
        let left = from.clone().with_ended(gone);
        let driven = approver
            .drive(mcp, Driving::taken(mcp, "apr_1", &left))
            .await;
        assert!(driven.is_err(), "a retry whose client left was answered");
        assert_eq!(mcp.len(), 1, "its call was not put back");
        // The next one.
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            approver.drive(mcp, Driving::taken(mcp, "apr_1", &from)),
        )
        .await;
        assert!(
            next.is_err(),
            "the next `cancel` retry did not wait live: {next:?}"
        );
    }

    /// A retry whose future is dropped before it answers puts its call back
    /// too, a call it started included.
    #[tokio::test]
    async fn app_002_a_dropped_retry_puts_its_call_back() {
        let (approver, _) = approver(60_000);
        let mcp = approver.mcp().expect("the MCP channel");
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        drop(driving(mcp, &from, ending(&approver, &from, None)));
        assert_eq!(mcp.len(), 1);
    }

    /// `waiting`, started by a retry that answered `apr_1`.
    fn driving<'a>(mcp: &'a McpChannel, from: &CallContext, waiting: Waiting) -> Driving<'a> {
        let state = RequestState {
            approval_id: "apr_1".into(),
            expires_at_ms: u64::MAX,
            run_id: Some("run_1".into()),
            plan: false,
        };
        Driving::started(mcp, &state, from, waiting)
    }

    /// A store of requests whose reads of request `held` wait until `until`,
    /// the retry's end for its client, is cancelled, and say when one has
    /// begun (`reading`).
    struct RowReadWaits {
        inner: callgate_journal::MemoryStore,
        held: &'static str,
        until: tokio_util::sync::CancellationToken,
        reading: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for RowReadWaits {
        async fn insert_approval(
            &self,
            row: &ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            if id == self.held && !self.until.is_cancelled() {
                self.reading.notify_one();
                self.until.cancelled().await;
            }
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.decide_approval(row, now).await
        }
        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }
        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }
        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }
        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }
        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }
        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            approval_id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner
                .note_delivery_failure(approval_id, channel, cap)
                .await
        }
        async fn delivery_failures(
            &self,
            approval_id: &str,
        ) -> Result<std::collections::BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(approval_id).await
        }
    }

    /// The architect's delta read of #469 at `53f15c60`: the re-check of the
    /// retry's token after the row read in `drive`'s input arm. A retry
    /// with `apr_1`'s state takes the call kept for it, and the call then
    /// hands its next request, `apr_2`. The drive reads `apr_2`'s row, and
    /// the client leaves while it does: the store's read waits until the
    /// retry's token is cancelled. The call goes back under `apr_1`, the
    /// request the retry came with, not under `apr_2`, which its client was
    /// never sent, and the retry is not answered. The next retry with
    /// `apr_1`'s state is handed `apr_2`.
    ///
    /// Mutant: the re-check removed. The call is kept under `apr_2`, and
    /// `apr_2` is the answer to a client that left.
    #[tokio::test]
    async fn app_002_a_client_that_left_while_its_next_request_was_read_gets_its_call_back_under_its_own()
     {
        use base64::engine::general_purpose::STANDARD;
        use callgate_journal::{ApprovalStore as _, Journal, JournalConfig, MemoryStore};

        let keys = crate::approvals::parse_key_ring(&STANDARD.encode([7u8; 32])).expect("a ring");
        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let gone = tokio_util::sync::CancellationToken::new();
        let store = Arc::new(RowReadWaits {
            inner: MemoryStore::new(),
            held: "apr_2",
            until: gone.clone(),
            reading: tokio::sync::Notify::new(),
        });
        let engine = crate::approvals::Approvals::new(
            Arc::new(keys),
            store.clone(),
            journal.clone(),
            std::time::Duration::from_secs(60),
        );
        let approver =
            Arc::new(Approver::new(Arc::new(engine), journal).asking(McpChannel::keeping(60_000)));
        let mcp = approver.mcp().expect("the MCP channel");
        let first = row();
        let mut next = row();
        next.approval_id = "apr_2".into();
        store.insert_approval(&first).await.expect("stored");
        store.insert_approval(&next).await.expect("stored");
        let asked_first = approver
            .input_required(&first, false)
            .expect("an input request");
        let asked_next = approver
            .input_required(&next, false)
            .expect("an input request");
        let next_state = asked_next.request_state.clone();
        assert!(next_state.is_some(), "{asked_next:?}");
        let (hand_next, handed) = tokio::sync::oneshot::channel::<()>();
        let from = CallContext::new().with_ask(ClientAsk::InputRequired);
        let answer = approver
            .respond(&from, None, None, None, &NoRun, move |context| async move {
                let input = context.input().expect("a channel for input").clone();
                input.send_replace(Some(asked_first));
                let _ = handed.await;
                input.send_replace(Some(asked_next));
                std::future::pending().await
            })
            .await
            .expect("a response");
        assert!(matches!(answer, CallToolResponse::InputRequired(_)));
        hand_next
            .send(())
            .expect("the call waits to hand its next request");
        let left = from.clone().with_ended(gone.clone());
        let (driven, ()) = tokio::join!(
            approver.drive(mcp, Driving::taken(mcp, "apr_1", &left)),
            async {
                store.reading.notified().await;
                gone.cancel();
            }
        );
        let under_next = Driving::taken(mcp, "apr_2", &from);
        assert!(
            under_next.is_empty(),
            "the call went under apr_2, which its client was never sent: {driven:?}"
        );
        drop(under_next);
        assert!(
            driven.is_err(),
            "a retry whose client left was answered: {driven:?}"
        );
        assert_eq!(mcp.len(), 1, "the call was not put back");
        let again = approver
            .drive(mcp, Driving::taken(mcp, "apr_1", &from))
            .await
            .expect("an answer");
        match again {
            CallToolResponse::InputRequired(asked) => assert_eq!(
                asked.request_state, next_state,
                "the next retry was not handed apr_2"
            ),
            other => panic!("the next retry was not handed apr_2: {other:?}"),
        }
    }
}
