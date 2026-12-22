//! What every exposure mode shares (EXP-002, EXP-003): the tools each
//! server offers, and calls made as runs of their own through the gate and
//! the journal.
//!
//! A direct call (`call_tool`) or a passthrough call is a run of its own
//! (#36): the run and the call are journaled, the gate decides (and journals
//! its decision), and only an allowed call goes to the dispatcher, with the
//! gate's permit. A refusal reaches the model as a DX-002 error. A name that
//! is no offered tool is refused before the gate, since there is no call to
//! decide on, and the attempt is journaled as a run with a rejected call
//! (#74).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use callgate_catalog::{ArgumentsError, Catalog, InputSchemas, Note, ObservedType};
use callgate_exec::ToolOutcome;
use callgate_gate::approvals::{Approval, Taint};
use callgate_gate::{
    Answered, Call, Decision, Gate, Outcome, Permit, PlanUnanswered, Previewed, RunState, args_hash,
};
use callgate_journal::{
    CallRecord, CallStatus, ConversationDenials, Conversations, Journal, MemoryStore, OutputRead,
    RejectedCall, ReplayFacts, ResultRecord, RunEnd, RunFinished, RunRecord, RunStateKind,
    idempotency_key,
};
use callgate_mcp::{
    CONVERSATION_META_KEY, CallContext, Conversation, ConversationSource, DispatchError,
    Dispatcher, ProgressSink, error_result,
};
use callgate_policy::labels::LabelUse;
use callgate_policy::{Caller, Unknowns};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{CallToolResult, Tool};
use serde_json::{Value, json};

use crate::approvals::{Approver, Ask, Called, PauseClock, Waited};
use crate::calling::{CallingMode, CallingModes};
use crate::clock::Clock;
use crate::listing::{Listings, Lookup, RunListing};
use crate::observed::{MAX_SAMPLE_BYTES, Observations};
use crate::pins::Pins;
use crate::redaction::LoadedSecrets;
use crate::sizes::{Shaped, SizeLimits};
use crate::suspend::{Kept, Suspend};
use crate::telemetry::{CallEnd as SpanEnd, OpenCall, Telemetry};
use crate::tool_labels::ToolLabels;

/// A direct or passthrough call is the only call of its run.
const SEQUENCE: u64 = 1;

/// The user every run acts for until callers authenticate (Phase 4): the
/// one local principal, a constant, never the operating system's user
/// name (ruling 4 on #215). Runs and approval bindings name it.
pub(crate) const LOCAL_USER: &str = "local";

/// The reason of a call's `abandoned` result when callgate decided it and
/// never sent it (R5 of the re-check of #291): no server ever saw it, so a
/// replay serves it as never answered. `run_ended` and `run_wall_time` are
/// for a call out when its run ended, which may have reached its server.
pub(crate) const NOT_SENT: &str = "not_sent";

/// The downstream servers' tools, and the calls to them.
pub(crate) struct Calls {
    dispatcher: Arc<Dispatcher>,
    gate: Gate,
    journal: Arc<Journal>,
    /// The servers and the tools each offers.
    listings: Listings,
    run_ids: RunIds,
    /// What is redacted from every answer, tool list and catalog (CRD-003).
    secrets: Arc<LoadedSecrets>,
    /// The tools' input schemas, compiled, that every call is checked
    /// against before the gate (#113).
    schemas: InputSchemas,
    /// The spans of runs and calls, when telemetry is on (JRN-006).
    telemetry: Telemetry,
    /// The configured servers `[servers]` excludes, with why (CON-006):
    /// never started, and a call to one is refused with `not_allowed`.
    excluded: BTreeMap<String, String>,
    /// Each tool's calling mode (EXP-004).
    modes: Arc<CallingModes>,
    /// Whether the surface offers scripts (`execute_code`): not in
    /// passthrough. A refusal's next step depends on it.
    scripts: bool,
    /// What gives each call its labels (GAT-003).
    labels: ToolLabels,
    /// Who an ask goes to when approvals are in use (APP-005).
    approver: Option<Arc<Approver>>,
    /// Whether scripts' outcomes are recorded, sealed (JRN-004).
    recording: bool,
    /// Where results of tools without an `outputSchema` are learned from
    /// (TYP-004); none, and no type is observed.
    observations: Option<Arc<Observations>>,
    /// `[limits] result_kb` and `run_results_mb` (DAT-002).
    sizes: SizeLimits,
    /// Each running run's taint (GAT-004; ruling 3 on #208): the source
    /// labels of the results it has received, kept in memory until the run
    /// ends. The gate decides each call with its run's taint, and never
    /// reads taint from the journal.
    /// Each label once, with the call that first added it, in the order
    /// the run read them.
    taints: Mutex<HashMap<String, Vec<Taint>>>,
    /// The plan a person approved, for each script run that has one
    /// (APP-001): the request whose bound sites its calls are spent from,
    /// until the run ends or is stored.
    plans: Mutex<HashMap<String, String>>,
    /// Conversation taint (GAT-005), in the journal's store, so it outlives
    /// a restart and every replica on the store shares it.
    conversations: Arc<dyn Conversations>,
    /// `[taint] conversation_ttl`, in milliseconds.
    conversation_ttl_ms: i64,
    /// `[limits] denials_per_conversation` (APP-008): the count of a
    /// conversation's denials past which it refuses every direct call and
    /// new script.
    denials_per_conversation: u32,
    /// The key a client's conversation id that holds a loaded secret is
    /// stored under, as its MAC (ruling 3 on the testability review of
    /// #209): the journal MAC key.
    conversation_mac_key: [u8; 32],
    /// Each running run's conversation, from its start until it ends.
    run_conversations: Mutex<HashMap<String, RunConversation>>,
    /// Whether `serve` has said once that a stateless client sends no
    /// conversation id, so it shares its principal's conversation (F2 of
    /// the review of #281).
    principal_logged: std::sync::atomic::AtomicBool,
}

/// The conversation a run belongs to (GAT-005).
#[derive(Debug, Clone, Default)]
struct RunConversation {
    /// Every conversation the run belongs to, as the store keys them: its
    /// own (the client's id, `mac:<hex>` when redaction changes it, or a
    /// minted `conv_…`), and, for a stateless request that named none, its
    /// principal's too (F2 of the review of #281). Each call reads them
    /// all, and the run's taint joins each.
    keys: Vec<String>,
    /// The conversation the run started in, for its whole life, whoever
    /// resumes it (F2 of the design review of #291): what counts its
    /// denials, reads its limit and resets it (APP-008).
    own: String,
    /// The id minted for the stateless request that started the run, which
    /// the run's answer returns in its `_meta`; `None` otherwise.
    returned: Option<String>,
    /// Every label read for the run so far, from its start on: a floor, so
    /// the conversation's taint never shrinks within a run, even when
    /// `conversation_ttl` passes while it runs (F1 of the review of #281).
    floor: Vec<String>,
}

#[async_trait::async_trait]
impl crate::approvals::Joins for Calls {
    async fn join(&self, run_id: &str, from: &CallContext) -> Result<(), ()> {
        self.join_retry(run_id, from).await
    }
}

/// How a run ended (GAT-005): what the model receives now, and what a
/// suspended run keeps for every later delivery, the answer before any
/// conversation took it with the taint it carries (L2 of the re-check of
/// #281).
#[derive(Debug)]
pub(crate) struct Ended {
    pub(crate) answer: CallToolResult,
    pub(crate) kept: Kept,
}

/// The labels of `a` and of `b`, each once, in order.
fn union(a: &[String], b: &[String]) -> Vec<String> {
    a.iter()
        .chain(b)
        .cloned()
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The conversation of a principal's stateless requests that name none
/// (F2 of the review of #281): `/` is in no client's id, so no client can
/// name it.
fn principal_conversation(user: &str) -> String {
    format!("principal/{user}")
}

/// Whether `key` is a principal's conversation ([`principal_conversation`]),
/// which never holds a denial count (APP-008; the ruling on the stateless
/// client on #291).
fn is_principal_conversation(key: &str) -> bool {
    key.starts_with("principal/")
}

impl fmt::Debug for Calls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Calls")
            .field("servers", &self.listings.servers())
            .finish_non_exhaustive()
    }
}

impl Calls {
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        gate: Gate,
        journal: Arc<Journal>,
        servers: Vec<String>,
        run_ids: RunIds,
        secrets: Arc<LoadedSecrets>,
        pins: Arc<Pins>,
    ) -> Self {
        Self {
            listings: Listings::new(dispatcher.clone(), servers, secrets.clone(), pins),
            dispatcher,
            gate,
            journal,
            run_ids,
            secrets,
            schemas: InputSchemas::new(),
            telemetry: Telemetry::off(),
            excluded: BTreeMap::new(),
            modes: Arc::new(CallingModes::default()),
            scripts: true,
            labels: ToolLabels::default(),
            approver: None,
            recording: false,
            observations: None,
            sizes: SizeLimits::default(),
            taints: Mutex::default(),
            plans: Mutex::default(),
            conversations: Arc::new(MemoryStore::new()),
            conversation_ttl_ms: i64::try_from(crate::config::DEFAULT_CONVERSATION_TTL.as_millis())
                .unwrap_or(i64::MAX),
            denials_per_conversation: crate::config::DEFAULT_DENIALS_PER_CONVERSATION,
            conversation_mac_key: random_key(),
            run_conversations: Mutex::default(),
            principal_logged: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Calls whose conversations' taint is kept in `store`, lasting `ttl`
    /// with no activity, a client's id holding a loaded secret keyed by its
    /// MAC under `mac_key`, the journal MAC key (GAT-005). Without one, no
    /// secret is loaded that redaction could find in an id, and a key of
    /// this process's own stands in.
    pub(crate) fn conversations(
        mut self,
        store: Arc<dyn Conversations>,
        ttl: Duration,
        mac_key: Option<[u8; 32]>,
    ) -> Self {
        self.conversations = store;
        self.conversation_ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        if let Some(key) = mac_key {
            self.conversation_mac_key = key;
        }
        self
    }

    /// Calls whose conversations refuse every direct call and new script
    /// once they counted `limit` denials (`[limits]
    /// denials_per_conversation`, APP-008).
    pub(crate) fn denials_per_conversation(mut self, limit: u32) -> Self {
        self.denials_per_conversation = limit.max(1);
        self
    }

    /// `conversation` as the store keys it (ruling 3 on the testability
    /// review of #209): a client's id as it is, or `mac:<hex>` when
    /// redaction would change it, so a secret in it is never stored; a
    /// minted id as it is. Ids are never cut or folded, so two ids one
    /// character apart never share a key.
    fn conversation_key(&self, conversation: &Conversation) -> String {
        let id = conversation.id();
        match conversation.source() {
            ConversationSource::Client if self.secrets.text(id) != id => {
                let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(
                    &self.conversation_mac_key,
                )
                .expect("HMAC takes any key length");
                hmac::Mac::update(&mut mac, id.as_bytes());
                let bytes = hmac::Mac::finalize(mac).into_bytes();
                let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
                format!("mac:{hex}")
            }
            _ => id.to_owned(),
        }
    }

    /// Activity in `from`'s conversation (GAT-005; the decision on #134):
    /// an alive conversation's taint lasts `conversation_ttl` from now. A
    /// stateless request that names none is activity in its principal's
    /// conversation; the id minted for it has no taint yet.
    pub(crate) async fn conversation_activity(&self, from: &CallContext) {
        let Some(conversation) = from.conversation() else {
            return;
        };
        let keys = match conversation.source() {
            ConversationSource::Request => vec![principal_conversation(LOCAL_USER)],
            _ => vec![self.conversation_key(conversation)],
        };
        self.touch(&keys).await;
    }

    /// Activity in each of `keys` now. A failure is logged: the taint then
    /// expires a TTL after the last activity stored, as for a conversation
    /// idle that long, and a read fails closed when the store fails.
    async fn touch(&self, keys: &[String]) {
        let now = self.conversation_now();
        for key in keys {
            if let Err(error) = self
                .conversations
                .touch_conversation(key, now, self.conversation_ttl_ms)
                .await
            {
                tracing::warn!(error = %error, "a conversation's activity could not be stored");
            }
        }
    }

    /// The taint of `keys` now, each touched first, since a read is a call
    /// in the conversation (F1 of the review of #281), sorted and one of
    /// each.
    async fn read_taint(
        &self,
        keys: &[String],
    ) -> Result<Vec<String>, callgate_journal::StoreError> {
        self.touch(keys).await;
        let now = self.conversation_now();
        let mut labels = std::collections::BTreeSet::new();
        for key in keys {
            labels.extend(
                self.conversations
                    .conversation_taint(key, now, self.conversation_ttl_ms)
                    .await?,
            );
        }
        Ok(labels.into_iter().collect())
    }

    /// Adds `labels` to conversation `conversation`'s taint now, as a run's
    /// answer would: for the bench, which times a call whose conversation
    /// has a row to read (F4 of the review of #281).
    #[cfg(any(test, feature = "bench"))]
    pub(crate) async fn seed_conversation(
        &self,
        conversation: &Conversation,
        labels: &[String],
    ) -> Result<(), callgate_journal::StoreError> {
        self.conversations
            .add_conversation_taint(
                &self.conversation_key(conversation),
                labels,
                self.conversation_now(),
                self.conversation_ttl_ms,
            )
            .await
    }

    /// Now on `serve`'s clock, for the conversation store.
    fn conversation_now(&self) -> i64 {
        i64::try_from(self.now_ms()).unwrap_or(i64::MAX)
    }

    /// Records that run `run_id` belongs to `from`'s conversation, reads
    /// the taint it starts with (the floor, F1 of the review of #281), and
    /// gives the conversation's key for its `run_started` record.
    ///
    /// - A stateless request that names no conversation joins its
    ///   principal's as well as the one minted for it (F2): it over-taints
    ///   by design, never under-taints. A client that sends the minted id
    ///   back gets its own conversation alone.
    /// - A context the front end gave no conversation (the bench, a later
    ///   binding) gets one minted for its run, which reads and writes the
    ///   store like any other (F4); without randomness, the principal's.
    async fn join_conversation(&self, run_id: &str, from: &CallContext) -> String {
        self.join_conversations(run_id, from, None, &[]).await
    }

    /// [`join_conversation`](Self::join_conversation), also joining the
    /// conversation keyed `also` (a resumed run's own, as its stored run
    /// names it): the run decides with the union of their taint and its
    /// answer taints each of them. Its floor starts from `floor` as well,
    /// the one its stored run kept (J2 of the delta re-review of #281).
    async fn join_conversations(
        &self,
        run_id: &str,
        from: &CallContext,
        also: Option<&str>,
        floor: &[String],
    ) -> String {
        let (mut keys, returned) = self.conversations_of(from);
        if let Some(also) = also
            && !keys.iter().any(|key| key == also)
        {
            keys.push(also.to_owned());
        }
        // The floor: a store that cannot be read now leaves it as `floor`,
        // and every call reads again, failing closed while it cannot.
        let read = match self.read_taint(&keys).await {
            Ok(labels) => labels,
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = %error, "a conversation's taint could not be read at the run's start");
                Vec::new()
            }
        };
        let floor = union(floor, &read);
        let key = keys[0].clone();
        // A resumed run's own is the one its stored run names; a fresh
        // run's, the one its request belongs to.
        let own = also.map_or_else(|| key.clone(), str::to_owned);
        lock(&self.run_conversations).insert(
            run_id.to_owned(),
            RunConversation {
                keys,
                own,
                returned,
                floor,
            },
        );
        key
    }

    /// The conversations a request from `from` belongs to, as the store
    /// keys them, and the id minted for a stateless request that named
    /// none, which its answer returns (F2 and F4 of the review of #281).
    fn conversations_of(&self, from: &CallContext) -> (Vec<String>, Option<String>) {
        match from.conversation() {
            Some(conversation) if conversation.source() == ConversationSource::Request => {
                if !self
                    .principal_logged
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
                {
                    tracing::warn!(
                        "a stateless client sent no conversation id: its requests share the \
                         conversation taint of every request of this principal that names none, \
                         until it sends back the id callgate returns in \
                         `_meta[\"io.callgate/conversation\"]`. This client has no conversation \
                         denial limit (`denials_per_conversation`) until it sends a conversation \
                         id.",
                    );
                }
                (
                    vec![
                        self.conversation_key(conversation),
                        principal_conversation(LOCAL_USER),
                    ],
                    Some(conversation.id().to_owned()),
                )
            }
            Some(conversation) => (vec![self.conversation_key(conversation)], None),
            None => {
                let key = callgate_mcp::Conversation::for_request()
                    .map_or_else(|| principal_conversation(LOCAL_USER), |c| c.id().to_owned());
                (vec![key], None)
            }
        }
    }

    /// The key of the conversation run `run_id` joined, as its
    /// `run_started` record names it (GAT-005), while the run is live here.
    pub(crate) fn run_conversation_key(&self, run_id: &str) -> Option<String> {
        lock(&self.run_conversations)
            .get(run_id)
            .and_then(|conversation| conversation.keys.first().cloned())
    }

    /// The taint of run `run_id`'s conversations now (GAT-005), for the
    /// gate: read again at each call, which is activity in them, and joined
    /// to everything read for the run before, so it never shrinks within a
    /// run (F1 of the review of #281). `Err` when the store cannot return
    /// it, which fails the call closed (`taint_unavailable`). A run that
    /// joined no conversation (one this process did not start) has none.
    async fn conversation_taint(&self, run_id: &str) -> Result<Vec<String>, ()> {
        let Some(keys) = lock(&self.run_conversations)
            .get(run_id)
            .map(|conversation| conversation.keys.clone())
        else {
            return Ok(Vec::new());
        };
        let read = self.read_taint(&keys).await.map_err(|error| {
            tracing::warn!(
                run_id = %run_id,
                error = %error,
                "a conversation's taint could not be read; the call is refused",
            );
        })?;
        let mut runs = lock(&self.run_conversations);
        let Some(conversation) = runs.get_mut(run_id) else {
            return Ok(read);
        };
        let mut floor: std::collections::BTreeSet<String> = conversation.floor.drain(..).collect();
        floor.extend(read);
        conversation.floor = floor.into_iter().collect();
        Ok(conversation.floor.clone())
    }

    /// The denials of run `run_id`'s own conversation now (APP-008): how
    /// many it counted, and the tools it refused, in order, one of each, at
    /// most [`KEPT_REFUSED`](callgate_journal::KEPT_REFUSED). `Err` when the
    /// store cannot return them. A run with no conversation of its own here
    /// has none.
    async fn conversation_denials(&self, run_id: &str) -> Result<ConversationDenials, ()> {
        let Some(key) = self.denial_key(run_id) else {
            return Ok(ConversationDenials::default());
        };
        self.conversations
            .conversation_denials(&key, self.conversation_now(), self.conversation_ttl_ms)
            .await
            .map_err(|error| {
                tracing::warn!(
                    run_id = %run_id,
                    error = %error,
                    "a conversation's denials could not be read",
                );
            })
    }

    /// Why run `run_id`'s conversation refuses a direct call or a new
    /// script (APP-008), once its denials reached
    /// `denials_per_conversation`: the reason the model gets. `Ok(None)`
    /// while they have not, `Err` when the store cannot say.
    async fn conversation_spent(&self, run_id: &str) -> Result<Option<String>, ()> {
        let denials = self.conversation_denials(run_id).await?;
        Ok((denials.count >= self.denials_per_conversation)
            .then(|| spent_reason(&denials, self.denials_per_conversation)))
    }

    /// The one conversation that counts run `run_id`'s denials, reads its
    /// limit and resets it (APP-008; the ruling on the stateless client on
    /// #291), while the run is live here: the run's own, the one it started
    /// in (the one its first request named, or the id minted for it), for
    /// its whole life, whoever resumes it (F2 of the design review of
    /// #291). Never a principal's: the taint a stateless request shares
    /// with its principal's other requests (F2 of the review of #281) is
    /// not shared for denials, so such a request that names none has no
    /// conversation denial limit until it sends the minted id back.
    fn denial_key(&self, run_id: &str) -> Option<String> {
        lock(&self.run_conversations)
            .get(run_id)
            .map(|conversation| conversation.own.clone())
            .filter(|key| !is_principal_conversation(key))
    }

    /// A call of run `run_id` to `tool` (`server.tool`) ended `end`: a
    /// denial counts in the run's own conversation
    /// ([`denial_key`](Self::denial_key); APP-008), whether a script or a
    /// direct call made it. A store that fails is logged; a later read that fails refuses
    /// the conversation's direct calls (`taint_unavailable`).
    async fn count_denial(&self, run_id: &str, tool: &str, end: &CallEnd) {
        let CallEnd::Denied(error) = end else {
            return;
        };
        if !counts_as_denial(error.code()) {
            return;
        }
        let Some(key) = self.denial_key(run_id) else {
            return;
        };
        self.add_denial(run_id, &key, tool).await;
    }

    /// One denial of `tool` in the conversation keyed `key`. A store that
    /// cannot write it loses it: the call keeps its outcome, and the loss is
    /// logged at error level (F8 of the design review of #291; gate.md).
    async fn add_denial(&self, run_id: &str, key: &str, tool: &str) {
        if let Err(error) = self
            .conversations
            .add_conversation_denial(key, tool, self.conversation_now(), self.conversation_ttl_ms)
            .await
        {
            tracing::error!(
                run_id = %run_id,
                error = %error,
                "a conversation's denial could not be counted, so it is lost",
            );
        }
    }

    /// Script run `run_id`, which the plan preview rejected with `error`
    /// before any worker ran it (APP-001): one denial in the run's own
    /// conversation, however many sites were certain denies, when `error`
    /// is one a call's refusal counts with (`denied`; gate.md: "a script
    /// that a certain deny rejects counts once"; ruling 2 on the merge of
    /// #288 into #291). Called before the run ends, while its conversation
    /// is known. It does not touch `denials_per_run`: no call was made.
    pub(crate) async fn count_rejected_script(&self, run_id: &str, error: &ModelError) {
        if !counts_as_denial(error.code()) {
            return;
        }
        let Some(key) = self.denial_key(run_id) else {
            return;
        };
        let tool = error
            .details_value()
            .and_then(|details| details["tool"].as_str())
            .unwrap_or_default()
            .to_owned();
        self.add_denial(run_id, &key, &tool).await;
    }

    /// Run `run_id`'s plan request, refused with `error`, which ends the
    /// run before any worker ran it (APP-001 with APP-008; ruling 3 on the
    /// merge of #288 into #291): a person's deny, its expiry, or no request
    /// that could be made (`approval_denied`, `approval_expired`,
    /// `approval_unavailable`). A plan is one request, so it is one denial
    /// in the run's own conversation, of `tool`, the plan's first asking
    /// site, however many sites it lists. The caller counts it where the
    /// refusal ends the run, which happens once: a `requestState` retry
    /// that does not end it counts nothing. It does not touch
    /// `denials_per_run`: no call was made.
    pub(crate) async fn count_refused_plan(&self, run_id: &str, error: &ModelError, tool: &str) {
        if !counts_as_denial(error.code()) {
            return;
        }
        let Some(key) = self.denial_key(run_id) else {
            return;
        };
        self.add_denial(run_id, &key, tool).await;
    }

    /// A refused request of a stored run that ended unreplayed (F1 of the
    /// design review of #291): one denial of `tool` in `key`, the
    /// conversation the run started in. Never in a principal's.
    pub(crate) async fn count_stored_denial(&self, run_id: &str, key: Option<&str>, tool: &str) {
        let Some(key) = key.filter(|key| !is_principal_conversation(key)) else {
            return;
        };
        self.add_denial(run_id, key, tool).await;
    }

    /// A person approved a request of run `run_id` (APP-008; ruling 2 on
    /// #219), its plan's included (ruling 3 on the merge of #288 into
    /// #291): the run's own conversation ([`denial_key`](Self::denial_key))
    /// counts its denials from none again, and no other.
    pub(crate) async fn reset_denials(&self, run_id: &str) {
        let Some(key) = self.denial_key(run_id) else {
            return;
        };
        if let Err(error) = self
            .conversations
            .reset_conversation_denials(&key, self.conversation_now(), self.conversation_ttl_ms)
            .await
        {
            tracing::warn!(
                run_id = %run_id,
                error = %error,
                "a conversation's denials could not be reset",
            );
        }
    }

    /// The answer to a new script, run `run_id`, in a conversation whose
    /// denials reached `denials_per_conversation` (APP-008): refused with
    /// `too_many_denials` before any worker is used, and the run ends
    /// `denied`. When the store cannot say, refused with `taint_unavailable`
    /// the same way (F3 of the design review of #291): a script's calls do
    /// not read the count, so it fails closed here. `None` for a script to
    /// run.
    pub(crate) async fn refused_script(&self, run_id: &str) -> Option<CallToolResult> {
        let (error, code) = match self.conversation_spent(run_id).await {
            Ok(None) => return None,
            Ok(Some(reason)) => (
                conversation_spent_error(None, reason),
                ErrorCode::TooManyDenials,
            ),
            Err(()) => (script_taint_unavailable(), ErrorCode::TaintUnavailable),
        };
        let error = error.details(json!({"run_id": run_id}));
        let answer = error_result(&error);
        let ended = self
            .finish_script(
                run_id,
                RunEnd::Denied,
                &answer,
                None,
                None,
                Some(code.as_str()),
            )
            .await;
        Some(ended.answer)
    }

    /// How run `run_id` ends with `answer` (GAT-005): what the model
    /// receives now, and the answer as the run gave it with the taint it
    /// carries, the run's taint and its floor, for a later delivery. That
    /// taint joins each of the run's conversations first, since the answer
    /// is how the data reaches the model. The floor joins too (J3 of the
    /// delta re-review of #281): the script was written by a model that had
    /// seen it, so even a run that read nothing carries it into a
    /// conversation that resumes it. For a run never resumed, the floor
    /// came from those same conversations. What is kept is the answer
    /// before any conversation took it, so an answer withheld now, for a
    /// store that failed, is withheld or delivered again by each later
    /// delivery (L2 of the re-check of #281).
    async fn conclude(&self, run_id: &str, answer: &CallToolResult) -> Ended {
        let conversation = lock(&self.run_conversations)
            .remove(run_id)
            .unwrap_or_default();
        let taint = union(&self.run_taint(run_id), &conversation.floor);
        let delivered = self
            .deliver(
                run_id,
                &conversation.keys,
                conversation.returned,
                answer,
                &taint,
            )
            .await;
        Ended {
            answer: delivered,
            kept: Kept {
                answer: answer.clone(),
                taint,
            },
        }
    }

    /// A suspended run's kept answer, as a later `resume_run` from `from`
    /// receives it (J1 of the delta re-review of #281): the answer carries
    /// the run's output, so the taint kept with it joins `from`'s
    /// conversations first, as it joined the conversations of the resume
    /// that ran it. A conversation that cannot take it gets
    /// `taint_unavailable`, never the answer.
    pub(crate) async fn deliver_kept(
        &self,
        run_id: &str,
        from: &CallContext,
        kept: &Kept,
    ) -> CallToolResult {
        let (keys, returned) = self.conversations_of(from);
        self.deliver(run_id, &keys, returned, &kept.answer, &kept.taint)
            .await
    }

    /// Joins the conversations of `from`, a `requestState` retry that
    /// answers a call of run `run_id`, to the run (GAT-005; L1 of the
    /// re-check of #281): the result the retry gets carries the run's
    /// output.
    ///
    /// - **A run that runs here** belongs to them from now on, as a resumed
    ///   run belongs to the conversation that resumed it: their taint joins
    ///   its floor, its later calls decide with it, and its answer taints
    ///   them.
    /// - **A run that ended** (its call is kept for the retry) has its
    ///   taint, as its journal holds it, join them now.
    ///
    /// `Err` when the store cannot take it, or the journal cannot be read:
    /// the retry's result is then withheld.
    async fn join_retry(&self, run_id: &str, from: &CallContext) -> Result<(), ()> {
        let (keys, _) = self.conversations_of(from);
        let live = {
            let mut runs = lock(&self.run_conversations);
            match runs.get_mut(run_id) {
                Some(conversation) => {
                    for key in keys.iter() {
                        if !conversation.keys.contains(key) {
                            conversation.keys.push(key.clone());
                        }
                    }
                    true
                }
                None => false,
            }
        };
        if live {
            // Their taint joins the floor now; a store that cannot return
            // it fails each later call closed, as it would anyway.
            let _ = self.conversation_taint(run_id).await;
            return Ok(());
        }
        let taint = self.ended_taint(run_id).await?;
        if taint.is_empty() {
            return Ok(());
        }
        for key in &keys {
            self.conversations
                .add_conversation_taint(
                    key,
                    &taint,
                    self.conversation_now(),
                    self.conversation_ttl_ms,
                )
                .await
                .map_err(|error| {
                    tracing::error!(
                        run_id = %run_id,
                        error = %error,
                        "an ended run's taint could not be added to a retry's conversation; \
                         its result is withheld",
                    );
                })?;
        }
        Ok(())
    }

    /// The taint run `run_id`'s answer carried when it ended, from its
    /// journal: every label of its decisions' run taint and conversation
    /// taint, and every source label of the calls it decided. It holds at
    /// least the run's taint and its floor (each call reads its floor
    /// again, and records it); it can hold more, a denied call's sources,
    /// which over-taints and never under-taints.
    async fn ended_taint(&self, run_id: &str) -> Result<Vec<String>, ()> {
        let logged = |error: &dyn fmt::Display| {
            tracing::warn!(run_id = %run_id, error = %error, "an ended run's journal cannot be read; a retry's result is withheld");
        };
        self.journal.flush().await.map_err(|error| logged(&error))?;
        let entries = self
            .journal
            .entries(run_id)
            .await
            .map_err(|error| logged(&error))?;
        let mut taint = std::collections::BTreeSet::new();
        let names = |value: &Value| -> Vec<String> {
            value
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|label| label.as_str().map(str::to_owned))
                .collect()
        };
        for entry in entries
            .iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::Decision)
        {
            taint.extend(names(&entry.data["run_taint"]));
            taint.extend(names(&entry.data["conversation_taint"]));
            taint.extend(
                entry.data["labels"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|used| used["kind"] == "source")
                    .filter_map(|used| used["label"].as_str().map(str::to_owned)),
            );
        }
        Ok(taint.into_iter().collect())
    }

    /// `answer`, from run `run_id`, as conversations `keys` receive it once
    /// `taint` joined each of them. When the store cannot take it, the
    /// answer is withheld (`taint_unavailable`): nothing reaches the model
    /// that its conversation does not record. A server's own
    /// `_meta["io.callgate/conversation"]` never reaches the client, and an
    /// answer to a stateless request returns the id minted for it there
    /// (`returned`).
    async fn deliver(
        &self,
        run_id: &str,
        keys: &[String],
        returned: Option<String>,
        answer: &CallToolResult,
        taint: &[String],
    ) -> CallToolResult {
        let mut answer = answer.clone();
        if !taint.is_empty() {
            for key in keys {
                if let Err(error) = self
                    .conversations
                    .add_conversation_taint(
                        key,
                        taint,
                        self.conversation_now(),
                        self.conversation_ttl_ms,
                    )
                    .await
                {
                    tracing::error!(
                        run_id = %run_id,
                        error = %error,
                        "what a run read could not be added to its conversation; its answer \
                         is withheld",
                    );
                    answer = error_result(&taint_unavailable_answer());
                    break;
                }
            }
        }
        if let Some(meta) = answer.meta.as_mut() {
            meta.0.remove(CONVERSATION_META_KEY);
            if meta.0.is_empty() {
                answer.meta = None;
            }
        }
        if let Some(id) = returned {
            answer
                .meta
                .get_or_insert_with(Default::default)
                .0
                .insert(CONVERSATION_META_KEY.to_owned(), Value::String(id));
        }
        answer
    }

    /// Calls whose successful results of tools without an `outputSchema`
    /// are samples for `observations` (TYP-004).
    pub(crate) fn observing(mut self, observations: Arc<Observations>) -> Self {
        self.observations = Some(observations);
        self
    }

    /// `tool`'s (`server.tool`) observed return type, when it has no
    /// `outputSchema` and its results have been sampled (TYP-004).
    pub(crate) async fn observed(&self, tool: &Tool, full: &str) -> Option<ObservedType> {
        if tool.output_schema.is_some() {
            return None;
        }
        let observations = self.observations.as_ref()?;
        let pin = self.listings.pins().lock().get(full)?.pin.clone();
        let mut observed = observations.observed(full, &pin).await?;
        // Its keys were redacted when sampled; a secret loaded since is
        // redacted too (CRD-003).
        observed.schema =
            callgate_journal::SecretValues::redact(self.secrets.as_ref(), &observed.schema);
        Some(observed)
    }

    /// The calls, their results bounded by `sizes` (DAT-002).
    pub(crate) fn sizes(mut self, sizes: SizeLimits) -> Self {
        self.sizes = sizes;
        self
    }

    /// `[limits] result_kb` and `run_results_mb` (DAT-002).
    pub(crate) fn size_limits(&self) -> SizeLimits {
        self.sizes
    }

    /// The calls, their runs and calls exported as spans by `telemetry`
    /// (JRN-006).
    pub(crate) fn telemetry(mut self, telemetry: Telemetry) -> Self {
        self.telemetry = telemetry;
        self
    }

    /// The calls, with `excluded` (server, why) refused (CON-006).
    pub(crate) fn excluding(mut self, excluded: Vec<(String, String)>) -> Self {
        self.excluded = excluded.into_iter().collect();
        self
    }

    /// Why `[servers]` excludes `server`, if it does.
    pub(crate) fn excluded(&self, server: &str) -> Option<&str> {
        self.excluded.get(server).map(String::as_str)
    }

    /// Calls whose labels come from `labels`; without, every tool has the
    /// pessimistic default.
    pub(crate) fn labels(mut self, labels: ToolLabels) -> Self {
        self.labels = labels;
        self
    }

    /// Calls whose asks go to `approver` (APP-005); without, an ask the
    /// gate waits on is refused with `approval_unavailable`.
    pub(crate) fn with_approver(mut self, approver: Arc<Approver>) -> Self {
        self.approver = Some(approver);
        self
    }

    /// Who asks go to, when approvals are in use.
    pub(crate) fn approver(&self) -> Option<&Arc<Approver>> {
        self.approver.as_ref()
    }

    /// Calls that record each script call's outcome when `recording`
    /// (JRN-004; [`Loaded::records_results`](crate::config::Loaded::records_results)).
    /// The journal needs the result key then.
    pub(crate) fn recording(mut self, recording: bool) -> Self {
        self.recording = recording;
        self
    }

    /// Records `stubs` and `names`, what script run `run_id` binds its
    /// tools with, when this records results (JRN-005, OQ1 on #222): a
    /// replay binds the names the run had, whatever the catalog says since.
    pub(crate) async fn record_stubs(&self, run_id: &str, stubs: &str, names: &[(String, String)]) {
        if !self.recording {
            return;
        }
        self.journal
            .record_stubs(run_id, &json!({"stubs": stubs, "names": names}))
            .await;
    }

    /// Records `outcome`, what call `seq` of script run `run_id` gave the
    /// script, when this records results (data.md, "Recorded results"):
    /// a value or an error, as the script saw it. Direct and passthrough
    /// calls record none.
    pub(crate) async fn record_outcome(&self, run_id: &str, seq: u64, outcome: &ToolOutcome) {
        if !self.recording {
            return;
        }
        let Some(recorded) = crate::recorded::outcome_value(outcome) else {
            // Not recorded: a resume finds the call with no recorded result
            // and stops with `unknown_outcome`; it never sends it again.
            tracing::warn!(outcome = ?outcome, "a script call's outcome cannot be recorded");
            return;
        };
        self.journal.record_outcome(run_id, seq, recorded).await;
    }

    /// Records call `seq` of stored run `run_id` as the one whose refusal,
    /// `error`, ended the run ([`crate::recorded::ending_value`]): a replay
    /// ends there (F4 of the design review of #291).
    pub(crate) async fn record_refused_end(&self, run_id: &str, seq: u64, error: &ModelError) {
        if !self.recording {
            return;
        }
        self.journal
            .record_outcome(run_id, seq, crate::recorded::ending_value(error))
            .await;
    }

    /// Tool listings kept until they expire by `clock`, each at most `cap`
    /// (`[limits] listing_ttl_max`; CON-005).
    pub(crate) fn listing_cache(
        mut self,
        clock: Arc<dyn crate::clock::Clock>,
        cap: Duration,
    ) -> Self {
        self.listings = self.listings.expiring(clock, cap);
        self
    }

    /// The calls of a surface that offers scripts, or not (passthrough).
    pub(crate) fn offering_scripts(mut self, scripts: bool) -> Self {
        self.scripts = scripts;
        self
    }

    /// The calls, with each tool's calling mode from `modes` (EXP-004).
    pub(crate) fn calling_modes(mut self, modes: CallingModes) -> Self {
        let modes = Arc::new(modes);
        self.listings.set_modes(modes.clone());
        self.modes = modes;
        self
    }

    /// The calling mode of `tool` (`server.tool`).
    pub(crate) fn mode(&self, tool: &str) -> CallingMode {
        self.modes.mode(tool)
    }

    /// The calling modes.
    pub(crate) fn modes(&self) -> &CallingModes {
        &self.modes
    }

    /// What the stub of `server`'s tool `tool` says of its calling mode
    /// ([`Listings::note`]).
    pub(crate) fn note(&self, server: &str, tool: &str) -> Option<Note> {
        self.listings.note(server, tool)
    }

    /// The server names, in config order.
    pub(crate) fn servers(&self) -> &[String] {
        self.listings.servers()
    }

    /// The secrets loaded so far: what no answer to the model may hold.
    pub(crate) fn secrets(&self) -> &LoadedSecrets {
        &self.secrets
    }

    /// The same secrets, shared: they grow as servers start.
    pub(crate) fn shared_secrets(&self) -> Arc<LoadedSecrets> {
        self.secrets.clone()
    }

    /// Every server's usable tools, in config order: from its kept listing
    /// while that is fresh, else listed now ([`Listings::current`];
    /// passthrough's `tools/list`, ruling 2 on #225).
    pub(crate) async fn list_all(&self) -> Vec<(String, Result<Vec<Tool>, DispatchError>)> {
        self.listings.current().await
    }

    /// `server`'s tool `tool` ([`Listings::lookup`]).
    pub(crate) async fn lookup(&self, server: &str, tool: &str) -> Result<Lookup, DispatchError> {
        self.listings.lookup(server, tool).await
    }

    /// The hash of the `callgate.lock` in force, for stub headers (CON-004).
    pub(crate) fn lock_hash(&self) -> Option<String> {
        self.listings.pins().hash()
    }

    /// The catalog of every server's tools, redacted ([`Listings::catalog`]).
    pub(crate) async fn catalog(&self) -> Arc<Catalog> {
        self.listings.catalog().await
    }

    /// What a script may call ([`Listings::script_tools`]).
    pub(crate) async fn script_tools(&self) -> (String, Vec<(String, String)>, RunListing) {
        self.listings.script_tools().await
    }

    /// `server`'s tool `tool` for a script's call, from `run`, the listing
    /// its run started with ([`Listings::lookup_in`]; Q2 on #275).
    pub(crate) async fn lookup_in(
        &self,
        run: &RunListing,
        server: &str,
        tool: &str,
    ) -> Result<Lookup, DispatchError> {
        self.listings.lookup_in(run, server, tool).await
    }

    /// Now on `serve`'s clock, in milliseconds since 1970: what a run's
    /// worker is given as its clock (#266).
    pub(crate) fn now_ms(&self) -> u64 {
        self.run_ids.now_ms()
    }

    /// Starts the run of one call; `mode` is `direct` or `passthrough`, and
    /// `wall` the longest it may take (its server's timeout), when known.
    pub(crate) async fn start(
        &self,
        mode: &str,
        from: &CallContext,
        wall: Option<Duration>,
    ) -> String {
        let run_id = self.run_ids.next();
        let mut run = RunRecord::without_script(&run_id)
            .mode(mode)
            .user(LOCAL_USER);
        if let Some(wall) = wall {
            run = run.wall_ms(u64::try_from(wall.as_millis()).unwrap_or(u64::MAX));
        }
        if let Some(client) = from.client() {
            run = run.client(client_name(client, from.client_was_cut(), &self.secrets));
        }
        run = run.conversation(self.join_conversation(&run_id, from).await);
        self.journal.run_started(run).await;
        self.telemetry
            .run_started(&run_id, mode, None, from.trace());
        run_id
    }

    /// Starts the run of the Python script `code` (`execute_code`, mode
    /// `code`), in Tier 0, with `wall_ms` to run. The journal stores the
    /// script redacted, what a replay needs beside it (`facts`, JRN-005),
    /// and why its plan preview was skipped, when it was (APP-001:
    /// `no_channel`).
    pub(crate) async fn start_script(
        &self,
        code: &str,
        wall_ms: u64,
        plan_skipped: Option<&str>,
        facts: ReplayFacts,
        from: &CallContext,
    ) -> String {
        let run_id = self.run_ids.next();
        let mut run = RunRecord::new(&run_id, "python")
            .user(LOCAL_USER)
            .mode("code")
            .script(code)
            .tier(0)
            .wall_ms(wall_ms)
            .replay(facts);
        if let Some(cause) = plan_skipped {
            run = run.plan_skipped(cause);
        }
        if let Some(client) = from.client() {
            run = run.client(client_name(client, from.client_was_cut(), &self.secrets));
        }
        run = run.conversation(self.join_conversation(&run_id, from).await);
        self.journal.run_started(run).await;
        self.telemetry
            .run_started(&run_id, "code", Some(0), from.trace());
        run_id
    }

    /// A call refused before the gate, because its name is no tool that is
    /// offered (or the tool could not be looked up): nothing is decided or
    /// dispatched, but the attempt is journaled as a run with a rejected
    /// call (#74; threat model A3, probing for tools).
    pub(crate) async fn reject(
        &self,
        mode: &str,
        name: &str,
        arguments: Value,
        error: &ModelError,
        from: &CallContext,
    ) -> CallToolResult {
        // Refused at once: no server, so no timeout, to record.
        let run_id = self.start(mode, from, None).await;
        self.reject_in(&run_id, SEQUENCE, name, arguments, error, Caller::Direct)
            .await;
        let answer = self
            .finish(&run_id, RunEnd::Rejected, &error_result(error))
            .await;
        // Stored before the model hears of it, as a decision is (GAT-001):
        // a refused call is in the journal by the time its answer is read.
        if let Err(error) = self.journal.flush().await {
            tracing::warn!(error = %error, "a rejected call could not be stored");
        }
        answer
    }

    /// Call `seq` of run `run_id` refused before the gate (see
    /// [`reject`](Self::reject)).
    pub(crate) async fn reject_in(
        &self,
        run_id: &str,
        seq: u64,
        name: &str,
        arguments: Value,
        error: &ModelError,
        caller: Caller,
    ) {
        let begun = Instant::now();
        let span = self.telemetry.call_started(run_id, seq, name);
        let call =
            RejectedCall::new(run_id, seq, name, arguments, error.code().as_str()).caller(caller);
        self.journal.rejected(call).await;
        log_call(run_id, name, "rejected", &[], begun, error.code().as_str());
        span.end(SpanEnd {
            error_code: Some(error.code().as_str()),
            ..SpanEnd::default()
        });
    }

    /// The error for a call to `name` (of `server`) that its tool's input
    /// schema refused.
    fn schema_error(&self, name: &str, server: &str, refusal: ArgumentsError) -> ModelError {
        match refusal {
            ArgumentsError::Invalid {
                pointer,
                message,
                value,
            } => {
                // The pointer is made of the caller's keys: quoted whole or
                // not at all (#146).
                let place = if pointer.is_empty() {
                    "the top level".to_owned()
                } else if quotable(&pointer) {
                    format!("`{pointer}`")
                } else {
                    format!("a pointer of {} characters", pointer.chars().count())
                };
                // Redacted and cut by `check_redacted` (#146); fitted here so
                // the rendering cuts it no more.
                ModelError::with_outside_reason(
                    ErrorCode::InvalidArguments,
                    format!(
                        "`{name}` was not called: its arguments do not match its input schema at {place}."
                    ),
                    &sentence(&format!("{message} (the value: {value})")),
                    "Fix the arguments to match the tool's schema (`get_tool` shows it) and call \
                     it again.",
                    Some(self.secrets.as_ref()),
                )
            }
            // Redacted and cut by `check_redacted` (#146); fitted here so the
            // rendering cuts it no more.
            ArgumentsError::SchemaInvalid { reason } => ModelError::with_outside_reason(
                ErrorCode::ToolSchemaInvalid,
                format!("`{name}` cannot be called: its input schema does not compile."),
                &format!(
                    "callgate checks every call against its tool's schema and never skips a broken \
                     one: {}.",
                    reason.trim_end_matches('.')
                ),
                format!(
                    "Use another tool, or tell the user that the server `{server}` must fix the tool's schema."
                ),
                Some(self.secrets.as_ref()),
            ),
            // R3 of the review of #338: no outside text, only two counts.
            ArgumentsError::TooDeep { depth, containers } => ModelError::new(
                ErrorCode::InvalidArguments,
                format!(
                    "`{name}` was not called: its arguments nest {depth} deep, too deep to check \
                     against its input schema."
                ),
                format!(
                    "callgate checks a call's arguments only while their depth times the schema's \
                     objects and arrays ({containers}) is at most {}.",
                    callgate_catalog::MAX_VALIDATION_COST
                ),
                "Pass the arguments with less nesting, as the tool's schema (`get_tool`) shows \
                 them, and call it again.",
            ),
        }
    }

    /// Call `seq` of run `run_id` refused because the script's worker broke
    /// the sandbox protocol (threat model A3): journaled as rejected, with
    /// code `protocol_violation`, the name it asked for (already escaped and
    /// cut) and the kind of violation.
    /// `outside` says when it came outside the run's exchange
    /// (`after_end`, `before_start`; #135).
    pub(crate) async fn violation(
        &self,
        run_id: &str,
        seq: u64,
        name: &str,
        kind: &str,
        outside: Option<&str>,
    ) {
        // A call span too, as for any call refused before the gate: a
        // sandbox violation is what an operator most needs to see (finding
        // 7 of the review of #252). The span redacts, cuts and escapes the
        // name again. A message after the run's end finds no run span, and
        // has none.
        let span = self.telemetry.call_started(run_id, seq, name);
        let mut call = RejectedCall::new(
            run_id,
            seq,
            name,
            Value::Object(serde_json::Map::new()),
            "protocol_violation",
        )
        .caller(Caller::Code)
        .violation(kind);
        if let Some(outside) = outside {
            call = call.reason(outside);
        }
        self.journal.rejected(call).await;
        span.end(SpanEnd {
            error_code: Some("protocol_violation"),
            ..SpanEnd::default()
        });
    }

    /// A script's `callgate.read_output` (EXE-004): a host function, so
    /// only this record, no call, decision or result.
    pub(crate) async fn read_output(&self, read: OutputRead) {
        self.journal.read_output(read).await;
    }

    /// One call to `server`'s `tool`, as a run of its own. `name` is how the
    /// model named it, for messages; the server's progress for it goes to
    /// `progress`, if any; `answer` turns the tool's result into what the
    /// model gets, given the run's id, and says how it cut it (DAT-002),
    /// before the result is journaled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run(
        &self,
        mode: &str,
        name: &str,
        server: &str,
        (tool, listed_at): (&Tool, Option<u64>),
        arguments: Value,
        from: &CallContext,
        progress: Option<&dyn ProgressSink>,
        answer: impl FnOnce(&str, CallToolResult) -> Shaped + Send,
    ) -> CallToolResult {
        let run_id = self
            .start(mode, from, self.dispatcher.timeout(server))
            .await;
        let call = Dispatch {
            run_id: &run_id,
            seq: SEQUENCE,
            name,
            server,
            tool,
            listed_at,
            caller: Caller::Direct,
            progress,
            pause: None,
            client: Some(from),
            suspend: None,
            resume: None,
            recorded: None,
        };
        let shape = |result| answer(&run_id, result);
        let (shown, end) = match self.call(call, arguments, shape).await {
            CallEnd::Answered(result, _) => (result, RunEnd::Done),
            CallEnd::Rejected(error) => (error_result(&error), RunEnd::Rejected),
            CallEnd::Denied(error) => (error_result(&error), RunEnd::Denied),
            CallEnd::Failed(error) | CallEnd::Stopped(error) => {
                (error_result(&error), RunEnd::Failed)
            }
            // A direct call waits live: it has no run to store.
            CallEnd::Suspended { .. } => {
                (error_result(&direct_call_suspended(name)), RunEnd::Failed)
            }
        };
        let rejected = end == RunEnd::Rejected;
        let shown = self.finish(&run_id, end, &shown).await;
        if rejected {
            // A call refused before the gate is stored before the model
            // hears of it, as in `reject`: it has no decision record that
            // the gate would have written first.
            if let Err(error) = self.journal.flush().await {
                tracing::warn!(error = %error, "a rejected call could not be stored");
            }
        }
        shown
    }

    /// Run `run_id`'s taint so far, sorted (GAT-004).
    pub(crate) fn run_taint(&self, run_id: &str) -> Vec<String> {
        let mut labels: Vec<String> = lock(&self.taints)
            .get(run_id)
            .map(|taint| taint.iter().map(|t| t.label.clone()).collect())
            .unwrap_or_default();
        labels.sort();
        labels
    }

    /// Each label of run `run_id`'s taint with the call that first added
    /// it, in the order the run read them: what an approval request names
    /// as its `why` (ruling 5 on #215; gate.md, "Approvals"), and what a
    /// kept output carries to a run that reads it.
    pub(crate) fn run_why(&self, run_id: &str) -> Vec<Taint> {
        lock(&self.taints).get(run_id).cloned().unwrap_or_default()
    }

    /// What a kept output of run `run_id` carries to a run that reads it
    /// (#332): the run's own [`run_why`](Self::run_why), then each label of
    /// the conversation floor the run was decided with that the run did not
    /// add itself, as the conversation's (`from: "conversation"`): the
    /// output was written by a model that had seen it, though no call of
    /// this run returned it (J3 on #281).
    pub(crate) fn output_why(&self, run_id: &str) -> Vec<Taint> {
        let mut why = self.run_why(run_id);
        let floor = lock(&self.run_conversations)
            .get(run_id)
            .map(|conversation| conversation.floor.clone())
            .unwrap_or_default();
        for label in floor {
            if !why.iter().any(|had| had.label == label) {
                why.push(Taint::conversation(label, None));
            }
        }
        why
    }

    /// Adds `added` to run `run_id`'s taint, in order: a result's source
    /// labels, or a read output's run's taint, which comes in when the read
    /// happens. A label keeps the call that first added it and its place,
    /// and taint never shrinks within a run.
    pub(crate) fn taint(&self, run_id: &str, added: impl IntoIterator<Item = Taint>) {
        let mut taints = lock(&self.taints);
        for taint in added {
            let run = taints.entry(run_id.to_owned()).or_default();
            if !run.iter().any(|had| had.label == taint.label) {
                run.push(taint);
            }
        }
    }

    /// Forgets run `run_id`'s taint and plan: the run has ended, or is
    /// suspended, and its taint is rebuilt from its journal and its plan
    /// read from its snapshot when it resumes (APP-006).
    pub(crate) fn forget_run(&self, run_id: &str) {
        lock(&self.taints).remove(run_id);
        lock(&self.plans).remove(run_id);
    }

    /// Run `run_id`'s calls are approved by the plan of request
    /// `approval_id`, which a person approved before the script ran
    /// (APP-001): an `ask` is answered from its bound sites first.
    pub(crate) fn planned(&self, run_id: &str, approval_id: &str) {
        lock(&self.plans).insert(run_id.to_owned(), approval_id.to_owned());
    }

    /// The approved plan of run `run_id`, when it has one (APP-001).
    pub(crate) fn plan_of(&self, run_id: &str) -> Option<String> {
        lock(&self.plans).get(run_id).cloned()
    }

    /// The labels of a plan's call site to `server`'s `tool` with
    /// `arguments`, whose `dynamic` ones are known only when it runs
    /// (APP-001): as a script's call to it would have them, where a `when`
    /// on a dynamic argument counts as holding, and those labels on their
    /// own (`callgate_policy::labels::Resolved::preview_uses`).
    pub(crate) fn preview_labels(
        &self,
        server: &str,
        tool: &Tool,
        arguments: &Value,
        dynamic: &[String],
    ) -> (Vec<LabelUse>, Vec<String>) {
        self.labels
            .resolve(server, tool)
            .preview_uses(arguments, Caller::Code, dynamic)
    }

    /// The gate's preview of `call` in `run`, with `unknowns` not known
    /// before the script runs (APP-001): its protected paths, then its
    /// policy, as `check` decides. Nothing is recorded or allowed.
    pub(crate) async fn preview(
        &self,
        call: &Call,
        run: &RunState,
        unknowns: &Unknowns,
    ) -> Previewed {
        self.gate.preview_call(call, run, unknowns).await
    }

    /// One call of a run: checked against its tool's input schema,
    /// journaled, decided by the gate, made with the gate's permit (the only
    /// way to the dispatcher), and its result journaled. Arguments the
    /// schema refuses, or a schema that does not compile, end it before the
    /// gate: a rejected call with reason `schema` (#113). `shape` turns
    /// the tool's result into what the caller gets before the result is
    /// journaled, so the record says how it was cut (DAT-002;
    /// [`Shaped::whole`] for all of it). The record's size and hash are of
    /// the server's own result.
    pub(crate) async fn call(
        &self,
        call: Dispatch<'_>,
        arguments: Value,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
    ) -> CallEnd {
        match self.begin(call, arguments).await {
            Started::Ended(end) => end,
            Started::Begun(begun) => self.complete_shaped(*begun, None, shape).await,
        }
    }

    /// The first half of [`call`](Self::call): the call's checks, its call
    /// record and the gate's first decision, nothing sent. A batch decides
    /// every call this way before it finishes any (EXE-006, ruling 1 on
    /// #229). A call refused before the gate ends here.
    pub(crate) async fn begin<'a>(&self, call: Dispatch<'a>, arguments: Value) -> Started<'a> {
        let Dispatch {
            run_id,
            seq,
            name,
            server,
            tool,
            listed_at,
            caller,
            progress,
            pause,
            client,
            suspend,
            resume,
            recorded,
        } = call;
        let namespaced = format!("{server}.{}", tool.name);
        let begun = Instant::now();
        // Ended by whatever the call ends with; dropped, as a call cut off
        // when its run ended, it ends with the run.
        let span = self.telemetry.call_started(run_id, seq, &namespaced);
        // EXP-004: the calling mode, in the one place every call passes,
        // after the lookup and before the gate (ruling 3 of the review of
        // #248). A code-only tool is refused to any caller but a script,
        // and a direct-only one to a script. Refused like a schema
        // refusal: journaled under the tool's own name, nothing sent.
        let refused = match self.mode(&namespaced) {
            CallingMode::CodeOnly if caller != Caller::Code => {
                Some(not_callable_directly(&namespaced, self.scripts))
            }
            CallingMode::DirectOnly if caller == Caller::Code => {
                Some(not_callable_from_code(&namespaced))
            }
            _ => None,
        };
        if let Some(error) = refused {
            let call =
                RejectedCall::new(run_id, seq, &namespaced, arguments, error.code().as_str())
                    .caller(caller);
            self.journal.rejected(call).await;
            log_call(
                run_id,
                &namespaced,
                "rejected",
                &[],
                begun,
                error.code().as_str(),
            );
            span.end(SpanEnd {
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Rejected(error));
        }
        // C2 of the review of #275: the tool was looked up at a listing
        // epoch. When the server's epoch moved since (a reconnect, a server
        // updated on restart, or `list_changed`), it is listed again,
        // through the pin check, before the call is decided: a changed
        // tool is refused as quarantined, and nothing is sent.
        let relisted;
        let mut checked_at = None;
        let tool = match listed_at {
            None => tool,
            Some(listed_at) => match self.listing_now(name, server, &tool.name, listed_at).await {
                Ok((None, epoch)) => {
                    checked_at = Some(epoch);
                    tool
                }
                Ok((Some(fresh), epoch)) => {
                    checked_at = Some(epoch);
                    relisted = fresh;
                    &relisted
                }
                Err(error) => {
                    let call = RejectedCall::new(
                        run_id,
                        seq,
                        &namespaced,
                        arguments,
                        error.code().as_str(),
                    )
                    .caller(caller);
                    self.journal.rejected(call).await;
                    log_call(
                        run_id,
                        &namespaced,
                        "rejected",
                        &[],
                        begun,
                        error.code().as_str(),
                    );
                    span.end(SpanEnd {
                        error_code: Some(error.code().as_str()),
                        ..SpanEnd::default()
                    });
                    return Started::Ended(CallEnd::Rejected(error));
                }
            },
        };
        // The error quotes the server's schema and the caller's value:
        // redacted before it is cut (#146).
        if let Err(refusal) =
            self.schemas
                .check_redacted(&tool.input_schema, &arguments, Some(self.secrets.as_ref()))
        {
            let error = self.schema_error(name, server, refusal);
            let call =
                RejectedCall::new(run_id, seq, &namespaced, arguments, error.code().as_str())
                    .caller(caller)
                    .reason("schema");
            self.journal.rejected(call).await;
            log_call(
                run_id,
                &namespaced,
                "rejected",
                &[],
                begun,
                error.code().as_str(),
            );
            span.end(SpanEnd {
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Rejected(error));
        }
        let argument_bytes = serde_json::to_vec(&arguments).map_or(0, |bytes| bytes.len());
        // The call record goes first: it admits the gate's decision. A
        // resumed run's call that asked has its record from before the run
        // was suspended, checked to be this call (A1 of the review of #280):
        // it admits this decision too, and no second record is written (A6).
        let record = CallRecord::new(run_id, seq, &namespaced, arguments.clone()).caller(caller);
        if resume.is_some() {
            self.journal.readmit(record).await;
        } else {
            self.journal.call(record).await;
        }
        if let Some(recorded) = recorded {
            recorded.recorded(seq, name);
        }
        // JRN-004: the plain key of the plain arguments, also for a call
        // whose arguments the journal keeps redacted.
        let key = idempotency_key(run_id, seq, &namespaced, &args_hash(&arguments));
        let labels = self.labels.resolve(server, tool).uses(&arguments, caller);
        // What this call's result adds to the run's taint: its source
        // labels, as resolved for these arguments (a `when` holds or not).
        let mut sources = callgate_policy::labels::split(&labels).0;
        sources.sort();
        sources.dedup();
        let mut call = Call::new(&namespaced, arguments)
            .sequence(seq)
            .caller(caller)
            .labels(labels)
            .idempotency_key(key);
        if let Some(traceparent) = span.traceparent() {
            call = call.traceparent(traceparent);
        }
        // The dispatcher sends it only while the server's listing epoch is
        // the one it was checked at (C2).
        if let Some(epoch) = checked_at {
            call = call.listed_at(epoch);
        }
        // A person's refusal of the call before its run was suspended is
        // final: the policy now can make it stricter, never looser (A3 of
        // the review of #280).
        if let (Some(approval_id), Some(approver)) = (resume, &self.approver)
            && let Some(refused) = approver.refused_before(approval_id).await
        {
            call = call.refused_before(refused);
        }
        let state = RunState::new(run_id)
            .calls(seq.saturating_sub(1))
            .taint(self.run_taint(run_id));
        // GAT-005: the conversation's taint, read now, so a run decides
        // each call with what other runs of the conversation added since it
        // began; one the store cannot return fails the call closed. It is
        // the run's floor, which a run stored at this call keeps (J2).
        let (state, floor) = match self.conversation_taint(run_id).await {
            Ok(labels) => (state.conversation_taint(labels.clone()), labels),
            Err(()) => (state.conversation_taint_unavailable(), Vec::new()),
        };
        // APP-008: a direct call in a conversation whose denials reached
        // `denials_per_conversation` is refused, whatever the policy says;
        // one whose count the store cannot return fails closed, as for its
        // taint, which the same row holds. A script's calls are not: only
        // a new script is refused (`refused_script`).
        // Every call but a script's: one kind added later does not pass the
        // check (F6 of the design review of #291).
        let state = if caller != Caller::Code {
            match self.conversation_spent(run_id).await {
                Ok(None) => state,
                Ok(Some(reason)) => state.conversation_spent(reason),
                Err(()) => state.conversation_taint_unavailable(),
            }
        } else {
            state
        };
        // APP-001: a site of the run's approved plan that binds this call
        // answers its ask, and is spent; a resumed call asked already, so
        // no plan covers it. Decided before the check, so the ask's one
        // record says why the plan did not answer (the ruling of 13 Dec on
        // #288), and here, so a batch never asks a person about a call its
        // plan answers. A site answers only the question it was shown:
        // each rule that asks now must be among its rules (ruling 7).
        let mut planned = None;
        if let (Some(approver), None, Some(plan)) = (&self.approver, resume, self.plan_of(run_id))
            && let Some(asking) = self.gate.asking(&call, &state).await
        {
            let engine = approver.engine();
            let called = Called {
                run_id,
                tool: &namespaced,
                arguments: call.args(),
            };
            match engine
                .plan_answer(&plan, &called, &asking, engine.now_ms())
                .await
            {
                Ok(approval) => planned = Some(approval),
                Err(Some(miss)) => {
                    call = call.plan_unanswered(PlanUnanswered {
                        approval_id: plan,
                        miss,
                    });
                }
                Err(None) => {}
            }
        }
        let outcome = self.gate.check(&call, &state).await;
        // An ask names the call that first added each label of the taint
        // the gate decided with (ruling 5 on #215).
        let why = match &outcome {
            Outcome::NeedsApproval(_) => self.run_why(run_id),
            _ => Vec::new(),
        };
        Started::Begun(Box::new(Begun {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            pause,
            client,
            sources,
            sampled: tool.output_schema.is_none(),
            why,
            suspend,
            floor,
            resume,
            planned,
            outcome,
        }))
    }

    /// The second half of [`call`](Self::call), with `shape` as it takes it
    /// (DAT-002): [`resolve`](Self::resolve), then, for an allowed call,
    /// [`send_shaped`](Self::send_shaped).
    pub(crate) async fn complete_shaped(
        &self,
        begun: Begun<'_>,
        answered: Option<Waited>,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
    ) -> CallEnd {
        match self.resolve(begun, answered).await {
            Resolved::Ended(end) => end,
            Resolved::Ready(ready) => self.send_shaped(*ready, shape, None).await,
        }
    }

    /// The first part of [`complete_shaped`](Self::complete_shaped): a begun call's final
    /// decision, its ask answered (by `answered`, when its batch asked
    /// already, else by asking now), and the journal's check. It ends here,
    /// unsent, or is ready to send ([`send_shaped`](Self::send_shaped)).
    /// A script's batch sends each of its ready calls before it delivers
    /// any call that ended here (F1 of the re-check of #285).
    pub(crate) async fn resolve<'a>(
        &self,
        begun: Begun<'a>,
        answered: Option<Waited>,
    ) -> Resolved<'a> {
        let Begun {
            run_id,
            seq,
            name,
            namespaced,
            call,
            mut span,
            begun,
            argument_bytes,
            progress,
            pause,
            client,
            sources,
            sampled,
            why,
            suspend,
            floor,
            resume,
            planned,
            outcome,
        } = begun;
        let ended = Resolved::Ended;
        let permit = match outcome {
            Outcome::Allowed(permit) => permit,
            Outcome::Denied(decision) => {
                let end = denied_end(run_id, &namespaced, name, &decision, begun, span);
                self.count_denial(run_id, &namespaced, &end).await;
                return ended(end);
            }
            Outcome::NeedsApproval(ticket) => {
                // APP-005: a person decides, and the gate decides again
                // with the answer. A site of the run's approved plan that
                // binds this call answered it in `begin` (APP-001). A
                // batch's asking calls each asked a request of their own
                // already (EXE-006, `Approver::ask_each`); a lone one asks
                // here, and its run can suspend.
                let waited = match (planned, answered, &self.approver) {
                    (Some(approval), _, _) => Waited::Answered(Answered::Planned(approval)),
                    (None, Some(waited), _) => waited,
                    (None, None, Some(approver)) => {
                        approver
                            .ask(Ask {
                                run_id,
                                seq,
                                tool: &namespaced,
                                arguments: call.args(),
                                decision: ticket.decision(),
                                why,
                                pause,
                                client,
                                suspend: suspend.map(|suspend| suspend.with_floor(&floor)),
                                resume,
                            })
                            .await
                    }
                    (None, None, None) => Waited::Answered(Answered::Unavailable),
                };
                let answered = match waited {
                    // A person's approval resets the denials of the run's
                    // conversations (APP-008).
                    Waited::Answered(answered @ Answered::Approved(_)) => {
                        self.reset_denials(run_id).await;
                        answered
                    }
                    Waited::Answered(answered) => answered,
                    // A batch's approval is spent now, at the call's turn
                    // (R3 of the re-check of #291).
                    Waited::Approved { approval_id } => {
                        let answered = match &self.approver {
                            Some(approver) => {
                                let called = Called {
                                    run_id,
                                    tool: &namespaced,
                                    arguments: call.args(),
                                };
                                approver.spend(&approval_id, &called).await
                            }
                            None => Answered::Unavailable,
                        };
                        if matches!(answered, Answered::Approved(_)) {
                            self.reset_denials(run_id).await;
                        }
                        answered
                    }
                    // APP-006: the run is stored and stops here; the call
                    // is decided again when it resumes.
                    Waited::Suspended {
                        approval_id,
                        expires_at_ms,
                    } => {
                        log_call(
                            run_id,
                            &namespaced,
                            "ask",
                            &ticket.decision().rules,
                            begun,
                            "suspended",
                        );
                        span.end(SpanEnd {
                            verdict: Some("ask"),
                            rules: ticket.decision().rules.clone(),
                            ..SpanEnd::default()
                        });
                        return ended(CallEnd::Suspended {
                            approval_id,
                            expires_at_ms,
                        });
                    }
                    Waited::Failed(error) => {
                        log_call(
                            run_id,
                            &namespaced,
                            "ask",
                            &ticket.decision().rules,
                            begun,
                            error.code().as_str(),
                        );
                        span.end(SpanEnd {
                            verdict: Some("ask"),
                            rules: ticket.decision().rules.clone(),
                            error_code: Some(error.code().as_str()),
                            ..SpanEnd::default()
                        });
                        return ended(CallEnd::Stopped(error));
                    }
                };
                match self.gate.answer(ticket, answered).await {
                    Outcome::Allowed(permit) => permit,
                    Outcome::Denied(decision) => {
                        let end = denied_end(run_id, &namespaced, name, &decision, begun, span);
                        self.count_denial(run_id, &namespaced, &end).await;
                        return ended(end);
                    }
                    // `answer` decides once: it never asks again.
                    Outcome::NeedsApproval(ticket) => {
                        let decision = ticket.decision();
                        let error = denial(name, decision);
                        span.end(SpanEnd {
                            verdict: Some(decision.verdict.as_str()),
                            rules: decision.rules.clone(),
                            error_code: Some(error.code().as_str()),
                            ..SpanEnd::default()
                        });
                        let end = CallEnd::Denied(error);
                        self.count_denial(run_id, &namespaced, &end).await;
                        return ended(end);
                    }
                }
            }
        };
        let rules = permit.rules().to_vec();
        span.allowed(&rules);
        // data.md, "Journal": no audit, no action.
        if self.journal.ensure_writable(run_id).is_err() {
            log_call(run_id, &namespaced, "allow", &rules, begun, "journal_error");
            span.end(SpanEnd {
                verdict: Some("allow"),
                rules: rules.clone(),
                error_code: Some(ErrorCode::JournalError.as_str()),
                ..SpanEnd::default()
            });
            return ended(CallEnd::Failed(ModelError::new(
                ErrorCode::JournalError,
                format!("callgate could not record the call to `{name}`, so it did not make it."),
                "No call is made without its record in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            )));
        }
        Resolved::Ready(Box::new(Ready {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            sources,
            sampled,
            permit,
            rules,
        }))
    }

    /// [`send_shaped`](Self::send_shaped), the whole result kept.
    pub(crate) async fn send(
        &self,
        ready: Ready<'_>,
        sent: tokio::sync::oneshot::Sender<()>,
    ) -> CallEnd {
        self.send_shaped(ready, Shaped::whole, Some(sent)).await
    }

    /// The second part of [`complete_shaped`](Self::complete_shaped): a call
    /// [`resolve`](Self::resolve) left ready, made with the gate's permit
    /// (the only way to the dispatcher), and its result journaled, with
    /// `shape` as [`call`](Self::call) takes it (DAT-002). `sent` is told
    /// once the request is out ([`Dispatcher::call_sending`]).
    pub(crate) async fn send_shaped(
        &self,
        ready: Ready<'_>,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
        sent: Option<tokio::sync::oneshot::Sender<()>>,
    ) -> CallEnd {
        let Ready {
            run_id,
            seq,
            name,
            namespaced,
            call,
            span,
            begun,
            argument_bytes,
            progress,
            sources,
            sampled,
            permit,
            rules,
        } = ready;
        let started = Instant::now();
        let outcome = self
            .dispatcher
            .call_sending(permit, call, progress, sent)
            .await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // GAT-004 criterion 4: a result carries the server's content, as an
        // answer, an `isError` result or a JSON-RPC error with the server's
        // text (`protocol_error`), and taints the run before the worker sees
        // it. callgate's own failures (a timeout, an unavailable server, a
        // refusal of its own) carry none of the server's content, and add
        // nothing.
        let from_server = match &outcome {
            Ok(_) => true,
            Err(error) => error.code() == "protocol_error",
        };
        let labels_added = if from_server { sources } else { Vec::new() };
        self.taint(
            run_id,
            labels_added
                .iter()
                .map(|label| Taint::call(label.clone(), namespaced.clone(), None)),
        );
        let (status, recorded, code, end, truncated) = match outcome {
            Ok(result) => {
                let (status, code) = if result.is_error == Some(true) {
                    (CallStatus::ToolError, Some(ErrorCode::ToolError))
                } else {
                    (CallStatus::Ok, None)
                };
                let recorded = serde_json::to_value(&result).unwrap_or(Value::Null);
                let shaped = shape(result);
                (
                    status,
                    recorded,
                    code,
                    CallEnd::Answered(shaped.result, 0),
                    shaped.truncated,
                )
            }
            Err(error) => {
                tracing::warn!(tool = %namespaced, error = %error, "a call failed");
                let error = dispatch_error(name, &error);
                (
                    CallStatus::Failed,
                    error.structured(),
                    Some(error.code()),
                    CallEnd::Failed(error),
                    None,
                )
            }
        };
        // The size the journal records: of the result's canonical JSON,
        // computed once and handed to the journal (finding 3 of the review
        // of #252). A script's run adds it up (DAT-002), and a replay counts
        // the same size again from the record (#311).
        let canonical = callgate_gate::canonical_json(&recorded);
        let result_bytes = canonical.len();
        let end = match end {
            CallEnd::Answered(result, _) => {
                CallEnd::Answered(result, u64::try_from(result_bytes).unwrap_or(u64::MAX))
            }
            other => other,
        };
        let recording = span.recording();
        span.end(SpanEnd {
            verdict: Some("allow"),
            rules: rules.clone(),
            result_bytes: recording.then_some(result_bytes),
            error_code: code.map(ErrorCode::as_str),
        });
        let mut record = ResultRecord::new(run_id, seq, status, recorded)
            .duration_ms(duration_ms)
            .labels_added(labels_added);
        if let Some(code) = code {
            record = record.error_code(code.as_str());
        }
        record = record.canonical(canonical);
        let was_cut = truncated.is_some();
        if let Some(truncated) = truncated {
            record = record.truncated(truncated);
        }
        self.journal.result(record).await;
        // TYP-004: a successful result of a tool without an `outputSchema`
        // is a sample; queued, never waited for. One that DAT-002 cut is
        // not what the tool returns, so it is none.
        if let (Some(observations), CallEnd::Answered(result, _)) = (&self.observations, &end)
            && status == CallStatus::Ok
            && !was_cut
            && sampled
            && result_bytes <= MAX_SAMPLE_BYTES
            && let Some(pinned) = self.listings.pins().lock().get(&namespaced)
        {
            observations.sample(&namespaced, &pinned.pin, result, result_bytes);
        }
        log_call(run_id, &namespaced, "allow", &rules, begun, status.as_str());
        // Sizes only, never values (data.md, "Telemetry").
        tracing::debug!(
            run_id = %run_id,
            tool = %namespaced,
            argument_bytes,
            result_bytes,
            "call sizes",
        );
        end
    }

    /// Call `seq` of run `run_id` was in flight when the run ended for
    /// `reason`: its end, with no result (decision on #107). [`NOT_SENT`]
    /// for a call decided and never sent.
    pub(crate) async fn abandoned(&self, run_id: &str, seq: u64, reason: &str) {
        self.journal
            .result(ResultRecord::abandoned(run_id, seq, reason))
            .await;
    }

    /// Whether `server`'s listing epoch is still `listed_at`, the one tool
    /// `tool_name` was looked up at, once connected (C2 of the review of
    /// #275): the epoch now and `None` when it is; otherwise the tool as
    /// the server lists it now, through the pin check, and the new
    /// listing's epoch. A tool the new listing quarantines, or no longer
    /// lists, is an error, and nothing is sent.
    async fn listing_now(
        &self,
        name: &str,
        server: &str,
        tool_name: &str,
        listed_at: u64,
    ) -> Result<(Option<Tool>, u64), ModelError> {
        let now = self
            .dispatcher
            .connected_epoch(server)
            .await
            .map_err(|error| dispatch_error(name, &error))?;
        if now == listed_at {
            return Ok((None, now));
        }
        match self.listings.relisted(server, tool_name).await {
            Ok(Lookup::Offered(tool, epoch)) => Ok((Some(tool), epoch)),
            Ok(Lookup::Quarantined(changed)) => Err(quarantined_tool(server, tool_name, &changed)),
            Ok(Lookup::NotListed) => Err(unknown_tool(
                name,
                "Its server no longer lists it: the server reconnected or said its tools changed.",
                "Call a tool its server lists now; `search_tools` finds them.",
            )),
            Err(error) => Err(dispatch_error(name, &error)),
        }
    }

    /// Ends the run, whose output is `answer`: what the client receives,
    /// once the run's taint has joined its conversation ([`Calls::conclude`]).
    pub(crate) async fn finish(
        &self,
        run_id: &str,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> CallToolResult {
        let answer = self.conclude(run_id, answer).await.answer;
        self.forget_run(run_id);
        self.journal
            .run_finished(finished(run_id, end, &answer))
            .await;
        self.telemetry.run_finished(run_id, answer_code(&answer));
        answer
    }

    /// The journal the calls are recorded in.
    pub(crate) fn journal(&self) -> &Arc<Journal> {
        &self.journal
    }

    /// Joins script run `run_id`, started on another `serve` and now run
    /// here for a retry that answered its plan request (APP-001), to the
    /// conversation it started in, as its `run_started` names it, and to
    /// the retry's (`from`), as a resume does (GAT-005; the ruling on
    /// #281). `Err` when its start cannot be read, so its conversation's
    /// taint is unknown: the retry is refused, failing closed.
    pub(crate) async fn join_planned(&self, run_id: &str, from: &CallContext) -> Result<(), ()> {
        let entries = self.journal.entries(run_id).await.map_err(|error| {
            tracing::warn!(run_id = %run_id, error = %error, "a planned run's start cannot be read");
        })?;
        let started_in = entries
            .iter()
            .find(|entry| entry.kind == callgate_journal::EntryKind::RunStarted)
            .and_then(|entry| entry.data["conversation_id"].as_str().map(str::to_owned));
        self.join_conversations(run_id, from, started_in.as_deref(), &[])
            .await;
        Ok(())
    }

    /// The taint of run `run_id`'s conversations now, for its plan preview
    /// (APP-001 x GAT-005): what its calls would be decided with, read as a
    /// call reads it. `Err` when the store cannot return it.
    pub(crate) async fn analysis_taint(&self, run_id: &str) -> Result<Vec<String>, ()> {
        self.conversation_taint(run_id).await
    }

    /// Forgets the conversations run `run_id` joined here without ending
    /// it: a plan's retry that turns out not to run it (APP-001).
    pub(crate) fn leave(&self, run_id: &str) {
        lock(&self.run_conversations).remove(run_id);
    }

    /// Continues script run `run_id`, suspended for approval, as `from`
    /// resumed it (APP-006): the resume is the `run_state` that leaves
    /// `suspended`.
    pub(crate) async fn resume_script(
        &self,
        run_id: &str,
        from: &CallContext,
        started_in: Option<&str>,
        floor: &[String],
    ) {
        // GAT-005 x APP-006 (the ruling on #281): the resumed run belongs to
        // the conversation it started in (`started_in`, its key as the
        // stored run names it) and to the one that resumes it, which may be
        // another (another session, a restart). It decides with the union
        // of their taint, and its answer taints both. Its floor starts from
        // the one its stored run kept (`floor`), so a wait longer than
        // `conversation_ttl` clears none of it (J2 of the delta re-review).
        self.join_conversations(run_id, from, started_in, floor)
            .await;
        self.journal.run_state(run_id, RunStateKind::Running).await;
        self.telemetry
            .run_started(run_id, "code", Some(0), from.trace());
    }

    /// Ends a script's run before any worker ran it (APP-001): `end`, with
    /// `answer`'s code: its plan was refused, or it has none. What the model
    /// receives, once the run's taint (its floor: no call ran) joined its
    /// conversation, as for any run that ends (GAT-005).
    pub(crate) async fn refuse_script(
        &self,
        run_id: &str,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> CallToolResult {
        let answer = self.conclude(run_id, answer).await.answer;
        self.forget_run(run_id);
        let mut record = finished(run_id, end, &answer);
        if let Some(code) = answer_code(&answer) {
            record = record.code(code);
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(&answer));
        answer
    }

    /// Ends a script's run stopped at a call (APP-006): failed, with `code`,
    /// and when it stopped at call `seq`, that sequence and why (`cause`,
    /// such as `replay_diverged`). What the model receives, once its taint
    /// joined its conversation, as for any run that ends (GAT-005), and
    /// what is kept for a later delivery.
    pub(crate) async fn stop_script(
        &self,
        run_id: &str,
        answer: &CallToolResult,
        code: &str,
        at: Option<(u64, Option<String>)>,
    ) -> Ended {
        let ended = self.conclude(run_id, answer).await;
        let answer = &ended.answer;
        self.forget_run(run_id);
        let mut record = finished(run_id, RunEnd::Failed, answer).code(code);
        if let Some((seq, cause)) = at {
            record = record.sequence(seq);
            if let Some(cause) = cause {
                record = record.cause(cause);
            }
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(answer));
        ended
    }

    /// What the model receives when run `run_id` is stored to wait for a
    /// person (APP-006): `answer` (`approval_pending`), once the run's taint
    /// so far has joined its conversation (GAT-005). What the run read has
    /// reached the model through what it printed, so a later call in the
    /// conversation is decided with it before the run resumes. A resume
    /// rebuilds the run's own taint from its journal, and starts from the
    /// floor its stored run kept.
    pub(crate) async fn suspend_script(
        &self,
        run_id: &str,
        answer: &CallToolResult,
    ) -> CallToolResult {
        let answer = self.conclude(run_id, answer).await.answer;
        self.forget_run(run_id);
        answer
    }

    /// Ends a script's run: its answer, what the script printed as the
    /// client was shown it (`None` when the worker failed), how the
    /// script failed in its worker, with the limit that stopped it
    /// (EXE-003), and the code a run the host ended was ended with
    /// (APP-008's `too_many_denials`). What the model receives, and what a suspended run keeps
    /// for a later delivery (J1, L2).
    pub(crate) async fn finish_script(
        &self,
        run_id: &str,
        end: RunEnd,
        answer: &CallToolResult,
        printed: Option<Printed<'_>>,
        failing: Option<Failing<'_>>,
        code: Option<&str>,
    ) -> Ended {
        let ended = self.conclude(run_id, answer).await;
        let answer = &ended.answer;
        self.forget_run(run_id);
        let mut record = finished(run_id, end, answer);
        if let Some(printed) = printed {
            record = record
                .output(printed.shown)
                .printed_bytes(printed_bytes(answer, printed.shown));
            if printed.redacted {
                record = record.output_redacted();
            }
        }
        if let Some(failing) = failing {
            record = record.failure(failing.kind);
            if let Some(limit) = failing.limit {
                record = record.limit(limit);
            }
        }
        if let Some(code) = code {
            record = record.code(code);
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(answer));
        ended
    }
}

/// What a script printed, for its run's end (JRN-002, JRN-005).
pub(crate) struct Printed<'a> {
    /// What the client was shown: redacted, and cut at `output_kb`.
    pub(crate) shown: &'a str,
    /// Whether redaction changed what the script printed (F2 of the review
    /// of #277), so the output shown is not the output a replay would print.
    pub(crate) redacted: bool,
}

/// How a script failed in its worker, for its run's end (F1 of the review
/// of #277).
pub(crate) struct Failing<'a> {
    /// `syntax`, `unsupported_feature`, `runtime` or `limit`.
    pub(crate) kind: &'a str,
    /// The limit that stopped it, if one did.
    pub(crate) limit: Option<&'a str>,
}

/// A run's answer withheld because what the run read could not be added to
/// its conversation (GAT-005): its calls were made, but none of their data
/// reaches the model unrecorded.
pub(crate) fn taint_unavailable_answer() -> ModelError {
    ModelError::new(
        ErrorCode::TaintUnavailable,
        "callgate could not record what this conversation read, so it withheld the answer.",
        "Everything that reaches the model is added to its conversation first, and the store \
         could not take it. The calls were made.",
        "Do not repeat the calls; tell the user the store is unavailable.",
    )
}

/// A new script refused because its conversation's denials could not be
/// read (APP-008; F3 of the design review of #291).
fn script_taint_unavailable() -> ModelError {
    ModelError::new(
        ErrorCode::TaintUnavailable,
        "callgate could not read what this conversation has seen, so it did not run the script.",
        "A script runs only once callgate knows its conversation may still make calls, and the \
         store could not say.",
        "Try again later; if it keeps failing, tell the user the store is unavailable.",
    )
}

/// A key no one else has, for conversation ids' MACs when `serve` gives
/// none ([`Calls::conversations`]); all zeros if the operating system gives
/// no randomness, which only tests reach.
fn random_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    let _ = getrandom::fill(&mut key);
    key
}

/// The model-facing code (DX-002) of `answer`, when it is an error.
fn answer_code(answer: &CallToolResult) -> Option<&str> {
    if answer.is_error != Some(true) {
        return None;
    }
    answer.structured_content.as_ref()?.get("code")?.as_str()
}

/// How many bytes a script printed in all, before `shown` was cut at
/// `output_kb` (JRN-005, OQ3 on #222): what its answer says was cut
/// (`truncated.total_bytes`, in its details for a failed script), or
/// `shown` whole.
fn printed_bytes(answer: &CallToolResult, shown: &str) -> u64 {
    let content = answer.structured_content.as_ref();
    content
        .and_then(|content| {
            content["truncated"]["total_bytes"]
                .as_u64()
                .or_else(|| content["details"]["truncated"]["total_bytes"].as_u64())
        })
        .unwrap_or(u64::try_from(shown.len()).unwrap_or(u64::MAX))
}

/// The record that ends run `run_id`, with the size of `answer`.
fn finished(run_id: &str, end: RunEnd, answer: &CallToolResult) -> RunFinished {
    let size = serde_json::to_vec(answer).map_or(0, |bytes| bytes.len());
    RunFinished::new(run_id, end).output_size(u64::try_from(size).unwrap_or(u64::MAX))
}

/// The one `info` line of a call (#103): its run, tool, verdict, the rules
/// that matched, how long it took and how it ended. Never its arguments or
/// result (data.md, "Telemetry").
fn log_call(
    run_id: &str,
    tool: &str,
    verdict: &str,
    rules: &[String],
    begun: Instant,
    outcome: &str,
) {
    let duration_ms = u64::try_from(begun.elapsed().as_millis()).unwrap_or(u64::MAX);
    tracing::info!(
        run_id = %run_id,
        tool = %tool,
        verdict = %verdict,
        rule_ids = ?rules,
        duration_ms,
        outcome = %outcome,
        "call",
    );
}

/// A call past its checks and the gate's first decision ([`Calls::begin`]),
/// to finish with [`Calls::complete_shaped`], or [`Calls::resolve`] and
/// [`Calls::send`].
pub(crate) struct Begun<'a> {
    run_id: &'a str,
    seq: u64,
    name: &'a str,
    namespaced: String,
    call: Call,
    span: OpenCall,
    begun: Instant,
    argument_bytes: usize,
    progress: Option<&'a dyn ProgressSink>,
    pause: Option<&'a PauseClock>,
    client: Option<&'a CallContext>,
    /// The source labels this call's result adds to the run's taint.
    sources: Vec<String>,
    /// Whether its tool has no `outputSchema`, so a successful result is a
    /// sample of its observed type (TYP-004).
    sampled: bool,
    /// For an ask, the call that first added each label of the run's taint
    /// when the gate decided.
    why: Vec<Taint>,
    /// How the run is stored if this call's ask suspends it (APP-006).
    suspend: Option<Suspend<'a>>,
    /// The conversation's taint the gate decided this call with: the
    /// run's floor, which a run stored at this call keeps (GAT-005, J2).
    floor: Vec<String>,
    /// The request a resumed run's pending call asked before.
    resume: Option<&'a str>,
    /// The approved plan whose bound site answered this call's ask
    /// (APP-001): it asks no person.
    planned: Option<Approval>,
    outcome: Outcome,
}

impl Begun<'_> {
    /// The conversation's taint the gate decided this call with (GAT-005):
    /// the floor a run stored at this call keeps.
    pub(crate) fn floor(&self) -> &[String] {
        &self.floor
    }

    /// Whether it is a resumed run's call that asked before the run was
    /// suspended: it answers from the request it asked (APP-006).
    pub(crate) fn resumes(&self) -> bool {
        self.resume.is_some()
    }

    /// The request a resumed run's call asked before the run was
    /// suspended, if it is one.
    pub(crate) fn resumed_from(&self) -> Option<&str> {
        self.resume
    }

    /// The code the caller gets when the gate denied the call at once;
    /// `None` for a call it allowed or asked about. A batch counts its
    /// denials from these before any call goes out (APP-008).
    pub(crate) fn refused(&self) -> Option<ErrorCode> {
        match &self.outcome {
            Outcome::Denied(decision) => Some(denial(self.name, decision).code()),
            _ => None,
        }
    }

    /// The approval request item this call needs, when the gate asked.
    pub(crate) fn ask(&self) -> Option<Ask<'_>> {
        match &self.outcome {
            Outcome::NeedsApproval(_) if self.planned.is_some() => None,
            Outcome::NeedsApproval(ticket) => Some(Ask {
                run_id: self.run_id,
                seq: self.seq,
                tool: &self.namespaced,
                arguments: self.call.args(),
                decision: ticket.decision(),
                why: self.why.clone(),
                pause: self.pause,
                client: self.client,
                // A batch's asking calls each ask a request of their own, and
                // their run is stored and suspended once for all of them
                // (`Approver::ask_each`): none suspends it on its own.
                suspend: None,
                resume: None,
            }),
            _ => None,
        }
    }
}

/// How [`Calls::resolve`] left a begun call.
pub(crate) enum Resolved<'a> {
    /// It ends unsent: denied, suspended, stopped, or refused by the
    /// journal's check.
    Ended(CallEnd),
    /// Allowed, by the policy or by its approval: to send.
    Ready(Box<Ready<'a>>),
}

/// A call allowed and checked, to send ([`Calls::send_shaped`]).
pub(crate) struct Ready<'a> {
    run_id: &'a str,
    seq: u64,
    name: &'a str,
    namespaced: String,
    call: Call,
    span: OpenCall,
    begun: Instant,
    argument_bytes: usize,
    progress: Option<&'a dyn ProgressSink>,
    sources: Vec<String>,
    sampled: bool,
    permit: Permit,
    rules: Vec<String>,
}

/// How [`Calls::begin`] left a call.
pub(crate) enum Started<'a> {
    /// Refused before the gate: nothing to finish.
    Ended(CallEnd),
    /// Decided by the gate, to finish.
    Begun(Box<Begun<'a>>),
}

/// The end of a call the gate denied: its log line, its span, and the error
/// the caller gets.
fn denied_end(
    run_id: &str,
    namespaced: &str,
    name: &str,
    decision: &Decision,
    begun: Instant,
    span: OpenCall,
) -> CallEnd {
    let verdict = decision.verdict.as_str();
    log_call(
        run_id,
        namespaced,
        verdict,
        &decision.rules,
        begun,
        "denied",
    );
    let error = denial(name, decision);
    span.end(SpanEnd {
        verdict: Some(verdict),
        rules: decision.rules.clone(),
        error_code: Some(error.code().as_str()),
        ..SpanEnd::default()
    });
    CallEnd::Denied(error)
}

/// A call to make: which run it belongs to and where, and to what.
#[derive(Clone, Copy)]
pub(crate) struct Dispatch<'a> {
    pub(crate) run_id: &'a str,
    /// Its number in the run, from 1.
    pub(crate) seq: u64,
    /// How the model or script named it, for messages.
    pub(crate) name: &'a str,
    pub(crate) server: &'a str,
    pub(crate) tool: &'a Tool,
    /// The listing epoch `tool` was looked up at: a call whose server's
    /// epoch moved since (a reconnect, or `list_changed`) is checked again
    /// before it is decided or sent (C2 of the review of #275). `None`
    /// takes `tool` as it is.
    pub(crate) listed_at: Option<u64>,
    pub(crate) caller: Caller,
    /// Where the server's progress for the call goes: the client's, for a
    /// passthrough call that asked for it; `None` otherwise (decision on
    /// #19).
    pub(crate) progress: Option<&'a dyn ProgressSink>,
    /// The run's clock, which a wait for an approval pauses (APP-005): a
    /// script's; `None` for a call that is a run of its own.
    pub(crate) pause: Option<&'a PauseClock>,
    /// The call that brought it, whose client an approval can ask
    /// (APP-005's MCP channel): the direct call's, or the script's.
    pub(crate) client: Option<&'a CallContext>,
    /// A script's run, stored before an ask's request goes out and
    /// suspended past the short wait (APP-006); `None` for a call that
    /// waits live.
    pub(crate) suspend: Option<Suspend<'a>>,
    /// The request this call asked before its run was suspended: a resumed
    /// run's pending call answers from it.
    pub(crate) resume: Option<&'a str>,
    /// Told once the call's record is queued, before its decision: from
    /// then on, a call cut off with its run is abandoned (K3 of the review
    /// of #285). A call refused before the gate is never told.
    pub(crate) recorded: Option<&'a dyn OnRecord>,
}

/// What [`Dispatch::recorded`] tells: that call `seq`, as its caller named
/// it, has its record queued.
pub(crate) trait OnRecord: Sync {
    fn recorded(&self, seq: u64, name: &str);
}

/// How one call ended.
#[derive(Debug)]
pub(crate) enum CallEnd {
    /// The tool answered (perhaps with `isError`), with the size its result
    /// record holds: the bytes of the server's result as canonical JSON,
    /// which a script's run adds up (DAT-002, `run_results_mb`) and a
    /// replay counts again from the record (#311).
    Answered(CallToolResult, u64),
    /// Refused before the gate: its arguments do not match its tool's
    /// input schema, or the schema does not compile.
    Rejected(ModelError),
    /// The gate did not allow it.
    Denied(ModelError),
    /// It could not be made, or failed on the way.
    Failed(ModelError),
    /// It waits for a person past the short wait (APP-006): its run is
    /// stored, and stops here until request `approval_id` is answered.
    Suspended {
        /// The request the run waits for.
        approval_id: String,
        /// When that request expires, in ms since the Unix epoch.
        expires_at_ms: u64,
    },
    /// Its run stops here with this error, the call not made: the run could
    /// not be stored before its request (`journal_error`).
    Stopped(ModelError),
}

/// `internal_error`: a direct call came back suspended, which only a
/// script's run can be (APP-006).
fn direct_call_suspended(name: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InternalError,
        format!("The call to `{name}` failed inside callgate. This is not caused by the call."),
        "A direct call waits for its approval live; it was stopped as a script's run is.",
        "Tell the user; callgate's log has the details.",
    )
}

/// The model named no tool that is offered: `reason` says why, `next`
/// what to do instead.
pub(crate) fn unknown_tool(name: &str, reason: &str, next: &str) -> ModelError {
    // The model's text, quoted whole or not at all: the answer is redacted
    // only after, and a cut before that could split a secret (#146).
    let what = if quotable(name) {
        format!("There is no tool `{name}`.")
    } else {
        format!(
            "There is no tool by that name ({} characters).",
            name.chars().count()
        )
    };
    ModelError::new(ErrorCode::UnknownTool, what, reason, next)
}

/// A direct call to `tool` (`server.tool`), which is code only (EXP-004).
/// The name is a listed tool's, not the model's text. The next step names
/// `execute_code` only where the surface offers `scripts` (finding 1 of the
/// review of #248).
fn not_callable_directly(tool: &str, scripts: bool) -> ModelError {
    let next = if scripts {
        "Call it in a script with `execute_code`."
    } else {
        "Scripts are not offered in this mode, so this tool cannot be called here; tell the \
         user it needs a mode with scripts (`code` or `hybrid`)."
    };
    ModelError::new(
        ErrorCode::NotCallableDirectly,
        format!("`{tool}` can be called only from a script."),
        "The operator made it code only, so a direct call is refused and nothing was sent.",
        next,
    )
}

/// A script's call to `tool` (`server.tool`), which is direct only
/// (EXP-004). The script sees `PermissionError`.
fn not_callable_from_code(tool: &str) -> ModelError {
    ModelError::new(
        ErrorCode::NotCallableFromCode,
        format!("`{tool}` cannot be called from a script."),
        "The operator made it direct only, so a script's call is refused and nothing was sent.",
        "Call it directly with `call_tool`.",
    )
}

/// A call to `server`'s `tool`, which is quarantined (CON-004): `changed`
/// says what changed ([`Pinning::summary`](callgate_catalog::lock::Pinning)),
/// never the new values. The name is a listed tool's, not the model's text.
pub(crate) fn quarantined_tool(server: &str, tool: &str, changed: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ToolQuarantined,
        format!("`{server}.{tool}` is quarantined: {changed}."),
        "callgate offers a tool that is new, or changed since an operator pinned it, only after \
         an operator reviews it, so the call was not made.",
        "Use another tool, or tell the user that an operator must review the change \
         (`callgate tools diff`) and accept it (`callgate tools accept`).",
    )
}

/// The longest text of the model's own (a tool or server name, a JSON
/// pointer of its keys) an error quotes, in bytes; tool names are far
/// shorter. In bytes, because each sentence of an error, and its text
/// rendering, is cut at 1,024 bytes (`ModelError::new`) before the answer
/// is redacted: three quoted names this long, and the rest of the error,
/// fit, so no cut can split one (#146).
const MAX_QUOTED_NAME_BYTES: usize = 256;

/// Whether an error quotes `text`, the model's own, whole. Text that is
/// longer is described by its length, never cut.
pub(crate) fn quotable(text: &str) -> bool {
    text.len() <= MAX_QUOTED_NAME_BYTES
}

/// Why `name`, a call to `server`'s `tool`, names no tool: `server` lists
/// none by that name. The tool part is quoted when the model's whole name
/// is (#147 review).
pub(crate) fn not_listed(name: &str, server: &str, tool: &str) -> String {
    if quotable(name) {
        format!("Server `{server}` does not list a tool `{tool}`.")
    } else {
        format!("Server `{server}` does not list a tool by that name.")
    }
}

/// What the model is told about a call the gate did not allow. A denial
/// names the rule that decided and its reason, and nothing else of the
/// policy (DX-002).
fn denial(name: &str, decision: &Decision) -> ModelError {
    let rule = decision.rule.as_deref();
    let error = match decision.code.as_deref() {
        // APP-008: the host gave the reason, with the conversation's
        // refused tools.
        Some("too_many_denials") => {
            return conversation_spent_error(
                Some(name),
                decision.reason.clone().unwrap_or_default(),
            );
        }
        Some("taint_unavailable") => {
            return ModelError::new(
                ErrorCode::TaintUnavailable,
                format!(
                    "callgate could not read what this conversation has seen, so it did not \
                     make `{name}`."
                ),
                "Each call is decided with everything the conversation read before it, and \
                 the store could not return that.",
                "Try again later; if it keeps failing, tell the user the store is unavailable.",
            );
        }
        Some("decision_log_unavailable") => {
            return ModelError::new(
                ErrorCode::DecisionLogUnavailable,
                format!(
                    "callgate could not record its decision about `{name}`, so it did not make \
                     the call."
                ),
                "No call is made without its decision in the journal.",
                "Try again later; if it keeps failing, tell the user the journal is unavailable.",
            );
        }
        Some("approval_unavailable") => ModelError::new(
            ErrorCode::ApprovalUnavailable,
            match rule {
                Some(rule) => format!("`{name}` needs a person's approval (rule `{rule}`)."),
                None => format!("`{name}` needs a person's approval."),
            },
            decision.reason.clone().unwrap_or_else(|| {
                "No approval channel can take the request (`[approvals] channels`), so the call \
                 was not made."
                    .to_owned()
            }),
            "Do not retry this call; ask the user to make it, or to change the policy.",
        ),
        Some("approval_denied") => ModelError::new(
            ErrorCode::ApprovalDenied,
            match rule {
                Some(rule) => format!(
                    "`{name}` was refused by the person asked to approve it (rule `{rule}`)."
                ),
                None => format!("`{name}` was refused by the person asked to approve it."),
            },
            "The approver denied the call, so it was not made.",
            "Do not retry this call; ask the user.",
        ),
        Some("approval_expired") => ModelError::new(
            ErrorCode::ApprovalExpired,
            match rule {
                Some(rule) => format!("`{name}` was not approved in time (rule `{rule}`)."),
                None => format!("`{name}` was not approved in time."),
            },
            "Nobody answered the approval request before it expired, so the call was not made.",
            "Do not retry this call on your own; ask the user to approve it or to make it.",
        ),
        Some("budget_exceeded") => {
            // GAT-007: the reason names the first spent budget and, for a
            // rate, when its window resets.
            let windowed = decision
                .budgets
                .iter()
                .any(|b| b.spent() && b.resets_at.is_some());
            ModelError::new(
                ErrorCode::BudgetExceeded,
                format!("`{name}` is over a budget."),
                decision
                    .reason
                    .clone()
                    .unwrap_or_else(|| "A budget in the policy is spent.".to_owned()),
                if windowed {
                    "Do not retry this call before the window resets; tell the user if the task \
                     cannot wait."
                } else {
                    "Do not retry this call in this run; finish the task with the calls already \
                     made, or tell the user."
                },
            )
        }
        // #297 (I4): before the policy, so no rule is named.
        Some("protected_path") => ModelError::new(
            ErrorCode::ProtectedPath,
            format!("`{name}` names a path callgate protects."),
            decision.reason.clone().unwrap_or_else(|| {
                "Its arguments name a path callgate keeps for itself.".to_owned()
            }),
            "Do not retry this call with that path; ask the user if the task needs callgate's \
             own files.",
        ),
        Some("no_matching_rule") => ModelError::new(
            ErrorCode::Denied,
            format!("`{name}` is not allowed."),
            "No rule in the policy allows this tool, and callgate denies what no rule allows.",
            "Do not retry this call; ask the user.",
        ),
        _ => ModelError::new(
            ErrorCode::Denied,
            match rule {
                Some(rule) => format!("`{name}` is not allowed by rule `{rule}`."),
                None => format!("`{name}` is not allowed."),
            },
            decision
                .reason
                .clone()
                .unwrap_or_else(|| "The policy denies this call.".to_owned()),
            "Do not retry this call; ask the user.",
        ),
    };
    match rule {
        Some(rule) => error.details(json!({"rule": rule})),
        None => error,
    }
}

/// Whether a call the gate did not allow counts as a denial toward
/// APP-008's limits (ruling 3 on #219; ruling 1 on #291): a deny by rule
/// or by no matching rule, a spent budget, an approval denied or expired,
/// or an ask no approval channel could take (`approval_unavailable`).
/// Nothing else is: a call refused before the gate (an unknown tool,
/// arguments its schema refuses, a quarantined tool, a protected path), a
/// failure of the server or its transport, a gate input the host could not
/// read (`taint_unavailable`, `decision_log_unavailable`), an ask still
/// pending, or `too_many_denials` itself.
pub(crate) fn counts_as_denial(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::Denied
            | ErrorCode::BudgetExceeded
            | ErrorCode::ApprovalDenied
            | ErrorCode::ApprovalExpired
            | ErrorCode::ApprovalUnavailable
    )
}

/// The most refused tools `too_many_denials` names; the rest are counted.
const NAMED_REFUSALS: usize = 10;

/// `too_many_denials` for a run (APP-008): its `limit`th denial ended it.
/// `refused` are the tools the gate refused, in order, each a listed tool's
/// name; they are named once each, never with their arguments.
pub(crate) fn too_many_denials(refused: &[String], limit: u32) -> ModelError {
    let mut names: Vec<&str> = Vec::new();
    for tool in refused {
        if !names.contains(&tool.as_str()) {
            names.push(tool);
        }
    }
    let mut listed: Vec<String> = names
        .iter()
        .take(NAMED_REFUSALS)
        .map(|name| format!("`{name}`"))
        .collect();
    if names.len() > NAMED_REFUSALS {
        listed.push(format!("{} other tools", names.len() - NAMED_REFUSALS));
    }
    ModelError::new(
        ErrorCode::TooManyDenials,
        format!(
            "The run was stopped: callgate refused {limit} of its calls (`denials_per_run` in \
             [limits])."
        ),
        format!(
            "Refused: {}. A run ends at that many denials, and catching the error does not \
             save it.",
            listed.join(", ")
        ),
        "Do not retry these calls or work around them; stop and ask the user how to go on.",
    )
    .details(json!({"denials_per_run": limit}))
}

/// Why a conversation whose `denials` reached `limit` refuses a call
/// (APP-008), for the gate's decision and the model: the tools refused,
/// each once, at most [`NAMED_REFUSALS`] named, never their arguments.
fn spent_reason(denials: &ConversationDenials, limit: u32) -> String {
    let mut tools: Vec<String> = denials
        .refused
        .iter()
        .take(NAMED_REFUSALS)
        .map(|tool| format!("`{tool}`"))
        .collect();
    if denials.refused.len() > NAMED_REFUSALS {
        tools.push("other tools".to_owned());
    }
    format!(
        "It refused {count} call{s} in this conversation ({tools}); at {limit} \
         (`denials_per_conversation` in [limits]), it refuses every later direct call and new \
         script in it.",
        count = denials.count,
        s = if denials.count == 1 { "" } else { "s" },
        tools = tools.join(", "),
    )
}

/// `too_many_denials` for a call (`name`) or a new script (`None`) in a
/// conversation past `denials_per_conversation` (APP-008), for `reason`
/// ([`spent_reason`]).
pub(crate) fn conversation_spent_error(name: Option<&str>, reason: String) -> ModelError {
    let what = match name {
        Some(name) => format!("callgate did not make `{name}`"),
        None => "callgate did not run the script".to_owned(),
    };
    ModelError::new(
        ErrorCode::TooManyDenials,
        format!("{what}: too many calls in this conversation were refused."),
        reason,
        "Do not retry these calls or work around them; stop and ask the user how to go on.",
    )
}

/// What the model is told about a call that did not produce a result. The
/// dispatcher's own message can name host paths or secret names, so only a
/// server's protocol error, which the server wrote for its client, is passed
/// on; the rest goes to the log.
pub(crate) fn dispatch_error(name: &str, error: &DispatchError) -> ModelError {
    if error.code() == "listing_changed" {
        let server = error.server().unwrap_or("?");
        return ModelError::new(
            ErrorCode::ServerUnavailable,
            format!(
                "{} was not made: server `{server}`'s tools changed as it was about to be sent.",
                the_call(name)
            ),
            "callgate sends a call only to tools it checked against their pins, and the server \
             reconnected or said its tools changed.",
            "Call it again; callgate checks the server's new tools first.",
        )
        .details(json!({"server": server, "cause": "listing_changed"}));
    }
    if error.code() == "not_allowed" {
        // The URL is the server's, so it is not quoted to the model.
        return not_allowed(
            name,
            error.server().unwrap_or("?"),
            "it redirected to a URL that the lists do not allow",
        );
    }
    if error.code() == "listing_too_large" {
        return listing_too_large(
            name,
            error.server().unwrap_or("?"),
            error.limit().unwrap_or("message"),
        );
    }
    if error.code() == "message_too_large" {
        return message_too_large(name, error.server().unwrap_or("?"));
    }
    shown_error(name, error.code(), error.server(), error.message())
}

/// A call to a tool of `server`, which `[servers]` in the config excludes
/// (CON-006): to the model, the server is unavailable, with the cause
/// `not_allowed` (ruling OQ3 on #226). Nothing was sent.
pub(crate) fn not_allowed(name: &str, server: &str, why: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: server `{server}` is not allowed.",
            the_call(name)
        ),
        format!("The config's [servers] lists exclude it: {why}. callgate never starts it."),
        "Use another tool; only an operator can change [servers] in the config.",
    )
    .details(json!({"server": server, "cause": "not_allowed"}))
}

/// A call whose answer was over the bound on one message (#170): an answer
/// callgate cannot pass on, which it dropped without reading the rest.
fn message_too_large(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::UnsupportedResponse,
        format!("{} got an answer callgate cannot pass on.", the_call(name)),
        format!(
            "The answer is over the {} MiB bound on one message.",
            callgate_mcp::MAX_MESSAGE_BYTES / 1_048_576
        ),
        "Use another tool, or ask for less (a narrower query or a smaller page).",
    )
    .details(json!({"server": server, "cause": "message_too_large"}))
}

/// The call `name`, as an error's first sentence starts: the model's name,
/// quoted whole or not at all, since the answer is redacted only after and
/// `ModelError::new` cuts each sentence (#147 review).
fn the_call(name: &str) -> String {
    if quotable(name) {
        format!("The call to `{name}`")
    } else {
        format!(
            "The call to the tool named in {} characters",
            name.chars().count()
        )
    }
}

/// A call to a tool of `server`, whose tool listing went over `limit`
/// (#162): to the model, the server is unavailable, with no code of its own
/// (the architect's ruling on #168). The call was never sent, so it cannot
/// have taken effect.
fn listing_too_large(name: &str, server: &str, limit: &str) -> ModelError {
    let call = the_call(name);
    let (reason, next) = if limit == "message" {
        (
            format!(
                "A message of its tool listing is over the MCP transport's {} MiB bound on one \
                 message (listing_too_large), so callgate does not offer its tools.",
                callgate_mcp::MAX_MESSAGE_BYTES / 1_048_576
            ),
            "The call was not sent. Ask the user to check the server.",
        )
    } else {
        (
            format!(
                "Its tool listing is over callgate's `{limit}` limit (listing_too_large), so \
                 callgate does not offer its tools."
            ),
            "The call was not sent. Ask the user to raise the limit under [limits] or to check \
             the server.",
        )
    };
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!("{call} failed: server `{server}` is unavailable."),
        reason,
        next,
    )
    .details(json!({"server": server, "cause": "listing_too_large", "limit": limit}))
}

/// [`dispatch_error`], from the error's code, server and message.
fn shown_error(name: &str, code: &str, server: Option<&str>, message: &str) -> ModelError {
    let server = server.unwrap_or("?");
    let call = the_call(name);
    let may_have_run = "The call may or may not have taken effect; check before you repeat it.";
    match code {
        "server_unavailable" => ModelError::new(
            ErrorCode::ServerUnavailable,
            format!("{call} failed: server `{server}` is unavailable."),
            "callgate could not start or reach the server, or the connection closed.",
            may_have_run,
        ),
        "timeout" => ModelError::new(
            ErrorCode::Timeout,
            format!("{call} failed: server `{server}` did not answer in time."),
            "Each request to a server has a time limit (`timeout` in its config).",
            may_have_run,
        ),
        // The server's message, redacted and cut where callgate-mcp made the
        // error (#133, #146): fitted here so the rendering cuts it no more.
        "protocol_error" => ModelError::with_outside_reason(
            ErrorCode::ProtocolError,
            format!("{call} failed with a protocol error."),
            &sentence(message),
            "Check the arguments against the tool's input schema, then try again.",
            None,
        ),
        "unsupported_response" => ModelError::with_outside_reason(
            ErrorCode::UnsupportedResponse,
            format!("{call} got an answer callgate cannot pass on."),
            &sentence(message),
            "Use another tool, or ask the user to make this call without callgate.",
            None,
        ),
        "invalid_name"
        | "secret_missing"
        | "value_too_short"
        | "read_only"
        | "insecure_file"
        | "invalid_file"
        | "unreadable_file"
        | "invalid_entry"
        | "backend_unavailable" => ModelError::new(
            ErrorCode::CredentialsUnavailable,
            format!("{call} failed: server `{server}` has no usable credentials."),
            "callgate could not read the secret this server's settings refer to.",
            "Ask the user to set up the server's secret (`callgate secrets set`).",
        ),
        _ => ModelError::new(
            ErrorCode::InternalError,
            format!("{call} failed inside callgate."),
            "This is not caused by the call.",
            "Tell the user; callgate's log has the details.",
        ),
    }
}

/// `text` as a sentence: a capital first letter and a final stop.
fn sentence(text: &str) -> String {
    let text = text.trim();
    let mut chars = text.chars();
    let mut out: String = match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => return String::new(),
    };
    if !out.ends_with(['.', '!', '?']) {
        out.push('.');
    }
    out
}

/// Run ids: `run_` and a ULID, 48 bits of milliseconds and 80 bits that
/// start random per process and count up, in Crockford base32. Ids differ
/// within a process, and across processes but for a 1 in 2^80 chance.
/// The milliseconds are the host's clock's (#266).
#[derive(Debug)]
pub(crate) struct RunIds {
    start: u128,
    counter: AtomicU64,
    clock: Arc<dyn Clock>,
}

impl RunIds {
    /// Ids from a random start, from the operating system, dated by
    /// `clock`.
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Result<Self, getrandom::Error> {
        let mut seed = [0u8; 16];
        getrandom::fill(&mut seed)?;
        Ok(Self::from_seed(u128::from_be_bytes(seed), clock))
    }

    fn from_seed(seed: u128, clock: Arc<dyn Clock>) -> Self {
        Self {
            start: seed & LOW_80,
            counter: AtomicU64::new(0),
            clock,
        }
    }

    /// Now on the host's clock, in milliseconds since 1970 (#266).
    pub(crate) fn now_ms(&self) -> u64 {
        crate::clock::now_ms(self.clock.as_ref())
    }

    pub(crate) fn next(&self) -> String {
        let millis = self
            .clock
            .now()
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| since.as_millis())
            & ((1 << 48) - 1);
        let count = u128::from(self.counter.fetch_add(1, Ordering::Relaxed));
        let value = (millis << 80) | (self.start.wrapping_add(count) & LOW_80);
        let mut id = String::with_capacity(4 + 26);
        id.push_str("run_");
        // 26 digits of 5 bits each; the first holds the top 3 bits.
        for digit in (0..26).rev() {
            let index = ((value >> (digit * 5)) & 0x1f) as usize;
            id.push(char::from(CROCKFORD[index]));
        }
        id
    }
}

/// A gate instance for decision ids (#298): 80 random bits from the
/// operating system, as 16 Crockford base32 digits, so no two `serve`
/// processes on one store share a decision id.
pub(crate) fn gate_instance() -> Result<callgate_gate::Instance, String> {
    let mut bits = [0u8; 10];
    getrandom::fill(&mut bits)
        .map_err(|error| format!("no operating-system randomness for decision ids: {error}"))?;
    let mut value = [0u8; 16];
    value[6..].copy_from_slice(&bits);
    let value = u128::from_be_bytes(value);
    let text: String = (0..16)
        .rev()
        .map(|digit| char::from(CROCKFORD[((value >> (digit * 5)) & 0x1f) as usize]))
        .collect();
    callgate_gate::Instance::new(&text).ok_or_else(|| format!("{text:?} is no gate instance"))
}

const LOW_80: u128 = (1 << 80) - 1;
pub(crate) const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Characters of a client's name a run records.
const MAX_RECORDED_CLIENT_CHARS: usize = 128;

/// A client's name as a run records it (#146): redacted, then cut at
/// [`MAX_RECORDED_CLIENT_CHARS`] characters, the start of a secret at the
/// cut dropped. A name the front end `cut` at
/// [`MAX_CLIENT_NAME_CHARS`](callgate_mcp::MAX_CLIENT_NAME_CHARS), before
/// anything could redact it, loses the start of a secret at that cut too.
fn client_name(name: &str, cut: bool, secrets: &LoadedSecrets) -> String {
    let mut redacted = secrets.text(name);
    if cut {
        let partial = crate::redaction::partial_suffix(secrets, &redacted);
        let mut end = redacted.len().saturating_sub(partial);
        while !redacted.is_char_boundary(end) {
            end -= 1;
        }
        redacted.truncate(end);
    }
    callgate_proto::text::redact_and_cut_chars(
        &redacted,
        MAX_RECORDED_CLIENT_CHARS,
        "…",
        Some(secrets),
    )
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Calls` over no servers and an in-memory journal, its conversations
    /// in `store`, secret `tok-CANARY-conv-0123456789` loaded.
    fn calls_over(store: Arc<dyn Conversations>) -> Calls {
        use callgate_journal::JournalConfig;

        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let policy = callgate_policy::Policy::new(Vec::new()).expect("policy");
        let gate = Gate::new(policy, journal.clone());
        let dispatcher = Arc::new(Dispatcher::new(Vec::new()).expect("dispatcher"));
        let secrets = LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("conv").expect("name"),
            &callgate_secrets::SecretString::from("tok-CANARY-conv-0123456789"),
        );
        Calls::new(
            dispatcher,
            gate,
            journal,
            Vec::new(),
            RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
            Arc::new(secrets),
            Arc::new(
                Pins::load(
                    std::path::PathBuf::from("no-such-directory/callgate.lock"),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("no lock"),
            ),
        )
        .conversations(store, Duration::from_secs(3600), Some([7; 32]))
    }

    /// A store whose writes of taint fail.
    struct Unwritable(MemoryStore);

    #[async_trait::async_trait]
    impl Conversations for Unwritable {
        async fn touch_conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation_taint(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            self.0.conversation_taint(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_taint(
            &self,
            _key: &str,
            _labels: &[String],
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            Err(callgate_journal::StoreError::new("the disk is full"))
        }
        async fn conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
            self.0.conversation_denials(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_denial(
            &self,
            key: &str,
            tool: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0
                .add_conversation_denial(key, tool, now_ms, ttl_ms)
                .await
        }
        async fn reset_conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.reset_conversation_denials(key, now_ms, ttl_ms).await
        }
    }

    fn untrusted(tool: &str) -> Taint {
        Taint::call("untrusted".to_owned(), tool.to_owned(), None)
    }

    /// A result whose server put its own conversation in `_meta`.
    fn forged() -> CallToolResult {
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text("ROW-4471")]);
        let mut meta = rmcp::model::MetaObject::default();
        meta.0
            .insert(CONVERSATION_META_KEY.to_owned(), json!("fresh-start"));
        meta.0.insert("other".to_owned(), json!(1));
        result.meta = Some(meta);
        result
    }

    /// GAT-005: a run's taint joins its conversation when the run ends, and
    /// the answer reaches the model only once it has. A server's own
    /// conversation id in `_meta` never does; a stateless request's minted
    /// id comes back in its place.
    #[tokio::test]
    async fn gat_005_a_runs_answer_follows_its_taint_into_the_conversation() {
        let store = Arc::new(MemoryStore::new());
        let calls = calls_over(store.clone());
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-1").expect("an id"));
        let run_id = calls.start("direct", &named, None).await;
        calls.taint(&run_id, [untrusted("svc.read")]);
        let answer = calls.finish(&run_id, RunEnd::Done, &forged()).await;
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
        let meta = answer.meta.expect("the server's other key stays");
        assert_eq!(meta.0.get("other"), Some(&json!(1)));
        assert!(!meta.0.contains_key(CONVERSATION_META_KEY), "{meta:?}");
        let now = calls.conversation_now();
        assert_eq!(
            store
                .conversation_taint("chat-1", now, 3_600_000)
                .await
                .expect("read"),
            ["untrusted"]
        );
        // The run ended: its conversation is forgotten with it.
        assert!(lock(&calls.run_conversations).is_empty());
    }

    #[tokio::test]
    async fn gat_005_a_stateless_requests_run_returns_its_minted_id() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        // A stateless request with no id: the front end mints one.
        let conversation = Conversation::for_request().expect("randomness");
        let minted = conversation.id().to_owned();
        let from = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("passthrough", &from, None).await;
        let answer = calls.finish(&run_id, RunEnd::Done, &forged()).await;
        let meta = answer.meta.expect("_meta");
        assert_eq!(meta.0.get(CONVERSATION_META_KEY), Some(&json!(minted)));
    }

    #[tokio::test]
    async fn gat_005_an_answer_whose_taint_cannot_be_recorded_is_withheld() {
        let calls = calls_over(Arc::new(Unwritable(MemoryStore::new())));
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-2").expect("an id"));
        let run_id = calls.start("direct", &named, None).await;
        calls.taint(&run_id, [untrusted("svc.read")]);
        let answer = calls.finish(&run_id, RunEnd::Done, &forged()).await;
        assert_eq!(answer.is_error, Some(true), "{answer:?}");
        let structured = answer.structured_content.expect("structured");
        assert_eq!(structured["code"], "taint_unavailable");
        assert!(
            !format!("{:?}", answer.content).contains("ROW-4471"),
            "{:?}",
            answer.content
        );

        // A run that read nothing has nothing to record: its answer stands.
        let run_id = calls.start("direct", &named, None).await;
        let answer = calls.finish(&run_id, RunEnd::Done, &forged()).await;
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
    }

    /// A store whose taint reads fail, or that forgets every conversation's
    /// taint after its first read: as if `conversation_ttl` passed.
    struct Odd {
        inner: MemoryStore,
        unreadable: bool,
        fading: std::sync::atomic::AtomicBool,
    }

    impl Odd {
        fn unreadable() -> Self {
            Self {
                inner: MemoryStore::new(),
                unreadable: true,
                fading: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn fading() -> Self {
            Self {
                inner: MemoryStore::new(),
                unreadable: false,
                fading: std::sync::atomic::AtomicBool::new(true),
            }
        }
    }

    #[async_trait::async_trait]
    impl Conversations for Odd {
        async fn touch_conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation_taint(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            if self.unreadable {
                return Err(callgate_journal::StoreError::new("unreadable"));
            }
            let read = self.inner.conversation_taint(key, now_ms, ttl_ms).await?;
            if self
                .fading
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                return Ok(read);
            }
            Ok(Vec::new())
        }
        async fn add_conversation_taint(
            &self,
            key: &str,
            labels: &[String],
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner
                .add_conversation_taint(key, labels, now_ms, ttl_ms)
                .await
        }
        async fn conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
            self.inner.conversation_denials(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_denial(
            &self,
            key: &str,
            tool: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner
                .add_conversation_denial(key, tool, now_ms, ttl_ms)
                .await
        }
        async fn reset_conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner
                .reset_conversation_denials(key, now_ms, ttl_ms)
                .await
        }
    }

    /// F1 of the review of #281: the taint a run starts with is a floor.
    /// When the conversation's taint expires while the run runs, each call
    /// is still decided with it.
    #[tokio::test]
    async fn gat_005_a_runs_conversation_taint_never_shrinks_while_it_runs() {
        let calls = calls_over(Arc::new(Odd::fading()));
        let conversation = Conversation::named("chat-f1").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("code", &named, None).await;
        // The store has forgotten it since the run's start.
        for _ in 0..3 {
            assert_eq!(
                calls.conversation_taint(&run_id).await,
                Ok(vec!["untrusted".to_owned()])
            );
        }
    }

    /// F2 of the review of #281: a stateless request that names no
    /// conversation joins its principal's too. Its taint reaches the next
    /// such request, under another minted id; a client that names its own
    /// conversation does not share it.
    #[tokio::test]
    async fn gat_005_stateless_requests_without_an_id_share_their_principals_taint() {
        let store = Arc::new(MemoryStore::new());
        let calls = calls_over(store.clone());
        let stateless = || {
            CallContext::new().with_conversation(Conversation::for_request().expect("randomness"))
        };
        let first = calls.start("passthrough", &stateless(), None).await;
        calls.taint(&first, [untrusted("svc.read")]);
        let _ = calls.finish(&first, RunEnd::Done, &forged()).await;

        let second = calls.start("passthrough", &stateless(), None).await;
        assert_eq!(
            calls.conversation_taint(&second).await,
            Ok(vec!["untrusted".to_owned()]),
            "the principal's conversation"
        );
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-f2").expect("an id"));
        let own = calls.start("passthrough", &named, None).await;
        assert_eq!(calls.conversation_taint(&own).await, Ok(Vec::new()));
    }

    /// F4 of the review of #281: a run whose context names no conversation
    /// gets one minted for it, which reads the store: a store that cannot
    /// be read fails its calls closed.
    #[tokio::test]
    async fn gat_005_a_context_without_a_conversation_still_reads_the_store() {
        let calls = calls_over(Arc::new(Odd::unreadable()));
        let bare = calls.start("direct", &CallContext::new(), None).await;
        assert_eq!(calls.conversation_taint(&bare).await, Err(()));
        let key = lock(&calls.run_conversations)
            .get(&bare)
            .map(|conversation| conversation.keys.clone())
            .expect("the run's conversation");
        assert!(
            key.len() == 1 && key[0].starts_with("conv_"),
            "a minted conversation: {key:?}"
        );
    }

    /// Ruling 3 on the testability review of #209: a client's id is keyed
    /// as it is, or by its MAC when redaction would change it, so the
    /// secret is never stored; never cut or folded.
    #[tokio::test]
    async fn gat_005_a_conversation_is_keyed_by_its_id_or_its_mac() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let key = |id: &str| calls.conversation_key(&Conversation::named(id).expect("an id"));
        assert_eq!(key("chat-1"), "chat-1");
        assert_ne!(key("chat-1"), key("chat-2"));
        let secret = key("c-tok-CANARY-conv-0123456789");
        let hex = secret.strip_prefix("mac:").expect("a MAC");
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(!secret.contains("CANARY"));
        assert_eq!(secret, key("c-tok-CANARY-conv-0123456789"));
        assert_ne!(secret, key("d-tok-CANARY-conv-0123456789"));
    }

    /// #146: a client's name is redacted before it is cut, at the front
    /// end's cut and at the run's.
    #[test]
    fn crd_003_a_client_name_is_redacted_before_it_is_cut() {
        const SECRET: &str = "tok-CANARY-rvstraddle-0123456789";
        let secrets = LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("tok").expect("name"),
            &callgate_secrets::SecretString::from(SECRET),
        );
        for n in 100..130 {
            let name = format!("{} {SECRET}", "c".repeat(n));
            let shown = client_name(&name, false, &secrets);
            assert!(!shown.contains("tok-CANA"), "{n}: {shown}");
            assert!(
                shown.chars().count() <= MAX_RECORDED_CLIENT_CHARS,
                "{n}: {shown}"
            );
        }
    }

    /// #147 review: a name the front end cut and then trimmed (a leading
    /// space) is shorter than the cut, and still loses the start of a
    /// secret at the cut. Redacting the first secret shrinks the name, so
    /// the run's own cut is not reached.
    #[test]
    fn crd_003_a_cut_then_trimmed_client_name_drops_a_partial_secret() {
        let first = format!("tok-LONG-{}", "q".repeat(4011));
        const SECOND: &str = "tok-CANARY-trimmed-0123456789abc";
        let secrets = LoadedSecrets::default();
        for (name, value) in [("long", first.as_str()), ("tok", SECOND)] {
            secrets.add(
                &callgate_secrets::SecretName::parse(name).expect("name"),
                &callgate_secrets::SecretString::from(value),
            );
        }
        for n in 42..=72 {
            let from =
                CallContext::new().with_client(&format!(" {first} {} {SECOND}", "d".repeat(n)));
            assert!(from.client_was_cut(), "{n}");
            let client = from.client().expect("a name");
            let shown = client_name(client, from.client_was_cut(), &secrets);
            let leaked = (0..=SECOND.len() - 8).find(|at| shown.contains(&SECOND[*at..at + 8]));
            assert_eq!(leaked, None, "{n}: {shown}");
        }
    }

    /// #147 review: an unknown-tool error quotes the model's own names whole
    /// or not at all, whatever their characters, so no cut of the error
    /// (each sentence and the text at 1,024 bytes, before redaction) splits
    /// a secret in them.
    #[test]
    fn crd_003_unknown_tool_errors_quote_names_whole_or_not_at_all() {
        const SECRET: &str = "tok-CANARY-unknown-0123456789";
        for fill in ["x", "é", "😀"] {
            for n in 0..1100 {
                let tool = format!("{}{SECRET}", fill.repeat(n));
                let name = format!("echo.{tool}");
                let error = unknown_tool(&name, &not_listed(&name, "echo", &tool), "Search.");
                for text in [error.text(), error.structured().to_string()] {
                    // What redaction, which matches whole values, leaves.
                    let redacted = text.replace(SECRET, "[REDACTED:tok]");
                    let partial =
                        (0..=SECRET.len() - 8).any(|at| redacted.contains(&SECRET[at..at + 8]));
                    assert!(!partial, "{fill} × {n}: part of the secret: {redacted}");
                }
            }
        }
    }

    /// #147 review: every error for a call whose server failed quotes the
    /// model's name whole or not at all, so no cut splits a secret in it.
    #[test]
    fn crd_003_dispatch_errors_quote_the_name_whole_or_not_at_all() {
        const SECRET: &str = "tok-CANARY-dispatch-0123456789ab";
        let codes = [
            "server_unavailable",
            "timeout",
            "protocol_error",
            "unsupported_response",
            "secret_missing",
            "backend_unavailable",
            "something_else",
        ];
        for code in codes {
            for fill in ["x", "é", "😀"] {
                for n in 0..1100 {
                    let name = format!("broken.{}{SECRET}", fill.repeat(n));
                    let error = shown_error(&name, code, Some("broken"), "it broke");
                    for text in [error.text(), error.structured().to_string()] {
                        let redacted = text.replace(SECRET, "[REDACTED:tok]");
                        let partial =
                            (0..=SECRET.len() - 8).any(|at| redacted.contains(&SECRET[at..at + 8]));
                        assert!(!partial, "{code}, {fill} × {n}: {redacted}");
                    }
                }
            }
        }
    }

    #[test]
    fn app_008_only_gate_denials_count() {
        for code in [
            ErrorCode::Denied,
            ErrorCode::BudgetExceeded,
            ErrorCode::ApprovalDenied,
            ErrorCode::ApprovalExpired,
            // Ruling 1 on #291.
            ErrorCode::ApprovalUnavailable,
        ] {
            assert!(counts_as_denial(code), "{code}");
        }
        for code in [
            ErrorCode::DecisionLogUnavailable,
            ErrorCode::TaintUnavailable,
            ErrorCode::ProtectedPath,
            ErrorCode::TooManyDenials,
            ErrorCode::ServerUnavailable,
            ErrorCode::UnknownTool,
            ErrorCode::InvalidArguments,
            ErrorCode::ToolQuarantined,
            ErrorCode::NotCallableFromCode,
            ErrorCode::ToolError,
            ErrorCode::Timeout,
        ] {
            assert!(!counts_as_denial(code), "{code}");
        }
    }

    #[test]
    fn app_008_too_many_denials_names_each_refused_tool_once_and_at_most_ten() {
        let refused: Vec<String> = ["svc.a", "svc.b", "svc.a"].map(str::to_owned).to_vec();
        let error = too_many_denials(&refused, 3);
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        let text = error.text();
        assert!(text.contains("refused 3 of its calls"), "{text}");
        assert!(text.contains("Refused: `svc.a`, `svc.b`."), "{text}");
        assert!(text.contains("ask the user"), "{text}");
        assert_eq!(error.details_value(), Some(&json!({"denials_per_run": 3})));

        let many: Vec<String> = (0..13).map(|n| format!("svc.t{n}")).collect();
        let text = too_many_denials(&many, 13).text();
        assert!(text.contains("`svc.t9`, 3 other tools."), "{text}");
        assert!(!text.contains("svc.t10"), "{text}");
        assert!(
            too_many_denials(&many[..1], 1)
                .text()
                .contains("refused 1 of its calls ")
        );
    }

    #[test]
    fn exp_003_run_ids_are_ulids_and_differ() {
        let ids = RunIds::from_seed(LOW_80, Arc::new(crate::clock::SystemClock));
        let first = ids.next();
        let second = ids.next();
        assert_ne!(first, second);
        for id in [&first, &second] {
            let ulid = id.strip_prefix("run_").expect("prefix");
            assert_eq!(ulid.len(), 26);
            assert!(ulid.bytes().all(|b| CROCKFORD.contains(&b)), "{id}");
            assert!(
                ulid.as_bytes()[0] <= b'7',
                "the top digit holds 3 bits: {id}"
            );
        }
        // The random part wrapped from all ones to zero.
        assert!(second.ends_with(&"0".repeat(16)), "{second}");
    }

    /// The decision `policy` makes about `tool`.
    async fn decided(policy: Vec<callgate_policy::Rule>, tool: &str) -> Decision {
        let policy = callgate_policy::Policy::new(policy).expect("policy");
        let gate = Gate::new(policy, Arc::new(callgate_gate::MemoryDecisionLog::new()));
        match gate
            .check(&Call::new(tool, json!({})), &RunState::new("run_1"))
            .await
        {
            Outcome::Denied(decision) => decision,
            other => panic!("not denied: {other:?}"),
        }
    }

    /// A denial names the deciding rule and its reason, and no other rule
    /// that matched; a default deny names no rule.
    #[tokio::test]
    async fn exp_003_a_denial_names_only_the_deciding_rule() {
        use callgate_policy::{Rule, Verdict};

        let decision = decided(
            vec![
                Rule::new("allow-repo", Verdict::Allow).tools(["repo.*"]),
                Rule::new("no-pull-requests", Verdict::Deny)
                    .tools(["repo.create_pull_request"])
                    .reason("Pull requests need a person."),
            ],
            "repo.create_pull_request",
        )
        .await;
        let error = denial("repo__create_pull_request", &decision);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(
            error.text(),
            "denied: `repo__create_pull_request` is not allowed by rule `no-pull-requests`. \
             Pull requests need a person. Do not retry this call; ask the user."
        );
        assert!(!error.structured().to_string().contains("allow-repo"));
        assert!(
            !error
                .structured()
                .to_string()
                .contains(&decision.policy_hash.to_string())
        );

        let unmatched = decided(Vec::new(), "crm.update_customer").await;
        let error = denial("crm__update_customer", &unmatched);
        assert_eq!(error.code(), ErrorCode::Denied);
        assert_eq!(error.details_value(), None);
        assert!(error.message().contains("`crm__update_customer`"));
    }

    #[test]
    fn exp_003_a_server_protocol_error_is_passed_on_as_a_sentence() {
        let shown = shown_error(
            "repo__list_issues",
            "protocol_error",
            Some("repo"),
            "the server answered with error -32602: missing field `owner`",
        );
        assert_eq!(shown.code(), ErrorCode::ProtocolError);
        assert_eq!(
            shown.reason(),
            "The server answered with error -32602: missing field `owner`."
        );
    }

    #[test]
    fn exp_003_dispatch_errors_keep_host_details_out() {
        let shown = shown_error(
            "repo__list_issues",
            "server_unavailable",
            Some("repo"),
            "could not start `/home/someone/bin/repo-server`: No such file or directory",
        );
        assert_eq!(shown.code(), ErrorCode::ServerUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );

        let shown = shown_error(
            "repo__list_issues",
            "secret_missing",
            Some("repo"),
            "it needs a secret that is not available: `github-token` in /home/someone/.config",
        );
        assert_eq!(shown.code(), ErrorCode::CredentialsUnavailable);
        assert!(
            !shown.structured().to_string().contains("/home/"),
            "{shown}"
        );
    }

    /// A conversation store whose reads of taint fail.
    struct Unreadable(MemoryStore);

    #[async_trait::async_trait]
    impl Conversations for Unreadable {
        async fn touch_conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation_taint(
            &self,
            _key: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            Err(callgate_journal::StoreError::new(
                "the store cannot be read",
            ))
        }
        async fn add_conversation_taint(
            &self,
            key: &str,
            labels: &[String],
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0
                .add_conversation_taint(key, labels, now_ms, ttl_ms)
                .await
        }
        async fn conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
            self.0.conversation_denials(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_denial(
            &self,
            key: &str,
            tool: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0
                .add_conversation_denial(key, tool, now_ms, ttl_ms)
                .await
        }
        async fn reset_conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.reset_conversation_denials(key, now_ms, ttl_ms).await
        }
    }

    /// F4 of the architect's review of #281: a run started with a context
    /// that names no conversation (the bench, a future binding) gets one
    /// minted for it, which still reads the store. So a store that cannot
    /// be read fails it closed, as it does a named conversation's run.
    #[tokio::test]
    async fn gat_005_a_run_without_a_conversation_still_reads_the_store() {
        let calls = calls_over(Arc::new(Unreadable(MemoryStore::new())));
        let bare = calls.start("direct", &CallContext::new(), None).await;
        let named = calls
            .start(
                "direct",
                &CallContext::new().with_conversation(Conversation::named("chat-9").expect("id")),
                None,
            )
            .await;
        assert!(
            calls.conversation_taint(&named).await.is_err(),
            "a named conversation's unreadable store"
        );
        assert!(
            calls.conversation_taint(&bare).await.is_err(),
            "a run with no conversation read nothing and failed open"
        );
    }
}
