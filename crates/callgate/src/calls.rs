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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use callgate_catalog::{
    ArgumentsError, Catalog, InputSchemas, Note, ObservedType, OutputSchemas, SchemaCheck, Vouch,
};
use callgate_exec::ToolOutcome;
use callgate_gate::approvals::{Approval, Taint};
use callgate_gate::{
    Answered, Call, Decision, Gate, InForce, LiveGrant, NotEnded, Outcome, PathsRead, PathsRefusal,
    Permit, PlanUnanswered, Previewed, RunState, SitePathsRead, args_hash,
};
use callgate_journal::{
    CallRecord, CallStatus, ConversationDenials, Conversations, GrantInvalid, GrantRecord,
    GrantRow, GrantStore, Held, Journal, MemoryStore, OutputRead, RejectedCall, ReplayFacts,
    ResultRecord, RunEnd, RunFinished, RunRecord, RunStateKind, idempotency_key,
};
use callgate_mcp::{
    CONVERSATION_META_KEY, CallContext, CallError, Conversation, ConversationSource, DispatchError,
    Dispatcher, ProgressSink, error_result,
};
use callgate_policy::labels::LabelUse;
use callgate_policy::{Caller, Policy, Unknowns};
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{CallToolResult, Tool};
use serde_json::{Map, Value, json};

use crate::approvals::{Approver, Ask, Before, Called, PauseClock, SealRefused, Waited};
use crate::calling::{CallingMode, CallingModes};
use crate::clock::Clock;
use crate::listing::{Listings, Lookup, RunListing};
use crate::observed::{MAX_SAMPLE_BYTES, Observations};
use crate::pins::Pins;
use crate::redaction::LoadedSecrets;
use crate::sizes::{Shaped, SizeLimits};
use crate::suspend::{Kept, RowHold, Suspend, Suspensions};
use crate::telemetry::{CallEnd as SpanEnd, OpenCall, Telemetry};

/// A direct or passthrough call is the only call of its run.
const SEQUENCE: u64 = 1;

mod direct;
pub(crate) use direct::{Retried, Shaper, sent_before};

/// The user every run acts for until callers authenticate (Phase 4): the
/// one local principal, a constant, never the operating system's user
/// name (ruling 4 on #215). Runs and approval bindings name it.
pub(crate) const LOCAL_USER: &str = "local";

/// The reason of a call's `abandoned` result when callgate decided it and
/// never sent it (R5 of the re-check of #291): no server ever saw it, so a
/// replay serves it as never answered. `run_ended` and `run_wall_time` are
/// for a call out when its run ended, which may have reached its server.
pub(crate) const NOT_SENT: &str = "not_sent";

/// Most milliseconds between two lines about results dropped for one tool's
/// refused output schema (item 4 of the architect's re-check on #372).
const REFUSED_RESULT_INTERVAL_MS: u64 = 60_000;

/// Most tools whose dropped results are counted at once.
const MAX_COUNTED_TOOLS: usize = 4096;

/// The downstream servers' tools, and the calls to them.
/// A claim on what this process keeps for a run ([`Calls::claims`]; C of
/// the architect's review of #396 at `d3c445c1`): a number from a counter
/// of the process, never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ClaimToken(u64);

/// What a grant is made for ([`Calls::make_grants`]).
#[derive(Debug, Clone)]
enum Making {
    /// A call's answer, by the call that asked; under its run's claim on
    /// the store (`Held`) when it is a stored run's claimer.
    Call(Option<Held>),
    /// An approved plan, taken up under this claim: made only while it is
    /// the claim that holds the run here, and, when the run has a row,
    /// while the store says the row is the claim's (`Held`).
    Claim(Option<ClaimToken>, Option<Held>),
}

pub(crate) struct Calls {
    dispatcher: Arc<Dispatcher>,
    gate: Gate,
    journal: Arc<Journal>,
    /// The servers and the tools each offers.
    listings: Arc<Listings>,
    run_ids: RunIds,
    /// What is redacted from every answer, tool list and catalog (CRD-003).
    secrets: Arc<LoadedSecrets>,
    /// The tools' input schemas, that every call is checked against before
    /// the gate (#113), in a schema worker (#347).
    schemas: InputSchemas,
    /// The tools' output schemas, that a result's `structuredContent` is
    /// vetted against (TYP-003), in a schema worker (#347).
    outputs: OutputSchemas,
    /// Results dropped because their tool's output schema is refused, by
    /// tool: when the last line about them was logged, in milliseconds on
    /// `serve`'s clock, and how many since (item 4 of the architect's
    /// re-check on #372).
    refused_results: Mutex<HashMap<String, (u64, u64)>>,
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
    /// The policy in force (GAT-009): the rules, the labels that give each
    /// call its labels (GAT-003), the trusted servers and the protected
    /// paths, as one value. The lock is held only to clone the `Arc`: each
    /// call, and each plan's analysis, takes one value and reads all of it
    /// from that value, and a reload puts a new one in its place.
    policy: RwLock<Arc<InForce>>,
    /// Tests only: a value each read of [`policy`](Self::policy) puts in
    /// force in place of the one it returns, so two reads in a row return
    /// two values (GAT-009, one value per decision).
    #[cfg(test)]
    swap_on_read: Mutex<Option<Arc<InForce>>>,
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
    /// The hash of the policy each plan in `plans` was analysed under, read
    /// once (GAT-009).
    plan_hashes: Mutex<HashMap<String, String>>,
    /// Conversation taint (GAT-005), in the journal's store, so it outlives
    /// a restart and every replica on the store shares it.
    conversations: Arc<dyn Conversations>,
    /// Scoped grants (APP-004), in the journal's store, so a conversation
    /// grant outlives a restart and applies on every replica.
    grants: Arc<dyn GrantStore>,
    /// The grant rows journaled as failing their seal, by id, so each is
    /// journaled once (R7 of the re-check of #289); bounded.
    invalid_grants: Mutex<std::collections::HashSet<String>>,
    /// The most a run grant lasts from when it was given (R6 of the
    /// re-check of #289): a run's wall time and one wait for a person, so
    /// the row of a run whose `serve` was killed is not live for ever.
    run_grant_ms: u64,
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
    /// The runs this process joined to their conversations without starting
    /// them (a resume, a plan's continuation), from that join until the
    /// run ends here or this process drops what it keeps for it (ruling 2
    /// on B1 of the architect's review of #396 at `34b9457c`). Such a run
    /// always has its entry in `run_conversations`, so one gone is an
    /// error that fails its calls and its answer closed, never "joined no
    /// conversation". Removed with the entry, only by the claim that holds
    /// the run here ([`claims`](Self::claims)).
    resumed: Mutex<std::collections::HashSet<String>>,
    /// The claim that holds what this process keeps for each run it runs
    /// (C of the architect's review of #396 at `d3c445c1`): the run's
    /// entry in `run_conversations`, its `resumed` mark, its taint and
    /// plan, its telemetry span and the journal writer's state for it.
    /// The run's start here takes one ([`start`](Self::start)), and so does
    /// each claimer of its stored row, right after the store gave it the
    /// row and before it puts anything in ([`take_claim`](Self::take_claim));
    /// a newer claim drops what an older one kept, and reuses none of it. A
    /// retry that runs a run with no stored row under its plan takes one
    /// only when no claim holds the run here
    /// ([`join_planned`](Self::join_planned)). Every addition, every
    /// removal, every decision and the run's end are given their caller's
    /// claim, and do nothing, or are refused, unless it is the current one:
    /// a stale claimer never takes or changes the state of the claim that
    /// runs the run now, whatever the order.
    claims: Mutex<HashMap<String, u64>>,
    /// The number of the next claim: a per-process counter.
    next_claim: std::sync::atomic::AtomicU64,
    /// The latest stored activity this process read or wrote for each
    /// conversation, by key (#373): one whose activity is known to be
    /// within the touch margin is not touched again. A value is never later
    /// than what is stored, since activity only moves forward, a row added
    /// again starts from now, and a touch is noted only when it moved a row
    /// (S1 of the design review of #376).
    stored_activity: Mutex<HashMap<String, i64>>,
    /// Whether `serve` has said once that a stateless client sends no
    /// conversation id, so it shares its principal's conversation (F2 of
    /// the review of #281).
    principal_logged: std::sync::atomic::AtomicBool,
    /// Where a direct call that waits for a person past the short wait is
    /// stored as a one-call run (#390); `None` where runs are not kept.
    suspensions: Option<Arc<crate::suspend::Suspensions>>,
    /// This process's run tasks, which `serve`'s stop waits for (#383,
    /// criterion 7): its scripts' runs share them, and a one-call run that
    /// may be stored is one too (criterion 8 of #390).
    run_tasks: Arc<crate::script::RunTasks>,
}

/// How many conversations' stored activity a process keeps before it drops
/// those past the touch margin (#373).
const ACTIVITY_KEPT: usize = 4_096;

/// Whom the checks for protected paths of a request `from` are bounded by
/// (#815): its session; without one, the conversation the client named; and
/// one for all requests with neither. An id minted for a request is not a
/// name, as the next request of that client would have another.
fn asker(from: &CallContext) -> String {
    use callgate_mcp::{ConversationSource, Session};
    match (from.session(), from.conversation()) {
        (Some(Session::Stdio), _) => "stdio".to_owned(),
        (Some(Session::Http(id)), _) => format!("http/{id}"),
        (None, Some(named)) if named.source() == ConversationSource::Client => {
            format!("conversation/{}", named.id())
        }
        (None, _) => String::new(),
    }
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
    /// The run's own conversation, as the store keys it: the one it
    /// started in (for a resumed run, the one its stored run names), never
    /// one a retry or a resume joined, and never the principal's. Only it
    /// keys a conversation grant (F1 of the review of #289); `None` for a
    /// run with no conversation of its own.
    grant_own: Option<String>,
    /// Whom its checks for protected paths are bounded by
    /// ([`Calls::asker_of`]).
    asker: String,
    /// Whether it is one direct call's run, which a run grant made from its
    /// call would never cover again (F7 of the review of #289).
    direct: bool,
    /// Whether the read at the run's start went through and no call has
    /// been decided with it yet: a direct run's one call is decided with
    /// that read, and the gate does not read again for it (#373).
    joined_read: bool,
    /// For a direct run, each row the read at its start found, which
    /// delivery may take as still holding the run's taint without reading
    /// it again ([`Calls::joined_already`]). Empty for a script, whose
    /// delivery reads.
    start_rows: Vec<ReadRow>,
    /// The denials of the run's own conversation (APP-008) as the read made
    /// for the request now being decided found them: the read at a new
    /// run's start, or a direct call's read again when that one failed. The
    /// request's first check of its count takes them, so it decides on its
    /// conversation as it was when it began, and no other request uses
    /// them (the ruling on the merge of main into #291). `None` when no
    /// such read went through: the check then reads the count alone.
    read_denials: Option<ConversationDenials>,
}

/// A conversation's row as one read found it (#373).
#[derive(Debug, Clone)]
struct ReadRow {
    /// The conversation's key.
    key: String,
    /// Now on `serve`'s clock, when it was read.
    read_ms: i64,
    /// Its stored activity then.
    active_ms: i64,
    /// Its labels then, sorted, one of each.
    taint: Vec<String>,
    /// Its denials then (APP-008), from the same statement.
    denials: ConversationDenials,
}

/// The denials of conversation `own` as `rows` found them: none when the
/// read found no row for it (APP-008).
fn own_denials(rows: &[ReadRow], own: &str) -> ConversationDenials {
    rows.iter()
        .find(|row| row.key == own)
        .map(|row| row.denials.clone())
        .unwrap_or_default()
}

/// The labels of `rows`, sorted, one of each.
fn labels_of(rows: &[ReadRow]) -> Vec<String> {
    rows.iter()
        .flat_map(|row| row.taint.iter().cloned())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

#[async_trait::async_trait]
impl crate::approvals::Joins for Calls {
    async fn join(&self, run_id: &str, from: &CallContext) -> Result<(), ()> {
        self.join_retry(run_id, from).await
    }
}

/// How long a conversation grant lasts when the answer does not say: `1h`
/// (APP-004, ruling 2 on #216), at most `[taint] conversation_ttl`.
const DEFAULT_CONVERSATION_GRANT: Duration = Duration::from_secs(60 * 60);

/// The id of the grant item `item` of request `approval_id` made: the same
/// in every process that makes it.
/// The purpose a grant row's MAC is signed for under the approval key
/// ring (F3 of the review of #289): never a binding's token, a seal, or
/// another purpose's token.
pub(crate) const GRANT_PURPOSE: &str = "grant";

/// Most grant rows one process journals as failing their seal (R7 and N4
/// of the re-checks of #289): the last record says `capped`.
const MAX_NOTED_INVALID_GRANTS: usize = 4096;

fn grant_id(approval_id: &str, item: u32) -> String {
    let id = approval_id.strip_prefix("apr_").unwrap_or(approval_id);
    format!("grt_{id}_{item}")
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
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        dispatcher: Arc<Dispatcher>,
        gate: Gate,
        journal: Arc<Journal>,
        servers: Vec<String>,
        run_ids: RunIds,
        secrets: Arc<LoadedSecrets>,
        pins: Arc<Pins>,
        schemas: Arc<dyn SchemaCheck>,
    ) -> Self {
        Self {
            listings: Arc::new(Listings::new(
                dispatcher.clone(),
                servers,
                secrets.clone(),
                pins,
            )),
            dispatcher,
            gate,
            journal,
            run_ids,
            secrets,
            schemas: InputSchemas::new(schemas.clone()),
            outputs: OutputSchemas::new(schemas),
            refused_results: Mutex::default(),
            telemetry: Telemetry::off(),
            excluded: BTreeMap::new(),
            modes: Arc::new(CallingModes::default()),
            scripts: true,
            policy: RwLock::new(Arc::new(InForce::of(Policy::default()))),
            #[cfg(test)]
            swap_on_read: Mutex::default(),
            approver: None,
            recording: false,
            observations: None,
            sizes: SizeLimits::default(),
            taints: Mutex::default(),
            plans: Mutex::default(),
            plan_hashes: Mutex::default(),
            conversations: Arc::new(MemoryStore::new()),
            grants: Arc::new(MemoryStore::new()),
            invalid_grants: Mutex::default(),
            run_grant_ms: callgate_journal::DEFAULT_WALL_MS
                + u64::try_from(crate::config::DEFAULT_APPROVAL_TIMEOUT.as_millis())
                    .unwrap_or(u64::MAX),
            conversation_ttl_ms: i64::try_from(crate::config::DEFAULT_CONVERSATION_TTL.as_millis())
                .unwrap_or(i64::MAX),
            denials_per_conversation: crate::config::DEFAULT_DENIALS_PER_CONVERSATION,
            conversation_mac_key: random_key(),
            run_conversations: Mutex::default(),
            resumed: Mutex::default(),
            claims: Mutex::default(),
            next_claim: std::sync::atomic::AtomicU64::new(1),
            stored_activity: Mutex::default(),
            principal_logged: std::sync::atomic::AtomicBool::new(false),
            suspensions: None,
            run_tasks: Arc::default(),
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
    /// an alive conversation's taint lasts at least `conversation_ttl` from
    /// now, and at most the touch margin more. A
    /// stateless request that names none is activity in its principal's
    /// conversation; the id minted for it has no taint yet.
    ///
    /// Activity is stored only when the stored one is more than the touch
    /// margin old (#373): nothing is written, or read, for a conversation
    /// whose activity this process stored or read within the margin. One
    /// whose stored activity is unknown here is read, and touched if stale;
    /// one with no row has no taint to keep.
    pub(crate) async fn conversation_activity(&self, from: &CallContext) {
        let Some(conversation) = from.conversation() else {
            return;
        };
        let key = match conversation.source() {
            ConversationSource::Request => principal_conversation(LOCAL_USER),
            _ => self.conversation_key(conversation),
        };
        let now = self.conversation_now();
        if self.recently_active(&key, now) {
            return;
        }
        match self
            .conversations
            .conversation(&key, now, self.conversation_ttl_ms)
            .await
        {
            Ok(Some(read)) => self.touch_if_stale(&key, read.active_ms, now).await,
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(error = %error, "a conversation's activity could not be read");
            }
        }
    }

    /// Whether this process knows conversation `key`'s stored activity to
    /// be within the touch margin of `now`.
    fn recently_active(&self, key: &str, now: i64) -> bool {
        let margin = callgate_journal::touch_margin_ms(self.conversation_ttl_ms);
        lock(&self.stored_activity)
            .get(key)
            .is_some_and(|active| now.saturating_sub(*active) <= margin)
    }

    /// Notes that conversation `key`'s stored activity is `active_ms` or
    /// later. Entries past the margin are dropped from time to time, so the
    /// map holds about the conversations active within it.
    fn note_activity(&self, key: &str, active_ms: i64) {
        let mut known = lock(&self.stored_activity);
        let entry = known.entry(key.to_owned()).or_insert(active_ms);
        *entry = (*entry).max(active_ms);
        if known.len() > ACTIVITY_KEPT {
            let now = self.conversation_now();
            let margin = callgate_journal::touch_margin_ms(self.conversation_ttl_ms);
            known.retain(|_, active| now.saturating_sub(*active) <= margin);
            if known.len() > ACTIVITY_KEPT {
                known.clear();
            }
        }
    }

    /// Activity in conversation `key` now, whose row was read with
    /// `active_ms`: stored only when that is more than the touch margin
    /// old (#373). A failure is logged: the taint then expires a TTL and
    /// the margin after the last activity stored, as for a conversation
    /// idle that long, and a read fails closed when the store fails.
    async fn touch_if_stale(&self, key: &str, active_ms: i64, now: i64) {
        self.note_activity(key, active_ms);
        if self.recently_active(key, now) {
            return;
        }
        match self
            .conversations
            .touch_conversation(key, now, self.conversation_ttl_ms)
            .await
        {
            // Noted only when a row moved, so the noted activity is never
            // ahead of the store's (S1 of the design review of #376): a row
            // that expired since the read stays unnoted.
            Ok(true) => self.note_activity(key, now),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(error = %error, "a conversation's activity could not be stored");
            }
        }
    }

    /// The alive rows of `keys` now, one read each. A read is a call in
    /// the conversation (F1 of the review of #281), so a conversation whose
    /// stored activity is stale is touched.
    async fn read_rows(
        &self,
        keys: &[String],
    ) -> Result<Vec<ReadRow>, callgate_journal::StoreError> {
        let now = self.conversation_now();
        let mut rows = Vec::new();
        for key in keys {
            if let Some(read) = self
                .conversations
                .conversation(key, now, self.conversation_ttl_ms)
                .await?
            {
                self.touch_if_stale(key, read.active_ms, now).await;
                rows.push(ReadRow {
                    key: key.clone(),
                    read_ms: now,
                    active_ms: read.active_ms,
                    taint: read.taint,
                    denials: read.denials,
                });
            }
        }
        Ok(rows)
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
        let key = self.conversation_key(conversation);
        let now = self.conversation_now();
        self.conversations
            .add_conversation_taint(&key, labels, now, self.conversation_ttl_ms)
            .await?;
        self.note_activity(&key, now);
        Ok(())
    }

    /// Calls whose scoped grants (APP-004) are kept in `store`.
    /// Scoped grants (APP-004) kept in `store`; a run grant lasts at most
    /// `run_lasts` from when it was given (R6 of the re-check of #289).
    pub(crate) fn grants(mut self, store: Arc<dyn GrantStore>, run_lasts: Duration) -> Self {
        self.grants = store;
        self.run_grant_ms = u64::try_from(run_lasts.as_millis()).unwrap_or(u64::MAX);
        self
    }

    /// The scopes a grant made from an ask of run `run_id` may take: only
    /// those that can cover a later call. `run` for a run that is not one
    /// direct call's (F7 of the review of #289), `conversation` for a run
    /// with a conversation of its own (F1). A run this process does not
    /// know has none.
    pub(crate) fn grant_scopes(&self, run_id: &str) -> Vec<String> {
        let runs = lock(&self.run_conversations);
        let Some(conversation) = runs.get(run_id) else {
            return Vec::new();
        };
        let mut scopes = Vec::new();
        if !conversation.direct {
            scopes.push("run".to_owned());
        }
        if conversation.grant_own.is_some() {
            scopes.push("conversation".to_owned());
        }
        scopes
    }

    /// Whether `grant` is sealed as `serve` made it, under a key of the
    /// approval key ring unexpired now (F3 of the review of #289). Without
    /// approvals there is no ring, and no grant verifies.
    fn grant_sealed(&self, grant: &GrantRow, now_ms: u64) -> bool {
        self.approver.as_ref().is_some_and(|approver| {
            callgate_gate::approvals::check_for(
                approver.engine().keys(),
                GRANT_PURPOSE,
                &grant.mac,
                &grant.sealed_bytes(),
                now_ms,
            )
            .is_ok()
        })
    }

    /// Whether the store still says run `run_id`'s row is the claim `held`,
    /// as a run's end asks it (`script::ending`,
    /// [`Suspensions::still_holds`](crate::suspend::Suspensions::still_holds)):
    /// yes for a run with no row of its own, or no store of runs. One way to
    /// ask the store "is this run still mine" (the ruling on item 2 of the
    /// architect's read of #508).
    async fn store_holds(&self, run_id: &str, held: Option<&Held>) -> bool {
        match (held, self.suspensions.as_deref()) {
            (Some(held), Some(suspensions)) => suspensions.still_holds(run_id, held).await,
            _ => true,
        }
    }

    /// The expiry the first make of grant `id` (item `item` of approved
    /// request `row`; APP-004, the ruling on #449) would seal, read before
    /// the seal's transaction: `configured`, what the configuration gives
    /// now; or, for a store from before the seal whose grant's row is still
    /// there and verifies, the row's own expiry (criterion 5). With neither
    /// a seal nor a row, it cannot be told from a first make. An item that
    /// is sealed already takes its seal, and this value is not used. `None`
    /// makes nothing: the row fails its seal, or the grants cannot be read.
    /// A configured expiry that is past already is still sealed: harmless,
    /// since a past sealed value makes nothing, as the configured one would
    /// (item 5 of the architect's read of #508).
    async fn first_expiry(
        &self,
        row: &callgate_journal::ApprovalRow,
        item: &callgate_journal::ApprovalItem,
        id: &str,
        configured: u64,
        now: u64,
    ) -> Option<u64> {
        if item.grant_expiry.is_some() {
            return Some(configured);
        }
        match self.grants.grant(id).await {
            Ok(None) => Some(configured),
            // Made before the seal existed, under its own seal: its expiry.
            // A row with none was never written by a `serve` that seals
            // expiries; it seals what the configuration gives. The row must
            // be this grant's: its own id, request and item (item 1 of the
            // architect's read of #508), compared here, where the row is
            // read to seal from it.
            Ok(Some(made))
                if made.grant_id == id
                    && made.approval_id == row.approval_id
                    && made.item == item.item
                    && self.grant_sealed(&made, now) =>
            {
                Some(made.expires_at_ms.unwrap_or(configured))
            }
            // A row that fails its seal, or another grant's row put under
            // this id, grants nothing, and the id is known, so nothing is
            // made: nothing is sealed from it.
            Ok(Some(_)) => {
                tracing::warn!(run_id = %row.run_id, "a grant's row fails its seal or is another grant's; no expiry is sealed from it, and the grant is not made");
                None
            }
            Err(error) => {
                tracing::warn!(run_id = %row.run_id, error = %error, "the grants cannot be read; none is made");
                None
            }
        }
    }

    /// Warns of, and journals once in run `run_id` as `grant_invalid`, a
    /// grant row that failed its seal (R7 of the re-check of #289): its id
    /// as the row names it, if it has a grant id's form, and nothing else of
    /// the row.
    async fn note_invalid_grant(&self, run_id: &str, grant_id: &str) {
        let shown = if grant_id.len() <= 96
            && grant_id.starts_with("grt_")
            && grant_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            grant_id.to_owned()
        } else {
            "grt_malformed".to_owned()
        };
        // At most `MAX_NOTED_INVALID_GRANTS` records a process, the last
        // marked `capped`, and nothing is forgotten, so no row is journaled
        // twice (N4 of the re-check of #289 at `ca1ab657`). Past the cap
        // nothing is said: one warning says the cap is reached, once a
        // process, so a store with many bad rows does not fill the log on
        // each read (the architect's pre-merge item on #289).
        let capped = {
            let mut noted = lock(&self.invalid_grants);
            if noted.contains(&shown) || noted.len() >= MAX_NOTED_INVALID_GRANTS {
                return;
            }
            noted.insert(shown.clone());
            noted.len() == MAX_NOTED_INVALID_GRANTS
        };
        tracing::warn!(run_id = %run_id, grant_id = %shown, "a grant row in the store fails its seal (changed in the store, or sealed under a key no longer in the ring); it grants nothing");
        if capped {
            tracing::warn!(
                cap = MAX_NOTED_INVALID_GRANTS,
                "grant rows that fail their seal reached the cap: later ones are neither journaled nor logged by this process"
            );
        }
        self.journal
            .grant_invalid(GrantInvalid {
                run_id: run_id.to_owned(),
                grant_id: shown,
                capped,
            })
            .await;
    }

    /// The grants live for a call of run `run_id` to `tool`, whose pinned
    /// definition hashes to `tool_hash`, now (APP-004): of that tool,
    /// neither revoked nor expired by their sealed rows as well as by the
    /// store's columns (R1 of the re-check of #289), sealed as `serve` made
    /// them (F3 of the review of #289), given under the policy in force and the tool's
    /// definition as it is pinned now (F4), and for the run, or for the
    /// run's own conversation alone (F1). A store that cannot be read gives
    /// none, so the call asks as it would without them. "The policy in
    /// force" is `policy_hash`, the hash of the value the call is decided
    /// under (GAT-009).
    async fn live_grants(
        &self,
        run_id: &str,
        tool: &str,
        tool_hash: &str,
        policy_hash: &str,
    ) -> Vec<LiveGrant> {
        let own = lock(&self.run_conversations)
            .get(run_id)
            .and_then(|conversation| conversation.grant_own.clone());
        let now = self.now_ms();
        let found = match self.grants.grants_for(tool, now).await {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = %error, "the grants cannot be read; the call asks");
                return Vec::new();
            }
        };
        // Rows copied under another key or that do not parse (N2, N3 of the
        // re-check of #289 at `ca1ab657`): said, as a forged row is.
        for id in &found.invalid {
            self.note_invalid_grant(run_id, id).await;
        }
        let mut live = Vec::new();
        for grant in found.live {
            let covers = match grant.scope.as_str() {
                "run" => grant.keys == [run_id],
                "conversation" => own
                    .as_deref()
                    .is_some_and(|own| grant.keys.len() == 1 && grant.keys[0] == own),
                _ => false,
            };
            if !(covers && grant.live(now) && grant.tool == tool) {
                continue;
            }
            // A row a writer to the store made or changed (R7 of the
            // re-check of #289): said once, never silently dropped.
            if !self.grant_sealed(&grant, now) {
                self.note_invalid_grant(run_id, &grant.grant_id).await;
                continue;
            }
            if grant.policy_hash == policy_hash && grant.tool_hash == tool_hash {
                live.push(grant);
            }
        }
        live.into_iter()
            .map(|grant| LiveGrant {
                grant_id: grant.grant_id,
                tool: grant.tool,
                constraints: grant.constraints,
                rules: grant.rules,
                labels: grant.labels,
            })
            .collect()
    }

    /// Makes the grants the approved plan of request `approval_id` carries
    /// for run `run_id` (APP-004, criterion 8 of #216), when the run takes
    /// it up: [`make_grants`](Self::make_grants) for each tool a granted
    /// site calls, with its definition as pinned now, so a grant is made
    /// only while that tool is as the plan's analysis saw it (R2 of the
    /// re-check of #289). A tool its server no longer offers gets none.
    ///
    /// Only under `claim` while it is the claim that holds the run here, as
    /// for [`planned`](Self::planned) (the architect's answer on the merge
    /// of main into #396 at `31029d06`): a stale claimer ends nothing and
    /// journals nothing, and makes no grant either. Its grants' ids are the
    /// holder's, but their rows need not be as the holder left them: the
    /// run may have ended under the newer claim, which removed its run
    /// grants, or a person may have revoked one. So the claim is checked
    /// before anything is read, and again before each grant's record and
    /// before its row.
    pub(crate) async fn make_plan_grants(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        held: Option<Held>,
        approval_id: &str,
    ) {
        let Some(approver) = &self.approver else {
            return;
        };
        if !self.holds(run_id, claim) {
            return;
        }
        // The grants are made under the policy in force now, and only if
        // the plan was asked under it (GAT-009).
        let policy_hash = self.policy().hash().to_string();
        let row = match approver.engine().approved(approval_id, self.now_ms()).await {
            Ok(Some(row)) => row,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = %error, "an approved plan's grants cannot be read");
                return;
            }
        };
        let tools: BTreeSet<String> = row
            .items
            .iter()
            .filter(|item| !item.detail["granted"].is_null())
            .map(|item| item.tool.clone())
            .collect();
        for tool in tools {
            let Some((server, name)) = tool.split_once('.') else {
                continue;
            };
            let Ok(Lookup::Offered(found, _)) = self.lookup(server, name).await else {
                tracing::warn!(run_id = %run_id, tool = %tool, "an approved plan grants a tool its server does not offer now; none is made");
                continue;
            };
            let tool_hash =
                callgate_catalog::lock::pin(&callgate_catalog::lock::definition(&found));
            self.make_grants(
                run_id,
                approval_id,
                &tool,
                &tool_hash,
                &policy_hash,
                Making::Claim(claim, held.clone()),
            )
            .await;
        }
    }

    /// Makes the grants an approved answer to request `approval_id`
    /// carries (APP-004), for a call of run `run_id` to `tool`, whose pinned
    /// definition hashes to `tool_hash`: one per item of `tool` it granted,
    /// kept in the store, sealed (F3 of the review of #289), and journaled
    /// in the run (`grant`). A grant's id is made from the request and its
    /// item, so a grant another process made first stays as it is, and is
    /// journaled once.
    ///
    /// - A run grant covers the run, and ends when it ends (F7), or sooner
    ///   when the answer says. A conversation grant covers the run's own
    ///   conversation alone (F1), for as long as the answer says, else the
    ///   smaller of [`DEFAULT_CONVERSATION_GRANT`] and `[taint]
    ///   conversation_ttl` (F2).
    /// - Its time runs from when it was given, the answer's `decided_ms`
    ///   (F8), as an approved plan's does.
    /// - Its expiry is set by the configuration once, at its first make,
    ///   and sealed into the request's item before anything else is
    ///   written: then its `grant` record, then its row. Every later make
    ///   takes the sealed value, whatever the configuration says then, and
    ///   a sealed value that is past makes nothing (the ruling on #449).
    /// - A grant whose scope the item did not offer, or whose run has no
    ///   conversation of its own for a conversation grant, or whose
    ///   constraints are not an object, is not made (F9): the call asked,
    ///   and its later calls ask again.
    /// - Made for a plan ([`Making::Claim`]), it is made only while that
    ///   claim holds the run here: checked first, and again before its
    ///   record and before its row.
    /// - Its expiry is sealed only while the store says the run's row is
    ///   still the claim's (`store_holds`, as a run's end asks it), checked
    ///   for each grant before the seal's transaction and before a
    ///   refusal's `approval_invalid` record (item 2 of the architect's read
    ///   of #508). What is left: a claimer that loses its claim between
    ///   that check and its write can still seal and then complete that one
    ///   grant. It seals the value its own configuration gives from the
    ///   sealed answer time, which is what it would have sealed a moment
    ///   earlier while it held the claim, and the next make would complete
    ///   the same sealed grant anyway. It writes nothing else for the run:
    ///   the check is made again for each grant.
    async fn make_grants(
        &self,
        run_id: &str,
        approval_id: &str,
        tool: &str,
        tool_hash: &str,
        policy_hash: &str,
        making: Making,
    ) {
        let Some(approver) = &self.approver else {
            return;
        };
        let still = || match &making {
            Making::Call(_) => true,
            Making::Claim(claim, _) => self.holds(run_id, *claim),
        };
        let held = match &making {
            Making::Call(held) | Making::Claim(_, held) => held.as_ref(),
        };
        if !still() {
            return;
        }
        let now = self.now_ms();
        // Only from a request approved and sealed as it was answered.
        let row = match approver.engine().approved(approval_id, now).await {
            Ok(Some(row)) => row,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = %error, "an approved request's grants cannot be read");
                return;
            }
        };
        let own = lock(&self.run_conversations)
            .get(run_id)
            .and_then(|conversation| conversation.grant_own.clone());
        for item in &row.items {
            let granted = &item.detail["granted"];
            if granted.is_null() || item.tool != tool {
                continue;
            }
            // When it was given, as the item's seal covers it (N1 of the
            // re-check of #289), and never later than now: the row's
            // `decided_ms` is outside every seal, so a writer to the store
            // could move it ahead.
            let Some(answered) = granted["answered_ms"].as_u64() else {
                tracing::warn!(run_id = %run_id, "an approved request's grant has no sealed answer time; none is made");
                continue;
            };
            let given = answered.min(now);
            // Given under the policy and the tool's definition the request
            // was made under, as its sealed item names them, or not at all
            // (R2 of the re-check of #289): a run resumed after the policy
            // or the pin changed gets no grant no approver saw. The approval
            // still answers its one call.
            if item.detail["policy_hash"].as_str() != Some(policy_hash)
                || item.detail["tool_hash"].as_str() != Some(tool_hash)
            {
                tracing::warn!(run_id = %run_id, "an approved request was made under another policy or tool definition; its grant is not made");
                continue;
            }
            let offered: Vec<&str> = item.detail["scopes"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            let (Some(scope), Some(constraints)) = (
                granted["scope"].as_str(),
                granted["constraints"].as_object(),
            ) else {
                tracing::warn!(run_id = %run_id, "a grant in an approved request is malformed; none is made");
                continue;
            };
            if !offered.contains(&scope) {
                tracing::warn!(run_id = %run_id, "an approved request grants a scope its item did not offer; none is made");
                continue;
            }
            // The rules whose ask it answered (ruling 4 on #216), as the
            // request offered it.
            let rules: Vec<String> = item.detail["asking"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            // The labels the approver saw (R4 of the re-check of #289), as
            // the request sealed them, sorted.
            let mut labels: Vec<String> = item.detail["labels"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            labels.sort();
            labels.dedup();
            // The answer was held to each scope's cap. What the
            // configuration gives is used only at the grant's first make;
            // the expiry is sealed then (below).
            let lasts = granted["expires_ms"].as_u64();
            let (grant_keys, configured) = match (scope, &own) {
                // At most the run's own life (R6 of the re-check of #289):
                // it also leaves the store when the run ends.
                ("run", _) => (
                    vec![run_id.to_owned()],
                    given.saturating_add(
                        lasts.map_or(self.run_grant_ms, |ms| ms.min(self.run_grant_ms)),
                    ),
                ),
                ("conversation", Some(own)) => {
                    let ttl = u64::try_from(self.conversation_ttl_ms).unwrap_or(0);
                    let default =
                        u64::try_from(DEFAULT_CONVERSATION_GRANT.as_millis()).unwrap_or(u64::MAX);
                    let lasts = lasts.unwrap_or(default.min(ttl));
                    (vec![own.clone()], given.saturating_add(lasts))
                }
                _ => {
                    tracing::warn!(run_id = %run_id, "a conversation grant for a run with no conversation of its own; none is made");
                    continue;
                }
            };
            let id = grant_id(approval_id, item.item);
            if !still() {
                return;
            }
            let Some(first) = self.first_expiry(&row, item, &id, configured, now).await else {
                continue;
            };
            // The test stage `grant_claim_checking`: a maker past its reads,
            // before the store's check of its claim, so a test can let
            // another `serve` take the run first (item 2 of the architect's
            // read of #508).
            crate::approvals::terminal::hold_if_asked("grant_claim_checking").await;
            // The store says the run is still this claim's, as a run's end
            // asks it (`script::ending`): `still()` cannot see another
            // `serve` (the ruling on item 2, 8072905271).
            if !self.store_holds(run_id, held).await {
                return;
            }
            // The test stage `grant_sealing`: a maker past its claim's checks
            // and its reads (the item's sealed field, the grant's row), right
            // before the store's transaction, so a test can let another
            // maker seal first (criterion 1 of the ruling on #449).
            crate::approvals::terminal::hold_if_asked("grant_sealing").await;
            if !still() {
                return;
            }
            // Sealed first, then the record, then the row (the ruling on
            // #449). A crash after the seal leaves a seal with no row, which
            // the next make completes with the sealed value, or not at all
            // once it is past.
            let engine = approver.engine();
            let expires_at_ms = match engine.seal_grant_expiry(&row, item, &id, first, now).await {
                Ok(sealed) => sealed,
                Err(SealRefused::Unsealed) => continue,
                Err(SealRefused::Invalid(invalid)) => {
                    // A refusal's record only while the claim holds the run,
                    // here and in the store.
                    if !still() || !self.store_holds(run_id, held).await {
                        return;
                    }
                    engine.refuse_grant_expiry(&row, invalid).await;
                    continue;
                }
            };
            // The test stage `grant_sealed`: a maker once the expiry is
            // sealed, before its record and its row (criterion 2 of the
            // ruling on #449).
            crate::approvals::terminal::hold_if_asked("grant_sealed").await;
            // Past its life when it would be made (a run resumed long after
            // the answer, or after a sealed expiry): no record and no row.
            if expires_at_ms <= now {
                continue;
            }
            let mut grant = GrantRow {
                grant_id: id,
                approval_id: approval_id.to_owned(),
                item: item.item,
                run_id: run_id.to_owned(),
                tool: item.tool.clone(),
                constraints: constraints.clone(),
                rules,
                labels,
                scope: scope.to_owned(),
                keys: grant_keys,
                expires_at_ms: Some(expires_at_ms),
                approver: row.approver.clone().unwrap_or_default(),
                channel: row.channel.clone().unwrap_or_default(),
                created_ms: given,
                revoked_ms: None,
                revoker: None,
                policy_hash: policy_hash.to_owned(),
                tool_hash: tool_hash.to_owned(),
                mac: String::new(),
            };
            grant.mac = callgate_gate::approvals::sign_for(
                approver.engine().keys(),
                GRANT_PURPOSE,
                &grant.sealed_bytes(),
            );
            // Made already, live or revoked since (this run saw the answer
            // before, or another process did): recorded then, and never
            // made or recorded again (F1 of the review of #289 at
            // `ad454994`). A store that cannot say makes none: the call asks.
            match self.grants.grant_known(&grant.grant_id).await {
                Ok(false) => {}
                Ok(true) => continue,
                Err(error) => {
                    tracing::warn!(run_id = %run_id, error = %error, "the grants cannot be read; none is made");
                    continue;
                }
            }
            // The record first, stored, then the row (R8 of the re-check of
            // #289): a crash between the two leaves a record with no grant,
            // never a grant with no record. Two processes that see one
            // answer at once make one row, and may each record it. A plan's
            // claim that no longer holds the run records nothing.
            if !still() {
                return;
            }
            self.journal
                .grant(GrantRecord {
                    run_id: run_id.to_owned(),
                    grant_id: grant.grant_id.clone(),
                    tool: grant.tool.clone(),
                    constraints: grant.constraints.clone(),
                    scope: grant.scope.clone(),
                    expires_at_ms: grant.expires_at_ms,
                    approver: grant.approver.clone(),
                    channel: grant.channel.clone(),
                    rules: grant.rules.clone(),
                    at_ms: given,
                })
                .await;
            if let Err(error) = self.journal.flush_run(run_id).await {
                tracing::warn!(run_id = %run_id, error = %error, "a grant could not be recorded, so it is not made; later calls ask");
                continue;
            }
            // Replaced while its record was written: no row, as a crash
            // between the two would leave it.
            if !still() {
                return;
            }
            if let Err(error) = self.grants.insert_grant(&grant).await {
                tracing::warn!(run_id = %run_id, error = %error, "a grant could not be kept; later calls ask");
            }
        }
    }

    /// Whether the call's runner finds `serve`'s stop begun while it holds
    /// a stored one-call run's row ([`holds_stored_call`]; item 2 of the
    /// architect's read of #396 at `e838de3c`): it is then not sent.
    fn stop_began(&self, suspend: Option<&Suspend<'_>>) -> bool {
        holds_stored_call(suspend) && self.run_tasks.closed()
    }

    /// Removes run `run_id`'s run grants from the store as it ends (F7 of
    /// the review of #289): wherever its `run_finished` is written, never
    /// when it is only stored to wait for a person, so a run grant covers
    /// the run after its resume (R3 of the re-check). A store that cannot
    /// take it leaves them: they cover only that run's id, which no later
    /// run has.
    pub(crate) async fn end_run_grants(&self, run_id: &str) {
        if let Err(error) = self.grants.end_run_grants(run_id).await {
            tracing::warn!(run_id = %run_id, error = %error, "the run's grants could not be ended in the store");
        }
    }

    /// `[taint] conversation_ttl`, in milliseconds: how long a refusal a
    /// sweep kept waits for the first caller answered with it (point 3 of
    /// the re-check of #368; ruling 2 on #291's merge of #417).
    pub(crate) fn conversation_ttl_ms(&self) -> u64 {
        u64::try_from(self.conversation_ttl_ms).unwrap_or(0)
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
    ///
    /// A `direct` run (one call, not a script) keeps the rows its start
    /// read found, for its delivery (#373).
    async fn join_conversation(
        &self,
        run_id: &str,
        claim: ClaimToken,
        from: &CallContext,
        direct: bool,
    ) -> String {
        self.join_conversations(run_id, claim, from, None, &[], direct, true)
            .await
    }

    /// [`join_conversation`](Self::join_conversation), also joining the
    /// conversation keyed `also` (a resumed run's own, as its stored run
    /// names it): the run decides with the union of their taint and its
    /// answer taints each of them. Its floor starts from `floor` as well,
    /// the one its stored run kept (J2 of the delta re-review of #281).
    /// A `fresh` run, one started by this request, keeps its own
    /// conversation's denials from the read for that request's check
    /// ([`RunConversation::read_denials`]); a resumed one reads them then.
    /// `also` comes with whether it was the run's own conversation, which
    /// keys a `conversation` grant (R8 (d) of the re-check of #289).
    ///
    /// Its entry is `claim`'s, and is put in only while that is the claim
    /// that holds the run here (C of the architect's review of #396 at
    /// `d3c445c1`): a stale claimer puts nothing in.
    #[allow(clippy::too_many_arguments)]
    async fn join_conversations(
        &self,
        run_id: &str,
        claim: ClaimToken,
        from: &CallContext,
        also: Option<(&str, bool)>,
        floor: &[String],
        direct: bool,
        fresh: bool,
    ) -> String {
        let (also, also_own) = match also {
            Some((key, own)) => (Some(key), own),
            None => (None, false),
        };
        let (mut keys, returned) = self.conversations_of(from);
        // Its own conversation: the one a resumed run started in, else the
        // request's (a client's id, or the one minted for it), never the
        // principal's that a stateless request also joins (F1 of the review
        // of #289).
        // A context the front end gave no conversation has one minted for
        // its run that nobody gets back (F4 of #281): no later request can
        // name it, so it is no conversation of its own for a grant (R8 of
        // the re-check of #289).
        // A resumed run's stored key is its own only when the run had one
        // (R8 (d) of the re-check of #289 at `ca1ab657`).
        let named = from.conversation().is_some();
        let grant_own = match also {
            Some(also) => also_own.then_some(also),
            None => named.then(|| keys.first().map(String::as_str)).flatten(),
        }
        .filter(|key| !key.starts_with("principal/"))
        .map(str::to_owned);
        if let Some(also) = also
            && !keys.iter().any(|key| key == also)
        {
            keys.push(also.to_owned());
        }
        // The floor: a store that cannot be read now leaves it as `floor`,
        // and every call reads again, failing closed while it cannot.
        let (rows, joined_read) = match self.read_rows(&keys).await {
            Ok(rows) => (rows, true),
            Err(error) => {
                tracing::warn!(run_id = %run_id, error = %error, "a conversation's taint could not be read at the run's start");
                (Vec::new(), false)
            }
        };
        let floor = union(floor, &labels_of(&rows));
        let key = keys[0].clone();
        let claims = lock(&self.claims);
        if claims.get(run_id) != Some(&claim.0) {
            return key;
        }
        // A resumed run's own is the one its stored run names; a fresh
        // run's, the one its request belongs to.
        let own = also.map_or_else(|| key.clone(), str::to_owned);
        let read_denials = (fresh && joined_read).then(|| own_denials(&rows, &own));
        lock(&self.run_conversations).insert(
            run_id.to_owned(),
            RunConversation {
                keys,
                own,
                returned,
                floor,
                grant_own,
                asker: asker(from),
                direct,
                // Only a direct run's own start read is its call's decision
                // read (#373). A resumed run, a one-call run's too, reads
                // again right before its call is decided: its lookup, which
                // may start a server, can take tens of seconds, and taint
                // its conversations gained meanwhile is decided with (N5 of
                // the architect's review of #396 at `7f02e192`).
                joined_read: direct && joined_read,
                start_rows: if direct { rows } else { Vec::new() },
                read_denials,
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

    /// Whether run `run_id` has a conversation of its own (a client's, or
    /// one minted and returned to it): what its stored run keeps, so a
    /// resume offers a `conversation` grant only then (R8 (d) of the
    /// re-check of #289 at `ca1ab657`).
    pub(crate) fn has_own_conversation(&self, run_id: &str) -> bool {
        lock(&self.run_conversations)
            .get(run_id)
            .is_some_and(|conversation| conversation.grant_own.is_some())
    }

    /// The key of `from`'s own conversation, as the store keys it, with no
    /// side effect (#341): the one a run started from `from` names first.
    /// A stateless request that named none has the id minted for it, which
    /// no earlier request had; with no conversation at all, `None`.
    pub(crate) fn own_conversation_key(&self, from: &CallContext) -> Option<String> {
        from.conversation()
            .map(|conversation| self.conversation_key(conversation))
    }

    /// Whether callgate minted `from`'s conversation, a transport
    /// session's or a stateless request's, rather than the client naming
    /// it (#341, criterion 9): such a conversation does not survive a
    /// restart.
    pub(crate) fn minted(&self, from: &CallContext) -> bool {
        from.conversation()
            .is_none_or(|conversation| conversation.source() != ConversationSource::Client)
    }

    /// The key of the conversation run `run_id` joined, as its
    /// `run_started` record names it (GAT-005), while the run is live here.
    pub(crate) fn run_conversation_key(&self, run_id: &str) -> Option<String> {
        lock(&self.run_conversations)
            .get(run_id)
            .and_then(|conversation| conversation.keys.first().cloned())
    }

    /// The conversation taint call `caller`'s call of run `run_id` is
    /// decided with (GAT-005; #373). A direct run has one call: the read at
    /// its start is the read for that call's decision, and the gate does
    /// not read again for it. A script's calls read again at each call
    /// (F1 of the review of #281), and so does any later decision of the
    /// run, or one whose start could not read the store.
    ///
    /// Only under the claim that holds the run here (`claim`, its caller's;
    /// C of the architect's review of #396 at `d3c445c1`): a stale one is
    /// refused, failing closed.
    pub(crate) async fn decision_taint(
        &self,
        run_id: &str,
        caller: Caller,
        claim: Option<ClaimToken>,
    ) -> Result<Vec<String>, ()> {
        if !self.holds(run_id, claim) {
            tracing::warn!(
                run_id = %run_id,
                "a newer claim runs this run here; this claimer's call is refused",
            );
            return Err(());
        }
        if caller != Caller::Code {
            let claims = lock(&self.claims);
            if !current(&claims, run_id, claim) {
                return Err(());
            }
            let mut runs = lock(&self.run_conversations);
            if let Some(conversation) = runs.get_mut(run_id)
                && std::mem::take(&mut conversation.joined_read)
            {
                return Ok(conversation.floor.clone());
            }
        }
        // A direct call whose start read failed reads again here, and its
        // check of the count takes the denials from this read too. Under
        // `claim` from its lookup of the run's entry to its answer (T of the
        // architect's review of #396 at `721a8899`): a claim that took the
        // run meanwhile refuses this claimer's call.
        let read = self
            .read_conversation_taint(run_id, caller != Caller::Code, claim)
            .await;
        if read.is_ok() && !self.holds(run_id, claim) {
            tracing::warn!(
                run_id = %run_id,
                "a newer claim took this run while its taint was read; this claimer's call is refused",
            );
            return Err(());
        }
        read
    }

    /// The taint of run `run_id`'s conversations now (GAT-005): read again,
    /// which is activity in them, and joined to everything read for the
    /// run before, so it never shrinks within a run (F1 of the review of
    /// #281). `Err` when the store cannot return it, which fails the call
    /// closed (`taint_unavailable`), and for a run this process resumed
    /// whose entry is gone (ruling 2 on B1 of the architect's review of
    /// #396 at `34b9457c`). A run that joined no conversation here, and was
    /// not resumed here, has none.
    async fn conversation_taint(&self, run_id: &str) -> Result<Vec<String>, ()> {
        let claim = self.claim_of(run_id);
        self.read_conversation_taint(run_id, false, claim).await
    }

    /// [`conversation_taint`](Self::conversation_taint), and, when
    /// `keep_denials`, the run's own conversation's denials from the same
    /// read, kept for the request's check of its count
    /// ([`RunConversation::read_denials`]).
    ///
    /// For `claim`, the run's claim here when the read began: `Err` when
    /// another claim holds the run at the lookup of its entry, which is
    /// one step with that check under the claims' lock, or once the store
    /// answered; the entry (its floor, its denials) is written only while
    /// `claim` is the current one (T of the architect's review of #396 at
    /// `721a8899`).
    async fn read_conversation_taint(
        &self,
        run_id: &str,
        keep_denials: bool,
        claim: Option<ClaimToken>,
    ) -> Result<Vec<String>, ()> {
        let entry = {
            let claims = lock(&self.claims);
            if !current(&claims, run_id, claim) {
                return Err(());
            }
            lock(&self.run_conversations)
                .get(run_id)
                .map(|conversation| (conversation.keys.clone(), conversation.own.clone()))
        };
        let Some((keys, own)) = entry else {
            if lock(&self.resumed).contains(run_id) {
                tracing::error!(
                    run_id = %run_id,
                    "a resumed run's conversations are not known here; its call is refused",
                );
                return Err(());
            }
            return Ok(Vec::new());
        };
        let rows = self.read_rows(&keys).await.map_err(|error| {
            tracing::warn!(
                run_id = %run_id,
                error = %error,
                "a conversation's taint could not be read; the call is refused",
            );
        })?;
        let read = labels_of(&rows);
        let claims = lock(&self.claims);
        if !current(&claims, run_id, claim) {
            return Err(());
        }
        let mut runs = lock(&self.run_conversations);
        let Some(conversation) = runs.get_mut(run_id) else {
            return Ok(read);
        };
        if keep_denials {
            conversation.read_denials = Some(own_denials(&rows, &own));
        }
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
        // The request decides on its conversation as it was when it began:
        // the denials its own read found, taken once (the ruling on the
        // merge of main into #291). Without them, the count is read alone.
        let read = lock(&self.run_conversations)
            .get_mut(run_id)
            .and_then(|conversation| conversation.read_denials.take());
        let Some(key) = self.denial_key(run_id) else {
            return Ok(ConversationDenials::default());
        };
        if let Some(read) = read {
            return Ok(read);
        }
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
    /// conversation the run started in. Never in a principal's. A call's
    /// requests count so at `run_finished`; a plan's count by its
    /// request's `counted` mark ([`count_plan_answer`](Self::count_plan_answer)).
    pub(crate) async fn count_stored_denial(&self, run_id: &str, key: Option<&str>, tool: &str) {
        let Some(key) = key.filter(|key| !is_principal_conversation(key)) else {
            return;
        };
        self.add_denial(run_id, key, tool).await;
    }

    /// Plan request `approval_id`'s answer in run `run_id`, counted in
    /// `key`, the conversation the run started in as its sealed state
    /// names it, or as it joined it while live here
    /// ([`plan_key`](Self::plan_key)): `count`, a denial of the plan's
    /// first site that asks or the reset of an approval, made only when
    /// this call sets the request's `counted` mark, in the one transaction
    /// that sets it (APP-008; the rule of the delta read of #444,
    /// 8032492977; F2 of the review of #444). Never in a principal's
    /// conversation: the mark is still set there, so the answer counts
    /// nowhere else. `true` when this call set the mark; the store's error
    /// when it could not say, and nothing was marked or counted.
    pub(crate) async fn count_plan_answer(
        &self,
        run_id: &str,
        approval_id: &str,
        key: Option<&str>,
        count: &callgate_journal::PlanCount,
    ) -> Result<bool, callgate_journal::StoreError> {
        let key = key.filter(|key| !is_principal_conversation(key));
        let marked = self
            .conversations
            .count_plan_answer(
                approval_id,
                key,
                count,
                self.conversation_now(),
                self.conversation_ttl_ms,
            )
            .await?;
        if marked {
            tracing::debug!(run_id = %run_id, approval_id, "a plan's answer was counted here");
        }
        Ok(marked)
    }

    /// The conversation a live run's plan answer counts in
    /// ([`count_plan_answer`](Self::count_plan_answer)): the run's own
    /// ([`denial_key`](Self::denial_key)), as for its calls' denials.
    pub(crate) fn plan_key(&self, run_id: &str) -> Option<String> {
        self.denial_key(run_id)
    }

    /// A person approved a call's request of run `run_id` (APP-008;
    /// ruling 2 on #219): the run's own conversation
    /// ([`denial_key`](Self::denial_key)) counts its denials from none
    /// again, and no other. A plan's approval resets by its request's
    /// `counted` mark instead ([`count_plan_answer`](Self::count_plan_answer);
    /// the delta read of #444).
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
                self.claim_of(run_id),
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
    ///
    /// A run this process resumed whose entry is gone (ruling 2 on B1 of
    /// the architect's review of #396 at `34b9457c`) has no conversation to
    /// taint and no floor to carry: its answer is withheld
    /// (`taint_unavailable`), now and for every later delivery.
    ///
    /// It concludes under `claim`, its caller's, and only while that is the
    /// claim that holds the run here (C of the architect's review of #396
    /// at `d3c445c1`): it then takes what this process keeps for the run
    /// (its entry, mark, taint and plan) and the claim with them, at once.
    /// A stale claim's conclude takes nothing: `Err` with its answer
    /// withheld ([`stale_claim`]), and its caller journals no end.
    async fn conclude(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        answer: &CallToolResult,
    ) -> Result<Ended, Box<Ended>> {
        let taken = {
            let mut claims = lock(&self.claims);
            if claim.is_none() || claims.get(run_id).copied() != claim.map(|claim| claim.0) {
                None
            } else {
                claims.remove(run_id);
                let conversation = lock(&self.run_conversations).remove(run_id);
                let resumed = lock(&self.resumed).remove(run_id);
                let run_taint = self.run_taint(run_id);
                lock(&self.taints).remove(run_id);
                if let Some(plan) = lock(&self.plans).remove(run_id) {
                    lock(&self.plan_hashes).remove(&plan);
                }
                Some((conversation, resumed, run_taint))
            }
        };
        let Some((conversation, resumed, run_taint)) = taken else {
            tracing::warn!(
                run_id = %run_id,
                "a newer claim runs this run here; this claimer's end is refused",
            );
            let withheld = error_result(&stale_claim(run_id));
            return Err(Box::new(Ended {
                answer: withheld.clone(),
                kept: Kept::own(withheld, Vec::new()),
            }));
        };
        let Some(conversation) = conversation.or_else(|| (!resumed).then(Default::default)) else {
            tracing::error!(
                run_id = %run_id,
                "a resumed run's conversations are not known here; its answer is withheld",
            );
            let withheld = error_result(&taint_unavailable_answer());
            return Ok(Ended {
                answer: withheld.clone(),
                kept: Kept::own(withheld, run_taint),
            });
        };
        let taint = union(&run_taint, &conversation.floor);
        let delivered = self
            .deliver(
                run_id,
                &conversation.keys,
                conversation.returned,
                answer,
                &taint,
                &conversation.start_rows,
            )
            .await;
        Ok(Ended {
            answer: delivered,
            kept: Kept::own(answer.clone(), taint),
        })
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
        self.deliver(run_id, &keys, returned, &kept.answer, &kept.taint, &[])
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
            self.join_taint(key, &taint).await.map_err(|error| {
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
        self.journal
            .flush_run(run_id)
            .await
            .map_err(|error| logged(&error))?;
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
    /// (`returned`). A direct run's `start_rows` spare it the read of each
    /// conversation they show already holds `taint`
    /// ([`joined_already`](Self::joined_already)).
    async fn deliver(
        &self,
        run_id: &str,
        keys: &[String],
        returned: Option<String>,
        answer: &CallToolResult,
        taint: &[String],
        start_rows: &[ReadRow],
    ) -> CallToolResult {
        let mut answer = answer.clone();
        if !taint.is_empty() {
            let now = self.conversation_now();
            for key in keys {
                if self.joined_already(key, start_rows, taint, now) {
                    continue;
                }
                if let Err(error) = self.join_taint(key, taint).await {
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

    /// Whether conversation `key` holds every label of `taint`, with no
    /// touch owed, as a direct run's start read showed it, so its delivery
    /// need not read it again (#373; the ruling on criterion 8 of #376, as
    /// corrected). All four hold:
    ///
    /// 1. **The run's own start read** found the key's row, with activity
    ///    `a0` and labels `L0` (`start_rows`). A key joined later
    ///    (`join_retry`), a resumed run, and a key whose start read found
    ///    no row are read.
    /// 2. **That row cannot have died:** the clock has not stepped back
    ///    since, and `a0` is alive now by the store's own rule
    ///    ([`alive_after`](callgate_journal::alive_after)). The expiry
    ///    sweep is the only deleter of a row and uses the same rule, so the
    ///    row read is the row there now, and a live row's labels only grow.
    /// 3. **Every label of `taint` is in `L0`,** that key's own labels.
    /// 4. **No touch is owed:** the later of `a0` and the activity this
    ///    process noted for the key is within the touch margin of `now`.
    ///    The noted activity is never ahead of the store's.
    ///
    /// It rests on every `serve` on one store having the same
    /// `conversation_ttl` (gate.md).
    fn joined_already(
        &self,
        key: &str,
        start_rows: &[ReadRow],
        taint: &[String],
        now: i64,
    ) -> bool {
        let Some(row) = start_rows.iter().find(|row| row.key == key) else {
            return false;
        };
        let ttl = self.conversation_ttl_ms;
        if now < row.read_ms || row.active_ms <= callgate_journal::alive_after(now, ttl) {
            return false;
        }
        if !taint.iter().all(|label| row.taint.contains(label)) {
            return false;
        }
        let noted = lock(&self.stored_activity)
            .get(key)
            .copied()
            .unwrap_or(row.active_ms);
        now.saturating_sub(row.active_ms.max(noted)) <= callgate_journal::touch_margin_ms(ttl)
    }

    /// `taint` joins conversation `key` now (#373): its row is read, and
    /// written only when it is missing (expired, or removed while the run
    /// ran), lacks one of the labels, or its stored activity is past the
    /// touch margin, so the conversation lives `conversation_ttl` after the
    /// answer that carries the taint. A run whose taint is all there, in a
    /// conversation active within the margin, writes nothing.
    async fn join_taint(
        &self,
        key: &str,
        taint: &[String],
    ) -> Result<(), callgate_journal::StoreError> {
        let now = self.conversation_now();
        let ttl = self.conversation_ttl_ms;
        let margin = callgate_journal::touch_margin_ms(ttl);
        if let Some(read) = self.conversations.conversation(key, now, ttl).await? {
            self.note_activity(key, read.active_ms);
            let fresh = now.saturating_sub(read.active_ms) <= margin;
            if fresh && taint.iter().all(|label| read.taint.contains(label)) {
                return Ok(());
            }
        }
        self.conversations
            .add_conversation_taint(key, taint, now, ttl)
            .await?;
        self.note_activity(key, now);
        Ok(())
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

    /// Calls decided under `in_force`; without, under an empty policy, and
    /// every tool has the pessimistic default labels.
    pub(crate) fn in_force(self, in_force: InForce) -> Self {
        self.put_in_force(in_force);
        self
    }

    /// The policy in force now: the value a call, or a plan's analysis,
    /// takes once and reads all of (GAT-009; A1 of the ruling on #697).
    pub(crate) fn policy(&self) -> Arc<InForce> {
        // Taken in a statement of its own, so its guard is gone before the
        // block locks it again.
        #[cfg(test)]
        let swap = lock(&self.swap_on_read).take();
        #[cfg(test)]
        if let Some(next) = swap {
            let mut held = self.policy.write().unwrap_or_else(PoisonError::into_inner);
            let read = std::mem::replace(&mut *held, next);
            *lock(&self.swap_on_read) = Some(Arc::clone(&read));
            return read;
        }
        Arc::clone(&self.policy.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Puts `in_force` in force for every call decided from now on. A call
    /// that took the value before keeps it to its end.
    pub(crate) fn put_in_force(&self, in_force: InForce) {
        *self.policy.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(in_force);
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
    /// With them `parameters`, the renaming the stubs were written with
    /// (#399), when any parameter was renamed; a run whose stubs rename none
    /// records what it recorded before.
    pub(crate) async fn record_stubs(
        &self,
        run_id: &str,
        stubs: &str,
        names: &[(String, String)],
        parameters: &BTreeMap<String, Vec<(String, String)>>,
    ) {
        if !self.recording {
            return;
        }
        let mut row = json!({"stubs": stubs, "names": names});
        if !parameters.is_empty() {
            row["parameters"] = json!(parameters);
        }
        self.journal.record_stubs(run_id, &row).await;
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
    /// ends there (F4 of the design review of #291). Never over a result the
    /// store holds for `seq`, nor when the store cannot say (#435, criterion
    /// 14): the store keeps one, and refuses the whole group a second is
    /// in, the run's end with it.
    pub(crate) async fn record_refused_end(&self, run_id: &str, seq: u64, error: &ModelError) {
        if !self.recording {
            return;
        }
        match self.journal.recorded_outcome(run_id, seq).await {
            Ok(None) => {}
            Ok(Some(_)) => {
                tracing::warn!(
                    run_id,
                    seq,
                    "a refused call has a recorded result already; it keeps it"
                );
                return;
            }
            Err(error) => {
                tracing::warn!(run_id, seq, error = %error, "a refused call's recorded result cannot be read; none is added");
                return;
            }
        }
        self.journal
            .record_outcome(run_id, seq, crate::recorded::ending_value(error))
            .await;
    }

    /// Tool listings kept until they expire by `clock`, each at most `cap`
    /// (`[limits] listing_ttl_max`; CON-005), and those of the servers
    /// `shortest` names at least that long (`listing_ttl_min`, #490).
    pub(crate) fn listing_cache(
        mut self,
        clock: Arc<dyn crate::clock::Clock>,
        cap: Duration,
        shortest: std::collections::BTreeMap<String, Duration>,
    ) -> Self {
        // Shared only with the listing of a check, and no call was made yet.
        let listings = Arc::into_inner(self.listings).expect("listings nothing shares yet");
        self.listings = Arc::new(listings.expiring(clock, cap).keeping_at_least(shortest));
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

    /// The servers whose tool named `bare` can be called on this surface,
    /// each with how ([`Ways`]), in config order, at most
    /// [`MAX_HINTED_SERVERS`]: what a call by a bare tool name meant (the
    /// comments on #228). Only a callable match counts (ruling 2 of
    /// 2026-11-09 on #228; B2 of the architect's review of #251): not a
    /// server `[servers]` excludes (CON-006), not a quarantined tool or one
    /// a listing limit left out (CON-004), and not one its calling mode
    /// (EXP-004) leaves no way to call here (a code-only tool where scripts
    /// are not offered). A name the model's text cannot be quoted for has
    /// none. Each server's kept listing is read, and nothing is sent to any
    /// server for a hint: one with no listing kept is not hinted (B1 of the
    /// architect's review of #251, A-3 of the delta read of it).
    pub(crate) async fn offering(&self, bare: &str) -> Vec<(String, Ways)> {
        if bare.is_empty() || !quotable(bare) {
            return Vec::new();
        }
        let mut offering = Vec::new();
        for server in self.servers() {
            if offering.len() == MAX_HINTED_SERVERS {
                break;
            }
            if self.excluded(server).is_some() {
                continue;
            }
            if !matches!(
                self.listings.lookup_kept(server, bare).await,
                Lookup::Offered(..)
            ) {
                continue;
            }
            let ways = match self.mode(&format!("{server}.{bare}")) {
                CallingMode::Both => Ways {
                    direct: true,
                    script: self.scripts,
                },
                CallingMode::CodeOnly => Ways {
                    direct: false,
                    script: self.scripts,
                },
                CallingMode::DirectOnly => Ways {
                    direct: true,
                    script: false,
                },
            };
            if ways.direct || ways.script {
                offering.push((server.clone(), ways));
            }
        }
        offering
    }

    /// Of the functions a run's stubs name (`tools.names`: each
    /// `module.function` with its `server.tool`), those a script can call,
    /// in order: offered, and not direct only (EXP-004). What the type
    /// check's bare-name hint may suggest (EXE-005), as the comments on #228
    /// rule for hints. Each tool is looked up in the listing the run's
    /// stubs were written from, as the script's calls are (Q2 on #275), so
    /// a server with `ttlMs: 0` is not listed again for each of its tools.
    pub(crate) async fn callable_from_code(
        &self,
        tools: &crate::listing::ScriptTools,
    ) -> Vec<String> {
        let mut callable = Vec::new();
        for (function, tool) in &tools.names {
            let Some((server, name)) = tool.split_once('.') else {
                continue;
            };
            if self.excluded(server).is_some()
                || self.mode(tool) == CallingMode::DirectOnly
                || !matches!(
                    self.lookup_in(&tools.listing, server, name).await,
                    Ok(Lookup::Offered(..))
                )
            {
                continue;
            }
            callable.push(function.clone());
        }
        callable
    }

    /// The hash of the `callgate.lock` in force, for stub headers (CON-004).
    pub(crate) fn lock_hash(&self) -> Option<String> {
        self.listings.pins().hash()
    }

    /// [`lookup`](Self::lookup), and for a tool offered, its shown form and
    /// its function's name, from the same listing
    /// ([`Listings::lookup_shown`]; #404).
    pub(crate) async fn lookup_shown(
        &self,
        server: &str,
        tool: &str,
    ) -> Result<(Lookup, Option<(Tool, String)>), DispatchError> {
        self.listings.lookup_shown(server, tool).await
    }

    /// The catalog of every server's tools, redacted ([`Listings::catalog`]).
    pub(crate) async fn catalog(&self) -> Arc<Catalog> {
        self.listings.catalog().await
    }

    /// Loads the catalog once `serve`'s start is done ([`Listings::load`];
    /// CON-001).
    pub(crate) async fn load(&self) {
        self.listings.load().await;
    }

    /// What a script may call, with the renaming its stubs were written
    /// with ([`Listings::script_tools_named`]; #399).
    pub(crate) async fn script_tools_named(&self) -> crate::listing::ScriptTools {
        self.listings.script_tools_named().await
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
        // What this process keeps for the run is its start's claim's (C of
        // the architect's review of #396 at `d3c445c1`).
        let claim = self.take_claim(&run_id);
        let mut run = RunRecord::without_script(&run_id)
            .mode(mode)
            .user(LOCAL_USER);
        if let Some(wall) = wall {
            run = run.wall_ms(u64::try_from(wall.as_millis()).unwrap_or(u64::MAX));
        }
        if let Some(client) = from.client() {
            run = run.client(client_name(client, from.client_was_cut(), &self.secrets));
        }
        run = run.conversation(self.join_conversation(&run_id, claim, from, true).await);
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
        let claim = self.take_claim(&run_id);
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
        run = run.conversation(self.join_conversation(&run_id, claim, from, false).await);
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
        let claim = self.claim_of(&run_id);
        let answer = self
            .finish(&run_id, claim, RunEnd::Rejected, &error_result(error))
            .await;
        // Stored before the model hears of it, as a decision is (GAT-001):
        // a refused call is in the journal by the time its answer is read.
        if let Err(error) = self.journal.flush_run(&run_id).await {
            tracing::warn!(run_id = %run_id, error = %error, "a rejected call could not be stored");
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
                    // No value is quoted at a pointer the worker cut (F12 of
                    // the review of #372).
                    &sentence(&if value.is_empty() {
                        message
                    } else {
                        format!("{message} (the value: {value})")
                    }),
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
            // #347: the check, not the schema, failed: this call is not made.
            ArgumentsError::CheckFailed { reason } => ModelError::with_outside_reason(
                ErrorCode::ToolSchemaInvalid,
                format!(
                    "`{name}` was not called: its arguments could not be checked against its \
                     input schema."
                ),
                &format!(
                    "callgate checks every call against its tool's schema and never skips the \
                     check: {}.",
                    reason.trim_end_matches('.')
                ),
                format!(
                    "Do not retry with the same arguments; use another tool, or tell the user \
                     that the server `{server}`'s schema for it is too costly to check."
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

    /// Run `run_id`'s taint so far, sorted (GAT-004).
    pub(crate) fn run_taint(&self, run_id: &str) -> Vec<String> {
        let mut labels: Vec<String> = lock(&self.taints)
            .get(run_id)
            .map(|taint| taint.iter().map(|t| t.label.clone()).collect())
            .unwrap_or_default();
        labels.sort();
        labels
    }

    /// Those of `rules` whose verdict is `ask` in `in_force`, the value the
    /// rules were matched under (GAT-009): the rules a grant answers
    /// (APP-004, ruling 4 on #216).
    pub(crate) fn asking_of(in_force: &InForce, rules: &[String]) -> Vec<String> {
        rules
            .iter()
            .filter(|rule| {
                in_force.policy().verdict_of(rule) == Some(callgate_policy::Verdict::Ask)
            })
            .cloned()
            .collect()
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
    ///
    /// Only under `claim` while it is the claim that holds the run here (C
    /// of the architect's review of #396 at `d3c445c1`): a stale claimer's
    /// taint goes nowhere, since what is kept for the run is a newer
    /// claim's.
    pub(crate) fn taint(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        added: impl IntoIterator<Item = Taint>,
    ) {
        let claims = lock(&self.claims);
        if claim.is_none() || claims.get(run_id).copied() != claim.map(|claim| claim.0) {
            return;
        }
        let mut taints = lock(&self.taints);
        for taint in added {
            let run = taints.entry(run_id.to_owned()).or_default();
            if !run.iter().any(|had| had.label == taint.label) {
                run.push(taint);
            }
        }
    }

    /// Run `run_id`'s calls are approved by the plan of request
    /// `approval_id`, which a person approved before the script ran
    /// (APP-001): an `ask` is answered from its bound sites first.
    /// Only under `claim` while it is the claim that holds the run here, as
    /// for [`taint`](Self::taint).
    pub(crate) fn planned(&self, run_id: &str, claim: Option<ClaimToken>, approval_id: &str) {
        let claims = lock(&self.claims);
        if claim.is_none() || claims.get(run_id).copied() != claim.map(|claim| claim.0) {
            return;
        }
        lock(&self.plans).insert(run_id.to_owned(), approval_id.to_owned());
    }

    /// The approved plan of run `run_id`, when it has one (APP-001).
    pub(crate) fn plan_of(&self, run_id: &str) -> Option<String> {
        lock(&self.plans).get(run_id).cloned()
    }

    /// The hash of the policy plan `approval_id` was analysed under, as its
    /// sites' sealed details name it (GAT-009): read from the store once
    /// per plan, then kept while a run has the plan.
    async fn plan_hash(&self, approver: &Approver, approval_id: &str) -> Option<String> {
        if let Some(hash) = lock(&self.plan_hashes).get(approval_id) {
            return Some(hash.clone());
        }
        let hash = approver.engine().asked_with(approval_id).await?.policy_hash;
        lock(&self.plan_hashes).insert(approval_id.to_owned(), hash.clone());
        Some(hash)
    }

    /// The run's state a call of run `run_id`, its `seq`th, is decided with
    /// now, under the policy with hash `policy_hash`, and the conversation's
    /// taint in it: the run's floor, which a run stored at the call keeps
    /// (GAT-005, J2).
    ///
    /// `_paths` is the read of the call's arguments for protected paths,
    /// taken so that no state is read before it has ended (#823).
    #[allow(clippy::too_many_arguments)]
    async fn decision_state(
        &self,
        _paths: &PathsRead,
        run_id: &str,
        seq: u64,
        caller: Caller,
        claim: Option<ClaimToken>,
        namespaced: &str,
        tool_hash: &str,
        policy_hash: &str,
    ) -> (RunState, Vec<String>) {
        let state = RunState::new(run_id)
            .calls(seq.saturating_sub(1))
            .taint(self.run_taint(run_id));
        // GAT-005: the conversation's taint. A script's call reads it now,
        // so it decides with what other runs of the conversation added
        // since the script began; a direct run's one call is decided with
        // the read at its start (#373). One the store cannot return fails
        // the call closed.
        let (state, floor) = match self.decision_taint(run_id, caller, claim).await {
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
        // APP-004: the grants live for this call, which may turn its ask
        // into an allow: those given under this policy alone.
        let grants = self
            .live_grants(run_id, namespaced, tool_hash, policy_hash)
            .await;
        (state.grants(grants), floor)
    }

    /// The labels of a plan's call site to `server`'s `tool` with keyword
    /// `arguments`, whose `dynamic` ones are known only when it runs, and
    /// every one of them when `opaque` (a position or a `**mapping`;
    /// APP-001): as a script's call to it would have them, where a `when`
    /// on an unknown argument counts as holding, and those labels on their
    /// own (`callgate_policy::labels::Resolved::preview_uses`), with the
    /// labels of `in_force`, the value the plan is analysed under (GAT-009).
    pub(crate) fn preview_labels(
        in_force: &InForce,
        server: &str,
        tool: &Tool,
        arguments: &Value,
        dynamic: &[String],
        opaque: bool,
    ) -> (Vec<LabelUse>, Vec<String>) {
        crate::tool_labels::resolve_in(in_force, server, tool).preview_uses(
            arguments,
            Caller::Code,
            dynamic,
            opaque,
        )
    }

    /// The known arguments of each of `sites`, a plan's, read for the paths
    /// `in_force` protects: what [`preview`](Self::preview) takes, in order,
    /// and ended before the taint they are previewed with is read (#823).
    pub(crate) async fn read_sites(
        &self,
        in_force: &InForce,
        sites: &[(&Call, &Unknowns)],
        run_id: &str,
    ) -> Vec<SitePathsRead> {
        let asker = self.asker_of(run_id);
        self.gate.read_sites(in_force, sites, &asker).await
    }

    /// The gate's preview of `call` in `run` under `in_force`, with
    /// `unknowns` not known before the script runs (APP-001): its protected
    /// paths, read in `paths`, then its policy, as `check` decides. Nothing
    /// is recorded or allowed.
    pub(crate) fn preview(
        &self,
        in_force: &InForce,
        call: &Call,
        paths: &SitePathsRead,
        run: &RunState,
        unknowns: &Unknowns,
    ) -> Previewed {
        self.gate.preview_call(in_force, call, paths, run, unknowns)
    }

    /// Whom a check for protected paths of run `run_id` is bounded by
    /// (#815): the session the run was started or resumed in; without one,
    /// the conversation its request named; and one for all requests with
    /// neither. An id minted for a request is not a name.
    fn asker_of(&self, run_id: &str) -> String {
        lock(&self.run_conversations)
            .get(run_id)
            .map(|conversation| conversation.asker.clone())
            .unwrap_or_default()
    }

    /// The first step of a direct call's decision, taken right before its
    /// run starts when it takes no wait: `arguments` read for the paths
    /// protected now. So the read of its conversation at the run's start
    /// (#373) comes after it, and stays the one its decision uses (#823).
    /// A check that stops at its first count ([`NotEnded`]) is made again
    /// off this thread once the call has its record, so a call cut off
    /// meanwhile is in the journal.
    pub(crate) fn read_paths_here(&self, arguments: &Arc<Value>) -> Result<PathsRead, NotEnded> {
        self.gate.read_paths_here(&self.policy(), arguments)
    }

    /// Run `run_id`'s conversation is read again for its direct call's
    /// decision: the read at its start came before the call's arguments
    /// were read for protected paths (#823). The denials the start read
    /// found go with it: the next read replaces them, and one that fails
    /// refuses the call.
    fn drop_start_read(&self, run_id: &str) {
        if let Some(conversation) = lock(&self.run_conversations).get_mut(run_id) {
            conversation.joined_read = false;
        }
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
        arguments: impl Into<Arc<Value>> + Send,
        shape: impl FnOnce(CallToolResult) -> Shaped + Send,
    ) -> CallEnd {
        match crate::stack::boxed(|| self.begin(call, arguments)).await {
            Started::Ended(end) => end,
            Started::Begun(begun) => {
                crate::stack::boxed(|| self.complete_shaped(*begun, None, shape)).await
            }
        }
    }

    /// The first half of [`call`](Self::call): the call's checks, its call
    /// record and the gate's first decision, nothing sent. A batch decides
    /// every call this way before it finishes any (EXE-006, ruling 1 on
    /// #229). A call refused before the gate ends here.
    pub(crate) async fn begin<'a>(
        &self,
        call: Dispatch<'a>,
        arguments: impl Into<Arc<Value>> + Send,
    ) -> Started<'a> {
        let arguments: Arc<Value> = arguments.into();
        // One value for the whole call: its labels, its grants, the gate's
        // decision and the request an ask makes are all of the policy in
        // force when the call begins (GAT-009).
        let in_force = self.policy();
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
            paths,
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
            drop(paths);
            let call = RejectedCall::new(
                run_id,
                seq,
                &namespaced,
                Arc::unwrap_or_clone(arguments),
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
        // A stored one-call run's call once `serve`'s stop has begun (item
        // 2 of the architect's read of #396 at `e838de3c`): nothing is
        // journaled for it and nothing is sent, and its runner gives the
        // run back. Checked before the listing below, which would reach the
        // stopped dispatcher (item 1 of the read at `0507dcb3`). The fast
        // path of the rule: a refusal with `stopping` later is read as not
        // sent too.
        if self.stop_began(suspend.as_ref()) {
            return Started::Ended(CallEnd::Failed(stopping_servers(name, server)));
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
                // The stop began after the check above: a runner holding a
                // stored one-call run's row journals nothing and gives the
                // run back, as for any refusal with `stopping` before its
                // send (item 1 of the architect's read of #396 at
                // `0507dcb3`).
                Err(error) if is_stopping(&error) && holds_stored_call(suspend.as_ref()) => {
                    return Started::Ended(CallEnd::Failed(error));
                }
                Err(error) => {
                    drop(paths);
                    let call = RejectedCall::new(
                        run_id,
                        seq,
                        &namespaced,
                        Arc::unwrap_or_clone(arguments),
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
        if let Err(refusal) = self
            .schemas
            .check_redacted_for(
                server,
                &tool.input_schema,
                &arguments,
                Some(self.secrets.as_ref()),
            )
            .await
        {
            let error = self.schema_error(name, server, refusal);
            drop(paths);
            let call = RejectedCall::new(
                run_id,
                seq,
                &namespaced,
                Arc::unwrap_or_clone(arguments),
                error.code().as_str(),
            )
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
        // A stored one-call run's claimer decides its call only within its
        // claim's time to send (rule 2 of B of the architect's review of
        // #396): past it, nothing is journaled for the call, and nothing
        // is sent. Checked before its claim here: a newer claim of this
        // process takes the run only once this one's lease passed, so a
        // stale one-call claimer's time to send is gone too, and it answers
        // `run_resuming`, as (iv) of C of the review at `d3c445c1` has it.
        if let Some(suspend) = &suspend
            && let Err(lease_until_ms) = suspend.send_window()
        {
            return Started::Ended(CallEnd::Unheld { lease_until_ms });
        }
        // Again past the listing and the schema, before anything is
        // journaled for the call: a stop begun meanwhile journals nothing
        // either.
        if self.stop_began(suspend.as_ref()) {
            return Started::Ended(CallEnd::Failed(stopping_servers(name, server)));
        }
        // The claim the call's runner holds on what this process keeps for
        // the run (C of the architect's review of #396 at `d3c445c1`). A
        // run with no way to be stored is never claimed again, so its
        // start's claim is the only one. A stale claim's call is refused
        // before anything is journaled for it: nothing decided, nothing
        // sent (rule 4).
        let claim = match &suspend {
            Some(suspend) => suspend.stored.claim(),
            None => self.claim_of(run_id),
        };
        if !self.holds(run_id, claim) {
            tracing::warn!(
                run_id = %run_id,
                tool = %namespaced,
                "a newer claim runs this run here; this claimer's call is not decided",
            );
            let error = stale_claim(run_id);
            span.end(SpanEnd {
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Denied(error));
        }
        let argument_bytes = serde_json::to_vec(&arguments).map_or(0, |bytes| bytes.len());
        // The call record goes first: it admits the gate's decision. A
        // resumed run's call that asked has its record from before the run
        // was suspended, checked to be this call (A1 of the review of #280):
        // it admits this decision too, and no second record is written (A6).
        let record =
            CallRecord::new(run_id, seq, &namespaced, Value::clone(&arguments)).caller(caller);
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
        let labels =
            crate::tool_labels::resolve_in(&in_force, server, tool).uses(&arguments, caller);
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
        // A request refused before the call (denied, expired) is journaled
        // by `refused_before`, once, through `journal_answer_once`.
        let hold = suspend.as_ref().map(|suspend| suspend.stored);
        let mut refused_before = false;
        if let (Some(approval_id), Some(approver)) = (resume, &self.approver) {
            match approver.refused_before(run_id, approval_id, hold).await {
                Before::Open => {}
                Before::Refused(refused) => {
                    call = call.refused_before(refused);
                    refused_before = true;
                }
                // Another claimer closed the request, and ends the run (B of
                // the architect's delta read of #466 at `30ecad76`): the
                // call is not decided, whatever the policy says now, and
                // the run stops here as one whose claim was lost.
                Before::Closed => {
                    log_call(run_id, &namespaced, "ask", &[], begun, "closed");
                    span.end(SpanEnd::default());
                    return Started::Ended(CallEnd::Suspended {
                        approval_id: approval_id.to_owned(),
                        expires_at_ms: 0,
                    });
                }
            }
        }
        // A grant covers the tool only as it is pinned now (F4 of the review
        // of #289).
        let tool_hash = callgate_catalog::lock::pin(&callgate_catalog::lock::definition(tool));
        let policy_hash = in_force.hash().to_string();
        // #823: the call's protected-path check, then the state, then the
        // decision. A check off this thread takes a while, and what the
        // decision uses can change meanwhile. A direct call's that ended at
        // its first count was made before its run started. Any other's, or one made for other
        // paths than are protected now, is made here, after the call's
        // record, and the read at the run's start is not used.
        let paths = match paths {
            Some(Ok(paths)) if paths.is_of(&in_force, call.shared_args()) => paths,
            tried => {
                let (args, asker) = (call.shared_args(), self.asker_of(run_id));
                let paths = if let Some(Err(NotEnded)) = tried {
                    // Its first count was spent at the call's start.
                    self.gate
                        .read_paths_in_a_slot(&in_force, args, &asker)
                        .await
                } else {
                    self.gate.read_paths(&in_force, args, &asker).await
                };
                if caller != Caller::Code {
                    self.drop_start_read(run_id);
                }
                paths
            }
        };
        // GAT-009: a call decided under another policy than the one a
        // person was shown its question under names that one too: its
        // run's approved plan's, or, for a resumed call, its request's,
        // which it answers. That request's rules are what its answer
        // counts for (8208437923).
        let mut resumed = None;
        // Whether the run's approved plan, if it has one, may answer: not
        // when its hash cannot be read (ruling 8234564903). Then no site
        // answers this call and nothing is kept; the next call reads again.
        let mut plan_known = true;
        if let Some(approver) = &self.approver {
            if let Some(plan) = self.plan_of(run_id)
                && resume.is_none()
            {
                match self.plan_hash(approver, &plan).await {
                    Some(plan_hash) if plan_hash != policy_hash => {
                        call = call.asked_under(plan_hash);
                    }
                    Some(_) => {}
                    None => plan_known = false,
                }
            }
            if let Some(approval_id) = resume {
                let shown = approver.engine().asked_with(approval_id).await;
                if let Some(shown) = &shown
                    && shown.policy_hash != policy_hash
                {
                    call = call.asked_under(shown.policy_hash.clone());
                }
                // A request that cannot be read was shown nothing, no hash
                // and no rule (finding 6 of the read 8233240177): its answer
                // counts for no rule.
                resumed = Some(shown.map_or(Shown::Nothing, Shown::Read));
            }
        }
        let (state, floor) = self
            .decision_state(
                &paths,
                run_id,
                seq,
                caller,
                claim,
                &namespaced,
                &tool_hash,
                &policy_hash,
            )
            .await;
        // APP-001: a site of the run's approved plan that binds this call
        // answers its ask, and is spent; a resumed call asked already, so
        // no plan covers it. Decided before the check, so the ask's one
        // record says why the plan did not answer (the ruling of 13 Dec on
        // #288), and here, so a batch never asks a person about a call its
        // plan answers. A site answers only the question it was shown:
        // each rule that asks now must be among its rules (ruling 7).
        let mut planned = None;
        if let (Some(approver), None, Some(plan)) = (&self.approver, resume, self.plan_of(run_id))
            && plan_known
            && let Some(asking) = self.gate.asking(&in_force, &call, &paths, &state)
        {
            let engine = approver.engine();
            let called = Called {
                run_id,
                tool: &namespaced,
                arguments: call.args(),
                // A plan's site is never given back (answer (i) on item 2
                // of #396): its spend names no decision.
                decision: None,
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
        // APP-004, #446: a resumed call the gate will not ask about again
        // was waiting on a request a person approved. The gate does not ask
        // when a rule now allows the call or a live grant covers it, and
        // when it refuses the call: the policy now denies it, its
        // conversation's taint cannot be read, or it names a protected
        // path. gate.md: every request a person answered gets its
        // `approval` record once, whether or not its call is sent; so the
        // answer is journaled here, before the call's decision, and
        // nothing is spent. It goes through `journal_answer_once`, the one
        // way a stored run's request gets its record (the ruling on #503):
        // the claim's set of requests, one entry for each, keeps any other
        // path of this claim from journaling this request again, and the
        // run's chain keeps it from journaling one an earlier claimer got
        // stored. Another request's record of the batch stands in for none.
        if let (Some(approval_id), Some(hold)) = (resume, hold)
            && self.approver.is_some()
            && !refused_before
            && self.gate.asking(&in_force, &call, &paths, &state).is_none()
        {
            self.journal_answer_once(run_id, approval_id, Some(hold), None)
                .await;
        }
        let outcome = self.gate.check(&in_force, &call, &paths, &state).await;
        // Nobody can be asked about arguments whose request the store could
        // not keep (#588): the call is refused for them, before a request is
        // made, and a batch's other calls go on. A resumed call asked
        // already.
        if let (Outcome::NeedsApproval(ticket), None, None, Some(_)) =
            (&outcome, &planned, resume, &self.approver)
            && let Err(refused) = crate::approvals::askable(&namespaced, call.args())
        {
            let error = refused.error(&format!("`{name}` was not called"));
            // It was answered, so it has a result as any call that failed
            // (the ruling 8131433496): `abandoned` is for one whose run
            // ended before its answer.
            self.journal
                .result(
                    ResultRecord::new(run_id, seq, CallStatus::Failed, error.structured())
                        .error_code(error.code().as_str()),
                )
                .await;
            let rules = ticket.decision().rules.clone();
            log_call(
                run_id,
                &namespaced,
                "ask",
                &rules,
                begun,
                error.code().as_str(),
            );
            span.end(SpanEnd {
                verdict: Some("ask"),
                rules,
                error_code: Some(error.code().as_str()),
                ..SpanEnd::default()
            });
            return Started::Ended(CallEnd::Rejected(error));
        }
        // An ask names the call that first added each label of the taint
        // the gate decided with (ruling 5 on #215).
        // An ask names the rules that ask, which a grant answers (APP-004,
        // ruling 4 on #216).
        let (why, asking, scopes) = match &outcome {
            Outcome::NeedsApproval(ticket) => (
                self.run_why(run_id),
                Self::asking_of(&in_force, &ticket.decision().rules),
                self.grant_scopes(run_id),
            ),
            _ => (Vec::new(), Vec::new(), Vec::new()),
        };
        Started::Begun(Box::new(Begun {
            run_id,
            seq,
            name,
            server,
            tool: tool.clone(),
            caller,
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
            output_schema: tool.output_schema.clone(),
            why,
            asking,
            scopes,
            tool_hash,
            policy_hash,
            resumed,
            suspend,
            claim,
            floor,
            resume,
            planned,
            paths,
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
        match crate::stack::boxed(|| self.resolve(begun, answered)).await {
            Resolved::Ended(end) => end,
            Resolved::Ready(ready) => {
                crate::stack::boxed(|| self.send_shaped(*ready, shape, None)).await
            }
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
            server,
            tool,
            caller,
            namespaced,
            mut call,
            mut span,
            begun,
            argument_bytes,
            progress,
            pause,
            client,
            mut sources,
            sampled,
            output_schema,
            why,
            asking,
            scopes,
            tool_hash,
            policy_hash,
            resumed,
            suspend,
            claim,
            floor,
            resume,
            planned,
            mut paths,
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
                //
                // A resume decides only within its claim's time to send
                // (rule 2 of B of the architect's review of #396), and
                // checks it before it asks, since its ask spends the
                // request's approval (N2 of the review of `7f02e192`):
                // past it, nothing is spent here, and the next claimer
                // sends. A live run claims its row in its ask, so it
                // starts with its whole time.
                //
                // The test stage `call_asking`: a resume's call, decided
                // (`ask`), right before that check (N2 of the review of
                // `34b9457c`).
                if resume.is_some() {
                    crate::approvals::terminal::hold_if_asked("call_asking").await;
                }
                if resume.is_some()
                    && let Some(suspend) = &suspend
                    && let Err(lease_until_ms) = suspend.send_window()
                {
                    span.end(SpanEnd {
                        verdict: Some("ask"),
                        rules: ticket.decision().rules.clone(),
                        ..SpanEnd::default()
                    });
                    return ended(CallEnd::Unheld { lease_until_ms });
                }
                // And once the stop has begun, before the answer is spent
                // (item 2 of the architect's read of #396): the `ask` is
                // journaled, no `allow`, and nothing is sent.
                if self.stop_began(suspend.as_ref()) {
                    span.end(SpanEnd {
                        verdict: Some("ask"),
                        rules: ticket.decision().rules.clone(),
                        ..SpanEnd::default()
                    });
                    let server = suspend
                        .as_ref()
                        .and_then(|suspend| suspend.snapshot.call.as_ref())
                        .map_or("?", |call| call.server.as_str());
                    return ended(CallEnd::Failed(stopping_servers(name, server)));
                }
                // GAT-009: a person is shown the question the gate decided,
                // under the policy it decided with, whatever a reload puts in
                // force meanwhile. The test stage `ask_requesting`: a live
                // call decided `ask`, before its request is made.
                if planned.is_none() && answered.is_none() && resume.is_none() {
                    crate::approvals::terminal::hold_if_asked("ask_requesting").await;
                }
                let (mut ticket, mut why, mut asking, mut scopes) = (ticket, why, asking, scopes);
                let (mut planned, mut answered, mut asked_again) = (planned, answered, false);
                let mut floor = floor;
                // What the person was shown: the policy's hash and the rules
                // that asked; for a resumed call, its request's. An answer
                // under another policy counts only for those rules
                // (8208437923).
                let (mut shown_hash, mut shown) = match resumed {
                    Some(Shown::Read(resumed)) => (Some(resumed.policy_hash), resumed.asking),
                    Some(Shown::Nothing) => (None, Vec::new()),
                    None => (Some(policy_hash.clone()), asking.clone()),
                };
                let mut request_hash = policy_hash;
                let outcome = loop {
                    let waited = match (planned.take(), answered.take(), &self.approver) {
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
                                    asking: std::mem::take(&mut asking),
                                    scopes: std::mem::take(&mut scopes),
                                    policy_hash: &request_hash,
                                    tool_hash: &tool_hash,
                                    why: std::mem::take(&mut why),
                                    pause,
                                    client,
                                    suspend: suspend.map(|suspend| suspend.with_floor(&floor)),
                                    // Asked again, the call has a request
                                    // of its own.
                                    resume: resume.filter(|_| !asked_again),
                                })
                                .await
                        }
                        (None, None, None) => Waited::Answered(Answered::Unavailable),
                    };
                    // The answer is taken under the policy in force when it
                    // comes, one value for the whole of it (GAT-009).
                    let in_force = self.policy();
                    let in_force_hash = in_force.hash().to_string();
                    let answered = match waited {
                        // A person's approval resets the denials of the run's
                        // conversations (APP-008), and its grants are made by
                        // the run that asked, once it sees the answer (APP-004).
                        Waited::Answered(answered @ Answered::Approved(_)) => {
                            self.reset_denials(run_id).await;
                            // A one-call run's call spent its request's one item
                            // under this decision, resumed or live: its runner
                            // notes it, the only one that may give it back,
                            // should its send be refused with `stopping` while
                            // it holds the run's row (answer (i) on item 2 of
                            // #396; item 2 of the read at `0507dcb3`).
                            if let (Some(suspend), Answered::Approved(approval)) =
                                (&suspend, &answered)
                                && suspend.snapshot.call.is_some()
                            {
                                suspend.stored.note_spend(crate::suspend::OwnSpend {
                                    approval_id: approval.approval_id().to_owned(),
                                    item: 1,
                                    decision_id: ticket.decision().id.to_string(),
                                });
                            }
                            if let Answered::Approved(approval) = &answered {
                                self.make_grants(
                                    run_id,
                                    approval.approval_id(),
                                    &namespaced,
                                    &tool_hash,
                                    &in_force_hash,
                                    Making::Call(
                                        suspend.as_ref().and_then(|suspend| suspend.stored.held()),
                                    ),
                                )
                                .await;
                            }
                            answered
                        }
                        Waited::Answered(answered) => answered,
                        // A batch's approval is spent now, at the call's turn
                        // (R3 of the re-check of #291), and makes its grants
                        // then, as an answered one does (APP-004).
                        Waited::Approved { approval_id } => {
                            let answered = match &self.approver {
                                Some(approver) => {
                                    let called = Called {
                                        run_id,
                                        tool: &namespaced,
                                        arguments: call.args(),
                                        decision: None,
                                    };
                                    approver.spend(&approval_id, &called).await
                                }
                                None => Answered::Unavailable,
                            };
                            if let Answered::Approved(approval) = &answered {
                                self.reset_denials(run_id).await;
                                self.make_grants(
                                    run_id,
                                    approval.approval_id(),
                                    &namespaced,
                                    &tool_hash,
                                    &in_force_hash,
                                    Making::Call(
                                        suspend.as_ref().and_then(|suspend| suspend.stored.held()),
                                    ),
                                )
                                .await;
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
                        // Another claim had the run (#435): it stops here, and
                        // answers from its row.
                        Waited::Lost => {
                            log_call(
                                run_id,
                                &namespaced,
                                "ask",
                                &ticket.decision().rules,
                                begun,
                                "claim_lost",
                            );
                            span.end(SpanEnd {
                                verdict: Some("ask"),
                                rules: ticket.decision().rules.clone(),
                                ..SpanEnd::default()
                            });
                            return ended(CallEnd::Lost);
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
                    // Past here the answer may have spent the approval, so the
                    // call is decided and journaled whatever its time to send
                    // has left: a call whose time ran out is not sent (the
                    // dispatcher's bound below), and its `not_sent_in_time`
                    // result is what the next claimer finds (N2 of the review
                    // of `7f02e192`). The lease still has the server's timeout
                    // and the grace left for its records.
                    //
                    // A person's "no", and a request that expired, stand under
                    // any policy: only an approval is decided again.
                    let approved = matches!(answered, Answered::Approved(_) | Answered::Planned(_));
                    // An approval counts without a new decision only when the
                    // policy the person was shown, the one the call was
                    // decided under and the one in force now are one
                    // (finding 7 of the read 8233240177; ruling 8233327618).
                    let decided_hash = ticket.decision().policy_hash.to_string();
                    if !approved
                        || (shown_hash.as_deref() == Some(in_force_hash.as_str())
                            && decided_hash == in_force_hash)
                    {
                        break self.gate.answer(&in_force, ticket, answered).await;
                    }
                    // Approved under another policy than its question
                    // (8208437923): decided again under the one in force,
                    // with the labels it gives the call and the run's state
                    // now, and named by both hashes. It counts only if every
                    // rule that asks now was shown; a rule that was not is a
                    // new reason, and the call asks again with a request of
                    // its own. Nothing is sent meanwhile, and the first
                    // request stays answered.
                    let labels = crate::tool_labels::resolve_in(&in_force, server, &tool)
                        .uses(call.args(), caller);
                    sources = callgate_policy::labels::split(&labels).0;
                    sources.sort();
                    sources.dedup();
                    // Named by the hash it was shown under, when one is known.
                    let asked = call
                        .asked_policy_hash()
                        .map(str::to_owned)
                        .or_else(|| shown_hash.clone());
                    call = call.labels(labels);
                    if let Some(asked) = asked {
                        call = call.asked_under(asked);
                    }
                    call = call.answering(ticket.decision().id.clone());
                    // The same order as for its first decision (#823).
                    if !paths.is_of(&in_force, call.shared_args()) {
                        paths = self
                            .gate
                            .read_paths(&in_force, call.shared_args(), &self.asker_of(run_id))
                            .await;
                    }
                    let (state, now_floor) = self
                        .decision_state(
                            &paths,
                            run_id,
                            seq,
                            caller,
                            claim,
                            &namespaced,
                            &tool_hash,
                            &in_force_hash,
                        )
                        .await;
                    floor = now_floor;
                    match self.gate.check(&in_force, &call, &paths, &state).await {
                        Outcome::NeedsApproval(again) => {
                            let now_asking = Self::asking_of(&in_force, &again.decision().rules);
                            if now_asking.iter().all(|rule| shown.contains(rule)) {
                                break self.gate.answer(&in_force, again, answered).await;
                            }
                            ticket = again;
                            shown.clone_from(&now_asking);
                            asking = now_asking;
                            shown_hash = Some(in_force_hash.clone());
                            request_hash = in_force_hash;
                            why = self.run_why(run_id);
                            scopes = self.grant_scopes(run_id);
                            asked_again = true;
                        }
                        decided => break decided,
                    }
                };
                match outcome {
                    Outcome::Allowed(permit) => permit,
                    Outcome::Denied(decision) => {
                        let end = denied_end(run_id, &namespaced, name, &decision, begun, span);
                        self.count_denial(run_id, &namespaced, &end).await;
                        return ended(end);
                    }
                    // `answer` decides once: it never asks again, and a
                    // decision again under another policy that asks either
                    // counts the answer or asks a person again.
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
        // The dispatcher waits for the server's slot, and for it to start,
        // only as long as the claim's time to send has left (rule 1 of B).
        // A time that ran out since the check above (during the `allow`'s
        // write, say) leaves none: the call is not sent, and ends
        // `not_sent_in_time` (N1 of the review of `7f02e192`).
        if let Some(suspend) = &suspend {
            if suspend.snapshot.call.is_some() {
                crate::approvals::terminal::hold_if_asked("call_allowed").await;
            }
            match suspend.send_window() {
                Ok(Some(left_ms)) => {
                    call = call.send_within(std::time::Duration::from_millis(left_ms));
                }
                Ok(None) => {}
                Err(_) => call = call.send_within(std::time::Duration::ZERO),
            }
            // Its send waits for its answer no longer than the timeout its
            // claim's lease was measured by (N9 of the review of
            // `34b9457c`).
            if let Some(timeout) = suspend.send_timeout() {
                call = call.timeout_within(timeout);
            }
        }
        // A stored one-call run's claim, which its send checks before its
        // result is journaled (W of the review at `d3c445c1`).
        let holding = suspend
            .as_ref()
            .filter(|suspend| suspend.snapshot.call.is_some())
            .map(|suspend| (suspend.suspensions, suspend.stored));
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
            output_schema,
            permit,
            rules,
            holding,
            claim,
            tool_hash,
        }))
    }

    /// `result` as its caller may read it: its `structuredContent` dropped
    /// unless the tool has no output schema, or the content is valid
    /// against it (TYP-003), checked in a schema worker (#347). The rest of
    /// the result then stands, as the normalizer reads it.
    async fn vetted(
        &self,
        tool: &str,
        mut result: CallToolResult,
        output_schema: Option<&Map<String, Value>>,
    ) -> CallToolResult {
        let (Some(schema), Some(structured)) = (output_schema, &result.structured_content) else {
            return result;
        };
        if result.is_error == Some(true) {
            return result;
        }
        let server = tool.split_once('.').map_or("", |(server, _)| server);
        match self
            .outputs
            .vouch_for(server, &Value::Object(schema.clone()), structured)
            .await
        {
            Vouch::Yes => {}
            // As any invalid structured result: dropped, its text stands.
            Vouch::No => result.structured_content = None,
            // Dropped too, every result of the tool: counted, and said at
            // most once a minute (item 4 of the architect's re-check).
            Vouch::Refused(reason) => {
                result.structured_content = None;
                self.count_refused_result(tool, &reason);
            }
            // Dropped too, and the reason logged: a limit the schema worker
            // passed, or how it failed (F9 of the review of #372).
            Vouch::Unchecked(reason) => {
                tracing::warn!(tool, reason = %reason, "a result's structuredContent is not vouched for: its text stands");
                result.structured_content = None;
            }
        }
        result
    }

    /// Counts a result of `tool` dropped because its output schema is
    /// refused for `reason`, and logs at `warn` the first, then at most one
    /// line a minute per tool with the count since the last: never a line
    /// per result, which a server could use to flood the log (item 4 of the
    /// architect's re-check on #372; #386 does the same for its path).
    fn count_refused_result(&self, tool: &str, reason: &str) {
        let now = self.now_ms();
        let mut counts = lock(&self.refused_results);
        // Bounded: past it the counts start again, and each tool's next
        // result is said at once.
        if counts.len() >= MAX_COUNTED_TOOLS && !counts.contains_key(tool) {
            counts.clear();
        }
        let said = match counts.get_mut(tool) {
            None => {
                counts.insert(tool.to_owned(), (now, 0));
                Some(1)
            }
            Some((last, since)) => {
                *since += 1;
                (now.saturating_sub(*last) >= REFUSED_RESULT_INTERVAL_MS).then(|| {
                    let said = *since;
                    *last = now;
                    *since = 0;
                    said
                })
            }
        };
        drop(counts);
        if let Some(results) = said {
            tracing::warn!(
                tool,
                reason = %reason,
                results,
                "results' structuredContent dropped: the tool's output schema is refused, so \
                 their text stands (said at most once a minute per tool, with the results since \
                 the last line)"
            );
        }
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
            output_schema,
            permit,
            rules,
            holding,
            claim,
            tool_hash,
        } = ready;
        let started = Instant::now();
        // The one place that sends a call, so every call has its check.
        let recheck = || -> callgate_mcp::Checking<'_, ModelError> {
            crate::stack::boxed(|| self.rechecked(name, &namespaced, &tool_hash))
        };
        let outcome = crate::stack::boxed(|| {
            self.dispatcher
                .call_sending(permit, call, progress, sent, Some(&recheck))
        })
        .await;
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        // A stored one-call run's claimer journals nothing more for its run
        // once its claim no longer holds the row, its call's result included
        // (W of the architect's review of #396 at `d3c445c1`; rule 3 of B):
        // it checks right after its send returns, as its end does. The call
        // was made, and another claimer has the run: what that claimer reads
        // in the journal (an `allow` with no outcome) is `unknown_outcome`,
        // so the result goes nowhere, and nothing it carries reaches the
        // run's taint. The test stage `call_answered` holds here.
        if let Some((suspensions, stored)) = holding {
            crate::approvals::terminal::hold_if_asked("call_answered").await;
            if let Some(held) = stored.held()
                && !suspensions.still_holds(run_id, &held).await
            {
                tracing::warn!(
                    run_id,
                    tool = %namespaced,
                    "another claim took the run while its call was sent; its result is not journaled",
                );
                span.end(SpanEnd {
                    verdict: Some("allow"),
                    rules,
                    ..SpanEnd::default()
                });
                return CallEnd::Lost;
            }
        }
        // GAT-004 criterion 4: a result carries the server's content, as an
        // answer, an `isError` result or a JSON-RPC error with the server's
        // text (`protocol_error`), and taints the run before the worker sees
        // it. callgate's own failures (a timeout, an unavailable server, a
        // refusal of its own) carry none of the server's content, and add
        // nothing.
        let from_server = match &outcome {
            Ok(_) => true,
            Err(CallError::Dispatch(error)) => error.code() == "protocol_error",
            // callgate's own refusal: nothing of the call's answer is in it.
            Err(CallError::Check(_)) => false,
        };
        let labels_added = if from_server { sources } else { Vec::new() };
        self.taint(
            run_id,
            claim,
            labels_added
                .iter()
                .map(|label| Taint::call(label.clone(), namespaced.clone(), None)),
        );
        let mut cause = None;
        let mut too_deep = None;
        let (status, recorded, code, end, truncated) = match outcome {
            Ok(result) => {
                let (status, code) = if result.is_error == Some(true) {
                    (CallStatus::ToolError, Some(ErrorCode::ToolError))
                } else {
                    (CallStatus::Ok, None)
                };
                // The journal records what the server sent; the caller gets
                // it vetted against the tool's output schema (TYP-003), in a
                // schema worker (#347).
                let recorded = serde_json::to_value(&result).unwrap_or(Value::Null);
                let result = self
                    .vetted(&namespaced, result, output_schema.as_deref())
                    .await;
                let shaped = shape(result);
                too_deep = shaped.too_deep;
                (
                    status,
                    recorded,
                    code,
                    CallEnd::Answered(shaped.result, 0),
                    shaped.truncated,
                )
            }
            Err(error) => {
                let error = match error {
                    CallError::Dispatch(error) => {
                        tracing::warn!(tool = %namespaced, error = %error, "a call failed");
                        dispatch_error(name, &error)
                    }
                    CallError::Check(error) => {
                        tracing::warn!(
                            tool = %namespaced,
                            code = error.code().as_str(),
                            "a call was not made: its tool, checked again before it was sent, \
                             was refused"
                        );
                        error
                    }
                };
                // The cause callgate named for a `server_unavailable`, which
                // its record keeps (item 2 of the architect's read of #396
                // at `e838de3c`, answer (a)): `stopping` says nothing was
                // written to the server (`Connection::peer` refuses before
                // any request has a handle), so a resume sends it.
                cause = unavailable_cause(&error);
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
        if let Some(cause) = cause {
            record = record.cause(cause);
        }
        record = record.canonical(canonical);
        let was_cut = truncated.is_some();
        if let Some(truncated) = truncated {
            record = record.truncated(truncated);
        }
        if let Some(too_deep) = too_deep {
            record = record.too_deep(too_deep);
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
        // Boxed, as the listing below (#783): connecting may start the
        // server, and this runs inside a run's call, at its deepest.
        let now = crate::stack::boxed(|| self.dispatcher.connected_epoch(server))
            .await
            .map_err(|error| dispatch_error(name, &error))?;
        if now == listed_at {
            return Ok((None, now));
        }
        match crate::stack::boxed(|| self.listings.relisted(server, tool_name)).await {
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

    /// The check of tool `namespaced` that the dispatcher asks for between a
    /// call's decision and its send ([`Dispatcher::call_sending`]; #787): its
    /// server listed now, through the pin check. It passes, with the
    /// listing's epoch, only on the definition the call was decided with,
    /// `tool_hash`: the lock may have changed since, and what a person
    /// approved, the arguments' check, the labels and the output schema are
    /// all of that definition. Every error is one of a call that was not
    /// made ([`known_not_sent`](crate::script)).
    async fn rechecked(
        &self,
        name: &str,
        namespaced: &str,
        tool_hash: &str,
    ) -> Result<u64, ModelError> {
        let (server, tool_name) = namespaced.split_once('.').unwrap_or(("?", namespaced));
        match crate::stack::boxed(|| self.listings.relisted(server, tool_name)).await {
            Ok(Lookup::Offered(tool, epoch)) => {
                let now = callgate_catalog::lock::pin(&callgate_catalog::lock::definition(&tool));
                if now == tool_hash {
                    Ok(epoch)
                } else {
                    Err(listing_changed(name, server))
                }
            }
            Ok(Lookup::Quarantined(changed)) => Err(quarantined_tool(server, tool_name, &changed)),
            Ok(Lookup::NotListed) => Err(unknown_tool(
                name,
                "Its server no longer lists it: the server reconnected or said its tools changed.",
                "Call a tool its server lists now; `search_tools` finds them.",
            )),
            Err(error) => Err(match error.code() {
                "stopping" | "not_allowed" | "listing_too_large" => dispatch_error(name, &error),
                _ => {
                    tracing::warn!(tool = %namespaced, error = %error, "a tool could not be checked");
                    unchecked(name, server)
                }
            }),
        }
    }

    /// Ends the run, whose output is `answer`: what the client receives,
    /// once the run's taint has joined its conversation ([`Calls::conclude`]).
    ///
    /// Each end is given its caller's claim on what this process keeps for
    /// the run ([`claims`](Self::claims)); a stale one journals no end and
    /// gets its answer withheld ([`conclude`](Self::conclude)).
    pub(crate) async fn finish(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> CallToolResult {
        self.finish_ended(run_id, claim, end, answer).await.answer
    }

    /// [`finish`](Self::finish), with what a stored run keeps for a later
    /// delivery: its answer and the taint it carries (#390).
    pub(crate) async fn finish_ended(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> Ended {
        let ended = match self.conclude(run_id, claim, answer).await {
            Ok(ended) => ended,
            Err(withheld) => return *withheld,
        };
        self.end_run_grants(run_id).await;
        self.journal
            .run_finished(finished(run_id, end, &ended.answer))
            .await;
        self.telemetry
            .run_finished(run_id, answer_code(&ended.answer));
        ended
    }

    /// The journal the calls are recorded in.
    pub(crate) fn journal(&self) -> &Arc<Journal> {
        &self.journal
    }

    /// Joins script run `run_id`, started on another `serve` and now run
    /// here for a retry that answered its plan request (APP-001), to the
    /// conversation it started in, as its `run_started` names it, and to
    /// the retry's (`from`), as a resume does (GAT-005; the ruling on
    /// #281). The one it started in is its own (a grant's conversation,
    /// APP-004) only when the retry names it too: a minted id is returned
    /// to nobody, so a run whose id was minted has none here, and its
    /// conversation grants are not made (R8 of the re-check of #289).
    /// `chain` is the run's, as its retry read it once
    /// ([`read_chain`](crate::recorded::read_chain); #435, part 4), so it
    /// verifies and holds no end.
    ///
    /// The claim it took on what this process keeps for the run (C of the
    /// architect's review of #396 at `d3c445c1`), or `None` when a claim of this process holds the run already: another retry
    /// of it runs here, and this one joins nothing. A run with no stored
    /// row has no lease that passes, so the first claim here keeps it: one
    /// retry claims the plan and runs it, and a newer claim never makes the
    /// one that runs it stale.
    pub(crate) async fn join_planned(
        &self,
        run_id: &str,
        chain: &crate::recorded::Chain,
        from: &CallContext,
    ) -> Option<ClaimToken> {
        let started_in = chain
            .entries()
            .iter()
            .find(|entry| entry.kind == callgate_journal::EntryKind::RunStarted)
            .and_then(|entry| entry.data["conversation_id"].as_str().map(str::to_owned));
        let claim = {
            let mut claims = lock(&self.claims);
            if claims.contains_key(run_id) {
                return None;
            }
            let claim = self
                .next_claim
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            claims.insert(run_id.to_owned(), claim);
            ClaimToken(claim)
        };
        let own = self.names(from, started_in.as_deref());
        let also = started_in.as_deref().map(|key| (key, own));
        self.join_conversations(run_id, claim, from, also, &[], false, false)
            .await;
        // A start that names no conversation gives the run none of its own:
        // never the retry's, so a record without the key fails toward
        // asking (F4 of the review of #289 at `ad454994`). Only the entry
        // `claim` put in: a newer claim's is its own.
        if started_in.is_none() {
            let claims = lock(&self.claims);
            if claims.get(run_id) == Some(&claim.0)
                && let Some(conversation) = lock(&self.run_conversations).get_mut(run_id)
            {
                conversation.grant_own = None;
            }
        }
        self.mark_resumed(run_id, claim);
        Some(claim)
    }

    /// Whether `from` names, as its own, the conversation keyed `key`: a
    /// plan answered on another `serve` with no stored run keys a
    /// `conversation` grant by the conversation the run started in only
    /// then (R8 of the re-check of #289). There the journal names the start
    /// conversation but not whether the client named it or callgate minted
    /// it, and the retry naming it is the only evidence; a stored run has
    /// that evidence under its seal (`own_conversation`, F2 of the review
    /// at `ad454994`). A retry that names no conversation, or another,
    /// makes none here.
    pub(crate) fn names(&self, from: &CallContext, key: Option<&str>) -> bool {
        from.conversation().is_some()
            && self.conversations_of(from).0.first().map(String::as_str) == key
    }

    /// The taint of run `run_id`'s conversations now, for its plan preview
    /// (APP-001 x GAT-005): what its calls would be decided with, read as a
    /// call reads it. `Err` when the store cannot return it.
    pub(crate) async fn analysis_taint(&self, run_id: &str) -> Result<Vec<String>, ()> {
        self.conversation_taint(run_id).await
    }

    /// Continues script run `run_id`, suspended for approval, as `from`
    /// resumed it (APP-006): the resume is the `run_state` that leaves
    /// `suspended`, under `claim` ([`resume_here`](Self::resume_here)).
    pub(crate) async fn resume_script(
        &self,
        run_id: &str,
        claim: ClaimToken,
        from: &CallContext,
        started_in: Option<&str>,
        started_own: bool,
        floor: &[String],
    ) {
        self.resume_here(run_id, claim, from, started_in, started_own, floor, "code")
            .await;
    }

    /// Continues run `run_id`, of mode `mode`, stored while it waited for a
    /// person, here, as `from` resumed it (APP-006; #390 for a one-call
    /// run): it joins the conversation it started in (`started_in`) and
    /// the resumer's, from the floor its stored run kept (`floor`), and
    /// the resume is the `run_state` that leaves `suspended`.
    /// `started_own`: whether `started_in` was the run's own conversation,
    /// which keys a `conversation` grant (R8 (d) of the re-check of #289).
    ///
    /// All of it under `claim`, which the resume's claimer took right after
    /// it claimed the run's row ([`take_claim`](Self::take_claim)), so the
    /// claims of this process follow the store's order: only while it is
    /// the current one (C of the architect's review of #396 at
    /// `d3c445c1`). A claimer whose claim a newer one replaced while it was
    /// on its way puts nothing in, journals no `running` and starts no span.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn resume_here(
        &self,
        run_id: &str,
        claim: ClaimToken,
        from: &CallContext,
        started_in: Option<&str>,
        started_own: bool,
        floor: &[String],
        mode: &str,
    ) {
        self.join_script(run_id, claim, from, started_in, started_own, floor)
            .await;
        if self.holds(run_id, Some(claim)) {
            self.running_again_as(run_id, from, mode).await;
        }
    }

    /// Joins stored run `run_id` to its conversations, as a resume from
    /// `from` does ([`resume_here`](Self::resume_here)), without going on:
    /// a run stored while it waited for its plan (#397) is joined before
    /// its plan is checked again, so an end there reaches both
    /// conversations, and is `running` only once its plan holds
    /// ([`running_again`](Self::running_again)).
    /// `started_own`: whether `started_in` was the run's own conversation,
    /// which keys a `conversation` grant (R8 (d) of the re-check of #289).
    pub(crate) async fn join_script(
        &self,
        run_id: &str,
        claim: ClaimToken,
        from: &CallContext,
        started_in: Option<&str>,
        started_own: bool,
        floor: &[String],
    ) {
        // GAT-005 x APP-006 (the ruling on #281): the resumed run belongs to
        // the conversation it started in (`started_in`, its key as the
        // stored run names it) and to the one that resumes it, which may be
        // another (another session, a restart). It decides with the union
        // of their taint, and its answer taints both. Its floor starts from
        // the one its stored run kept (`floor`), so a wait longer than
        // `conversation_ttl` clears none of it (J2 of the delta re-review).
        // A resumed run, a one-call run's too, reads its conversations
        // again at delivery: only a direct run's own start read spares it
        // that (#373), so it keeps no start rows here.
        let also = started_in.map(|key| (key, started_own));
        self.join_conversations(run_id, claim, from, also, floor, false, false)
            .await;
        self.mark_resumed(run_id, claim);
    }

    /// Marks run `run_id` resumed here ([`resumed`](Self::resumed)), when
    /// `claim` is the claim that holds it.
    fn mark_resumed(&self, run_id: &str, claim: ClaimToken) {
        let claims = lock(&self.claims);
        if claims.get(run_id) == Some(&claim.0) {
            lock(&self.resumed).insert(run_id.to_owned());
        }
    }

    /// Takes a new claim on what this process keeps for run `run_id`
    /// ([`claims`](Self::claims)), before anything is put in for it: the
    /// current claim from now on. A run's start takes it, and so does a
    /// claimer of a stored run right after the store gave it the run's row,
    /// so a newer claim of this process is always a newer claim of the
    /// row. What an older claim kept goes first
    /// ([`drop_kept`](Self::drop_kept)): the new claim builds its own and
    /// reuses none of it. Its conversations are joined again, and its taint
    /// and plan come from its journal and its snapshot, which hold all the
    /// older claim had that the run may decide with: a result the older
    /// claimer got and did not journal is not the run's (W of the review).
    pub(crate) fn take_claim(&self, run_id: &str) -> ClaimToken {
        let claim = self
            .next_claim
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // Whatever is kept for the run goes, an older claim's or what a
        // run's suspension left (the journal writer's state, a script's
        // span): a newer claim reuses none of it, and builds its own from
        // the journal and the stored run. For a run just started, nothing.
        let mut claims = lock(&self.claims);
        claims.insert(run_id.to_owned(), claim);
        self.drop_kept(run_id);
        ClaimToken(claim)
    }

    /// The claim that holds what this process keeps for run `run_id` now,
    /// if any ([`claims`](Self::claims)).
    pub(crate) fn claim_of(&self, run_id: &str) -> Option<ClaimToken> {
        lock(&self.claims).get(run_id).copied().map(ClaimToken)
    }

    /// Whether `claim` is the claim that holds run `run_id` here now. A
    /// caller that took none (`None`) holds nothing.
    pub(crate) fn holds(&self, run_id: &str, claim: Option<ClaimToken>) -> bool {
        claim.is_some() && self.claim_of(run_id) == claim
    }

    /// Drops what this process keeps for run `run_id`, which stops running
    /// here, when `claim` is the current one ([`claims`](Self::claims)):
    /// its conversations' entry and the mark that it was resumed here, its
    /// taint and plan, its telemetry span, ended, and the journal writer's
    /// state, once what is queued is written. Journals nothing. A stale
    /// claim, or none, drops nothing: what this process keeps for the run
    /// is a newer claim's. Whether it dropped it.
    pub(crate) fn release(&self, run_id: &str, claim: Option<ClaimToken>) -> bool {
        let mut claims = lock(&self.claims);
        if claim.is_none() || claims.get(run_id).copied() != claim.map(|claim| claim.0) {
            return false;
        }
        claims.remove(run_id);
        self.drop_kept(run_id);
        self.journal.let_go(run_id);
        true
    }

    /// Drops everything this process keeps for run `run_id` but its claim,
    /// with the claims locked by the caller, so no claim is taken or
    /// released meanwhile.
    fn drop_kept(&self, run_id: &str) {
        lock(&self.run_conversations).remove(run_id);
        lock(&self.resumed).remove(run_id);
        lock(&self.taints).remove(run_id);
        // Its plan's hash goes with it, as at the run's end (GAT-009).
        if let Some(plan) = lock(&self.plans).remove(run_id) {
            lock(&self.plan_hashes).remove(&plan);
        }
        self.journal.forget(run_id);
        self.telemetry.run_finished(run_id, None);
    }

    /// What this process keeps for each run, by run id, as the test hook
    /// `held.json` reports it (test-hooks builds only; C of the architect's
    /// review of #396 at `d3c445c1`): `conversation`, `resumed`, `claim`,
    /// `taint`, `plan`, `span`, `writer` and `row_claim`.
    #[cfg(feature = "test-hooks")]
    pub(crate) async fn held(&self) -> BTreeMap<String, Vec<&'static str>> {
        let mut held: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
        let mut note = |run_id: &str, part: &'static str| {
            held.entry(run_id.to_owned()).or_default().push(part);
        };
        for run_id in lock(&self.run_conversations).keys() {
            note(run_id, "conversation");
        }
        for run_id in lock(&self.resumed).iter() {
            note(run_id, "resumed");
        }
        for run_id in lock(&self.claims).keys() {
            note(run_id, "claim");
        }
        for run_id in lock(&self.taints).keys() {
            note(run_id, "taint");
        }
        for run_id in lock(&self.plans).keys() {
            note(run_id, "plan");
        }
        for run_id in self.telemetry.open_runs() {
            note(&run_id, "span");
        }
        for run_id in self.journal.held_run_ids().await {
            note(&run_id, "writer");
        }
        // Once no claimer of the run is at work, none is kept (A of the
        // architect's 8085417356 on #519).
        for run_id in self.journal.claimed_run_ids() {
            note(&run_id, "row_claim");
        }
        held
    }

    /// Stored script run `run_id`, joined to its conversations, goes on for
    /// `from`: the `run_state` that leaves its wait.
    /// Only under `claim` while it is the claim that holds the run here (C
    /// of the architect's review of #396 at `d3c445c1`).
    pub(crate) async fn running_again(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        from: &CallContext,
    ) {
        if self.holds(run_id, claim) {
            self.running_again_as(run_id, from, "code").await;
        }
    }

    /// [`running_again`](Self::running_again), for a run of mode `mode`
    /// (`code`, or a one-call run's `direct` or `passthrough`, #390).
    async fn running_again_as(&self, run_id: &str, from: &CallContext, mode: &str) {
        self.journal.run_state(run_id, RunStateKind::Running).await;
        let tier = (mode == "code").then_some(0);
        self.telemetry.run_started(run_id, mode, tier, from.trace());
    }

    /// Ends a script's run before any worker ran it (APP-001): `end`, with
    /// `answer`'s code: its plan was refused, or it has none. What the model
    /// receives, once the run's taint (its floor: no call ran) joined its
    /// conversation, as for any run that ends (GAT-005).
    pub(crate) async fn refuse_script(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> CallToolResult {
        self.refuse_script_kept(run_id, claim, end, answer)
            .await
            .answer
    }

    /// [`refuse_script`](Self::refuse_script), with what a stored run
    /// keeps for a later delivery (#397): a run stored while it waited for
    /// its plan keeps its end on its row.
    pub(crate) async fn refuse_script_kept(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        end: RunEnd,
        answer: &CallToolResult,
    ) -> Ended {
        let ended = match self.conclude(run_id, claim, answer).await {
            Ok(ended) => ended,
            Err(withheld) => return *withheld,
        };
        let mut record = finished(run_id, end, &ended.answer);
        if let Some(code) = answer_code(&ended.answer) {
            record = record.code(code);
        }
        self.journal.run_finished(record).await;
        // Every writer of `run_finished` ends the run's grants (R3 of the
        // re-check of #289; F3 of the review at `ad454994`).
        self.end_run_grants(run_id).await;
        self.telemetry
            .run_finished(run_id, answer_code(&ended.answer));
        ended
    }

    /// Ends a script's run stopped at a call (APP-006): failed, with `code`,
    /// and when it stopped at call `seq`, that sequence and why (`cause`,
    /// such as `replay_diverged`). What the model receives, once its taint
    /// joined its conversation, as for any run that ends (GAT-005), and
    /// what is kept for a later delivery.
    pub(crate) async fn stop_script(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        answer: &CallToolResult,
        code: &str,
        at: Option<(u64, Option<String>)>,
    ) -> Ended {
        self.try_stop_script(run_id, claim, answer, code, at)
            .await
            .unwrap_or_else(|withheld| *withheld)
    }

    /// [`stop_script`](Self::stop_script) for a caller that must tell a
    /// stale claimer apart (item 4 of the delta read of #466 at
    /// `b757a8dd`): `Err` with the answer withheld ([`stale_claim`]) when a
    /// newer claim of this process holds the run. Then nothing is taken,
    /// no end is journaled and no grant is ended, so the caller counts and
    /// keeps nothing either; the newer claimer ends the run.
    pub(crate) async fn try_stop_script(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        answer: &CallToolResult,
        code: &str,
        at: Option<(u64, Option<String>)>,
    ) -> Result<Ended, Box<Ended>> {
        let ended = self.conclude(run_id, claim, answer).await?;
        let answer = &ended.answer;
        self.end_run_grants(run_id).await;
        let mut record = finished(run_id, RunEnd::Failed, answer).code(code);
        if let Some((seq, cause)) = at {
            record = record.sequence(seq);
            if let Some(cause) = cause {
                record = record.cause(cause);
            }
        }
        self.journal.run_finished(record).await;
        self.telemetry.run_finished(run_id, answer_code(answer));
        Ok(ended)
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
        claim: Option<ClaimToken>,
        answer: &CallToolResult,
    ) -> CallToolResult {
        match self.conclude(run_id, claim, answer).await {
            Ok(ended) => ended.answer,
            Err(ended) => ended.answer,
        }
    }

    /// [`suspend_script`](Self::suspend_script) for a one-call run (#390),
    /// whose span ends at the store, with the answer's code, as a run's end
    /// ends it (Z of the architect's review of #396 at `d3c445c1`): the
    /// run goes on in a resume, which starts a span of its own. A stale
    /// claim's ends nothing.
    pub(crate) async fn suspend_call(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        answer: &CallToolResult,
    ) -> CallToolResult {
        match self.conclude(run_id, claim, answer).await {
            Ok(ended) => {
                self.telemetry
                    .run_finished(run_id, answer_code(&ended.answer));
                ended.answer
            }
            Err(withheld) => withheld.answer,
        }
    }

    /// Records that run `run_id`'s script runs without its type check, and
    /// why (EXE-005).
    pub(crate) async fn type_check_skipped(&self, run_id: &str, cause: &'static str) {
        self.journal.type_check_skipped(run_id, cause).await;
    }

    /// Records that run `run_id`'s script was checked but for the calls
    /// through `servers`, whose stub sections the checker left out (D-3 of
    /// the delta read of #251).
    pub(crate) async fn type_check_left_out(&self, run_id: &str, servers: &[String]) {
        self.journal.type_check_left_out(run_id, servers).await;
    }

    /// Records that run `run_id`'s script runs without its type check
    /// because checks are paused, with the pause as it was (A-7 of the
    /// delta read of #251).
    pub(crate) async fn type_check_paused(
        &self,
        run_id: &str,
        pause: callgate_journal::TypeCheckPause,
    ) {
        self.journal.type_check_paused(run_id, pause).await;
    }

    /// Ends a script's run: its answer, what the script printed as the
    /// client was shown it (`None` when the worker failed), how the
    /// script failed in its worker, with the limit that stopped it
    /// (EXE-003), and the code a run the host ended was ended with
    /// (APP-008's `too_many_denials`). What the model receives, and what a suspended run keeps
    /// for a later delivery (J1, L2).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn finish_script(
        &self,
        run_id: &str,
        claim: Option<ClaimToken>,
        end: RunEnd,
        answer: &CallToolResult,
        printed: Option<Printed<'_>>,
        failing: Option<Failing<'_>>,
        code: Option<&str>,
    ) -> Ended {
        let ended = match self.conclude(run_id, claim, answer).await {
            Ok(ended) => ended,
            Err(withheld) => return *withheld,
        };
        let answer = &ended.answer;
        self.end_run_grants(run_id).await;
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

/// `taint_unavailable` for a claimer of run `run_id` whose claim on what
/// this process keeps for the run is no longer the current one (rule 4 of
/// C of the architect's review of #396 at `d3c445c1`), or whose claim on
/// the run's row was lost (#435): a newer resume runs the run, in this
/// process or another, so this claimer's call is not decided and its answer is
/// not delivered.
pub(crate) fn stale_claim(run_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::TaintUnavailable,
        format!("callgate withheld this answer: another resume of run `{run_id}` runs it now."),
        "A run is run by one resume at a time. This one was taken over after its time ran out, \
         so nothing more of it is decided, sent or delivered here.",
        format!(
            "For the run's result once it ends, call `resume_run` with `{run_id}`, or for a single \
             tool call, make the same call again."
        ),
    )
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
pub(crate) fn answer_code(answer: &CallToolResult) -> Option<&str> {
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

/// What a resumed call's request was shown under (GAT-009).
#[derive(Debug)]
pub(crate) enum Shown {
    /// Its request as read: the policy's hash and the rules that asked.
    Read(crate::approvals::AskedWith),
    /// Its request could not be read: it was shown nothing, no hash and no
    /// rule (finding 6 of the read 8233240177).
    Nothing,
}

/// A call past its checks and the gate's first decision ([`Calls::begin`]),
/// to finish with [`Calls::complete_shaped`], or [`Calls::resolve`] and
/// [`Calls::send`].
pub(crate) struct Begun<'a> {
    run_id: &'a str,
    seq: u64,
    name: &'a str,
    /// Its server, tool and caller, whose labels a decision under another
    /// policy resolves again (GAT-009).
    server: &'a str,
    tool: Tool,
    caller: Caller,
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
    /// Its tool's `outputSchema`, which its `structuredContent` is vetted
    /// against (TYP-003).
    output_schema: Option<Arc<Map<String, Value>>>,
    /// For an ask, the call that first added each label of the run's taint
    /// when the gate decided.
    why: Vec<Taint>,
    /// For an ask, the ids of its matching rules that ask: the rules a
    /// grant made from its answer answers (APP-004, ruling 4 on #216).
    asking: Vec<String>,
    /// For an ask, the scopes a grant made from its answer may take (F1
    /// and F7 of the review of #289).
    scopes: Vec<String>,
    /// The pinned definition hash of its tool: a grant covers the tool only
    /// as it was pinned when the grant was given (F4 of the review of #289).
    tool_hash: String,
    /// The hash of the policy the call was decided under: a grant made from
    /// its request is given under it alone (R2 of the re-check of #289).
    policy_hash: String,
    /// For a resumed call, what its request was shown under: the policy's
    /// hash and the rules that asked (GAT-009).
    resumed: Option<Shown>,
    /// How the run is stored if this call's ask suspends it (APP-006).
    suspend: Option<Suspend<'a>>,
    /// The claim its runner holds on what this process keeps for the run
    /// (C of the architect's review of #396 at `d3c445c1`).
    claim: Option<ClaimToken>,
    /// The conversation's taint the gate decided this call with: the
    /// run's floor, which a run stored at this call keeps (GAT-005, J2).
    floor: Vec<String>,
    /// The read of its arguments for protected paths it was decided with.
    paths: PathsRead,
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

    /// Its run's id.
    pub(crate) fn run_id(&self) -> &str {
        self.run_id
    }

    /// The claim's requests whose answers it journaled ([`RowHold`]), for
    /// a call of a run that has a row.
    pub(crate) fn hold(&self) -> Option<&RowHold> {
        self.suspend.as_ref().map(|suspend| suspend.stored)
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
                asking: self.asking.clone(),
                scopes: self.scopes.clone(),
                policy_hash: &self.policy_hash,
                tool_hash: &self.tool_hash,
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
    output_schema: Option<Arc<Map<String, Value>>>,
    permit: Permit,
    rules: Vec<String>,
    /// A stored one-call run's way to its store and its claim on its row,
    /// checked once its send returns (W of the architect's review of #396
    /// at `d3c445c1`).
    holding: Option<(&'a Suspensions, &'a RowHold)>,
    /// The claim its runner holds on what this process keeps for the run,
    /// which its result's taint goes in under (C of the same review).
    claim: Option<ClaimToken>,
    /// The hash of the tool's definition the call was decided with.
    tool_hash: String,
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
    /// script's; `None` for a call that is a run of its own, which has no
    /// wall time, whether it is stored while it waits (#390) or not.
    pub(crate) pause: Option<&'a PauseClock>,
    /// The call that brought it, whose client an approval can ask
    /// (APP-005's MCP channel): the direct call's, or the script's.
    pub(crate) client: Option<&'a CallContext>,
    /// The run, stored before an ask's request goes out and suspended past
    /// the short wait (APP-006): a script's run, or a call that is a run
    /// of its own, stored as a one-call run (#390). `None` for a call that
    /// waits live: where runs are not stored, and for a batch's asking
    /// call, whose run is stored once for the batch.
    pub(crate) suspend: Option<Suspend<'a>>,
    /// The request this call asked before its run was suspended: a resumed
    /// run's pending call answers from it.
    pub(crate) resume: Option<&'a str>,
    /// Told once the call's record is queued, before its decision: from
    /// then on, a call cut off with its run is abandoned (K3 of the review
    /// of #285). A call refused before the gate is never told.
    pub(crate) recorded: Option<&'a dyn OnRecord>,
    /// The read of its arguments for protected paths, made right before its
    /// run started ([`Calls::read_paths_here`]; #823): a direct call's, or
    /// that the check stopped at its first count ([`NotEnded`]; #815). `None`
    /// for a script's call and a resumed one. Without a read, the arguments,
    /// and then their conversation, are read for the decision.
    pub(crate) paths: Option<Result<PathsRead, NotEnded>>,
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
    /// A stored one-call run's claim no longer has the time to decide and
    /// send the call (rule 2 of B of the architect's review of #396):
    /// nothing was journaled for it, and the next claimer, after this
    /// claim's lease, sends it.
    Unheld {
        /// When this claim's lease ends, in ms since the Unix epoch.
        lease_until_ms: u64,
    },
    /// A stored one-call run's call was sent, and once its send returned
    /// its claim no longer held the run's row (W of the architect's review
    /// of #396 at `d3c445c1`): its result is not journaled, and its claimer
    /// journals no end and keeps nothing.
    Lost,
}

/// `internal_error`: the call to the tool the model named `name` failed
/// inside callgate, through nothing the call did.
fn internal_error(name: &str) -> ModelError {
    let named = if quotable(name) {
        format!("`{name}`")
    } else {
        "the tool".to_owned()
    };
    ModelError::new(
        ErrorCode::InternalError,
        format!("The call to {named} failed inside callgate. This is not caused by the call."),
        "callgate stopped the call before it was sent.",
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

/// The most servers a bare-name hint names (the comments on #228).
pub(crate) const MAX_HINTED_SERVERS: usize = 5;

/// The `next` of `unknown_tool` for a bare tool name that `servers` offer
/// (the comments on #228): the names to call it by, as `form` writes a
/// server's tool for how it is hinted (`K`, the surface's own), and `how`,
/// where to call it; `None` when no server offers it.
pub(crate) fn bare_name_next<K: Copy + PartialEq>(
    bare: &str,
    servers: &[(String, K)],
    form: impl Fn(&str, &str, K) -> String,
    how: impl Fn(K) -> &'static str,
) -> Option<String> {
    // The servers by how their tool is hinted, each group in the order its
    // first server comes (B2 of the architect's review of #251).
    let mut groups: Vec<(K, Vec<String>)> = Vec::new();
    for (server, hint) in servers {
        let name = format!("`{}`", form(server, bare, *hint));
        match groups.iter_mut().find(|(group, _)| group == hint) {
            Some((_, names)) => names.push(name),
            None => groups.push((*hint, vec![name])),
        }
    }
    let said: Vec<String> = groups
        .iter()
        .map(|(ways, names)| match names.as_slice() {
            [one] => format!("{one}{}", how(*ways)),
            several => format!("one of {}{}", several.join(", "), how(*ways)),
        })
        .collect();
    (!said.is_empty()).then(|| format!("Call {}.", said.join("; or ")))
}

/// How a tool can be called on a surface (B2 of the architect's review of
/// #251): directly (`call_tool`, or by its name in passthrough), from a
/// script, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Ways {
    pub(crate) direct: bool,
    pub(crate) script: bool,
}

/// Where code mode's hint says to call a tool of `ways`, named
/// `server.tool`: with `call_tool`, from a script, or either. `hybrid`'s
/// direct tools say the same of a tool they cannot call by a direct name
/// (A-1 of the delta read of #251).
pub(crate) fn code_mode_how(ways: Ways) -> &'static str {
    match (ways.direct, ways.script) {
        (true, true) => " with `call_tool`, or from a script",
        (true, false) => " with `call_tool`",
        _ => " from a script",
    }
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
pub(crate) const MAX_QUOTED_NAME_BYTES: usize = 256;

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
        // #846: before the policy too.
        Some("arguments_too_costly") => ModelError::new(
            ErrorCode::ArgumentsTooCostly,
            format!("`{name}` was not made: checking its arguments costs too much."),
            decision
                .reason
                .clone()
                .unwrap_or_else(|| PathsRefusal::TooCostly.reason().to_owned()),
            "Send the text in smaller parts, each in a call of its own; do not retry this call \
             as it is.",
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
/// arguments its schema refuses, a quarantined tool, a protected path, or
/// arguments that cost too much to check), a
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
        return listing_changed(name, error.server().unwrap_or("?"));
    }
    if error.in_check() {
        return checked_too_long(name, error.server().unwrap_or("?"));
    }
    if error.code() == "not_sent_in_time" {
        return not_sent_in_time(name, error.server().unwrap_or("?"));
    }
    if error.code() == "stopping" {
        return stopping_servers(name, error.server().unwrap_or("?"));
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
    if error.code() == "server_unavailable"
        && let Some(limit) = error.start_timeout()
    {
        return start_timed_out(
            name,
            error.server().unwrap_or("?"),
            limit,
            error.unreadable_lines(),
        );
    }
    if error.unreadable_answer() {
        return unreadable_answer(name, error.server().unwrap_or("?"));
    }
    if error.code() == "timeout" && error.unreadable_lines() > 0 {
        return timed_out_after_unreadable_lines(
            name,
            error.server().unwrap_or("?"),
            error.unreadable_lines(),
        );
    }
    if error.code() == "server_unavailable"
        && let Some(status) = error.redirect()
    {
        return redirected(name, error.server().unwrap_or("?"), status);
    }
    shown_error(name, error.code(), error.server(), error.message())
}

/// A call whose answer was a line callgate could not read (#453; answer 1
/// and the rules of 8244720795): callgate's own words, with nothing of the
/// line. The server answered, so it ran: the text says it may have acted
/// and to check before the call is repeated, never `protocol_error`'s
/// advice to try again, and never `timeout`'s words that it may not have
/// happened.
fn unreadable_answer(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ProtocolError,
        format!("{} failed with a protocol error.", the_call(name)),
        format!(
            "Server `{server}` answered with a line callgate could not read (not JSON, cut \
             short, or a byte that is not UTF-8), so its answer was dropped."
        ),
        "The server answered, so it ran and may have acted; check before you repeat the call.",
    )
    .details(json!({"server": server, "cause": "unreadable_answer"}))
}

/// A call that timed out while its server wrote `lines` lines callgate
/// could not read and tied to no request (#453, answer 2): its answer may
/// have been one of them. A `timeout` with no such line is [`shown_error`]'s,
/// as it was.
fn timed_out_after_unreadable_lines(name: &str, server: &str, lines: u64) -> ModelError {
    let wrote = if lines == 1 {
        "a line callgate could not read (not JSON, cut short, or a byte that is not UTF-8), \
         which may have been its answer"
            .to_owned()
    } else {
        format!(
            "{lines} lines callgate could not read (not JSON, cut short, or a byte that is not \
             UTF-8); its answer may have been one of them"
        )
    };
    ModelError::new(
        ErrorCode::Timeout,
        format!(
            "{} failed: server `{server}` did not answer in time.",
            the_call(name)
        ),
        format!(
            "Each request to a server has a time limit (`timeout` in its config). While the call \
             waited, the server wrote {wrote}."
        ),
        "The call may or may not have taken effect; check before you repeat it.",
    )
    .details(json!({"server": server, "unreadable_lines": lines}))
}

/// A call whose request the server answered with a redirect that callgate
/// does not follow (#792): a 301, 302 or 303 wherever it leads, or a 307 or
/// a 308 to an admitted URL on another origin. The reason says so, with the
/// status, a number callgate read, and not the URL, which is the server's.
/// A 301, 302 or 303 says nothing of whether the server ran the call, and a
/// 307 or a 308 that is not followed is reported as unknown, so it may have
/// taken effect: never "not made", which only a 307 or a 308 to a URL the
/// lists refuse is ([`not_allowed`]).
fn redirected(name: &str, server: &str, status: u16) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} failed: server `{server}` is unavailable.",
            the_call(name)
        ),
        format!(
            "The server answered with a redirect (HTTP {status}) that callgate does not \
             follow."
        ),
        "The call may or may not have taken effect; check before you repeat it.",
    )
}

/// A call whose server did not answer within `limit` of its start (#477,
/// criterion 3; the architect's 8128495497 on #612): the reason gives the
/// limit and the setting's name, a number and a name of callgate's, and
/// nothing the server wrote. The one limit covers a stdio server callgate
/// starts and an HTTP one it connects to, so the reason is true of both
/// (finding 1 of 8138075864). Every other `server_unavailable` keeps the
/// one fixed reason ([`shown_error`]).
fn start_timed_out(name: &str, server: &str, limit: Duration, unreadable_lines: u64) -> ModelError {
    let mut reason = format!(
        "The server did not answer within {} s when callgate started or connected to it \
         (`timeout` in its config).",
        limit.as_secs_f64()
    );
    // What came instead, when callgate could not read it (#453; point 3 of
    // the architect's 8245698866 on #782): never a part of it.
    match unreadable_lines {
        0 => {}
        1 => reason.push_str(
            " In that time the server wrote a line callgate could not read (not JSON, cut \
             short, or a byte that is not UTF-8), which may have been its answer.",
        ),
        n => reason.push_str(&format!(
            " In that time the server wrote {n} lines callgate could not read (not JSON, cut \
             short, or a byte that is not UTF-8); its answer may have been one of them."
        )),
    }
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} failed: server `{server}` is unavailable.",
            the_call(name)
        ),
        reason,
        "The call may or may not have taken effect; check before you repeat it.",
    )
}

/// The `details.cause` of `error` when it is a `server_unavailable` with a
/// cause callgate names ([`callgate_journal::SERVER_UNAVAILABLE_CAUSES`]),
/// for its result record.
fn unavailable_cause(error: &ModelError) -> Option<&'static str> {
    if error.code() != ErrorCode::ServerUnavailable {
        return None;
    }
    let cause = error.details_value()?.get("cause")?.as_str()?;
    callgate_journal::SERVER_UNAVAILABLE_CAUSES
        .iter()
        .find(|known| **known == cause)
        .copied()
}

/// Whether the call's runner holds a stored one-call run's row: a resume
/// that claimed it, or the live run that claimed its own row when its
/// answer came within the short wait. Whoever holds one and is refused with
/// `stopping` before its send gives its spend back, gives the row back and
/// ends nothing (item 2 of the architect's read of #396 at `e838de3c`, and
/// item 2 of the read at `0507dcb3`).
pub(crate) fn holds_stored_call(suspend: Option<&Suspend<'_>>) -> bool {
    suspend
        .is_some_and(|suspend| suspend.snapshot.call.is_some() && suspend.stored.held().is_some())
}

/// Whether `error` refused a call because callgate is stopping
/// (`server_unavailable`, cause `stopping`): nothing was written to the
/// server.
pub(crate) fn is_stopping(error: &ModelError) -> bool {
    unavailable_cause(error) == Some("stopping")
}

/// A call made once `serve`'s stop has shut the dispatcher down (#383,
/// criterion 7; A of the review of #388): the server is not started again
/// and nothing is sent. To the model, the server is unavailable, with the
/// cause `stopping`.
fn stopping_servers(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!("{} was not made: callgate is stopping.", the_call(name)),
        "Its servers are stopped, so nothing was sent.",
        "Try again once callgate is running again.",
    )
    .details(json!({"server": server, "cause": "stopping"}))
}

/// [`stopping_servers`] for a stored run whose call cannot be read (its
/// sealed state does not open): the same refusal, naming no tool and no
/// server (item 5 of the architect's read of #396 at `0507dcb3`).
pub(crate) fn stopping_unnamed() -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        "The stored call was not made: callgate is stopping.",
        "Its servers are stopped, so nothing was sent.",
        "Try again once callgate is running again.",
    )
    .details(json!({"cause": "stopping"}))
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

/// A script's call whose result nests `depth` levels, deeper than a script
/// is given ([`callgate_proto::MAX_VALUE_DEPTH`]; EXE-001, #788): the call
/// was made and answered, and the script gets this in place of its result.
/// Its wire kind is `tool_error`, as every code is but a refusal's, an
/// expiry's and a timeout's: the call was made, and gave no value the script
/// can hold. A script catches it as a `RuntimeError`.
pub(crate) fn result_too_deep(name: &str, depth: usize) -> ModelError {
    let limit = callgate_proto::MAX_VALUE_DEPTH;
    ModelError::new(
        ErrorCode::UnsupportedResponse,
        format!(
            "{} was made, and its result is one callgate cannot give a script.",
            the_call(name)
        ),
        format!(
            "The result nests {depth} levels of lists and objects, deeper than the {limit} a \
             script is given."
        ),
        "Do not make the call again for the same result; ask the tool for less (a narrower \
         query or a smaller page), or use another tool.",
    )
    .details(json!({"cause": "result_too_deep", "depth": depth, "limit": limit}))
}

/// Whether `error` is [`result_too_deep`]'s, as a recorded outcome holds
/// it: told by its cause, since `unsupported_response` is also the code of
/// calls that failed (#788).
pub(crate) fn is_result_too_deep(error: &ModelError) -> bool {
    error.code() == ErrorCode::UnsupportedResponse
        && error
            .details_value()
            .is_some_and(|details| details["cause"] == "result_too_deep")
}

/// `server_unavailable`, cause `not_sent_in_time`: a stored one-call run's
/// call `name`, to `server`, whose claim's time to send ran out before the
/// server took it. The server's slot or start held it (B of the review of
/// #396), or the call was decided too late to send (N1 and N2 of the
/// architect's reviews of #396 at `7f02e192` and `34b9457c`); one text is
/// true of both.
fn not_sent_in_time(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: its time to be sent ran out before server `{server}` could take \
             it.",
            the_call(name)
        ),
        "A resumed call is sent only within a bounded time after it is claimed, so that no \
         other claimer can take its run while it is still being sent; deciding it, or the \
         server being busy or still starting, took that time.",
        "Make the call again; it asks for approval again if the policy asks.",
    )
    .details(json!({"server": server, "cause": "not_sent_in_time"}))
}

/// `server_unavailable`, cause `not_sent_in_time`: the call's time ran out
/// while its tool was checked again ([`Calls::rechecked`]). True of a call
/// that was never stored too, unlike [`not_sent_in_time`].
fn checked_too_long(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: its time ran out before server `{server}` could take it.",
            the_call(name)
        ),
        "The server reconnected or said its tools changed, so callgate checked the tool again \
         before it sent the call, and the time it had for that (at most `timeout` in the \
         server's config) passed meanwhile.",
        "Make the call again; it asks for approval again if the policy asks.",
    )
    .details(json!({"server": server, "cause": "not_sent_in_time"}))
}

/// `server_unavailable`, cause `listing_changed`: a call that was not sent,
/// or not taken, since the server's tools are not the ones it was checked
/// with.
fn listing_changed(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: server `{server}`'s tools changed as it was about to be sent.",
            the_call(name)
        ),
        "callgate sends a call only to tools it checked against their pins, and the server \
         reconnected or said its tools changed.",
        "Call it again; callgate checks the server's new tools first.",
    )
    .details(json!({"server": server, "cause": "listing_changed"}))
}

/// `server_unavailable`, cause `listing_changed`: a call that was not made
/// because its tool could not be checked again, the server being out of
/// reach or its listing failing.
fn unchecked(name: &str, server: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ServerUnavailable,
        format!(
            "{} was not made: callgate could not list server `{server}`'s tools again.",
            the_call(name)
        ),
        "The server reconnected or said its tools changed, and callgate sends a call only to \
         tools it checked against their pins.",
        "Try again later; if it keeps failing, tell the user the server is unavailable.",
    )
    .details(json!({"server": server, "cause": "listing_changed"}))
}

/// The errors callgate itself words for a call its check did not let go.
#[cfg(test)]
pub(crate) fn not_made_by_the_check(name: &str, server: &str) -> [ModelError; 3] {
    [
        listing_changed(name, server),
        unchecked(name, server),
        checked_too_long(name, server),
    ]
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
pub(crate) fn shown_error(
    name: &str,
    code: &str,
    server: Option<&str>,
    message: &str,
) -> ModelError {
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

/// Whether `claim` is run `run_id`'s current claim in `claims`, this
/// process's claims, locked by the caller: `None` is current for a run
/// that has none.
fn current(claims: &HashMap<String, u64>, run_id: &str, claim: Option<ClaimToken>) -> bool {
    claims.get(run_id).copied() == claim.map(|claim| claim.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use callgate_testkit::gate::FixedState as _;

    /// N1 and N2 of the architect's reviews of #396: `not_sent_in_time` is
    /// true whether the server held the call or the call was decided too
    /// late, as errors.md's fifth `server_unavailable` example shows.
    #[test]
    fn app_002_not_sent_in_time_is_errors_md_golden() {
        let error = not_sent_in_time("svc.refund", "svc");
        let text = error.text();
        eprintln!("GOLDEN server_unavailable (not_sent_in_time)\n{text}");
        assert_eq!(
            text,
            crate::suspend::errors_md_example("server_unavailable", 5)
        );
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"server": "svc", "cause": "not_sent_in_time"})
        );
    }

    /// #477 (the architect's delta read of #612): a start past its
    /// `timeout`, as errors.md's seventh `server_unavailable` example shows
    /// it, the golden file's text. Which example is the section's last is
    /// checked by the row of its last examples (#787).
    #[test]
    fn con_001_a_start_past_its_timeout_is_errors_md_golden() {
        let error = start_timed_out("mute.ping", "mute", Duration::from_secs(1), 0);
        assert_eq!(
            error.text(),
            crate::suspend::errors_md_example("server_unavailable", 7)
        );
    }

    /// #792: a call whose request the server answered with a redirect that
    /// callgate does not follow, as errors.md's eighth `server_unavailable`
    /// example shows it: the redirect and its status named, never "not made",
    /// and no cause.
    #[test]
    fn con_006_792_a_redirect_not_followed_is_errors_md_golden() {
        let error = redirected("web__ping", "web", 303);
        assert_eq!(
            error.text(),
            crate::suspend::errors_md_example("server_unavailable", 8)
        );
        assert_eq!(error.details_value(), None);
    }

    /// #788: a script's call whose result nests too deep, as errors.md's
    /// third `unsupported_response` example shows it.
    #[test]
    fn exe_001_a_result_too_deep_for_a_script_is_errors_md_golden() {
        let error = result_too_deep("docs.tree", callgate_proto::MAX_VALUE_DEPTH + 1);
        assert_eq!(
            error.text(),
            crate::suspend::errors_md_example("unsupported_response", 3)
        );
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"cause": "result_too_deep", "depth": 61, "limit": 60})
        );
    }

    /// `Calls` over no servers and an in-memory journal, its conversations
    /// in `store`, secret `tok-CANARY-conv-0123456789` loaded.
    fn calls_over(store: Arc<dyn Conversations>) -> Calls {
        calls_over_on(store, Arc::new(crate::clock::SystemClock))
    }

    /// A clock a test moves, in milliseconds since 1970.
    #[derive(Debug)]
    struct Moved(AtomicU64);

    impl Moved {
        /// A clock at the system's time now.
        fn now() -> Arc<Self> {
            Arc::new(Self(AtomicU64::new(crate::clock::now_ms(
                &crate::clock::SystemClock,
            ))))
        }

        /// Moves the clock `ms` on.
        fn advance(&self, ms: i64) {
            self.0
                .fetch_add(u64::try_from(ms).expect("forward"), Ordering::Relaxed);
        }

        /// Steps the clock `ms` back.
        fn back(&self, ms: u64) {
            self.0.fetch_sub(ms, Ordering::Relaxed);
        }
    }

    impl Clock for Moved {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(UNIX_EPOCH + Duration::from_millis(self.0.load(Ordering::Relaxed)))
        }
    }

    /// [`calls_over`] on `clock`.
    fn calls_over_on(store: Arc<dyn Conversations>, clock: Arc<dyn Clock>) -> Calls {
        calls_over_with(store, clock, Vec::new())
    }

    /// [`calls_over_on`] with `rules` for its policy.
    fn calls_over_with(
        store: Arc<dyn Conversations>,
        clock: Arc<dyn Clock>,
        rules: Vec<callgate_policy::Rule>,
    ) -> Calls {
        // The schema work in this process: a unit test has no worker.
        calls_checked_with(
            store,
            Arc::new(callgate_schema::InProcess::new()),
            clock,
            rules,
        )
    }

    /// [`calls_over`], its schemas checked by `checker`.
    fn calls_checked_by(store: Arc<dyn Conversations>, checker: Arc<dyn SchemaCheck>) -> Calls {
        calls_checked_on(store, checker, Arc::new(crate::clock::SystemClock))
    }

    /// [`calls_checked_by`], on `clock`.
    fn calls_checked_on(
        store: Arc<dyn Conversations>,
        checker: Arc<dyn SchemaCheck>,
        clock: Arc<dyn Clock>,
    ) -> Calls {
        calls_checked_with(store, checker, clock, Vec::new())
    }

    /// [`calls_checked_on`] with `rules` for its policy.
    fn calls_checked_with(
        store: Arc<dyn Conversations>,
        checker: Arc<dyn SchemaCheck>,
        clock: Arc<dyn Clock>,
        rules: Vec<callgate_policy::Rule>,
    ) -> Calls {
        use callgate_journal::JournalConfig;

        let journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default(),
        ));
        let policy = callgate_policy::Policy::new(rules).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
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
            RunIds::new(clock).expect("run ids"),
            Arc::new(secrets),
            Arc::new(
                Pins::load(
                    std::path::PathBuf::from("no-such-directory/callgate.lock"),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("no lock"),
            ),
            checker,
        )
        .in_force(in_force)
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
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
            self.0.conversation(key, now_ms, ttl_ms).await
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

        async fn count_plan_answer(
            &self,
            approval_id: &str,
            key: Option<&str>,
            count: &callgate_journal::PlanCount,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0
                .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
                .await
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
        calls.taint(&run_id, calls.claim_of(&run_id), [untrusted("svc.read")]);
        let answer = calls
            .finish(&run_id, calls.claim_of(&run_id), RunEnd::Done, &forged())
            .await;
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
        let answer = calls
            .finish(&run_id, calls.claim_of(&run_id), RunEnd::Done, &forged())
            .await;
        let meta = answer.meta.expect("_meta");
        assert_eq!(meta.0.get(CONVERSATION_META_KEY), Some(&json!(minted)));
    }

    #[tokio::test]
    async fn gat_005_an_answer_whose_taint_cannot_be_recorded_is_withheld() {
        let calls = calls_over(Arc::new(Unwritable(MemoryStore::new())));
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-2").expect("an id"));
        let run_id = calls.start("direct", &named, None).await;
        calls.taint(&run_id, calls.claim_of(&run_id), [untrusted("svc.read")]);
        let answer = calls
            .finish(&run_id, calls.claim_of(&run_id), RunEnd::Done, &forged())
            .await;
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
        let answer = calls
            .finish(&run_id, calls.claim_of(&run_id), RunEnd::Done, &forged())
            .await;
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
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
            if self.unreadable {
                return Err(callgate_journal::StoreError::new("unreadable"));
            }
            let read = self.inner.conversation(key, now_ms, ttl_ms).await?;
            if self
                .fading
                .swap(false, std::sync::atomic::Ordering::Relaxed)
            {
                return Ok(read);
            }
            Ok(None)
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

        async fn count_plan_answer(
            &self,
            approval_id: &str,
            key: Option<&str>,
            count: &callgate_journal::PlanCount,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner
                .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
                .await
        }
    }

    /// A store whose next conversation read, once armed, says it has
    /// begun (`reading`) and then waits for `go`.
    #[derive(Default)]
    struct Paused {
        inner: MemoryStore,
        armed: std::sync::atomic::AtomicBool,
        reading: tokio::sync::Notify,
        go: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl Conversations for Paused {
        async fn touch_conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
            if self.armed.swap(false, std::sync::atomic::Ordering::Relaxed) {
                self.reading.notify_one();
                self.go.notified().await;
            }
            self.inner.conversation(key, now_ms, ttl_ms).await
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

        async fn count_plan_answer(
            &self,
            approval_id: &str,
            key: Option<&str>,
            count: &callgate_journal::PlanCount,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner
                .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
                .await
        }
    }

    /// T of the architect's review of #396 at `721a8899`: a call's taint
    /// is read under its claimer's claim from the check to the answer.
    /// Another claim takes the run while the read is at the store, and,
    /// in the second case, joins the run's conversation again, as a resume
    /// does: the stale claimer gets `Err` (`taint_unavailable`), never the
    /// list a read without the run's entry gives, and the newer claim reads
    /// its own. The check and the lookup of the run's
    /// entry are one step under the claims' lock, so no claim comes
    /// between those two.
    #[tokio::test]
    async fn app_002_t_a_takeover_during_a_calls_taint_read_fails_it_closed() {
        for rejoined in [false, true] {
            let store = Arc::new(Paused::default());
            let calls = calls_over(store.clone());
            let conversation = Conversation::named("chat-t").expect("an id");
            calls
                .seed_conversation(&conversation, &["untrusted".to_owned()])
                .await
                .expect("seeded");
            let named = CallContext::new().with_conversation(conversation);
            let run_id = calls.start("code", &named, None).await;
            let stale = calls.claim_of(&run_id);
            assert!(stale.is_some(), "the start holds a claim");
            store
                .armed
                .store(true, std::sync::atomic::Ordering::Relaxed);
            let (read, newer) =
                tokio::join!(calls.decision_taint(&run_id, Caller::Code, stale), async {
                    store.reading.notified().await;
                    let newer = calls.take_claim(&run_id);
                    if rejoined {
                        calls
                            .join_script(&run_id, newer, &named, None, false, &[])
                            .await;
                    }
                    store.go.notify_one();
                    newer
                });
            assert_eq!(read, Err(()), "rejoined: {rejoined}");
            if rejoined {
                assert_eq!(
                    calls
                        .decision_taint(&run_id, Caller::Code, Some(newer))
                        .await,
                    Ok(vec!["untrusted".to_owned()]),
                    "the newer claim's own read"
                );
            }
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
        calls.taint(&first, calls.claim_of(&first), [untrusted("svc.read")]);
        let _ = calls
            .finish(&first, calls.claim_of(&first), RunEnd::Done, &forged())
            .await;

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
            ErrorCode::ArgumentsTooCostly,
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
        let in_force = InForce::of(policy);
        let gate = Gate::new(Arc::new(callgate_gate::MemoryDecisionLog::new()));
        match gate
            .check_fixed(
                &in_force,
                &Call::new(tool, json!({})),
                &RunState::new("run_1"),
            )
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
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation(
            &self,
            _key: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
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

        async fn count_plan_answer(
            &self,
            approval_id: &str,
            key: Option<&str>,
            count: &callgate_journal::PlanCount,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0
                .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
                .await
        }
    }

    /// A store that counts the conversation reads and writes that reach it
    /// (#373), and keeps the labels of each taint write. Reads fail, the
    /// denials' too, while `fail_reads` says so. A run that
    /// outlasts the margin or the TTL is one whose test moves the clock.
    #[derive(Default)]
    struct Counted {
        inner: MemoryStore,
        reads: std::sync::atomic::AtomicUsize,
        writes: std::sync::atomic::AtomicUsize,
        written: std::sync::Mutex<Vec<Vec<String>>>,
        /// How many of the next reads fail.
        failing: std::sync::atomic::AtomicUsize,
    }

    impl Counted {
        /// Makes the next `n` reads fail.
        fn fail_reads(&self, n: usize) {
            self.failing.store(n, std::sync::atomic::Ordering::Relaxed);
        }

        /// The reads and writes since the last call, as (reads, writes).
        fn take(&self) -> (usize, usize) {
            use std::sync::atomic::Ordering::Relaxed;
            (self.reads.swap(0, Relaxed), self.writes.swap(0, Relaxed))
        }

        /// The labels of each taint write since the last call.
        fn written(&self) -> Vec<Vec<String>> {
            std::mem::take(&mut *self.written.lock().expect("lock"))
        }
    }

    #[async_trait::async_trait]
    impl Conversations for Counted {
        async fn touch_conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner.touch_conversation(key, now_ms, ttl_ms).await
        }
        async fn conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let failed = self.failing.try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |n| n.checked_sub(1),
            );
            if failed.is_ok() {
                return Err(callgate_journal::StoreError::new("a failing read"));
            }
            self.inner.conversation(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_taint(
            &self,
            key: &str,
            labels: &[String],
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.written.lock().expect("lock").push(labels.to_vec());
            self.inner
                .add_conversation_taint(key, labels, now_ms, ttl_ms)
                .await
        }
        // APP-008's denial count is read and written in the same row, so
        // its reads and writes count as the taint's do.
        async fn conversation_denials(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let failed = self.failing.try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |n| n.checked_sub(1),
            );
            if failed.is_ok() {
                return Err(callgate_journal::StoreError::new("a failing read"));
            }
            self.inner.conversation_denials(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_denial(
            &self,
            key: &str,
            tool: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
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
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.inner
                .reset_conversation_denials(key, now_ms, ttl_ms)
                .await
        }

        async fn count_plan_answer(
            &self,
            approval_id: &str,
            key: Option<&str>,
            count: &callgate_journal::PlanCount,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner
                .count_plan_answer(approval_id, key, count, now_ms, ttl_ms)
                .await
        }
    }

    fn finance(tool: &str) -> Taint {
        Taint::call("finance".to_owned(), tool.to_owned(), None)
    }

    /// `calls_over` keeps taint an hour: its touch margin is a minute.
    const HOUR_MS: i64 = 3_600_000;

    /// Criterion 1 of #373, with ruling (b) on #376: a direct call in a
    /// conversation that has taint and was active within the margin makes
    /// one read and no write in all. The read is before its decision (the
    /// request's own activity included); delivery, when the run read
    /// nothing new, neither reads nor writes.
    #[tokio::test]
    async fn gat_005_a_direct_call_in_a_fresh_conversation_reads_once_and_writes_nothing() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-c1").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        store.take();

        calls.conversation_activity(&named).await;
        let run_id = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
                .await,
            Ok(vec!["untrusted".to_owned()])
        );
        assert_eq!(store.take(), (1, 0), "before the decision: (reads, writes)");

        let answer = calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
        assert_eq!(store.take(), (0, 0), "at delivery: (reads, writes)");
    }

    /// Ruling 2 on B1 of the architect's review of #396 at `34b9457c`: a run
    /// this process resumed has its conversations' entry from
    /// `resume_here` on, so an entry gone (removed by hand here, as a stale
    /// claimer's drop once removed a newer claimer's) is an error, never
    /// "joined no conversation": its call's decision fails closed
    /// (`taint_unavailable`), and its end withholds its result, now and for
    /// a later delivery. A run this process never joined decides with no
    /// conversation taint, as before.
    #[tokio::test]
    async fn gat_005_a_resumed_run_whose_conversation_entry_is_gone_fails_closed() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-r1").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let from = CallContext::new().with_conversation(conversation);
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let claim = calls.take_claim(run_id);
        calls
            .resume_here(run_id, claim, &from, None, false, &[], "direct")
            .await;
        assert_eq!(
            calls
                .decision_taint(run_id, Caller::Direct, Some(claim))
                .await,
            Ok(vec!["untrusted".to_owned()])
        );
        lock(&calls.run_conversations).remove(run_id);
        assert_eq!(
            calls
                .decision_taint(run_id, Caller::Direct, Some(claim))
                .await,
            Err(())
        );
        let read = CallToolResult::success(vec![rmcp::model::ContentBlock::text("read")]);
        let ended = calls
            .finish_ended(run_id, Some(claim), RunEnd::Done, &read)
            .await;
        for (what, answer) in [("now", &ended.answer), ("kept", &ended.kept.answer)] {
            assert_eq!(answer.is_error, Some(true), "{what}: {answer:?}");
            let text = serde_json::to_string(answer).expect("json");
            assert!(text.contains("taint_unavailable"), "{what}: {text}");
            assert!(!text.contains("\"read\""), "{what}: {text}");
        }
        let never = "run_01NEVERJOINEDHEREXXXXXXXXX";
        let started = calls.take_claim(never);
        assert_eq!(
            calls
                .decision_taint(never, Caller::Direct, Some(started))
                .await,
            Ok(Vec::new())
        );
    }

    /// Criterion 2 of #373: the same call in a conversation whose stored
    /// activity is past the margin makes exactly one write, the touch, and
    /// one read. Delivery, within the margin of that touch, does neither
    /// (ruling (b) on #376).
    #[tokio::test]
    async fn gat_005_a_direct_call_in_a_stale_conversation_writes_only_the_touch() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let now = calls.conversation_now();
        let margin = callgate_journal::touch_margin_ms(HOUR_MS);
        store
            .inner
            .add_conversation_taint(
                "chat-c2",
                &["untrusted".to_owned()],
                now - margin - 1_000,
                HOUR_MS,
            )
            .await
            .expect("seeded");
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-c2").expect("an id"));

        let run_id = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
                .await,
            Ok(vec!["untrusted".to_owned()])
        );
        assert_eq!(store.take(), (1, 1), "before the decision: (reads, writes)");
        let active = store
            .inner
            .conversation("chat-c2", now, HOUR_MS)
            .await
            .expect("read")
            .expect("alive")
            .active_ms;
        assert!(
            active >= now,
            "the touch did not move the activity: {active} < {now}"
        );

        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (0, 0), "at delivery: (reads, writes)");
    }

    /// Criterion 3 of #373: a direct call that reads something new writes
    /// its labels to the conversation once, and the next call in that
    /// conversation is decided with them. Its delivery still reads (ruling
    /// (b) on #376): the run's taint is not all in what its start read.
    #[tokio::test]
    async fn gat_005_a_direct_call_that_reads_something_new_writes_it_once() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-c3").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);

        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        calls.taint(&run_id, calls.claim_of(&run_id), [finance("svc.read")]);
        store.take();
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 1), "at delivery: (reads, writes)");

        let next = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&next, Caller::Direct, calls.claim_of(&next))
                .await,
            Ok(vec!["finance".to_owned(), "untrusted".to_owned()])
        );
        assert_eq!(store.take(), (1, 0), "the next call: (reads, writes)");
    }

    /// Criterion 6 of #373, as ruling (b) on #376 words it: a run whose
    /// conversation expired while it ran writes its taint again at
    /// delivery, its floor included, though it read nothing new. The run
    /// outlives the TTL and the margin on the clock.
    #[tokio::test]
    async fn gat_005_a_conversation_that_expired_while_the_run_ran_is_written_again() {
        let store = Arc::new(Counted::default());
        let clock = Moved::now();
        let calls = calls_over_on(store.clone(), clock.clone());
        let conversation = Conversation::named("chat-c6").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        store.take();
        store.written();
        clock.advance(HOUR_MS + callgate_journal::touch_margin_ms(HOUR_MS) + 1_000);
        let now = calls.conversation_now();
        assert_eq!(
            store
                .inner
                .conversation("chat-c6", now, HOUR_MS)
                .await
                .expect("read"),
            None,
            "the conversation has not expired"
        );
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 1), "at delivery: (reads, writes)");
        // The write is the run's taint, its floor included, not a bare
        // touch (the tester's review of #376).
        assert_eq!(
            store.written(),
            [vec!["untrusted".to_owned()]],
            "the row was written again without the run's taint"
        );
        assert_eq!(
            store
                .inner
                .conversation_taint("chat-c6", now, HOUR_MS)
                .await
                .expect("read"),
            ["untrusted"]
        );
    }

    /// #373, point 3, and ruling (b) on #376: a direct call whose cached
    /// activity is past the margin at delivery still reads, and writes
    /// though the run read nothing new, so a run that outlasted the margin
    /// leaves its conversation alive `conversation_ttl` after its answer.
    /// The run outlasts the margin on the clock; the write is the run's
    /// taint and moves the activity to the delivery.
    #[tokio::test]
    async fn gat_005_a_conversation_gone_stale_while_the_run_ran_is_touched_at_delivery() {
        let store = Arc::new(Counted::default());
        let clock = Moved::now();
        let calls = calls_over_on(store.clone(), clock.clone());
        let conversation = Conversation::named("chat-c7").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        store.take();
        store.written();
        clock.advance(2 * callgate_journal::touch_margin_ms(HOUR_MS));
        let before = calls.conversation_now();
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 1), "at delivery: (reads, writes)");
        assert_eq!(store.written(), [vec!["untrusted".to_owned()]]);
        let active = store
            .inner
            .conversation("chat-c7", before, HOUR_MS)
            .await
            .expect("read")
            .expect("alive")
            .active_ms;
        assert!(active >= before, "{active} < {before}");
    }

    /// Ruling (b) on #376: a script's delivery is unchanged. It reads its
    /// conversation though the read at its start found every label of its
    /// taint, within the margin.
    #[tokio::test]
    async fn gat_005_a_scripts_delivery_still_reads() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-c8").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        store.take();
        let facts = callgate_journal::ReplayFacts {
            seed: 1,
            clock_ms: 0,
            stubs_hash: [0; 32],
            cpu_ms: 1_000,
            memory_mb: 64,
            output_kb: 64,
            recursion: 100,
            calls_per_run: 10,
        };
        let run_id = calls.start_script("pass", 1_000, None, facts, &named).await;
        assert_eq!(store.take(), (1, 0), "at the start: (reads, writes)");
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 0), "at delivery: (reads, writes)");
    }

    /// A store whose one conversation reads alive and two margins stale,
    /// and whose touch moves no row, as if the sweep of another replica
    /// removed it between the read and the touch. It counts the reads.
    #[derive(Default)]
    struct Swept {
        reads: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl Conversations for Swept {
        async fn touch_conversation(
            &self,
            _key: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            Ok(false)
        }
        async fn conversation(
            &self,
            key: &str,
            now_ms: i64,
            ttl_ms: i64,
        ) -> Result<Option<callgate_journal::ConversationRead>, callgate_journal::StoreError>
        {
            self.reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Made through a store, so the read has every field a store's
            // read has.
            let store = MemoryStore::new();
            let active_ms = now_ms - 2 * callgate_journal::touch_margin_ms(ttl_ms);
            store
                .add_conversation_taint(key, &["untrusted".to_owned()], active_ms, ttl_ms)
                .await?;
            store.conversation(key, now_ms, ttl_ms).await
        }
        async fn add_conversation_taint(
            &self,
            _key: &str,
            _labels: &[String],
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            Ok(())
        }
        // APP-008: no denials, and nothing to store.
        async fn conversation_denials(
            &self,
            _key: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<callgate_journal::ConversationDenials, callgate_journal::StoreError> {
            Ok(callgate_journal::ConversationDenials::default())
        }
        async fn add_conversation_denial(
            &self,
            _key: &str,
            _tool: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            Ok(())
        }
        async fn reset_conversation_denials(
            &self,
            _key: &str,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<(), callgate_journal::StoreError> {
            Ok(())
        }

        async fn count_plan_answer(
            &self,
            _approval_id: &str,
            _key: Option<&str>,
            _count: &callgate_journal::PlanCount,
            _now_ms: i64,
            _ttl_ms: i64,
        ) -> Result<bool, callgate_journal::StoreError> {
            Ok(false)
        }
    }

    /// S1 of the design review of #376: a touch that moved no row is not
    /// noted as activity, so the process's noted activity is never ahead
    /// of the store's, and the next request reads the conversation again.
    #[tokio::test]
    async fn gat_005_a_touch_that_moved_no_row_is_not_noted() {
        let store = Arc::new(Swept::default());
        let calls = calls_over(store.clone());
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-s1").expect("an id"));
        calls.conversation_activity(&named).await;
        calls.conversation_activity(&named).await;
        assert_eq!(
            store.reads.load(std::sync::atomic::Ordering::Relaxed),
            2,
            "the second request took the first's touch, which stored nothing, for activity"
        );
    }

    /// #373 leaves F1 of the review of #281 as it is: each call of a script
    /// reads its conversations again; only a direct run's one call is
    /// decided with the read at its start.
    #[tokio::test]
    async fn gat_005_each_call_of_a_script_reads_again() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-c4").expect("an id"));
        let run_id = calls.start("code", &named, None).await;
        store.take();
        for _ in 0..3 {
            calls
                .decision_taint(&run_id, Caller::Code, calls.claim_of(&run_id))
                .await
                .expect("taint");
            assert_eq!(store.take().0, 1, "a script's call read nothing");
        }
    }

    /// The design review of #376, its four steps: direct call X reads its
    /// conversation, which holds `untrusted`, and waits. The row expires.
    /// Call Y in the same conversation delivers `finance`, which makes the
    /// row again with `finance` alone and notes the conversation active
    /// now. When X delivers, its start read shows `untrusted` and the noted
    /// activity is fresh, but the row X read is dead: X reads and writes,
    /// and the conversation keeps both labels.
    #[tokio::test]
    async fn gat_005_a_row_that_died_while_a_direct_call_waited_gets_its_taint_again() {
        let store = Arc::new(Counted::default());
        let clock = Moved::now();
        let calls = calls_over_on(store.clone(), clock.clone());
        let conversation = Conversation::named("chat-t1").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let x = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&x, Caller::Direct, calls.claim_of(&x))
                .await,
            Ok(vec!["untrusted".to_owned()])
        );
        clock.advance(HOUR_MS + callgate_journal::touch_margin_ms(HOUR_MS) + 1_000);
        let y = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&y, Caller::Direct, calls.claim_of(&y))
                .await,
            Ok(Vec::new()),
            "the row did not expire"
        );
        calls.taint(&y, calls.claim_of(&y), [finance("svc.read")]);
        calls
            .finish(
                &y,
                calls.claim_of(&y),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        store.take();
        let answer = calls
            .finish(
                &x,
                calls.claim_of(&x),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
        assert_eq!(store.take(), (1, 1), "X at delivery: (reads, writes)");
        assert_eq!(
            store
                .inner
                .conversation_taint("chat-t1", calls.conversation_now(), HOUR_MS)
                .await
                .expect("read"),
            ["finance", "untrusted"]
        );
    }

    /// The design review of #376: a direct call whose start read found no
    /// row has no row to rest on, so its delivery reads, and writes what
    /// the run read.
    #[tokio::test]
    async fn gat_005_a_direct_call_whose_start_found_no_row_reads_at_delivery() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-t2").expect("an id"));
        let run_id = calls.start("direct", &named, None).await;
        assert_eq!(
            calls
                .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
                .await,
            Ok(Vec::new())
        );
        calls.taint(&run_id, calls.claim_of(&run_id), [finance("svc.read")]);
        store.take();
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 1), "at delivery: (reads, writes)");
        assert_eq!(
            store
                .inner
                .conversation_taint("chat-t2", calls.conversation_now(), HOUR_MS)
                .await
                .expect("read"),
            ["finance"]
        );
    }

    /// The design review of #376: a conversation a direct run joins after
    /// its start, a `requestState` retry's, was not in its start read, so
    /// delivery reads it and writes the run's taint there. The conversation
    /// the start read found holding that taint, within the margin, is
    /// spared the read.
    #[tokio::test]
    async fn gat_005_a_conversation_a_direct_run_joined_later_is_read_at_delivery() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let first = Conversation::named("chat-t3a").expect("an id");
        calls
            .seed_conversation(&first, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(first);
        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        let retry =
            CallContext::new().with_conversation(Conversation::named("chat-t3b").expect("an id"));
        calls.join_retry(&run_id, &retry).await.expect("joined");
        store.take();
        store.written();
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 1), "at delivery: (reads, writes)");
        assert_eq!(store.written(), [vec!["untrusted".to_owned()]]);
        assert_eq!(
            store
                .inner
                .conversation_taint("chat-t3b", calls.conversation_now(), HOUR_MS)
                .await
                .expect("read"),
            ["untrusted"]
        );
    }

    /// The design review of #376: once the clock has stepped back since a
    /// direct call's start read, that read cannot show the row is still
    /// the one there, so delivery reads.
    #[tokio::test]
    async fn gat_005_a_clock_stepped_back_makes_a_direct_calls_delivery_read() {
        let store = Arc::new(Counted::default());
        let clock = Moved::now();
        let calls = calls_over_on(store.clone(), clock.clone());
        let conversation = Conversation::named("chat-t4").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        store.take();
        clock.back(1_000);
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(store.take(), (1, 0), "at delivery: (reads, writes)");
    }

    /// The design review of #376: when the read at delivery fails, the
    /// answer is withheld (`taint_unavailable`), as when the write fails,
    /// and nothing is written.
    #[tokio::test]
    async fn gat_005_a_failed_read_at_delivery_withholds_the_answer() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-t6").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("direct", &named, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        calls.taint(&run_id, calls.claim_of(&run_id), [finance("svc.read")]);
        store.take();
        store.fail_reads(1);
        let answer = calls
            .finish(&run_id, calls.claim_of(&run_id), RunEnd::Done, &forged())
            .await;
        assert_eq!(answer.is_error, Some(true), "{answer:?}");
        let structured = answer.structured_content.expect("structured");
        assert_eq!(structured["code"], "taint_unavailable");
        assert!(
            !format!("{:?}", answer.content).contains("ROW-4471"),
            "{:?}",
            answer.content
        );
        assert_eq!(store.take(), (1, 0), "at delivery: (reads, writes)");
    }

    /// The design review of #376: a direct run whose start read failed has
    /// no read to decide with, so its decision reads the store.
    #[tokio::test]
    async fn gat_005_a_direct_decision_after_a_failed_start_read_reads_again() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-t7").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        store.take();
        store.fail_reads(1);
        let run_id = calls.start("direct", &named, None).await;
        assert_eq!(store.take().0, 1, "the start did not read");
        assert_eq!(
            calls
                .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
                .await,
            Ok(vec!["untrusted".to_owned()])
        );
        assert_eq!(store.take().0, 1, "the decision did not read");
    }

    /// The design review of #376: only a direct run's first decision is
    /// made with its start read; a second one reads.
    #[tokio::test]
    async fn gat_005_a_direct_runs_second_decision_reads_again() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-t8").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        let run_id = calls.start("direct", &named, None).await;
        store.take();
        for (decision, reads) in [("first", 0), ("second", 1)] {
            assert_eq!(
                calls
                    .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
                    .await,
                Ok(vec!["untrusted".to_owned()]),
                "the {decision} decision"
            );
            assert_eq!(store.take().0, reads, "the {decision} decision's reads");
        }
    }

    /// The design review of #376: the noted activity is per conversation.
    /// A conversation active just now spares no other its touch: not a
    /// request in one whose stored activity is past the margin (read and
    /// touched), nor the delivery of a direct run that outlasted the margin
    /// in another (read and written).
    #[tokio::test]
    async fn gat_005_a_fresh_conversation_spares_no_other_its_touch() {
        let store = Arc::new(Counted::default());
        let clock = Moved::now();
        let calls = calls_over_on(store.clone(), clock.clone());
        let margin = callgate_journal::touch_margin_ms(HOUR_MS);
        let fresh = Conversation::named("chat-t9a").expect("an id");
        calls
            .seed_conversation(&fresh, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let fresh = CallContext::new().with_conversation(fresh);
        calls.conversation_activity(&fresh).await;
        store
            .inner
            .add_conversation_taint(
                "chat-t9b",
                &["untrusted".to_owned()],
                calls.conversation_now() - margin - 1_000,
                HOUR_MS,
            )
            .await
            .expect("seeded");
        store.take();
        let stale =
            CallContext::new().with_conversation(Conversation::named("chat-t9b").expect("an id"));
        calls.conversation_activity(&stale).await;
        assert_eq!(store.take(), (1, 1), "a request: (reads, writes)");

        // A direct run in chat-t9c outlasts the margin; chat-t9a is active
        // again just before it delivers.
        let long = Conversation::named("chat-t9c").expect("an id");
        calls
            .seed_conversation(&long, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let long = CallContext::new().with_conversation(long);
        let run_id = calls.start("direct", &long, None).await;
        calls
            .decision_taint(&run_id, Caller::Direct, calls.claim_of(&run_id))
            .await
            .expect("taint");
        clock.advance(2 * margin);
        calls
            .seed_conversation(
                &Conversation::named("chat-t9a").expect("an id"),
                &["untrusted".to_owned()],
            )
            .await
            .expect("seeded");
        calls.conversation_activity(&fresh).await;
        store.take();
        calls
            .finish(
                &run_id,
                calls.claim_of(&run_id),
                RunEnd::Done,
                &CallToolResult::success(Vec::new()),
            )
            .await;
        assert_eq!(
            store.take(),
            (1, 1),
            "a direct call's delivery: (reads, writes)"
        );
    }

    /// The design review of #376: the noted activity is kept for at most
    /// `ACTIVITY_KEPT` (4,096) conversations. At 4,096, a conversation
    /// noted just now is still known. One more and, since every one is
    /// within the margin, the map is cleared: the dropped conversation
    /// costs one read at its next request, and nothing else.
    #[tokio::test]
    async fn gat_005_past_4096_conversations_a_dropped_one_costs_one_read() {
        let store = Arc::new(Counted::default());
        let calls = calls_over(store.clone());
        let conversation = Conversation::named("chat-t10").expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        let named = CallContext::new().with_conversation(conversation);
        calls.conversation_activity(&named).await;
        let now = calls.conversation_now();
        for i in 0..ACTIVITY_KEPT - 1 {
            calls.note_activity(&format!("other-{i}"), now);
        }
        store.take();
        calls.conversation_activity(&named).await;
        assert_eq!(
            store.take(),
            (0, 0),
            "at 4,096 conversations: (reads, writes)"
        );
        calls.note_activity("one-more", now);
        calls.conversation_activity(&named).await;
        assert_eq!(store.take(), (1, 0), "dropped: (reads, writes)");
        calls.conversation_activity(&named).await;
        assert_eq!(store.take(), (0, 0), "noted again: (reads, writes)");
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

    /// R8 of the re-check of #289: a context the front end gave no
    /// conversation has one minted that nobody gets back, so a grant is not
    /// offered for it; a named conversation is offered.
    #[tokio::test]
    async fn app_004_no_conversation_grant_is_offered_on_an_id_nobody_gets_back() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let bare = calls.start("direct", &CallContext::new(), None).await;
        assert_eq!(calls.grant_scopes(&bare), Vec::<String>::new());
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-r8").expect("an id"));
        let run = calls.start("direct", &named, None).await;
        assert_eq!(calls.grant_scopes(&run), ["conversation"]);
    }

    /// N4 of the re-check of #289 at `ca1ab657`: a process journals at most
    /// `MAX_NOTED_INVALID_GRANTS` rows that fail their seal, the last
    /// marked `capped`, and none twice: past the cap, none.
    #[tokio::test]
    async fn app_004_invalid_grant_records_stop_at_the_cap_and_none_repeats() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let run = "run_cap";
        for n in 0..=MAX_NOTED_INVALID_GRANTS {
            calls.note_invalid_grant(run, &format!("grt_{n}")).await;
        }
        calls.note_invalid_grant(run, "grt_0").await;
        calls.journal().flush().await.expect("flush");
        let records: Vec<Value> = calls
            .journal()
            .entries(run)
            .await
            .expect("entries")
            .into_iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::GrantInvalid)
            .map(|entry| entry.data)
            .collect();
        assert_eq!(records.len(), MAX_NOTED_INVALID_GRANTS);
        assert!(
            records[..records.len() - 1]
                .iter()
                .all(|r| r.get("capped").is_none())
        );
        assert_eq!(records[records.len() - 1]["capped"], json!(true));
    }

    /// R8 (d) of the re-check of #289 at `ca1ab657`: a resumed run takes
    /// its stored key as its own conversation only when the run had one,
    /// so a run started with no conversation is offered no `conversation`
    /// grant after a resume.
    #[tokio::test]
    async fn app_004_a_resumed_run_is_offered_its_conversation_only_if_it_had_one() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let claim = calls.take_claim("run_minted");
        calls
            .resume_script(
                "run_minted",
                claim,
                &CallContext::new(),
                Some("conv_minted"),
                false,
                &[],
            )
            .await;
        assert_eq!(calls.grant_scopes("run_minted"), ["run"]);
        let claim = calls.take_claim("run_named");
        calls
            .resume_script(
                "run_named",
                claim,
                &CallContext::new(),
                Some("chat-1"),
                true,
                &[],
            )
            .await;
        assert_eq!(calls.grant_scopes("run_named"), ["run", "conversation"]);
    }

    /// R3 of the re-check of #289, deterministic (choice 3 of the re-check
    /// at `ca1ab657`): a run grant stays when its run is stored to wait for
    /// a person, and leaves the store when the run finishes.
    #[tokio::test]
    async fn app_004_a_run_grant_stays_while_its_run_is_stored_and_goes_when_it_finishes() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let grant = GrantRow {
            grant_id: "grt_1_1".to_owned(),
            approval_id: "apr_1".to_owned(),
            item: 1,
            run_id: "run_r3".to_owned(),
            tool: "gh.create_pull_request".to_owned(),
            constraints: serde_json::Map::new(),
            rules: vec!["prs".to_owned()],
            labels: Vec::new(),
            scope: "run".to_owned(),
            keys: vec!["run_r3".to_owned()],
            expires_at_ms: None,
            approver: "local".to_owned(),
            channel: "terminal".to_owned(),
            created_ms: 0,
            revoked_ms: None,
            revoker: None,
            policy_hash: "p".to_owned(),
            tool_hash: "t".to_owned(),
            mac: String::new(),
        };
        calls.grants.insert_grant(&grant).await.expect("insert");
        let live = async || calls.grants.live_grants(0).await.expect("read").live.len();
        let answer = CallToolResult::success(vec![rmcp::model::ContentBlock::text("waits")]);
        let claim = Some(calls.take_claim("run_r3"));
        calls.suspend_script("run_r3", claim, &answer).await;
        assert_eq!(live().await, 1, "stored to wait, the run's grant went");
        // Its resume claims it again, as a claimer of its row does: the
        // store left nothing of it held here (#396).
        let claim = Some(calls.take_claim("run_r3"));
        calls
            .finish_script("run_r3", claim, RunEnd::Done, &answer, None, None, None)
            .await;
        assert_eq!(live().await, 0, "finished, the run's grant stayed");
    }

    /// A `Calls` with server `svc` offering `refund` (a mock on loopback,
    /// pinned in a lock), an approver, and run `run_id`'s plan approved
    /// with a `run` grant for its one site: the calls, the plan's request
    /// id, its grant's id, and what must outlive the test (the answer on
    /// the merge of main into #396 at `31029d06`).
    async fn approved_plan_grant(
        run_id: &str,
    ) -> (
        Calls,
        String,
        String,
        (
            callgate_testkit::MockServer,
            Box<dyn std::any::Any>,
            tempfile::TempDir,
        ),
    ) {
        use base64::Engine as _;
        use callgate_journal::JournalConfig;
        use callgate_testkit::{MockServer, MockTool, Response};

        let mock = MockServer::builder("svc")
            .tool(
                MockTool::new("refund")
                    .input_schema(
                        json!({"type": "object", "properties": {"n": {"type": "integer"}}}),
                    )
                    .respond(Response::text("refunded")),
            )
            .build();
        let http = mock.serve_http().await.expect("svc on loopback");
        let url = http.url().to_owned();
        let dir = tempfile::tempdir().expect("a directory");
        let config = format!("version = 1\n\n[server.svc]\nurl = {url:?}\n");
        callgate_testkit::home::write_lock(
            &dir.path().join("callgate.toml"),
            &config,
            &[("svc", &mock)],
        );
        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let policy = callgate_policy::Policy::new(Vec::new()).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(journal.clone());
        let dispatcher = Arc::new(
            Dispatcher::new(vec![callgate_mcp::ServerConfig::http("svc", url)])
                .expect("dispatcher"),
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        );
        let calls = Calls::new(
            dispatcher,
            gate,
            journal.clone(),
            vec!["svc".to_owned()],
            RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
            Arc::new(LoadedSecrets::default()),
            Arc::new(
                Pins::load(
                    dir.path().join(callgate_testkit::home::LOCK_FILE),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("the lock"),
            ),
            Arc::new(callgate_schema::InProcess::new()),
        )
        .in_force(in_force)
        .conversations(store.clone(), Duration::from_secs(3600), None)
        .with_approver(Arc::new(Approver::new(Arc::new(engine), journal)));
        // The site, under the policy and the tool's definition as pinned
        // now, so a grant of it can be made.
        let Ok(Lookup::Offered(found, _)) = calls.lookup("svc", "refund").await else {
            panic!("svc offers refund");
        };
        let tool_hash = callgate_catalog::lock::pin(&callgate_catalog::lock::definition(&found));
        let item = crate::approvals::PlanItem {
            asked: crate::approvals::Asked {
                tool: "svc.refund".to_owned(),
                arguments: json!({"n": 1}),
                labels: Vec::new(),
                verdict: "ask".to_owned(),
                rules: vec!["refunds".to_owned()],
                asking: vec!["refunds".to_owned()],
                scopes: vec!["run".to_owned()],
                policy_hash: calls.policy().hash().to_string(),
                tool_hash,
                rule: Some("refunds".to_owned()),
                reason: Some("Refunds need a person.".to_owned()),
                why: Vec::new(),
                sequence: None,
            },
            site: callgate_gate::approvals::PlanSite {
                line: 1,
                column: 1,
                context: "once".to_owned(),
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
        };
        let summary = callgate_gate::approvals::PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        };
        let engine = calls.approver().expect("an approver").engine();
        let now = calls.now_ms();
        let pending = engine
            .request_plan(run_id, vec![item], summary, "print(svc.refund(n=1))\n", now)
            .await
            .expect("requested");
        let run_grant = crate::approvals::AnswerGrant {
            item: 1,
            scope: crate::approvals::AnswerScope::Run,
            constraints: serde_json::Map::new(),
            expires: None,
        };
        engine
            .answer_with_grants(
                &pending.approval_id,
                crate::approvals::Answer::Approve,
                &[run_grant],
                "local",
                "terminal",
                now,
            )
            .await
            .expect("answered");
        let approval_id = pending.approval_id.clone();
        let grant = grant_id(&approval_id, 1);
        (calls, approval_id, grant, (mock, Box::new(http), dir))
    }

    /// The grants of `calls` live now, by id.
    async fn live_grant_ids(calls: &Calls) -> Vec<String> {
        let read = calls
            .grants
            .live_grants(calls.now_ms())
            .await
            .expect("read");
        read.live.into_iter().map(|grant| grant.grant_id).collect()
    }

    /// The `grant` records of run `run_id` in the journal.
    async fn grant_records(calls: &Calls, run_id: &str) -> usize {
        calls
            .journal()
            .entries(run_id)
            .await
            .expect("entries")
            .iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::Grant)
            .count()
    }

    /// The answer on the merge of main into #396 at `31029d06`: a stale
    /// claimer's `make_plan_grants` makes nothing, as `planned` keeps
    /// nothing. With the run ended under the newer claim, which removed its
    /// run grant, the stale claimer leaves no grant of the run; with the
    /// grant revoked, it leaves the row as the revoke left it. Neither
    /// records a second grant.
    #[tokio::test(flavor = "multi_thread")]
    async fn app_004_a_stale_claimer_makes_no_plan_grant() {
        // After the holder's run ended.
        let run = "run_plan_ended";
        let (calls, approval_id, grant, _kept) = approved_plan_grant(run).await;
        let stale = Some(calls.take_claim(run));
        let holder = Some(calls.take_claim(run));
        calls
            .make_plan_grants(run, holder, None, &approval_id)
            .await;
        assert_eq!(
            live_grant_ids(&calls).await,
            std::slice::from_ref(&grant),
            "the holder made none"
        );
        assert_eq!(grant_records(&calls, run).await, 1);
        // Its end, under the holder's claim, ends its run grants.
        calls.end_run_grants(run).await;
        assert!(live_grant_ids(&calls).await.is_empty());
        calls.make_plan_grants(run, stale, None, &approval_id).await;
        assert!(
            live_grant_ids(&calls).await.is_empty(),
            "a stale claimer made a grant for a finished run"
        );
        assert!(!calls.grants.grant_known(&grant).await.expect("read"));
        assert_eq!(
            grant_records(&calls, run).await,
            1,
            "a stale claimer recorded a grant"
        );

        // After a revoke.
        let run = "run_plan_revoked";
        let (calls, approval_id, grant, _kept) = approved_plan_grant(run).await;
        let stale = Some(calls.take_claim(run));
        let holder = Some(calls.take_claim(run));
        calls
            .make_plan_grants(run, holder, None, &approval_id)
            .await;
        assert_eq!(
            live_grant_ids(&calls).await,
            std::slice::from_ref(&grant),
            "the holder made none"
        );
        let now = calls.now_ms();
        assert!(
            calls
                .grants
                .revoke_grant(&grant, "local", now, None)
                .await
                .expect("revoke")
                .is_some()
        );
        calls.make_plan_grants(run, stale, None, &approval_id).await;
        assert!(
            live_grant_ids(&calls).await.is_empty(),
            "the revoked grant is live again"
        );
        assert!(
            calls.grants.grant_known(&grant).await.expect("read"),
            "the revoked row went"
        );
        // Still revoked: no row says it is live.
        assert!(
            calls
                .grants
                .revoke_grant(&grant, "local", now + 1, None)
                .await
                .expect("revoke")
                .is_none()
        );
        assert_eq!(
            grant_records(&calls, run).await,
            1,
            "a stale claimer recorded a grant"
        );
    }

    // --- the single read (ruling 7964021038 on #291) ---------------------------------------

    /// `svc.ping`'s tool, as a server lists it.
    fn ping_tool() -> Tool {
        let mut schema = serde_json::Map::new();
        schema.insert("type".into(), json!("object"));
        Tool::new(
            "ping".to_owned(),
            "Answers pong.".to_owned(),
            Arc::new(schema),
        )
    }

    /// Run `run_id`'s one direct call, of `tool` on `svc`, as `Calls::run`
    /// makes it.
    fn direct_call<'a>(run_id: &'a str, tool: &'a Tool) -> Dispatch<'a> {
        Dispatch {
            run_id,
            seq: SEQUENCE,
            name: "svc.ping",
            server: "svc",
            tool,
            listed_at: None,
            caller: Caller::Direct,
            progress: None,
            pause: None,
            client: None,
            suspend: None,
            resume: None,
            recorded: None,
            paths: None,
        }
    }

    /// `calls_over(store)` with conversation `id` seeded with taint now, its
    /// activity noted, and the store's counts taken: what a request in a
    /// conversation active within the margin finds.
    async fn seeded(store: &Arc<Counted>, id: &str) -> (Calls, CallContext) {
        let calls = calls_over(store.clone());
        let conversation = Conversation::named(id).expect("an id");
        calls
            .seed_conversation(&conversation, &["untrusted".to_owned()])
            .await
            .expect("seeded");
        store.take();
        (calls, CallContext::new().with_conversation(conversation))
    }

    /// The ruling on the merge of main into #291: one statement gives a
    /// conversation's taint and its denials, and a request decides on its
    /// conversation as it was when the request began. A direct call taken
    /// through the gate's path, `begin`, reads its conversation once, at
    /// its start, for both (#373's criterion 1 stands).
    #[tokio::test]
    async fn app_008_a_direct_call_reads_its_conversation_once_for_taint_and_denials() {
        let store = Arc::new(Counted::default());
        let (calls, named) = seeded(&store, "chat-d1").await;
        let tool = ping_tool();
        let arguments = Arc::new(json!({}));
        let paths = Some(calls.read_paths_here(&arguments));
        let run_id = calls.start("direct", &named, None).await;
        let call = Dispatch {
            paths,
            ..direct_call(&run_id, &tool)
        };
        let _decided = calls.begin(call, arguments).await;
        assert_eq!(
            store.take(),
            (1, 0),
            "a direct call, to its decision: (reads, writes)"
        );
    }

    /// #823, #373: what a direct call, made whole by [`Calls::run`], reads
    /// of its conversation up to its refusal. A small one's arguments are
    /// read for protected paths right before its start, so the start's read
    /// is the only one. A large one's are read off the thread, after its
    /// record, and then its conversation once more.
    #[tokio::test]
    async fn gat_005_a_large_direct_call_alone_reads_its_conversation_twice() {
        struct Whole;

        impl direct::Shaper for Whole {
            fn shape(
                &self,
                _calls: &Calls,
                _run_id: &str,
                _name: &str,
                _tool: &Tool,
                result: CallToolResult,
                _from: &CallContext,
            ) -> Shaped {
                Shaped::whole(result)
            }

            fn offers_resume_run(&self) -> bool {
                false
            }
        }

        let large = "x".repeat(1 << 20);
        for (arguments, reads) in [(json!({}), 1), (json!({"pad": large}), 2)] {
            let store = Arc::new(Counted::default());
            let (mut calls, named) = seeded(&store, "chat-d1").await;
            calls.gate = Gate::new(calls.journal().clone())
                .offloading(Arc::new(crate::protected::CheckSlots::of_this_machine()));
            let protected =
                InForce::clone(&calls.policy()).protecting(callgate_gate::ProtectedPaths::new(
                    ["/p/callgate.toml".to_owned()],
                    [],
                    "/p".to_owned(),
                    None,
                ));
            calls.put_in_force(protected);
            let tool = ping_tool();
            let answer = calls
                .run(
                    "direct",
                    "svc.ping",
                    "svc",
                    (&tool, None),
                    arguments,
                    &named,
                    None,
                    &Whole,
                )
                .await;
            // No rule allows it, so nothing is sent.
            assert_eq!(answer.is_error, Some(true), "{answer:?}");
            assert_eq!(store.take().0, reads, "reads of the conversation");
        }
    }

    /// The bounds checks came with, none of which names a path.
    #[derive(Default)]
    struct Bounds(Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl callgate_gate::Offload for Bounds {
        async fn run(&self, asker: &str, _: Arc<dyn callgate_gate::PathCheck>) -> Option<bool> {
            lock(&self.0).push(asker.to_owned());
            Some(false)
        }

        async fn give_back(&self) {}
    }

    /// Row 8 of #815, whose turn a check waits for. A call is bounded by its
    /// session, whatever conversation it names, and a call of a run that
    /// session started with it. Without a session it is bounded by the
    /// conversation the request names; one with neither shares one bound,
    /// since an id minted for the request is not a name.
    #[tokio::test]
    async fn gat_002_815_a_check_is_bounded_by_whom_its_call_is_of() {
        let bounds = Arc::new(Bounds::default());
        let mut calls = calls_over(Arc::new(MemoryStore::new()));
        calls.gate = Gate::new(calls.journal().clone()).offloading(bounds.clone());
        let protected =
            InForce::clone(&calls.policy()).protecting(callgate_gate::ProtectedPaths::new(
                ["/p/callgate.toml".to_owned()],
                [],
                "/p".to_owned(),
                None,
            ));
        calls.put_in_force(protected);
        let tool = ping_tool();
        let stdio = || Some(callgate_mcp::Session::Stdio);
        let http = |id: &str| Some(callgate_mcp::Session::Http(id.to_owned()));
        let named = |id: &str| Conversation::named(id).expect("an id");
        let minted = || Conversation::for_request().expect("randomness");
        // Each group has one bound, and no two groups share one. A
        // conversation may be named as a session is.
        let groups = [
            vec![(stdio(), named("chat-1")), (stdio(), named("chat-2"))],
            vec![(http("a"), named("chat-1")), (http("a"), named("chat-2"))],
            vec![(http("b"), named("chat-1")), (http("b"), minted())],
            vec![(None, named("chat-1")), (None, named("chat-1"))],
            vec![(None, named("chat-2"))],
            vec![(None, named("a"))],
            vec![(None, named("stdio"))],
            vec![(None, minted()), (None, minted())],
        ];
        let mut of = Vec::new();
        for group in groups {
            let mut came = BTreeSet::new();
            for (session, conversation) in &group {
                let mut from = CallContext::new().with_conversation(conversation.clone());
                if let Some(session) = session.clone() {
                    from = from.with_session(session);
                }
                for (mode, caller) in [("direct", Caller::Direct), ("code", Caller::Code)] {
                    let run_id = calls.start(mode, &from, None).await;
                    let call = Dispatch {
                        caller,
                        ..direct_call(&run_id, &tool)
                    };
                    let _decided = calls.begin(call, json!({"pad": "x".repeat(300_000)})).await;
                    let checks = std::mem::take(&mut *lock(&bounds.0));
                    assert_eq!(checks.len(), 1, "{group:?}: {mode}: {checks:?}");
                    came.extend(checks);
                    // The preview of a script's site, in the same run.
                    let site = Call::new("svc.ping", json!({"pad": "x".repeat(300_000)}));
                    let none = Unknowns::default();
                    let read = calls
                        .read_sites(&calls.policy(), &[(&site, &none)], &run_id)
                        .await;
                    assert_eq!(read.len(), 1);
                    let checks = std::mem::take(&mut *lock(&bounds.0));
                    assert_eq!(checks.len(), 1, "{group:?}: a preview: {checks:?}");
                    came.extend(checks);
                }
            }
            assert_eq!(came.len(), 1, "{group:?} has several bounds: {came:?}");
            of.extend(came);
        }
        let different: BTreeSet<&String> = of.iter().collect();
        assert_eq!(different.len(), of.len(), "a bound is shared: {of:?}");
    }

    /// Each request and notification a front end takes, as the run it would
    /// start, and whom that run's checks for protected paths are bounded by.
    struct Askers {
        calls: Calls,
        came: Mutex<Vec<String>>,
    }

    impl std::fmt::Debug for Askers {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Askers")
        }
    }

    #[async_trait::async_trait]
    impl callgate_mcp::Surface for Askers {
        async fn list_tools(&self) -> Result<Vec<Tool>, rmcp::ErrorData> {
            Ok(Vec::new())
        }

        async fn call_tool(
            &self,
            _request: rmcp::model::CallToolRequestParams,
            _from: &CallContext,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            Err(rmcp::ErrorData::invalid_request("no tools", None))
        }

        async fn activity(&self, from: &CallContext) {
            let run_id = self.calls.start("direct", from, None).await;
            let asker = self.calls.asker_of(&run_id);
            lock(&self.came).push(asker);
        }
    }

    /// #815 (8275719919), rows 1, 2 and 4, over HTTP: two checks take one
    /// slot past the second count when they have one asker, and two when
    /// they have two (`protected::slots`). 2026-07-28 requests have the
    /// conversation they name, whatever `Mcp-Session-Id` they carry, and
    /// one asker when they name none; a 2025-11-25 session's requests have
    /// their session.
    #[tokio::test]
    async fn gat_002_815_requests_over_http_are_bounded_by_session_or_named_conversation() {
        let askers = Arc::new(Askers {
            calls: calls_over(Arc::new(MemoryStore::new())),
            came: Mutex::default(),
        });
        let front = callgate_mcp::FrontEnd::with_surface(askers.clone())
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");
        let client = reqwest::Client::new();
        let post = async |revision: &str, headers: &[(&str, &str)], body: Value| {
            let mut request = client
                .post(front.url())
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", revision)
                .header("mcp-method", body["method"].as_str().expect("a method"))
                .body(body.to_string());
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let answer = request.send().await.expect("post");
            let session = answer.headers().get("mcp-session-id").cloned();
            let (status, answer) = (answer.status(), answer.text().await);
            assert!(status.is_success(), "{status}: {answer:?}");
            session.map(|id| id.to_str().expect("text").to_owned())
        };
        let stateless = async |id: &str, conversation: Option<&str>| {
            let mut meta = json!({
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {}});
            if let Some(named) = conversation {
                meta[callgate_mcp::CONVERSATION_META_KEY] = json!(named);
            }
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list",
                              "params": {"_meta": meta}});
            post("2026-07-28", &[("mcp-session-id", id)], body).await;
            let mut came = std::mem::take(&mut *lock(&askers.came));
            assert_eq!(came.len(), 1, "{came:?}");
            came.remove(0)
        };
        let none = stateless("a", None).await;
        assert_eq!(stateless("b", None).await, none, "neither names one");
        let chat = stateless("a", Some("chat-1")).await;
        assert_eq!(
            stateless("b", Some("chat-1")).await,
            chat,
            "one conversation"
        );
        let other = stateless("a", Some("chat-2")).await;
        assert_eq!(
            BTreeSet::from([&none, &chat, &other]).len(),
            3,
            "{none:?}, {chat:?}, {other:?}"
        );

        let mut sessions = Vec::new();
        for _ in 0..2 {
            let start = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "raw", "version": "1"}}});
            let id = post("2025-11-25", &[], start).await.expect("a session id");
            let started = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
            post("2025-11-25", &[("mcp-session-id", &id)], started).await;
            let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
            for named in ["chat-1", "chat-2"] {
                let headers = [
                    ("mcp-session-id", id.as_str()),
                    (callgate_mcp::CONVERSATION_HEADER, named),
                ];
                post("2025-11-25", &headers, list.clone()).await;
            }
            let came: BTreeSet<String> = std::mem::take(&mut *lock(&askers.came))
                .into_iter()
                .collect();
            assert_eq!(came.len(), 1, "one session: {came:?}");
            sessions.extend(came);
        }
        sessions.extend([none, chat, other]);
        let different: BTreeSet<&String> = sessions.iter().collect();
        assert_eq!(different.len(), 5, "{sessions:?}");
        front.shutdown().await.expect("shut down");
    }

    /// #823: the read at a direct call's start is its decision's only when
    /// the call's arguments were read for protected paths before it. Where
    /// they were not, or the paths protected changed since, they are read
    /// for the paths protected now, and then the conversation is read again.
    #[tokio::test]
    async fn gat_005_a_start_read_older_than_the_path_check_is_not_decided_with() {
        for how in ["not checked before", "the protected paths changed"] {
            let store = Arc::new(Counted::default());
            let (calls, named) = seeded(&store, "chat-d1").await;
            let tool = ping_tool();
            let arguments = Arc::new(json!({"path": "/p/callgate.toml"}));
            let paths = match how {
                "not checked before" => None,
                _ => Some(calls.read_paths_here(&arguments)),
            };
            let run_id = calls.start("direct", &named, None).await;
            let protected =
                InForce::clone(&calls.policy()).protecting(callgate_gate::ProtectedPaths::new(
                    ["/p/callgate.toml".to_owned()],
                    [],
                    "/p".to_owned(),
                    None,
                ));
            calls.put_in_force(protected);
            let call = Dispatch {
                paths,
                ..direct_call(&run_id, &tool)
            };
            let decided = calls.begin(call, arguments).await;
            assert_eq!(store.take(), (2, 0), "{how}: (reads, writes)");
            let Started::Begun(begun) = decided else {
                panic!("{how}: ended before its decision");
            };
            let Outcome::Denied(decision) = &begun.outcome else {
                panic!("{how}: {:?}", begun.outcome);
            };
            assert_eq!(decision.code.as_deref(), Some("protected_path"), "{how}");
        }
    }

    // --- GAT-009: one value per decision ------------------------------------------------

    /// A policy whose one rule allows `svc.ping` only with the sink label
    /// `label`, which its own `[[label]]` entry gives the tool.
    fn allowed_only_as(label: &str) -> InForce {
        let text = format!(
            "version = 1\n\n[server.svc]\ncommand = \"true\"\n\n\
             [[label]]\ntools = [\"svc.ping\"]\nadd = [\"{label}\"]\n\n\
             [[rule]]\nid = \"{label}-only\"\nwhen = '\"{label}\" in tool.sinks'\nverdict = \"allow\"\n"
        );
        let loaded = crate::config::load(std::path::Path::new("callgate.toml"), text.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers)
    }

    /// GAT-009 (the read of the rows, 8208998803): a decision takes one
    /// value of the policy, so the rules of one policy never meet the labels
    /// of another. Here each read of the policy puts the other value in
    /// force: a decision that read it twice would meet the other's labels,
    /// and its call would be denied, since each rule allows only with its
    /// own policy's label.
    #[tokio::test]
    async fn gat_009_a_decision_never_meets_the_labels_of_another_policy() {
        let (egress, write) = (allowed_only_as("egress"), allowed_only_as("write"));
        let rule_of = [
            (egress.hash().to_string(), "egress-only"),
            (write.hash().to_string(), "write-only"),
        ];
        let calls = calls_over(Arc::new(MemoryStore::new())).in_force(egress);
        *lock(&calls.swap_on_read) = Some(Arc::new(write));
        let tool = ping_tool();
        let mut decided_under = BTreeSet::new();
        for _ in 0..6 {
            let run_id = calls.start("direct", &CallContext::new(), None).await;
            let begun = match calls.begin(direct_call(&run_id, &tool), json!({})).await {
                Started::Begun(begun) => begun,
                Started::Ended(end) => panic!("ended before its decision: {end:?}"),
            };
            let Outcome::Allowed(permit) = &begun.outcome else {
                panic!("not allowed: {:?}", begun.outcome);
            };
            let hash = &begun.policy_hash;
            let rule = rule_of
                .iter()
                .find(|(known, _)| known == hash)
                .map(|(_, rule)| *rule)
                .unwrap_or_else(|| panic!("decided under neither policy: {hash}"));
            assert_eq!(permit.rules(), [rule], "decided under {hash}");
            decided_under.insert(hash.clone());
        }
        assert_eq!(decided_under.len(), 2, "each read did not swap the policy");
    }

    /// GAT-009 (the second note of the reviewer's read 8233240177, ruling
    /// 8233327618): a run let go here, by its release or by a newer claim,
    /// drops its plan's hash with its plan, as the run's end does.
    #[tokio::test]
    async fn gat_009_a_run_let_go_keeps_no_hash_of_its_plan() {
        for how in ["released", "claimed again"] {
            let calls = calls_over(Arc::new(MemoryStore::new()));
            let run_id = calls.start("code", &CallContext::new(), None).await;
            let claim = calls.claim_of(&run_id).expect("the run's claim");
            calls.planned(&run_id, Some(claim), "apr_plan");
            lock(&calls.plan_hashes).insert("apr_plan".to_owned(), "a hash".to_owned());
            if how == "released" {
                assert!(calls.release(&run_id, Some(claim)), "{how}: not released");
            } else {
                calls.take_claim(&run_id);
            }
            assert_eq!(calls.plan_of(&run_id), None, "{how}: its plan is kept");
            assert!(
                !lock(&calls.plan_hashes).contains_key("apr_plan"),
                "{how}: its plan's hash is kept"
            );
        }
    }

    // --- GAT-009: what a resumed call's approval counts for ------------------------------

    /// Approval requests in memory. With `fail_at` at `n`, the `n`th read of
    /// a request from then on fails, once; at 0, none does.
    struct FailsARead {
        inner: MemoryStore,
        fail_at: Mutex<u64>,
    }

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for FailsARead {
        async fn insert_approval(
            &self,
            row: &callgate_journal::ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }
        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            let left = std::mem::take(&mut *lock(&self.fail_at));
            *lock(&self.fail_at) = left.saturating_sub(1);
            if left == 1 {
                return Err(callgate_journal::StoreError::new(
                    "this read of a request fails",
                ));
            }
            self.inner.approval(id).await
        }
        async fn decide_approval(
            &self,
            row: &callgate_journal::ApprovalRow,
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
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }
        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            self.inner.close_approval(id, now).await
        }
        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }
        async fn note_delivery_failure(
            &self,
            id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner.note_delivery_failure(id, channel, cap).await
        }
        async fn delivery_failures(
            &self,
            id: &str,
        ) -> Result<BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(id).await
        }
    }

    /// A policy of `rules`: each one's id, condition and verdict.
    fn policy_of(rules: &[(&str, &str, &str)]) -> InForce {
        let mut text = "version = 1\n\n[server.svc]\ncommand = \"true\"\n".to_owned();
        for (id, when, verdict) in rules {
            text.push_str(&format!(
                "\n[[rule]]\nid = \"{id}\"\nwhen = '{when}'\nverdict = \"{verdict}\"\n"
            ));
        }
        let loaded = crate::config::load(std::path::Path::new("callgate.toml"), text.as_bytes())
            .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
        InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers)
    }

    /// Calls under a policy of `rules`, whose asks go to a person, and the
    /// store of their requests.
    fn asking_calls(rules: &[(&str, &str, &str)]) -> (Calls, Arc<FailsARead>) {
        use base64::Engine as _;

        let calls = calls_over(Arc::new(MemoryStore::new())).in_force(policy_of(rules));
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let requests = Arc::new(FailsARead {
            inner: MemoryStore::new(),
            fail_at: Mutex::default(),
        });
        let journal = calls.journal.clone();
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            requests.clone(),
            journal.clone(),
            Duration::from_secs(60),
        );
        let mut calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal)));
        calls.gate = calls.gate.approvals(true);
        (calls, requests)
    }

    /// A direct `svc.ping` that asked, under a policy of `rules`, and whose
    /// request, which shows the rule `refunds`, a person approved: the
    /// calls, their requests, the run and the request.
    async fn approved_under(
        rules: &[(&str, &str, &str)],
        context: &CallContext,
    ) -> (Calls, Arc<FailsARead>, String, String) {
        approved_with(rules, context, json!({})).await
    }

    /// [`approved_under`], the call's arguments `arguments`.
    async fn approved_with(
        rules: &[(&str, &str, &str)],
        context: &CallContext,
        arguments: Value,
    ) -> (Calls, Arc<FailsARead>, String, String) {
        let (calls, requests) = asking_calls(rules);
        let run_id = calls.start("direct", context, None).await;
        let tool = ping_tool();
        let begun = match calls
            .begin(direct_call(&run_id, &tool), arguments.clone())
            .await
        {
            Started::Begun(begun) => begun,
            Started::Ended(end) => panic!("ended before its decision: {end:?}"),
        };
        let Outcome::NeedsApproval(ticket) = &begun.outcome else {
            panic!("it does not ask: {:?}", begun.outcome);
        };
        assert_eq!(begun.asking, ["refunds"]);
        let asked = crate::approvals::Asked {
            tool: begun.namespaced.clone(),
            arguments,
            labels: Vec::new(),
            verdict: "ask".to_owned(),
            rules: ticket.decision().rules.clone(),
            asking: begun.asking.clone(),
            scopes: Vec::new(),
            policy_hash: begun.policy_hash.clone(),
            tool_hash: begun.tool_hash.clone(),
            rule: Some("refunds".to_owned()),
            reason: None,
            why: Vec::new(),
            sequence: Some(SEQUENCE),
        };
        drop(begun);
        let engine = calls.approver().expect("an approver").engine();
        let now = engine.now_ms();
        let request = engine
            .request(&run_id, crate::approvals::Kind::Call, vec![asked], now)
            .await
            .expect("requested");
        let answer = crate::approvals::Answer::Approve;
        engine
            .answer(&request.approval_id, answer, "local", "terminal", now)
            .await
            .expect("approved");
        (calls, requests, run_id, request.approval_id)
    }

    /// [`direct_call`] of run `run_id`, resumed with its request `asked`.
    fn resumed_call<'a>(run_id: &'a str, tool: &'a Tool, asked: &'a str) -> Dispatch<'a> {
        Dispatch {
            resume: Some(asked),
            ..direct_call(run_id, tool)
        }
    }

    /// The decisions of run `run_id`, in order.
    async fn decisions_of(calls: &Calls, run_id: &str) -> Vec<Value> {
        calls.journal().flush().await.expect("flushed");
        let entries = calls.journal().entries(run_id).await.expect("the records");
        entries
            .into_iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::Decision)
            .map(|entry| entry.data)
            .collect()
    }

    /// How `begun` is resolved; or, when a person is asked about it, the
    /// request, which nobody answers.
    async fn resolved_or_asked<'a>(
        calls: &Calls,
        requests: &FailsARead,
        begun: Begun<'a>,
    ) -> Result<Resolved<'a>, Box<callgate_journal::ApprovalRow>> {
        let request = async {
            loop {
                let pending = callgate_journal::ApprovalStore::pending_approvals(requests, 0)
                    .await
                    .expect("read");
                if let Some(request) = pending.into_iter().next() {
                    return request;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::select! {
                resolved = calls.resolve(begun, None) => Ok(resolved),
                request = request => Err(Box::new(request)),
            }
        })
        .await
        .expect("an end, or a request, in time")
    }

    /// GAT-009 (finding 6 of the read 8233240177; 8233259209): a resumed
    /// call whose request the store fails to read once was shown nothing,
    /// so its approval counts for no rule. The request shows `refunds`; the
    /// policy in force at the resume has `second` ask too. Whichever one of
    /// the resume's reads of the request fails, the call is not allowed on
    /// that answer: it asks again, with `second` shown, or it is refused.
    /// The failed read that the ruling is about, the one of what the request
    /// was shown with, asks again.
    ///
    /// The mutant: what the person was shown, taken from the policy in force
    /// when the request cannot be read.
    #[tokio::test]
    async fn gat_009_a_request_that_cannot_be_read_was_shown_nothing() {
        let refunds = ("refunds", "true", "ask");
        let tool = ping_tool();
        let mut asked_again = Vec::new();
        for nth in 1..=4 {
            let (calls, requests, run_id, first) =
                approved_under(&[refunds], &CallContext::new()).await;
            calls.put_in_force(policy_of(&[refunds, ("second", "true", "ask")]));
            *lock(&requests.fail_at) = nth;
            let begun = match calls
                .begin(resumed_call(&run_id, &tool, &first), json!({}))
                .await
            {
                Started::Begun(begun) => begun,
                Started::Ended(end) => panic!("read {nth}: ended before its decision: {end:?}"),
            };
            let ended = match resolved_or_asked(&calls, &requests, *begun).await {
                Ok(resolved) => Some(resolved),
                Err(request) => {
                    assert_ne!(request.approval_id, first);
                    assert_eq!(
                        request.items[0].detail["asking"],
                        json!(["refunds", "second"]),
                        "read {nth}: {request:?}"
                    );
                    asked_again.push(nth);
                    None
                }
            };
            let decisions = decisions_of(&calls, &run_id).await;
            assert!(
                !matches!(ended, Some(Resolved::Ready(_))),
                "read {nth} of the request failed, and the call is allowed on an answer that \
                 never covered `second`: {decisions:#?}"
            );
            assert!(
                decisions.iter().all(|d| d["verdict"] != "allow"),
                "read {nth}: {decisions:#?}"
            );
        }
        // The first read, of whether the request was refused, has no part in
        // what it was shown with; the second is that read.
        assert!(
            asked_again.contains(&2),
            "asked again only after the failed reads {asked_again:?}"
        );
    }

    /// A `svc.ping` asked about under a first policy, resumed under a second
    /// that asks too, and the first put back before its answer is taken: how
    /// it was resolved, its run's decisions, and the first policy's hash. The
    /// first policy also denies a call of a conversation that has read `pii`,
    /// which, when `tainted`, this one's has since the request.
    async fn first_policy_put_back(tainted: bool) -> (Option<CallEnd>, Vec<Value>, String) {
        let first_rules = [
            ("refunds", "true", "ask"),
            ("no-pii", "conv.seen(\"pii\")", "deny"),
        ];
        let tool = ping_tool();
        let conversation = Conversation::named("chat-7").expect("an id");
        let context = CallContext::new().with_conversation(conversation.clone());
        let (calls, _requests, run_id, request) = approved_under(&first_rules, &context).await;
        let first = calls.policy().hash().to_string();
        calls.put_in_force(policy_of(&[("second", "true", "ask")]));
        if tainted {
            calls
                .seed_conversation(&conversation, &["pii".to_owned()])
                .await
                .expect("another run's taint");
        }
        let begun = match calls
            .begin(resumed_call(&run_id, &tool, &request), json!({}))
            .await
        {
            Started::Begun(begun) => begun,
            Started::Ended(end) => panic!("ended before its decision: {end:?}"),
        };
        assert_ne!(begun.policy_hash, first, "the second policy decided it");
        assert!(matches!(begun.outcome, Outcome::NeedsApproval(_)));
        calls.put_in_force(policy_of(&first_rules));
        let ended = match calls.resolve(*begun, None).await {
            Resolved::Ended(end) => Some(end),
            Resolved::Ready(_) => None,
        };
        (ended, decisions_of(&calls, &run_id).await, first)
    }

    /// #815: a call decided again when its answer is taken, since the policy
    /// and the protected paths changed, has its arguments read again in the
    /// turn of whoever it is of, as its first read was.
    #[tokio::test]
    async fn gat_002_815_a_read_after_an_approval_waits_for_its_own_askers_turn() {
        let rules = [("refunds", "true", "ask")];
        let arguments = json!({"pad": "x".repeat(300_000)});
        let context =
            CallContext::new().with_conversation(Conversation::named("chat-7").expect("an id"));
        let (mut calls, _requests, run_id, request) =
            approved_with(&rules, &context, arguments.clone()).await;
        let bounds = Arc::new(Bounds::default());
        calls.gate = Gate::new(calls.journal().clone())
            .approvals(true)
            .offloading(bounds.clone());
        let protecting = |policy: InForce, file: &str| {
            let files = [file.to_owned()];
            policy.protecting(callgate_gate::ProtectedPaths::new(
                files,
                [],
                "/p".to_owned(),
                None,
            ))
        };
        let second = policy_of(&[("second", "true", "ask")]);
        calls.put_in_force(protecting(second, "/p/callgate.toml"));
        let tool = ping_tool();
        let begun = match calls
            .begin(resumed_call(&run_id, &tool, &request), arguments)
            .await
        {
            Started::Begun(begun) => begun,
            Started::Ended(end) => panic!("ended before its decision: {end:?}"),
        };
        let first = std::mem::take(&mut *lock(&bounds.0));
        assert_eq!(first, [calls.asker_of(&run_id)], "at its decision");
        calls.put_in_force(protecting(policy_of(&rules), "/p/other.toml"));
        let _resolved = calls.resolve(*begun, None).await;
        let again = std::mem::take(&mut *lock(&bounds.0));
        assert_eq!(again, first, "when its answer is taken");
        assert_ne!(first, [""], "the conversation it names bounds it");
    }

    /// #846: the arguments read again after an approval are held to the third
    /// count as at the first read. The paths protected changed while the
    /// request waited, and for those the same text costs more: one that
    /// reaches the count is made, and one a byte longer is refused, with a
    /// person's approval in hand.
    #[tokio::test]
    async fn gat_002_846_a_read_after_an_approval_is_refused_past_the_third_count() {
        const COUNT: u64 = 400_000;
        let paths = |dirs: usize| {
            callgate_gate::ProtectedPaths::new(
                ["/p/callgate.toml".to_owned()],
                (0..dirs).map(|i| format!("/p/dir-{i}/state")),
                "/p".to_owned(),
                None,
            )
        };
        let pad = |len: usize| json!({"pad": "quartz%state/".repeat(len / 13 + 1)[..len]});
        let units = |paths: &callgate_gate::ProtectedPaths, len| {
            let units = callgate_gate::protected::Units::up_to(u64::MAX);
            assert_eq!(paths.named_within(&pad(len), &units), Some(false));
            units.done()
        };
        let (few, many) = (paths(1), paths(64));
        let (mut under, mut over) = (1, 100_000);
        assert!(units(&many, over) > COUNT);
        while over - under > 1 {
            let middle = usize::midpoint(under, over);
            if units(&many, middle) > COUNT {
                over = middle;
            } else {
                under = middle;
            }
        }
        let (near, beyond) = (units(&many, under), units(&many, over));
        // One byte can make a path, which is held against each directory.
        assert!(
            beyond - near < COUNT / 50,
            "{near} and {beyond} units: the pair is no edge"
        );
        assert!(units(&few, over) < COUNT, "the first read ends under it");
        for (len, refused) in [(under, false), (over, true)] {
            let rules = [("refunds", "true", "ask")];
            let (mut calls, _requests, run_id, request) =
                approved_with(&rules, &CallContext::new(), pad(len)).await;
            calls.gate = Gate::new(calls.journal().clone())
                .approvals(true)
                .checking_up_to(COUNT);
            calls.put_in_force(policy_of(&[("second", "true", "ask")]).protecting(few.clone()));
            let tool = ping_tool();
            let begun = match calls
                .begin(resumed_call(&run_id, &tool, &request), pad(len))
                .await
            {
                Started::Begun(begun) => begun,
                Started::Ended(end) => panic!("ended before its decision: {end:?}"),
            };
            calls.put_in_force(policy_of(&rules).protecting(many.clone()));
            let resolved = calls.resolve(*begun, None).await;
            let decisions = decisions_of(&calls, &run_id).await;
            let last = decisions.last().expect("a decision");
            let ready = matches!(resolved, Resolved::Ready(_));
            assert_eq!(ready, !refused, "{len} bytes: {decisions:#?}");
            if refused {
                assert_eq!(last["verdict"], "deny", "{len} bytes: {last}");
                assert_eq!(last["code"], "arguments_too_costly", "{last}");
                assert_eq!(last["reason"], PathsRefusal::TooCostly.reason(), "{last}");
            } else {
                assert_eq!(last["code"], Value::Null, "{len} bytes: {last}");
            }
        }
    }

    /// GAT-009 (finding 7 of the read 8233240177; the ruling 8233327618): an
    /// approval counts without a new decision only when the policy the
    /// person was shown, the policy the call was decided under and the
    /// policy in force when the answer is taken are one. Here the first and
    /// the last are, and the call was decided under another: the policy in
    /// force decides it again, with the taint its conversation has now, and
    /// its `deny` holds.
    ///
    /// The mutant: the comparison without the hash of the ticket's own
    /// decision.
    #[tokio::test]
    async fn gat_009_a_policy_put_back_can_deny_a_resumed_call() {
        let (ended, decisions, first) = first_policy_put_back(true).await;
        assert!(
            matches!(ended, Some(CallEnd::Denied(_))),
            "the policy in force denies it, and it did not end denied: {decisions:#?}"
        );
        let last = decisions.last().expect("a decision");
        assert_eq!(last["verdict"], "deny", "{decisions:#?}");
        assert_eq!(last["policy_hash"], first, "{decisions:#?}");
    }

    /// The same, when the first policy asks still: the approval counts, and
    /// the record names that policy's rules with its hash, never the second
    /// policy's. The same mutant.
    #[tokio::test]
    async fn gat_009_a_policy_put_back_allows_a_resumed_call_by_its_own_rules() {
        let (ended, decisions, first) = first_policy_put_back(false).await;
        assert!(ended.is_none(), "{ended:?}: {decisions:#?}");
        let last = decisions.last().expect("a decision");
        assert_eq!(last["verdict"], "allow", "{decisions:#?}");
        assert_eq!(last["policy_hash"], first, "{decisions:#?}");
        assert_eq!(
            last["rules"],
            json!(["refunds"]),
            "one policy's hash on another's rules: {decisions:#?}"
        );
    }

    /// GAT-009 (point 2 of the ruling 8237029298): an approval given under
    /// another policy is decided again under one value, read once: its rules
    /// never meet the labels of another, and its record names its hash. The
    /// call is asked about under a first policy. When its answer is taken,
    /// each read of the policy puts another of two values in force. Each of
    /// the two asks only with the label its own entry gives the tool, so a
    /// decision that read the policy twice would match no rule and be
    /// denied.
    ///
    /// The mutant: the labels of the decision made again taken from the
    /// policy in force then, not from the value the answer was taken under.
    #[tokio::test]
    async fn gat_009_an_approval_decided_again_never_meets_the_labels_of_another_policy() {
        /// `svc.ping` has the one label `label`, and is asked about by
        /// `refunds`, which the person was shown, only with it.
        fn asked_only_as(label: &str) -> InForce {
            let text = format!(
                "version = 1\n\n[server.svc]\ncommand = \"true\"\n\n\
                 [[label]]\ntools = [\"svc.ping\"]\nadd = [\"{label}\"]\n\n\
                 [[rule]]\nid = \"refunds\"\nwhen = '\"{label}\" in tool.sinks'\nverdict = \"ask\"\n\n\
                 [[rule]]\nid = \"{label}-only\"\nwhen = '\"{label}\" in tool.sinks'\nverdict = \"allow\"\n"
            );
            let loaded =
                crate::config::load(std::path::Path::new("callgate.toml"), text.as_bytes())
                    .unwrap_or_else(|problems| panic!("the config: {problems:?}"));
            InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers)
        }

        let tool = ping_tool();
        for (taken, next) in [("egress", "write"), ("write", "egress")] {
            let (calls, _requests, run_id, request) =
                approved_under(&[("refunds", "true", "ask")], &CallContext::new()).await;
            let shown_under = calls.policy().hash().to_string();
            let begun = match calls
                .begin(resumed_call(&run_id, &tool, &request), json!({}))
                .await
            {
                Started::Begun(begun) => begun,
                Started::Ended(end) => panic!("ended before its decision: {end:?}"),
            };
            let value = asked_only_as(taken);
            let hash = value.hash().to_string();
            calls.put_in_force(value);
            *lock(&calls.swap_on_read) = Some(Arc::new(asked_only_as(next)));
            let resolved = calls.resolve(*begun, None).await;

            let decisions = decisions_of(&calls, &run_id).await;
            assert!(
                matches!(resolved, Resolved::Ready(_)),
                "{taken}, then {next}: the approval does not count: {decisions:#?}"
            );
            let last = decisions.last().expect("a decision");
            assert_eq!(last["verdict"], "allow", "{decisions:#?}");
            assert_eq!(last["policy_hash"], hash, "{decisions:#?}");
            assert_eq!(last["asked_policy_hash"], shown_under, "{decisions:#?}");
            let mut rules = [format!("{taken}-only"), "refunds".to_owned()];
            rules.sort();
            assert_eq!(last["rules"], json!(rules), "{decisions:#?}");
            let labels: Vec<&Value> = last["labels"]
                .as_array()
                .expect("the labels")
                .iter()
                .map(|used| &used["label"])
                .collect();
            assert_eq!(labels, [taken], "{decisions:#?}");
        }
    }

    /// GAT-009 (the ruling 8234564903): a decision that a site of the run's
    /// approved plan answers names the hash the plan was shown under,
    /// whenever that is not the hash in force. A plan is approved under one
    /// policy, and another that asks by the same rule is in force when its
    /// script calls. The store fails the read of the plan's hash once: no
    /// site answers that call, so a person is asked, and the site is not
    /// spent. Nothing is kept of the failure: the next call reads again, and
    /// the site answers it, with both hashes.
    ///
    /// The mutant: a site that answers although the plan's hash was not read.
    #[tokio::test]
    async fn gat_009_a_plan_whose_hash_cannot_be_read_answers_no_call() {
        let refunds = ("refunds", "true", "ask");
        let (calls, requests) = asking_calls(&[refunds]);
        let shown_under = calls.policy().hash().to_string();
        let tool = ping_tool();
        let run_id = calls.start("code", &CallContext::new(), None).await;
        let claim = Some(calls.take_claim(&run_id));
        let item = crate::approvals::PlanItem {
            asked: crate::approvals::Asked {
                tool: "svc.ping".to_owned(),
                arguments: json!({}),
                labels: Vec::new(),
                verdict: "ask".to_owned(),
                rules: vec!["refunds".to_owned()],
                asking: vec!["refunds".to_owned()],
                scopes: Vec::new(),
                policy_hash: shown_under.clone(),
                tool_hash: callgate_catalog::lock::pin(&callgate_catalog::lock::definition(&tool)),
                rule: Some("refunds".to_owned()),
                reason: None,
                why: Vec::new(),
                sequence: None,
            },
            site: callgate_gate::approvals::PlanSite {
                line: 1,
                column: 1,
                context: "once".to_owned(),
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
        };
        let summary = callgate_gate::approvals::PlanSummary {
            sites_total: 1,
            sites_shown: 1,
            unresolved: 0,
        };
        let engine = calls.approver().expect("an approver").engine();
        let now = engine.now_ms();
        let plan = engine
            .request_plan(&run_id, vec![item], summary, "svc.ping()\n", now)
            .await
            .expect("requested")
            .approval_id;
        let answer = crate::approvals::Answer::Approve;
        engine
            .answer(&plan, answer, "local", "terminal", now)
            .await
            .expect("approved");
        calls.planned(&run_id, claim, &plan);
        let other = ("no-pii", "conv.seen(\"pii\")", "deny");
        calls.put_in_force(policy_of(&[refunds, other]));
        let in_force = calls.policy().hash().to_string();
        assert_ne!(in_force, shown_under);

        *lock(&requests.fail_at) = 1;
        for seq in 1..=2 {
            let dispatch = Dispatch {
                caller: Caller::Code,
                seq,
                ..direct_call(&run_id, &tool)
            };
            let begun = match calls.begin(dispatch, json!({})).await {
                Started::Begun(begun) => begun,
                Started::Ended(end) => panic!("call {seq} ended before its decision: {end:?}"),
            };
            let resolved = if seq == 1 {
                resolved_or_asked(&calls, &requests, *begun).await
            } else {
                assert_eq!(*lock(&requests.fail_at), 0, "the read did not fail");
                Ok(calls.resolve(*begun, None).await)
            };
            let decisions = decisions_of(&calls, &run_id).await;
            for allow in decisions.iter().filter(|d| d["verdict"] == "allow") {
                assert_eq!(
                    allow["asked_policy_hash"], shown_under,
                    "allowed by the plan, whose hash it does not name: {decisions:#?}"
                );
            }
            let last = decisions.last().expect("a decision");
            assert_eq!(last["policy_hash"], in_force, "{decisions:#?}");
            if seq == 1 {
                let asked = resolved.err().expect("a person is asked about the call");
                assert_eq!(asked.kind, "call", "{asked:?}");
                assert_eq!(last["verdict"], "ask", "{decisions:#?}");
            } else {
                assert!(matches!(resolved, Ok(Resolved::Ready(_))), "{decisions:#?}");
                assert_eq!(last["verdict"], "allow", "{decisions:#?}");
                assert_eq!(last["approval_id"], plan, "{decisions:#?}");
            }
        }
    }

    /// The same ruling for a new script: the read at its start gives the
    /// denials `refused_script` checks, so the script reads its
    /// conversation once before it runs.
    #[tokio::test]
    async fn app_008_a_new_script_reads_its_conversation_once_for_taint_and_denials() {
        let store = Arc::new(Counted::default());
        let (calls, named) = seeded(&store, "chat-d2").await;
        let run_id = calls.start("code", &named, None).await;
        assert!(
            calls.refused_script(&run_id).await.is_none(),
            "a script in a conversation with no denials was refused"
        );
        assert_eq!(
            store.take(),
            (1, 0),
            "a new script, to its start: (reads, writes)"
        );
    }

    /// The rule of that ruling, pinned so that nobody reads it as a bug: a
    /// denial another request records after this request's start read is
    /// not counted by this request, and is counted by the next one. The
    /// limit is 2 and the policy allows `svc.ping`. The conversation has
    /// one denial when the request starts; another request's denial
    /// (`svc.b`) is recorded before its call is decided. Decided on its
    /// start read (one denial), the call passes the gate, where a fresh
    /// read (two) would refuse it, and being allowed it adds no denial of
    /// its own: the next request's `too_many_denials` rests on `svc.b`'s
    /// denial alone (the tester's review of `dd44947f` on #291).
    #[tokio::test]
    async fn app_008_a_denial_recorded_after_a_requests_start_counts_from_the_next_request() {
        use callgate_policy::{Rule, Verdict};

        let store = Arc::new(Counted::default());
        let calls = calls_over_with(
            store.clone(),
            Arc::new(crate::clock::SystemClock),
            vec![Rule::new("allow-ping", Verdict::Allow).tools(["svc.ping"])],
        )
        .denials_per_conversation(2);
        let conversation = Conversation::named("chat-d3").expect("an id");
        let key = calls.conversation_key(&conversation);
        let ttl = calls.conversation_ttl_ms;
        store
            .inner
            .add_conversation_denial(&key, "svc.a", calls.conversation_now(), ttl)
            .await
            .expect("the first denial");
        let named = CallContext::new().with_conversation(conversation);
        let tool = ping_tool();
        let arguments = Arc::new(json!({}));
        let paths = Some(calls.read_paths_here(&arguments));

        let run_id = calls.start("direct", &named, None).await;
        store
            .inner
            .add_conversation_denial(&key, "svc.b", calls.conversation_now(), ttl)
            .await
            .expect("another request's denial, after this one's start");
        // Decided on one denial, the call is allowed and goes on to its
        // dispatch: these `Calls` have no server, so it fails there
        // (`internal_error`), which no conversation counts.
        let call = Dispatch {
            paths,
            ..direct_call(&run_id, &tool)
        };
        let first = calls.call(call, arguments, Shaped::whole).await;
        match &first {
            CallEnd::Denied(error) => {
                panic!("this request counted a denial recorded after its start: {error}")
            }
            CallEnd::Failed(error) => assert_eq!(error.code(), ErrorCode::InternalError),
            other => panic!("the allowed call did not go on to its dispatch: {other:?}"),
        }
        calls.journal().flush().await.expect("flushed");
        let verdicts: Vec<Value> = calls
            .journal()
            .entries(&run_id)
            .await
            .expect("the run's records")
            .into_iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::Decision)
            .map(|entry| entry.data["verdict"].clone())
            .collect();
        assert_eq!(verdicts, vec![json!("allow")], "the gate's decision");
        let held = store
            .inner
            .conversation_denials(&key, calls.conversation_now(), ttl)
            .await
            .expect("read");
        assert_eq!(
            held.count, 2,
            "the count after this request: `svc.a`'s and `svc.b`'s denials, none from the allowed call"
        );

        let run_id = calls.start("direct", &named, None).await;
        match calls
            .call(direct_call(&run_id, &tool), json!({}), Shaped::whole)
            .await
        {
            CallEnd::Denied(error) => assert_eq!(
                error.code(),
                ErrorCode::TooManyDenials,
                "the next request did not count it: {error}"
            ),
            other => panic!("the next request was not refused: {other:?}"),
        }
    }

    /// The ruling 8131433496 on #588, for a script's call: one that nobody
    /// can be asked about has its `ask` and a `failed` result with the code
    /// the script got, no request, and the script's next call is made. It is
    /// tested at the host's side of a call, since no script gets there: the
    /// worker refuses arguments that nest over 64 levels or hold a key
    /// serde_json keeps for itself, and the host refuses a worker's message
    /// that does.
    #[tokio::test]
    async fn app_005_a_scripts_call_refused_when_asked_has_its_result_and_the_next_is_made() {
        use base64::Engine as _;
        use callgate_policy::{Rule, Verdict};

        let calls = calls_over_with(
            Arc::new(MemoryStore::new()),
            Arc::new(crate::clock::SystemClock),
            vec![
                Rule::new("ping-asks", Verdict::Ask).tools(["svc.ping"]),
                Rule::new("look", Verdict::Allow).tools(["svc.look"]),
            ],
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let requests = Arc::new(MemoryStore::new());
        let journal = calls.journal.clone();
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            requests.clone(),
            journal.clone(),
            Duration::from_secs(60),
        );
        let mut calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal)));
        calls.gate = calls.gate.approvals(true);
        let (ping, mut look) = (ping_tool(), ping_tool());
        look.name = "look".into();
        let run_id = calls.start("code", &CallContext::new(), None).await;
        let mut deep = json!([]);
        for _ in 1..crate::approvals::MAX_ASKED_DEPTH {
            deep = json!([deep]);
        }
        let asked = Dispatch {
            caller: Caller::Code,
            ..direct_call(&run_id, &ping)
        };
        let code = match calls
            .call(asked, json!({"note": deep}), Shaped::whole)
            .await
        {
            CallEnd::Rejected(error) => error.code(),
            other => panic!("it was not refused: {other:?}"),
        };
        let next = Dispatch {
            caller: Caller::Code,
            seq: 2,
            name: "svc.look",
            ..direct_call(&run_id, &look)
        };
        // Allowed, it goes on to its dispatch: these `Calls` have no server.
        match calls.call(next, json!({}), Shaped::whole).await {
            CallEnd::Failed(error) => assert_eq!(error.code(), ErrorCode::InternalError),
            other => panic!("the next call was not made: {other:?}"),
        }
        calls.journal().flush().await.expect("flushed");
        let entries = calls.journal().entries(&run_id).await.expect("the records");
        let chain: Vec<(&str, Value, Value)> = entries
            .iter()
            .filter(|entry| entry.data["sequence"].is_u64())
            .map(|entry| {
                let said = if entry.kind == callgate_journal::EntryKind::Decision {
                    entry.data["verdict"].clone()
                } else {
                    json!([entry.data["status"], entry.data["error_code"]])
                };
                (entry.kind.as_str(), entry.data["sequence"].clone(), said)
            })
            .collect();
        let none = json!([null, null]);
        assert_eq!(
            chain,
            [
                ("call", json!(1), none.clone()),
                ("decision", json!(1), json!("ask")),
                ("result", json!(1), json!(["failed", code.as_str()])),
                ("call", json!(2), none),
                ("decision", json!(2), json!("allow")),
                ("result", json!(2), json!(["failed", "internal_error"])),
            ],
            "{entries:#?}"
        );
        let requests = callgate_journal::ApprovalStore::pending_approvals(&*requests, u64::MAX);
        assert!(
            requests.await.expect("read").is_empty(),
            "somebody is asked"
        );
    }

    /// The fallback: when the start read fails, the call reads once more,
    /// for its taint and its denials together, and decides on that. When
    /// that read fails too, the call fails closed (`taint_unavailable`), as
    /// it did before the single read.
    #[tokio::test]
    async fn app_008_a_failed_start_read_is_read_once_more_and_fails_closed() {
        let store = Arc::new(Counted::default());
        let (calls, named) = seeded(&store, "chat-d4").await;
        let tool = ping_tool();

        store.fail_reads(1);
        let run_id = calls.start("direct", &named, None).await;
        let _decided = calls.begin(direct_call(&run_id, &tool), json!({})).await;
        assert_eq!(
            store.take(),
            (2, 0),
            "a failed start read, then one more read: (reads, writes)"
        );

        store.fail_reads(usize::MAX);
        let run_id = calls.start("direct", &named, None).await;
        match calls
            .call(direct_call(&run_id, &tool), json!({}), Shaped::whole)
            .await
        {
            CallEnd::Denied(error) => assert_eq!(
                error.code(),
                ErrorCode::TaintUnavailable,
                "a store that cannot be read: {error}"
            ),
            other => panic!("the call was not refused: {other:?}"),
        }
        store.fail_reads(0);
    }

    /// A checker whose every check passes its CPU limit.
    #[derive(Debug)]
    struct PassesItsLimit;

    impl SchemaCheck for PassesItsLimit {
        fn check<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: bool,
            _: &'a str,
            _: callgate_catalog::CheckPath,
        ) -> callgate_catalog::CheckFuture<'a> {
            Box::pin(std::future::ready(
                callgate_catalog::SchemaOutcome::CheckFailed(callgate_catalog::Failure {
                    limit: true,
                    what: "1 s of CPU time".to_owned(),
                }),
            ))
        }
    }

    /// Log lines, as a writer for a subscriber.
    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            lock(&self.0).extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// F9 of the review of #372: a result whose check passed a limit is not
    /// vouched for, its `structuredContent` dropped as an invalid one's is,
    /// and the reason, naming the limit, is logged at warn with the tool.
    #[test]
    fn gat_002_a_result_that_could_not_be_checked_is_logged_with_the_reason() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        // The journal's writer is spawned as `Calls` is made.
        let _entered = runtime.enter();
        let calls = calls_checked_by(Arc::new(MemoryStore::new()), Arc::new(PassesItsLimit));
        let schema: Map<String, Value> =
            serde_json::from_value(json!({"type": "object"})).expect("a schema");
        let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text("{}")]);
        result.structured_content = Some(json!({"n": 1}));
        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let vetted = tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(calls.vetted("svc.get", result, Some(&schema)))
        });
        assert_eq!(vetted.structured_content, None);
        let text = String::from_utf8(lock(&logged.0).clone()).expect("UTF-8");
        assert!(text.contains("WARN") && text.contains("svc.get"), "{text}");
        assert!(
            text.contains("passed the limit of 1 s of CPU time"),
            "{text}"
        );
    }

    /// A checker that answers every check: the schema does not compile,
    /// with `reason`.
    #[derive(Debug)]
    struct RefusesIt(&'static str);

    impl SchemaCheck for RefusesIt {
        fn check<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: bool,
            _: &'a str,
            _: callgate_catalog::CheckPath,
        ) -> callgate_catalog::CheckFuture<'a> {
            Box::pin(std::future::ready(
                callgate_catalog::SchemaOutcome::Refused(self.0.to_owned()),
            ))
        }
    }

    /// Item 4 of the architect's re-check on #372 (F9): every result whose
    /// tool's output schema is refused loses its `structuredContent`. Each is
    /// counted, and said at most once a minute per tool: the first at once,
    /// then one line a minute with the count since the last, never a line
    /// per result (a server could flood the log). Logged: four results of
    /// `svc.get` over 61 s give two lines (1, then 3 since), and `svc.other`'s
    /// first is said at once.
    fn a_result_of_a_refused_schema_is_counted_and_said_once_a_minute(
        checker: Arc<dyn SchemaCheck>,
        schema: Value,
        reason: &str,
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        // The journal's writer is spawned as `Calls` is made.
        let _entered = runtime.enter();
        let clock = Arc::new(Moved(AtomicU64::new(1_800_000_000_000)));
        let calls = calls_checked_on(Arc::new(MemoryStore::new()), checker, clock.clone());
        let Value::Object(schema) = schema else {
            panic!("a schema object")
        };
        let result = || {
            let mut result = CallToolResult::success(vec![rmcp::model::ContentBlock::text("{}")]);
            result.structured_content = Some(json!({"n": 1}));
            result
        };
        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let lines = |tool: &str| -> Vec<String> {
            String::from_utf8(lock(&logged.0).clone())
                .expect("UTF-8")
                .lines()
                .filter(|line| line.contains("WARN") && line.contains(tool))
                .map(str::to_owned)
                .collect()
        };
        tracing::subscriber::with_default(subscriber, || {
            runtime.block_on(async {
                for _ in 0..3 {
                    let vetted = calls.vetted("svc.get", result(), Some(&schema)).await;
                    assert_eq!(vetted.structured_content, None);
                }
                let said = lines("svc.get");
                assert_eq!(said.len(), 1, "{said:#?}");
                assert!(said[0].contains("results=1"), "{said:#?}");
                assert!(said[0].contains(reason), "{said:#?}");
                clock.advance(30_000);
                calls.vetted("svc.get", result(), Some(&schema)).await;
                assert_eq!(lines("svc.get").len(), 1, "a second line within the minute");
                clock.advance(31_000);
                let vetted = calls.vetted("svc.get", result(), Some(&schema)).await;
                assert_eq!(vetted.structured_content, None);
                let said = lines("svc.get");
                assert_eq!(said.len(), 2, "{said:#?}");
                assert!(said[1].contains("results=4"), "{said:#?}");
                calls.vetted("svc.other", result(), Some(&schema)).await;
                let other = lines("svc.other");
                assert_eq!(other.len(), 1, "{other:#?}");
                assert!(other[0].contains("results=1"), "{other:#?}");
            });
        });
    }

    #[test]
    fn gat_002_a_result_of_a_schema_that_does_not_compile_is_counted_and_said_once_a_minute() {
        a_result_of_a_refused_schema_is_counted_and_said_once_a_minute(
            Arc::new(RefusesIt("the library's reason")),
            json!({"type": "object"}),
            "the library's reason",
        );
    }

    #[test]
    fn gat_002_a_result_of_a_schema_past_the_pattern_count_is_counted_and_said_once_a_minute() {
        let properties: Map<String, Value> = (0..300)
            .map(|i| (format!("p{i}"), json!({"type": "string", "pattern": "^a$"})))
            .collect();
        a_result_of_a_refused_schema_is_counted_and_said_once_a_minute(
            Arc::new(callgate_schema::InProcess::new()),
            json!({"type": "object", "properties": properties}),
            "300 patterns",
        );
    }

    /// F12 of the review of #372: arguments invalid past a pointer the
    /// schema worker cut quote no value; the pointer is given by its
    /// length, as any pointer too long to quote is.
    #[test]
    fn gat_002_an_error_past_a_cut_pointer_quotes_no_value() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        // The journal's writer is spawned as `Calls` is made.
        let _entered = runtime.enter();
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let pointer = callgate_proto::schema::cut_schema_text(&format!("/{}", "k".repeat(5000)));
        let error = calls.schema_error(
            "svc.get",
            "svc",
            ArgumentsError::Invalid {
                pointer,
                message: "the value is not of type \"string\"".to_owned(),
                value: String::new(),
            },
        );
        let text = error.text();
        assert!(text.contains("a pointer of 4000 characters"), "{text}");
        assert!(text.contains("is not of type"), "{text}");
        assert!(!text.contains("the value:"), "{text}");
    }

    /// N10's fallback on the one-call path (ruling 2 of the architect's
    /// review of #396, 8003341331): the answer of a direct call whose run a
    /// join ended is that end, and, when the journal shows no refusal end to
    /// answer with, `call_run_gone`, never `approval_pending`. A run that
    /// ended on its request's denial answers that denial, so an answer that
    /// always falls back fails.
    #[tokio::test]
    async fn app_002_n10_a_call_whose_ended_run_shows_no_refusal_answers_call_run_gone() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let text = |answer: &CallToolResult| {
            answer
                .content
                .iter()
                .filter_map(|block| block.as_text().map(|text| text.text.clone()))
                .collect::<String>()
        };
        let gone = text(&error_result(&crate::suspend::call_run_gone()));
        assert_ne!(
            gone,
            text(&error_result(&crate::suspend::unknown_run())),
            "the one-call form is not told from the script's"
        );
        // Ended with no refusal: a join whose read of the journal failed.
        let ended = calls.start("direct", &CallContext::new(), None).await;
        calls
            .journal()
            .run_finished(RunFinished::new(&ended, RunEnd::Failed).cause("journal_error"))
            .await;
        // Ended on its request's denial.
        let denied = calls.start("direct", &CallContext::new(), None).await;
        calls
            .journal()
            .run_finished(
                RunFinished::new(&denied, RunEnd::Denied)
                    .cause("approval_denied")
                    .approval_id("apr_00001"),
            )
            .await;
        calls.journal().flush().await.expect("flushed");
        for (run_id, what) in [
            (ended.as_str(), "a run that ended with journal_error"),
            ("run_01JZ0000000000000000000000", "a run id with no journal"),
        ] {
            let answer = direct::ended_call_answer(&calls, run_id).await;
            assert_eq!(
                answer_code(&answer),
                Some("unknown_run"),
                "{what}: {answer:?}"
            );
            assert_eq!(text(&answer), gone, "{what}");
        }
        let answer = direct::ended_call_answer(&calls, &denied).await;
        assert_eq!(answer_code(&answer), Some("approval_denied"), "{answer:?}");
    }

    /// #435, criterion 14: a refused call's end never writes over a result
    /// the store holds for its sequence. The store refuses the whole group a
    /// second result is in, and the run's end with it. A sequence with none
    /// gets the refusal.
    #[tokio::test]
    async fn app_006_a_refused_end_writes_no_second_result_for_its_sequence() {
        use callgate_journal::{JournalConfig, ResultKey};

        const RUN: &str = "run_01JZ0000000000000000000000";
        let mut calls = calls_over(Arc::new(MemoryStore::new())).recording(true);
        calls.journal = Arc::new(Journal::new(
            Arc::new(MemoryStore::new()),
            JournalConfig::default().result_key(ResultKey::new([5; 32])),
        ));
        let sent = json!({"result": "sent"});
        calls.journal.record_outcome(RUN, 1, sent.clone()).await;
        calls.journal.flush().await.expect("stored");

        let error =
            crate::script::run_refused(RUN, "apr_00001", crate::script::Refusal::Expired, false);
        calls.record_refused_end(RUN, 1, &error).await;
        calls.record_refused_end(RUN, 2, &error).await;
        calls
            .journal
            .run_finished(RunFinished::new(RUN, RunEnd::Denied).code("approval_expired"))
            .await;
        calls
            .journal
            .flush_run(RUN)
            .await
            .expect("every record of the run stored");
        let held = async |seq| {
            calls
                .journal
                .recorded_outcome(RUN, seq)
                .await
                .expect("the store")
        };
        assert_eq!(held(1).await, Some(sent), "the sent call's result");
        assert_eq!(held(2).await, Some(crate::recorded::ending_value(&error)));
    }

    /// Run `run_id`'s chain, which holds no end, as a plan's retry reads it.
    async fn open_chain(calls: &Calls, run_id: &str) -> crate::recorded::Chain {
        match crate::recorded::read_chain(calls.journal(), run_id).await {
            crate::recorded::ChainRead::Open(chain) => chain,
            other => panic!("not an open chain: {other:?}"),
        }
    }

    /// F4 of the review of #289 at `ad454994`: a plan's retry whose run's
    /// start names no conversation has no conversation of its own, so it
    /// keys no `conversation` grant, whatever the retry names: a record
    /// without the key fails toward asking.
    #[tokio::test]
    async fn app_004_a_plans_retry_with_no_start_conversation_has_none_of_its_own() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let named =
            CallContext::new().with_conversation(Conversation::named("chat-f4").expect("an id"));
        // No `run_started` for the run: its start names no conversation.
        let chain = open_chain(&calls, "run_f4").await;
        calls
            .join_planned("run_f4", &chain, &named)
            .await
            .expect("joined");
        assert_eq!(calls.grant_scopes("run_f4"), ["run"]);
    }

    /// S3 of the read of #289 at `74205124`: a run with no stored row,
    /// joined on another `serve`, keys a `conversation` grant by the
    /// conversation its start names only when the joining request names
    /// that one too (R8; F2 keeps this rule for `run_planned`). A request
    /// that names none, or another, gets `run` alone.
    #[tokio::test]
    async fn app_004_a_planned_run_owns_its_start_conversation_only_when_the_request_names_it() {
        let calls = calls_over(Arc::new(MemoryStore::new()));
        let named = |name: &str| {
            CallContext::new().with_conversation(Conversation::named(name).expect("an id"))
        };
        let run = calls.start("code", &named("chat-s3"), None).await;
        calls.journal().flush().await.expect("flush");
        for (case, from, scopes) in [
            ("none", CallContext::new(), vec!["run"]),
            ("another", named("chat-other"), vec!["run"]),
            ("its own", named("chat-s3"), vec!["run", "conversation"]),
        ] {
            // As another `serve` finds it: nothing of the run held here,
            // its claim included (#396).
            lock(&calls.run_conversations).remove(&run);
            lock(&calls.claims).remove(&run);
            let chain = open_chain(&calls, &run).await;
            calls
                .join_planned(&run, &chain, &from)
                .await
                .expect("joined");
            assert_eq!(calls.grant_scopes(&run), scopes, "a request naming {case}");
        }
    }

    /// #453, rule 3 of the architect's 8244720795: an answer callgate could
    /// not read is told as such, with nothing of the line; the text says the
    /// server may have acted and to check before the call is repeated, and
    /// never to try again, nor in `timeout`'s words that the call may not
    /// have happened. A timeout during which such lines came says its answer
    /// may have been one of them, and counts them in `details`.
    #[test]
    fn tru_002_an_unreadable_answer_says_the_server_may_have_acted() {
        let error = unreadable_answer("svc__bomb", "svc");
        let text = error.text();
        assert_eq!(error.code(), ErrorCode::ProtocolError);
        assert!(text.contains("a line callgate could not read"), "{text}");
        assert!(
            text.contains("may have acted") && text.contains("check before you repeat"),
            "{text}"
        );
        assert!(
            !text.contains("try again") && !text.contains("may or may not have taken effect"),
            "{text}"
        );
        assert_eq!(
            error.details_value(),
            Some(&json!({"server": "svc", "cause": "unreadable_answer"}))
        );
        for (lines, says) in [
            (1, "a line callgate could not read"),
            (3, "3 lines callgate could not read"),
        ] {
            let error = timed_out_after_unreadable_lines("svc__bomb", "svc", lines);
            assert_eq!(error.code(), ErrorCode::Timeout);
            assert!(error.text().contains(says), "{}", error.text());
            assert!(error.text().contains("may have been"), "{}", error.text());
            assert_eq!(
                error.details_value(),
                Some(&json!({"server": "svc", "unreadable_lines": lines}))
            );
        }
    }

    /// #453, point 3 of the architect's 8245698866 on #782: a call whose
    /// server's start ended at its `timeout` is told how many lines callgate
    /// could not read arrived while it waited, when some did, so "did not
    /// answer" is not all it hears; and nothing of the lines.
    #[test]
    fn tru_002_a_start_that_ended_at_its_timeout_says_how_many_lines_came() {
        let limit = Duration::from_secs(3);
        let plain = start_timed_out("svc__bomb", "svc", limit, 0).text();
        assert!(!plain.contains("could not read"), "{plain}");
        for (lines, says) in [
            (1, "the server wrote a line callgate could not read"),
            (2, "the server wrote 2 lines callgate could not read"),
        ] {
            let error = start_timed_out("svc__bomb", "svc", limit, lines);
            assert_eq!(error.code(), ErrorCode::ServerUnavailable);
            let text = error.text();
            assert!(text.contains("did not answer within 3 s"), "{text}");
            assert!(text.contains(says), "{text}");
        }
    }
}
