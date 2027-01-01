//! The gate: decisions, permits, approvals engine and plan preview
//! (docs/architecture/gate.md; GAT-001).
//!
//! [`Gate::check`] is the single decision point. For every call it evaluates
//! the policy, writes exactly one [`Decision`] to the [`DecisionLog`] before
//! returning, and hands out a [`Permit`] only for an allow whose record was
//! written. A `Permit` cannot be built, cloned or defaulted outside this crate
//! (threat-model invariant I1); the dispatcher will take one per call.

pub mod approvals;
mod budgets;
mod canonical;
mod in_force;
pub mod protected;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use async_trait::async_trait;
use callgate_policy::labels::{self, LabelUse};
use callgate_policy::{CallFacts, Caller, DenyCode, Evaluation, Preview, Unknowns, Verdict};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use budgets::{BudgetLedger, BudgetUse, Charge, LOCAL_USER, LedgerError};
pub use canonical::canonical_json;
pub use in_force::InForce;
pub use protected::ProtectedPaths;

/// A SHA-256 digest, shown as 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Digest32([u8; 32]);

impl Digest32 {
    fn of(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// The digest [`Display`](fmt::Display) writes as `text`: exactly 64
    /// lowercase hex characters.
    fn from_hex(text: &str) -> Option<Self> {
        if text.len() != 64 {
            return None;
        }
        let mut bytes = [0u8; 32];
        for (byte, pair) in bytes.iter_mut().zip(text.as_bytes().chunks(2)) {
            let digit = |c: u8| match c {
                b'0'..=b'9' => Some(c - b'0'),
                b'a'..=b'f' => Some(c - b'a' + 10),
                _ => None,
            };
            *byte = digit(pair[0])
                .zip(digit(pair[1]))
                .map(|(h, l)| h << 4 | l)?;
        }
        Some(Self(bytes))
    }
}

impl fmt::Display for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Digest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// The hash of a call's canonical arguments (data.md, "Canonical arguments").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArgsHash(Digest32);

impl fmt::Display for ArgsHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An arguments hash as [`Display`](fmt::Display) writes it: exactly 64
/// lowercase hex characters, read back from a store.
impl std::str::FromStr for ArgsHash {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Digest32::from_hex(text)
            .map(ArgsHash)
            .ok_or_else(|| "an arguments hash is 64 lowercase hex characters".to_owned())
    }
}

/// The MAC of a call's canonical arguments under the journal MAC key
/// ([`args_mac`]). It stands in for the [`ArgsHash`] wherever anything in
/// the arguments is redacted, so no plain hash of a redacted value is shown,
/// stored or journaled (data.md, "Keys and cryptography"; R7.2 on #241).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ArgsMac(Digest32);

impl fmt::Display for ArgsMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// An arguments MAC as [`Display`](fmt::Display) writes it: exactly 64
/// lowercase hex characters, read back from a store.
impl std::str::FromStr for ArgsMac {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Digest32::from_hex(text)
            .map(ArgsMac)
            .ok_or_else(|| "an arguments MAC is 64 lowercase hex characters".to_owned())
    }
}

/// `args_mac`: lowercase hex HMAC-SHA256, under `key`, of the canonical
/// JSON of `args`, as a redacted call's journal record holds it.
pub fn args_mac(key: &[u8; 32], args: &Value) -> ArgsMac {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(canonical_json(args).as_bytes());
    ArgsMac(Digest32(mac.finalize().into_bytes().into()))
}

/// The hash of a policy's canonical text; the same for the same rules in any
/// order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyHash(Digest32);

impl fmt::Display for PolicyHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// `args_hash`: lowercase hex SHA-256 of the canonical JSON of `args`.
pub fn args_hash(args: &Value) -> ArgsHash {
    ArgsHash(Digest32::of(canonical_json(args).as_bytes()))
}

/// Identifies one decision: `dec_<instance>_<n>`, `n` counting the
/// gate's decisions from 1 (#298). The host gives each gate an instance
/// unique within its journal ([`Gate::instance`]), so ids stay unique
/// across restarts, processes sharing a store, and a run resumed in another
/// process. A gate given none numbers `dec_<n>`, unique within itself only,
/// as every gate did before #298; journals hold both forms.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecisionId(String);

/// The most characters a gate's instance has ([`Gate::instance`]).
pub const MAX_INSTANCE_CHARS: usize = 32;

/// What tells one gate's decision ids from another's ([`Gate::instance`]):
/// 1 to [`MAX_INSTANCE_CHARS`] ASCII letters and digits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instance(String);

impl Instance {
    /// `text` as an instance, or `None` when it is empty, longer than
    /// [`MAX_INSTANCE_CHARS`], or holds anything but ASCII letters and
    /// digits.
    pub fn new(text: &str) -> Option<Instance> {
        let valid = !text.is_empty()
            && text.len() <= MAX_INSTANCE_CHARS
            && text.bytes().all(|b| b.is_ascii_alphanumeric());
        valid.then(|| Instance(text.to_owned()))
    }
}

impl fmt::Display for DecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A call's arguments, read for the protected paths of one [`InForce`]
/// (#297): the first of a decision's two steps, which
/// [`Gate::read_paths`] and [`Gate::read_paths_here`] alone make.
/// [`Gate::asking`] and [`Gate::check`] take it, so neither can run before
/// the read has ended; the host reads the run's state between the two
/// steps, so the decision uses nothing older than the read (#823).
///
/// It is the read of these arguments and these paths: with a call that has
/// other arguments, or under a value that protects other paths, it counts
/// as naming a protected path.
#[derive(Debug)]
pub struct PathsRead {
    args: Arc<Value>,
    protected: Arc<ProtectedPaths>,
    /// Why a call with these arguments is refused, if it is.
    refusal: Option<PathsRefusal>,
}

/// Why the read of a call's arguments for protected paths refuses the call,
/// before the policy runs: no rule, preset, grant or approval lifts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathsRefusal {
    /// They name a protected path (#297), or were not read.
    Protected,
    /// Reading them costs more than one call may
    /// ([`protected::THIRD_COUNT`]; #846).
    TooCostly,
}

impl PathsRefusal {
    /// The decision's code, as the model and the journal have it.
    pub fn code(self) -> &'static str {
        match self {
            PathsRefusal::Protected => "protected_path",
            PathsRefusal::TooCostly => "arguments_too_costly",
        }
    }

    /// The reason, for the model. It holds nothing of the arguments, and no
    /// path: an error never shows a host path (errors.md).
    pub fn reason(self) -> &'static str {
        match self {
            PathsRefusal::Protected => {
                "Its arguments name a path callgate keeps for itself: its config, policy, lock, \
                 journal, keys or state. No call may name one, whatever the policy says."
            }
            PathsRefusal::TooCostly => {
                "callgate reads every argument for the paths it protects, and reading these \
                 costs more than one call may."
            }
        }
    }
}

impl PathsRead {
    /// Whether this is the read of `args` for the paths `in_force`
    /// protects. When it is not, they are read again.
    pub fn is_of(&self, in_force: &InForce, args: &Arc<Value>) -> bool {
        Arc::ptr_eq(&self.args, args) && Arc::ptr_eq(&self.protected, in_force.protected())
    }

    /// Why `call` is refused for it under `in_force`, if it is.
    fn refuses(&self, in_force: &InForce, call: &Call) -> Option<PathsRefusal> {
        if self.is_of(in_force, &call.args) {
            self.refusal
        } else {
            Some(PathsRefusal::Protected)
        }
    }
}

/// The known arguments of a plan's site, read for protected paths: a
/// [`PathsRead`] for [`Gate::preview_call`] alone, since a site's other
/// arguments were not read.
#[derive(Debug)]
pub struct SitePathsRead(PathsRead);

/// One call presented to the gate.
#[derive(Debug, Clone)]
pub struct Call {
    tool: String,
    /// Shared with the [`PathsRead`] of them, and never changed.
    args: Arc<Value>,
    caller: Caller,
    sequence: Option<u64>,
    idempotency_key: Option<String>,
    /// The W3C `traceparent` of the call's span, sent downstream in `_meta`
    /// (JRN-006); none with telemetry off.
    traceparent: Option<String>,
    labels: Option<Vec<LabelUse>>,
    /// The server's listing epoch the call's tool was checked at: the
    /// dispatcher sends it only while it is still the epoch (C2 of the
    /// review of #275). It plays no part in the decision.
    listed_at: Option<u64>,
    /// How long the dispatcher may wait for the server's concurrency slot,
    /// and for the server to start, before it sends the call: the time a
    /// stored one-call run's claim has left before its send (B of the
    /// review of #396). It plays no part in the decision.
    send_within: Option<std::time::Duration>,
    /// The longest its request waits for an answer, below the server's own
    /// timeout: a resumed one-call run's stored timeout (N9 of the
    /// architect's review of #396 at `34b9457c`). It plays no part in the
    /// decision.
    timeout_within: Option<std::time::Duration>,
    /// A person's refusal of this same call, before its run was suspended:
    /// final whatever the policy says now (APP-006).
    refused: Option<Refused>,
    /// The run's approved plan, which did not answer this call, and why
    /// (APP-001): an ask's decision says so.
    plan: Option<PlanUnanswered>,
    /// The hash of the policy the call's request was asked under, a single
    /// call's or a plan's, when it is answered under another (GAT-009): its
    /// decision names both. It plays no other part in the decision.
    asked: Option<String>,
    /// The ask whose answer this check decides again, under another policy
    /// than the ask's (GAT-009): the journal writes the decision at that
    /// ask's call. It plays no other part in the decision.
    answers: Option<DecisionId>,
}

/// Why a run's approved plan did not answer a call's ask (APP-001; the
/// ruling of 13 Dec on #288). The host checks them in this order, so a call
/// has one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanMiss {
    /// The plan's `timeout` from its approval has passed.
    Expired,
    /// No bound site of the plan has the call's tool and arguments.
    Unbound,
    /// Each bound site that has them answered a call already.
    Spent,
    /// A rule that asks now is not among such a site's approved rules
    /// (finding 7 of the review of #288).
    Rules,
}

impl PlanMiss {
    /// As the decision record says it.
    pub fn as_str(self) -> &'static str {
        match self {
            PlanMiss::Expired => "expired",
            PlanMiss::Unbound => "unbound",
            PlanMiss::Spent => "spent",
            PlanMiss::Rules => "rules",
        }
    }
}

/// A run's approved plan that did not answer a call (APP-001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanUnanswered {
    /// The plan's request.
    pub approval_id: String,
    /// Why it did not answer.
    pub miss: PlanMiss,
}

/// A person's final answer against a call, made before the call's run was
/// suspended (APP-006; A3 of the review of #280): the current policy can
/// make a resumed call stricter, never looser than this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The person denied request `approval_id`.
    Denied {
        /// The approval request.
        approval_id: String,
    },
    /// Request `approval_id` expired before anyone answered it.
    Expired {
        /// The approval request.
        approval_id: String,
    },
}

impl Refused {
    /// The deny code a decision carries for it.
    fn code(&self) -> &'static str {
        match self {
            Refused::Denied { .. } => "approval_denied",
            Refused::Expired { .. } => "approval_expired",
        }
    }

    /// The request it answered.
    fn approval_id(&self) -> &str {
        match self {
            Refused::Denied { approval_id } | Refused::Expired { approval_id } => approval_id,
        }
    }
}

impl Call {
    /// A call to `tool` (`server.tool`) with `args`, made directly.
    pub fn new(tool: impl Into<String>, args: impl Into<Arc<Value>>) -> Self {
        Self {
            tool: tool.into(),
            args: args.into(),
            caller: Caller::Direct,
            sequence: None,
            idempotency_key: None,
            traceparent: None,
            labels: None,
            listed_at: None,
            send_within: None,
            timeout_within: None,
            refused: None,
            plan: None,
            asked: None,
            answers: None,
        }
    }

    /// The call, which the run's approved plan `plan` did not answer: if
    /// the gate asks, its decision says so (APP-001). It plays no other
    /// part in the decision.
    pub fn plan_unanswered(mut self, plan: PlanUnanswered) -> Self {
        self.plan = Some(plan);
        self
    }

    /// The call, whose request was asked under the policy with hash
    /// `policy_hash`: if that is not the policy in force, its decision
    /// names it as `asked_policy_hash` (GAT-009). It plays no other part in
    /// the decision.
    pub fn asked_under(mut self, policy_hash: impl Into<String>) -> Self {
        self.asked = Some(policy_hash.into());
        self
    }

    /// The hash [`asked_under`](Self::asked_under) set, if any.
    pub fn asked_policy_hash(&self) -> Option<&str> {
        self.asked.as_deref()
    }

    /// The call, whose ask `ask` a person answered under another policy
    /// than the ask's, decided again under the policy in force (GAT-009):
    /// its decision is the answer's, written at that ask's call, and if it
    /// asks again the call stays open for that answer. It plays no other
    /// part in the decision.
    pub fn answering(mut self, ask: DecisionId) -> Self {
        self.answers = Some(ask);
        self
    }

    /// The call, sent only while its server's listing epoch is `epoch`, the
    /// one its tool was checked at (C2 of the review of #275). It plays no
    /// part in the decision.
    pub fn listed_at(mut self, epoch: u64) -> Self {
        self.listed_at = Some(epoch);
        self
    }

    /// The listing epoch [`listed_at`](Self::listed_at) set, if any.
    pub fn listing_epoch(&self) -> Option<u64> {
        self.listed_at
    }

    /// The call is sent only if its server's concurrency slot is free, and
    /// the server running, within `wait`; otherwise it is not sent (B of
    /// the review of #396).
    pub fn send_within(mut self, wait: std::time::Duration) -> Self {
        self.send_within = Some(wait);
        self
    }

    /// The wait [`send_within`](Self::send_within) set, if any.
    pub fn send_wait(&self) -> Option<std::time::Duration> {
        self.send_within
    }

    /// The call's request waits for its answer at most `timeout`, or the
    /// server's request timeout if that is shorter (N9 of the architect's
    /// review of #396 at `34b9457c`): a resumed one-call run's send is
    /// bounded by the timeout its claim's lease was measured by.
    pub fn timeout_within(mut self, timeout: std::time::Duration) -> Self {
        self.timeout_within = Some(timeout);
        self
    }

    /// The bound [`timeout_within`](Self::timeout_within) set, if any.
    pub fn timeout_bound(&self) -> Option<std::time::Duration> {
        self.timeout_within
    }

    /// The call, which a person refused before its run was suspended: its
    /// decision is a deny with `refused`'s code, whatever the policy says
    /// now, and a stricter one keeps its own (APP-006; A3 of the review of
    /// #280).
    pub fn refused_before(mut self, refused: Refused) -> Self {
        self.refused = Some(refused);
        self
    }

    /// The call's sequence in its run, which its decision carries, so the
    /// journal writes the decision at that call and no other (finding 1 of
    /// the review of #242): two identical calls in flight can be decided
    /// differently.
    pub fn sequence(mut self, sequence: u64) -> Self {
        self.sequence = Some(sequence);
        self
    }

    /// The call's idempotency key (JRN-004; data.md, "Idempotency"), which
    /// the dispatcher sends downstream as
    /// `_meta["io.callgate/idempotency-key"]`.
    pub fn idempotency_key(mut self, key: impl Into<String>) -> Self {
        self.idempotency_key = Some(key.into());
        self
    }

    /// The key [`idempotency_key`](Self::idempotency_key) set, if any.
    pub fn key(&self) -> Option<&str> {
        self.idempotency_key.as_deref()
    }

    /// The call, carrying `traceparent` downstream (JRN-006). It plays no
    /// part in the decision.
    pub fn traceparent(mut self, traceparent: impl Into<String>) -> Self {
        self.traceparent = Some(traceparent.into());
        self
    }

    /// The `traceparent` the call carries downstream, if any.
    pub fn trace_context(&self) -> Option<&str> {
        self.traceparent.as_deref()
    }

    /// Who made the call (default: [`Caller::Direct`]).
    pub fn caller(mut self, caller: Caller) -> Self {
        self.caller = caller;
        self
    }

    /// The call's labels, as the host resolved them for its tool and
    /// arguments ([`labels::Resolved::uses`]). Without them the gate
    /// decides with the pessimistic default, as for a tool nothing says
    /// anything about.
    pub fn labels(mut self, labels: Vec<LabelUse>) -> Self {
        self.labels = Some(labels);
        self
    }

    /// The tool, as `server.tool`.
    pub fn tool(&self) -> &str {
        &self.tool
    }

    /// The call's arguments.
    pub fn args(&self) -> &Value {
        &self.args
    }

    /// The call's arguments, as [`Gate::read_paths`] takes them.
    pub fn shared_args(&self) -> &Arc<Value> {
        &self.args
    }
}

/// What the gate knows about the run a call belongs to.
#[derive(Debug, Clone)]
pub struct RunState {
    run_id: String,
    calls: u64,
    /// The run's taint, sorted and without repeats.
    taint: Vec<String>,
    /// The conversation's taint, sorted and without repeats; `None` when
    /// the host could not read it (GAT-005).
    conversation_taint: Option<Vec<String>>,
    /// Why the conversation refuses every direct call, when its denials
    /// reached `denials_per_conversation` (APP-008).
    conversation_spent: Option<String>,
    /// The grants live for the call: of its tool, for its run or one of
    /// its conversations, not revoked and not expired (APP-004). The host
    /// reads them; the gate only matches them.
    grants: Vec<LiveGrant>,
}

/// A grant the host found live for a call (APP-004; gate.md, "Grants"): it
/// turns the call's ask into an allow when the call's arguments equal its
/// constraints and every rule asking is among the rules it answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveGrant {
    /// Its id, which the decision it allows names.
    pub grant_id: String,
    /// The one tool it names, `server.tool`.
    pub tool: String,
    /// Equalities on top-level arguments, compared as canonical JSON.
    pub constraints: serde_json::Map<String, Value>,
    /// The ids of the rules whose ask it answered.
    pub rules: Vec<String>,
    /// The labels of the call its approver saw, sorted (R4 of the re-check
    /// of #289).
    pub labels: Vec<String>,
}

impl LiveGrant {
    /// Whether this grant covers a call to `tool` with `args` that asks
    /// under `asking` with `labels`: its tool, every constraint equal to
    /// the call's argument, every asking rule among its rules (ruling 4 on
    /// #216), and every label of the call among the labels its approver
    /// saw (R4 of the re-check of #289), so a `when` label the asked call
    /// did not carry asks again.
    fn covers(&self, tool: &str, args: &Value, asking: &[&str], labels: &[&str]) -> bool {
        self.tool == tool
            && labels
                .iter()
                .all(|label| self.labels.iter().any(|seen| seen == label))
            && self.constraints.iter().all(|(key, value)| {
                args.get(key).is_some_and(|given| {
                    // A number past a double's exact range, written with a
                    // fraction or an exponent, equals nothing (R9 of the
                    // re-check of #289): its raw literal goes downstream.
                    canonical::compares_exactly(given)
                        && canonical::compares_exactly(value)
                        && canonical_json(given) == canonical_json(value)
                })
            })
            && asking
                .iter()
                .all(|rule| self.rules.iter().any(|own| own == rule))
    }
}

impl RunState {
    /// A run with no calls yet, and no taint.
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            calls: 0,
            taint: Vec::new(),
            conversation_taint: Some(Vec::new()),
            grants: Vec::new(),
            conversation_spent: None,
        }
    }

    /// The grants live for the call (APP-004): the host chose them, by
    /// tool, scope, expiry and revocation.
    pub fn grants(mut self, grants: impl IntoIterator<Item = LiveGrant>) -> Self {
        self.grants = grants.into_iter().collect();
        self
    }

    /// Calls already made in this run (`run.calls` in conditions).
    pub fn calls(mut self, calls: u64) -> Self {
        self.calls = calls;
        self
    }

    /// The run's taint (GAT-004): the source labels of the results the run
    /// has read, which the host keeps in the run's state (`run.seen` in
    /// conditions). The gate decides with it and records it, sorted, in the
    /// decision; it never reads taint from anywhere else.
    pub fn taint(mut self, labels: impl IntoIterator<Item = impl Into<String>>) -> Self {
        let labels: BTreeSet<String> = labels.into_iter().map(Into::into).collect();
        self.taint = labels.into_iter().collect();
        self
    }

    /// The conversation's taint (GAT-005): the source labels of everything
    /// that reached the model in the call's conversation, which the host
    /// reads from the store with its expiry worked out by its own clock
    /// (`conv.seen` in conditions). The gate decides with it and records
    /// it, sorted, in the decision; it reads no clock and no store.
    pub fn conversation_taint(
        mut self,
        labels: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        let labels: BTreeSet<String> = labels.into_iter().map(Into::into).collect();
        self.conversation_taint = Some(labels.into_iter().collect());
        self
    }

    /// The host could not read the conversation's taint (GAT-005, ruling 2
    /// on #209): the call is denied with `taint_unavailable`, fail-closed,
    /// before any rule is evaluated.
    pub fn conversation_taint_unavailable(mut self) -> Self {
        self.conversation_taint = None;
        self
    }

    /// The call's conversation counted `denials_per_conversation` denials
    /// (APP-008; gate.md, "Escalation and fatigue"), for the host's
    /// `reason`: the call is denied with `too_many_denials` before any rule
    /// is evaluated, whatever the policy would say. The host says it only
    /// of a direct call.
    pub fn conversation_spent(mut self, reason: impl Into<String>) -> Self {
        self.conversation_spent = Some(reason.into());
        self
    }

    /// The run's id.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }
}

/// The decision record written for every call (gate.md, "How a decision is
/// made", step 6).
#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    /// Unique per check.
    pub id: DecisionId,
    /// The run the call belongs to.
    pub run_id: String,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// Who made the call.
    pub caller: Caller,
    /// What the policy decided. An ask stays an ask in the record even while it
    /// is enforced as a deny.
    pub verdict: Verdict,
    /// Why the call was not allowed: `no_matching_rule`, `denied_by_rule`,
    /// `approval_unavailable`, `budget_exceeded`, `taint_unavailable`,
    /// `too_many_denials`, `protected_path`, `arguments_too_costly` or
    /// `decision_log_unavailable`.
    pub code: Option<String>,
    /// The ids of the matching rules, sorted.
    pub rules: Vec<String>,
    /// The deciding rule's reason, for the model.
    pub reason: Option<String>,
    /// The call's labels it decided with, and where each came from, sorted
    /// by label, then by where it came from (GAT-003; data.md, "Phase 2
    /// records").
    pub labels: Vec<LabelUse>,
    /// The run taint it decided with, sorted (GAT-004; data.md, "Phase 2
    /// records").
    pub run_taint: Vec<String>,
    /// The conversation taint it decided with, sorted, labels only
    /// (GAT-005; ruling 6 on the testability review of #209). Empty for a
    /// call denied with `taint_unavailable`, which read none.
    pub conversation_taint: Vec<String>,
    /// The call's sequence in its run, as the host gave it
    /// ([`Call::sequence`]): the call record the journal writes this
    /// decision at.
    pub sequence: Option<u64>,
    /// The rule that decided a deny or an ask, when a rule did: the one a
    /// denial names to the model (DX-002).
    pub rule: Option<String>,
    /// The hash of the call's canonical arguments.
    pub args_hash: ArgsHash,
    /// The hash of the policy that decided.
    pub policy_hash: PolicyHash,
    /// Every budget that applied to the call, sorted by id, with the count
    /// it had before the call (GAT-007); empty when none did.
    pub budgets: Vec<BudgetUse>,
    /// What allowed an allow (data.md, "Phase 2 records"; ruling 3 on
    /// #214): `rule` when the policy's rules did ([`Gate::check`]), `plan`
    /// or `approval` for an answered ask ([`Gate::answer`]; APP-001,
    /// APP-005). `None` on every other verdict.
    pub allowed_by: Option<String>,
    /// The approval that answered this call's ask: approved, denied or
    /// expired.
    pub approval_id: Option<String>,
    /// The grant that allowed this call's ask (APP-004), beside
    /// `allowed_by: "grant"`.
    pub grant_id: Option<String>,
    /// For the answer to an ask ([`Gate::answer`]), or an answer decided
    /// again under another policy ([`Call::answering`]; GAT-009), the ask's
    /// decision: the journal writes the answer at the call the ask was
    /// about.
    pub answers: Option<DecisionId>,
    /// For an ask, the run's approved plan that did not answer it, and
    /// why (APP-001).
    pub plan: Option<PlanUnanswered>,
    /// The hash of the policy the call's request was asked under, when it
    /// is not `policy_hash`, the policy in force (GAT-009): a request
    /// answered, or a plan's site decided, after a reload.
    pub asked_policy_hash: Option<String>,
}

/// A plan site's preview ([`Gate::preview_call`]; APP-001).
#[derive(Debug, Clone, PartialEq)]
pub enum Previewed {
    /// Its known arguments name a protected path (#297), or cost too much to
    /// read (#846): the runtime refuses the call before its policy runs, so
    /// this is a certain deny.
    Refused(PathsRefusal),
    /// The policy's preview of it.
    Policy(Preview),
}

/// Proof that the gate allowed one exact call (its tool and its arguments),
/// and recorded the decision.
///
/// Not `Clone`, not `Default`, and with no public constructor: the only way to
/// get one is an [`Outcome::Allowed`] from [`Gate::check`].
#[derive(Debug)]
pub struct Permit {
    decision: DecisionId,
    run: String,
    tool: String,
    args_hash: ArgsHash,
    rules: Vec<String>,
}

impl Permit {
    /// The decision that allowed the call.
    pub fn decision_id(&self) -> &DecisionId {
        &self.decision
    }

    /// The run the call belongs to.
    pub fn run_id(&self) -> &str {
        &self.run
    }

    /// The namespaced tool (`<server>.<tool>`) the call was allowed for. The
    /// dispatcher refuses a permit for any other tool (#30).
    pub fn tool(&self) -> &str {
        &self.tool
    }

    /// The hash of the arguments the call was allowed with.
    pub fn args_hash(&self) -> &ArgsHash {
        &self.args_hash
    }

    /// The ids of the rules that matched the call, sorted, as its decision
    /// records them (for the call's log line, #103).
    pub fn rules(&self) -> &[String] {
        &self.rules
    }
}

/// A call waiting for an approval (APP-005): what [`Gate::check`] gives for
/// an ask when approvals are in use ([`Gate::approvals`]). Not `Clone`,
/// and with no public constructor: only [`Gate::answer`] turns it into a
/// permit or a refusal, once.
#[derive(Debug)]
pub struct ApprovalTicket {
    decision: Decision,
}

/// How an ask was answered, for [`Gate::answer`].
#[derive(Debug, PartialEq, Eq)]
pub enum Answered {
    /// A person approved it: the proof that the item's token verified for
    /// this call and was spent ([`approvals::approve`]), which only the gate
    /// makes (finding 11 of the architect's review of #273).
    Approved(approvals::Approval),
    /// A person approved it in the plan of its script, before the script
    /// ran (APP-001): the proof that the plan item's token verified for this
    /// call and was spent. Allows as [`Approved`](Self::Approved) does, with
    /// `allowed_by: "plan"`.
    Planned(approvals::Approval),
    /// A person denied it.
    Denied {
        /// The approval request.
        approval_id: String,
    },
    /// Nobody answered before the request expired.
    Expired {
        /// The approval request.
        approval_id: String,
    },
    /// No request could be made or kept (the approval key cannot sign, the
    /// store failed): refused as if no channel were configured.
    Unavailable,
}

impl ApprovalTicket {
    /// The recorded decision the approval would resolve.
    pub fn decision(&self) -> &Decision {
        &self.decision
    }
}

/// What [`Gate::check`] decided.
#[derive(Debug)]
pub enum Outcome {
    /// The call may go downstream with this permit.
    Allowed(Permit),
    /// The call is refused.
    Denied(Decision),
    /// The call needs an approval first.
    NeedsApproval(ApprovalTicket),
}

/// Where decision records go. [`Gate::check`] waits for `record` to finish,
/// and treats an error as "not recorded": the call is denied.
#[async_trait]
pub trait DecisionLog: Send + Sync {
    /// Durably records one decision.
    async fn record(&self, decision: &Decision) -> Result<(), LogError>;
}

/// A decision record that could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogError {
    message: String,
}

impl LogError {
    /// An error with this message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "decision log: {}", self.message)
    }
}

impl std::error::Error for LogError {}

/// A [`DecisionLog`] in memory, for tests and embedding.
#[derive(Debug, Default)]
pub struct MemoryDecisionLog {
    records: Mutex<Vec<Decision>>,
}

impl MemoryDecisionLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Every record so far, in order.
    pub fn records(&self) -> Vec<Decision> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

#[async_trait]
impl DecisionLog for MemoryDecisionLog {
    async fn record(&self, decision: &Decision) -> Result<(), LogError> {
        self.records
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(decision.clone());
        Ok(())
    }
}

/// The single decision point for downstream calls.
pub struct Gate {
    log: Arc<dyn DecisionLog>,
    ledger: Option<Arc<dyn BudgetLedger>>,
    next_id: AtomicU64,
    /// What every decision id of this gate carries after `dec_`, with `_`
    /// ([`Gate::instance`]); empty for `dec_<n>`.
    instance: String,
    /// Whether an ask waits for an answer (APP-005), or is refused at once.
    approvals: bool,
    /// Where a large call's protected-path check runs (#297, rule 7 in
    /// [`protected`]); on the caller's thread without one.
    offload: Option<Arc<dyn Offload>>,
    /// The units past which a call is refused ([`protected::THIRD_COUNT`]).
    most: u64,
}

/// A call's check for protected paths that stopped on the async thread at
/// its first count (#815, rule 7 in [`protected`]), to be run again from the
/// start on a thread that may block. Each answer is whether the call names a
/// protected path, or `None` when the check stopped first, at the count or
/// because `ended` was set: that is no answer.
pub trait PathCheck: Send + Sync {
    /// The check up to its second count ([`protected::SECOND_COUNT`]).
    fn to_second_count(&self, ended: &AtomicBool) -> Option<bool>;

    /// The check to its end, or to the count past which its call is refused
    /// ([`protected::THIRD_COUNT`]). One that stops there gives no answer
    /// either; the gate knows why.
    fn to_its_end(&self, ended: &AtomicBool) -> Option<bool>;
}

/// Runs the checks that stopped at their first count, in slots on threads
/// that may block: the host's (#297, #815, rule 7 in [`protected`]). The
/// gate has no runtime of its own, as it has no clock or I/O.
#[async_trait]
pub trait Offload: Send + Sync {
    /// The answer of `check`, a call of `asker`'s (whoever its host bounds
    /// checks by), or `None` when it could not run or did not finish. The gate then refuses the call: an
    /// unchecked call is never let through.
    async fn run(&self, asker: &str, check: Arc<dyn PathCheck>) -> Option<bool>;

    /// Gives the async thread back to the host's runtime once, before the
    /// gate goes on with more work on it ([`Gate::read_sites`]).
    async fn give_back(&self);

    /// How many checks it runs at once, when that is bounded.
    fn slots(&self) -> Option<usize> {
        None
    }
}

/// A check for protected paths stopped at its first count
/// ([`Gate::read_paths_here`]), so there is no read of the arguments yet:
/// [`Gate::read_paths_in_a_slot`] makes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotEnded;

/// [`PathCheck`] of one call's arguments.
struct ArgumentCheck {
    protected: Arc<ProtectedPaths>,
    args: Arc<Value>,
    /// The units past which the call is refused ([`Gate::most`]).
    most: u64,
    /// Set by the check that reached them.
    too_costly: AtomicBool,
}

impl PathCheck for ArgumentCheck {
    fn to_second_count(&self, ended: &AtomicBool) -> Option<bool> {
        let count = protected::SECOND_COUNT.min(self.most);
        let units = protected::Units::up_to(count).until(ended);
        self.protected.named_within(&self.args, &units)
    }

    fn to_its_end(&self, ended: &AtomicBool) -> Option<bool> {
        let units = protected::Units::up_to(self.most).until(ended);
        let named = self.protected.named_within(&self.args, &units);
        if units.at_limit() {
            self.too_costly.store(true, Ordering::Relaxed);
        }
        named
    }
}

impl ArgumentCheck {
    /// The check of `args` for the paths `protected` holds, up to the third
    /// count.
    fn new(protected: Arc<ProtectedPaths>, args: Arc<Value>) -> ArgumentCheck {
        ArgumentCheck {
            protected,
            args,
            most: protected::THIRD_COUNT,
            too_costly: AtomicBool::new(false),
        }
    }
}

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate")
            .field("instance", &self.instance)
            .finish_non_exhaustive()
    }
}

impl Gate {
    /// A gate recording to `log`. It keeps no policy: each decision is
    /// given the [`InForce`] it is made under (GAT-009).
    pub fn new(log: Arc<dyn DecisionLog>) -> Gate {
        Gate {
            log,
            ledger: None,
            next_id: AtomicU64::new(1),
            instance: String::new(),
            approvals: false,
            offload: None,
            most: protected::THIRD_COUNT,
        }
    }

    /// The gate, its decision ids `dec_<instance>_<n>` (#298). The host
    /// gives each gate that writes to a journal an instance no other gate
    /// on that journal has, such as random bits it reads from the
    /// operating system: the gate reads none itself, so it stays
    /// deterministic.
    pub fn instance(mut self, instance: &Instance) -> Gate {
        self.instance = format!("{}_", instance.0);
        self
    }

    /// The next decision's id.
    fn next_decision(&self) -> DecisionId {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        DecisionId(format!("dec_{}{n}", self.instance))
    }

    /// A gate whose asks wait for a person's answer when `in_use` (approvals
    /// in use: the policy can ask and a channel is configured; APP-005):
    /// [`check`](Self::check) gives an [`Outcome::NeedsApproval`], and
    /// [`answer`](Self::answer) decides the call again with the answer.
    /// Without, an ask is refused at once with `approval_unavailable`
    /// (gate.md, "Channels").
    pub fn approvals(mut self, in_use: bool) -> Gate {
        self.approvals = in_use;
        self
    }

    /// The call `ticket` holds, decided again with `answered` (data.md,
    /// "Phase 2 records", an answered ask): a second decision record, after
    /// the ask's. An approval is an allow with `allowed_by: "approval"` (or
    /// `"plan"`, for a plan's approval) and the approval's id, and the only
    /// way an ask gets a permit; a denial,
    /// an expiry and a request that could not be made are denies with
    /// `approval_denied`, `approval_expired` and `approval_unavailable`. As
    /// for [`check`](Self::check), the record is written before this
    /// returns, and a permit is issued only when it was.
    pub async fn answer(
        &self,
        in_force: &InForce,
        ticket: ApprovalTicket,
        answered: Answered,
    ) -> Outcome {
        let asked = ticket.decision;
        let id = self.next_decision();
        let (verdict, code, allowed_by, approval_id) = match answered {
            // A proof of another call allows nothing.
            Answered::Approved(approval)
                if approval.proves(&asked.tool, &asked.args_hash, &asked.run_id) =>
            {
                (
                    Verdict::Allow,
                    None,
                    Some("approval".to_owned()),
                    Some(approval.approval_id().to_owned()),
                )
            }
            Answered::Planned(approval)
                if approval.proves(&asked.tool, &asked.args_hash, &asked.run_id) =>
            {
                (
                    Verdict::Allow,
                    None,
                    Some("plan".to_owned()),
                    Some(approval.approval_id().to_owned()),
                )
            }
            Answered::Approved(approval) | Answered::Planned(approval) => (
                Verdict::Deny,
                Some("approval_unavailable".to_owned()),
                None,
                Some(approval.approval_id().to_owned()),
            ),
            Answered::Denied { approval_id } => (
                Verdict::Deny,
                Some("approval_denied".to_owned()),
                None,
                Some(approval_id),
            ),
            Answered::Expired { approval_id } => (
                Verdict::Deny,
                Some("approval_expired".to_owned()),
                None,
                Some(approval_id),
            ),
            Answered::Unavailable => (
                Verdict::Deny,
                Some("approval_unavailable".to_owned()),
                None,
                None,
            ),
        };
        let answers = Some(asked.id.clone());
        // Answered under another policy than the ask's (GAT-009): the
        // answer is decided under the policy in force, and names both.
        let policy_hash = in_force.hash();
        let asked_policy_hash = if asked.policy_hash == policy_hash {
            asked.asked_policy_hash.clone()
        } else {
            Some(asked.policy_hash.to_string())
        };
        let mut decision = Decision {
            id,
            verdict,
            code,
            allowed_by,
            approval_id,
            answers,
            // Only the ask says why its plan did not answer.
            plan: None,
            policy_hash,
            asked_policy_hash,
            ..asked
        };
        // An approved call is an allowed call, and an allowed call takes from
        // its budgets (ruling 6 on #211). No approval lifts a budget, so one
        // spent while the call waited refuses it, `budget_exceeded`.
        if decision.verdict == Verdict::Allow {
            self.budgets(in_force, &mut decision).await;
            if decision.verdict != Verdict::Allow {
                decision.allowed_by = None;
            }
        }
        if self.log.record(&decision).await.is_err() {
            // I1: no record, no permit.
            decision.verdict = Verdict::Deny;
            decision.allowed_by = None;
            decision.code = Some("decision_log_unavailable".to_owned());
            return Outcome::Denied(decision);
        }
        match decision.verdict {
            Verdict::Allow => Outcome::Allowed(Permit {
                decision: decision.id,
                run: decision.run_id,
                tool: decision.tool,
                args_hash: decision.args_hash,
                rules: decision.rules,
            }),
            Verdict::Ask | Verdict::Deny => Outcome::Denied(decision),
        }
    }

    /// What the policy sees of `call` in `run`: the call's labels (the
    /// pessimistic default when it has none), and the facts conditions read.
    /// [`check`](Self::check) and [`preview`](Self::preview) decide with the
    /// same facts.
    fn facts(call: &Call, run: &RunState) -> (Vec<LabelUse>, CallFacts) {
        let used = call.labels.clone().unwrap_or_else(labels::pessimistic);
        let (sources, sinks) = labels::split(&used);
        let facts = CallFacts::new(call.tool.clone(), Value::clone(&call.args))
            .caller(call.caller)
            .sources(sources)
            .sinks(sinks)
            .run_calls(run.calls)
            .run_taint(run.taint.iter().cloned())
            .conversation_taint(run.conversation_taint.iter().flatten().cloned());
        (used, facts)
    }

    /// A plan preview's decision on `call` (APP-001; note 2 on #288): the
    /// policy's verdict on the same facts [`check`](Self::check) decides
    /// with, in the policy's own evaluation, deciding only the rules whose
    /// conditions read nothing in `unknowns`. Nothing is recorded, no budget
    /// is counted and no permit is made: a preview allows no call. A deny
    /// with [`Preview::depends`](callgate_policy::Preview::depends) false is
    /// certain.
    pub fn preview(
        &self,
        in_force: &InForce,
        call: &Call,
        run: &RunState,
        unknowns: &Unknowns,
    ) -> Preview {
        let (_, facts) = Self::facts(call, run);
        in_force.policy().preview(&facts, unknowns)
    }

    /// The first step of the preview of a plan's `sites` (APP-001), each its
    /// call and what is not known of it: the arguments of the call that are
    /// known, read for the paths `in_force` protects as
    /// [`read_paths`](Self::read_paths) reads a call's. Arguments not known
    /// are not judged for this: the runtime check stands for them. One read
    /// for each site, in order.
    ///
    /// The sites together hold this thread for no more than the first count
    /// ([`protected::FIRST_COUNT`]), however many there are: then it is
    /// given back before the next is read (rule 7 in [`protected`]).
    pub async fn read_sites(
        &self,
        in_force: &InForce,
        sites: &[(&Call, &Unknowns)],
        asker: &str,
    ) -> Vec<SitePathsRead> {
        let mut reads = Vec::with_capacity(sites.len());
        // The units added since this thread was last given back.
        let mut held = 0;
        for &(call, unknowns) in sites {
            let known = Arc::new(Self::known_arguments(call, unknowns));
            let mut here = self.read_within(in_force, &known, held);
            if here.is_err()
                && held > 0
                && let Some(host) = &self.offload
            {
                host.give_back().await;
                held = 0;
                here = self.read_within(in_force, &known, held);
            }
            let read = match here {
                Ok((read, units)) => {
                    held += units;
                    read
                }
                Err(NotEnded) => {
                    held = 0;
                    self.read_paths_in_a_slot(in_force, &known, asker).await
                }
            };
            reads.push(SitePathsRead(PathsRead {
                args: Arc::clone(&call.args),
                ..read
            }));
        }
        reads
    }

    /// The arguments of `call`, a plan's site, that are not in `unknowns`.
    fn known_arguments(call: &Call, unknowns: &Unknowns) -> Value {
        match call.args() {
            _ if unknowns.every_argument() => Value::Null,
            Value::Object(map) => Value::Object(
                map.iter()
                    .filter(|(key, _)| !unknowns.arguments.contains(key))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            ),
            _ if !unknowns.arguments.is_empty() => Value::Null,
            other => other.clone(),
        }
    }

    /// A plan site's preview (APP-001): the question [`check`](Self::check)
    /// asks at runtime, in its order. First `paths`, the read of its known
    /// arguments: a site that names a protected path in them is refused
    /// whatever its other arguments are, a certain deny (the ruling of 9
    /// Dec on #288). Then the policy ([`preview`](Self::preview)). Nothing
    /// is recorded or allowed.
    pub fn preview_call(
        &self,
        in_force: &InForce,
        call: &Call,
        paths: &SitePathsRead,
        run: &RunState,
        unknowns: &Unknowns,
    ) -> Previewed {
        if let Some(refusal) = paths.0.refuses(in_force, call) {
            return Previewed::Refused(refusal);
        }
        Previewed::Policy(self.preview(in_force, call, run, unknowns))
    }

    /// If [`check`](Self::check) would ask about `call` in `run` before
    /// its budgets, the rules that ask: those of its matching rules whose
    /// verdict is `ask` (APP-001). A call that names a protected path, a
    /// run whose conversation taint is unknown, a call refused before, or
    /// a call one of `run`'s live grants covers is not asked about: `None`.
    /// [`check`](Self::check) allows that call by the grant (step 4), so a
    /// plan's site is never spent on it: one call spends one authority
    /// (ruling 1 of 22 Dec on #289). Nothing is recorded or allowed.
    ///
    /// The host asks this before the check, so an approved plan answers
    /// the call or the ask's one record says why it did not (the ruling of
    /// 13 Dec on #288). A plan's site answers the ask only if each of these
    /// rules is among the rules the site was shown with (ruling 7).
    ///
    /// `paths` is the read of the call's arguments, the one `check` takes
    /// after it, and `run` was read once that had ended (#823).
    pub fn asking(
        &self,
        in_force: &InForce,
        call: &Call,
        paths: &PathsRead,
        run: &RunState,
    ) -> Option<Vec<String>> {
        if call.refused.is_some()
            || run.conversation_taint.is_none()
            || paths.refuses(in_force, call).is_some()
        {
            return None;
        }
        let (used, facts) = Self::facts(call, run);
        let evaluation = in_force.policy().evaluate(&facts);
        if evaluation.verdict != Verdict::Ask || evaluation.code.is_some() {
            return None;
        }
        let asking = in_force.policy().asking(&evaluation.matched);
        // Step 4 of `check`, by the same test on the same grants.
        let rules: Vec<&str> = asking.iter().map(String::as_str).collect();
        let labels: Vec<&str> = used.iter().map(|used| used.label.as_str()).collect();
        if run
            .grants
            .iter()
            .any(|grant| grant.covers(&call.tool, &call.args, &rules, &labels))
        {
            return None;
        }
        Some(asking)
    }

    /// The gate, handing a check for protected paths that stops at its first
    /// count ([`protected::FIRST_COUNT`]) to `offload`, so a large argument
    /// cannot stall the async threads (#297, #815, rule 7 in
    /// [`protected`]). Without one, every check runs to its end, or to the
    /// third count, where it is asked for.
    pub fn offloading(mut self, offload: Arc<dyn Offload>) -> Gate {
        self.offload = Some(offload);
        self
    }

    /// The gate, refusing a call whose check for protected paths costs more
    /// than `count` units, in place of [`protected::THIRD_COUNT`] (#846). It
    /// can only be lowered, so no host lets a dearer call through.
    #[doc(hidden)]
    pub fn checking_up_to(mut self, count: u64) -> Gate {
        self.most = count.min(protected::THIRD_COUNT);
        self
    }

    /// How many checks for protected paths this gate's [`Offload`] runs at
    /// once; `None` without one, or when it says no number.
    pub fn check_slots(&self) -> Option<usize> {
        self.offload.as_ref()?.slots()
    }

    /// The first step of a decision: a call's arguments read for the paths
    /// `in_force` protects (#297; I4). A check that takes more than the
    /// first count is made through the [`Offload`], when there is one, in
    /// `asker`'s turn, which can take a while; if that fails, the call
    /// counts as naming one. One that reaches the third count stops there,
    /// and the call is refused for its cost (#846). Nothing is decided or
    /// recorded.
    ///
    /// What the decision uses of the run ([`RunState`]) is read after this
    /// returns (#823).
    pub async fn read_paths(
        &self,
        in_force: &InForce,
        args: &Arc<Value>,
        asker: &str,
    ) -> PathsRead {
        match self.read_paths_here(in_force, args) {
            Ok(read) => read,
            Err(NotEnded) => self.read_paths_in_a_slot(in_force, args, asker).await,
        }
    }

    /// [`read_paths`](Self::read_paths) for arguments whose check
    /// [`read_paths_here`](Self::read_paths_here) did not end: through the
    /// [`Offload`], from the start.
    pub async fn read_paths_in_a_slot(
        &self,
        in_force: &InForce,
        args: &Arc<Value>,
        asker: &str,
    ) -> PathsRead {
        let check = Arc::new(ArgumentCheck {
            most: self.most,
            ..ArgumentCheck::new(Arc::clone(in_force.protected()), Arc::clone(args))
        });
        let named = match &self.offload {
            Some(offload) => offload.run(asker, Arc::clone(&check) as _).await,
            None => None,
        };
        let refusal = match named {
            Some(false) => None,
            None if check.too_costly.load(Ordering::Relaxed) => Some(PathsRefusal::TooCostly),
            // Named, or never read.
            Some(true) | None => Some(PathsRefusal::Protected),
        };
        PathsRead {
            args: Arc::clone(args),
            protected: Arc::clone(in_force.protected()),
            refusal,
        }
    }

    /// [`read_paths`](Self::read_paths) without a wait: on this thread, up
    /// to the first count when there is an [`Offload`]. Past it there is no
    /// read, whatever the check met so far.
    pub fn read_paths_here(
        &self,
        in_force: &InForce,
        args: &Arc<Value>,
    ) -> Result<PathsRead, NotEnded> {
        self.read_within(in_force, args, 0).map(|(read, _)| read)
    }

    /// [`read_paths_here`](Self::read_paths_here) with what is left of the
    /// first count after `held` units of it, and the units this read added.
    fn read_within(
        &self,
        in_force: &InForce,
        args: &Arc<Value>,
        held: u64,
    ) -> Result<(PathsRead, u64), NotEnded> {
        let count = match self.offload {
            Some(_) => protected::FIRST_COUNT.saturating_sub(held).min(self.most),
            None => self.most,
        };
        let units = protected::Units::up_to(count);
        let refusal = match in_force.protected().named_within(args, &units) {
            Some(named) => named.then_some(PathsRefusal::Protected),
            None if self.offload.is_some() => return Err(NotEnded),
            None => Some(PathsRefusal::TooCostly),
        };
        let read = PathsRead {
            args: Arc::clone(args),
            protected: Arc::clone(in_force.protected()),
            refusal,
        };
        Ok((read, units.done()))
    }

    /// The gate, counting budgets in `ledger` (GAT-007). A policy with
    /// budgets and no ledger refuses every call they apply to: they cannot
    /// be counted, and an uncounted budget must not let calls through.
    pub fn with_ledger(mut self, ledger: Arc<dyn BudgetLedger>) -> Gate {
        self.ledger = Some(ledger);
        self
    }

    /// Decides on `call`. The decision record is written before this returns;
    /// a permit is issued only for an allow whose record was written.
    ///
    /// The second step of a decision: `paths` is the read of the call's
    /// arguments ([`read_paths`](Self::read_paths)), and the host read `run`
    /// once that had ended (#823). One read serves [`asking`](Self::asking)
    /// and this.
    pub async fn check(
        &self,
        in_force: &InForce,
        call: &Call,
        paths: &PathsRead,
        run: &RunState,
    ) -> Outcome {
        let (used, facts) = Self::facts(call, run);
        // #297 (I4): a call that names a protected path is refused before
        // the policy runs, so no rule, preset, grant or approval lifts it.
        // So is one whose arguments cost too much to read (#846).
        let refused = paths.refuses(in_force, call);
        // GAT-005, ruling 2 on #209: a conversation whose taint the host
        // could not read is decided by no rule. The call is denied, and
        // the denial is recorded like any other.
        let evaluation = if let Some(refusal) = refused {
            Evaluation {
                verdict: Verdict::Deny,
                matched: Vec::new(),
                code: None,
                reason: Some(refusal.reason().to_owned()),
                rule: None,
            }
        } else if run.conversation_taint.is_none() {
            Evaluation {
                verdict: Verdict::Deny,
                matched: Vec::new(),
                code: None,
                reason: None,
                rule: None,
            }
        } else if let Some(reason) = &run.conversation_spent {
            // APP-008: a spent conversation is decided by no rule either.
            Evaluation {
                verdict: Verdict::Deny,
                matched: Vec::new(),
                code: None,
                reason: Some(reason.clone()),
                rule: None,
            }
        } else {
            in_force.policy().evaluate(&facts)
        };
        let code = match (evaluation.verdict, evaluation.code) {
            _ if refused.is_some() => refused.map(PathsRefusal::code),
            (_, None) if run.conversation_taint.is_none() => Some("taint_unavailable"),
            (_, None) if run.conversation_spent.is_some() => Some("too_many_denials"),
            (_, Some(DenyCode::NoMatchingRule)) => Some("no_matching_rule"),
            (_, Some(DenyCode::Rule)) => Some("denied_by_rule"),
            // gate.md, step 3: with no channel, an ask is enforced as a deny
            // at once; with approvals in use it waits for an answer.
            (Verdict::Ask, None) if self.approvals => None,
            (Verdict::Ask, None) => Some("approval_unavailable"),
            (Verdict::Allow | Verdict::Deny, None) => None,
        };
        let mut decision = Decision {
            id: self.next_decision(),
            run_id: run.run_id.clone(),
            tool: call.tool.clone(),
            caller: call.caller,
            verdict: evaluation.verdict,
            code: code.map(str::to_owned),
            rules: evaluation.matched,
            reason: evaluation.reason,
            labels: used,
            run_taint: run.taint.clone(),
            conversation_taint: run.conversation_taint.clone().unwrap_or_default(),
            sequence: call.sequence,
            rule: evaluation.rule,
            args_hash: args_hash(&call.args),
            policy_hash: in_force.hash(),
            budgets: Vec::new(),
            allowed_by: None,
            approval_id: None,
            grant_id: None,
            answers: call.answers.clone(),
            plan: None,
            asked_policy_hash: call
                .asked
                .clone()
                .filter(|asked| *asked != in_force.hash().to_string()),
        };
        // Step 4 (APP-004): an ask a live grant covers is an allow, named by
        // the grant. Only an ask: a deny is never loosened, and a person's
        // refusal below still stands.
        if decision.verdict == Verdict::Ask && call.refused.is_none() {
            let asking: Vec<&str> = decision
                .rules
                .iter()
                .map(String::as_str)
                .filter(|rule| in_force.policy().verdict_of(rule) == Some(Verdict::Ask))
                .collect();
            let labels: Vec<&str> = decision
                .labels
                .iter()
                .map(|used| used.label.as_str())
                .collect();
            if let Some(grant) = run
                .grants
                .iter()
                .find(|grant| grant.covers(&call.tool, &call.args, &asking, &labels))
            {
                decision.verdict = Verdict::Allow;
                decision.code = None;
                decision.allowed_by = Some("grant".to_owned());
                decision.grant_id = Some(grant.grant_id.clone());
            }
        }
        // A person's refusal before the run was suspended stands: the
        // policy now can make the call stricter, never looser (A3 of the
        // review of #280). A deny keeps its own code.
        if let Some(refused) = &call.refused
            && decision.verdict != Verdict::Deny
        {
            decision.verdict = Verdict::Deny;
            decision.code = Some(refused.code().to_owned());
            decision.approval_id = Some(refused.approval_id().to_owned());
        }
        // Step 5: an allowed call, or an ask before anyone is asked (ruling
        // 7 on #211), is checked against its budgets; only an allowed call
        // takes from them (ruling 6). A deny takes nothing and names none.
        if matches!(decision.verdict, Verdict::Allow | Verdict::Ask) {
            self.budgets(in_force, &mut decision).await;
        }
        // An allow here that no grant answered needed nobody: the policy's
        // rules allowed it (`allowed_by: "rule"`, ruling 3 on #214;
        // APP-002). A grant's allow keeps `"grant"` (APP-004, #289). A
        // plan's or a person's approval allows only through `answer`.
        if decision.verdict == Verdict::Allow && decision.allowed_by.is_none() {
            decision.allowed_by = Some("rule".to_owned());
        }

        // A call that still asks, which the run's approved plan did not
        // answer: its decision says why (APP-001).
        if decision.verdict == Verdict::Ask && decision.code.is_none() {
            decision.plan = call.plan.clone();
        }
        if self.log.record(&decision).await.is_err() {
            // I1: no record, no permit, and nothing allowed it.
            decision.code = Some("decision_log_unavailable".to_owned());
            decision.allowed_by = None;
            decision.plan = None;
            return Outcome::Denied(decision);
        }
        match decision.verdict {
            Verdict::Allow => Outcome::Allowed(Permit {
                decision: decision.id,
                run: decision.run_id,
                tool: decision.tool,
                args_hash: decision.args_hash,
                rules: decision.rules,
            }),
            Verdict::Ask if decision.code.is_none() => {
                Outcome::NeedsApproval(ApprovalTicket { decision })
            }
            Verdict::Ask | Verdict::Deny => Outcome::Denied(decision),
        }
    }
}

impl Gate {
    /// Step 5 on `decision`: records every budget that applies, and turns
    /// the decision into a `budget_exceeded` deny when one is spent, or a
    /// `decision_log_unavailable` deny when the counters cannot be read.
    async fn budgets(&self, in_force: &InForce, decision: &mut Decision) {
        let applicable = in_force.policy().budgets_for(&decision.tool);
        if applicable.is_empty() {
            return;
        }
        let charges: Vec<Charge> = applicable
            .iter()
            .map(|budget| Charge::of(budget, &decision.run_id, &decision.tool))
            .collect();
        let take = decision.verdict == Verdict::Allow;
        let used = match &self.ledger {
            Some(ledger) => ledger.charge(&charges, take).await,
            None => Err(LedgerError::new("no budget store")),
        }
        .and_then(|used| {
            // One use per charge, in order, or the answer cannot be trusted
            // (#260, finding 3): a short answer must never let a call through.
            let matches = used.len() == charges.len()
                && used
                    .iter()
                    .zip(&charges)
                    .all(|(used, charge)| used.id == charge.id);
            if matches {
                Ok(used)
            } else {
                Err(LedgerError::new(
                    "the ledger's answer does not match the budgets",
                ))
            }
        });
        match used {
            Ok(used) => {
                let spent = used
                    .iter()
                    .zip(&applicable)
                    .find(|(used, _)| used.spent())
                    .map(|(used, budget)| budgets::refusal_reason(used, budget));
                decision.budgets = used;
                if let Some(reason) = spent {
                    decision.verdict = Verdict::Deny;
                    decision.code = Some("budget_exceeded".to_owned());
                    decision.reason = Some(reason);
                    decision.rule = None;
                }
            }
            Err(_) => {
                // Uncounted, a budget must not let a call through. The deny
                // says why, not what the matching rule said; the ledger logs
                // its own error (#260).
                decision.verdict = Verdict::Deny;
                decision.code = Some("decision_log_unavailable".to_owned());
                decision.reason = Some("the budget counters could not be read".to_owned());
                decision.rule = None;
            }
        }
    }
}

#[cfg(test)]
impl Gate {
    /// Both steps of a decision, for a test that gives the run's state.
    async fn check_fixed(&self, in_force: &InForce, call: &Call, run: &RunState) -> Outcome {
        let paths = self.read_paths(in_force, call.shared_args(), "").await;
        self.check(in_force, call, &paths, run).await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use callgate_policy::{Policy, Rule};

    /// A gate with the policy it decides under, called as it was before
    /// the gate took the policy at each call (#697), so a test line that
    /// checks a call through it stays as it was.
    struct Bound<'a>(&'a Gate, &'a InForce);

    impl Bound<'_> {
        async fn check(&self, call: &Call, run: &RunState) -> Outcome {
            self.0.check_fixed(self.1, call, run).await
        }
    }

    /// #298: two gates with their own instances, as two `serve`s on one
    /// store, never share a decision id, an answer's included; a gate
    /// without one keeps `dec_<n>`.
    #[tokio::test]
    async fn gat_001_gates_with_instances_share_no_decision_id() {
        let policy = || Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let call = Call::new("svc.t", json!({}));
        let run = RunState::new("run_1");
        let mut ids = std::collections::HashSet::new();
        for instance in ["A1", "B2"] {
            let in_force = InForce::of(policy());
            let gate = Gate::new(Arc::new(MemoryDecisionLog::new()))
                .approvals(true)
                .instance(&Instance::new(instance).expect("an instance"));
            let Outcome::NeedsApproval(ticket) = gate.check_fixed(&in_force, &call, &run).await
            else {
                panic!("an ask");
            };
            let asked = ticket.decision().id.to_string();
            assert_eq!(asked, format!("dec_{instance}_1"));
            let Outcome::Denied(answer) =
                gate.answer(&in_force, ticket, Answered::Unavailable).await
            else {
                panic!("a denial");
            };
            assert!(ids.insert(asked));
            assert!(ids.insert(answer.id.to_string()));
        }
        let in_force = InForce::of(policy());
        let plain = Gate::new(Arc::new(MemoryDecisionLog::new()));
        let Outcome::Denied(decision) = plain.check_fixed(&in_force, &call, &run).await else {
            panic!("refused: no approvals");
        };
        assert_eq!(decision.id.to_string(), "dec_1");
        for refused in ["", "a-b", "é", &"x".repeat(MAX_INSTANCE_CHARS + 1)] {
            assert!(Instance::new(refused).is_none(), "{refused:?}");
        }
    }

    /// APP-008 (#219), the architect's review of #291: a spent conversation
    /// is checked after a protected path and an unread conversation taint,
    /// and before the policy, so no rule decides a call of a spent
    /// conversation, an allowing one included.
    #[tokio::test]
    async fn app_008_a_spent_conversation_comes_after_protected_paths_and_taint_and_before_the_policy()
     {
        let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy).protecting(ProtectedPaths::new(
            ["/p/callgate.toml".to_owned()],
            ["/p/state".to_owned()],
            "/p".to_owned(),
            None,
        ));
        let gate = Gate::new(Arc::new(MemoryDecisionLog::new()));
        let gate = Bound(&gate, &in_force);
        let plain = Call::new("svc.write", json!({"path": "/p/notes.txt"}));
        let protected = Call::new("svc.write", json!({"path": "/p/callgate.toml"}));
        let spent = || RunState::new("run_1").conversation_spent("five denials");
        let code = |outcome: Outcome| {
            let Outcome::Denied(decision) = outcome else {
                panic!("not refused");
            };
            decision.code
        };
        assert!(
            matches!(
                gate.check(&plain, &RunState::new("run_1")).await,
                Outcome::Allowed(..)
            ),
            "the policy allows the call"
        );
        assert_eq!(
            code(gate.check(&plain, &spent()).await).as_deref(),
            Some("too_many_denials")
        );
        assert_eq!(
            code(
                gate.check(&plain, &spent().conversation_taint_unavailable())
                    .await
            )
            .as_deref(),
            Some("taint_unavailable")
        );
        assert_eq!(
            code(gate.check(&protected, &spent()).await).as_deref(),
            Some("protected_path")
        );
    }

    /// A text whose check goes to the offload: 1 MiB.
    const LARGE: usize = 1 << 20;

    /// #297, rule 7 (ruling on #309): a call whose strings hold over 1 MiB
    /// is checked for protected paths through the host's offload, a small
    /// one is not, and a large call whose check could not run is refused.
    #[tokio::test]
    async fn gat_002_a_large_call_is_checked_through_the_offload() {
        struct Counting {
            runs: AtomicU64,
            fails: bool,
        }

        #[async_trait]
        impl Offload for Counting {
            async fn run(&self, _: &str, check: Arc<dyn PathCheck>) -> Option<bool> {
                self.runs.fetch_add(1, Ordering::Relaxed);
                if self.fails {
                    return None;
                }
                check.to_its_end(&AtomicBool::new(false))
            }

            async fn give_back(&self) {}
        }

        let policy = Policy::new(vec![
            Rule::new("ok", Verdict::Allow)
                .tools(["svc.write"])
                .reason("writing is allowed"),
        ])
        .expect("policy");
        let paths = || {
            ProtectedPaths::new(
                ["/p/callgate.toml".to_owned()],
                ["/p/state".to_owned()],
                "/p".to_owned(),
                None,
            )
        };
        let large = "x".repeat(LARGE);
        // The large text is read before the path, so the check does not end
        // at the name before it comes to it.
        let calls = [
            (json!({"path": "/p/notes.txt"}), false, false),
            (json!({"path": "/p/callgate.toml"}), false, true),
            (json!({"path": "/p/notes.txt", "text": large}), true, false),
            (
                json!({"path": "/p/callgate.toml", "text": large}),
                true,
                true,
            ),
        ];
        for fails in [false, true] {
            let offload = Arc::new(Counting {
                runs: AtomicU64::new(0),
                fails,
            });
            let log = Arc::new(MemoryDecisionLog::new());
            let in_force = InForce::of(policy.clone()).protecting(paths());
            let gate = Gate::new(log.clone()).offloading(offload.clone());
            for (args, offloaded, named) in &calls {
                let before = offload.runs.load(Ordering::Relaxed);
                let outcome = gate
                    .check_fixed(
                        &in_force,
                        &Call::new("svc.write", args.clone()),
                        &RunState::new("run_1"),
                    )
                    .await;
                let ran = offload.runs.load(Ordering::Relaxed) - before;
                assert_eq!(ran, u64::from(*offloaded), "offloaded: {offloaded}");
                let refused = *named || (*offloaded && fails);
                assert_eq!(
                    matches!(outcome, Outcome::Denied(_)),
                    refused,
                    "named {named}, offloaded {offloaded}, failing offload {fails}"
                );
                let code = log.records().last().and_then(|record| record.code.clone());
                assert_eq!(code.as_deref(), refused.then_some("protected_path"));
            }
        }
    }

    /// #823: a read of a call's arguments counts for that call under the
    /// paths it was read for. With a call that has other arguments, equal
    /// ones included, or under a value that protects other paths, the call
    /// counts as naming a protected path: it is not asked about, and it is
    /// refused.
    #[tokio::test]
    async fn gat_005_a_read_of_other_arguments_or_other_paths_allows_no_call() {
        let policy = Policy::new(vec![
            Rule::new("ok", Verdict::Allow).tools(["svc.write"]),
            Rule::new("asks", Verdict::Ask).tools(["svc.send"]),
        ])
        .expect("policy");
        let protecting = || {
            InForce::of(policy.clone()).protecting(ProtectedPaths::new(
                ["/p/callgate.toml".to_owned()],
                [],
                "/p".to_owned(),
                None,
            ))
        };
        let (in_force, other) = (protecting(), protecting());
        let gate = Gate::new(Arc::new(MemoryDecisionLog::new())).approvals(true);
        let run = RunState::new("run_1");
        let args = Arc::new(json!({"path": "/p/notes.txt"}));
        let write = Call::new("svc.write", Arc::clone(&args));
        let send = Call::new("svc.send", Arc::clone(&args));
        let read = gate.read_paths(&in_force, &args, "").await;
        assert!(read.is_of(&in_force, &args));
        assert!(matches!(
            gate.check(&in_force, &write, &read, &run).await,
            Outcome::Allowed(_)
        ));
        assert_eq!(
            gate.asking(&in_force, &send, &read, &run),
            Some(vec!["asks".to_owned()])
        );

        let equal = Arc::new(Value::clone(&args));
        for (what, in_force, args) in [
            ("other arguments", &in_force, &equal),
            ("other paths", &other, &args),
        ] {
            assert!(!read.is_of(in_force, args), "{what}");
            let write = Call::new("svc.write", Arc::clone(args));
            let send = Call::new("svc.send", Arc::clone(args));
            assert_eq!(gate.asking(in_force, &send, &read, &run), None, "{what}");
            let Outcome::Denied(decision) = gate.check(in_force, &write, &read, &run).await else {
                panic!("{what}: not refused");
            };
            assert_eq!(decision.code.as_deref(), Some("protected_path"), "{what}");
        }
    }

    /// #846: a call past the third count is refused wherever the gate uses
    /// its read, with that count's code: at its decision, at a site's
    /// preview, and it is not asked about. A host can lower the count, for a
    /// test, and never raise it.
    #[tokio::test]
    async fn gat_002_846_the_gate_uses_no_read_past_the_third_count() {
        let policy = Policy::new(vec![Rule::new("asks", Verdict::Ask)]).expect("policy");
        let in_force = InForce::of(policy).protecting(ProtectedPaths::new(
            ["/p/callgate.toml".to_owned()],
            [],
            "/p".to_owned(),
            None,
        ));
        let gate = || Gate::new(Arc::new(MemoryDecisionLog::new())).approvals(true);
        let call = Call::new("svc.send", json!({"text": "some words in a text"}));
        let run = RunState::new("run_1");
        let none = Unknowns::default();
        for (gate, refused) in [(gate(), false), (gate().checking_up_to(50), true)] {
            let read = gate.read_paths(&in_force, call.shared_args(), "").await;
            let asking = gate.asking(&in_force, &call, &read, &run);
            assert_eq!(asking.is_none(), refused, "{asking:?}");
            let sites = gate.read_sites(&in_force, &[(&call, &none)], "").await;
            let shown = gate.preview_call(&in_force, &call, &sites[0], &run, &none);
            let site = matches!(shown, Previewed::Refused(PathsRefusal::TooCostly));
            assert_eq!(site, refused, "{shown:?}");
            match gate.check(&in_force, &call, &read, &run).await {
                Outcome::Denied(decision) => {
                    assert!(refused, "{decision:?}");
                    assert_eq!(decision.code.as_deref(), Some("arguments_too_costly"));
                }
                other => assert!(!refused, "{other:?}"),
            }
        }
        assert_eq!(gate().most, protected::THIRD_COUNT);
        assert_eq!(gate().checking_up_to(u64::MAX).most, protected::THIRD_COUNT);
    }

    /// #846: a gate with slots whose count is lowered to `count`, as a host
    /// may: of two texts a byte apart, one is made and one is refused for its
    /// cost, when the check is made here and when it goes to a slot.
    async fn a_lowered_count_holds_with_slots(count: u64) {
        /// The host's order: to the second count, then to its end.
        struct Slot;
        #[async_trait]
        impl Offload for Slot {
            async fn run(&self, _: &str, check: Arc<dyn PathCheck>) -> Option<bool> {
                let here = AtomicBool::new(false);
                check
                    .to_second_count(&here)
                    .or_else(|| check.to_its_end(&here))
            }

            async fn give_back(&self) {}
        }
        let policy = Policy::new(vec![Rule::new("ok", Verdict::Allow)]).expect("policy");
        let paths =
            || ProtectedPaths::new(["/p/callgate.toml".to_owned()], [], "/p".to_owned(), None);
        let args = |bytes: usize| json!({"text": "x".repeat(bytes)});
        let cost = |bytes: usize| {
            let units = protected::Units::up_to(u64::MAX);
            assert_eq!(paths().named_within(&args(bytes), &units), Some(false));
            units.done()
        };
        let (mut made, mut over) = (1, 1 << 20);
        assert!(cost(made) <= count && cost(over) > count);
        while over - made > 1 {
            let middle = usize::midpoint(made, over);
            if cost(middle) <= count {
                made = middle;
            } else {
                over = middle;
            }
        }
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy).protecting(paths());
        let gate = Gate::new(log.clone())
            .offloading(Arc::new(Slot))
            .checking_up_to(count);
        for (bytes, code) in [(made, None), (over, Some("arguments_too_costly"))] {
            let call = Call::new("svc.write", args(bytes));
            let outcome = gate
                .check_fixed(&in_force, &call, &RunState::new("run_1"))
                .await;
            let refused = matches!(outcome, Outcome::Denied(_));
            assert_eq!(
                refused,
                code.is_some(),
                "{bytes} bytes, {} units",
                cost(bytes)
            );
            let said = log.records().last().and_then(|record| record.code.clone());
            assert_eq!(said.as_deref(), code, "{bytes} bytes");
        }
    }

    #[tokio::test]
    async fn gat_002_846_a_count_under_the_first_is_held_by_a_gate_with_slots() {
        // The check just over it would end on this thread, under the first.
        a_lowered_count_holds_with_slots(protected::FIRST_COUNT / 2).await;
    }

    #[tokio::test]
    async fn gat_002_846_a_count_between_the_first_and_the_second_is_held_in_a_slot() {
        // The check just over it would end in its slot, under the second.
        a_lowered_count_holds_with_slots(protected::SECOND_COUNT / 2).await;
    }

    /// #846: a check that stopped because its call is gone did not reach the
    /// count, so nothing is said of its cost.
    #[test]
    fn gat_002_846_a_check_whose_call_is_gone_is_not_too_costly() {
        let check = |most| ArgumentCheck {
            protected: Arc::new(ProtectedPaths::new(
                ["/p/callgate.toml".to_owned()],
                [],
                "/p".to_owned(),
                None,
            )),
            args: Arc::new(json!({"text": "some words in a text"})),
            most,
            too_costly: AtomicBool::new(false),
        };
        for (most, gone, costly) in [
            (50, false, true),
            (50, true, false),
            (u64::MAX, true, false),
        ] {
            let check = check(most);
            assert_eq!(check.to_its_end(&AtomicBool::new(gone)), None);
            assert_eq!(
                check.too_costly.load(Ordering::Relaxed),
                costly,
                "{most}, {gone}"
            );
        }
    }

    /// #823: a read without a wait is of a small call alone, and is the read
    /// `check` takes. A large call, which the gate reads through the
    /// offload, is not read by it.
    #[tokio::test]
    async fn gat_005_a_read_without_a_wait_is_of_a_small_call_alone() {
        struct Never;

        #[async_trait]
        impl Offload for Never {
            async fn run(&self, _: &str, _: Arc<dyn PathCheck>) -> Option<bool> {
                panic!("a read without a wait went to the offload");
            }

            async fn give_back(&self) {}
        }

        let policy = Policy::new(vec![Rule::new("ok", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy).protecting(ProtectedPaths::new(
            ["/p/callgate.toml".to_owned()],
            [],
            "/p".to_owned(),
            None,
        ));
        let gate = Gate::new(Arc::new(MemoryDecisionLog::new())).offloading(Arc::new(Never));
        let run = RunState::new("run_1");
        for (path, allowed) in [("/p/notes.txt", true), ("/p/callgate.toml", false)] {
            let args = Arc::new(json!({"path": path}));
            let read = gate
                .read_paths_here(&in_force, &args)
                .expect("a small call");
            let call = Call::new("svc.write", args);
            let outcome = gate.check(&in_force, &call, &read, &run).await;
            assert_eq!(matches!(outcome, Outcome::Allowed(_)), allowed, "{path}");
        }
        let large = json!({"path": "/p/notes.txt", "text": "x".repeat(LARGE)});
        assert!(gate.read_paths_here(&in_force, &Arc::new(large)).is_err());
    }

    /// APP-006, A3 of the review of #280: a call a person refused before
    /// its run was suspended is denied with that refusal's code, whatever
    /// the policy says now, and its decision names the request. A deny the
    /// policy makes itself keeps its own code: the policy can make the call
    /// stricter, never looser.
    #[tokio::test]
    async fn app_006_a_persons_refusal_stands_against_a_looser_policy() {
        let policy = Policy::new(vec![
            Rule::new("ok", Verdict::Allow).tools(["svc.refund"]),
            Rule::new("asks", Verdict::Ask).tools(["svc.ask"]),
            Rule::new("no", Verdict::Deny).tools(["svc.never"]),
        ])
        .expect("policy");
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy);
        let gate = Gate::new(log.clone()).approvals(true);
        let run = RunState::new("run_1");
        let denied = Refused::Denied {
            approval_id: "apr_1".to_owned(),
        };
        let expired = Refused::Expired {
            approval_id: "apr_2".to_owned(),
        };
        for (tool, refused, code) in [
            ("svc.refund", &denied, "approval_denied"),
            ("svc.ask", &denied, "approval_denied"),
            ("svc.refund", &expired, "approval_expired"),
            ("svc.never", &denied, "denied_by_rule"),
        ] {
            let call = Call::new(tool, json!({}))
                .sequence(2)
                .refused_before(refused.clone());
            let Outcome::Denied(decision) = gate.check_fixed(&in_force, &call, &run).await else {
                panic!("{tool}: not denied");
            };
            assert_eq!(decision.verdict, Verdict::Deny, "{tool}");
            assert_eq!(decision.code.as_deref(), Some(code), "{tool}");
        }
        let records = log.records();
        assert_eq!(records[0].approval_id.as_deref(), Some("apr_1"));
        assert_eq!(records[2].approval_id.as_deref(), Some("apr_2"));
        // With no refusal, the same call is allowed.
        let call = Call::new("svc.refund", json!({})).sequence(2);
        let gate = Bound(&gate, &in_force);
        assert!(matches!(gate.check(&call, &run).await, Outcome::Allowed(_)));
    }

    /// GAT-007 (#260, the tester's Low finding): when the budget counters
    /// cannot be read, the deny says so. It keeps neither the matching
    /// rule's id nor its reason, which would read like an allow.
    #[tokio::test]
    async fn gat_007_a_ledger_failure_names_the_counters_not_the_rule() {
        struct Failing;

        #[async_trait]
        impl BudgetLedger for Failing {
            async fn charge(&self, _: &[Charge], _: bool) -> Result<Vec<BudgetUse>, LedgerError> {
                Err(LedgerError::new("the store is gone"))
            }
        }

        let budget = callgate_policy::budgets::Budget::new(
            "calls",
            callgate_policy::budgets::BudgetScope::Run,
            ["svc.*"],
            callgate_policy::budgets::BudgetLimit::MaxCalls(5),
        )
        .expect("a valid budget");
        let policy = Policy::new(vec![
            Rule::new("ok", Verdict::Allow)
                .tools(["svc.echo"])
                .reason("echo is harmless"),
        ])
        .expect("policy")
        .with_budgets(vec![budget])
        .expect("unique budget ids");
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy);
        let gate = Gate::new(log.clone()).with_ledger(Arc::new(Failing));

        let outcome = gate
            .check_fixed(
                &in_force,
                &Call::new("svc.echo", json!({})),
                &RunState::new("run_1"),
            )
            .await;

        assert!(matches!(outcome, Outcome::Denied(_)));
        let records = log.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].code.as_deref(), Some("decision_log_unavailable"));
        assert_eq!(
            records[0].reason.as_deref(),
            Some("the budget counters could not be read")
        );
        assert_eq!(records[0].rule, None);
    }

    /// GAT-007 (#260, finding 3): a ledger whose answer does not match the
    /// charges, one use per budget with the same ids in order, cannot be
    /// trusted. It refuses the call, as a ledger error does.
    #[tokio::test]
    async fn gat_007_a_ledger_answer_that_does_not_match_refuses_the_call() {
        struct Answers(Vec<BudgetUse>);

        #[async_trait]
        impl BudgetLedger for Answers {
            async fn charge(&self, _: &[Charge], _: bool) -> Result<Vec<BudgetUse>, LedgerError> {
                Ok(self.0.clone())
            }
        }

        let use_of = |id: &str| BudgetUse {
            id: id.to_owned(),
            limit: 1,
            count: 0,
            resets_at_ms: None,
            resets_at: None,
        };
        for (case, answer) in [
            ("short", vec![]),
            ("another id", vec![use_of("other")]),
            ("long", vec![use_of("calls"), use_of("calls")]),
        ] {
            let budget = callgate_policy::budgets::Budget::new(
                "calls",
                callgate_policy::budgets::BudgetScope::Run,
                ["svc.*"],
                callgate_policy::budgets::BudgetLimit::MaxCalls(1),
            )
            .expect("a valid budget");
            let policy = Policy::new(vec![Rule::new("ok", Verdict::Allow).tools(["svc.echo"])])
                .expect("policy")
                .with_budgets(vec![budget])
                .expect("unique budget ids");
            let log = Arc::new(MemoryDecisionLog::new());
            let in_force = InForce::of(policy);
            let gate = Gate::new(log.clone()).with_ledger(Arc::new(Answers(answer)));

            let outcome = gate
                .check_fixed(
                    &in_force,
                    &Call::new("svc.echo", json!({})),
                    &RunState::new("run_1"),
                )
                .await;

            assert!(
                matches!(outcome, Outcome::Denied(_)),
                "{case}: the call went through"
            );
            assert_eq!(
                log.records()[0].code.as_deref(),
                Some("decision_log_unavailable"),
                "{case}"
            );
        }
    }

    /// APP-005: with approvals in use an ask waits ([`Outcome::NeedsApproval`],
    /// its record an ask with no code), and the answer is a second decision:
    /// an approval allows with `allowed_by: "approval"` and the approval's
    /// id, and a denial, an expiry and an unavailable request deny with their
    /// codes. Without approvals an ask is `approval_unavailable` at once.
    #[tokio::test]
    async fn app_005_an_answered_ask_is_decided_again() {
        let asks = || Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let call = Call::new("svc.refund", json!({"order": "o-1"}));
        let run = RunState::new("run_1");

        let in_force = InForce::of(asks());
        let off = Gate::new(Arc::new(MemoryDecisionLog::new()));
        let Outcome::Denied(refused) = off.check_fixed(&in_force, &call, &run).await else {
            panic!("without approvals an ask is refused")
        };
        assert_eq!(refused.code.as_deref(), Some("approval_unavailable"));

        type Answer = fn(&Call) -> Answered;
        let answers: [(Answer, Option<&str>); 4] = [
            (|call| Answered::Approved(approval(call)), None),
            (
                |_| Answered::Denied {
                    approval_id: "apr_1".into(),
                },
                Some("approval_denied"),
            ),
            (
                |_| Answered::Expired {
                    approval_id: "apr_1".into(),
                },
                Some("approval_expired"),
            ),
            (|_| Answered::Unavailable, Some("approval_unavailable")),
        ];
        for (answer, code) in answers {
            let answered = answer(&call);
            let log = Arc::new(MemoryDecisionLog::new());
            let in_force = InForce::of(asks());
            let gate = Gate::new(log.clone()).approvals(true);
            let Outcome::NeedsApproval(ticket) = gate.check_fixed(&in_force, &call, &run).await
            else {
                panic!("with approvals an ask waits")
            };
            assert_eq!(ticket.decision().verdict, Verdict::Ask);
            assert_eq!(ticket.decision().code, None);
            let asked = ticket.decision().id.clone();
            let shown = format!("{answered:?}");
            let outcome = gate.answer(&in_force, ticket, answered).await;
            let records = log.records();
            let answered = shown;
            assert_eq!(records.len(), 2, "{answered:?}");
            let decided = &records[1];
            assert_eq!(decided.answers.as_ref(), Some(&asked));
            assert_eq!(decided.code.as_deref(), code, "{answered:?}");
            match (&outcome, code) {
                (Outcome::Allowed(permit), None) => {
                    assert_eq!(permit.tool(), "svc.refund");
                    assert_eq!(decided.allowed_by.as_deref(), Some("approval"));
                    assert_eq!(decided.approval_id.as_deref(), Some("apr_1"));
                }
                (Outcome::Denied(_), Some(_)) => {
                    assert_eq!(decided.verdict, Verdict::Deny);
                    assert_eq!(decided.allowed_by, None);
                }
                (other, _) => panic!("{answered:?}: {other:?}"),
            }
        }
    }

    /// GAT-007 with APP-005: an approved ask is an allowed call, and takes
    /// from its budgets (ruling 6 on #211). No approval lifts a budget: of two
    /// asks that waited at once under a budget of one call, the first
    /// approved is allowed and takes the call, and the second, approved after
    /// it, is refused `budget_exceeded`, with no permit and no `allowed_by`.
    #[tokio::test]
    async fn gat_007_an_approved_ask_takes_from_its_budgets() {
        struct OneCall(Mutex<u64>);

        #[async_trait]
        impl BudgetLedger for OneCall {
            async fn charge(
                &self,
                charges: &[Charge],
                take: bool,
            ) -> Result<Vec<BudgetUse>, LedgerError> {
                let mut count = self.0.lock().expect("lock");
                let uses: Vec<BudgetUse> = charges
                    .iter()
                    .map(|charge| BudgetUse {
                        id: charge.id.clone(),
                        limit: charge.limit,
                        count: *count,
                        resets_at_ms: None,
                        resets_at: None,
                    })
                    .collect();
                if take && uses.iter().all(|used| !used.spent()) {
                    *count += 1;
                }
                Ok(uses)
            }
        }

        let budget = callgate_policy::budgets::Budget::new(
            "calls",
            callgate_policy::budgets::BudgetScope::Run,
            ["svc.*"],
            callgate_policy::budgets::BudgetLimit::MaxCalls(1),
        )
        .expect("a valid budget");
        let policy = Policy::new(vec![Rule::new("ask", Verdict::Ask)])
            .expect("policy")
            .with_budgets(vec![budget])
            .expect("unique budget ids");
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy);
        let gate = Gate::new(log.clone())
            .approvals(true)
            .with_ledger(Arc::new(OneCall(Mutex::new(0))));
        let call = Call::new("svc.refund", json!({"order": "o-1"}));
        let run = RunState::new("run_1");
        let Outcome::NeedsApproval(first) = gate.check_fixed(&in_force, &call, &run).await else {
            panic!("the first ask waits")
        };
        let Outcome::NeedsApproval(second) = gate.check_fixed(&in_force, &call, &run).await else {
            panic!("the second ask waits: an ask takes nothing")
        };
        let allowed = gate
            .answer(&in_force, first, Answered::Approved(approval(&call)))
            .await;
        assert!(matches!(allowed, Outcome::Allowed(_)), "{allowed:?}");
        let refused = gate
            .answer(&in_force, second, Answered::Approved(approval(&call)))
            .await;
        let Outcome::Denied(refused) = refused else {
            panic!("a spent budget let an approved call through: {refused:?}")
        };
        assert_eq!(refused.code.as_deref(), Some("budget_exceeded"));
        assert_eq!(refused.allowed_by, None);
        assert_eq!(log.records()[3].code.as_deref(), Some("budget_exceeded"));
    }

    /// A real proof that `call`, in run `run_1`, was approved in `apr_1`:
    /// its token signed, verified and spent (finding 11 of the review of
    /// #273).
    fn approval(call: &Call) -> approvals::Approval {
        let ring = approvals::KeyRing::new(vec![approvals::KeyLine {
            secret: [7u8; 32],
            expires_at_ms: None,
        }])
        .expect("a ring");
        let binding = approvals::Binding {
            approval_id: "apr_1".into(),
            item: 1,
            tool: call.tool().into(),
            args: approvals::BoundArgs::Hash(args_hash(call.args())),
            run_id: "run_1".into(),
            user: "local".into(),
            expires_at_ms: 2,
        };
        let token = approvals::sign(&ring, &binding);
        let called = approvals::Called {
            tool: call.tool(),
            arguments: call.args(),
            args_mac: None,
            run_id: "run_1",
            user: "local",
        };
        approvals::approve(
            &ring,
            &token,
            &binding,
            called,
            1,
            &mut std::collections::HashSet::new(),
        )
        .expect("approved")
    }

    /// Finding 11 of the review of #273: a proof allows only the ask of the
    /// call it proves. A proof of another tool, other arguments or another
    /// run denies the ask, `approval_unavailable`, and gives no permit.
    #[tokio::test]
    async fn app_005_a_proof_of_another_call_allows_nothing() {
        let asks = || Policy::new(vec![Rule::new("ask", Verdict::Ask)]).expect("policy");
        let asked = Call::new("svc.refund", json!({"order": "o-1"}));
        for other in [
            Call::new("svc.other", json!({"order": "o-1"})),
            Call::new("svc.refund", json!({"order": "o-2"})),
        ] {
            let log = Arc::new(MemoryDecisionLog::new());
            let in_force = InForce::of(asks());
            let gate = Gate::new(log.clone()).approvals(true);
            let Outcome::NeedsApproval(ticket) = gate
                .check_fixed(&in_force, &asked, &RunState::new("run_1"))
                .await
            else {
                panic!("with approvals an ask waits")
            };
            let outcome = gate
                .answer(&in_force, ticket, Answered::Approved(approval(&other)))
                .await;
            assert!(matches!(outcome, Outcome::Denied(_)), "{outcome:?}");
            assert_eq!(
                log.records()[1].code.as_deref(),
                Some("approval_unavailable")
            );
        }
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(asks());
        let gate = Gate::new(log.clone()).approvals(true);
        let Outcome::NeedsApproval(ticket) = gate
            .check_fixed(&in_force, &asked, &RunState::new("run_2"))
            .await
        else {
            panic!("with approvals an ask waits")
        };
        let outcome = gate
            .answer(&in_force, ticket, Answered::Approved(approval(&asked)))
            .await;
        assert!(
            matches!(outcome, Outcome::Denied(_)),
            "a proof for run_1 allowed run_2's ask: {outcome:?}"
        );
    }

    /// #30: a permit names the namespaced tool it was issued for, next to the
    /// arguments' hash, so the dispatcher can refuse any other tool.
    #[tokio::test]
    async fn gat_001_permit_is_bound_to_the_tool() {
        let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
        let in_force = InForce::of(policy);
        let gate = Gate::new(Arc::new(MemoryDecisionLog::new()));
        let call = Call::new("github.get_issue", json!({"owner": "acme"}));

        let Outcome::Allowed(permit) = gate
            .check_fixed(&in_force, &call, &RunState::new("run_1"))
            .await
        else {
            panic!("an allow-all policy allows the call");
        };

        assert_eq!(permit.tool(), "github.get_issue");
        assert_eq!(permit.args_hash(), &args_hash(call.args()));
        assert_eq!(permit.run_id(), "run_1");
    }

    /// GAT-003: the gate decides with the labels the call carries and
    /// records them; a call given none is decided, and recorded, with the
    /// pessimistic default.
    #[tokio::test]
    async fn gat_003_the_decision_records_the_labels_it_decided_with() {
        use callgate_policy::labels::{Kind, Origin};

        let policy = Policy::new(vec![
            Rule::new("reads", Verdict::Allow).when("tool.sinks.size() == 0"),
        ])
        .expect("policy");
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy);
        let gate = Gate::new(log.clone());
        let read = LabelUse {
            label: "private".to_owned(),
            kind: Kind::Source,
            from: Origin::Operator,
            entry: Some("docs.*".to_owned()),
        };
        let labelled = Call::new("docs.read", json!({})).labels(vec![read.clone()]);
        let unlabelled = Call::new("docs.read", json!({}));

        let allowed = gate
            .check_fixed(&in_force, &labelled, &RunState::new("run_1"))
            .await;
        let denied = gate
            .check_fixed(&in_force, &unlabelled, &RunState::new("run_1"))
            .await;

        assert!(matches!(allowed, Outcome::Allowed(_)));
        assert!(matches!(denied, Outcome::Denied(_)));
        let records = log.records();
        assert_eq!(records[0].labels, [read]);
        assert_eq!(records[1].labels, labels::pessimistic());
    }

    /// N5 of the re-check of #289 at `ca1ab657` (replacing R9's rule): a
    /// number that is not an integer literal equals something only in its
    /// canonical text, on either side of a constraint.
    #[test]
    fn app_004_a_number_equals_only_in_its_canonical_text() {
        let number = |text: &str| -> Value { serde_json::from_str(text).expect("a number") };
        let grant = |value: Value| LiveGrant {
            grant_id: "grt_1".to_owned(),
            tool: "svc.get".to_owned(),
            constraints: [("id".to_owned(), value)].into_iter().collect(),
            rules: Vec::new(),
            labels: Vec::new(),
        };
        let covers = |grant: &LiveGrant, given: Value| {
            grant.covers("svc.get", &serde_json::json!({"id": given}), &[], &[])
        };
        let hundred = grant(number("100"));
        assert!(covers(&hundred, number("100")));
        for other in ["100.0", "1e2", "1E2", "99.99999999999999999"] {
            assert!(!covers(&hundred, number(other)), "{other}");
        }
        let big = grant(number("9007199254740992"));
        assert!(covers(&big, number("9007199254740992")));
        assert!(!covers(&big, number("9007199254740993.0")));
        assert!(!covers(&big, number("9007199254740993")));
        let fraction = grant(number("1.5"));
        assert!(covers(&fraction, number("1.5")));
        for other in ["1.50", "15e-1", "1.5E0"] {
            assert!(!covers(&fraction, number(other)), "{other}");
        }
        let negative = grant(number("-1.5"));
        assert!(covers(&negative, number("-1.5")));
        assert!(!covers(&negative, number("-1.50")));
        // Not canonical on the grant's side: it equals nothing.
        let written = grant(number("1e3"));
        assert!(!covers(&written, number("1e3")));
        assert!(!covers(&written, number("1000")));
    }
}
