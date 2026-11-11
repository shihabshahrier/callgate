//! The gate: decisions, permits, approvals engine and plan preview
//! (docs/architecture/gate.md; GAT-001).
//!
//! [`Gate::check`] is the single decision point. For every call it evaluates
//! the policy, writes exactly one [`Decision`] to the [`DecisionLog`] before
//! returning, and hands out a [`Permit`] only for an allow whose record was
//! written. A `Permit` cannot be built, cloned or defaulted outside this crate
//! (threat-model invariant I1); the dispatcher will take one per call.

pub mod approvals;
mod canonical;

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use callgate_policy::labels::{self, LabelUse};
use callgate_policy::{CallFacts, Caller, DenyCode, Policy, Verdict};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use canonical::canonical_json;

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

/// Identifies one decision.
///
/// Unique among the decisions of one [`Gate`]: a per-gate counter. Ids that
/// stay unique across restarts and replicas come with the journal (JRN-001).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DecisionId(String);

impl fmt::Display for DecisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One call presented to the gate.
#[derive(Debug, Clone)]
pub struct Call {
    tool: String,
    args: Value,
    caller: Caller,
    sequence: Option<u64>,
    idempotency_key: Option<String>,
    /// The W3C `traceparent` of the call's span, sent downstream in `_meta`
    /// (JRN-006); none with telemetry off.
    traceparent: Option<String>,
    labels: Option<Vec<LabelUse>>,
}

impl Call {
    /// A call to `tool` (`server.tool`) with `args`, made directly.
    pub fn new(tool: impl Into<String>, args: Value) -> Self {
        Self {
            tool: tool.into(),
            args,
            caller: Caller::Direct,
            sequence: None,
            idempotency_key: None,
            traceparent: None,
            labels: None,
        }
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
}

/// What the gate knows about the run a call belongs to.
#[derive(Debug, Clone)]
pub struct RunState {
    run_id: String,
    calls: u64,
    /// The run's taint, sorted and without repeats.
    taint: Vec<String>,
}

impl RunState {
    /// A run with no calls yet, and no taint.
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            calls: 0,
            taint: Vec::new(),
        }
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
    /// `approval_unavailable` or `decision_log_unavailable`.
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
    /// What allowed an allow that was not a rule's own: `approval` for an
    /// answered ask (APP-005; data.md, "Phase 2 records").
    pub allowed_by: Option<String>,
    /// The approval that answered this call's ask: approved, denied or
    /// expired.
    pub approval_id: Option<String>,
    /// For the answer to an ask ([`Gate::answer`]), the ask's decision: the
    /// journal writes the answer at the call the ask was about.
    pub answers: Option<DecisionId>,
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
    policy: Policy,
    policy_hash: PolicyHash,
    log: Arc<dyn DecisionLog>,
    next_id: AtomicU64,
    /// Whether an ask waits for an answer (APP-005), or is refused at once.
    approvals: bool,
}

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate")
            .field("policy_hash", &self.policy_hash)
            .finish_non_exhaustive()
    }
}

impl Gate {
    /// A gate deciding with `policy` and recording to `log`.
    pub fn new(policy: Policy, log: Arc<dyn DecisionLog>) -> Gate {
        let policy_hash = PolicyHash(Digest32::of(policy.canonical().as_bytes()));
        Gate {
            policy,
            policy_hash,
            log,
            next_id: AtomicU64::new(1),
            approvals: false,
        }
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
    /// the ask's. An approval is an allow with `allowed_by: "approval"` and
    /// the approval's id, and the only way an ask gets a permit; a denial,
    /// an expiry and a request that could not be made are denies with
    /// `approval_denied`, `approval_expired` and `approval_unavailable`. As
    /// for [`check`](Self::check), the record is written before this
    /// returns, and a permit is issued only when it was.
    pub async fn answer(&self, ticket: ApprovalTicket, answered: Answered) -> Outcome {
        let asked = ticket.decision;
        let sequence = self.next_id.fetch_add(1, Ordering::Relaxed);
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
            Answered::Approved(approval) => (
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
        let mut decision = Decision {
            id: DecisionId(format!("dec_{sequence}")),
            verdict,
            code,
            allowed_by,
            approval_id,
            answers,
            ..asked
        };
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

    /// Decides on `call`. The decision record is written before this returns;
    /// a permit is issued only for an allow whose record was written.
    pub async fn check(&self, call: &Call, run: &RunState) -> Outcome {
        let used = call.labels.clone().unwrap_or_else(labels::pessimistic);
        let (sources, sinks) = labels::split(&used);
        let facts = CallFacts::new(call.tool.clone(), call.args.clone())
            .caller(call.caller)
            .sources(sources)
            .sinks(sinks)
            .run_calls(run.calls)
            .run_taint(run.taint.iter().cloned());
        let evaluation = self.policy.evaluate(&facts);
        let code = match (evaluation.verdict, evaluation.code) {
            (_, Some(DenyCode::NoMatchingRule)) => Some("no_matching_rule"),
            (_, Some(DenyCode::Rule)) => Some("denied_by_rule"),
            // gate.md, step 3: with no channel, an ask is enforced as a deny
            // at once; with approvals in use it waits for an answer.
            (Verdict::Ask, None) if self.approvals => None,
            (Verdict::Ask, None) => Some("approval_unavailable"),
            (Verdict::Allow | Verdict::Deny, None) => None,
        };
        let sequence = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut decision = Decision {
            id: DecisionId(format!("dec_{sequence}")),
            run_id: run.run_id.clone(),
            tool: call.tool.clone(),
            caller: call.caller,
            verdict: evaluation.verdict,
            code: code.map(str::to_owned),
            rules: evaluation.matched,
            reason: evaluation.reason,
            labels: used,
            run_taint: run.taint.clone(),
            sequence: call.sequence,
            rule: evaluation.rule,
            args_hash: args_hash(&call.args),
            policy_hash: self.policy_hash,
            allowed_by: None,
            approval_id: None,
            answers: None,
        };

        if self.log.record(&decision).await.is_err() {
            // I1: no record, no permit.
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
            Verdict::Ask if decision.code.is_none() => {
                Outcome::NeedsApproval(ApprovalTicket { decision })
            }
            Verdict::Ask | Verdict::Deny => Outcome::Denied(decision),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use callgate_policy::Rule;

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

        let off = Gate::new(asks(), Arc::new(MemoryDecisionLog::new()));
        let Outcome::Denied(refused) = off.check(&call, &run).await else {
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
            let gate = Gate::new(asks(), log.clone()).approvals(true);
            let Outcome::NeedsApproval(ticket) = gate.check(&call, &run).await else {
                panic!("with approvals an ask waits")
            };
            assert_eq!(ticket.decision().verdict, Verdict::Ask);
            assert_eq!(ticket.decision().code, None);
            let asked = ticket.decision().id.clone();
            let shown = format!("{answered:?}");
            let outcome = gate.answer(ticket, answered).await;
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

    /// A real proof that `call`, in run `run_1`, was approved in `apr_1`:
    /// its token signed, verified and spent (finding 11 of the review of
    /// #273).
    fn approval(call: &Call) -> approvals::Approval {
        use base64::Engine as _;
        let ring =
            approvals::KeyRing::parse(&base64::engine::general_purpose::STANDARD.encode([7u8; 32]))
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
            let gate = Gate::new(asks(), log.clone()).approvals(true);
            let Outcome::NeedsApproval(ticket) = gate.check(&asked, &RunState::new("run_1")).await
            else {
                panic!("with approvals an ask waits")
            };
            let outcome = gate
                .answer(ticket, Answered::Approved(approval(&other)))
                .await;
            assert!(matches!(outcome, Outcome::Denied(_)), "{outcome:?}");
            assert_eq!(
                log.records()[1].code.as_deref(),
                Some("approval_unavailable")
            );
        }
        let log = Arc::new(MemoryDecisionLog::new());
        let gate = Gate::new(asks(), log.clone()).approvals(true);
        let Outcome::NeedsApproval(ticket) = gate.check(&asked, &RunState::new("run_2")).await
        else {
            panic!("with approvals an ask waits")
        };
        let outcome = gate
            .answer(ticket, Answered::Approved(approval(&asked)))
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
        let gate = Gate::new(policy, Arc::new(MemoryDecisionLog::new()));
        let call = Call::new("github.get_issue", json!({"owner": "acme"}));

        let Outcome::Allowed(permit) = gate.check(&call, &RunState::new("run_1")).await else {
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
        let gate = Gate::new(policy, log.clone());
        let read = LabelUse {
            label: "private".to_owned(),
            kind: Kind::Source,
            from: Origin::Operator,
            entry: Some("docs.*".to_owned()),
        };
        let labelled = Call::new("docs.read", json!({})).labels(vec![read.clone()]);
        let unlabelled = Call::new("docs.read", json!({}));

        let allowed = gate.check(&labelled, &RunState::new("run_1")).await;
        let denied = gate.check(&unlabelled, &RunState::new("run_1")).await;

        assert!(matches!(allowed, Outcome::Allowed(_)));
        assert!(matches!(denied, Outcome::Denied(_)));
        let records = log.records();
        assert_eq!(records[0].labels, [read]);
        assert_eq!(records[1].labels, labels::pessimistic());
    }
}
