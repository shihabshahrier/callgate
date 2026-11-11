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

pub use budgets::{BudgetLedger, BudgetUse, Charge, LOCAL_USER, LedgerError};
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
}

impl RunState {
    /// A run with no calls yet.
    pub fn new(run_id: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            calls: 0,
        }
    }

    /// Calls already made in this run (`run.calls` in conditions).
    pub fn calls(mut self, calls: u64) -> Self {
        self.calls = calls;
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
    /// `approval_unavailable`, `budget_exceeded` or `decision_log_unavailable`.
    pub code: Option<String>,
    /// The ids of the matching rules, sorted.
    pub rules: Vec<String>,
    /// The deciding rule's reason, for the model.
    pub reason: Option<String>,
    /// The call's labels it decided with, and where each came from, sorted
    /// by label, then by where it came from (GAT-003; data.md, "Phase 2
    /// records").
    pub labels: Vec<LabelUse>,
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

/// A call waiting for an approval. Approvals arrive in Phase 2; until then
/// [`Gate::check`] never returns one.
#[derive(Debug)]
pub struct ApprovalTicket {
    decision: Decision,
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
    ledger: Option<Arc<dyn BudgetLedger>>,
    next_id: AtomicU64,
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
            ledger: None,
            next_id: AtomicU64::new(1),
        }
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
    pub async fn check(&self, call: &Call, run: &RunState) -> Outcome {
        let used = call.labels.clone().unwrap_or_else(labels::pessimistic);
        let (sources, sinks) = labels::split(&used);
        let facts = CallFacts::new(call.tool.clone(), call.args.clone())
            .caller(call.caller)
            .sources(sources)
            .sinks(sinks)
            .run_calls(run.calls);
        let evaluation = self.policy.evaluate(&facts);
        let code = match (evaluation.verdict, evaluation.code) {
            (_, Some(DenyCode::NoMatchingRule)) => Some("no_matching_rule"),
            (_, Some(DenyCode::Rule)) => Some("denied_by_rule"),
            // gate.md, step 3: until approvals exist, an ask is enforced as a deny.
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
            sequence: call.sequence,
            rule: evaluation.rule,
            args_hash: args_hash(&call.args),
            policy_hash: self.policy_hash,
            budgets: Vec::new(),
        };
        // Step 5: an allowed call, or an ask before anyone is asked (ruling
        // 7 on #211), is checked against its budgets; only an allowed call
        // takes from them (ruling 6). A deny takes nothing and names none.
        if matches!(decision.verdict, Verdict::Allow | Verdict::Ask) {
            self.budgets(&mut decision).await;
        }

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
            Verdict::Ask | Verdict::Deny => Outcome::Denied(decision),
        }
    }
}

impl Gate {
    /// Step 5 on `decision`: records every budget that applies, and turns
    /// the decision into a `budget_exceeded` deny when one is spent, or a
    /// `decision_log_unavailable` deny when the counters cannot be read.
    async fn budgets(&self, decision: &mut Decision) {
        let applicable = self.policy.budgets_for(&decision.tool);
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
mod tests {
    use serde_json::json;

    use super::*;
    use callgate_policy::Rule;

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
        let gate = Gate::new(policy, log.clone()).with_ledger(Arc::new(Failing));

        let outcome = gate
            .check(&Call::new("svc.echo", json!({})), &RunState::new("run_1"))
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
            let gate = Gate::new(policy, log.clone()).with_ledger(Arc::new(Answers(answer)));

            let outcome = gate
                .check(&Call::new("svc.echo", json!({})), &RunState::new("run_1"))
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
