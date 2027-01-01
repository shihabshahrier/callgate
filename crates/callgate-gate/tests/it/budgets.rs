//! GAT-007 (#211): step 5 of a decision, at the gate itself. The gate counts
//! budgets only through a `BudgetLedger`, the host's store and clock. With
//! no ledger, or one that fails, a call a budget applies to is refused, so
//! an uncounted budget never lets a call through. Budgets decide calls, so
//! they are part of the policy hash every decision records.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use callgate_gate::{
    BudgetLedger, BudgetUse, Charge, Gate, InForce, LedgerError, MemoryDecisionLog, Outcome,
    PolicyHash,
};
use callgate_policy::budgets::{Budget, BudgetLimit, BudgetScope};
use callgate_policy::{Policy, Verdict};
use serde_json::json;

use crate::support::{FixedState as _, allow_all, call, gate, run};

/// `allow_all` with one budget over `svc.*`: `limit` calls per run.
fn budgeted(limit: u64) -> Policy {
    let budget = Budget::new(
        "svc-calls",
        BudgetScope::Run,
        ["svc.*"],
        BudgetLimit::MaxCalls(limit),
    )
    .expect("a valid budget");
    allow_all()
        .with_budgets(vec![budget])
        .expect("unique budget ids")
}

/// A ledger that counts in memory, never spent, and remembers each
/// charge's `take`.
#[derive(Default)]
struct Counting {
    takes: Mutex<Vec<bool>>,
}

#[async_trait]
impl BudgetLedger for Counting {
    async fn charge(&self, charges: &[Charge], take: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        self.takes.lock().expect("lock").push(take);
        Ok(charges
            .iter()
            .map(|charge| BudgetUse {
                id: charge.id.clone(),
                limit: charge.limit,
                count: 0,
                resets_at_ms: None,
                resets_at: None,
            })
            .collect())
    }
}

/// A ledger whose store cannot be read.
struct Failing;

#[async_trait]
impl BudgetLedger for Failing {
    async fn charge(&self, _: &[Charge], _: bool) -> Result<Vec<BudgetUse>, LedgerError> {
        Err(LedgerError::new("the store is locked"))
    }
}

/// The one decision `gate` records for a call to `tool`, and whether it
/// came with a permit.
async fn decide(
    gate: &Gate,
    in_force: &InForce,
    log: &MemoryDecisionLog,
    tool: &str,
) -> (bool, Verdict, Option<String>) {
    let before = log.records().len();
    let outcome = gate
        .check_fixed(in_force, &call(tool, json!({})), &run("run_1"))
        .await;
    let records = log.records();
    assert_eq!(records.len(), before + 1, "one decision record per check");
    let record = records.last().expect("a record");
    (
        matches!(outcome, Outcome::Allowed(_)),
        record.verdict,
        record.code.clone(),
    )
}

#[tokio::test]
async fn gat_007_a_gate_without_a_ledger_refuses_a_budgeted_call() {
    let (gate, in_force, log) = gate(budgeted(5));
    let (permitted, verdict, code) = decide(&gate, &in_force, &log, "svc.echo").await;
    assert!(!permitted, "an uncounted budget let the call through");
    assert_eq!(verdict, Verdict::Deny);
    assert_eq!(code.as_deref(), Some("decision_log_unavailable"));

    // A tool no budget names is decided by the rules alone.
    let (permitted, verdict, code) = decide(&gate, &in_force, &log, "other.echo").await;
    assert!(permitted);
    assert_eq!((verdict, code), (Verdict::Allow, None));
}

#[tokio::test]
async fn gat_007_a_ledger_that_fails_refuses_a_budgeted_call() {
    let log = Arc::new(MemoryDecisionLog::new());
    let in_force = InForce::of(budgeted(5));
    let gate = Gate::new(log.clone()).with_ledger(Arc::new(Failing));
    let (permitted, verdict, code) = decide(&gate, &in_force, &log, "svc.echo").await;
    assert!(
        !permitted,
        "a budget whose counters failed let the call through"
    );
    assert_eq!(verdict, Verdict::Deny);
    assert_eq!(code.as_deref(), Some("decision_log_unavailable"));
}

#[tokio::test]
async fn gat_007_only_an_allowed_call_takes_from_the_ledger() {
    // Ruling 6: an allowed call takes; ruling 7: an ask is checked before
    // anyone is asked and holds no slot.
    let rules = vec![
        callgate_policy::Rule::new("ok", Verdict::Allow).tools(["svc.echo"]),
        callgate_policy::Rule::new("careful", Verdict::Ask).tools(["svc.danger"]),
    ];
    let budget = Budget::new(
        "svc-calls",
        BudgetScope::Run,
        ["svc.*"],
        BudgetLimit::MaxCalls(5),
    )
    .expect("a valid budget");
    let policy = Policy::new(rules)
        .expect("a valid policy")
        .with_budgets(vec![budget])
        .expect("unique budget ids");
    let ledger = Arc::new(Counting::default());
    let log = Arc::new(MemoryDecisionLog::new());
    let in_force = InForce::of(policy);
    let gate = Gate::new(log.clone()).with_ledger(ledger.clone());

    let _ = gate
        .check_fixed(&in_force, &call("svc.echo", json!({})), &run("run_1"))
        .await;
    let _ = gate
        .check_fixed(&in_force, &call("svc.danger", json!({})), &run("run_1"))
        .await;
    assert_eq!(*ledger.takes.lock().expect("lock"), [true, false]);
}

#[tokio::test]
async fn gat_007_budgets_are_part_of_the_policy_hash() {
    // The hash a decision under `policy` records.
    async fn hash(policy: Policy) -> PolicyHash {
        let log = Arc::new(MemoryDecisionLog::new());
        let in_force = InForce::of(policy);
        let gate = Gate::new(log.clone()).with_ledger(Arc::new(Counting::default()));
        let _ = gate
            .check_fixed(&in_force, &call("svc.echo", json!({})), &run("run_1"))
            .await;
        log.records().last().expect("a record").policy_hash
    }
    let none = hash(allow_all()).await;
    let five = hash(budgeted(5)).await;
    let six = hash(budgeted(6)).await;
    assert_ne!(none, five, "adding a budget changes the hash");
    assert_ne!(five, six, "changing a budget's limit changes the hash");
    // A policy without budgets hashes as it did before GAT-007.
    let empty = allow_all().with_budgets(Vec::new()).expect("no budgets");
    assert_eq!(hash(empty).await, none);
}
