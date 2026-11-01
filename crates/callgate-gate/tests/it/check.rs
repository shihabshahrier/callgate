//! GAT-001: `Gate::check` decides, records the decision before returning, and
//! hands out a `Permit` only for an allow.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use callgate_gate::{Decision, DecisionLog, Gate, LogError, Outcome, args_hash};
use callgate_policy::{Caller, Rule, Verdict};
use serde_json::json;
use tokio::sync::{Notify, oneshot};

use crate::support::{allow_all, call, gate, policy, run};

#[tokio::test]
async fn gat_001_allow_returns_a_permit_bound_to_the_call() {
    let (gate, log) = gate(allow_all());
    let args = json!({"owner": "acme", "issue_number": 7});

    let outcome = gate
        .check(&call("github.get_issue", args.clone()), &run("run_1"))
        .await;

    let Outcome::Allowed(permit) = outcome else {
        panic!("expected a permit");
    };
    let records = log.records();
    assert_eq!(records.len(), 1, "exactly one decision record");
    let record = &records[0];
    assert_eq!(permit.decision_id(), &record.id);
    assert_eq!(permit.run_id(), "run_1");
    assert_eq!(permit.args_hash(), &args_hash(&args));
    assert_eq!(record.verdict, Verdict::Allow);
    assert_eq!(record.tool, "github.get_issue");
    assert_eq!(record.run_id, "run_1");
    assert_eq!(record.args_hash, args_hash(&args));
    assert_eq!(record.rules, ["allow-all"]);
}

/// #30 (architect): a permit carries the namespaced tool it was issued for,
/// so it can never dispatch another tool with the same arguments.
#[tokio::test]
async fn gat_001_permit_is_bound_to_the_tool() {
    let (gate, log) = gate(allow_all());
    let args = json!({"owner": "acme", "repo": "api"});

    let mut tools = Vec::new();
    for tool in ["github.get_issue", "github.delete_repo", "linear.get_issue"] {
        let Outcome::Allowed(permit) = gate.check(&call(tool, args.clone()), &run("run_1")).await
        else {
            panic!("expected a permit for {tool}");
        };
        // Same arguments, same args hash: only the tool tells the permits apart.
        assert_eq!(permit.args_hash(), &args_hash(&args));
        tools.push(permit.tool().to_owned());
    }

    assert_eq!(
        tools,
        ["github.get_issue", "github.delete_repo", "linear.get_issue"]
    );
    let recorded: Vec<String> = log.records().into_iter().map(|r| r.tool).collect();
    assert_eq!(
        recorded, tools,
        "each permit names the tool of its decision record"
    );
}

#[tokio::test]
async fn gat_001_deny_records_and_returns_no_permit() {
    let rules = vec![
        Rule::new("reads", Verdict::Allow),
        Rule::new("never-delete", Verdict::Deny)
            .tools(["*.delete_*"])
            .reason("Deleting is never allowed."),
    ];
    let (gate, log) = gate(policy(rules));

    let outcome = gate
        .check(&call("github.delete_repo", json!({})), &run("run_1"))
        .await;

    let Outcome::Denied(decision) = outcome else {
        panic!("expected a denial");
    };
    assert_eq!(decision.verdict, Verdict::Deny);
    assert_eq!(
        decision.reason.as_deref(),
        Some("Deleting is never allowed.")
    );
    assert_eq!(log.records(), [decision]);
}

#[tokio::test]
async fn gat_001_empty_policy_denies_with_no_matching_rule() {
    let (gate, log) = gate(policy(Vec::new()));

    let outcome = gate.check(&call("a.b", json!({})), &run("run_1")).await;

    let Outcome::Denied(decision) = outcome else {
        panic!("expected a denial");
    };
    assert_eq!(decision.code.as_deref(), Some("no_matching_rule"));
    assert!(decision.rules.is_empty());
    assert_eq!(log.records().len(), 1);
}

#[tokio::test]
async fn gat_001_ask_is_denied_while_approvals_do_not_exist() {
    // gate.md: until approvals exist (Phase 1), ask is enforced as deny.
    let (gate, log) = gate(policy(vec![Rule::new("ask-all", Verdict::Ask)]));

    let outcome = gate
        .check(&call("mail.send", json!({})), &run("run_1"))
        .await;

    let Outcome::Denied(decision) = outcome else {
        panic!("ask must not allow, and there is no approval flow yet");
    };
    assert_eq!(decision.code.as_deref(), Some("approval_unavailable"));
    assert_eq!(decision.rules, ["ask-all"]);
    assert_eq!(log.records().len(), 1);
}

#[tokio::test]
async fn gat_001_every_check_writes_exactly_one_record() {
    let (gate, log) = gate(policy(vec![
        Rule::new("reads", Verdict::Allow).tools(["github.get_*"]),
        Rule::new("ask", Verdict::Ask).tools(["mail.*"]),
    ]));
    let calls = [
        ("github.get_issue", 1),
        ("mail.send", 2),
        ("linear.create_issue", 3),
        ("github.get_issue", 4),
    ];

    for (tool, n) in calls {
        let _ = gate
            .check(&call(tool, json!({"n": n})), &run("run_1"))
            .await;
    }

    let records = log.records();
    assert_eq!(records.len(), calls.len());
    let tools: Vec<&str> = records.iter().map(|r| r.tool.as_str()).collect();
    assert_eq!(tools, calls.map(|(t, _)| t));
    let mut ids: Vec<String> = records.iter().map(|r| r.id.to_string()).collect();
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), calls.len(), "decision ids are unique");
}

/// A log that holds `record()` open until the test releases it.
struct HeldLog {
    entered: Notify,
    release: tokio::sync::Mutex<Option<oneshot::Receiver<()>>>,
}

#[async_trait]
impl DecisionLog for HeldLog {
    async fn record(&self, _decision: &Decision) -> Result<(), LogError> {
        self.entered.notify_one();
        if let Some(release) = self.release.lock().await.take() {
            let _ = release.await;
        }
        Ok(())
    }
}

#[tokio::test]
async fn gat_001_the_record_is_written_before_check_returns() {
    let (release_tx, release_rx) = oneshot::channel();
    let log = Arc::new(HeldLog {
        entered: Notify::new(),
        release: tokio::sync::Mutex::new(Some(release_rx)),
    });
    let gate = Arc::new(Gate::new(allow_all(), log.clone()));

    let checking = tokio::spawn({
        let gate = gate.clone();
        async move { gate.check(&call("a.b", json!({})), &run("run_1")).await }
    });
    tokio::time::timeout(Duration::from_secs(10), log.entered.notified())
        .await
        .expect("check starts writing the record");
    // While the record is being written, check has not returned.
    tokio::task::yield_now().await;
    assert!(
        !checking.is_finished(),
        "check returned before its record was written"
    );

    release_tx.send(()).expect("release");
    let outcome = tokio::time::timeout(Duration::from_secs(10), checking)
        .await
        .expect("check finishes")
        .expect("task");
    assert!(matches!(outcome, Outcome::Allowed(_)));
}

struct FailingLog;

#[async_trait]
impl DecisionLog for FailingLog {
    async fn record(&self, _decision: &Decision) -> Result<(), LogError> {
        Err(LogError::new("disk full"))
    }
}

#[tokio::test]
async fn gat_001_no_permit_without_a_record() {
    // I1: no request reaches a server without a decision record, so a record
    // that cannot be written means the call is denied (fail closed).
    let gate = Gate::new(allow_all(), Arc::new(FailingLog));

    let outcome = gate.check(&call("a.b", json!({})), &run("run_1")).await;

    assert!(
        !matches!(outcome, Outcome::Allowed(_)),
        "a permit was issued without a decision record"
    );
}

#[tokio::test]
async fn gat_001_record_carries_the_caller_and_policy_hash() {
    let rules = || {
        vec![
            Rule::new("a", Verdict::Allow).tools(["github.*"]),
            Rule::new("b", Verdict::Deny).tools(["*.delete_*"]),
        ]
    };
    let (gate1, log1) = gate(policy(rules()));
    let mut reordered = rules();
    reordered.reverse();
    let (gate2, log2) = gate(policy(reordered));
    let (gate3, log3) = gate(policy(vec![
        Rule::new("a", Verdict::Allow).tools(["github.*"]),
    ]));

    for gate in [&gate1, &gate2, &gate3] {
        let facts = call("github.get_issue", json!({})).caller(Caller::Code);
        let _ = gate.check(&facts, &run("run_1")).await;
    }

    let (r1, r2, r3) = (&log1.records()[0], &log2.records()[0], &log3.records()[0]);
    assert_eq!(r1.caller, Caller::Code);
    assert_eq!(
        r1.policy_hash, r2.policy_hash,
        "rule order does not change the policy hash"
    );
    assert_ne!(
        r1.policy_hash, r3.policy_hash,
        "a changed policy changes the hash"
    );
    let hex = r1.policy_hash.to_string();
    assert!(
        hex.len() == 64
            && hex
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "{hex}"
    );
}
