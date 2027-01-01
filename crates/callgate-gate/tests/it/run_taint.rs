//! GAT-004 (#208): run taint is an input of `Gate::check`. The host keeps it
//! in the run's state and hands it over with each call (`RunState::taint`);
//! the gate decides with it and records it in the decision
//! (`Decision::run_taint`, sorted), and never reads it from the journal.
//!
//! - Criterion 9: each decision lists the run taint it read.
//! - Criterion 10: the same call, labels, taint and policy always give the
//!   same decision (a property test), and that decision follows the taint.

use std::collections::BTreeSet;

use callgate_gate::{Outcome, RunState};
use callgate_policy::{Rule, Verdict};
use proptest::prelude::*;
use serde_json::json;

use crate::support::{FixedState as _, call, gate, policy};

/// Everything allowed, but `deny` once the run has read both untrusted and
/// private data, and `ask` for a call that publishes after untrusted data.
fn trifecta() -> callgate_policy::Policy {
    policy(vec![
        Rule::new("base", Verdict::Allow),
        Rule::new("both", Verdict::Deny).when(r#"run.seen("untrusted") && run.seen("private")"#),
        Rule::new("publish", Verdict::Ask)
            .when(r#"run.seen("untrusted") && "public" in tool.sinks"#),
    ])
}

#[tokio::test]
async fn gat_004_check_decides_with_the_run_taint_it_is_given_and_records_it() {
    let (gate, in_force, log) = gate(trifecta());
    // A call with no labels has the pessimistic default, `public` among them.
    let clean = gate
        .check_fixed(
            &in_force,
            &call("repo.create_pull_request", json!({})),
            &RunState::new("run_1"),
        )
        .await;
    assert!(matches!(clean, Outcome::Allowed(_)), "{clean:?}");

    let read = gate
        .check_fixed(
            &in_force,
            &call("repo.create_pull_request", json!({})),
            &RunState::new("run_2").taint(["untrusted"]),
        )
        .await;
    assert!(matches!(read, Outcome::Denied(_)), "{read:?}");

    let both = gate
        .check_fixed(
            &in_force,
            &call("repo.create_pull_request", json!({})),
            &RunState::new("run_3").taint(["untrusted", "private"]),
        )
        .await;
    assert!(matches!(both, Outcome::Denied(_)), "{both:?}");

    let records = log.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].verdict, Verdict::Allow);
    assert!(records[0].run_taint.is_empty(), "{:?}", records[0]);
    assert_eq!(records[1].verdict, Verdict::Ask);
    assert_eq!(records[1].rules, ["base", "publish"]);
    assert_eq!(records[1].run_taint, ["untrusted"]);
    assert_eq!(records[2].verdict, Verdict::Deny);
    assert_eq!(records[2].code.as_deref(), Some("denied_by_rule"));
    // Sorted, whatever order the host gave it in.
    assert_eq!(records[2].run_taint, ["private", "untrusted"]);
}

#[tokio::test]
async fn gat_004_a_label_given_twice_is_recorded_once() {
    let (gate, in_force, log) = gate(trifecta());
    let _ = gate
        .check_fixed(
            &in_force,
            &call("a.b", json!({})),
            &RunState::new("run_1").taint(["untrusted", "untrusted", "finance"]),
        )
        .await;
    assert_eq!(log.records()[0].run_taint, ["finance", "untrusted"]);
}

/// Three labels, each in the taint or not.
fn taints() -> impl Strategy<Value = Vec<&'static str>> {
    prop::collection::vec(any::<bool>(), 3).prop_map(|picked| {
        ["untrusted", "private", "finance"]
            .into_iter()
            .zip(picked)
            .filter_map(|(label, on)| on.then_some(label))
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Criterion 10: two gates over the same policy decide the same call
    /// with the same taint alike, and the verdict is the one the taint
    /// calls for, so a gate that ignored its taint would fail too.
    #[test]
    fn gat_004_the_same_call_labels_taint_and_policy_give_the_same_decision(
        taint in taints(),
        tool in prop::sample::select(vec!["repo.get_issue", "mail.send", "db.drop"]),
        reversed in any::<bool>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime");
        let given: Vec<&str> = if reversed {
            taint.iter().rev().copied().collect()
        } else {
            taint.clone()
        };
        let decide = |labels: Vec<&'static str>| {
            let (gate, in_force, log) = gate(trifecta());
            let _ = runtime.block_on(gate.check_fixed(&in_force,
                &call(tool, json!({"n": 1})),
                &RunState::new("run_p").taint(labels),
            ));
            log.records().remove(0)
        };
        let first = decide(taint.clone());
        let second = decide(given);
        prop_assert_eq!(&first.verdict, &second.verdict);
        prop_assert_eq!(&first.code, &second.code);
        prop_assert_eq!(&first.rules, &second.rules);
        prop_assert_eq!(&first.run_taint, &second.run_taint);

        let seen: BTreeSet<&str> = taint.iter().copied().collect();
        let expected = if seen.contains("untrusted") && seen.contains("private") {
            Verdict::Deny
        } else if seen.contains("untrusted") {
            // The pessimistic default labels every call `public`.
            Verdict::Ask
        } else {
            Verdict::Allow
        };
        prop_assert_eq!(first.verdict, expected);
        let recorded: Vec<String> = seen.iter().map(|label| (*label).to_owned()).collect();
        prop_assert_eq!(&first.run_taint, &recorded);
    }
}
