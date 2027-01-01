//! GAT-005 (#209): conversation taint is an input of `Gate::check`. The
//! host reads it from the store, works out its expiry with its own clock,
//! and hands the gate only the labels (`RunState::conversation_taint`); the
//! gate decides with them and records them in the decision
//! (`Decision::conversation_taint`, sorted, labels only: ruling 6 on #209).
//!
//! - Criterion 11: the gate reads no clock for it; the same call, labels,
//!   conversation taint and policy always give the same decision (a
//!   property test), and that decision follows the taint.
//! - Criterion 13: `conv.seen(label)` evaluates normally.

use std::collections::BTreeSet;

use callgate_gate::{Outcome, RunState};
use callgate_policy::{Rule, Verdict};
use proptest::prelude::*;
use serde_json::json;

use crate::support::{FixedState as _, call, gate, policy};

/// Everything allowed, but `ask` for a call that sends data out after the
/// conversation read untrusted content (the criteria's rule), and `deny`
/// once the conversation has read both untrusted and private data.
fn rules() -> callgate_policy::Policy {
    policy(vec![
        Rule::new("base", Verdict::Allow),
        Rule::new("egress", Verdict::Ask)
            .when(r#"conv.seen("untrusted") && "egress" in tool.sinks"#),
        Rule::new("both", Verdict::Deny).when(r#"conv.seen("untrusted") && conv.seen("private")"#),
    ])
}

#[tokio::test]
async fn gat_005_check_decides_with_the_conversation_taint_it_is_given_and_records_it() {
    let (gate, in_force, log) = gate(rules());
    // A call with no labels has the pessimistic default, `egress` among them.
    let clean = gate
        .check_fixed(
            &in_force,
            &call("mail.send", json!({})),
            &RunState::new("run_1"),
        )
        .await;
    assert!(matches!(clean, Outcome::Allowed(_)), "{clean:?}");

    let read = gate
        .check_fixed(
            &in_force,
            &call("mail.send", json!({})),
            &RunState::new("run_2").conversation_taint(["untrusted"]),
        )
        .await;
    assert!(matches!(read, Outcome::Denied(_)), "{read:?}");

    let both = gate
        .check_fixed(
            &in_force,
            &call("mail.send", json!({})),
            &RunState::new("run_3").conversation_taint(["untrusted", "private"]),
        )
        .await;
    assert!(matches!(both, Outcome::Denied(_)), "{both:?}");

    let records = log.records();
    assert_eq!(records.len(), 3);
    assert_eq!(records[0].verdict, Verdict::Allow);
    assert!(records[0].conversation_taint.is_empty(), "{:?}", records[0]);
    assert_eq!(records[1].verdict, Verdict::Ask);
    assert_eq!(records[1].rules, ["base", "egress"]);
    assert_eq!(records[1].conversation_taint, ["untrusted"]);
    assert_eq!(records[2].verdict, Verdict::Deny);
    assert_eq!(records[2].code.as_deref(), Some("denied_by_rule"));
    // Sorted, whatever order the host gave it in.
    assert_eq!(records[2].conversation_taint, ["private", "untrusted"]);
}

#[tokio::test]
async fn gat_005_a_label_given_twice_is_recorded_once() {
    let (gate, in_force, log) = gate(rules());
    let _ = gate
        .check_fixed(
            &in_force,
            &call("a.b", json!({})),
            &RunState::new("run_1").conversation_taint(["untrusted", "finance", "untrusted"]),
        )
        .await;
    assert_eq!(
        log.records()[0].conversation_taint,
        ["finance", "untrusted"]
    );
}

#[tokio::test]
async fn gat_005_every_form_of_conv_seen_reads_the_conversation_taint() {
    // Criterion 13: `conv.seen` is the conversation taint, a list of labels,
    // in every form, and none of them is fail-closed any more.
    for when in [
        r#"conv.seen("pii")"#,
        r#""pii" in conv.seen"#,
        "conv.seen.size() > 0",
        "size(conv.seen) == 1",
        r#""pii" in conv["seen"]"#,
    ] {
        let (gate, in_force, log) = gate(policy(vec![Rule::new("r", Verdict::Allow).when(when)]));
        let tainted = gate
            .check_fixed(
                &in_force,
                &call("a.b", json!({})),
                &RunState::new("run_1").conversation_taint(["pii"]),
            )
            .await;
        assert!(
            matches!(tainted, Outcome::Allowed(_)),
            "{when}: {tainted:?}"
        );
        let clean = gate
            .check_fixed(&in_force, &call("a.b", json!({})), &RunState::new("run_2"))
            .await;
        assert!(matches!(clean, Outcome::Denied(_)), "{when}: {clean:?}");
        let records = log.records();
        assert_eq!(
            records[1].code.as_deref(),
            Some("no_matching_rule"),
            "{when}"
        );
    }
}

#[tokio::test]
async fn gat_005_run_taint_is_not_conversation_taint() {
    // A label only the conversation has does not make `run.seen` hold, and
    // the decision records the conversation taint it was given, not the
    // run's. (GAT-004 gives `RunState` the run's taint; until it lands, a
    // run with no taint is enough here.)
    let (gate, in_force, log) = gate(policy(vec![
        Rule::new("base", Verdict::Allow),
        Rule::new("run-only", Verdict::Deny).when(r#"run.seen("untrusted")"#),
    ]));
    let outcome = gate
        .check_fixed(
            &in_force,
            &call("a.b", json!({})),
            &RunState::new("run_1").conversation_taint(["untrusted"]),
        )
        .await;
    assert!(matches!(outcome, Outcome::Allowed(_)), "{outcome:?}");
    assert_eq!(log.records()[0].conversation_taint, ["untrusted"]);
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

    /// Criterion 11: two gates over the same policy decide the same call
    /// with the same conversation taint alike, whatever order it is given
    /// in, and the verdict is the one the taint calls for, so a gate that
    /// ignored it would fail too.
    #[test]
    fn gat_005_the_same_call_labels_taint_and_policy_give_the_same_decision(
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
            let (gate, in_force, log) = gate(rules());
            let _ = runtime.block_on(gate.check_fixed(&in_force,
                &call(tool, json!({"n": 1})),
                &RunState::new("run_p").conversation_taint(labels),
            ));
            log.records().remove(0)
        };
        let first = decide(taint.clone());
        let second = decide(given);
        prop_assert_eq!(&first.verdict, &second.verdict);
        prop_assert_eq!(&first.code, &second.code);
        prop_assert_eq!(&first.rules, &second.rules);
        prop_assert_eq!(&first.conversation_taint, &second.conversation_taint);

        let seen: BTreeSet<&str> = taint.iter().copied().collect();
        let expected = if seen.contains("untrusted") && seen.contains("private") {
            Verdict::Deny
        } else if seen.contains("untrusted") {
            // The pessimistic default labels every call `egress`.
            Verdict::Ask
        } else {
            Verdict::Allow
        };
        prop_assert_eq!(first.verdict, expected);
        let recorded: Vec<String> = seen.iter().map(|label| (*label).to_owned()).collect();
        prop_assert_eq!(&first.conversation_taint, &recorded);
    }
}
