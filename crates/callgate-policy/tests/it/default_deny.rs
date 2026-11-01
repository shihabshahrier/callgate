//! GAT-002 acceptance: with an empty policy every call is denied with
//! `no_matching_rule`; otherwise the most restrictive matching rule wins.

use callgate_policy::{Caller, DenyCode, Policy, Verdict};
use proptest::prelude::*;
use serde_json::json;

use crate::support::{call, evaluate, rule};

proptest! {
    #[test]
    fn gat_002_empty_policy_denies_every_call(
        server in "[a-z][a-z0-9_-]{0,8}",
        tool in "[a-z][a-z0-9_.-]{0,12}",
        n in any::<i64>(),
        caller in prop_oneof![Just(Caller::Direct), Just(Caller::Code), Just(Caller::Adapter)],
    ) {
        let facts = call(&format!("{server}.{tool}"), json!({"n": n})).caller(caller);

        let evaluation = Policy::empty().evaluate(&facts);

        prop_assert_eq!(evaluation.verdict, Verdict::Deny);
        prop_assert_eq!(evaluation.code, Some(DenyCode::NoMatchingRule));
        prop_assert!(evaluation.matched.is_empty());
    }
}

#[test]
fn gat_002_rules_that_do_not_match_still_deny_with_no_matching_rule() {
    let rules = vec![
        rule("github-reads", Verdict::Allow, &["github.get_*"], None),
        rule(
            "acme-only",
            Verdict::Allow,
            &["*"],
            Some(r#"args.owner == "acme""#),
        ),
    ];

    let evaluation = evaluate(
        rules,
        &call("linear.create_issue", json!({"owner": "other"})),
    );

    assert_eq!(evaluation.verdict, Verdict::Deny);
    assert_eq!(evaluation.code, Some(DenyCode::NoMatchingRule));
    assert!(evaluation.matched.is_empty());
}

#[test]
fn gat_002_a_matching_allow_rule_allows() {
    let evaluation = evaluate(
        vec![rule("reads", Verdict::Allow, &["github.get_*"], None)],
        &call("github.get_issue", json!({})),
    );

    assert_eq!(evaluation.verdict, Verdict::Allow);
    assert_eq!(evaluation.matched, ["reads"]);
    assert_eq!(evaluation.code, None);
}

#[test]
fn gat_002_most_restrictive_matching_rule_wins() {
    let cases = [
        (vec![Verdict::Allow, Verdict::Ask], Verdict::Ask),
        (vec![Verdict::Allow, Verdict::Deny], Verdict::Deny),
        (vec![Verdict::Ask, Verdict::Deny], Verdict::Deny),
        (
            vec![Verdict::Allow, Verdict::Ask, Verdict::Deny],
            Verdict::Deny,
        ),
        (vec![Verdict::Allow, Verdict::Allow], Verdict::Allow),
    ];
    for (verdicts, expected) in cases {
        let rules = verdicts
            .iter()
            .enumerate()
            .map(|(i, verdict)| rule(&format!("r{i}"), *verdict, &["*"], None))
            .collect();

        let evaluation = evaluate(rules, &call("github.get_issue", json!({})));

        assert_eq!(evaluation.verdict, expected, "{verdicts:?}");
        assert_eq!(
            evaluation.matched.len(),
            verdicts.len(),
            "every matching rule is listed"
        );
    }
}

#[test]
fn gat_002_a_deny_rule_reports_its_code_and_reason() {
    let rules = vec![
        rule("reads", Verdict::Allow, &["*"], None),
        rule("never-delete", Verdict::Deny, &["*.delete_*"], None)
            .reason("Deleting is never allowed; ask the user to do it."),
    ];

    let evaluation = evaluate(rules, &call("github.delete_repo", json!({})));

    assert_eq!(evaluation.verdict, Verdict::Deny);
    assert_eq!(evaluation.code, Some(DenyCode::Rule));
    assert_eq!(
        evaluation.reason.as_deref(),
        Some("Deleting is never allowed; ask the user to do it.")
    );
    assert_eq!(evaluation.matched, ["never-delete", "reads"]);
}

#[test]
fn gat_002_with_several_deny_reasons_the_smallest_rule_id_wins() {
    let make = |order: &[usize]| {
        let all = [
            rule("b-rule", Verdict::Deny, &["*"], None).reason("from b"),
            rule("a-rule", Verdict::Deny, &["*"], None).reason("from a"),
            rule("c-rule", Verdict::Deny, &["*"], None),
        ];
        order.iter().map(|&i| all[i].clone()).collect::<Vec<_>>()
    };

    for order in [[0, 1, 2], [2, 1, 0], [1, 2, 0]] {
        let evaluation = evaluate(make(&order), &call("a.b", json!({})));
        assert_eq!(evaluation.reason.as_deref(), Some("from a"), "{order:?}");
        assert_eq!(evaluation.matched, ["a-rule", "b-rule", "c-rule"]);
    }
}

#[test]
fn gat_002_a_rule_without_tools_matches_every_tool() {
    let evaluation = evaluate(
        vec![rule("all", Verdict::Ask, &[], None)],
        &call("anything.at_all", json!({})),
    );

    assert_eq!(evaluation.verdict, Verdict::Ask);
}

#[test]
fn gat_002_evaluation_is_deterministic() {
    let policy = crate::support::policy(vec![
        rule("reads", Verdict::Allow, &["github.*"], Some("args.n > 3")),
        rule("ask", Verdict::Ask, &["*"], Some(r#"caller == "code""#)),
    ]);
    let facts = call("github.get_issue", json!({"n": 5})).caller(Caller::Code);

    let first = policy.evaluate(&facts);
    for _ in 0..100 {
        assert_eq!(policy.evaluate(&facts), first);
    }
}
