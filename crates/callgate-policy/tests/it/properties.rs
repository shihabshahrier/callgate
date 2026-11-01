//! GAT-002 acceptance: rule order does not matter; most restrictive wins;
//! adding a rule never loosens a verdict, unless the call matched no rule
//! before (gate.md, "Testing the gate").

use callgate_policy::{CallFacts, Caller, DenyCode, Rule, Verdict};
use proptest::prelude::*;
use serde_json::json;

use crate::support::{call, evaluate, rank, rule};

const PATTERNS: [&str; 6] = [
    "*",
    "github.*",
    "github.get_*",
    "*.delete_*",
    "linear.*",
    "*.*",
];
const CONDITIONS: [Option<&str>; 6] = [
    None,
    Some("args.n > 3"),
    Some(r#"args.owner == "acme""#),
    Some(r#"caller == "code""#),
    Some("args.missing == 1"), // fails when there is no `missing` argument
    Some("tool.sinks.size() == 0"),
];
const TOOLS: [&str; 4] = [
    "github.get_issue",
    "github.delete_repo",
    "linear.create_issue",
    "db.delete_rows",
];

fn verdict() -> impl Strategy<Value = Verdict> {
    prop_oneof![
        Just(Verdict::Allow),
        Just(Verdict::Ask),
        Just(Verdict::Deny)
    ]
}

fn rule_spec() -> impl Strategy<Value = (usize, usize, Verdict)> {
    (0..PATTERNS.len(), 0..CONDITIONS.len(), verdict())
}

fn rules_from(specs: &[(usize, usize, Verdict)]) -> Vec<Rule> {
    specs
        .iter()
        .enumerate()
        .map(|(i, &(p, c, v))| rule(&format!("r{i:02}"), v, &[PATTERNS[p]], CONDITIONS[c]))
        .collect()
}

fn facts() -> impl Strategy<Value = CallFacts> {
    (
        0..TOOLS.len(),
        0i64..8,
        prop_oneof![Just("acme"), Just("other")],
        prop_oneof![Just(Caller::Direct), Just(Caller::Code)],
        any::<bool>(),
    )
        .prop_map(|(t, n, owner, caller, writes)| {
            let facts = call(TOOLS[t], json!({"n": n, "owner": owner})).caller(caller);
            if writes {
                facts.sinks(["write"])
            } else {
                facts
            }
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn gat_002_verdict_does_not_depend_on_rule_order(
        (specs, shuffled) in prop::collection::vec(rule_spec(), 0..8)
            .prop_flat_map(|specs| {
                let indexes: Vec<usize> = (0..specs.len()).collect();
                (Just(specs), Just(indexes).prop_shuffle())
            }),
        facts in facts(),
    ) {
        let rules = rules_from(&specs);
        let reordered: Vec<Rule> = shuffled.iter().map(|&i| rules[i].clone()).collect();

        prop_assert_eq!(evaluate(rules, &facts), evaluate(reordered, &facts));
    }

    #[test]
    fn gat_002_verdict_is_the_most_restrictive_matching_rule(
        specs in prop::collection::vec(rule_spec(), 0..8),
        facts in facts(),
    ) {
        let rules = rules_from(&specs);
        let evaluation = evaluate(rules.clone(), &facts);

        if evaluation.matched.is_empty() {
            prop_assert_eq!(evaluation.verdict, Verdict::Deny);
            prop_assert_eq!(evaluation.code, Some(DenyCode::NoMatchingRule));
        } else {
            let strictest = evaluation
                .matched
                .iter()
                .map(|id| {
                    let i: usize = id[1..].parse().expect("rNN");
                    specs[i].2
                })
                .max_by_key(|v| rank(*v))
                .expect("non-empty");
            prop_assert_eq!(evaluation.verdict, strictest);
        }
    }

    #[test]
    fn gat_002_adding_a_rule_never_loosens_a_matched_call(
        specs in prop::collection::vec(rule_spec(), 0..8),
        extra in rule_spec(),
        facts in facts(),
    ) {
        let before = evaluate(rules_from(&specs), &facts);
        let mut with_extra = specs.clone();
        with_extra.push(extra);
        let after = evaluate(rules_from(&with_extra), &facts);

        if !before.matched.is_empty() {
            prop_assert!(
                rank(after.verdict) >= rank(before.verdict),
                "{:?} became {:?}", before.verdict, after.verdict
            );
        }
        // An extra rule can only add to the matching set.
        for id in &before.matched {
            prop_assert!(after.matched.contains(id));
        }
    }
}
