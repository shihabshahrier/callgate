//! Helpers shared by the GAT-002 tests.

use callgate_policy::{CallFacts, Evaluation, Policy, Rule, Verdict};
use serde_json::Value;

/// A rule with `id`, `verdict`, patterns and an optional `when`.
pub fn rule(id: &str, verdict: Verdict, tools: &[&str], when: Option<&str>) -> Rule {
    let mut rule = Rule::new(id, verdict).tools(tools.iter().copied());
    if let Some(when) = when {
        rule = rule.when(when);
    }
    rule
}

pub fn policy(rules: Vec<Rule>) -> Policy {
    Policy::new(rules).expect("a valid policy")
}

pub fn call(tool: &str, args: Value) -> CallFacts {
    CallFacts::new(tool, args)
}

pub fn evaluate(rules: Vec<Rule>, facts: &CallFacts) -> Evaluation {
    policy(rules).evaluate(facts)
}

/// Restrictiveness: allow < ask < deny.
pub fn rank(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Ask => 1,
        Verdict::Deny => 2,
    }
}
