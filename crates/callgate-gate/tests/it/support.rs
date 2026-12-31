//! Helpers for the GAT-001 tests.

use std::sync::Arc;

use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, RunState};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::Value;

pub fn policy(rules: Vec<Rule>) -> Policy {
    Policy::new(rules).expect("a valid policy")
}

pub fn allow_all() -> Policy {
    policy(vec![Rule::new("allow-all", Verdict::Allow)])
}

/// A gate with an in-memory log, and `policy` as the value it decides
/// under; returns all three.
pub fn gate(policy: Policy) -> (Gate, InForce, Arc<MemoryDecisionLog>) {
    let log = Arc::new(MemoryDecisionLog::new());
    (Gate::new(log.clone()), InForce::of(policy), log)
}

pub fn call(tool: &str, args: Value) -> Call {
    Call::new(tool, args)
}

pub fn run(id: &str) -> RunState {
    RunState::new(id)
}
