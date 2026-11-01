//! Helpers for the GAT-001 tests.

use std::sync::Arc;

use callgate_gate::{Call, Gate, MemoryDecisionLog, RunState};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::Value;

pub fn policy(rules: Vec<Rule>) -> Policy {
    Policy::new(rules).expect("a valid policy")
}

pub fn allow_all() -> Policy {
    policy(vec![Rule::new("allow-all", Verdict::Allow)])
}

/// A gate over `policy` with an in-memory log; returns both.
pub fn gate(policy: Policy) -> (Gate, Arc<MemoryDecisionLog>) {
    let log = Arc::new(MemoryDecisionLog::new());
    (Gate::new(policy, log.clone()), log)
}

pub fn call(tool: &str, args: Value) -> Call {
    Call::new(tool, args)
}

pub fn run(id: &str) -> RunState {
    RunState::new(id)
}
