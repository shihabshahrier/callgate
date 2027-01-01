//! Helpers for the GAT-001 tests.

use std::sync::Arc;

use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, Outcome, RunState};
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

/// Both steps of a gate's decision in one, for a test that gives the run's
/// state: nothing reads it, so it cannot change during the first step
/// (#823). `callgate`'s own code takes the two steps, and reads the state
/// between them.
pub trait FixedState {
    /// [`Gate::check`], after the read it needs.
    fn check_fixed(
        &self,
        in_force: &InForce,
        call: &Call,
        run: &RunState,
    ) -> impl Future<Output = Outcome> + Send;

    /// [`Gate::asking`], after the read it needs.
    fn asking_fixed(
        &self,
        in_force: &InForce,
        call: &Call,
        run: &RunState,
    ) -> impl Future<Output = Option<Vec<String>>> + Send;
}

impl FixedState for Gate {
    async fn check_fixed(&self, in_force: &InForce, call: &Call, run: &RunState) -> Outcome {
        let paths = self.read_paths(in_force, call.shared_args(), "").await;
        self.check(in_force, call, &paths, run).await
    }

    async fn asking_fixed(
        &self,
        in_force: &InForce,
        call: &Call,
        run: &RunState,
    ) -> Option<Vec<String>> {
        let paths = self.read_paths(in_force, call.shared_args(), "").await;
        self.asking(in_force, call, &paths, run)
    }
}
