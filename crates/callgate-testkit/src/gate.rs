//! The gate, asked with a run's state that a test gives.

use std::future::Future;

use callgate_gate::{Call, Gate, InForce, Outcome, RunState};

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
}

impl FixedState for Gate {
    async fn check_fixed(&self, in_force: &InForce, call: &Call, run: &RunState) -> Outcome {
        let paths = self.read_paths(in_force, call.shared_args(), "").await;
        self.check(in_force, call, &paths, run).await
    }
}
