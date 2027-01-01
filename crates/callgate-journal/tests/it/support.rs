//! Helpers for the JRN-001 tests.

use std::sync::Arc;

use callgate_gate::{Call, Gate, InForce, Outcome, RunState};
use callgate_journal::{
    CallRecord, CallStatus, Entry, EntryKind, Journal, JournalConfig, MemoryStore, ResultRecord,
    RunEnd, RunFinished, RunRecord,
};
use callgate_policy::{Policy, Rule, Verdict};
use serde_json::{Value, json};

pub fn memory_journal(config: JournalConfig) -> Arc<Journal> {
    Arc::new(Journal::new(Arc::new(MemoryStore::new()), config))
}

pub fn allow_all_gate(journal: &Arc<Journal>) -> (Gate, InForce) {
    let policy = Policy::new(vec![Rule::new("allow-all", Verdict::Allow)]).expect("policy");
    (Gate::new(journal.clone()), InForce::of(policy))
}

/// One complete run: started, one call, its decision, its result, finished.
pub async fn sample_run(journal: &Arc<Journal>, run_id: &str) {
    let (gate, in_force) = allow_all_gate(journal);
    let args = json!({"owner": "acme", "issue_number": 7});
    journal
        .run_started(RunRecord::new(run_id, "python").user("u_1"))
        .await;
    journal
        .call(CallRecord::new(run_id, 1, "github.get_issue", args.clone()))
        .await;
    let outcome = gate
        .check_fixed(
            &in_force,
            &Call::new("github.get_issue", args).sequence(1),
            &RunState::new(run_id),
        )
        .await;
    assert!(matches!(outcome, Outcome::Allowed(_)));
    journal
        .result(
            ResultRecord::new(
                run_id,
                1,
                CallStatus::Ok,
                json!({"number": 7, "title": "Crash"}),
            )
            .labels_added(["untrusted"])
            .duration_ms(12),
        )
        .await;
    journal
        .run_finished(RunFinished::new(run_id, RunEnd::Done).output_size(40))
        .await;
    journal.flush().await.expect("flush");
}

pub async fn entries(journal: &Journal, run_id: &str) -> Vec<Entry> {
    journal.entries(run_id).await.expect("entries")
}

pub fn kinds(entries: &[Entry]) -> Vec<EntryKind> {
    entries.iter().map(|e| e.kind).collect()
}

pub fn of_kind(entries: &[Entry], kind: EntryKind) -> Vec<&Value> {
    entries
        .iter()
        .filter(|e| e.kind == kind)
        .map(|e| &e.data)
        .collect()
}

pub fn is_hex64(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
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
}

impl FixedState for Gate {
    async fn check_fixed(&self, in_force: &InForce, call: &Call, run: &RunState) -> Outcome {
        let paths = self.read_paths(in_force, call.shared_args(), "").await;
        self.check(in_force, call, &paths, run).await
    }
}
