//! The Tier 0 worker pool (EXE-002): Monty in pre-warmed, OS-sandboxed
//! worker processes (runtime.md, "Worker pool"), behind the `Executor` trait
//! (runtime.md, "Executor interface").

use std::sync::Mutex;
use std::time::{Duration, Instant};

use callgate_exec::{Executor, RunOutcome, RunRequest, Sandbox, ToolHost, ToolOutcome, WorkerPool};
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{Language, Position, Stream};
use serde_json::{Map, Value};

use crate::support::worker_path;

const LIMIT: Duration = Duration::from_secs(30);

/// A host that refuses every call and records the calls and output it got.
#[derive(Debug, Default)]
pub(crate) struct RecordingHost {
    calls: Mutex<Vec<(u64, String)>>,
    output: Mutex<Vec<(Stream, String)>>,
}

impl RecordingHost {
    pub(crate) fn calls(&self) -> Vec<(u64, String)> {
        self.calls.lock().expect("calls").clone()
    }
}

impl ToolHost for RecordingHost {
    async fn call(
        &self,
        seq: u64,
        tool: &str,
        _arguments: Map<String, Value>,
        _position: Position,
    ) -> ToolOutcome {
        self.calls
            .lock()
            .expect("calls")
            .push((seq, tool.to_owned()));
        ToolOutcome::Error(ModelError::new(
            ErrorCode::Denied,
            format!("{tool} was not called."),
            "This test allows no tool calls.",
            "Do not call tools.",
        ))
    }

    fn output(&self, stream: Stream, chunk: &str) {
        self.output
            .lock()
            .expect("output")
            .push((stream, chunk.to_owned()));
    }
}

async fn pool(size: usize) -> (WorkerPool, tempfile::TempDir) {
    let root = tempfile::tempdir().expect("scratch root");
    let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
    let pool = tokio::time::timeout(LIMIT, WorkerPool::start(sandbox, size))
        .await
        .expect("the pool started in time")
        .expect("the pool started");
    (pool, root)
}

#[tokio::test]
async fn exe_002_a_pooled_worker_runs_python_inside_the_sandbox() {
    // The positive control for the sandbox tests: confinement that also
    // stops the interpreter would pass every probe. A confined worker from
    // the pool runs a script and returns what it printed.
    let (pool, _root) = pool(1).await;
    let host = RecordingHost::default();
    let request = RunRequest::new(
        "run-1",
        Language::Python,
        "total = sum([n * n for n in range(4)])\nprint(total)\ntotal",
    );
    let outcome = tokio::time::timeout(LIMIT, pool.run(request, &host))
        .await
        .expect("the run finished in time")
        .expect("the pool ran the script");
    match outcome {
        RunOutcome::Done { output, value, .. } => {
            assert_eq!(output, "14\n");
            assert_eq!(value, Value::from(14));
        }
        other => panic!("the script did not finish: {other:?}"),
    }
    assert!(host.calls().is_empty(), "no tool calls: {:?}", host.calls());
}

#[tokio::test]
async fn exe_002_a_worker_serves_the_next_run_with_nothing_left_from_the_last() {
    // One worker, two runs: the second sees none of the first's names.
    let (pool, _root) = pool(1).await;
    let host = RecordingHost::default();
    let first = RunRequest::new(
        "run-1",
        Language::Python,
        "secret = 'from run 1'\nprint(secret)",
    );
    let outcome = tokio::time::timeout(LIMIT, pool.run(first, &host))
        .await
        .expect("in time")
        .expect("ran");
    assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");

    let second = RunRequest::new("run-2", Language::Python, "print(secret)");
    let outcome = tokio::time::timeout(LIMIT, pool.run(second, &host))
        .await
        .expect("in time")
        .expect("ran");
    match outcome {
        RunOutcome::Failed { partial_output, .. } => {
            assert!(!partial_output.contains("from run 1"), "{partial_output:?}");
        }
        other => panic!("run 2 saw run 1's variable: {other:?}"),
    }
}

/// A budget test (#415; testing.md, "Budget tests"): five batches of 200
/// checkouts, 100 ms apart, and the best batch's p50 is held to the budget.
/// Slower code is slower in every batch; a busy box slows some batches, not
/// the best one.
#[tokio::test]
async fn exe_002_pool_checkout_p50_is_under_5_ms() {
    // runtime.md, "Worker pool": checkout target p50 under 5 ms. The pool is
    // warm once `start` returns; each checkout is handed back unused, which
    // returns a healthy worker to the pool (#26).
    let (pool, _root) = pool(4).await;
    let mut batches = Vec::with_capacity(5);
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut times = Vec::with_capacity(200);
        for _ in 0..200 {
            let started = Instant::now();
            let worker = tokio::time::timeout(LIMIT, pool.checkout())
                .await
                .expect("checkout in time")
                .expect("checkout");
            times.push(started.elapsed());
            drop(worker);
        }
        times.sort();
        // p50, p90 and the slowest checkout of the batch.
        batches.push([
            times[times.len() / 2],
            times[times.len() * 9 / 10],
            times[times.len() - 1],
        ]);
    }
    batches.sort();
    // Shown with `--success-output`, for the numbers a run had.
    eprintln!("batch (p50, p90, max), best first: {batches:?}");
    let [p50, p90, max] = batches[0];
    assert!(
        p50 < Duration::from_millis(5),
        "checkout p50 is {p50:?} (p90 {p90:?}, max {max:?}) in the best of five batches \
         (p50, p90, max of each: {batches:?})"
    );
}
