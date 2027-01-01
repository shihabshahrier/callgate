//! `execute_code` (EXP-002, EXE-002): a script runs in the Tier 0 worker
//! pool as one run of mode `code`. Each tool call it makes is a call of that
//! run, decided by the gate and journaled like any other ([`Calls::call`]),
//! so the worker only ever asks.
//!
//! - The pool starts in the background when `serve` starts, so the first
//!   script finds it warm (runtime.md, "Worker pool"). If it cannot start,
//!   one `warn` event says why, and `execute_code` answers
//!   `executor_unavailable`; a start is tried again at most once per backoff
//!   (1 s, doubling to 60 s), never on every call.
//! - A worker that breaks the sandbox protocol (the clearest sign of an
//!   interpreter escape, threat model A3) is killed, and the attempt is
//!   journaled as a rejected call (`protocol_violation`) and logged.
//! - What enters the worker is redacted: the stubs are written from the
//!   redacted tool listings, and each result and error message is redacted
//!   before the script sees it (no secret in the worker; CRD-003).
//! - What the model gets is what the script printed, its final value, the
//!   run id and each call's status; a failed script also gets what it
//!   printed before it failed (DX-002 `script_error` or `limit_exceeded`).
//! - Output past `output_kb` is cut on a character boundary, and the
//!   whole of it kept under a handle that a later script of the session
//!   reads with `callgate.read_output` (EXE-004, [`Outputs`]). A read is no
//!   tool call: it is not gated, and the journal records it as a
//!   `read_output` entry that names the output's run.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use callgate_catalog::{Normalized, normalize_redacted};
use callgate_exec::{
    BatchCall, Ending, Executor, LimitKind, OutputRead, PoolOptions, RunOutcome, RunRequest,
    Sandbox, ToolHost, ToolOutcome, Violation, WorkerPool,
};
use callgate_gate::Answered;
use callgate_gate::approvals::Taint;
use callgate_journal::{
    ApprovalRow, ApprovalState, MAX_JOIN_CANDIDATES, OutputRead as ReadRecord, ReplayFacts, RunEnd,
    RunFinished, RunStateKind, SecretValues as _, SuspendedRow, UnreadableRequest,
};
use callgate_mcp::{CallContext, error_result};
use callgate_policy::Caller;
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::text::{redact_and_cut_bytes, redact_and_cut_chars};
use callgate_proto::typecheck::CheckRequest;
use callgate_proto::{
    FailureKind, Language, Limits, MAX_SCRIPT_BYTES, MAX_VALUE_DEPTH, Position, Stream, value_depth,
};
use rmcp::model::{CallToolResult, ContentBlock, Tool};
use serde_json::{Map, Value, json};

use crate::approvals::{
    Approvals, Approver, EachWaited, Found, PauseClock, PlanAnswer, PlanAsk, Waited,
};
use crate::calls::{
    Begun, CallEnd, Calls, ClaimToken, Dispatch, Failing, LOCAL_USER, NOT_SENT, OnRecord, Printed,
    Ready, Resolved, Shaper, Started, counts_as_denial, dispatch_error, is_result_too_deep,
    quarantined_tool, result_too_deep, too_many_denials, unknown_tool,
};
use crate::config::ExecuteLimits;
use crate::given_once::{Rebuilt, WaitedFor};
use crate::listing::{Lookup, RunListing, ScriptTools};
use crate::outputs::{Outputs, Scope, floor_boundary};
use crate::plan::{Decided, NoPlan, PlanReads};
use crate::recorded::{Chain, ChainRead, EndRead, Recorded, Served, read_chain, read_end};
use crate::redaction::LoadedSecrets;
use crate::sizes::json_len;
use crate::suspend::{
    AtStop, EndWritten, Kept, KeptFor, Open, REQUEST_MISSING, RowHold, Snapshot, Stored,
    StoredCall, Suspend, Suspensions, Taken, Unopened, Waits, pending_call, plan_waiting,
    record_unstored, refusal_unstored, request_missing, resuming, resuming_call, state_unreadable,
    store_unavailable, unknown_run, waiting_all,
};
use crate::typecheck::{Cause, Checked, TypeCheck, TypeChecks, type_error};

/// The seed every script run's randomness starts from: `run_started`
/// records it (JRN-005), so a replay gives the script the same.
const SEED: u64 = 0;

/// The SHA-256 of a run's stubs, as `run_started` records it (JRN-005,
/// OQ1 on #222).
pub(crate) fn stubs_hash(stubs: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(stubs.as_bytes()).into()
}

/// `bytes` as lower-case hex, as `run_started` records a hash.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// How a script names a tool in messages: `server.tool`.
const NEXT_TOOL: &str = "Call the tools the script's servers offer; `search_tools` finds them.";

/// The first wait before a failed pool start is tried again.
const FIRST_RETRY: Duration = Duration::from_secs(1);

/// The longest wait between tries.
const MAX_RETRY: Duration = Duration::from_secs(60);

/// Runs scripts on a pool of warm workers.
pub(crate) struct Scripts {
    worker: PathBuf,
    size: usize,
    limits: ScriptLimits,
    /// Held while the pool starts, so a script that arrives meanwhile waits
    /// for that start instead of beginning another.
    state: tokio::sync::Mutex<PoolState>,
    /// What scripts printed past `output_kb`, and what `call_tool` cut past
    /// `result_kb` (DAT-002): the session's kept outputs.
    outputs: Arc<Outputs>,
    /// What workers' stderr is redacted with before an error quotes it.
    redact: Option<Arc<dyn callgate_proto::text::Redact>>,
    /// The type checker each script is checked with before a worker runs it
    /// (EXE-005), when `serve` has one.
    type_checks: Option<Arc<TypeChecks>>,
    /// Where runs that wait for a person are stored, when approvals are in
    /// use (APP-006).
    suspensions: Option<Arc<Suspensions>>,
    /// This process's run tasks, which `serve`'s stop waits for (#383,
    /// criterion 7).
    tasks: Arc<RunTasks>,
    /// The slots a script's plan is read in, one per type checker's slot at
    /// most (#567).
    plan_reads: Arc<PlanReads>,
}

/// The run tasks of this process (#383, criterion 7): each script's call
/// from before it starts its run, each `resume_run` and each `requestState`
/// retry's replay from before its claim, to their end: the run's end or
/// suspension journaled, what it read added to its conversation, its row
/// released. `serve`'s stop closes it first, so no task begins once the
/// stop has begun and the set it waits for only shrinks; then it waits for
/// every task left, up to `STOP_RUNS`, before the journal closes.
#[derive(Debug, Default)]
pub(crate) struct RunTasks {
    state: Mutex<TaskState>,
    /// Woken each time a task ends.
    ended: tokio::sync::Notify,
}

/// [`RunTasks`]' state.
#[derive(Debug, Default)]
struct TaskState {
    /// Set once the stop has begun: no task begins from then on.
    closed: bool,
    /// The next task's number.
    next: u64,
    /// The tasks under way, each with its run's id once it has one.
    tasks: std::collections::HashMap<u64, Option<String>>,
}

/// A run task under way ([`RunTasks::begin`]): it ends when dropped.
#[derive(Debug)]
pub(crate) struct RunTask {
    tasks: Arc<RunTasks>,
    number: u64,
}

/// The run ids a stop names in its warning, at most; it counts the rest.
const NAMED_LEFT: usize = 16;

impl RunTasks {
    fn state(&self) -> std::sync::MutexGuard<'_, TaskState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A task, for run `run_id` when it has one already; `None` once the
    /// stop has begun.
    pub(crate) fn begin(self: &Arc<Self>, run_id: Option<&str>) -> Option<RunTask> {
        let mut state = self.state();
        if state.closed {
            return None;
        }
        let number = state.next;
        state.next += 1;
        state.tasks.insert(number, run_id.map(str::to_owned));
        Some(RunTask {
            tasks: self.clone(),
            number,
        })
    }

    /// The stop has begun: no task begins from now on (condition 1 of the
    /// acceptance of criterion 7 on #388).
    pub(crate) fn close(&self) {
        self.state().closed = true;
    }

    /// Whether the stop has begun ([`close`](Self::close)): a one-call
    /// claimer that finds it so sends nothing and gives its run back (item 2
    /// of the architect's read of #396 at `e838de3c`).
    pub(crate) fn closed(&self) -> bool {
        self.state().closed
    }

    /// Waits until every task has ended, or until `deadline`. Past it, one
    /// warning names the runs left (up to [`NAMED_LEFT`] run ids, and how
    /// many more): each is left as a kill would leave it, a stored one free
    /// at its deadline (condition 4). It counts runs, not tasks: two
    /// resumes of one run are one run, and each unnamed task (a script
    /// before its run started) is one. None is left when the last task
    /// ended past the deadline, before this looked: no warning then (C2
    /// and C3 of the review of #388 at `52dd9d12`).
    pub(crate) async fn wait_until(&self, deadline: tokio::time::Instant) {
        let started = tokio::time::Instant::now();
        let at_start = self.state().tasks.len();
        let all_ended = async {
            loop {
                let ended = self.ended.notified();
                tokio::pin!(ended);
                ended.as_mut().enable();
                if self.state().tasks.is_empty() {
                    return;
                }
                ended.await;
            }
        };
        if tokio::time::timeout_at(deadline, all_ended).await.is_ok() {
            tracing::debug!(
                runs = at_start,
                waited_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "the stop waited for this process's runs",
            );
            return;
        }
        let (named, unnamed) = {
            let state = self.state();
            let named: std::collections::BTreeSet<String> =
                state.tasks.values().flatten().cloned().collect();
            let unnamed = state.tasks.values().filter(|name| name.is_none()).count();
            (named, unnamed)
        };
        let runs = named.len() + unnamed;
        if runs == 0 {
            return;
        }
        let shown: Vec<&str> = named.iter().take(NAMED_LEFT).map(String::as_str).collect();
        tracing::warn!(
            runs,
            run_ids = %shown.join(", "),
            more = runs - shown.len(),
            "runs had not finished at the STOP_RUNS deadline as serve stopped: serve stops without them, and each stored one is free at its deadline, as after a kill",
        );
    }
}

impl RunTask {
    /// The task's run is `run_id`.
    pub(crate) fn named(&self, run_id: &str) {
        if let Some(name) = self.tasks.state().tasks.get_mut(&self.number) {
            *name = Some(run_id.to_owned());
        }
    }
}

impl Drop for RunTask {
    fn drop(&mut self) {
        self.tasks.state().tasks.remove(&self.number);
        self.tasks.ended.notify_waiters();
    }
}

/// Where the pool is.
enum PoolState {
    /// Not started yet.
    Idle,
    Ready(WorkerPool),
    /// The last start failed at `at`; the next waits until `at + retry`.
    Failed {
        at: Instant,
        retry: Duration,
    },
}

impl fmt::Debug for Scripts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scripts")
            .field("worker", &self.worker)
            .field("size", &self.size)
            .finish_non_exhaustive()
    }
}

impl Scripts {
    /// Scripts run in `callgate-worker` processes started from `worker`,
    /// `size` of them kept warm, with what they print past `output_kb` kept
    /// in `outputs`.
    pub(crate) fn new(
        worker: PathBuf,
        size: usize,
        limits: ScriptLimits,
        outputs: Outputs,
    ) -> Self {
        Self {
            worker,
            size: size.max(1),
            limits,
            state: tokio::sync::Mutex::new(PoolState::Idle),
            outputs: Arc::new(outputs),
            redact: None,
            type_checks: None,
            suspensions: None,
            tasks: Arc::default(),
            plan_reads: Arc::new(PlanReads::new(size.max(1))),
        }
    }

    /// The slots its scripts' plans are read in (#567), which `serve`'s
    /// stop tells it stops.
    pub(crate) fn plan_reads(&self) -> Arc<PlanReads> {
        self.plan_reads.clone()
    }

    /// Checks each script with `checks` before a worker runs it (EXE-005).
    #[must_use]
    pub(crate) fn type_checking(mut self, checks: Arc<TypeChecks>) -> Self {
        self.type_checks = Some(checks);
        self
    }

    /// This process's run tasks, for `serve`'s stop (#383, criterion 7).
    /// `serve` gives it the ones its one-call runs use
    /// ([`sharing_tasks`](Self::sharing_tasks)), so only tests read them.
    #[cfg(test)]
    pub(crate) fn run_tasks(&self) -> Arc<RunTasks> {
        self.tasks.clone()
    }

    /// Runs whose tasks are `tasks`, shared with the process's one-call
    /// runs, so `serve`'s stop waits for both (criterion 8 of #390).
    #[must_use]
    pub(crate) fn sharing_tasks(mut self, tasks: Arc<RunTasks>) -> Self {
        self.tasks = tasks;
        self
    }

    /// A run task for run `run_id` (a resume's), or `None` once `serve`'s
    /// stop has begun. `run_id` is the caller's, model input of any length:
    /// the task is named after it only once it is a run id (C4 of the review
    /// of #388 at `52dd9d12`), and a resume answers any other `unknown_run`.
    pub(crate) fn begin_task(&self, run_id: &str) -> Option<RunTask> {
        let task = self.tasks.begin(None)?;
        if is_run_id(run_id) {
            task.named(run_id);
        }
        Some(task)
    }

    /// Stores runs that wait for a person in `suspensions` (APP-006): they
    /// give their worker back after the short wait, and `resume_run`
    /// continues them.
    #[must_use]
    pub(crate) fn suspending(mut self, suspensions: Arc<Suspensions>) -> Self {
        self.suspensions = Some(suspensions);
        self
    }

    /// Whether runs that wait for a person can be stored and resumed: what
    /// `resume_run` is offered for.
    pub(crate) fn resumes(&self) -> bool {
        self.suspensions.is_some()
    }

    /// Redacts what the workers write on stderr with `secrets` (the values
    /// loaded so far, and later) before an error quotes it (#147 review).
    #[must_use]
    pub(crate) fn redacting(mut self, secrets: Arc<LoadedSecrets>) -> Self {
        self.redact = Some(secrets);
        self
    }

    /// The sessions' kept outputs, which `call_tool` keeps cut results in
    /// too (DAT-002).
    pub(crate) fn outputs(&self) -> &Arc<Outputs> {
        &self.outputs
    }

    /// Starts the pool in the background (`serve`'s start-up).
    pub(crate) fn warm(self: &Arc<Self>) {
        let scripts = Arc::clone(self);
        tokio::spawn(async move {
            let _ = scripts.pool().await;
        });
    }

    /// The pool: the running one, the one being started, or a new start
    /// when the last failed and its backoff is over.
    async fn pool(&self) -> Result<WorkerPool, NoPool> {
        let mut state = self.state.lock().await;
        let retry = match &*state {
            PoolState::Ready(pool) => return Ok(pool.clone()),
            PoolState::Failed { at, retry } if at.elapsed() < *retry => {
                return Err(NoPool::Unavailable);
            }
            PoolState::Failed { retry, .. } => Some(*retry),
            PoolState::Idle => None,
        };
        let mut sandbox = Sandbox::new(&self.worker);
        if let Some(redact) = &self.redact {
            sandbox = sandbox.redacting(redact.clone());
        }
        // Each worker's address space follows the runs' memory limit (#584).
        let options = PoolOptions::new(self.size).memory_mb(self.limits.memory_mb);
        match WorkerPool::start_with(sandbox, options).await {
            Ok(started) => {
                tracing::info!(workers = self.size, "the script sandbox is ready");
                *state = PoolState::Ready(started.clone());
                Ok(started)
            }
            // `serve` is ending (#633): no failure of the sandbox. The call
            // is told callgate stops, and the pool's state stays as it was,
            // with no failed start and no backoff for it (finding 1 of the
            // architect's read 8139929985).
            Err(error) if error.is_stopping() => {
                tracing::debug!(error = %error, "the script sandbox did not start");
                Err(NoPool::Stopping)
            }
            Err(error) => {
                match retry {
                    // Said once; a later failure is the same news.
                    None => tracing::warn!(error = %error, "the script sandbox could not start"),
                    Some(_) => {
                        tracing::debug!(error = %error, "the script sandbox still cannot start");
                    }
                }
                let retry = retry.map_or(FIRST_RETRY, |last| (last * 2).min(MAX_RETRY));
                *state = PoolState::Failed {
                    at: Instant::now(),
                    retry,
                };
                Err(NoPool::Unavailable)
            }
        }
    }

    /// Runs `code` as a run of its own, and returns what the model gets.
    /// The same script sent again in the same conversation while a stored
    /// run of it waits joins that run instead (#341, criterion 1).
    pub(crate) async fn run(
        &self,
        calls: &Calls,
        code: &str,
        from: &CallContext,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        hold_if_asked("script_start").await;
        // A script's call is a run task until it ends; none starts once
        // `serve`'s stop has begun, and the call is told callgate stops
        // (#383, criterion 7).
        let Some(task) = self.tasks.begin(None) else {
            return error_result(&stopping(Stopped::Script));
        };
        // A script past `MAX_SCRIPT_BYTES` is refused before its plan, its
        // check or any worker, and joins no other run (#486; ruling
        // 8045617870 on #251). Its run is recorded as a script whose plan
        // is refused is: started, with the script cut by the journal's
        // rule, and ended `failed` with the answer's code.
        if code.len() > MAX_SCRIPT_BYTES {
            let tools = calls.script_tools_named().await;
            let facts = self.limits.replay_facts(SEED, calls.now_ms(), &tools.stubs);
            let skipped = calls.approver().is_none().then_some("no_channel");
            let run_id = calls
                .start_script(code, self.limits.wall_ms, skipped, facts, from)
                .await;
            task.named(&run_id);
            let answer = error_result(&script_too_long(&run_id, code.len()));
            return calls
                .refuse_script_kept(&run_id, calls.claim_of(&run_id), RunEnd::Failed, &answer)
                .await
                .answer;
        }
        // A 2026-07-28 client's retry with a plan's `requestState`, where no
        // call waits for it and no stored run does: the script runs here
        // under that plan, if it is the plan's (APP-001, ruling on #288).
        // It names its run, so it joins no other. The run started on the
        // `serve` that asked, where a spent conversation refused it first
        // (APP-008), so it is not a new script here.
        if let Some((run_id, approval_id)) = calls
            .approver()
            .and_then(|approver| approver.plan_retry(from))
        {
            task.named(&run_id);
            let pool = match self.pool().await {
                Ok(pool) => pool,
                Err(no_pool) => return error_result(&no_pool.answer(Stopped::Script)),
            };
            return crate::stack::boxed(|| {
                self.run_planned(calls, pool, &run_id, &approval_id, code, from)
            })
            .await;
        }
        if let Some(answer) =
            crate::stack::boxed(|| self.join(&task, calls, code, from, shaper)).await
        {
            return answer;
        }
        let tools = calls.script_tools_named().await;
        // The worker's clock is serve's (#266).
        let clock_ms = calls.now_ms();
        // What a replay needs beside the script (JRN-005): `run_started`
        // holds it, the stubs are recorded with the run's results, and the
        // request is built from the same facts.
        let facts = self.limits.replay_facts(SEED, clock_ms, &tools.stubs);
        // APP-001: with an approval channel, the script's plan is decided
        // before any worker runs it; with none, nobody could be shown it,
        // and each call is decided when it runs (ruling on #213).
        let previewing = calls.approver().is_some();
        let skipped = (!previewing).then_some("no_channel");
        let run_id = calls
            .start_script(code, self.limits.wall_ms, skipped, facts, from)
            .await;
        task.named(&run_id);
        // The live run's own work, whatever this process does for the run
        // beside it: once stored, its records need its own row (#544).
        let runner = calls.journal().claimer(&run_id);
        let live = self.run_started(calls, &run_id, code, (tools, facts), previewing, from);
        calls.journal().as_runner(&runner, live).await
    }

    /// Script `code`'s run `run_id` from its start to its answer, with the
    /// tools and replay facts it started with; `previewing`, whether its
    /// plan is decided first.
    async fn run_started(
        &self,
        calls: &Calls,
        run_id: &str,
        code: &str,
        (tools, facts): (ScriptTools, ReplayFacts),
        previewing: bool,
        from: &CallContext,
    ) -> CallToolResult {
        // APP-008: a conversation past `denials_per_conversation` starts no
        // script; it is refused before any worker is used, with its run
        // record, before the pool is started (F7 of the design review of
        // #291): a pool that cannot start does not hide the refusal. A
        // pool that cannot start fails the run before its plan preview, so
        // nobody is asked about a script no worker can run.
        if let Some(refused) = calls.refused_script(run_id).await {
            return refused;
        }
        let pool = match self.pool().await {
            Ok(pool) => pool,
            Err(no_pool) => {
                let error = no_pool.answer(Stopped::Script);
                let answer = error_result(&error);
                return calls
                    .finish_script(
                        run_id,
                        calls.claim_of(run_id),
                        RunEnd::Failed,
                        &answer,
                        None,
                        None,
                        Some(error.code().as_str()),
                    )
                    .await
                    .answer;
            }
        };
        calls
            .record_stubs(run_id, &tools.stubs, &tools.names, &tools.parameters)
            .await;
        // EXE-005: the script is checked against the stubs it runs with.
        let check = self.check_request(calls, code, &tools).await;
        let (request, listing) = self.request(run_id, code, tools, facts);
        let mut snapshot = self.snapshot(calls, &request, code, from);
        // A run stored while it waited for its plan (#397) keeps its row,
        // and its answer is kept on it. Its start took its claim on what
        // this process keeps for it (C of the architect's review of #396 at
        // `d3c445c1`).
        let stored = RowHold::new();
        if let Some(claim) = calls.claim_of(run_id) {
            stored.set_claim(claim);
        }
        let plan = if previewing {
            // It runs here while its plan waits too (#630), so no sweep or
            // resume of this process takes it, however late its wait ends.
            let running = self.suspensions.as_deref().map(|s| s.running_here(run_id));
            match crate::stack::boxed(|| {
                self.preview(
                    calls,
                    run_id,
                    code,
                    check.as_ref(),
                    from,
                    snapshot.as_ref(),
                    &stored,
                )
            })
            .await
            {
                // Its plan's row, when it has one, is claimed: the claim's
                // lease keeps the others off it from here.
                Ok(plan) => {
                    drop(running);
                    plan
                }
                // A run it leaves stored is given back before its client is
                // told: the next continuation takes it at once.
                Err(answer) => {
                    self.release_run(calls, run_id, &stored, running).await;
                    return answer;
                }
            }
        } else {
            // With no plan preview, checked before any worker runs it, in
            // `analyzing` as with a preview (criterion 8 of EXE-005; E2 of
            // the architect's review of #251).
            let journal = calls.journal();
            journal.run_state(run_id, RunStateKind::Analyzing).await;
            if let Err(error) = self.type_check(calls, run_id, check.as_ref(), from).await {
                let answer = error_result(&error);
                return calls
                    .refuse_script(run_id, stored.claim(), RunEnd::Failed, &answer)
                    .await;
            }
            journal.run_state(run_id, RunStateKind::Running).await;
            None
        };
        if let Some(snapshot) = &mut snapshot {
            snapshot.plan.clone_from(&plan);
        }
        let prepared = PreparedRun {
            request,
            snapshot,
            listing,
            stored,
        };
        crate::stack::boxed(|| self.execute_prepared(calls, pool, run_id, prepared, from)).await
    }

    /// The request that runs script `code` as run `run_id` with `tools`
    /// (its stubs, their functions' tools and their parameters' renaming,
    /// #399) and the replay facts `facts`, within the limits; and the
    /// listing the run looks its tools up in.
    fn request(
        &self,
        run_id: &str,
        code: &str,
        tools: ScriptTools,
        facts: ReplayFacts,
    ) -> (RunRequest, RunListing) {
        let ScriptTools {
            stubs,
            names,
            parameters,
            positions: _,
            listing,
            ..
        } = tools;
        let request = self.limits.apply(
            RunRequest::new(run_id, Language::Python, code)
                .tools(stubs, names)
                .parameters(parameters)
                .seed(facts.seed)
                .clock_ms(facts.clock_ms),
        );
        (request, listing)
    }

    /// What a resume needs to start the run of `request` again, when runs
    /// that ask can be stored (APP-006): the clock included, so a replay
    /// reads the time the run started with, and the conversation as the
    /// journal keeps it (GAT-005).
    fn snapshot(
        &self,
        calls: &Calls,
        request: &RunRequest,
        code: &str,
        from: &CallContext,
    ) -> Option<Snapshot> {
        let conversation = calls.run_conversation_key(&request.run_id);
        self.suspensions.as_ref().map(|suspensions| {
            Snapshot::of(request, LOCAL_USER, conversation.as_deref())
                .run_results_mb(self.limits.run_results_mb)
                .denials_per_run(self.limits.denials_per_run)
                // What a resubmission of it is matched by (#341).
                .script(suspensions.script_mac(code), calls.minted(from))
                // Whether its conversation is the run's own, for the
                // `conversation` grant a resumed run offers (APP-004, R8 (d)
                // of the re-check of #289).
                .own_conversation(calls.has_own_conversation(&request.run_id))
        })
    }

    /// Runs script `code` as run `run_id`, started and past its plan
    /// preview, with the tools and replay facts it started with, under the
    /// plan of request `plan` when a person approved one.
    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        calls: &Calls,
        pool: WorkerPool,
        (run_id, token): (&str, ClaimToken),
        code: &str,
        (tools, facts): (ScriptTools, ReplayFacts),
        plan: Option<String>,
        from: &CallContext,
    ) -> CallToolResult {
        let (request, listing) = self.request(run_id, code, tools, facts);
        let snapshot = self
            .snapshot(calls, &request, code, from)
            .map(|snapshot| snapshot.planned(plan.as_deref()));
        // The claim its retry took ([`Calls::join_planned`]; C of the
        // architect's review of #396 at `d3c445c1`).
        let stored = RowHold::new();
        stored.set_claim(token);
        let prepared = PreparedRun {
            request,
            snapshot,
            listing,
            stored,
        };
        crate::stack::boxed(|| self.execute_prepared(calls, pool, run_id, prepared, from)).await
    }

    /// Runs `prepared`, run `run_id`, started and past its plan preview,
    /// in a worker of `pool` for `from`.
    async fn execute_prepared(
        &self,
        calls: &Calls,
        pool: WorkerPool,
        run_id: &str,
        prepared: PreparedRun,
        from: &CallContext,
    ) -> CallToolResult {
        let PreparedRun {
            request,
            snapshot,
            listing,
            stored,
        } = prepared;
        let run_id = run_id.to_owned();
        // A live start that claimed its plan's row within the short wait
        // starts as every claimer of a script row does: only by its
        // start-by instant, so its wall-time kill ends it within its lease
        // (finding 2 of the architect's read of #396 at `178378a6`).
        // A held claim always has a snapshot: `stored` gets a claim only
        // once the run's row is stored, and a row is stored from the
        // snapshot. The `_` arm is a run that keeps no row (the tester's
        // note on #396).
        let start_by = match (self.suspensions.as_deref(), stored.held(), &snapshot) {
            (Some(suspensions), Some(held), Some(snapshot)) => Some((
                suspensions,
                held.lease_until_ms,
                crate::suspend::start_by_ms(held.lease_until_ms, snapshot.limits.duration_ms),
            )),
            _ => None,
        };
        let scope = Scope::of(from);
        let host = Host {
            calls,
            run_id: &run_id,
            summary: Mutex::new(Vec::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(BTreeSet::new()),
            outputs: &self.outputs,
            scope: &scope,
            pause: PauseClock::default(),
            client: from,
            denials: Denials::new(self.limits.denials_per_run),
            settled: Mutex::new(std::collections::BTreeSet::new()),
            settling: tokio::sync::Notify::new(),
            listing,
            suspend: self.suspend(snapshot.as_ref(), &stored, &[]),
            replay: None,
            stop: Mutex::new(None),
            results: Results::new(self.limits.run_results_mb),
        };
        let running = self.suspensions.as_deref().map(|s| s.running_here(&run_id));
        let held = self.limits.held(&request);
        let outcome = match start_by {
            Some((suspensions, lease_until_ms, start_by)) => {
                match pool
                    .run_started_by(request, &host, past_ms(suspensions, start_by))
                    .await
                {
                    Ok(Some(outcome)) => Ok(outcome),
                    // No worker by then: it gives its row back as a resume's
                    // claimer does, with the same `run_resuming` (no new
                    // text).
                    // Marked as run by no process first, while its claim
                    // still holds the row: once its lease is ended another
                    // process may claim it and store it again, and a later
                    // `not_running` would clear that process's
                    // `live_until_ms` (small item of the architect's read of
                    // #396 at `e838de3c`).
                    Ok(None) => {
                        drop(host);
                        self.stopped_running(calls, &run_id, &stored, running).await;
                        return not_started_here(
                            calls,
                            suspensions,
                            &run_id,
                            &stored,
                            lease_until_ms,
                        )
                        .await;
                    }
                    Err(error) => Err(error),
                }
            }
            None => pool.run(request, &host).await,
        };
        let answer =
            crate::stack::boxed(|| self.conclude(calls, &run_id, host, outcome, &held)).await;
        self.stopped_running(calls, &run_id, &stored, running).await;
        answer
    }

    /// Run `run_id` stopped running here, suspended or ended (N2 of the
    /// re-check of #291). A stored run is released once every record of it
    /// is stored (#383, criterion 3): a row it stored here, for the first
    /// time or again, is marked as run by no process, so a sweep may end it
    /// at once and a resume anywhere may claim it, and that resume reads
    /// every record this process made of it. A run whose records were not
    /// all stored is left to its deadline. A row it only resumed is left as
    /// it is: its claim may have passed to another claimer (C of the
    /// architect's review of #396 at `d3c445c1`). Then `running` is
    /// dropped, and the sweep is woken, since a request the run waits on
    /// may have been refused while it still ran, which the sweep left to
    /// it.
    async fn stopped_running(
        &self,
        calls: &Calls,
        run_id: &str,
        stored: &RowHold,
        running: Option<crate::suspend::Running<'_>>,
    ) {
        if self.suspensions.is_some() && stored.stored_here().is_some() {
            // The test stage `run_teardown`: the run's worker has come back,
            // and its row is not yet marked as run by no process (#405).
            hold_if_asked("run_teardown").await;
        }
        self.release_run(calls, run_id, stored, running).await;
    }

    /// Releases run `run_id`, which stopped running here
    /// ([`stopped_running`](Self::stopped_running)), or whose call gave up
    /// the wait for its plan before any worker ran it (#630).
    async fn release_run(
        &self,
        calls: &Calls,
        run_id: &str,
        stored: &RowHold,
        running: Option<crate::suspend::Running<'_>>,
    ) {
        let Some(suspensions) = self.suspensions.as_deref() else {
            return;
        };
        let Some(stored) = stored.stored_here() else {
            return;
        };
        match calls.journal().flush_run(run_id).await {
            Ok(()) => suspensions.not_running(run_id, &stored).await,
            Err(error) => tracing::warn!(
                run_id,
                error = %error,
                "a stored run was not released, as its records were not all stored: it is free at its deadline",
            ),
        }
        drop(running);
        if let Some(approver) = calls.approver() {
            approver.engine().refused().notify_one();
        }
    }

    /// The answer to script `code` sent again from `from`'s conversation
    /// while a stored run of it waits there (#341, criterion 1): exactly
    /// what `resume_run` of that run gives now, so no run starts, no worker
    /// is used and no request is raised. `None` when none waits, and the
    /// script starts a run of its own.
    ///
    /// A run is found by its row's script key, then held to its sealed
    /// state ([`waiting_run`]): its own conversation, its script MAC and
    /// its script must be `from`'s and `code`, so a row whose key a writer
    /// to the store changed is not joined. When several wait (two that
    /// started before either was stored), the earliest is joined: by its
    /// `run_started` entry, then by run id, the order `runs list` shows.
    /// The resume is part of the script call's run task, `task`.
    async fn join(
        &self,
        task: &RunTask,
        calls: &Calls,
        code: &str,
        from: &CallContext,
        shaper: &dyn Shaper,
    ) -> Option<CallToolResult> {
        let suspensions = self.suspensions.as_deref()?;
        let conversation = calls.own_conversation_key(from)?;
        let script_mac = suspensions.script_mac(code)?;
        let matches = |snapshot: &Snapshot| snapshot.call.is_none() && snapshot.code == code;
        let run_id = match waiting_run(
            calls,
            suspensions,
            &conversation,
            &script_mac,
            &matches,
            false,
        )
        .await
        {
            Ok(Some(run_id)) => run_id,
            Ok(None) => {
                return kept_refusal(
                    calls,
                    suspensions,
                    &conversation,
                    &script_mac,
                    &matches,
                    from,
                )
                .await;
            }
            Err(answer) => return Some(answer),
        };
        tracing::info!(
            run_id,
            "a script sent again in its conversation joined its waiting run"
        );
        task.named(&run_id);
        let answer = crate::stack::boxed(|| self.resume_here(calls, &run_id, from, shaper)).await;
        // Recorded once it answered as the run, with the run's own answer
        // (F7 of the review of #368 and its re-check; [`joined`]).
        joined(suspensions, &run_id, &conversation, &answer).await;
        Some(answer)
    }

    /// `resume_run` with no run id (#341, criterion 6): the stored runs of
    /// `from`'s own conversation, at most [`MAX_LISTED`], waiting ones
    /// first, oldest first, then those whose final answer is kept, newest
    /// first. Each is its run id, its state, the tools its open requests
    /// ask about, and when it expires; never its script, arguments or
    /// output. None is an answer, not an error.
    pub(crate) async fn list(&self, calls: &Calls, from: &CallContext) -> CallToolResult {
        let Some(suspensions) = self.suspensions.as_deref() else {
            return listed(Vec::new());
        };
        let Some(conversation) = calls.own_conversation_key(from) else {
            return listed(Vec::new());
        };
        let found = match suspensions
            .conversation_runs(LOCAL_USER, &conversation, MAX_LISTED)
            .await
        {
            Ok(found) => found,
            Err(error) => {
                tracing::warn!(error = %error, "the stored runs of a conversation cannot be read");
                return error_result(&listing_unavailable());
            }
        };
        let now = suspensions.now_ms();
        let mut runs = Vec::with_capacity(found.len());
        for run in found {
            let row = match suspensions.peek(&run.run_id).await {
                Ok(Some(row)) => row,
                Ok(None) => continue,
                // A run that ended, whose row does not decode, waits for
                // nothing: it is left out, not made to fail the listing for
                // good (a nit of the re-check of #368 at `4cf7ae16`).
                Err(error) if error.is_undecodable() && run.finished => continue,
                // As `execute_code` answers for the same store (N4 of the
                // re-check of #368): never "no run waits" when one may.
                Err(error) => {
                    tracing::warn!(run_id = %run.run_id, error = %error, "a stored run of a conversation cannot be read");
                    return error_result(&listing_unavailable());
                }
            };
            if row.user != LOCAL_USER {
                continue;
            }
            let Ok(stored) = suspensions.open(&row) else {
                continue;
            };
            if stored.snapshot.conversation.as_deref() != Some(conversation.as_str()) {
                continue;
            }
            if row.answer.is_some() {
                // A refusal kept for a resubmission is listed until its
                // sealed end, not until the next start's sweep (the re-check
                // of #368 at `4cf7ae16`).
                if suspensions
                    .answer_of(&row)
                    .and_then(|kept| kept.given_once_until())
                    .is_some_and(|until| until <= now)
                {
                    continue;
                }
                // A run's own kept answer is not removed (data.md,
                // "Storage"): it has no expiry.
                runs.push(json!({
                    "run_id": run.run_id, "state": "finished", "tools": [], "expires_at": null,
                }));
                continue;
            }
            let (tools, expires_at_ms) = match calls.approver() {
                Some(approver) => open_tools(approver, &row.run_id, &stored.waits(), now).await,
                None => (Vec::new(), None),
            };
            runs.push(json!({
                "run_id": run.run_id,
                "state": "waiting",
                "tools": tools,
                "expires_at": expires_at_ms.and_then(crate::runs::rfc3339),
            }));
        }
        listed(runs)
    }

    /// The retry, on this `serve`, of run `run_id` whose script waited for
    /// the plan of request `approval_id` on another (APP-001, ruling on
    /// #288): the retry's answer has decided the request. The run has no
    /// stored row (runs are not stored here, or its row is gone once its
    /// end was given; a stored one is continued from its row, #397), so
    /// the script is analyzed again: it runs only if it is the script the
    /// request was made for (its MAC) and its plan is the request's, and
    /// only if this retry claims the plan first. A denied or expired plan
    /// ends the run here instead.
    ///
    /// The run's chain is read once ([`read_chain`]), before the plan is
    /// claimed and before anything is counted or journaled (#435, part 4),
    /// and decides as it does for a claimed row ([`claimed_chain`]): a run
    /// that ended is answered by its end ([`end_says`]), one whose chain
    /// cannot be read changes nothing (`store_unavailable`), and one whose
    /// chain does not verify runs nothing.
    #[allow(clippy::too_many_arguments)]
    async fn run_planned(
        &self,
        calls: &Calls,
        pool: WorkerPool,
        run_id: &str,
        approval_id: &str,
        code: &str,
        from: &CallContext,
    ) -> CallToolResult {
        // The retry is a runner of its own (#544).
        let runner = calls.journal().claimer(run_id);
        let retried = self.run_planned_here(calls, pool, run_id, approval_id, code, from);
        calls.journal().as_runner(&runner, retried).await
    }

    /// [`run_planned`](Self::run_planned), in its runner's scope.
    #[allow(clippy::too_many_arguments)]
    async fn run_planned_here(
        &self,
        calls: &Calls,
        pool: WorkerPool,
        run_id: &str,
        approval_id: &str,
        code: &str,
        from: &CallContext,
    ) -> CallToolResult {
        let Some(approver) = calls.approver() else {
            return error_result(&plan_refused(run_id, &PlanAnswer::Unavailable));
        };
        let engine = approver.engine();
        let now = engine.now_ms();
        let row = match engine.row(approval_id).await {
            Ok(Some(row)) if row.run_id == run_id && row.user == LOCAL_USER => row,
            Ok(_) => return error_result(&not_the_plan(run_id, approval_id)),
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a plan's request cannot be read");
                return error_result(&plan_refused(run_id, &PlanAnswer::Unavailable));
            }
        };
        if row.state == ApprovalState::Pending {
            return error_result(&not_the_plan(run_id, approval_id));
        }
        // What this process queued for the run is stored first, as for a
        // claimed run.
        if let Err(error) = calls.journal().flush_run(run_id).await {
            tracing::warn!(run_id, error = %error, "a record of a planned run was not stored");
        }
        let chain = match read_chain(calls.journal(), run_id).await {
            ChainRead::Open(chain) => chain,
            ChainRead::Ended(entries) => {
                return end_says(run_id, approval_id, &entries)
                    .unwrap_or_else(|| error_result(&plan_claimed(run_id, approval_id)));
            }
            ChainRead::Unread(error) => {
                tracing::warn!(run_id, error = %error, "a planned run's journal cannot be read");
                return error_result(&store_unavailable(run_id));
            }
            ChainRead::Broken { error, .. } => {
                tracing::warn!(run_id, error = %error, "a planned run's journal does not verify");
                return error_result(&crate::recorded::unresumable(run_id));
            }
        };
        // Its run ended elsewhere, with no decision on it.
        if row.state == ApprovalState::Closed {
            return error_result(&plan_claimed(run_id, approval_id));
        }
        // Nothing of the plan is read before every item's seal holds (N3 of
        // the re-check of #288): a row changed in the store is journaled as
        // `approval_invalid` and refused, as a call's is, and no script runs
        // over it.
        if !engine.seals_hold(&row, now).await {
            return error_result(&plan_refused(run_id, &PlanAnswer::Unavailable));
        }
        if !engine.plan_script_is(&row, code, now) {
            return error_result(&not_the_plan(run_id, approval_id));
        }
        // GAT-005: the run started on another `serve`, in the conversation
        // its start names; it goes on here for the retry's too, as a resume
        // does, before it is analyzed again with their taint.
        let Some(token) = calls.join_planned(run_id, &chain, from).await else {
            // Another retry of the run goes on with it in this process (C of
            // the architect's review of #396 at `d3c445c1`).
            return error_result(&plan_claimed(run_id, approval_id));
        };
        let claim = Some(token);
        // The same script, analyzed again with the catalog and policy now,
        // must give the plan the person answered.
        let same = match crate::stack::boxed(|| self.analyze(calls, run_id, code)).await {
            Ok(Decided::Ask { items, summary }) => engine.plan_matches(&row, &items, &summary),
            // Not read now (#567): nothing changes, and the same retry can
            // run the script under its plan at once (the architect's ruling
            // 8102432248). No row of the run is stored.
            Err(NoPlan::Unread(unread)) => {
                calls.release(run_id, claim);
                let answer =
                    crate::plan::unread_again(run_id, unread, 0, "Make the same call again");
                return error_result(&answer);
            }
            _ => false,
        };
        if !same {
            calls.release(run_id, claim);
            return error_result(&plan_changed(run_id, approval_id));
        }
        match engine.claim_plan(approval_id).await {
            Ok(true) => {
                if let Some(waits) = from.stored_waits() {
                    waits.set_has_run(true);
                }
            }
            Ok(false) => {
                calls.release(run_id, claim);
                return error_result(&plan_claimed(run_id, approval_id));
            }
            Err(error) => {
                tracing::warn!(approval_id, error = %error, "a plan could not be claimed");
                calls.release(run_id, claim);
                return error_result(&plan_refused(run_id, &PlanAnswer::Unavailable));
            }
        }
        // This process goes on with the run now: it journals the answer.
        engine.journal_decided(&row, engine.now_ms()).await;
        let refused = match row.state {
            ApprovalState::Approved => None,
            // Refused above, before its plan was claimed.
            ApprovalState::Closed => Some(PlanAnswer::Elsewhere {
                approval_id: approval_id.to_owned(),
            }),
            ApprovalState::Denied => Some(PlanAnswer::Denied {
                approval_id: approval_id.to_owned(),
            }),
            ApprovalState::Expired | ApprovalState::Pending => Some(PlanAnswer::Expired {
                approval_id: approval_id.to_owned(),
            }),
        };
        // Its refusal counts once in the run's conversation, and its
        // approval resets it once, by the request's `counted` mark (APP-008;
        // ruling 3 on the merge of #288; the delta read of #444). No row
        // stores this run, so no later claimer can count it: a count the
        // store could not take is lost here, and logged, never doubled.
        let key = calls.plan_key(run_id);
        let _ = count_plan_answer(calls, engine, run_id, key.as_deref(), &row).await;
        if let Some(refused) = refused {
            let answer = error_result(&plan_refused(run_id, &refused));
            return calls
                .refuse_script(run_id, claim, RunEnd::Denied, &answer)
                .await;
        }
        calls.planned(run_id, claim, approval_id);
        // A plan answered with no stored run of this process's: no row to
        // check the claim of in the store.
        calls
            .make_plan_grants(run_id, claim, None, approval_id)
            .await;
        calls
            .journal()
            .run_state(run_id, RunStateKind::Running)
            .await;
        // The run started, and its stubs were recorded, on the `serve` that
        // asked; this one runs it with the tools and clock it has now.
        let tools = calls.script_tools_named().await;
        let facts = self.limits.replay_facts(SEED, calls.now_ms(), &tools.stubs);
        crate::stack::boxed(|| {
            self.execute(
                calls,
                pool,
                (run_id, token),
                code,
                (tools, facts),
                Some(approval_id.to_owned()),
                from,
            )
        })
        .await
    }

    /// What script `code` is type-checked with (EXE-005): the stubs of
    /// `tools`, the ones its run gets, and the functions it may call, with
    /// each function's parameters to read the answer against (C2 of the
    /// review of #251). `None` when `serve` has no type checker.
    async fn check_request(
        &self,
        calls: &Calls,
        code: &str,
        tools: &ScriptTools,
    ) -> Option<TypeCheck> {
        self.type_checks.as_ref()?;
        Some(TypeCheck {
            request: CheckRequest {
                script: code.to_owned(),
                stubs: tools.stubs.clone(),
                callable: calls.callable_from_code(tools).await,
            },
            functions: tools.functions.clone(),
        })
    }

    /// Type-checks run `run_id`'s script with `request` (EXE-005), before
    /// any worker runs it. `Err` with the `type_error` that refuses it. A
    /// script the checker could not check runs (fail open, the rulings on
    /// #228), and its run's journal says why; but not when no checker could
    /// start because `serve` is ending: `Err` with `executor_unavailable`
    /// then, and no worker is taken (#633).
    async fn type_check(
        &self,
        calls: &Calls,
        run_id: &str,
        request: Option<&TypeCheck>,
        from: &CallContext,
    ) -> Result<(), ModelError> {
        let (Some(checks), Some(request)) = (&self.type_checks, request) else {
            return Ok(());
        };
        let budget = Duration::from_millis(self.limits.wall_ms);
        match checks.check(request, budget).await {
            Checked::Clean => Ok(()),
            Checked::Partly(servers) => {
                calls.type_check_left_out(run_id, &servers).await;
                Ok(())
            }
            Checked::Refused { findings, total } => Err(type_error(
                run_id,
                &findings,
                total,
                &request.functions,
                calls.secrets(),
            )),
            Checked::Unchecked(cause) => {
                calls.type_check_skipped(run_id, cause.as_str()).await;
                checks.note_unchecked(&Scope::of(from), cause);
                Ok(())
            }
            Checked::Paused(pause) => {
                calls.type_check_paused(run_id, pause).await;
                checks.note_unchecked(&Scope::of(from), Cause::Unavailable);
                Ok(())
            }
            // `serve` is ending (#633): no checker started, and that is no
            // failure of one, so the script does not run unchecked: it
            // ends before any worker is taken, as a run that could not get
            // a worker ends (`executor_unavailable`; the architect's
            // condition 8133929228). No record says a checker crashed, and
            // the session's count of unchecked scripts does not count it.
            Checked::Stopping => {
                tracing::debug!(run_id, "the script is not checked: callgate is stopping");
                Err(stopping(Stopped::Script))
            }
        }
    }

    /// The plan of script `code`, run `run_id`, read in one of its slots
    /// within the type check's bound (#567).
    async fn analyze(&self, calls: &Calls, run_id: &str, code: &str) -> Result<Decided, NoPlan> {
        crate::plan::analyze(calls, run_id, code, &self.plan_reads, self.limits.wall_ms).await
    }

    /// `run_id` `analyzing`, before any worker: the run is rejected for a
    /// certain deny or a script with no plan, asks once for its plan, or
    /// goes on `running`. `Ok` with the approved plan's request, when there
    /// was one; `Err` with the answer of a run that ended here, or that
    /// waits for its plan, stored (#397).
    ///
    /// When runs can be stored (`snapshot`), the run is stored with its
    /// plan's request before the request goes out, and `stored` is set: a
    /// plan not answered within the short wait leaves the run stored,
    /// waiting, and the call answers `approval_pending`; an answer within
    /// it goes on here once this call claims the run, whose end is then
    /// kept on its row, as a stored run's is.
    ///
    /// A script the plan allows is type-checked with `check` (EXE-005)
    /// before it goes on or anyone is asked about it: a `type_error`
    /// refuses it here.
    #[allow(clippy::too_many_arguments)]
    async fn preview(
        &self,
        calls: &Calls,
        run_id: &str,
        code: &str,
        check: Option<&TypeCheck>,
        from: &CallContext,
        snapshot: Option<&Snapshot>,
        stored: &RowHold,
    ) -> Result<Option<String>, CallToolResult> {
        let journal = calls.journal();
        journal.run_state(run_id, RunStateKind::Analyzing).await;
        // An end kept on the run's row once it was stored and claimed here,
        // as a stored run's is (#397).
        let keeps = self.suspend(snapshot, stored, &[]);
        let keeps = keeps.as_ref();
        let refuse = |error: ModelError, end: RunEnd| async move {
            // A claimer whose claim was taken journals no end (rule 3 of B
            // of the architect's review of #396).
            if let Some(suspend) = keeps
                && !suspend.ending().await
            {
                return Err(
                    lost_claim(calls, suspend.suspensions, run_id, stored.claim(), from).await,
                );
            }
            let answer = error_result(&error);
            let ended = calls
                .refuse_script_kept(run_id, stored.claim(), end, &answer)
                .await;
            if let Some(suspend) = keeps
                && !suspend.answered(&ended.kept).await
            {
                return Err(
                    lost_claim(calls, suspend.suspensions, run_id, stored.claim(), from).await,
                );
            }
            Err::<Option<String>, CallToolResult>(ended.answer)
        };
        let mut approved = None;
        match crate::stack::boxed(|| self.analyze(calls, run_id, code)).await {
            Err(NoPlan::Script(error)) => {
                return refuse(crate::plan::script_error(run_id, &error), RunEnd::Failed).await;
            }
            // Not read (#567): nothing ran, and the same script may be run
            // again (the architect's ruling 8102432248).
            Err(NoPlan::Unread(unread)) => {
                return refuse(crate::plan::unread_script(run_id, unread), RunEnd::Failed).await;
            }
            // A certain deny counts once in the run's conversation, before
            // the run ends (APP-008; ruling 2 on the merge of #288).
            Ok(Decided::Rejected { error, sites }) => {
                // What refused it, before its end (#510): no `decision`
                // record names it, since none of its calls was made.
                for site in crate::approvals::refused_sites(journal, run_id, sites) {
                    journal.site_refused(site).await;
                }
                // Stored before the end is journaled: the records are queued,
                // and stored in groups, so one lost beside a stored end would
                // leave a run that reads as `denied` for only a part of what
                // refused it (condition 1 of the read of #526). Such a run
                // is no refusal, so it counts none.
                if let Err(error) = journal.flush_run(run_id).await {
                    tracing::warn!(run_id, error = %error, "what refused a script was not stored; its run ends with journal_error");
                    return refuse(refusal_unstored(run_id), RunEnd::Failed).await;
                }
                calls.count_rejected_script(run_id, &error).await;
                return refuse(error, RunEnd::Denied).await;
            }
            Ok(Decided::Run) => {
                if let Err(error) = self.type_check(calls, run_id, check, from).await {
                    return refuse(error, RunEnd::Failed).await;
                }
            }
            Ok(Decided::Ask { items, summary }) => {
                // EXE-005: nobody is asked about a script its check refuses.
                if let Err(error) = self.type_check(calls, run_id, check, from).await {
                    return refuse(error, RunEnd::Failed).await;
                }
                // A refused plan counts once in the run's conversation, and
                // an approved one resets it (APP-008; ruling 3 on the merge
                // of #288).
                let tool = asking_tool(&items);
                let Some(approver) = calls.approver() else {
                    let error = plan_refused(run_id, &PlanAnswer::Unavailable);
                    calls.count_refused_plan(run_id, &error, &tool).await;
                    return refuse(error, RunEnd::Denied).await;
                };
                // The conversation's taint the plan was decided with
                // (GAT-005): the floor the stored run keeps, so a wait past
                // `conversation_ttl` clears none of it before the plan is
                // analyzed again (J2 of the delta re-review of #281).
                let floor = match keeps {
                    Some(_) => match calls.analysis_taint(run_id).await {
                        Ok(floor) => floor,
                        Err(()) => {
                            return refuse(
                                crate::calls::taint_unavailable_answer(),
                                RunEnd::Failed,
                            )
                            .await;
                        }
                    },
                    None => Vec::new(),
                };
                journal
                    .run_state(run_id, RunStateKind::AwaitingPlanApproval)
                    .await;
                // Whether a row stores the run while it waits: a later
                // claimer can then count what this process gives up on.
                let stores = self.suspend(snapshot, stored, &[]).is_some();
                let answer = approver
                    .ask_plan(PlanAsk {
                        run_id,
                        items,
                        summary,
                        script: code,
                        client: Some(from),
                        suspend: self
                            .suspend(snapshot, stored, &[])
                            .map(|suspend| suspend.with_floor(&floor)),
                    })
                    .await;
                match answer {
                    PlanAnswer::Approved { approval_id } => {
                        // The reset, by the request's `counted` mark, once
                        // its record is stored (the delta read of #444).
                        if let Err(error) = live_plan_counted(
                            calls,
                            approver.engine(),
                            run_id,
                            (&approval_id, &tool),
                            stores,
                        )
                        .await
                        {
                            let_go(calls, run_id, stored.claim());
                            return Err(error_result(&error));
                        }
                        calls.planned(run_id, stored.claim(), &approval_id);
                        calls
                            .make_plan_grants(run_id, stored.claim(), stored.held(), &approval_id)
                            .await;
                        approved = Some(approval_id);
                    }
                    // A retry or a resume claimed the plan, or the stored
                    // run, and the run goes on there: nothing more is
                    // written here.
                    // It lets go of what this process keeps for the run,
                    // as every claimer that stops does (P of the
                    // architect's review of #396 at `721a8899`).
                    PlanAnswer::Elsewhere { approval_id } => {
                        let_go(calls, run_id, stored.claim());
                        if let Some(waits) = from.stored_waits() {
                            waits.set_has_run(false);
                        }
                        return Err(error_result(&plan_claimed(run_id, &approval_id)));
                    }
                    PlanAnswer::Stored {
                        approval_id,
                        expires_at_ms,
                    } => {
                        return Err(self
                            .plan_waits(
                                calls,
                                (run_id, stored.claim()),
                                &approval_id,
                                expires_at_ms,
                                from,
                            )
                            .await);
                    }
                    PlanAnswer::Failed(error) => {
                        return refuse(error, RunEnd::Failed).await;
                    }
                    // A person's denial, or the request's expiry: one
                    // denial, by the request's `counted` mark, once its
                    // record is stored (the delta read of #444).
                    PlanAnswer::Denied { ref approval_id }
                    | PlanAnswer::Expired { ref approval_id } => {
                        if let Err(error) = live_plan_counted(
                            calls,
                            approver.engine(),
                            run_id,
                            (approval_id, &tool),
                            stores,
                        )
                        .await
                        {
                            let_go(calls, run_id, stored.claim());
                            return Err(error_result(&error));
                        }
                        return refuse(plan_refused(run_id, &answer), RunEnd::Denied).await;
                    }
                    // No request a person could answer: one denial, as
                    // before, with no record to count at.
                    refused => {
                        let error = plan_refused(run_id, &refused);
                        calls.count_refused_plan(run_id, &error, &tool).await;
                        return refuse(error, RunEnd::Denied).await;
                    }
                }
            }
        }
        journal.run_state(run_id, RunStateKind::Running).await;
        Ok(approved)
    }

    /// The answer to the call whose script waits, stored, for its plan's
    /// request `approval_id`, which expires at `expires_at_ms` (#397):
    /// `approval_pending`, once the run's taint (its floor: nothing ran)
    /// joined its conversation, as a stored run's (GAT-005). A run a
    /// continuation claimed meanwhile answers as a claimed run does. No
    /// `suspended` state is journaled: the run stays
    /// `awaiting_plan_approval`, since no worker ran it.
    async fn plan_waits(
        &self,
        calls: &Calls,
        (run_id, claim): (&str, Option<ClaimToken>),
        approval_id: &str,
        expires_at_ms: u64,
        from: &CallContext,
    ) -> CallToolResult {
        // Claimed already: it stops running here, and lets go of what it
        // keeps for the run under its start's claim (C of the architect's
        // review of #396 at `d3c445c1`).
        if let Some(suspensions) = self.suspensions.as_deref()
            && let Ok(Some(row)) = suspensions.peek(run_id).await
            && row.taken
        {
            let_go(calls, run_id, claim);
            return claimed(calls, suspensions, &row, suspensions.now_ms(), from).await;
        }
        calls
            .suspend_script(
                run_id,
                claim,
                &plan_waiting(run_id, approval_id, expires_at_ms),
            )
            .await
    }

    /// The way a run whose [`Snapshot`] is `snapshot` is stored while it
    /// asks, when runs can be stored.
    fn suspend<'a>(
        &'a self,
        snapshot: Option<&'a Snapshot>,
        stored: &'a RowHold,
        waited: &'a [Waits],
    ) -> Option<Suspend<'a>> {
        Some(Suspend {
            suspensions: self.suspensions.as_deref()?,
            snapshot: snapshot?,
            stored,
            waited,
            floor: &[],
            resume_run: true,
        })
    }

    /// `resume_run(run_id)` (APP-006; rulings 5 to 8 on #218): continues a
    /// run of the caller's that waits for a person, once the request is
    /// answered, by replaying it in a fresh worker. Before the answer it
    /// gives `approval_pending` again and sends nothing; it never answers the
    /// request itself. A one-call run (#390) is resumed with no worker: its
    /// call is decided again and sent ([`Calls::send_claimed`]), its answer
    /// shaped by `shaper`, the surface that resumes it. It is a run task
    /// until it ends; none starts once `serve`'s stop has begun (#383,
    /// criterion 7).
    pub(crate) async fn resume(
        &self,
        calls: &Calls,
        run_id: &str,
        from: &CallContext,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        let Some(_task) = self.begin_task(run_id) else {
            return error_result(&stopping(Stopped::Resume));
        };
        crate::stack::boxed(|| self.resume_here(calls, run_id, from, shaper)).await
    }

    /// [`resume`](Self::resume), within a run task already under way: a
    /// script sent again that joins its waiting run resumes it here.
    async fn resume_here(
        &self,
        calls: &Calls,
        run_id: &str,
        from: &CallContext,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        let Some(suspensions) = self.suspensions.as_deref() else {
            return error_result(&unknown_run());
        };
        let (row, one_call) = match before_claim(calls, suspensions, run_id, from, shaper).await {
            BeforeClaim::Answer(answer) => return answer,
            BeforeClaim::Claim { row, one_call } => (row, one_call),
        };
        // A one-call run needs no worker (#390).
        if one_call {
            return match take(calls, suspensions, &row, from).await {
                Ok(taken) => {
                    crate::stack::boxed(|| {
                        calls.send_claimed(suspensions, taken, from, None, shaper)
                    })
                    .await
                }
                Err(answer) => answer,
            };
        }
        // A run is claimed only where it can run, or where it ends without
        // running ([`Scripts::pool_or_ending`]).
        let pool = match self.pool_or_ending(calls, suspensions, &row).await {
            Ok(pool) => pool,
            Err(answer) => return answer,
        };
        // Claimed on one replica at a time (A2 of the review of #280): a
        // second resume gets the answer, or `run_resuming` while this
        // replay runs. Whether it was claimed before is what the claim
        // read, not the row read before it (item 3 of the architect's read
        // of #396 at `e838de3c`).
        let taken = match take(calls, suspensions, &row, from).await {
            Ok(taken) => taken,
            Err(answer) => return answer,
        };
        crate::stack::boxed(|| self.replay(calls, Claimed::Script { taken, pool }, from, shaper))
            .await
    }

    /// The worker pool a claimer of stored run `row` replays it in. With
    /// none to be had, the run is still claimed when one of its requests
    /// has no approval row, since ending it needs no worker (item 9 of the
    /// review of #466): `Ok` with the pool's error, which its replay
    /// answers if the request is found after all. Else `Err` with the
    /// pool's error, and nothing is claimed.
    async fn pool_or_ending(
        &self,
        calls: &Calls,
        suspensions: &Suspensions,
        row: &SuspendedRow,
    ) -> Result<Result<WorkerPool, ModelError>, CallToolResult> {
        let error = match self.pool().await {
            Ok(pool) => return Ok(Ok(pool)),
            // `serve` is ending (#633): nothing is claimed or ended, and the
            // stored run stays stored, as for any resume once the stop has
            // begun.
            Err(NoPool::Stopping) => return Err(error_result(&stopping(Stopped::Resume))),
            Err(NoPool::Unavailable) => unavailable(),
        };
        let missing = match suspensions.open(row) {
            Ok(stored) => matches!(missing_request(calls, &stored.waits()).await, Ok(Some(_))),
            Err(_) => false,
        };
        if missing {
            Ok(Err(error))
        } else {
            Err(error_result(&error))
        }
    }

    /// Ends every stored run whose request refused its call (denied, or
    /// expired with nobody answering), unreplayed, with that refusal:
    /// `serve` does it as it starts, every 10 seconds and when a denial
    /// wakes it, and a `resume_run` of such a run does it too (A3 and A8 of
    /// the review of #280). Criterion 8: a run that waits for a person has
    /// no deadline of its own, but its request does. A run it ends keeps
    /// the refusal on its row, since the sweep answers nobody (point 3 of
    /// the re-check of #368): the first caller answered with it takes it
    /// ([`answer_kept`]), and past its end the sweep
    /// removes it.
    ///
    /// No sweep ends a run that some process still runs (N2 of the
    /// re-check of #291): one this process runs, between its store and its
    /// end or suspension, or one whose row says it may run until later
    /// ([`Suspensions::may_run`]). The sweep at start leaves those too:
    /// another replica's live run, or one a process that died was running,
    /// until its wall-time deadline.
    /// `serve` does it as it starts, and a `resume_run` of such a run does
    /// it too (A3 and A8 of the review of #280). Criterion 8: a run that
    /// waits for a person has no deadline of its own, but its request does.
    /// A run whose claimer stopped is swept once its claim's lease passed,
    /// as a claim would take it (ruling 1 on the tester's H tests of #419);
    /// a claim whose lease holds is never swept.
    pub(crate) async fn end_refused_runs(&self, calls: &Calls) {
        if let Some(suspensions) = self.suspensions.as_deref() {
            end_refused_runs(calls, suspensions).await;
        }
    }

    /// Ends each stored run refused while `serve` runs, without a resume
    /// (R6 of the re-check of #291): at once when this process stores a
    /// denial ([`Approvals::refused`](crate::approvals::Approvals::refused)),
    /// and every [`REFUSED_SWEEP`] for a request that expired or that
    /// another process denied (`callgate approvals`, which journals no
    /// run's records). Each run ends once ([`end_refused`]). `None` with no
    /// stored runs or no approver.
    pub(crate) fn sweep_refused(&self, calls: Arc<Calls>) -> Option<Sweeper> {
        sweep_refused(calls, self.suspensions.clone()?)
    }

    /// Claims run `run_id`, stored waiting for request `approval_id`, for
    /// a `requestState` retry that resumes it (Q3 on #280): `None` when it
    /// is not the caller's, waits for another request, or keeps a finished
    /// run's answer (the retry is told how the request was decided); an
    /// error, and no claim, when it cannot run here. A row that keeps a
    /// refusal a sweep kept answers that refusal, given once
    /// ([`answer_kept`]; item 1 of the review of #291's
    /// merge of #417). A run found claimed with no answer answers as
    /// `resume_run` does (E1 of the re-review of #280; F3 of the review of
    /// the race fixes on #291): once any end of it under way in this
    /// process is done, the run's end when its row is gone or keeps a
    /// refusal, and `run_resuming` while another claimer still holds it.
    pub(crate) async fn claim(
        &self,
        calls: &Calls,
        run_id: &str,
        approval_id: &str,
    ) -> Option<Result<Claimed, CallToolResult>> {
        let suspensions = self.suspensions.as_deref()?;
        // One bound for the retry as a whole, the pool's start included.
        let mut time = RetryWait::default();
        let read = retried_row(calls, suspensions, run_id, approval_id, &mut time);
        let (row, kind) = match read.await? {
            Ok(found) => found,
            Err(answer) => return Some(Err(answer)),
        };
        // A script's run is claimed only where it can run, or where it
        // ends without running ([`Scripts::pool_or_ending`]). A one-call
        // run needs no worker.
        let pool = if kind == RowKind::Call {
            None
        } else {
            match self.pool_or_ending(calls, suspensions, &row).await {
                Ok(pool) => Some(pool),
                Err(answer) => return Some(Err(answer)),
            }
        };
        // Whether it was claimed before, as the claim read it (item 3).
        let taken = take_retried(calls, suspensions, &row, approval_id, &mut time).await?;
        Some(taken.map(|taken| match pool {
            Some(pool) => Claimed::Script { taken, pool },
            None => Claimed::Call(taken),
        }))
    }

    /// Whether run `run_id` of the caller is stored ([`Resume::stores`]).
    /// A row that cannot be read is "cannot tell": `Err` with
    /// `journal_error`, and the retry takes nothing (C of the review of
    /// #419).
    ///
    /// [`Resume::stores`]: crate::approvals::Resume::stores
    pub(crate) async fn stores(&self, run_id: &str) -> Result<bool, CallToolResult> {
        let Some(suspensions) = self.suspensions.as_deref() else {
            return Ok(false);
        };
        if !is_run_id(run_id) {
            return Ok(false);
        }
        match suspensions.peek(run_id).await {
            Ok(row) => Ok(row.is_some_and(|row| row.user == LOCAL_USER)),
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run cannot be read");
                Err(error_result(&store_unavailable(run_id)))
            }
        }
    }

    /// The first request besides `approval_id` that run `run_id`, stored
    /// waiting on several (a batch's asking calls, K4 of the review of
    /// #285), still waits on: what a `requestState` retry that answered
    /// `approval_id` is asked next. `None` when there is none, or the run
    /// is not the caller's or does not wait on `approval_id`.
    pub(crate) async fn next_open(
        &self,
        calls: &Calls,
        run_id: &str,
        approval_id: &str,
    ) -> Option<String> {
        let suspensions = self.suspensions.as_deref()?;
        if !is_run_id(run_id) {
            return None;
        }
        let row = suspensions.peek(run_id).await.ok()??;
        if row.user != LOCAL_USER || row.taken || row.also.is_empty() {
            return None;
        }
        // From the sealed state (F4 of the re-check of #285).
        let waits = sealed_waits(suspensions, &row)?;
        if !waits.iter().any(|w| w.approval_id == approval_id) {
            return None;
        }
        match standing(calls.approver()?, &waits, suspensions.now_ms())
            .await
            .ok()?
        {
            Standing::Open(open) => open
                .into_iter()
                .map(|open| open.approval_id)
                .find(|id| id != approval_id),
            Standing::Refused(..) | Standing::Answered | Standing::Missing(_) => None,
        }
    }

    /// Replays `claimed`, a run claimed from the store, in a fresh worker
    /// for `from` (rulings 5 to 8 on #218): its recorded calls served, the
    /// call that asked decided again with its request. A one-call run's
    /// call is sent with no worker ([`Calls::send_claimed`]).
    pub(crate) async fn replay(
        &self,
        calls: &Calls,
        claimed: Claimed,
        from: &CallContext,
        shaper: &dyn Shaper,
    ) -> CallToolResult {
        let Some(suspensions) = self.suspensions.as_deref() else {
            return error_result(&unknown_run());
        };
        let (taken, pool) = match claimed {
            // A one-call run (#390), claimed by a `requestState` retry: its
            // call is decided again and sent, with no worker.
            Claimed::Call(taken) => {
                return crate::stack::boxed(|| {
                    calls.send_claimed(suspensions, taken, from, None, shaper)
                })
                .await;
            }
            Claimed::Script { taken, pool } => (taken, pool),
        };
        // Its claimer's work to the last record (#544); nothing is journaled
        // for the run once this returns.
        let claimer = taken.claimer.clone();
        let replayed = self.replay_taken(calls, suspensions, taken, pool, from);
        calls.journal().as_runner(&claimer, replayed).await
    }

    /// [`replay`](Self::replay) of a script's run, in its claimer's scope.
    async fn replay_taken(
        &self,
        calls: &Calls,
        suspensions: &Suspensions,
        taken: Taken,
        pool: Result<WorkerPool, ModelError>,
        from: &CallContext,
    ) -> CallToolResult {
        let Taken {
            row,
            again,
            claimer,
        } = taken;
        let run_id = row.run_id.clone();
        let run_id = run_id.as_str();
        // What this process keeps for the run is this claimer's from now on,
        // taken right after the store gave it the row, so the claims of this
        // process follow the row's (C of the architect's review of #396 at
        // `d3c445c1`).
        let token = calls.take_claim(run_id);
        let claim = Some(token);
        // The run's chain, before its state is opened and before anything
        // is journaled: a run that ended is answered there.
        let chain =
            match claimed_chain(calls, suspensions, HeldRun::of(&row), claim, KeptFor::Every).await
            {
                Ok(chain) => chain,
                Err(Some(answer)) => return answer,
                Err(None) => return lost_claim(calls, suspensions, run_id, claim, from).await,
            };
        let stored = match suspensions.open(&row) {
            Ok(stored) => stored,
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run does not open; it is not resumed");
                if !ending(suspensions, &row).await {
                    return lost_claim(calls, suspensions, run_id, claim, from).await;
                }
                let answer = error_result(&state_unreadable(run_id));
                let ended = calls
                    .stop_script(
                        run_id,
                        claim,
                        &answer,
                        ErrorCode::JournalError.as_str(),
                        None,
                    )
                    .await;
                if !suspensions
                    .keep_end(run_id, &row.user, &row.held(), &ended.kept)
                    .await
                {
                    return lost_claim(calls, suspensions, run_id, claim, from).await;
                }
                return ended.answer;
            }
        };
        // A request with no approval row (#462): the run ends with
        // `journal_error`, nothing replayed, before its plan is claimed.
        let waits = stored.waits();
        match missing_request(calls, &waits).await {
            Ok(None) => {}
            Ok(Some(missing)) => {
                if !ending(suspensions, &row).await {
                    return lost_claim(calls, suspensions, run_id, claim, from).await;
                }
                return match end_claimed_missing(
                    calls,
                    suspensions,
                    &row,
                    claim,
                    &chain,
                    &waits,
                    &missing,
                    KeptFor::Every,
                    true,
                )
                .await
                {
                    Some(answer) => answer,
                    None => lost_claim(calls, suspensions, run_id, claim, from).await,
                };
            }
            Err(error) => {
                return unread_request(
                    calls,
                    suspensions,
                    &row,
                    claim,
                    stored.plan && again,
                    &error,
                )
                .await;
            }
        }
        // Claimed with no worker only to end it (item 9 of the review of
        // #466), its requests all found after all: it is given back, as a
        // claimer that read nothing gives it back, and the pool's error is
        // the answer.
        let pool = match pool {
            Ok(pool) => pool,
            Err(error) => {
                let_go(calls, run_id, claim);
                if stored.plan && again {
                    suspensions.end_lease(run_id, &row.held()).await;
                } else {
                    suspensions.give_back(run_id, &row.held()).await;
                }
                return error_result(&error);
            }
        };
        // A row stored before the pre-run window gets it now, before the
        // chain is read (finding 4 of the architect's read of #396 at
        // `178378a6`).
        let row = suspensions
            .with_window(row, &claimer, stored.snapshot.limits.duration_ms)
            .await;
        // A run stored while it waited for its plan starts under it, once
        // the plan still holds (#397).
        if stored.plan {
            return crate::stack::boxed(|| {
                self.continue_plan(
                    calls,
                    suspensions,
                    (&row, token),
                    chain,
                    stored,
                    pool,
                    again,
                    from,
                )
            })
            .await;
        }
        // What was sent is decided from the verified chain (forward note 3).
        let recorded = Recorded::of(run_id, chain);
        calls
            .resume_script(
                run_id,
                token,
                from,
                stored.snapshot.conversation.as_deref(),
                stored.snapshot.own_conversation,
                &stored.snapshot.floor,
            )
            .await;
        // The run's taint, as it was when it asked (GAT-004): from its
        // journal, each label named as the request it waits on names it.
        // Served calls are not decided, so this is what the pending call and
        // every later one are decided with.
        let why = match calls.approver() {
            Some(approver) => match approver.engine().row(&stored.approval_id).await {
                Ok(Some(request)) => request
                    .items
                    .first()
                    .map(|item| crate::approvals::why_of(&item.detail))
                    .unwrap_or_default(),
                _ => Vec::new(),
            },
            None => Vec::new(),
        };
        // What the other calls of its batch added after it asked comes
        // once its batch is decided again (EXE-006 with APP-006).
        let later = recorded.added_after_decision(stored.sequence);
        let (later, asked): (Vec<Taint>, Vec<Taint>) = recorded
            .taint(&why)
            .into_iter()
            .partition(|taint| later.contains(&taint.label));
        calls.taint(run_id, claim, asked);
        let waited = stored.waits();
        let pending = waited
            .iter()
            .map(|waits| (waits.sequence, waits.approval_id.clone()))
            .collect();
        let snapshot = stored.snapshot;
        // The plan a person approved before the script ran still approves
        // the calls of its sites not spent yet (APP-001).
        if let Some(plan) = &snapshot.plan {
            calls.planned(run_id, claim, plan);
        }
        // The listing the resumed run looks its tools up in (Q2 on #275): the
        // one a run starting now would get, since the listing it started
        // with went with the process that suspended it. Its stubs, names and
        // parameters' renaming are the snapshot's own (#399), or for a run
        // stored before snapshots kept the renaming, a run starting now's.
        let current = calls.script_tools_named().await;
        let listing = current.listing;
        let request = snapshot.request_with(&current.parameters);
        let resumed = RowHold::claimed(&row);
        resumed.set_claim(token);
        // Each request the run waited on that a person answered gets its
        // `approval` record now, once, before a worker runs: however the run
        // ends after that, its chain holds the answer first (#427). A
        // request still pending is no answer, and gets none here.
        if let Some(approver) = calls.approver() {
            for waits in &waited {
                let id = &waits.approval_id;
                let holds = recorded.holds_approval(id);
                approver
                    .journal_answer_once(run_id, id, Some(&resumed), Some(holds))
                    .await;
            }
        }
        let scope = Scope::of(from);
        let host = Host {
            calls,
            run_id,
            listing,
            summary: Mutex::new(Vec::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(BTreeSet::new()),
            outputs: &self.outputs,
            scope: &scope,
            pause: PauseClock::default(),
            client: from,
            // The limit the run started with (A8 on #291).
            denials: Denials::new(snapshot.denials_per_run),
            settled: Mutex::new(std::collections::BTreeSet::new()),
            settling: tokio::sync::Notify::new(),
            suspend: self.suspend(Some(&snapshot), &resumed, &waited),
            replay: Some(Replay {
                recorded,
                pending,
                reached: std::sync::atomic::AtomicBool::new(false),
                later: Mutex::new(later),
            }),
            stop: Mutex::new(None),
            // The limit the run started with (M1 of the review of #323).
            results: Results::new(snapshot.run_results_mb),
        };
        // A replay runs under its claim, and is not marked as running here:
        // its lease keeps every other claimer and sweep off it, and once
        // the lease passed, a newer claim, of this process or another, takes
        // it over and this one is refused (C of the architect's review of
        // #396 at `d3c445c1`). Stored again, its row is cleared of
        // `live_until_ms` once it stops.
        let duration_ms = snapshot.limits.duration_ms;
        crate::stack::boxed(|| {
            self.run_claimed(
                calls,
                suspensions,
                (&row, &resumed),
                (&pool, request, duration_ms),
                host,
            )
        })
        .await
    }

    /// Runs `request` for `host` on `pool`: a claimer's run of the stored
    /// run it claimed as `row` and holds as `resumed`, whose wall time is
    /// `duration_ms`. Only if a worker is free by the end of the claimer's
    /// pre-run window (L of the architect's review of #396 at `721a8899`):
    /// started then, its wall-time kill ends it within its lease, so a
    /// newer claim only ever takes a run over from a claimer that stalled.
    /// A claimer with no worker by then does not start the run: it ends its
    /// claim at once, the row still taken ([`Suspensions::end_lease`]),
    /// since it may have taken the plan or the request's answer already,
    /// so the next claimer and the sweep read the row as claimed before
    /// (finding 1 of the read at `178378a6`); it lets go of what it keeps
    /// here, journals nothing more about the run's state, and answers
    /// `run_resuming`.
    ///
    /// The test stage `worker_waiting` holds it right before it waits for a
    /// worker.
    async fn run_claimed(
        &self,
        calls: &Calls,
        suspensions: &Suspensions,
        (row, resumed): (&SuspendedRow, &RowHold),
        (pool, request, duration_ms): (&WorkerPool, RunRequest, u64),
        host: Host<'_>,
    ) -> CallToolResult {
        let run_id = row.run_id.as_str();
        let start_by = crate::suspend::start_by_ms(row.lease_until_ms, duration_ms);
        crate::approvals::terminal::hold_if_asked("worker_waiting").await;
        // The limits it carries, which its answer names (the ruling
        // 8138682519 on #584).
        let held = self.limits.held(&request);
        // A stored run keeps the memory limit it started with, on a worker
        // started for it when `memory_mb` was lowered since (the ruling
        // 8130567338 on #584).
        let outcome = pool
            .run_resumed_started_by(request, &host, past_ms(suspensions, start_by))
            .await;
        let outcome = match outcome {
            Ok(Some(outcome)) => Ok(outcome),
            Ok(None) => {
                drop(host);
                return not_started_here(calls, suspensions, run_id, resumed, row.lease_until_ms)
                    .await;
            }
            Err(error) => Err(error),
        };
        let answer =
            crate::stack::boxed(|| self.conclude(calls, run_id, host, outcome, &held)).await;
        self.stopped_running(calls, run_id, resumed, None).await;
        answer
    }

    /// Starts `stored`, run `row` claimed from the store while it waited
    /// for its script's plan (#397), for `from`, once its plan, decided,
    /// still holds: in a fresh worker, under the plan, with the stubs,
    /// seed and clock it started with. A run claimed `again` (its claimer
    /// stopped mid-way) has its recorded calls served, as a replay's are.
    ///
    /// The plan no longer holds when an item's seal is broken, when its
    /// script MAC does not name this script, run and request, or when the
    /// script analyzed again with the catalog, policy and taint now gives
    /// another plan (the policy, the listing or the conversation's taint
    /// changed): the run ends there, and nothing runs (criterion 8a). Its
    /// answer is kept on its row and given once: `approval_unavailable` for
    /// the seal, as a live wait's is, and `invalid_answer` for the changed
    /// plan. A plan a person denied, or that expired, ends the run with
    /// that answer: a run claimed again can find one, its claimer having
    /// stopped before it ended the run (F of the review of #419).
    ///
    /// Once the seals hold, the plan is claimed and its answer journaled
    /// before the run ends or starts, so the journal has the person's
    /// answer however the run ends, once (ruling E of the review of #419).
    /// The answer counts for APP-008 by the request's `counted` mark, as
    /// in [`end_refused`]: a denial or an expiry is one denial, an
    /// approval resets ([`count_plan_answer`]; the delta read of #444,
    /// 8032492977). Whoever sets the mark once the record is in the run's
    /// chain counts, whoever wrote the record; a continuation that finds
    /// the mark set counts nothing, and one that cannot count leaves the
    /// run to its lease.
    #[allow(clippy::too_many_arguments)]
    async fn continue_plan(
        &self,
        calls: &Calls,
        suspensions: &Suspensions,
        (row, token): (&SuspendedRow, ClaimToken),
        chain: Chain,
        stored: Stored,
        pool: WorkerPool,
        again: bool,
        from: &CallContext,
    ) -> CallToolResult {
        let run_id = row.run_id.as_str();
        // The claim its claimer took on what this process keeps for the run
        // ([`replay`](Self::replay); C of the architect's review of #396 at
        // `d3c445c1`).
        let claim = Some(token);
        let approval_id = stored.approval_id.clone();
        let snapshot = stored.snapshot;
        // Every continuation verifies the run's chain first, claimed again
        // or not (ruling 2 on the tester's H tests of #419): a plan wait
        // that goes on sends everything its script calls, and what it
        // sends is decided from the journal (forward note 3). `replay` read
        // it ([`claimed_chain`]) before the plan is claimed here.
        let recorded = Recorded::of(run_id, chain);
        // The run belongs to the conversation it started in and to the one
        // that continues it (GAT-005), from the floor it kept: an end here
        // reaches both.
        calls
            .join_script(
                run_id,
                token,
                from,
                snapshot.conversation.as_deref(),
                // A stored run's own conversation is the one its snapshot
                // names, under its seal, whatever the continuing request
                // names (F2 of the review of #289 at `ad454994`), as for a
                // resume (`resume_script`).
                snapshot.own_conversation,
                &snapshot.floor,
            )
            .await;
        // The run ends here, refused, its answer kept on its row; by this
        // claimer only while its claim holds the row (rule 3 of B of the
        // architect's review of #396).
        let end = |error: ModelError| async move {
            if !ending(suspensions, row).await {
                return lost_claim(calls, suspensions, run_id, claim, from).await;
            }
            let answer = error_result(&error);
            let ended = calls
                .refuse_script_kept(run_id, claim, RunEnd::Denied, &answer)
                .await;
            if !suspensions
                .keep_end(run_id, &row.user, &row.held(), &ended.kept)
                .await
            {
                return lost_claim(calls, suspensions, run_id, claim, from).await;
            }
            ended.answer
        };
        let Some(approver) = calls.approver() else {
            return end(plan_refused(run_id, &PlanAnswer::Unavailable)).await;
        };
        let engine = approver.engine();
        let now = engine.now_ms();
        let request = match engine.row(&approval_id).await {
            Ok(Some(request)) if request.run_id == run_id && request.user == row.user => request,
            // The request its sealed state names is not this run's, or is
            // gone: the store was changed, and the plan cannot be read.
            Ok(_) => return end(plan_refused(run_id, &PlanAnswer::Unavailable)).await,
            // Not read: nothing ends, and the claim's lease lets a later
            // continuation try again.
            Err(error) => {
                tracing::warn!(run_id, approval_id, error = %error, "a plan's request cannot be read");
                calls.release(run_id, claim);
                return error_result(&store_unavailable(run_id));
            }
        };
        // Closed by another claimer, which ends the run (B of the
        // architect's delta read of #466 at `30ecad76`).
        if request.state == ApprovalState::Closed {
            return lost_claim(calls, suspensions, run_id, claim, from).await;
        }
        // Nothing of the plan is read before every item's seal holds (N3 of
        // the re-check of #288): a broken one is journaled as
        // `approval_invalid`. A request still pending was not answered: its
        // row in the store was changed.
        if request.state == ApprovalState::Pending || !engine.seals_hold(&request, now).await {
            return end(plan_refused(run_id, &PlanAnswer::Unavailable)).await;
        }
        // One claimer of the plan journals its answer, before the run ends
        // or starts. A run claimed again was claimed with its plan by the
        // claimer that stopped, whose answer may not have been stored: the
        // chain read above tells, and the answer is journaled once (H). So
        // does a plan this claimer claims first in a run claimed again: a
        // claimer that ended the run on its expiry journaled the expiry
        // with no claim of the plan.
        match engine.claim_plan(&approval_id).await {
            Ok(_) if again => {
                let holds = recorded.holds_approval(&approval_id);
                journal_decided_once(engine, &request, engine.now_ms(), holds).await;
            }
            Ok(true) => {
                engine.journal_decided(&request, engine.now_ms()).await;
            }
            // Another `serve` ran the script under this plan, with no
            // stored run (APP-001's retry): it ends the run there, and
            // nothing is replayed here.
            Ok(false) => {
                calls.release(run_id, claim);
                let answer = error_result(&plan_claimed(run_id, &approval_id));
                suspensions
                    .keep_plan_claimed(
                        run_id,
                        &row.user,
                        &row.held(),
                        &Kept::own(answer.clone(), Vec::new()),
                    )
                    .await;
                return answer;
            }
            Err(error) => {
                tracing::warn!(run_id, approval_id, error = %error, "a plan could not be claimed");
                calls.release(run_id, claim);
                return error_result(&store_unavailable(run_id));
            }
        }
        // APP-008: the plan's refusal counts, or its approval resets, before
        // the run ends or goes on, by whoever sets the request's `counted`
        // mark once the record is in the run's chain; a record the store
        // did not take leaves the run to its lease (the delta read of #444).
        if let Err(error) = count_plan_answer(
            calls,
            engine,
            run_id,
            snapshot.conversation.as_deref(),
            &request,
        )
        .await
        {
            calls.release(run_id, claim);
            return error_result(&error);
        }
        approval_journaled(calls.journal(), run_id).await;
        // A person refused the plan, or nobody answered it in time.
        let refused = match request.state {
            ApprovalState::Denied => Some(PlanAnswer::Denied {
                approval_id: approval_id.clone(),
            }),
            ApprovalState::Expired => Some(PlanAnswer::Expired {
                approval_id: approval_id.clone(),
            }),
            // Ended above, and never a go-ahead (item 3 of the architect's
            // read of #466 at `1564b28a`).
            ApprovalState::Closed => {
                return lost_claim(calls, suspensions, run_id, claim, from).await;
            }
            // Pending ended above.
            ApprovalState::Approved | ApprovalState::Pending => None,
        };
        if let Some(refused) = refused {
            return end(plan_refused(run_id, &refused)).await;
        }
        if !engine.plan_script_is(&request, &snapshot.code, now) {
            return end(plan_refused(run_id, &PlanAnswer::Unavailable)).await;
        }
        // The same script, analyzed again with the catalog, policy and
        // taint now, must give the plan the person answered.
        let same = match crate::stack::boxed(|| self.analyze(calls, run_id, &snapshot.code)).await {
            Ok(Decided::Ask { items, summary }) => engine.plan_matches(&request, &items, &summary),
            // Not read now (#567): nothing ends, and the next continuation
            // may claim the run at once (the architect's ruling 8102432248).
            Err(NoPlan::Unread(unread)) => {
                return unread_here(calls, suspensions, run_id, &row.held(), claim, unread).await;
            }
            _ => false,
        };
        if !same {
            return end(plan_changed(run_id, &approval_id)).await;
        }
        // What it sent before a claimer stopped is served from its journal,
        // read and verified above (forward note 3).
        calls.running_again(run_id, claim, from).await;
        calls.planned(run_id, claim, &approval_id);
        // The grants its approval carries, as for a plan answered live
        // (APP-004): made by the run that takes the plan up.
        calls
            .make_plan_grants(run_id, claim, Some(row.held()), &approval_id)
            .await;
        // Where a test stops a claimer once it made them (F1 of the review
        // of #289 at `ad454994`).
        hold_if_asked("plan_grants_made").await;
        // Its taint so far: none for a run no worker ran, and what its
        // recorded calls read for one claimed again (GAT-004).
        calls.taint(run_id, claim, recorded.taint(&[]));
        let snapshot = snapshot.planned(Some(approval_id.as_str()));
        // The listing its tools are looked up in: the one a run starting
        // now would get (Q2 on #275). Its stubs, names and parameters'
        // renaming are the snapshot's own (#399), as a resumed run's are.
        let current = calls.script_tools_named().await;
        let listing = current.listing;
        let request = snapshot.request_with(&current.parameters);
        let resumed = RowHold::claimed(row);
        resumed.set_claim(token);
        let scope = Scope::of(from);
        let host = Host {
            calls,
            run_id,
            listing,
            summary: Mutex::new(Vec::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(BTreeSet::new()),
            outputs: &self.outputs,
            scope: &scope,
            pause: PauseClock::default(),
            client: from,
            // The limit the run started with (A8 on #291).
            denials: Denials::new(snapshot.denials_per_run),
            settled: Mutex::new(std::collections::BTreeSet::new()),
            settling: tokio::sync::Notify::new(),
            suspend: self.suspend(Some(&snapshot), &resumed, &[]),
            // No call asked before it was stored: every recorded call is
            // served, and the rest are decided and sent.
            replay: Some(Replay {
                recorded,
                pending: BTreeMap::new(),
                reached: std::sync::atomic::AtomicBool::new(true),
                later: Mutex::new(Vec::new()),
            }),
            stop: Mutex::new(None),
            results: Results::new(snapshot.run_results_mb),
        };
        // Run under its claim, as a replay is: not marked as running here
        // (C of the architect's review of #396 at `d3c445c1`), and started
        // only within its pre-run window (L of the review at `721a8899`).
        let duration_ms = snapshot.limits.duration_ms;
        crate::stack::boxed(|| {
            self.run_claimed(
                calls,
                suspensions,
                (row, &resumed),
                (&pool, request, duration_ms),
                host,
            )
        })
        .await
    }

    /// What the model gets for a run that ended with `outcome`, journaled:
    /// its answer, or for a run stopped at a call, the wait or the error it
    /// stopped with (APP-006). A limit it passed is named as `held`, the
    /// limits the run was held to ([`ScriptLimits::held`]).
    async fn conclude(
        &self,
        calls: &Calls,
        run_id: &str,
        host: Host<'_>,
        outcome: Result<RunOutcome, callgate_exec::ExecError>,
        held: &ScriptLimits,
    ) -> CallToolResult {
        hold_if_asked("conclude").await;
        let run_id = run_id.to_owned();
        let scope = host.scope.clone();
        let suspend = host.suspend;
        let client = host.client;
        // A stored run being resumed or continued, for the words of a stop
        // that refused its worker and ended it (#633).
        let resumed = host.replay.is_some();
        // Its runner's claim on what this process keeps for the run (C of
        // the architect's review of #396 at `d3c445c1`): a run with no way
        // to be stored has only its start's.
        let claim = match &suspend {
            Some(suspend) => suspend.stored.claim(),
            None => calls.claim_of(&run_id),
        };
        // E2 of the re-review of #280: a replay that ends, done or failed,
        // before the call that asked stopped there: that call, which a
        // person approved, was never made.
        let ended_early = host
            .replay
            .as_ref()
            .filter(|replay| !replay.reached.load(std::sync::atomic::Ordering::Relaxed))
            .filter(|_| {
                matches!(
                    &outcome,
                    Ok(RunOutcome::Done { .. })
                        | Ok(RunOutcome::Failed {
                            violation: None,
                            ..
                        })
                ) && !matches!(
                    &outcome,
                    Ok(RunOutcome::Failed {
                        kind: FailureKind::Internal,
                        ..
                    })
                )
            })
            .map(|replay| (replay.first(), replay.recorded.ended_before(replay.first())));
        // The whole output, redacted, under a handle (EXE-004).
        // With the run's taint at its end and its conversation's floor,
        // which a read adds (GAT-004; #332).
        let keep = |output: String| {
            let taint = calls.output_why(&run_id);
            self.outputs.store(scope.clone(), &run_id, output, &taint)
        };
        let stop = host
            .stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        // A run that stored itself and finds no row, or a row with an
        // answer, was ended meanwhile: on its request's refusal, the row
        // removed or, by a sweep, keeping the refusal (item 4 of the review
        // of #291's merge of #417). Its end is journaled, and nothing is
        // journaled after it (F2 of the re-check of #291 at `fc0021d5`).
        // The answer is that end's, as a resume gets it: a kept refusal is
        // taken, given once.
        if let (Ok(RunOutcome::Stopped { .. }), Some(Stop::Suspended { .. }), Some(suspensions)) =
            (&outcome, &stop, self.suspensions.as_deref())
        {
            hold_if_asked("stopped_stored").await;
            match suspensions.peek(&run_id).await {
                Ok(None) => {
                    tracing::warn!(run_id = %run_id, "a stored run was ended while it still ran");
                    // The call's answer is the run's end, not
                    // `approval_pending`: it takes back its note (#431).
                    if let Some(waits) = client.stored_waits() {
                        waits.ended();
                    }
                    // Its runner keeps nothing for the run past its end (C
                    // of the architect's review of #396 at `d3c445c1`).
                    let_go(calls, &run_id, claim);
                    return ended_answer(calls, &run_id)
                        .await
                        .unwrap_or_else(|| error_result(&unknown_run()));
                }
                Ok(Some(row)) if row.answer.is_some() => {
                    tracing::warn!(run_id = %run_id, "a stored run was ended while it still ran");
                    let_go(calls, &run_id, claim);
                    return answer_kept(calls, suspensions, &row, client).await;
                }
                _ => {}
            }
        }
        // The denial that ended the run, when its outcome was still held as
        // the run ended (its wall time came first): decided, never sent,
        // and the run's answer, so it stays `denied` (F6 of the review of
        // the race fixes on #291).
        let ending = matches!(&outcome, Ok(RunOutcome::Ended { .. }))
            .then(|| host.denials.end_at())
            .flatten()
            .map(|(seq, error)| (seq, host.redacted(&error)));
        // DAT-002: the host ended the run when its results passed
        // `run_results_mb`.
        let results_passed = host.results.passed();
        let mut summary = host
            .summary
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A call still in flight when the run ended was dropped mid-way (the
        // wall time ran out): it gets an end, so no journaled call is left
        // without an outcome, and a late answer is never recorded.
        let in_flight = host
            .in_flight
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A run whose end was pending at its wall time ends at that end,
        // and its calls still out were cut by the wall time (I2 of the
        // ruling on #291's race).
        let reason = match &outcome {
            Ok(
                RunOutcome::Failed {
                    limit: Some(LimitKind::WallTime),
                    ..
                }
                | RunOutcome::Ended {
                    limit: Some(LimitKind::WallTime),
                    ..
                },
            ) => "run_wall_time",
            _ => "run_ended",
        };
        let sent = host
            .sent
            .into_inner()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (seq, tool) in in_flight {
            if let Some((_, error)) = ending.as_ref().filter(|(at, _)| *at == seq) {
                // Its outcome, recorded as it would have been once
                // delivered; its report entry is `denied` already.
                calls
                    .record_outcome(&run_id, seq, &ToolOutcome::End(error.clone()))
                    .await;
                continue;
            }
            // A call decided and never sent (an ask still waiting) is
            // `not_sent`, and callgate knows its outcome: there is none. One
            // handed to the dispatcher may have reached its server (R5 of the
            // re-check of #291).
            let sent = sent.contains(&seq);
            calls
                .abandoned(&run_id, seq, if sent { reason } else { NOT_SENT })
                .await;
            // Each call is in the report once: a call decided and never
            // answered (a denial the script never got) is abandoned in its
            // place, as R5 has it. The journal keeps its decision.
            let entry = Summary {
                seq,
                tool,
                status: "abandoned",
                error_code: None,
                size: None,
                unknown: sent && outcome_unknown("abandoned", None),
            };
            match summary.iter_mut().find(|call| call.seq == seq) {
                Some(call) => *call = entry,
                None => summary.push(entry),
            }
        }
        summary.sort_by_key(|call| call.seq);
        if let Some((seq, error)) = ended_early {
            tracing::warn!(run_id = %run_id, seq, "a resumed run ended before the call that asked");
            // A claimer whose claim was taken journals no end and keeps nothing
            // (rule 3 of B of the architect's review of #396).
            if let Some(suspend) = suspend
                && !suspend.ending().await
            {
                return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
            }
            let answer = error_result(&error);
            let ended = calls
                .stop_script(
                    &run_id,
                    claim,
                    &answer,
                    error.code().as_str(),
                    Some((seq, Some("replay_diverged".to_owned()))),
                )
                .await;
            if let Some(suspend) = suspend
                && !suspend.answered(&ended.kept).await
            {
                return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
            }
            return ended.answer;
        }
        // The journal keeps what the client was shown of the output (JRN-002).
        let (answer, end, shown, failure) = match outcome {
            Ok(RunOutcome::Done { output, value, .. }) => {
                let (answer, redacted) = done_redacted(
                    &run_id,
                    output,
                    &value,
                    &summary,
                    calls.secrets(),
                    self.limits.output_bytes(),
                    keep,
                );
                let shown = answer
                    .structured_content
                    .as_ref()
                    .and_then(|content| content["output"].as_str())
                    .map(|text| (text.to_owned(), redacted));
                (answer, RunEnd::Done, shown, None)
            }
            Ok(RunOutcome::Failed {
                violation: Some(violation),
                stats,
                ..
            }) => {
                let name = shown_name(violation.name.as_deref().unwrap_or(""), calls.secrets());
                let seq = u64::from(stats.calls) + 1;
                calls
                    .violation(&run_id, seq, &name, violation.kind.as_str(), None)
                    .await;
                tracing::warn!(
                    run_id = %run_id,
                    violation = violation.kind.as_str(),
                    name = %name,
                    "a script's worker broke the sandbox protocol; it was killed",
                );
                (
                    internal(&run_id, &summary, true),
                    RunEnd::Failed,
                    None,
                    None,
                )
            }
            // #495: the worker found the script too deep to read, so it did
            // not run; #518: or past one of the plan's pre-scan bounds, so
            // it did not parse it. The answer and the run's end are the
            // plan's own refusal's (`Calls::refuse_script_kept`): failed,
            // with the answer's code, and no output or failure (condition 5
            // of the ruling on #495).
            Ok(RunOutcome::Failed {
                kind: kind @ (FailureKind::TooDeep | FailureKind::PastBound),
                message,
                ..
            }) => {
                if let Some(suspend) = suspend
                    && !suspend.ending().await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                let answer = error_result(&if kind == FailureKind::PastBound {
                    past_bound(&run_id, &message)
                } else {
                    too_deep(&run_id, &message)
                });
                let ended = calls
                    .finish_script(
                        &run_id,
                        claim,
                        RunEnd::Failed,
                        &answer,
                        None,
                        None,
                        crate::calls::answer_code(&answer),
                    )
                    .await;
                if let Some(suspend) = suspend
                    && !suspend.answered(&ended.kept).await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                return ended.answer;
            }
            Ok(RunOutcome::Failed {
                kind: FailureKind::Internal,
                message,
                ..
            }) => {
                // The worker's stderr in it is redacted already; the rest
                // can quote what the worker sent (#147 review).
                let message = calls.secrets().text(&message);
                tracing::warn!(run_id = %run_id, error = %message, "a script's worker failed");
                (
                    internal(&run_id, &summary, false),
                    RunEnd::Failed,
                    None,
                    None,
                )
            }
            Ok(RunOutcome::Failed {
                kind,
                message,
                line,
                partial_output,
                limit,
                worker_out_of_memory,
                ..
            }) => {
                let message = failure_message(&message, calls.secrets());
                let failure = Failure {
                    kind,
                    message: &message,
                    line,
                    limit,
                };
                let redacted_text = calls.secrets().text(&partial_output);
                let redacted = redacted_text != partial_output;
                drop(partial_output);
                let partial = show(redacted_text, self.limits.output_bytes(), keep);
                let shown = (partial.text.clone(), redacted);
                // One answer for a worker that ran out of memory, whichever
                // way (condition 6 of the ruling on #584).
                let answer = if worker_out_of_memory {
                    out_of_memory(&run_id, held, partial, &summary)
                } else {
                    failed(&run_id, &failure, held, partial, &summary)
                };
                // A limit the host enforced itself has no `LimitKind`: the
                // results' (DAT-002) is journaled as `results`.
                let limit = limit
                    .map(LimitKind::as_str)
                    .or((kind == FailureKind::Limit && results_passed).then_some(RESULTS_LIMIT));
                if let Some(limit) = limit {
                    if let Some(suspend) = suspend
                        && !suspend.ending().await
                    {
                        return lost_claim(calls, suspend.suspensions, &run_id, claim, client)
                            .await;
                    }
                    // The answer as its conversation took it (GAT-005), then
                    // kept for a retry of a suspended run (APP-006).
                    let ended = calls
                        .finish_script(
                            &run_id,
                            claim,
                            RunEnd::Failed,
                            &answer,
                            Some(Printed {
                                shown: &shown.0,
                                redacted: shown.1,
                            }),
                            failure_kind(kind).map(|kind| Failing {
                                kind,
                                limit: Some(limit),
                            }),
                            None,
                        )
                        .await;
                    if let Some(suspend) = suspend
                        && !suspend.answered(&ended.kept).await
                    {
                        return lost_claim(calls, suspend.suspensions, &run_id, claim, client)
                            .await;
                    }
                    return ended.answer;
                }
                (answer, RunEnd::Failed, Some(shown), failure_kind(kind))
            }
            // APP-008: the host ended the run at its `denials_per_run`th
            // denial. It ends `denied`, with the error's code and no
            // `limit` or failure (data.md, "Phase 2 records").
            Ok(RunOutcome::Ended {
                error,
                partial_output,
                ..
            }) => {
                // Only under a claim that still holds the row, as every
                // other end (E of the architect's review of #396 at
                // `721a8899`).
                if let Some(suspend) = suspend
                    && !suspend.ending().await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                let redacted_text = calls.secrets().text(&partial_output);
                let redacted = redacted_text != partial_output;
                drop(partial_output);
                let partial = show(redacted_text, self.limits.output_bytes(), keep);
                let shown = partial.text.clone();
                let answer = ended(&run_id, &error, partial, &summary);
                // The answer as its conversation took it (GAT-005), then
                // kept for a retry of a suspended run (APP-006).
                let ended = calls
                    .finish_script(
                        &run_id,
                        claim,
                        RunEnd::Denied,
                        &answer,
                        Some(Printed {
                            shown: &shown,
                            redacted,
                        }),
                        None,
                        Some(error.code().as_str()),
                    )
                    .await;
                if let Some(suspend) = suspend
                    && !suspend.answered(&ended.kept).await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                return ended.answer;
            }
            // The host stopped the run at a call (APP-006): it waits for a
            // person, stored, or it may not go on.
            Ok(RunOutcome::Stopped { seq, .. }) => match stop {
                Some(Stop::Suspended { open }) => {
                    // A live run whose answer came, and that lost the claim
                    // to a resume elsewhere: the run goes on there. Nothing
                    // is journaled here, and the client is told to ask that
                    // run for its result (A2 of the review of #280). The
                    // journal drops what it keeps for the run here, since no
                    // record of this process ends or suspends it (#393).
                    // Nothing more is queued for the run here after it:
                    // - each of its calls was settled, or journaled as
                    //   abandoned above, before this arm;
                    // - every request it waited for was decided before the
                    //   claim was tried, and the claimer journals the
                    //   `approval` records;
                    // - a channel counts a delivery failure only while its
                    //   request is pending, and refuses a late answer to a
                    //   decided one before it journals anything;
                    // - the callback's delivery was aborted, and the
                    //   elicitation told to stop, when the wait returned.
                    // The decision is the store's and the journal's
                    // (`Suspensions::at_stop`, point 2 of the re-check of
                    // #368): a run a join ended meanwhile is not journaled
                    // `suspended` after its end.
                    // The test stage `run_stopping`: right before the store is
                    // asked how the run stopped.
                    hold_if_asked("run_stopping").await;
                    match self.suspensions.as_deref() {
                        Some(suspensions) => match suspensions.at_stop(&run_id).await {
                            AtStop::Claimed(row) => {
                                let_go(calls, &run_id, claim);
                                return claimed(
                                    calls,
                                    suspensions,
                                    &row,
                                    suspensions.now_ms(),
                                    client,
                                )
                                .await;
                            }
                            // A join ended it meanwhile: what it ended
                            // with, never `approval_pending` for a run that
                            // ended (N10 of the architect's review of #396
                            // at `7f02e192`).
                            AtStop::Ended => {
                                let_go(calls, &run_id, claim);
                                return ended_run_answer(calls, &run_id).await;
                            }
                            // Whether it ended cannot be read: never
                            // `approval_pending` for it.
                            AtStop::Unread => {
                                let_go(calls, &run_id, claim);
                                return error_result(&store_unavailable(&run_id));
                            }
                            AtStop::Broken => {
                                let_go(calls, &run_id, claim);
                                return error_result(&crate::recorded::unresumable(&run_id));
                            }
                            AtStop::Waiting => {}
                        },
                        None => {
                            calls
                                .journal()
                                .run_state(&run_id, RunStateKind::Suspended)
                                .await;
                        }
                    }
                    // Its taint joins its conversation now (GAT-005); the
                    // run's own is in its journal, and a resume rebuilds it
                    // from there, on whichever `serve` resumes it.
                    return calls
                        .suspend_script(&run_id, claim, &waiting_all(&run_id, &open))
                        .await;
                }
                Some(Stop::Failed(error)) => {
                    if let Some(suspend) = suspend
                        && !suspend.ending().await
                    {
                        return lost_claim(calls, suspend.suspensions, &run_id, claim, client)
                            .await;
                    }
                    let answer = error_result(&error);
                    let details = error.details_value();
                    let cause = details
                        .and_then(|details| details["cause"].as_str())
                        .map(str::to_owned);
                    // An error that names its own call ends the run at that
                    // call: `seq` is the lowest call of a batch the stop
                    // halted, which may be one never sent (D1 of the
                    // architect's read of #566).
                    let seq = details
                        .and_then(|details| details["seq"].as_u64())
                        .unwrap_or(seq);
                    let ended = calls
                        .stop_script(
                            &run_id,
                            claim,
                            &answer,
                            error.code().as_str(),
                            Some((seq, cause)),
                        )
                        .await;
                    if let Some(suspend) = suspend
                        && !suspend.answered(&ended.kept).await
                    {
                        return lost_claim(calls, suspend.suspensions, &run_id, claim, client)
                            .await;
                    }
                    return ended.answer;
                }
                None => {
                    tracing::warn!(run_id = %run_id, seq, "a script was stopped with no reason");
                    (
                        internal(&run_id, &summary, false),
                        RunEnd::Failed,
                        None,
                        None,
                    )
                }
            },
            Ok(other) => {
                tracing::warn!(outcome = ?other, "a script ended in a way this build does not know");
                (
                    internal(&run_id, &summary, false),
                    RunEnd::Failed,
                    None,
                    None,
                )
            }
            // `serve` is ending (#633): no worker starts. That is no failure
            // of the run's to log at `warn`, and no worker stopped or was
            // replaced. The run is ended as one the stop halts before its
            // first call (the `Stop::Failed` arm above), with the stop's own
            // error, `executor_unavailable` (finding 1 of the architect's
            // read 8139929985).
            Err(error) if error.is_stopping() => {
                tracing::debug!(error = %error, run_id = %run_id, "the script did not run");
                if let Some(suspend) = suspend
                    && !suspend.ending().await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                // The words follow what happened to the run (the architect's
                // 8140073614): a new run did not start; a stored one is ended
                // here, so it is not told that a resume works later.
                let error = if resumed {
                    ended_by_the_stop()
                } else {
                    stopping(Stopped::Script)
                };
                let answer = error_result(&error);
                let ended = calls
                    .stop_script(&run_id, claim, &answer, error.code().as_str(), None)
                    .await;
                if let Some(suspend) = suspend
                    && !suspend.answered(&ended.kept).await
                {
                    return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
                }
                return ended.answer;
            }
            Err(error) => {
                tracing::warn!(error = %error, run_id = %run_id, "the script could not run");
                (
                    internal(&run_id, &summary, false),
                    RunEnd::Failed,
                    None,
                    None,
                )
            }
        };
        if let Some(suspend) = suspend
            && !suspend.ending().await
        {
            return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
        }
        let ended = calls
            .finish_script(
                &run_id,
                claim,
                end,
                &answer,
                shown.as_ref().map(|(text, redacted)| Printed {
                    shown: text,
                    redacted: *redacted,
                }),
                failure.map(|kind| Failing { kind, limit: None }),
                None,
            )
            .await;
        if let Some(suspend) = suspend
            && !suspend.answered(&ended.kept).await
        {
            return lost_claim(calls, suspend.suspensions, &run_id, claim, client).await;
        }
        ended.answer
    }
}

/// A run to start, past its plan preview: its request, its snapshot when
/// runs can be stored, the listing its tools came from, and whether it is
/// stored already (a run stored while it waited for its plan, #397).
struct PreparedRun {
    request: RunRequest,
    snapshot: Option<Snapshot>,
    listing: RunListing,
    stored: RowHold,
}

/// A run being resumed (APP-006): what its journal holds, and the call that
/// waits with the request it asked.
struct Replay {
    recorded: Recorded,
    /// The calls that asked before the run was suspended, by sequence, each
    /// with the request it asked: one, or a batch's asking calls (K4 of the
    /// review of #285).
    pending: BTreeMap<u64, String>,
    /// Whether the replay made a call or read at the first pending call or
    /// later: one that ends without has diverged (E2 of the re-review of
    /// #280).
    reached: std::sync::atomic::AtomicBool,
    /// The taint the other calls of `pending`'s batch added after it was
    /// decided (EXE-006): added once that batch is decided again, so the
    /// pending call is decided as it first was, and every later call with
    /// the run's whole taint ([`Recorded::added_after_decision`]).
    later: Mutex<Vec<Taint>>,
}

impl Replay {
    /// The first call that asked.
    fn first(&self) -> u64 {
        self.pending.keys().next().copied().unwrap_or(0)
    }

    /// Call or read `seq` came.
    fn came(&self, seq: u64) {
        if seq >= self.first() {
            self.reached
                .store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Why a run stopped at a call (APP-006).
#[derive(Debug)]
enum Stop {
    /// It is stored and waits on the requests `open`, by sequence: one
    /// call's, or those of a batch's asking calls not answered yet (K4 of
    /// the review of #285).
    Suspended { open: Vec<Open> },
    /// It may not go on: a resume that diverged, a recorded result that
    /// does not open, a call whose outcome is unknown, or a run that could
    /// not be stored.
    Failed(ModelError),
}

/// The stored runs a sweep reads at a time: it goes through every one, a
/// page at a time (N3 of the re-check of #291).
const SWEEP_PAGE: u32 = 256;

/// Most kept refusals past their end one sweep removes, earliest end first
/// (S1 of the tester's read of #368): the next sweep removes the rest.
const KEPT_REFUSAL_SWEEP: u32 = 1_000;

/// `CALLGATE_TEST_STORE=panic:sweep` (test-hooks builds only; N3 of the
/// re-check of #291): the first pass of `serve`'s sweep after its start
/// panics, before it reads anything, so a test sees the panic logged
/// without its message and the next pass run.
#[cfg(feature = "test-hooks")]
fn panic_once_if_asked() {
    static PANICKED: AtomicBool = AtomicBool::new(false);
    if std::env::var("CALLGATE_TEST_STORE").as_deref() == Ok("panic:sweep")
        && !PANICKED.swap(true, std::sync::atomic::Ordering::Relaxed)
    {
        panic!("the sweep's test hook panics: sweep-panic-message-3f9c");
    }
}

#[cfg(not(feature = "test-hooks"))]
fn panic_once_if_asked() {}

/// `CALLGATE_TEST_STORE=panic:sweep-loop` (test-hooks builds only, #385):
/// the sweep's loop itself panics as it starts, not one pass, so it ends
/// and its end ends `serve`. With `CALLGATE_TEST_PANIC_AFTER=<file>`, it
/// waits for that file first.
#[cfg(feature = "test-hooks")]
async fn panic_loop_if_asked() {
    if std::env::var("CALLGATE_TEST_STORE").as_deref() == Ok("panic:sweep-loop") {
        crate::redaction::test_panic_after().await;
        panic!("the sweep loop's test hook panics");
    }
}

#[cfg(not(feature = "test-hooks"))]
async fn panic_loop_if_asked() {}

/// `CALLGATE_TEST_STORE=hold:<stage>[,<stage>…]:<dir>` (test-hooks builds
/// only; the re-check of #291 at `fc0021d5`, and the review of its race
/// fixes): each named stage holds when it is reached, so a test can place
/// a race. A stage creates `<dir>/<stage>-held`, then waits until
/// `<dir>/<stage>-release` exists, at most two minutes; `end_refused` uses
/// `<dir>/held` and `<dir>/release`. The stages:
///
/// - `end_refused`: [`end_refused`], the sweep's, a resume's or a retry's,
///   after its claim and before anything of the run's end is journaled. So
///   a test can stop `serve`, or resume the run, while its end is under way.
///   Its files are `held` and `release`.
/// - `end_begin`: [`end_refused`] as it begins, before it marks its end
///   under way here and claims the run. So a test can let another claimer
///   read the run before this end takes it (#219).
/// - `plan_recorded`: [`count_plan_answer`], a plan's answer for APP-008,
///   once it found the request's `approval` record in the run's chain and
///   before it sets the request's `counted` mark and counts: a claimer of
///   a stored plan wait ([`Scripts::continue_plan`], [`end_refused`]) or
///   the live run. So a test can stop it between the record and the mark
///   (F1 of the review of #444; the delta read at `4d07f52c`).
/// - `ending_peeked`: [`after_ending_here`], once it has read the run again
///   after its wait and before it decides whether to wait once more, for
///   a claim newer than the one it waited for. So a test can let that end
///   finish between the two (F3 of the review of #444).
/// - `claim`: a `requestState` retry's [`Scripts::claim`], before it reads
///   the stored run.
/// - `claim_reread`: a `requestState` retry's [`Scripts::claim`] that found
///   the run claimed with no answer, before it waits for an end under way
///   here and reads the run again.
/// - `claim_take`: a `requestState` retry's [`Scripts::claim`], after its
///   last read of the run and directly before it claims the run (`take`).
/// - `claim_end`: a `requestState` retry's [`Scripts::claim`] that read the
///   run unclaimed with every request refused, directly before it ends the
///   run (`end_refused`), so a test can let the sweep take the run first
///   (item 1 of the review of #291's merge of #417).
/// - `answer_claimed`: a `resume_run` that found its run claimed, before it
///   waits for an end under way here.
/// - `stopped_stored`: a run that stored itself while it asked, once its
///   worker has stopped and before it reads its row to see whether it was
///   ended meanwhile (the guard of item 4 of the review of #291's merge of
///   #417), so a test can end the row from another process there.
/// - `wait_over`: a wait for an approval request (a call's, a batch's or a
///   plan's) that found its short wait over with the request still
///   pending, before it gives up the wait: an answer taken now still
///   reaches it (#431).
/// - `past_wait`: the same wait once it has given up, past its short wait,
///   before the call stores its run or answers (#431).
/// - `sent_out`: a request's call, batch or plan, once its request has
///   gone out (a 2026-07-28 client's `input_required` handed) and before
///   its wait first reads it (S3 of the review of #431's fix).
/// - `answer_judging`: a `requestState` retry's take, its answer read and
///   before the engine decides the request with it: a retry that found
///   the request unexpired may then find it expired (F4 of the review of
///   #444).
/// - `answer_stored`: a `requestState` retry's take, once its answer is
///   stored and before a wait of this process registered for the request
///   is marked as answered here (#851), so a test can have that wait read
///   the request in between.
/// - `answer_taken`: a `requestState` retry's take, once its answer is
///   stored and a wait of this process registered for the request is
///   marked as answered here, before the retry goes on (item 6 of the
///   tester's list for #431).
/// - `wait_closed`: a wait for an approval request (a call's, a batch's or
///   a plan's), once it has read its request and given up its
///   registration, before it acts on what it read (#851), so a test knows
///   the wait read its request before a retry's mark.
/// - `run_teardown`: a run that stored its row here, once its worker has
///   come back and it has concluded, before its records are flushed and
///   its row is marked as run by no process (#405). A one-call run (#390)
///   holds it at the same point of its own teardown.
/// - `conclude`: a run's conclude ([`Scripts::conclude`]), before any of
///   its writes: its end or its suspension journaled, its conversation's
///   taint, its release (#383, criterion 7).
/// - `script_start`: a script's call ([`Scripts::run`]), before it starts
///   its run (#383, condition 1 of the acceptance of criterion 7).
/// - `stop_began`: `serve`'s stop (`Service::stop`), once no run task can
///   start any more and before anything of it stops (#383, criterion 7).
/// - `plan_grants_made`: a stored plan taken up (`continue_plan`), once it
///   has claimed the plan and made the grants its approval carries, before
///   the script runs, so a test can stop the claimer there (F1 of the
///   review of #289 at `ad454994`).
/// - `ending_chain_read`: a claimer that ends a stored run it does not run
///   ([`end_refused`], [`end_claimed_missing`]), once its chain is read and
///   before it writes anything of the run or its requests, so a test can
///   let another claimer settle them there (#435, part 3).
/// - `expiry_read`: [`end_refused`], a request read pending past its
///   expiry, before it expires it, so a test can decide the request in
///   between (item 4 of the delta read of #444 at `4d07f52c`).
/// - `plan_read`: a script's plan read, on its thread, in its slot, before
///   it parses ([`PlanReads`]; #567), so a test can hold every slot.
/// - `lookup_looked`: a lookup of a server's tool that found no listing it
///   may use, after its look and before it waits for the server's listing
///   (CON-001, #485), so a test can have the load keep one meanwhile.
/// - `catalog_looked`: the same for a request's catalog, after its look at
///   every server and before it waits for those it found no listing of;
///   the load's own pass is not held.
/// - `load_kept`: the load, once it has kept a server's listing, before it
///   goes on (CON-001, #485), so a test can make a request meanwhile.
/// - `load_guard.<server>`: the load's task for `<server>`, before it takes
///   that server's guard ([`hold_load_before_guard`]; #848), so a test can
///   have a request list the server first.
/// - `load_ended`: the load, once it has ended, before it returns (#848),
///   so a test counts a server's listings when the load can send no more.
#[cfg(feature = "test-hooks")]
pub(crate) async fn hold_if_asked(stage: &str) {
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return;
    };
    let Some((stages, dir)) = callgate_journal::hold::named_hold(&named) else {
        return;
    };
    if !stages.split(',').any(|named| named == stage) {
        return;
    }
    let dir = std::path::Path::new(dir);
    let (held, release) = if stage == "end_refused" {
        (dir.join("held"), dir.join("release"))
    } else {
        (
            dir.join(format!("{stage}-held")),
            dir.join(format!("{stage}-release")),
        )
    };
    if std::fs::write(held, b"").is_err() {
        return;
    }
    for _ in 0..6_000 {
        if release.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[cfg(not(feature = "test-hooks"))]
pub(crate) async fn hold_if_asked(_stage: &str) {}

/// The stage `load_guard.<server>` of [`hold_if_asked`]: the load's task for
/// `server`, before it takes that server's guard (#848).
#[cfg(feature = "test-hooks")]
pub(crate) async fn hold_load_before_guard(server: &str) {
    hold_if_asked(&format!("load_guard.{server}")).await;
}

/// [`hold_load_before_guard`] in a build without test hooks: it never holds.
#[cfg(not(feature = "test-hooks"))]
pub(crate) async fn hold_load_before_guard(_server: &str) {}

/// The test stage `sweep_held` (test-hooks builds only; the delta read of
/// #444 at `4d07f52c`): with `CALLGATE_TEST_STORE=hold:<stages>:<dir>`
/// naming it, every sweep, the one at `serve`'s start included, ends
/// nothing and removes nothing while `<dir>/sweep_held-release` does not
/// exist: it writes `<dir>/sweep_held-held` and returns. So a test's run
/// is ended by the claimer the test names, never by a sweep. It never
/// waits, since the sweep at the start runs before `serve` answers
/// anything.
#[cfg(feature = "test-hooks")]
fn sweep_held() -> bool {
    let Ok(named) = std::env::var("CALLGATE_TEST_STORE") else {
        return false;
    };
    let Some((stages, dir)) = callgate_journal::hold::named_hold(&named) else {
        return false;
    };
    if !stages.split(',').any(|stage| stage == "sweep_held") {
        return false;
    }
    let dir = std::path::Path::new(dir);
    if dir.join("sweep_held-release").exists() {
        return false;
    }
    let _ = std::fs::write(dir.join("sweep_held-held"), b"");
    true
}

/// [`sweep_held`] in a build without test hooks: never.
#[cfg(not(feature = "test-hooks"))]
fn sweep_held() -> bool {
    false
}

/// How often `serve` sweeps for stored runs whose request expired, or was
/// denied by another process: well within the minute R6 of the re-check
/// of #291 allows after an expiry.
const REFUSED_SWEEP: std::time::Duration = std::time::Duration::from_secs(10);

/// `serve`'s sweep for refused stored runs ([`Scripts::sweep_refused`]).
#[derive(Debug)]
pub(crate) struct Sweeper {
    stop: Arc<tokio::sync::Notify>,
    /// Set to stop a pass between two runs.
    stopping: Arc<AtomicBool>,
    /// The loop's end, watched (#385): a member of `serve`'s set.
    ended: crate::lifetime::Ended,
}

impl Sweeper {
    /// Stops the sweep between two runs it ends, never in the middle of
    /// one, and waits for it: for the run it is ending, if any, whose
    /// store and journal writes are bounded by the store's own timeouts.
    pub(crate) async fn stop(self) {
        let early = self.ended.has_ended();
        self.stopping
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.stop.notify_one();
        if self.ended.wait().await || early {
            tracing::warn!("the sweep of the stored runs had stopped before `serve` did");
        }
    }

    /// The loop's end: `true` when it panicked (#385).
    pub(crate) fn ended(&self) -> crate::lifetime::Ended {
        self.ended.clone()
    }
}

/// How a request refused its call: final for the call, whatever the policy
/// says now (A3 of the review of #280).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A person denied it.
    Denied,
    /// It expired with nobody answering.
    Expired,
    /// A person approved it, but the run was not resumed before the
    /// approval expired: an approval is used only when the run resumes, so
    /// it can no longer be (F3 of the re-check of #285).
    Unused,
}

impl Refusal {
    /// The code the run ends with.
    fn code(self) -> ErrorCode {
        match self {
            Refusal::Denied => ErrorCode::ApprovalDenied,
            Refusal::Expired | Refusal::Unused => ErrorCode::ApprovalExpired,
        }
    }
}

/// `request`'s refusal by `now_ms`, if it refused: denied, expired, pending
/// past its expiry, or approved past its expiry, unused (F3 of the
/// re-check of #285: an approval whose token expired is no approval).
fn refusal_of(request: &Found, now_ms: u64) -> Option<Refusal> {
    let past = now_ms >= request.expires_at_ms();
    match request.state() {
        ApprovalState::Denied => Some(Refusal::Denied),
        ApprovalState::Expired => Some(Refusal::Expired),
        ApprovalState::Pending if past => Some(Refusal::Expired),
        ApprovalState::Approved if past => Some(Refusal::Unused),
        // Closed is no refusal: [`standing`] and [`missing_request`] end the
        // run before this is asked.
        ApprovalState::Pending | ApprovalState::Approved | ApprovalState::Closed => None,
    }
}

/// Where stored run `row`'s requests stand at `now_ms`.
enum Standing {
    /// Some are still open: the run waits on them, by sequence.
    Open(Vec<Open>),
    /// Every one refused its call: the run ends, unreplayed, with request
    /// `.0`'s refusal, the first denial, else the first expiry (A3 and A8
    /// of the review of #280; K4 of the review of #285).
    Refused(String, Refusal),
    /// None is open and one at least approved its call: it is replayed,
    /// each call decided with its own request's answer.
    Answered,
    /// Request `.0` has no row in the approvals store, which means the
    /// store was changed (an outside edit, or a store partly restored), as
    /// a request row of `suspended_requests` removed or changed does: the
    /// run ends with `journal_error`, cause `request_missing`, nothing
    /// replayed and nothing sent, whatever its other requests say (#462).
    /// Or, with no such request, request `.0` is closed: an earlier
    /// claimer began that end ([`missing_request`]).
    /// A resume, a join or a `requestState` retry claims it, and its
    /// claimer ends it ([`end_claimed_missing`]); the sweep claims it to
    /// end it ([`end_missing`]).
    Missing(Waits),
}

/// What a `requestState` retry of request `approval_id` may act on in
/// stored run `row`: the requests the run waits on, from its sealed state
/// ([`sealed_waits`]; F4 of the re-check of #285), when the run is the
/// caller's and waits on `approval_id`. `None` when it is not or does not,
/// and the retry acts on nothing. A state that does not open is `Some(None)`
/// when `approval_id` is the row's own request: that retry claims the run,
/// and its replay ends it with `journal_error`. Worked out from every read
/// of the row (N1 of the re-check of #291 at `da99bf61`), never carried
/// over from an earlier one.
fn retried(
    suspensions: &Suspensions,
    row: &SuspendedRow,
    approval_id: &str,
) -> Option<Option<Vec<Waits>>> {
    if row.user != LOCAL_USER {
        return None;
    }
    let waits = sealed_waits(suspensions, row);
    let names = match &waits {
        Some(waits) => waits.iter().any(|w| w.approval_id == approval_id),
        None => row.approval_id == approval_id,
    };
    names.then_some(waits)
}

/// The most runs `resume_run` with no run id lists (#341, criterion 6).
const MAX_LISTED: u32 = 16;

/// Of the runs `joinable`, the one that started first, by its
/// `run_started` entry and then its run id: the order `runs list` shows
/// (ruling 3 on #341). `None` when there is none.
async fn earliest(calls: &Calls, mut joinable: Vec<String>) -> Option<String> {
    if joinable.len() < 2 {
        return joinable.pop();
    }
    let mut started = Vec::with_capacity(joinable.len());
    for run_id in joinable {
        let at_ms = calls
            .journal()
            .entries(&run_id)
            .await
            .ok()
            .and_then(|entries| {
                entries
                    .iter()
                    .find(|entry| entry.kind == callgate_journal::EntryKind::RunStarted)
                    .and_then(|entry| entry.data["at_ms"].as_u64())
            })
            .unwrap_or(u64::MAX);
        started.push((at_ms, run_id));
    }
    started.sort();
    started.into_iter().next().map(|(_, run_id)| run_id)
}

/// The run of `from`'s conversation `conversation` that waits under key
/// `key` (a script's MAC, #341, or a call's, #390) and whose sealed state
/// `matches`: what a resubmission joins. `Ok(None)` when none waits; an
/// answer, and no run, when the store cannot be read or a run found can
/// never be joined.
///
/// A run is found by its row's key, then held to its sealed state: its own
/// conversation and key must be these, and its snapshot must match, so a
/// row whose key a writer to the store changed is not joined. When several
/// wait (two that started before either was stored), the earliest is
/// joined: by its `run_started` entry, then by run id, the order `runs
/// list` shows.
pub(crate) async fn waiting_run(
    calls: &Calls,
    suspensions: &Suspensions,
    conversation: &str,
    key: &str,
    matches: &(dyn Fn(&Snapshot) -> bool + Sync),
    one_call: bool,
) -> Result<Option<String>, CallToolResult> {
    // A store that cannot be read answers `journal_error`, and nothing
    // runs (F2 of the review of #368): a run of this script may wait
    // already, and a second would send its calls again.
    let unavailable = |error: &(dyn std::fmt::Display + Sync)| {
        tracing::warn!(error = %error, "the waiting runs of a conversation cannot be read; nothing runs");
        error_result(&join_unavailable(one_call))
    };
    let found = suspensions
        .waiting_scripts(LOCAL_USER, conversation, key)
        .await
        .map_err(|error| unavailable(&error))?;
    let mut joinable = Vec::with_capacity(found.len());
    let mut waits_of = std::collections::HashMap::new();
    // The lookup stops at its limit: past it the run that matches may
    // be one it did not return (N5 of the re-check of #368).
    let full = found.len() >= usize::try_from(MAX_JOIN_CANDIDATES).unwrap_or(usize::MAX);
    for run_id in found {
        let row = match suspensions.peek(&run_id).await {
            Ok(Some(row)) => row,
            Ok(None) => continue,
            // A row read that does not decode can never be joined (N2 of
            // the re-check of #368): the run ends, named, and the next
            // resubmission starts a run.
            Err(error) if error.is_undecodable() => {
                return Err(unjoinable(calls, suspensions, &run_id, &error, one_call).await);
            }
            Err(error) => return Err(unavailable(&error)),
        };
        if row.user != LOCAL_USER || row.answer.is_some() {
            continue;
        }
        match suspensions.open(&row) {
            Ok(stored)
                if stored.snapshot.conversation.as_deref() == Some(conversation)
                    && stored.snapshot.script_mac.as_deref() == Some(key)
                    && matches(&stored.snapshot) =>
            {
                waits_of.insert(run_id.clone(), stored.waits());
                joinable.push(run_id);
            }
            Ok(_) => {
                tracing::warn!(
                    run_id,
                    "a stored run's script key is not its sealed one; it is not joined"
                );
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run does not open; it is not joined");
            }
        }
    }
    if joinable.is_empty() && full {
        return Err(unavailable(
            &"the lookup returned its limit and none of its runs matches",
        ));
    }
    let Some(run_id) = earliest(calls, joinable).await else {
        return Ok(None);
    };
    // Its requests are stored with it, in one transaction (N1 of the
    // re-check of #368): one that cannot be read is "try again later". One
    // missing means the store was changed (#462): the run is joined all
    // the same, and the join answers as every other path does, so there is
    // one way to end such a run (items 2 and 6 of the review of #466). A
    // run some process may still run, or that a claim's lease holds,
    // answers `run_resuming`, and is not ended; else the join's claimer
    // ends it ([`end_claimed_missing`]), once, with `journal_error`.
    if let Some(approver) = calls.approver() {
        for wait in waits_of.get(&run_id).into_iter().flatten() {
            if let Err(error) = approver.engine().find(&wait.approval_id).await {
                return Err(unavailable(&error));
            }
        }
    }
    Ok(Some(run_id))
}

/// Records that run `run_id` answered a resubmission from `conversation`
/// with `answer`, once it answered as the run, with the run's own answer: a
/// result, a refusal or `approval_pending` (F7 of the review of #368 and
/// its re-check); never an answer about the resume itself.
pub(crate) async fn joined(
    suspensions: &Suspensions,
    run_id: &str,
    conversation: &str,
    answer: &CallToolResult,
) {
    if !matches!(
        crate::calls::answer_code(answer),
        Some(
            "journal_error"
                | "run_resuming"
                | "internal_error"
                | "unknown_run"
                | "executor_unavailable"
                | "taint_unavailable"
        )
    ) {
        suspensions.joined(run_id, conversation).await;
    }
}

/// The refusal a sweep kept under key `key` in `conversation`, when one is
/// kept and not past its end (point 3 of the re-check of #368): its row is
/// held to its sealed state as a waiting run's is (`matches`), then taken by
/// compare-and-set with its key, so one caller gets it once and the next
/// resubmission starts a run. `None` when there is none, or another caller
/// took it first.
pub(crate) async fn kept_refusal(
    calls: &Calls,
    suspensions: &Suspensions,
    conversation: &str,
    key: &str,
    matches: &(dyn Fn(&Snapshot) -> bool + Sync),
    from: &CallContext,
) -> Option<CallToolResult> {
    let found = suspensions
        .refused_scripts(LOCAL_USER, conversation, key)
        .await
        .ok()?;
    let now = suspensions.now_ms();
    for run_id in found {
        let Ok(Some(row)) = suspensions.peek(&run_id).await else {
            continue;
        };
        let (Some(answer), Ok(stored)) = (row.answer.clone(), suspensions.open(&row)) else {
            continue;
        };
        let matched = row.user == LOCAL_USER
            && stored.snapshot.conversation.as_deref() == Some(conversation)
            && stored.snapshot.script_mac.as_deref() == Some(key)
            && matches(&stored.snapshot);
        let Some(kept) = suspensions.answer_of(&row) else {
            continue;
        };
        // Past its sealed end, the refusal goes now, not at the next
        // start's sweep (the re-check of #368 at `4cf7ae16`).
        if kept.given_once_until().is_some_and(|until| until <= now) {
            suspensions.remove_kept(&run_id, &answer).await;
            continue;
        }
        if !matched || kept.given_once_until().is_none() {
            continue;
        }
        if !matches!(suspensions.take_kept(&run_id, &answer).await, Ok(true)) {
            continue;
        }
        suspensions.joined(&run_id, conversation).await;
        tracing::info!(
            run_id,
            "a resubmission in its conversation got its ended run's refusal"
        );
        return Some(calls.deliver_kept(&run_id, from, &kept).await);
    }
    None
}

/// Ends every stored run whose request refused its call, unreplayed, with
/// that refusal: a script's or a one-call run's (#390), in every mode that
/// keeps stored runs (`Scripts::end_refused_runs` says how). The sweep at
/// `serve`'s start.
pub(crate) async fn end_refused_runs(calls: &Calls, suspensions: &Suspensions) {
    // Left-over lock files first (#589, criterion 6), so a file this start
    // removes is one no row needs.
    suspensions.sweep_held().await;
    end_refused_until(calls, suspensions, &AtomicBool::new(false)).await;
}

/// [`end_refused_runs`], stopping between two
/// runs once `stopping` is set. It goes through every stored run, a
/// page of [`SWEEP_PAGE`] at a time, so runs that never clear (a row
/// that does not open, requests that cannot be read) never keep a
/// later refused run from being reached (N3 of the re-check of #291).
/// Each run it ends keeps its refusal on its row. Then, unless
/// `stopping` is set, it removes the kept refusals past their end, at
/// most [`KEPT_REFUSAL_SWEEP`] of them (point 3 of the re-check of
/// #368).
async fn end_refused_until(calls: &Calls, suspensions: &Suspensions, stopping: &AtomicBool) {
    if sweep_held() {
        return;
    }
    sweep_pass(calls, suspensions, stopping).await;
    {
        // The refusals kept for a resubmission that never came, past
        // their end (point 3 of the re-check of #368), read by their end
        // so that no number of other kept answers hides them (S1 of the
        // tester's read). A run's own kept answer stays. Independent of
        // the pass above (the re-check of #368 at `4cf7ae16`): a store
        // that cannot list the runs not claimed still has them removed.
        if !stopping.load(std::sync::atomic::Ordering::Relaxed) {
            suspensions.sweep_kept_refusals(KEPT_REFUSAL_SWEEP).await;
        }
        // The rows past those a process remembers that do not open: one
        // line per pass, not one per row (F4 of the re-check of #291 at
        // `fc0021d5`).
        let runs = suspensions.unremembered();
        if runs > 0 {
            tracing::warn!(
                runs,
                "stored runs do not open; their requests are not read (past the rows this \
                 process remembers, they are counted here, not warned of one by one)"
            );
        }
    }
}

/// One pass of [`end_refused_until`].
async fn sweep_pass(calls: &Calls, suspensions: &Suspensions, stopping: &AtomicBool) {
    let Some(approver) = calls.approver() else {
        return;
    };
    let mut after = String::new();
    loop {
        let rows = match suspensions.unclaimed(&after, SWEEP_PAGE).await {
            Ok(rows) => rows,
            Err(error) => {
                tracing::warn!(error = %error, "the stored runs cannot be read");
                return;
            }
        };
        let full = rows.len() >= usize::try_from(SWEEP_PAGE).unwrap_or(usize::MAX);
        let Some(last) = rows.last() else {
            return;
        };
        after.clone_from(&last.run_id);
        let now = suspensions.now_ms();
        for row in rows {
            if stopping.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if suspensions.may_run(&row, now) {
                continue;
            }
            // A row that does not open is left to its resume, which
            // ends it with `journal_error` (F4 of the re-check of #285).
            let Some(waits) = sealed_waits(suspensions, &row) else {
                continue;
            };
            match standing(approver, &waits, now).await {
                Ok(Standing::Refused(approval_id, refusal)) => {
                    end_refused(
                        calls,
                        suspensions,
                        &row,
                        &waits,
                        &approval_id,
                        refusal,
                        false,
                    )
                    .await;
                }
                // A request with no approval row (#462): the run ends, its
                // end kept for the first caller.
                Ok(Standing::Missing(missing)) => {
                    end_missing(calls, suspensions, &row, &waits, &missing).await;
                }
                Ok(Standing::Open(_) | Standing::Answered) | Err(_) => {}
            }
        }
        if !full {
            return;
        }
    }
}

/// Ends each stored run refused while `serve` runs, without a resume
/// (R6 of the re-check of #291): at once when this process stores a
/// denial ([`Approvals::refused`](crate::approvals::Approvals::refused)),
/// and every [`REFUSED_SWEEP`] for a request that expired or that
/// another process denied (`callgate approvals`, which journals no
/// run's records). Each run ends once ([`end_refused`]). `None` with no
/// approver. A script's run or a one-call run (#390), in every mode that
/// keeps stored runs.
pub(crate) fn sweep_refused(calls: Arc<Calls>, suspensions: Arc<Suspensions>) -> Option<Sweeper> {
    let woken = calls.approver()?.engine().refused().clone();
    let stop = Arc::new(tokio::sync::Notify::new());
    let stopping = Arc::new(AtomicBool::new(false));
    let (stopped, halting) = (stop.clone(), stopping.clone());
    let task = tokio::spawn(async move {
        let mut every = tokio::time::interval(REFUSED_SWEEP);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick is now: `serve` swept as it started.
        every.tick().await;
        panic_loop_if_asked().await;
        loop {
            tokio::select! {
                biased;
                () = stopped.notified() => return,
                () = woken.notified() => {}
                _ = every.tick() => {}
            }
            // Each pass is a task of its own: one that panics ends only
            // itself, and is logged; the next runs at its time (N3 of
            // the re-check of #291). Its message is not logged, since
            // it is not known to hold no secret.
            let pass = {
                let (suspensions, calls, halting) =
                    (suspensions.clone(), calls.clone(), halting.clone());
                tokio::spawn(async move {
                    panic_once_if_asked();
                    end_refused_until(&calls, &suspensions, &halting).await;
                })
            };
            if let Err(error) = pass.await
                && error.is_panic()
            {
                tracing::error!(
                    "a sweep of the stored runs panicked; the next one runs at its time"
                );
            }
        }
    });
    // Its end is watched, never awaited on the handle: `stop` waits on it,
    // and so does `serve`'s set (#385, row 5a).
    let (_, ended) = crate::lifetime::Ended::watch(task);
    Some(Sweeper {
        stop,
        stopping,
        ended,
    })
}

/// What a stored run's row holds, as far as its claim must know (A and H
/// of the review of #396).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowKind {
    /// A one-call run's (#390): resumed with no worker.
    Call,
    /// A script's run, a plan's wait included.
    Script,
    /// A state that does not open: whoever claims it ends it with
    /// `journal_error`.
    Unreadable,
}

/// The row of run `run_id` that a `requestState` retry answering request
/// `approval_id` claims, read and checked, and what it holds: `None` when
/// the run is not the caller's, waits for another request, or keeps a
/// finished run's answer (the retry is told how the request was decided);
/// an error, and no claim, when another request of its batch is open
/// (K4), when every request refused its call (it ends here, unreplayed:
/// A3 and A8), when the store cannot be read, while another claim's lease
/// holds (`run_resuming`, as `resume_run` answers: E1 of the re-review of
/// #280), or while some process may still run it (F2 of the re-check of
/// #291 at `fc0021d5`). A row that keeps a refusal a sweep kept answers
/// that refusal, given once ([`answer_kept`]; item 1 of the review of
/// #291's merge of #417). A run found claimed with no answer answers as
/// `resume_run` does (F3 of the review of the race fixes on #291): once
/// any end of it under way in this process is done, or one another process
/// makes on its refusal ([`after_ending`]), the run's end when its row is
/// gone or keeps a refusal, and `run_resuming` while another claimer still
/// holds it. Its waits for another process are within `time`.
pub(crate) async fn retried_row(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    approval_id: &str,
    time: &mut RetryWait,
) -> Option<Result<(SuspendedRow, RowKind), CallToolResult>> {
    if !is_run_id(run_id) {
        return None;
    }
    hold_if_asked("claim").await;
    let row = match suspensions.peek(run_id).await {
        Ok(row) => row?,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            return Some(Err(error_result(&store_unavailable(run_id))));
        }
    };
    let row = match given_back(calls, suspensions, row, time).await {
        Ok(row) => row?,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            return Some(Err(error_result(&store_unavailable(run_id))));
        }
    };
    let mut waits = retried(suspensions, &row, approval_id)?;
    // Claimed with no answer: this process's sweep may be ending it on the
    // refusal this retry carries, and the retry waits for that end (F3 of
    // the review of the race fixes on #291). Read again, the run may wait
    // on another request: a replay here reached its next ask. So the user,
    // the requests and whether this retry names one are worked out again
    // from that row (N1 of the re-check at `da99bf61`).
    let row = if row.taken && row.answer.is_none() {
        hold_if_asked("claim_reread").await;
        let row = match after_ending(calls, suspensions, row, time).await {
            Ok(row) => row,
            Err(answer) => return answer.map(Err),
        };
        waits = retried(suspensions, &row, approval_id)?;
        row
    } else {
        row
    };
    // A row with an answer is an ended run, claimed or not: never claimed
    // here (F1 of the re-check of #291 at `fc0021d5`). A refusal a sweep
    // kept on it is this retry's answer, given once, whether the first read
    // found it or the end the retry waited for kept it; a finished run's
    // answer is not (item 1 of the review of #291's merge of #417).
    if row.answer.is_some() {
        return retry_kept(calls, suspensions, &row, approval_id)
            .await
            .map(Err);
    }
    let now = suspensions.now_ms();
    // A row taken by a claimer whose lease passed is read as a free one is:
    // a request it waits on that was refused, or expired, ends the run as
    // it would have, with its record and its count (F4 of the review of
    // #444), rather than reaching a continuation that cannot use it.
    if !suspensions.claim_holds(&row, now)
        && let Some(approver) = calls.approver()
        && let Some(waits) = &waits
    {
        match standing(approver, waits, now).await {
            // Another request of its batch is still open: the run waits
            // (K4 of the review of #285).
            Ok(Standing::Open(open)) => return Some(Err(waiting_all(run_id, &open))),
            // A run some process may still run is neither ended nor claimed
            // here (F2 of the re-check of #291 at `fc0021d5`).
            Ok(Standing::Refused(..) | Standing::Answered | Standing::Missing(_))
                if suspensions.may_run(&row, now) =>
            {
                return Some(Err(still_running(suspensions, &row, now)));
            }
            // Every request refused its call: the run ends, unreplayed (A3
            // and A8). Another claimer may take it first, such as the sweep
            // this retry's refusal woke (F3).
            Ok(Standing::Refused(refused_id, refusal)) => {
                hold_if_asked("claim_end").await;
                if let Some(answer) =
                    end_refused(calls, suspensions, &row, waits, &refused_id, refusal, true).await
                {
                    return Some(Err(answer));
                }
                return retry_lost_claim(calls, suspensions, run_id, approval_id, time)
                    .await
                    .map(Err);
            }
            // A request with no approval row: its claimer ends the run
            // (#462).
            Ok(Standing::Answered | Standing::Missing(_)) => {}
            // A request that cannot be read is no go-ahead (F7 of the
            // re-check of #285). A free row is answered so here. A row a
            // claimer took before, its lease past, is claimed as it was
            // before F4, and its claimer, which cannot read the request
            // either, gives the run back unended (`unread_request`, item 4
            // of the review of #466).
            Err(error) if !row.taken => {
                tracing::warn!(run_id, error = %error, "an approval request cannot be read");
                return Some(Err(error_result(&store_unavailable(run_id))));
            }
            Err(_) => {}
        }
    }
    // Claimed: under a lease that holds, it is being resumed: retry later.
    // Past the lease, or with its claimer proved gone (#589), it is claimed
    // again (A2 of the review of #280).
    if suspensions.claim_holds(&row, now) {
        return Some(Err(still_resuming(suspensions, &row, now)));
    }
    // Nor while some process may still run it, whatever its requests say
    // (F2).
    if suspensions.may_run(&row, now) {
        return Some(Err(still_running(suspensions, &row, now)));
    }
    // A one-call run's is claimed with no worker (#390). One that does not
    // open is claimed by the retry that names its own request, and its
    // claimer ends it with `journal_error`.
    let kind = match suspensions.open(&row) {
        Ok(stored) if stored.snapshot.call.is_some() => RowKind::Call,
        Ok(_) => RowKind::Script,
        Err(_) => RowKind::Unreadable,
    };
    Some(Ok((row, kind)))
}

/// The time one retry waits for other processes: `suspending_wait` from its
/// first such wait on, for all of them together (the ruling 8146382134).
/// Whoever claims the run for the retry makes one, for its read of the row
/// ([`retried_row`]) and its claim ([`take_retried`]; 8148292553).
#[derive(Default)]
pub(crate) struct RetryWait(Option<Instant>);

impl RetryWait {
    /// When it ends; its first asker starts it.
    fn until(&mut self, approver: &Approver) -> Instant {
        *self
            .0
            .get_or_insert_with(|| Instant::now() + approver.suspending_wait())
    }
}

/// How often [`read_while`] reads the row again.
const GIVEN_BACK_EVERY: Duration = Duration::from_millis(100);

/// Row `row` once the call whose plan waits on it has given it back (#630).
///
/// A retry carries its plan's answer to a `serve` that does not hold the
/// wait. The call that waits reads that answer in the store and leaves the
/// run to the retry, so the retry waits for it, for `suspending_wait` at
/// most and not past the stop of this `serve`. The row is read again: `None`
/// when the run ended meanwhile, and still held when the wait passed, which
/// its caller answers with `run_resuming`. Any other row is returned as it
/// is: a run with a worker is never waited for. That holds for every read:
/// the call that waited may claim its run and store it again, waiting on a
/// call. The row is still the plan's while it waits on the request it had
/// when the wait began, since a plan's row has only that one.
async fn given_back(
    calls: &Calls,
    suspensions: &Suspensions,
    row: SuspendedRow,
    time: &mut RetryWait,
) -> Result<Option<SuspendedRow>, callgate_journal::StoreError> {
    let held = |row: &SuspendedRow| {
        !row.taken && row.answer.is_none() && suspensions.may_run(row, suspensions.now_ms())
    };
    if !held(&row) || !suspensions.open(&row).is_ok_and(|stored| stored.plan) {
        return Ok(Some(row));
    }
    let Some(approver) = calls.approver() else {
        return Ok(Some(row));
    };
    let plan = row.approval_id.clone();
    let its_row = |row: &SuspendedRow| row.approval_id == plan && held(row);
    read_while(suspensions, time.until(approver), row, its_row).await
}

/// Row `row`, read again while `waits` says so of it: not past `until` nor
/// the stop of this `serve`. `None` once it is gone.
async fn read_while(
    suspensions: &Suspensions,
    until: Instant,
    mut row: SuspendedRow,
    waits: impl Fn(&SuspendedRow) -> bool,
) -> Result<Option<SuspendedRow>, callgate_journal::StoreError> {
    let wait = suspensions.live_wait(until);
    while waits(&row) && !wait.stopped() && Instant::now() < until {
        tokio::select! {
            () = tokio::time::sleep(GIVEN_BACK_EVERY) => {}
            () = wait.stop() => {}
        }
        match suspensions.peek(&row.run_id).await? {
            Some(read) => row = read,
            None => return Ok(None),
        }
    }
    Ok(Some(row))
}

/// Claims `row`, read by [`retried_row`], for a `requestState` retry
/// answering request `approval_id`: the row as claimed, with whether it was
/// taken when the claim took it ([`Suspensions::take_seen`]); or, when another
/// claimer took it between the read and the claim, what a `resume_run`
/// gets then ([`retry_lost_claim`]; F3 of the review of the race fixes on
/// #291), `None` when that is nothing (the retry is told how its request
/// was decided). That claimer may be ending the run on its refusal: a batch
/// of a denial and an approval that [`retried_row`] read as answered stands
/// refused once the approval expired. The retry waits for that end within
/// what is left of `time`.
pub(crate) async fn take_retried(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    approval_id: &str,
    time: &mut RetryWait,
) -> Option<Result<Taken, CallToolResult>> {
    let run_id = row.run_id.as_str();
    hold_if_asked("claim_take").await;
    match suspensions.take_seen(run_id, &row.approval_id).await {
        Ok(Some(taken)) => Some(Ok(taken)),
        Ok(None) => retry_lost_claim(calls, suspensions, run_id, approval_id, time)
            .await
            .map(Err),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run could not be claimed");
            Some(Err(error_result(&store_unavailable(run_id))))
        }
    }
}

/// What a resume of a stored run finds before it claims the run.
pub(crate) enum BeforeClaim {
    /// The resume's answer, and no claim: the run's kept answer,
    /// `approval_pending` while a request is open, the refusal it ended
    /// with, `run_resuming`, or an error.
    Answer(CallToolResult),
    /// Every request it waits on is answered: the run, as it was read, is
    /// for the resume to claim.
    Claim {
        row: SuspendedRow,
        /// Whether it is a one-call run (#390), which is resumed with no
        /// worker.
        one_call: bool,
    },
}

/// What a resume of run `run_id` from `from` does before it claims the run
/// (APP-006; rulings 5 to 8 on #218), a script's or a one-call run's
/// (#390): the run's kept answer once it ended; `run_resuming` while
/// another claim's lease holds; `approval_pending` while a request it
/// waits on is open; the refusal, unreplayed, once every one refused its
/// call; else the run, to claim. A one-call run's `approval_pending` names
/// what `shaper`'s surface offers to resume it.
pub(crate) async fn before_claim(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    from: &CallContext,
    shaper: &dyn Shaper,
) -> BeforeClaim {
    let refused = || BeforeClaim::Answer(error_result(&unknown_run()));
    if !is_run_id(run_id) {
        return refused();
    }
    let row = match suspensions.peek(run_id).await {
        Ok(Some(row)) => row,
        // A run that ended on its request's refusal has no row: its
        // journal says so (A8 of the review of #280).
        Ok(None) => {
            return ended_answer(calls, run_id)
                .await
                .map_or_else(refused, BeforeClaim::Answer);
        }
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            return BeforeClaim::Answer(error_result(&store_unavailable(run_id)));
        }
    };
    // Only the caller's own run (forward note 1 of the review of #242):
    // the one principal until team mode. Another's is refused as if
    // there were none.
    if row.user != LOCAL_USER {
        return refused();
    }
    let Some(approver) = calls.approver() else {
        return refused();
    };
    let now = suspensions.now_ms();
    // A run that ended: the answer it keeps, whether or not a resume
    // claimed it, and a refusal a sweep kept given once (ruling 2 on
    // #291's merge of #417). A row with an answer is never claimed,
    // replayed or ended again (F1 of the re-check of #291 at `fc0021d5`;
    // M2 of the re-check of #368 at `4cf7ae16`).
    if row.answer.is_some() {
        return BeforeClaim::Answer(answer_kept(calls, suspensions, &row, from).await);
    }
    // A claimed run with none: `run_resuming` while its claim's lease
    // holds, once any end of it under way here is done (`answer_claimed`).
    // Past the lease, or with its claimer proved gone (#589), the claimer
    // stopped mid-way, and this resume claims it again (A2 of the review
    // of #280).
    if suspensions.claim_holds(&row, now) {
        return BeforeClaim::Answer(answer_claimed(calls, suspensions, row, from).await);
    }
    // From the sealed state (F4 of the re-check of #285); one that does
    // not open goes on to its claim, and ends with `journal_error`.
    let stored = suspensions.open(&row).map_err(|error| {
        tracing::warn!(run_id, error = %error, "a stored run does not open; its requests are not read");
    });
    let waits = stored.as_ref().ok().map(Stored::waits);
    let call = stored.ok().and_then(|stored| stored.snapshot.call);
    let standing = match &waits {
        Some(waits) => standing(approver, waits, now).await,
        None => Ok(Standing::Answered),
    };
    match standing {
        // Until every request it waits on is answered (K4 of the review
        // of #285).
        Ok(Standing::Open(open)) => BeforeClaim::Answer(match &call {
            Some(call) => waiting_call(run_id, &open, call, shaper),
            None => waiting_all(run_id, &open),
        }),
        // A run some process may still run is neither ended nor claimed
        // here (F2 of the re-check of #291 at `fc0021d5`): that run goes
        // on, or suspends and is resumed then.
        Ok(Standing::Refused(..) | Standing::Answered | Standing::Missing(_))
            if suspensions.may_run(&row, now) =>
        {
            BeforeClaim::Answer(still_running(suspensions, &row, now))
        }
        // A person denied its request, or it expired with nobody
        // answering: the run ends with that refusal, unreplayed,
        // whatever the policy says now (A3 and A8 of the review of #280).
        Ok(Standing::Refused(approval_id, refusal)) => {
            let waits = waits.as_deref().unwrap_or_default();
            if let Some(answer) =
                end_refused(calls, suspensions, &row, waits, &approval_id, refusal, true).await
            {
                return BeforeClaim::Answer(answer);
            }
            BeforeClaim::Answer(took_nothing(calls, suspensions, run_id, from).await)
        }
        // A request with no approval row: its claimer ends the run, nothing
        // replayed (#462).
        Ok(Standing::Answered | Standing::Missing(_)) => BeforeClaim::Claim {
            row,
            one_call: call.is_some(),
        },
        Err(error) => {
            tracing::warn!(run_id, error = %error, "an approval request cannot be read");
            BeforeClaim::Answer(error_result(&store_unavailable(run_id)))
        }
    }
}

/// Claims stored run `row`, read by [`before_claim`], for a resume from
/// `from`: on one replica at a time (A2 of the review of #280). A second
/// resume gets the answer, or `run_resuming` while the first runs it. With
/// the row as claimed, whether it was taken when the claim took it
/// ([`Suspensions::take_seen`]).
pub(crate) async fn take(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    from: &CallContext,
) -> Result<Taken, CallToolResult> {
    let run_id = row.run_id.as_str();
    match suspensions.take_seen(run_id, &row.approval_id).await {
        Ok(Some(taken)) => Ok(taken),
        Ok(None) => Err(took_nothing(calls, suspensions, run_id, from).await),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run could not be claimed");
            Err(error_result(&store_unavailable(run_id)))
        }
    }
}

/// The answer to a resume of run `run_id` from `from` whose claim took
/// nothing, from the row read again (#589; the reviewer's finding 2 of
/// 8117857783 and the architect's of 8119255024): the claim of another
/// (`answer_claimed`); a kept answer; `run_resuming` for a row that is
/// there, untaken with no answer, since it changed under this resume and
/// the client's next `resume_run` reads it afresh; for a row that is gone,
/// the run's end, else `unknown_run`; `store_unavailable` when the row
/// cannot be read. `unknown_run` is never the answer for a row that is
/// there.
async fn took_nothing(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    from: &CallContext,
) -> CallToolResult {
    match suspensions.peek(run_id).await {
        Ok(Some(row)) if row.taken => answer_claimed(calls, suspensions, row, from).await,
        Ok(Some(row)) if row.answer.is_some() => answer_kept(calls, suspensions, &row, from).await,
        Ok(Some(row)) => still_running(suspensions, &row, suspensions.now_ms()),
        Ok(None) => ended_answer(calls, run_id)
            .await
            .unwrap_or_else(|| error_result(&unknown_run())),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            error_result(&store_unavailable(run_id))
        }
    }
}

/// `approval_pending` for one-call run `run_id`, which waits on `open`
/// (#390): as a script's run's, with what `shaper`'s surface offers to
/// resume it: `resume_run`, or the same call again.
fn waiting_call(
    run_id: &str,
    open: &[Open],
    call: &StoredCall,
    shaper: &dyn Shaper,
) -> CallToolResult {
    match open.first() {
        Some(first) => error_result(&pending_call(
            run_id,
            &first.approval_id,
            first.expires_at_ms,
            &call.name,
            shaper.offers_resume_run(),
        )),
        None => waiting_all(run_id, open),
    }
}

/// What a script run `run_id` that stopped past its short wait answers
/// when a join ended it meanwhile (N10 of the architect's review of #396
/// at `7f02e192`): the end it was ended with ([`ended_answer`]), or
/// `unknown_run` when its journal holds no such end. A seam of its own, so
/// a unit test reaches it without a worker (8005971394 on #396).
pub(crate) async fn ended_run_answer(calls: &Calls, run_id: &str) -> CallToolResult {
    ended_answer(calls, run_id)
        .await
        .unwrap_or_else(|| error_result(&unknown_run()))
}

/// The answer of run `run_id` of the caller that ended on its request's
/// refusal, from its journal (A8 of the review of #280): its row is
/// gone. A journal that cannot be read, or that does not verify, is
/// `journal_error`, never "no run", and nothing it says is in the answer
/// (item 4 of the architect's read of #466 at `1564b28a`). `None` for any
/// other run.
pub(crate) async fn ended_answer(calls: &Calls, run_id: &str) -> Option<CallToolResult> {
    if !is_run_id(run_id) {
        return None;
    }
    match read_end(calls.journal(), run_id).await {
        EndRead::Ended(entries) => ended_answer_in(run_id, &entries).map(|answer| answer.answer()),
        EndRead::None => None,
        EndRead::Unread(error) => {
            tracing::warn!(run_id, error = %error, "a run's journal cannot be read");
            Some(error_result(&store_unavailable(run_id)))
        }
        EndRead::Broken { .. } => {
            tracing::warn!(run_id, "a run's journal does not verify");
            Some(error_result(&crate::recorded::unresumable(run_id)))
        }
    }
}

/// [`ended_answer`] from run `run_id`'s chain, `entries`, read already.
fn ended_answer_in(run_id: &str, entries: &[callgate_journal::Entry]) -> Option<Rebuilt> {
    let started = entries
        .iter()
        .find(|entry| entry.kind == callgate_journal::EntryKind::RunStarted);
    let user = started.and_then(|entry| entry.data["user"].as_str().map(str::to_owned));
    // A one-call run (#390) started as a direct or passthrough call.
    let one_call = started
        .is_some_and(|entry| matches!(entry.data["mode"].as_str(), Some("direct" | "passthrough")));
    if user.as_deref() != Some(LOCAL_USER) {
        return None;
    }
    let finished = entries
        .iter()
        .rev()
        .find(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)?;
    // Ended because a request had no approval row (#462): its row went with
    // the refusal its sweep kept, to the first caller.
    if finished.data["cause"] == REQUEST_MISSING {
        return Some(Rebuilt::missing(run_id));
    }
    let approval_id = finished.data["approval_id"].as_str().unwrap_or_default();
    // An approval nobody used in time is journaled as approved when the
    // run ends (F3 of the re-check of #285).
    let approved = entries.iter().any(|entry| {
        entry.kind == callgate_journal::EntryKind::Approval
            && entry.data["approval_id"] == approval_id
            && entry.data["response"] == "approved"
    });
    let refusal = match finished.data["cause"].as_str()? {
        "approval_denied" => Refusal::Denied,
        "approval_expired" if approved => Refusal::Unused,
        "approval_expired" => Refusal::Expired,
        _ => return None,
    };
    // The calls it waited on: each asked, and has no result, or the
    // `abandoned` one for `not_sent` that ending the run recorded for it
    // (F4 of the design review of #291; R5 of its re-check).
    let answered: std::collections::BTreeSet<u64> = entries
        .iter()
        .filter(|entry| {
            entry.kind == callgate_journal::EntryKind::Result
                && !(entry.data["status"] == "abandoned" && entry.data["reason"] == NOT_SENT)
        })
        .filter_map(|entry| entry.data["sequence"].as_u64())
        .collect();
    let waited: std::collections::BTreeSet<u64> = entries
        .iter()
        .filter(|entry| {
            entry.kind == callgate_journal::EntryKind::Decision && entry.data["verdict"] == "ask"
        })
        .filter_map(|entry| entry.data["sequence"].as_u64())
        .filter(|seq| !answered.contains(seq))
        .collect();
    // A run that waited for its plan, and asked nothing else, ran nothing:
    // its refusal says the script was not run, as it did when the run
    // ended (F of the review of #419).
    let waited_for_plan = entries.iter().any(|entry| {
        entry.kind == callgate_journal::EntryKind::RunState
            && entry.data["state"] == RunStateKind::AwaitingPlanApproval.as_str()
    });
    let waited_for = if waited_for_plan && waited.is_empty() {
        WaitedFor::Plan
    } else if one_call {
        WaitedFor::Call
    } else {
        WaitedFor::Script {
            several: waited.len() > 1,
        }
    };
    Some(Rebuilt::refused(run_id, approval_id, refusal, waited_for))
}

/// The tools a stored run's open requests ask about, sorted, each once,
/// and when the first of those requests expires (#341, criterion 6). A
/// request answered, refused, expired or missing is not open.
///
/// Only from requests of run `run_id` whose seals verify (F4 of the review
/// of #368): a row a writer to the store changed is left out, and nothing
/// is written (N3 of the re-check). At most [`MAX_LISTED_TOOLS`]
/// names, each a tool's full name as a listing allows it.
async fn open_tools(
    approver: &Approver,
    run_id: &str,
    waits: &[Waits],
    now_ms: u64,
) -> (Vec<String>, Option<u64>) {
    let mut tools = std::collections::BTreeSet::new();
    let mut expires: Option<u64> = None;
    for wait in waits {
        let Ok(Some(request)) = approver.engine().row(&wait.approval_id).await else {
            continue;
        };
        if request.run_id != run_id
            || request.state != ApprovalState::Pending
            || request.expires_at_ms <= now_ms
        {
            continue;
        }
        // Read only (N3 of the re-check of #368): a row that fails its seal
        // is left out and said once per process; whoever next acts on that
        // request journals it, under the run's claim.
        if !approver.engine().seals_hold_read_only(&request, now_ms) {
            static SAID: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if !SAID.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(run_id, approval_id = %request.approval_id, "a stored run's request fails its seal; the listing leaves it out");
            }
            continue;
        }
        tools.extend(
            request
                .items
                .iter()
                .map(|item| item.tool.clone())
                .filter(|tool| listed_tool(tool)),
        );
        expires = Some(expires.map_or(request.expires_at_ms, |e| e.min(request.expires_at_ms)));
    }
    (tools.into_iter().take(MAX_LISTED_TOOLS).collect(), expires)
}

/// The most tool names one listed run shows (F4 of the review of #368).
const MAX_LISTED_TOOLS: usize = 16;

/// Whether `tool` is a tool's full name as a listing allows one:
/// `server.tool`, each side of the first `.` non-empty, at most 256
/// characters of letters, digits, `_`, `-` and `.`.
fn listed_tool(tool: &str) -> bool {
    (3..=256).contains(&tool.len())
        && tool
            .split_once('.')
            .is_some_and(|(server, name)| !server.is_empty() && !name.is_empty())
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// `resume_run`'s answer with no run id: `runs`, and one line saying how
/// many and what to call next (#341, criterion 6).
fn listed(runs: Vec<Value>) -> CallToolResult {
    let text = listing_text(runs.len());
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({"runs": runs}));
    result
}

/// What `resume_run` with no `run_id` says of `count` stored runs.
fn listing_text(count: usize) -> String {
    match count {
        0 => "No run of this conversation waits for approval or has a kept answer. Call \
              `resume_run` with a `run_id` from an `approval_pending` answer or an approval \
              request."
            .to_owned(),
        1 => "1 run of this conversation is stored. Call `resume_run` with its `run_id` to \
              continue it or get its answer."
            .to_owned(),
        n => format!(
            "{n} runs of this conversation are stored. Call `resume_run` with a `run_id` to \
             continue one or get its answer."
        ),
    }
}

/// Ends stored run `run_id`, which a resubmission found and can never join
/// (its row does not decode), as `resume_run`
/// ends a stored run that does not open (N2 of the re-check of #368):
/// `journal_error` naming the run, its end journaled and kept on its row,
/// so the next resubmission does not find it and starts a run. A run this
/// process runs, or that the process that stored it may still run (its
/// row's `live_until_ms`, which the claim compares), is not ended (item 6
/// of the review of #466).
async fn unjoinable(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    why: &(dyn std::fmt::Display + Sync),
    one_call: bool,
) -> CallToolResult {
    // The run id is the clear script row's: one that is not a run id ends
    // nothing (a nit of the re-check of #368 at `4cf7ae16`).
    if !is_run_id(run_id) {
        tracing::warn!(run_id, "a stored script row names no run id");
        return error_result(&join_unavailable(one_call));
    }
    if suspensions.runs_here(run_id) {
        tracing::warn!(
            run_id,
            "a stored run a resubmission found does not decode, and runs here; it is not ended"
        );
        return error_result(&join_unavailable(one_call));
    }
    // Its end is a runner's of its own, from before its claim (#544).
    let runner = calls.journal().runner(run_id);
    let ended = end_undecoded(calls, suspensions, run_id, why, one_call);
    calls.journal().as_runner(&runner, ended).await
}

/// [`unjoinable`] for a run that does not run here, in its runner's scope.
async fn end_undecoded(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    why: &(dyn std::fmt::Display + Sync),
    one_call: bool,
) -> CallToolResult {
    // Claimed first, as `end_refused` claims (M2 of the re-check of #368
    // at `4cf7ae16`): a run ended here can never be claimed and replayed
    // after its end. One that another caller holds, or that ended already,
    // is not ended again.
    let (held, _claimer) = match suspensions
        .claim_to_end(calls.journal().runner(run_id), true)
        .await
    {
        Ok(Some(claimed)) => claimed,
        Ok(None) => return error_result(&join_unavailable(one_call)),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run could not be claimed to end it");
            return error_result(&join_unavailable(one_call));
        }
    };
    // Its claim here, taken right after the row's (C of the architect's
    // review of #396 at `d3c445c1`).
    let claim = Some(calls.take_claim(run_id));
    // Its chain is read first, as every claimer reads it: its end may be
    // there already.
    let undecoded = HeldRun {
        run_id,
        claimed: held.clone(),
        row: None,
    };
    match claimed_chain(calls, suspensions, undecoded, claim, KeptFor::Every).await {
        Ok(_) => {}
        Err(Some(answer)) => return answer,
        Err(None) => {
            calls.release(run_id, claim);
            return error_result(&join_unavailable(one_call));
        }
    }
    tracing::warn!(run_id, error = %why, "a stored run a resubmission found can never be joined; it ends");
    crate::approvals::terminal::hold_if_asked("run_ending").await;
    if !suspensions.still_holds(run_id, &held).await {
        calls.release(run_id, claim);
        return error_result(&join_unavailable(one_call));
    }
    crate::approvals::terminal::hold_if_asked("claim_held").await;
    let answer = error_result(&state_unreadable(run_id));
    let ended = calls
        .stop_script(
            run_id,
            claim,
            &answer,
            ErrorCode::JournalError.as_str(),
            None,
        )
        .await;
    if !suspensions
        .keep_end(run_id, LOCAL_USER, &held, &ended.kept)
        .await
    {
        return error_result(&join_unavailable(one_call));
    }
    ended.answer
}

/// `journal_error`: a script sent again could not be matched against the
/// runs of it that wait (F2 of the review of #368), so it did not run. For
/// the same call again, `one_call`, a one-call run's words: a passthrough
/// surface offers no `resume_run` (N6 of the architect's review of #396 at
/// `7f02e192`).
pub(crate) fn join_unavailable(one_call: bool) -> ModelError {
    if one_call {
        return ModelError::new(
            ErrorCode::JournalError,
            "callgate could not read the stored runs of this conversation, so this call was not \
             made: a run of it may be waiting already, and making it again could repeat what it \
             did.",
            "The same call joins its waiting run once the store can be read.",
            "Try again later; if it keeps failing, tell the user the journal is unavailable.",
        );
    }
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not read the stored runs of this conversation, so this script did not \
         run: a run of it may be waiting already, and running it again could repeat what it did.",
        "A script sent again joins its waiting run once the store can be read.",
        "Try again later; `resume_run` with no `run_id` lists the stored runs. If it keeps \
         failing, tell the user the journal is unavailable.",
    )
}

/// `journal_error`: the store of suspended runs could not be read, so
/// `resume_run` with no run id lists nothing.
fn listing_unavailable() -> ModelError {
    ModelError::new(
        ErrorCode::JournalError,
        "callgate could not read the stored runs of this conversation.",
        "`resume_run` with no `run_id` lists them from the store.",
        "Try again later, or call `resume_run` with a `run_id`; if it keeps failing, tell the \
         user the journal is unavailable.",
    )
}

/// The requests stored run `row` waits on, by sequence, as its sealed
/// state lists them: its own, then its batch's others (K4 of the review of
/// #285). `None` when it does not open, or its rows are not the sealed
/// ones: no request row is read before the sealed state is checked (F4 of
/// the re-check of #285). Such a run goes on to its claim, whose replay
/// ends it with `journal_error`, nothing sent.
fn sealed_waits(suspensions: &Suspensions, row: &SuspendedRow) -> Option<Vec<Waits>> {
    match suspensions.open(row) {
        Ok(stored) => Some(stored.waits()),
        Err(error) => {
            // Once per row and process, not at every sweep (N3 of the
            // re-check of #291); past the rows a process remembers, counted
            // and logged once per sweep pass (F4).
            if suspensions.found_unopened(&row.run_id) == Unopened::First {
                tracing::warn!(
                    run_id = %row.run_id,
                    error = %error,
                    "a stored run does not open; its requests are not read"
                );
            }
            None
        }
    }
}

/// Where the requests `waits` stand at `now_ms` ([`Standing`]); an error
/// when one cannot be read.
async fn standing(
    approver: &Approver,
    waits: &[Waits],
    now_ms: u64,
) -> Result<Standing, callgate_journal::StoreError> {
    let mut open = Vec::new();
    let mut denied = None;
    let mut expired = None;
    let mut unused = None;
    let mut answered = false;
    let mut missing = None;
    let mut closed = None;
    for Waits {
        approval_id,
        sequence,
    } in waits
    {
        let (approval_id, sequence) = (approval_id.as_str(), *sequence);
        let Some(request) = approver.engine().find(approval_id).await? else {
            // No row: the store was changed (#462).
            missing.get_or_insert_with(|| Waits {
                approval_id: approval_id.to_owned(),
                sequence,
            });
            continue;
        };
        // Closed by a claimer that began to end the run because a request
        // had no row: never a refusal, and the run ends as that claimer
        // began to end it ([`missing_request`]).
        if request.state() == ApprovalState::Closed {
            closed.get_or_insert_with(|| Waits {
                approval_id: approval_id.to_owned(),
                sequence,
            });
            continue;
        }
        match refusal_of(&request, now_ms) {
            Some(Refusal::Denied) => {
                denied.get_or_insert_with(|| approval_id.to_owned());
            }
            Some(Refusal::Expired) => {
                expired.get_or_insert_with(|| approval_id.to_owned());
            }
            Some(Refusal::Unused) => {
                unused.get_or_insert_with(|| approval_id.to_owned());
            }
            None if request.state() == ApprovalState::Pending => open.push(Open {
                approval_id: approval_id.to_owned(),
                sequence,
                expires_at_ms: request.expires_at_ms(),
            }),
            None => answered = true,
        }
    }
    Ok(if let Some(missing) = missing.or(closed) {
        Standing::Missing(missing)
    } else if !open.is_empty() {
        Standing::Open(open)
    } else if answered {
        Standing::Answered
    } else if let Some(approval_id) = denied {
        Standing::Refused(approval_id, Refusal::Denied)
    } else if let Some(approval_id) = unused {
        // Named before an unanswered one, so whoever approved it sees why
        // their answer was not used (F3 of the re-check of #285).
        Standing::Refused(approval_id, Refusal::Unused)
    } else if let Some(approval_id) = expired {
        Standing::Refused(approval_id, Refusal::Expired)
    } else {
        Standing::Answered
    })
}

/// Journals request `request`'s answer in its run, whose row is claimed
/// again (H of the architect's read of #419's `c361954f`), once: unless
/// the run's chain, read under the claim, holds the request's `approval`
/// record (`recorded`). A claim is stored when it returns, and the record
/// after it is only queued, so a claimer that stopped may have left the
/// claim with or without the record. `send_claimed` journals a one-call
/// run's answer here, once, whatever way the run ends after (E of the
/// review of #396). A claimer that outlived its lease, and whose queued
/// record is stored late, can still leave a second record: the lease
/// already counts it as stopped. It cannot count a plan's answer a second
/// time: who wrote the record does not decide that, the request's
/// `counted` mark does ([`count_plan_answer`]; the delta read of #444 at
/// `4d07f52c`).
///
/// Whether this call wrote the record: not when the chain holds it
/// already, nor for a broken seal, nor for a closed request.
pub(crate) async fn journal_decided_once(
    engine: &Approvals,
    request: &ApprovalRow,
    now_ms: u64,
    recorded: bool,
) -> bool {
    if recorded {
        return false;
    }
    engine.journal_decided(request, now_ms).await
}

/// A live run's plan answer, request `approval_id` of run `run_id`,
/// counted by [`count_plan_answer`] in the run's own conversation, as
/// every claimer counts (the delta read of #444 at `4d07f52c`). `Err`
/// when it gave up while a row stores the run (`stores`): the caller lets
/// the run go, and a later claimer counts it. With no row, nobody else
/// can count it: a count the store could not take is lost, and logged,
/// never doubled, and the run goes on or ends as answered. `tool` is the
/// plan's first site that asks, which this run knows whatever became of the
/// request's row (#588).
async fn live_plan_counted(
    calls: &Calls,
    engine: &Approvals,
    run_id: &str,
    (approval_id, tool): (&str, &str),
    stores: bool,
) -> Result<(), ModelError> {
    let request = match engine.find(approval_id).await {
        Ok(Some(request)) => request,
        Ok(None) => return Ok(()),
        Err(error) => {
            tracing::warn!(run_id, approval_id, error = %error, "a plan's request cannot be read; its answer is not counted here");
            return if stores {
                Err(record_unstored(run_id))
            } else {
                Ok(())
            };
        }
    };
    let key = calls.plan_key(run_id);
    let counted = match &request {
        Found::Read(request) => {
            count_plan_answer(calls, engine, run_id, key.as_deref(), request).await
        }
        Found::Unreadable(request) => {
            let answer = (approval_id, request.state, Some(tool.to_owned()));
            count_recorded_answer(calls, run_id, key.as_deref(), answer).await
        }
    };
    match counted {
        Err(error) if stores => Err(error),
        _ => Ok(()),
    }
}

/// Plan request `request`'s answer in run `run_id`, counted by whoever
/// sets the request's `counted` mark, and by nobody else (APP-008; the
/// rule of the delta read of #444, 8032492977, which amends rule 1 of
/// 7987645961 on #291 and F1 of 8025202700). A claimer of a stored run,
/// the live run and the expiry arm of [`end_refused`] all count here,
/// once the record is journaled or found journaled, checking in this
/// order:
///
/// - (a) the request's seals hold;
/// - (b) every record queued before this call is stored or failed, and
///   the run's chain is read from the store: not taken from what this
///   process wrote, or failed to write, since the record of a claimer that
///   outlived its lease may be stored late, and one that failed may be
///   stored by a later claimer of this process;
/// - (c) the chain verifies;
/// - (d) the chain holds no `run_finished`;
/// - (e) the chain holds the request's `approval` record;
/// - (f) the compare-and-set of the mark returns `true`
///   ([`Calls::count_plan_answer`]): a denial or an expiry counts one
///   denial of the plan's first site that asks, an approval the reset, in
///   `key`, the conversation the run started in, in the transaction that
///   sets the mark.
///
/// `Err` ([`record_unstored`]) when the store cannot read the chain, the
/// record is not in it, or the store cannot count: nothing is marked or
/// counted, and the caller gives up, its run left to its lease. The next
/// claimer, in this process or another, writes the record if the chain
/// lacks it and counts by this rule. A broken seal (a), checked first
/// since it never has a record, and a chain that does not verify (c)
/// count nothing, and the caller goes on: neither is a person's answer.
/// A run whose `run_finished` is in the chain (d) counts nothing either:
/// every claimer counts before it ends its run.
pub(crate) async fn count_plan_answer(
    calls: &Calls,
    engine: &Approvals,
    run_id: &str,
    key: Option<&str>,
    request: &ApprovalRow,
) -> Result<(), ModelError> {
    if !engine.seals_hold_read_only(request, engine.now_ms()) {
        return Ok(());
    }
    let answer = (
        request.approval_id.as_str(),
        request.state,
        plan_request_tool(request),
    );
    count_recorded_answer(calls, run_id, key, answer).await
}

/// [`count_plan_answer`] past its check of the seals (a), for plan request
/// `approval_id` in `state`, whose first site that asks calls `tool`: the
/// live run of a plan whose row cannot be read comes here too, with the tool
/// it holds itself (#588).
async fn count_recorded_answer(
    calls: &Calls,
    run_id: &str,
    key: Option<&str>,
    (approval_id, state, tool): (&str, ApprovalState, Option<String>),
) -> Result<(), ModelError> {
    let count = match state {
        ApprovalState::Approved => callgate_journal::PlanCount::Reset,
        ApprovalState::Denied | ApprovalState::Expired => match tool {
            Some(tool) => callgate_journal::PlanCount::Denial(tool),
            None => return Ok(()),
        },
        // Nobody decided it: a pending request, or one closed when its run
        // ended `request_missing`, which no path counts (item 1 of the
        // delta read of #466 at `b757a8dd`).
        ApprovalState::Pending | ApprovalState::Closed => return Ok(()),
    };
    let journal = calls.journal();
    journal.wait_stored().await;
    let entries = match journal.entries(run_id).await {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a run's journal cannot be read; its plan's answer is not counted, and the run is left to a later claimer");
            return Err(record_unstored(run_id));
        }
    };
    if let Err(error) = callgate_journal::verify_chain(&entries) {
        tracing::warn!(run_id, error = %error, "a run's journal does not verify; its plan's answer counts nothing");
        return Ok(());
    }
    // Every claimer counts before it ends its run, so a run whose end is
    // stored was counted then: nothing is counted after it, even for a
    // request of a store made before the mark, which reads it unset (the
    // architect's answer 8040463079 on #444).
    if entries
        .iter()
        .any(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
    {
        return Ok(());
    }
    if !crate::recorded::requests_recorded(&entries).contains(approval_id) {
        tracing::warn!(
            run_id,
            approval_id,
            "a plan's answer is not recorded in its run's journal; it is not counted, and the run is left to a later claimer"
        );
        return Err(record_unstored(run_id));
    }
    hold_if_asked("plan_recorded").await;
    match calls
        .count_plan_answer(run_id, approval_id, key, &count)
        .await
    {
        Ok(_) => Ok(()),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a plan's answer could not be counted; the run is left to a later claimer");
            Err(record_unstored(run_id))
        }
    }
}

/// The test stage `approval_journaled` (test-hooks builds only; H of the
/// architect's read of #419's `c361954f`): a continuation that journaled
/// a request's `approval` record for a stored run holds here once the
/// record is in the store, before the run goes on or ends, so a test can
/// stop its claimer there. Without the feature it does nothing, and
/// waits for no store.
pub(crate) async fn approval_journaled(journal: &callgate_journal::Journal, run_id: &str) {
    #[cfg(feature = "test-hooks")]
    {
        if journal.flush_run(run_id).await.is_ok() {
            crate::approvals::terminal::hold_if_asked("approval_journaled").await;
        }
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = (journal, run_id);
}

/// The run a claimer holds, for [`claimed_chain`]: its row's claim, and its
/// row, when it decodes.
pub(crate) struct HeldRun<'a> {
    run_id: &'a str,
    claimed: callgate_journal::Held,
    row: Option<&'a SuspendedRow>,
}

impl<'a> HeldRun<'a> {
    /// The run of `row`, as its claim returned it.
    pub(crate) fn of(row: &'a SuspendedRow) -> Self {
        Self {
            run_id: &row.run_id,
            claimed: row.held(),
            row: Some(row),
        }
    }
}

/// The chain of the run `held` names, for the claimer that just took it,
/// and the one place that asks whether a claimed run has ended (A of the
/// architect's delta read of #466 at `30ecad76`). Called right after the
/// claim, before the stored state is opened and before anything is
/// replayed, sent, journaled, counted or claimed: `replay` (and through it
/// `continue_plan`), `send_claimed`, `end_refused`, `end_missing` and
/// `unjoinable` do, and what they decide from is the [`Chain`] this
/// returns, which nothing else makes. Read once ([`read_chain`]), it is one
/// of four (the architect's answer to 8052145558 on #466):
///
/// - **It cannot be read** (a store error). It says nothing: nothing is
///   journaled, counted, kept or removed, and the lease ends, so the next
///   claimer tries again at once. `store_unavailable`.
/// - **It does not verify, and shows a `run_finished`.** An end is never
///   added to a chain that shows one, verified or not: nothing is
///   journaled, and `journal_error` is kept on the row.
/// - **It does not verify, and shows none.** The run ends once with
///   `journal_error` (N8 of the review of #396), only while the claim holds
///   the row: kept on the row, its run grants ended with it (R3 of the
///   re-check of #289), no denial counted, nothing replayed or sent.
///   `Err(None)` when another claim took the row first.
/// - **It verifies.** The end in it is the run's ([`found_end`]); with
///   none, the chain is the claimer's to go on from.
///
/// `Err` with the answer in every case but the last. A found refusal, which
/// the journal can give again, is kept for `kept_for`; any other answer for
/// every asker, whoever claimed the run ([`Kept::again`]).
pub(crate) async fn claimed_chain(
    calls: &Calls,
    suspensions: &Suspensions,
    held: HeldRun<'_>,
    claim: Option<ClaimToken>,
    kept_for: KeptFor,
) -> Result<Chain, Option<CallToolResult>> {
    let run_id = held.run_id;
    // An end is queued when it is journaled, and stored later: an earlier
    // claimer of this process may have journaled one whose lease passed
    // before it was stored (item 6 of the architect's read of #466 at
    // `1564b28a`). What is queued is stored before the chain is read. A
    // record that could not be stored is not in the chain, and the chain
    // decides.
    if let Err(error) = calls.journal().flush_run(run_id).await {
        tracing::warn!(run_id, error = %error, "a record of a claimed run was not stored");
    }
    let found = match read_chain(calls.journal(), run_id).await {
        ChainRead::Open(chain) => return Ok(chain),
        ChainRead::Ended(entries) => {
            tracing::warn!(
                run_id,
                "a claimed run's chain holds its end; nothing is replayed or journaled"
            );
            let_go(calls, run_id, claim);
            // Whoever journaled it may have stopped before it ended the
            // run's grants (item 2 of the same read).
            calls.end_run_grants(run_id).await;
            found_end(suspensions, &held, &entries, kept_for)
        }
        ChainRead::Unread(error) => {
            tracing::warn!(
                run_id,
                error = %error,
                "a claimed run's journal cannot be read; nothing is decided, and the next claimer tries again"
            );
            let_go(calls, run_id, claim);
            suspensions.end_lease(run_id, &held.claimed).await;
            return Err(Some(error_result(&store_unavailable(run_id))));
        }
        ChainRead::Broken { ended, error } => {
            tracing::warn!(
                run_id,
                ended,
                error = %error,
                "a claimed run's journal does not verify; it is not resumed"
            );
            if ended {
                let_go(calls, run_id, claim);
                calls.end_run_grants(run_id).await;
            } else {
                // An end only under a claim that still holds the row (N8).
                if !still_ending(suspensions, run_id, &held.claimed).await {
                    return Err(None);
                }
                Recorded::refuse(calls.journal(), run_id).await;
                let answer = error_result(&crate::recorded::unresumable(run_id));
                let kept = Kept::own(answer.clone(), Vec::new());
                let user = held.row.map_or(LOCAL_USER, |row| row.user.as_str());
                // Another claim took the run while its end was written: the
                // store took none of it, and the run and its grants are that
                // claimer's (B of the architect's 8085417356 on #519).
                if !suspensions
                    .keep_end(run_id, user, &held.claimed, &kept)
                    .await
                {
                    return Err(None);
                }
                calls.release(run_id, claim);
                calls.end_run_grants(run_id).await;
                return Err(Some(answer));
            }
            Some(Kept::own(
                error_result(&crate::recorded::unresumable(run_id)),
                Vec::new(),
            ))
        }
    };
    // Nothing ran: the answer carries no output, and no taint.
    let Some(kept) = found else {
        // Under this claim alone: a newer claimer may have kept the run's
        // answer on the row meanwhile.
        return Err(match suspensions.remove(run_id, &held.claimed).await {
            Ok(true) => Some(error_result(&unknown_run())),
            Ok(false) => None,
            // The row is there: the next claimer finds the same end.
            Err(_) => Some(error_result(&store_unavailable(run_id))),
        });
    };
    let user = held.row.map_or(LOCAL_USER, |row| row.user.as_str());
    suspensions
        .keep_found_end(run_id, user, &held.claimed, &kept)
        .await;
    Err(Some(kept.answer))
}

/// The answer of the run `held` names, whose verified chain, `entries`,
/// holds its end: the claimer that journaled it stopped before it kept it
/// on the row or removed the row. A run whose chain holds an end is never
/// replayed and never stored again (item 3 of the architect's delta read
/// of #466 at `b757a8dd`), and the journal's writer drops a `run_state`
/// queued after a run's `run_finished`. An end of a kind the journal can
/// give again (`approval_denied`, `approval_expired`, `request_missing`;
/// [`ended_answer_in`]) is the answer. For any other the answer is what
/// the chain says was let out (the architect's ruling on #466 at
/// `30ecad76`, question 2): with a call let out
/// ([`let_out`](crate::recorded::let_out)), `unknown_outcome` naming the
/// lowest one, whether or not the run's request is still there
/// ([`ended_unkept`]); with none, `None`: the row goes and the answer is
/// `unknown_run`, since nothing was sent and making it again is safe.
fn found_end(
    suspensions: &Suspensions,
    held: &HeldRun<'_>,
    entries: &[callgate_journal::Entry],
    kept_for: KeptFor,
) -> Option<Kept> {
    if let Some(answer) = ended_answer_in(held.run_id, entries) {
        return Some(Kept::again(&answer, Vec::new(), kept_for));
    }
    // A one-call run's call by the name the model gave it, from its sealed
    // state, when that opens.
    let named = held
        .row
        .and_then(|row| suspensions.open(row).ok())
        .and_then(|stored| stored.snapshot.call.map(|call| call.name));
    ended_unkept(held.run_id, entries, named.as_deref())
        .map(|error| Kept::own(error_result(&error), Vec::new()))
}

/// For whom a sweep keeps a refusal: the first asker, for `[taint]
/// conversation_ttl`.
fn swept(calls: &Calls, suspensions: &Suspensions) -> KeptFor {
    KeptFor::TheFirst {
        until_ms: suspensions
            .now_ms()
            .saturating_add(calls.conversation_ttl_ms()),
    }
}

/// The answer of run `run_id`, whose chain, `entries`, holds an end that
/// was not kept and that the journal cannot give again: `unknown_outcome`
/// at the call its `run_finished` names, as the claimer that ended it said
/// (condition 3 of criterion 14 of #435), or, when that names none the run
/// let out, at the lowest call it did, in a one-call run's own words
/// ([`sent_before`](crate::calls::sent_before); `named`, its call as the
/// model named it) or a script's ([`ended_after_sending`]); `None` when it
/// let none out.
fn ended_unkept(
    run_id: &str,
    entries: &[callgate_journal::Entry],
    named: Option<&str>,
) -> Option<ModelError> {
    let let_out = crate::recorded::let_out(entries);
    let (&lowest, _) = let_out.first_key_value()?;
    let finished = entries
        .iter()
        .rev()
        .find(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)?;
    let seq = finished.data["sequence"]
        .as_u64()
        .filter(|seq| let_out.contains_key(seq))
        .unwrap_or(lowest);
    let tool = tool_of(entries, seq);
    let one_call = entries.iter().any(|entry| {
        entry.kind == callgate_journal::EntryKind::RunStarted
            && matches!(entry.data["mode"].as_str(), Some("direct" | "passthrough"))
    });
    if one_call {
        return Some(crate::calls::sent_before(
            run_id,
            named.unwrap_or(tool),
            tool,
        ));
    }
    let how = finished.data["code"]
        .as_str()
        .or_else(|| finished.data["state"].as_str())
        .unwrap_or("done");
    Some(ended_after_sending(run_id, how, (seq, seq == lowest), tool))
}

/// The tool of call `seq` in chain `entries`.
fn tool_of(entries: &[callgate_journal::Entry], seq: u64) -> &str {
    called_tool(entries, seq).unwrap_or("the tool")
}

/// The tool the `call` entry of call `seq` in chain `entries` names.
fn called_tool(entries: &[callgate_journal::Entry], seq: u64) -> Option<&str> {
    entries
        .iter()
        .find(|entry| {
            entry.kind == callgate_journal::EntryKind::Call
                && entry.data["sequence"].as_u64() == Some(seq)
        })
        .and_then(|entry| entry.data["tool"].as_str())
}

/// Ends request `approval_id` of a run its claimer is ending, when its row
/// `request` cannot be read (#588), as a request that reads is ended: still
/// pending and due by its columns, it is expired; and its end is journaled
/// once. `tool` is what its refusal counts a denial of, as the run's own
/// journal names it; with none (a plan's, or a chain without the call), the
/// record says that nothing counts it. The request's state then.
async fn end_unreadable(
    engine: &Approvals,
    run_id: &str,
    approval_id: &str,
    request: &UnreadableRequest,
    tool: Option<&str>,
) -> Result<ApprovalState, callgate_journal::StoreError> {
    let uncounted = tool.is_none();
    if request.state == ApprovalState::Pending {
        hold_if_asked("expiry_read").await;
        if engine
            .expire_for(run_id, approval_id, engine.now_ms(), uncounted)
            .await?
        {
            return Ok(ApprovalState::Expired);
        }
        // Changed since it was read.
        return Ok(match engine.find(approval_id).await? {
            Some(Found::Unreadable(now)) => {
                engine
                    .journal_unreadable(run_id, approval_id, &now, uncounted)
                    .await;
                now.state
            }
            Some(now @ Found::Read(_)) => now.state(),
            None => ApprovalState::Pending,
        });
    }
    engine
        .journal_unreadable(run_id, approval_id, request, uncounted)
        .await;
    Ok(request.state)
}

/// `unknown_outcome`: script run `run_id` ended, as `how` (its end's code,
/// or its state, in the journal), after it let calls out, call `seq` to
/// `tool` the lowest of them, and its answer was not kept (the architect's
/// ruling on #466 at `30ecad76`, question 2). Its calls' results may all
/// be recorded, so it says the run ended, not that a result is unknown.
/// `first`: whether call `seq` is the lowest it let out; an [`end_refused`]
/// names the call its request was for, which may not be (#435, criterion
/// 14).
fn ended_after_sending(
    run_id: &str,
    how: &str,
    (seq, first): (u64, bool),
    tool: &str,
) -> ModelError {
    let which = if first { "the first" } else { "one" };
    ModelError::new(
        ErrorCode::UnknownOutcome,
        format!(
            "The script's run {run_id} ended (`{how}`) after it sent calls, {which} of them \
             `{tool}` (call #{seq}), and its answer was not kept, so it is not given again."
        ),
        "callgate never sends a call twice, so the run is not run again.",
        format!(
            "Check what each of its calls did (the user can run `callgate runs show {run_id}`) \
             before you run the script again."
        ),
    )
    .details(json!({"run_id": run_id, "seq": seq, "tool": tool}))
}

/// The test stage `outcome_journaled` (test-hooks builds only; item 2 of
/// the architect's delta read of #466 at `b757a8dd`): a claimer that ends
/// a stored run whose request has no approval row `unknown_outcome` holds
/// here once the `unknown` result it journaled is in the store, before the
/// run's end, so a test can stop its claimer there. Without the feature it
/// does nothing, and waits for no store.
async fn outcome_journaled(calls: &Calls, run_id: &str) {
    #[cfg(feature = "test-hooks")]
    {
        if calls.journal().flush_run(run_id).await.is_ok() {
            crate::approvals::terminal::hold_if_asked("outcome_journaled").await;
        }
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = (calls, run_id);
}

/// The test stage `result_entry_stored` (test-hooks builds only; #493): a
/// script's call whose `result` entry is journaled holds here once that
/// entry is in the store, before the outcome the script gets is sealed and
/// recorded, so a test can stop callgate between the two writes. Without
/// the feature, or when the stage is not named, it waits for no store.
async fn result_entry_stored(calls: &Calls, run_id: &str) {
    #[cfg(feature = "test-hooks")]
    {
        let stage = "result_entry_stored";
        if crate::approvals::terminal::asked_to_hold(stage).is_some()
            && calls.journal().flush_run(run_id).await.is_ok()
        {
            crate::approvals::terminal::hold_if_asked(stage).await;
        }
    }
    #[cfg(not(feature = "test-hooks"))]
    let _ = (calls, run_id);
}

/// The first request of `waits` with no row in the approvals store
/// (#462), in the order the stored run's sealed state lists them; else the
/// first one [closed](callgate_journal::ApprovalState::Closed). A request is
/// closed only by a claimer that ends its run because another request has
/// no row ([`settle_others`]), so a closed request means that end was
/// begun: the run ends the same way, and the closed request is never read
/// as one that expired (item 1 of the architect's delta read of #466 at
/// `b757a8dd`). One with no row comes first, so every claimer of the run
/// ends it at the same request while that row is still gone. A request
/// that cannot be read is an error (item 4 of the review of #466): no
/// go-ahead for the run, and no reason to end it, so its claimer sends
/// nothing and gives the run back ([`unread_request`]).
pub(crate) async fn missing_request(
    calls: &Calls,
    waits: &[Waits],
) -> Result<Option<Waits>, callgate_journal::StoreError> {
    let Some(approver) = calls.approver() else {
        return Ok(None);
    };
    let mut closed = None;
    for wait in waits {
        match approver.engine().find(&wait.approval_id).await? {
            None => return Ok(Some(wait.clone())),
            Some(request) if request.state() == ApprovalState::Closed => {
                closed.get_or_insert_with(|| wait.clone());
            }
            // An approval nobody can read is no go-ahead (#588): the run
            // waits, given back each time, until the row's expiry ends it.
            Some(Found::Unreadable(request)) if request.state == ApprovalState::Approved => {
                return Err(callgate_journal::StoreError::unreadable_request(request));
            }
            Some(_) => {}
        }
    }
    Ok(closed)
}

/// The answer of a claimer of stored run `row`, as its claim returned it,
/// that could not read one of the run's requests (item 4 of the review of
/// #466): nothing is sent and nothing ends. What this process keeps for
/// the run under `claim` is let go, and the row is given back, so the next
/// claimer takes it at once: untaken, or, for a run that waited for its
/// plan and was claimed before (`keep_taken`), still taken with its lease
/// ended, so the next claimer reads it as claimed before and goes on with
/// a plan the earlier claimer may have claimed (finding 1 of the
/// architect's read of #396 at `178378a6`). The answer is
/// `store_unavailable`.
pub(crate) async fn unread_request(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    claim: Option<ClaimToken>,
    keep_taken: bool,
    error: &callgate_journal::StoreError,
) -> CallToolResult {
    let run_id = row.run_id.as_str();
    tracing::warn!(
        run_id,
        error = %error,
        "an approval request of a claimed run cannot be read; nothing is sent and the run is given back"
    );
    let_go(calls, run_id, claim);
    let held = row.held();
    if keep_taken {
        suspensions.end_lease(run_id, &held).await;
    } else {
        suspensions.give_back(run_id, &held).await;
    }
    error_result(&store_unavailable(run_id))
}

/// Ends stored run `row`, as its claim here returned it (`claim`, which
/// the caller checked still holds the row), because request `missing` of
/// the requests it waits on, `waits`, has no approval row (#462): the
/// store was changed, so the run ends as a resubmission ends it, with
/// `journal_error`, cause `request_missing` at the sequence of the call or
/// plan that asked, nothing replayed and none of its remaining calls sent.
/// Nothing of the request is read or journaled: it has no row.
///
/// `chain` is the run's, as its claimer read it once under the claim
/// ([`claimed_chain`]), so it holds no end; a run that ended, or whose
/// chain cannot be read or does not verify, was answered there. The
/// requests are settled from the same read. A claim of this process that a
/// newer one replaced writes nothing (C of the delta read at `30ecad76`),
/// and what the chain says was sent comes first:
///
/// - a run that is not settled ([`crate::recorded::first_unsettled`];
///   item 2), because a call it let out has no known result, or because
///   it is a one-call run that let its call out, ends `unknown_outcome` at
///   the lowest such call, as a sent call with no recorded result ends
///   everywhere else (item 8 of the review of #466, and its ruling for
///   scripts): never `request_missing`, which would hide that a call went
///   out and may have taken effect. An `unknown` result is journaled for
///   that call unless the chain holds a result for it already. That is
///   asked of the entries alone, by the rule a resume reads what was sent
///   with;
/// - a script's run with a call whose result the chain holds and whose
///   payload is not kept ([`crate::recorded::first_not_kept`]; #493), before
///   any call that is not settled, ends `journal_error`, cause
///   `result_not_kept`, at that call, as its replay would.
///
/// The end it journals settles the run's other requests
/// ([`settle_others`]): one still pending is closed, with no `approval` record and no denial counted (item 5
/// of the review of #466; item 1 of the delta read at `b757a8dd`); one a person decided
/// keeps its `approval` record, journaled once, and a refused one counts
/// its denial once the end is stored, as [`end_refused`] counts it (item 5
/// of the delta read). The claim is checked again right before the end is
/// journaled: a claim another claimer took by then ends nothing, and the
/// answer is `None`, for the caller to answer as a claimer that lost its
/// claim does; its claim here is not let go. A claim of this process that
/// a newer one replaced (`stale_claim`) has its end refused: it counts no
/// denial and keeps no answer (item 4 of the delta read at `b757a8dd`).
///
/// Its end is stored first (`flush_run`, for this run's records alone) and
/// kept on its row only then (item 3): `request_missing`, which the
/// journal can give again, for `kept_for`, and `unknown_outcome` and
/// `result_not_kept` for every asker (item 1 of the read at `1564b28a`). An end that is not stored keeps
/// nothing: the row stays claimed, as a claimer that stopped
/// leaves it, so the next claimer reads it as claimed before; with
/// `retry_now`, which a caller that took the row itself passes, its lease
/// ends at once, so the next claimer can try again without waiting for it
/// (item 6 of the delta read). The sweep leaves the lease to run.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn end_claimed_missing(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    claim: Option<ClaimToken>,
    chain: &Chain,
    waits: &[Waits],
    missing: &Waits,
    kept_for: KeptFor,
    retry_now: bool,
) -> Option<CallToolResult> {
    let run_id = row.run_id.as_str();
    let held = row.held();
    hold_if_asked("ending_chain_read").await;
    // A newer claim of this process runs the run: this claimer writes
    // nothing, not even the other requests' answers (C of the delta read
    // of #466 at `30ecad76`). Another process's claim is asked about right
    // before the end, below.
    if !calls.holds(run_id, claim) {
        tracing::warn!(
            run_id,
            "a newer claim runs this run here; this claimer ends nothing"
        );
        return Some(error_result(&crate::calls::stale_claim(run_id)));
    }
    // Nor does a claimer whose claim another process took since it read the
    // chain (#435, part 3): not a closed request, nor an `approval` record.
    if !suspensions.still_holds(run_id, &held).await {
        tracing::warn!(
            run_id,
            "another claim took the run before its end; it is not ended here"
        );
        return None;
    }
    let entries = chain.entries();
    let stored = suspensions.open(row).ok();
    // Settled, or the first call that is not (item 2 of the delta read at
    // `b757a8dd`): the one rule a resume asks too.
    let unsettled = crate::recorded::first_unsettled(entries);
    // A call with its result in the chain and no payload kept, when it comes
    // first: a resume stops there (#493).
    let before = unsettled.map(|(seq, _)| seq);
    let not_kept = crate::recorded::first_not_kept(calls.journal(), run_id, entries, before).await;
    let unsettled = unsettled.filter(|_| not_kept.is_none());
    let (error, code, at) = match (not_kept, unsettled) {
        (Some(seq), _) => {
            tracing::warn!(
                run_id,
                seq,
                "a stored run holds a call's result and not its payload, and its approval request is not in the store; the run ends at that call"
            );
            (
                crate::recorded::result_not_kept(run_id, seq, tool_of(entries, seq)),
                ErrorCode::JournalError,
                (seq, Some(crate::recorded::RESULT_NOT_KEPT.to_owned())),
            )
        }
        (None, Some((seq, _))) => {
            tracing::warn!(
                run_id,
                seq,
                "a stored run let out a call with no known outcome, and its approval request is not in the store; the run ends unknown_outcome"
            );
            let error = unsettled_error(run_id, stored.as_ref(), entries, seq);
            (error, ErrorCode::UnknownOutcome, (seq, None))
        }
        (None, None) => {
            tracing::warn!(
                run_id,
                approval_id = %missing.approval_id,
                "a stored run's approval request is not in the store, or an earlier end closed it; the run ends"
            );
            (
                request_missing(run_id),
                ErrorCode::JournalError,
                (missing.sequence, Some(REQUEST_MISSING.to_owned())),
            )
        }
    };
    // The requests whose `approval` record the chain holds, from the same
    // read.
    let recorded = chain.approvals();
    let plan = stored.as_ref().is_some_and(|stored| stored.plan);
    let refused_tools = settle_others(calls, run_id, waits, missing, plan, &recorded).await;
    let conversation = stored.and_then(|stored| stored.snapshot.conversation);
    finish_claimed(
        calls,
        suspensions,
        row,
        claim,
        ClaimedEnd {
            error,
            code,
            at,
            unsettled,
            refused_tools,
            conversation,
            // `request_missing` is in the journal, which can give it again;
            // `unknown_outcome` and `result_not_kept` it cannot.
            again: (unsettled.is_none() && not_kept.is_none())
                .then(|| (Rebuilt::missing(run_id), kept_for)),
        },
        retry_now,
    )
    .await
}

/// `unknown_outcome` for run `run_id`, whose call `seq` was let out and has
/// no known outcome in its chain, `entries`: a one-call run's own words, as
/// its resume says them, or a script's, naming the call.
fn unsettled_error(
    run_id: &str,
    stored: Option<&crate::suspend::Stored>,
    entries: &[callgate_journal::Entry],
    seq: u64,
) -> ModelError {
    if let Some(call) = stored.and_then(|stored| stored.snapshot.call.as_ref()) {
        return crate::calls::sent_before(run_id, &call.name, &call.full_name());
    }
    crate::recorded::unknown_outcome(run_id, seq, tool_of(entries, seq))
}

/// How a claimer ends a stored run it does not run ([`finish_claimed`]).
struct ClaimedEnd {
    error: ModelError,
    code: ErrorCode,
    /// The sequence and cause its `run_finished` names.
    at: (u64, Option<String>),
    /// The call with no known outcome, when that is what ends the run.
    unsettled: Option<(u64, crate::recorded::Answered)>,
    /// The tools whose refusal counts a denial once the end is stored.
    refused_tools: Vec<String>,
    /// The conversation the run started in, which counts them.
    conversation: Option<String>,
    /// The end as the journal can give it again, and who it is kept for;
    /// `None` keeps it for every asker.
    again: Option<(Rebuilt, KeptFor)>,
}

/// Journals `end` as run `row.run_id`'s end, stores it, counts its denials
/// and keeps it on the row, under `claim`: the last steps of
/// [`end_claimed_missing`], which says what each guards, and of an
/// [`end_refused`] that found a call out (#478). `None` when another claim
/// took the row first; nothing is journaled then, and the claim here is not
/// let go.
async fn finish_claimed(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    claim: Option<ClaimToken>,
    end: ClaimedEnd,
    retry_now: bool,
) -> Option<CallToolResult> {
    let run_id = row.run_id.as_str();
    let held = row.held();
    // Its earlier claimer may hold the row again by now: this claimer then
    // ends nothing (item 6 of the delta read of #466).
    if !suspensions.still_holds(run_id, &held).await {
        tracing::warn!(
            run_id,
            "another claim took the run before its end; it is not ended here"
        );
        return None;
    }
    // Its result, unless the chain has one already: an `unknown` one an
    // earlier claimer journaled before it stopped, or the result of a
    // one-call run's call, which records none to serve.
    if let Some((seq, crate::recorded::Answered::No)) = end.unsettled {
        calls
            .journal()
            .result(callgate_journal::ResultRecord::unknown_outcome(run_id, seq))
            .await;
        outcome_journaled(calls, run_id).await;
    }
    let answer = error_result(&end.error);
    let ended = match calls
        .try_stop_script(run_id, claim, &answer, end.code.as_str(), Some(end.at))
        .await
    {
        Ok(ended) => ended,
        // A newer claim of this process runs the run (`stale_claim`): this
        // claimer journaled no end, so it counts no denial and keeps no
        // answer; the newer claimer ends the run (item 4 of the delta read
        // at `b757a8dd`).
        Err(withheld) => return Some(withheld.answer),
    };
    let stored = match suspensions.end_written(run_id).await {
        EndWritten::Stored(stored) => stored,
        EndWritten::NotStored => {
            if retry_now {
                suspensions.end_lease(run_id, &held).await;
            }
            return Some(ended.answer);
        }
        // Another claim took the run while its end was written: the store
        // took none of it.
        EndWritten::Lost => return None,
    };
    for tool in &end.refused_tools {
        calls
            .count_stored_denial(run_id, end.conversation.as_deref(), tool)
            .await;
    }
    let kept = match end.again {
        Some((rebuilt, kept_for)) => Kept::again(&rebuilt, ended.kept.taint, kept_for),
        None => ended.kept,
    };
    suspensions
        .keep_answer(run_id, &row.user, &held, &kept, &stored)
        .await;
    Some(ended.answer)
}

/// Settles each request of `waits` but `missing`, for run `run_id` that
/// ends because `missing` has no approval row, under its claim. A request
/// still pending is [closed](ApprovalState::Closed), with no `approval`
/// record (item 5 of the review of #466): no decision ended the run, and
/// an answer to it would run nothing. One that cannot be closed is logged,
/// and stays as it is. One an earlier claimer closed, whose end was not
/// stored (its flush failed, it stopped, or it lost its claim, all after
/// this), is left as it is: closing is a stored fact, so it is journaled
/// and counted by no path (item 1 of the delta read of #466 at
/// `b757a8dd`). A request already decided keeps its decision in the
/// journal: its `approval` record is journaled once, whatever an earlier
/// claimer journaled, as [`end_refused`] journals it (item 5 of the delta
/// read of #466). The tools a denied or expired request refused, which
/// count a denial each once the end is stored, as there: a call's tool, or
/// a plan's first site that asks.
async fn settle_others(
    calls: &Calls,
    run_id: &str,
    waits: &[Waits],
    missing: &Waits,
    plan: bool,
    recorded: &BTreeSet<String>,
) -> Vec<String> {
    let mut refused_tools = Vec::new();
    let Some(approver) = calls.approver() else {
        return refused_tools;
    };
    let engine = approver.engine();
    let now = engine.now_ms();
    let others: Vec<&Waits> = waits
        .iter()
        .filter(|wait| wait.approval_id != missing.approval_id)
        .collect();
    if others.is_empty() {
        return refused_tools;
    }
    let holds = |id: &str| recorded.contains(id);
    for wait in others {
        let id = wait.approval_id.as_str();
        // One whose row cannot be read is closed by its columns below, as
        // any still pending is; decided, its end is journaled once (#588).
        let read = match engine.find(id).await {
            Ok(Some(Found::Unreadable(request))) if request.state != ApprovalState::Pending => {
                let entries = calls.journal().entries(run_id).await.unwrap_or_default();
                let tool = (!plan)
                    .then(|| called_tool(&entries, wait.sequence))
                    .flatten();
                engine
                    .journal_unreadable(run_id, id, &request, tool.is_none())
                    .await;
                if matches!(
                    request.state,
                    ApprovalState::Denied | ApprovalState::Expired
                ) {
                    refused_tools.extend(tool.map(str::to_owned));
                }
                continue;
            }
            Ok(Some(Found::Unreadable(_))) => {
                if let Err(error) = engine.close(id, now).await {
                    tracing::warn!(run_id, approval_id = %id, error = %error, "a request of an ended run could not be closed");
                }
                continue;
            }
            Ok(Some(Found::Read(request))) => Ok(Some(*request)),
            Ok(None) => Ok(None),
            Err(error) => Err(error),
        };
        match read {
            // Closed by an earlier claimer of this end, whose end was not
            // stored (its flush failed, it stopped, or it lost its claim):
            // still no decision, so no record and no denial (item 1 of the
            // delta read at `b757a8dd`).
            Ok(Some(request)) if request.state == ApprovalState::Closed => {}
            Ok(Some(request)) if request.state == ApprovalState::Pending => {
                if let Err(error) = engine.close(id, now).await {
                    tracing::warn!(
                        run_id,
                        approval_id = %id,
                        error = %error,
                        "a request of an ended run could not be closed"
                    );
                }
            }
            Ok(Some(request)) => {
                journal_decided_once(engine, &request, now, holds(id)).await;
                if matches!(
                    request.state,
                    ApprovalState::Denied | ApprovalState::Expired
                ) {
                    let tool = if plan {
                        plan_request_tool(&request)
                    } else {
                        request.items.first().map(|item| item.tool.clone())
                    };
                    refused_tools.extend(tool);
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(
                    run_id,
                    approval_id = %id,
                    error = %error,
                    "a request of an ended run cannot be read; it is left as it is"
                );
            }
        }
    }
    approval_journaled(calls.journal(), run_id).await;
    refused_tools
}

/// Ends stored run `row`, whose request `missing` has no approval row
/// (#462), for `serve`'s sweep: claims it, so one process ends it, as
/// [`end_refused`] does, and ends it with [`end_claimed_missing`] under
/// that claim, while it still holds the row, its end kept for the first
/// caller. Nothing when another claimer took it first.
async fn end_missing(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    waits: &[Waits],
    missing: &Waits,
) {
    // Its end is a runner's of its own, from before its claim (#544).
    let runner = calls.journal().runner(&row.run_id);
    let ended = end_missing_here(calls, suspensions, row, waits, missing);
    calls.journal().as_runner(&runner, ended).await;
}

/// [`end_missing`], in its runner's scope.
async fn end_missing_here(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    waits: &[Waits],
    missing: &Waits,
) {
    let run_id = row.run_id.as_str();
    // Marked before its claim, so a resume that finds the claim waits for
    // this end, as for `end_refused`'s.
    let _ending = suspensions.ending_here(run_id);
    let (taken, _claimer) = match suspensions.take_seen(run_id, &row.approval_id).await {
        Ok(Some(taken)) => (taken.row, taken.claimer),
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run could not be claimed");
            return;
        }
    };
    let claim = Some(calls.take_claim(run_id));
    let kept_for = swept(calls, suspensions);
    let chain = match claimed_chain(calls, suspensions, HeldRun::of(&taken), claim, kept_for).await
    {
        Ok(chain) => chain,
        Err(Some(_)) => return,
        Err(None) => {
            calls.release(run_id, claim);
            return;
        }
    };
    if !ending(suspensions, &taken).await {
        tracing::warn!(
            run_id,
            "another claim took the run before its end; it is not ended here"
        );
        calls.release(run_id, claim);
        return;
    }
    // The sweep answers nobody: its end is kept for the first caller, and
    // a claim lost before the end only lets go here.
    if end_claimed_missing(
        calls,
        suspensions,
        &taken,
        claim,
        &chain,
        waits,
        missing,
        kept_for,
        false,
    )
    .await
    .is_none()
    {
        calls.release(run_id, claim);
    }
}

/// Ends stored run `row`, whose every request refused its call (A3 and A8
/// of the review of #280), unreplayed, with request `approval_id`'s
/// `refusal`: claims it, so one process ends it; expires each request of
/// `waits` (its sealed state's, F4 of the re-check of #285) still
/// pending past its expiry, or journals how it was decided; and journals
/// `run_finished` with the refusal as its code and cause, only while its
/// claim still holds the row (rule 3 of B of the architect's review of
/// #396), and under a claim token of this process (C of the review at
/// `d3c445c1`). `answering` (a
/// `resume_run`, a join or a `requestState` retry): the row is removed, and
/// every later `resume_run` gets the refusal from the journal, which can
/// give it again. Else (a
/// sweep, which answers nobody): the refusal is kept on the row until its
/// sealed end (point 3 of the re-check of #368), and given once: the first
/// caller answered with it, a resubmission of its script, a `resume_run`,
/// a join or a `requestState` retry, takes it and the row goes, and later
/// ones get the answer from the journal (`Scripts::answer_kept`; ruling 2
/// on #291's merge of #417). `None` when another process claimed it
/// first, or when the run had ended already.
///
/// A run ends once (F1 of the re-check of #291 at `fc0021d5`). A row with
/// an answer is never claimed, so never ended here. A claimed row whose
/// run's `run_finished` is journaled already (an end whose row was neither
/// removed nor given its answer) gets nothing journaled and nothing
/// counted: [`claimed_chain`] answers it by that end, kept on the row, and
/// removes the row only for a run that let no call out and whose end the
/// journal cannot give again.
///
/// A run that waited for its plan has its plan claimed before the plan's
/// answer is journaled (A of the review of #419): a later `requestState`
/// retry with the plan's state, once the row is gone, finds the run's end
/// in its chain and is answered by it ([`end_says`]; #435, part 4), so
/// nothing is journaled or ended twice.
/// A plan another process claimed first was ended there: the row goes,
/// and nothing is journaled here. A plan claimed by this row's earlier
/// claimer, which stopped before it ended the run (the row was taken, and
/// its lease passed), is ended here, as `continue_plan` goes on with a run
/// claimed again. A claim the store cannot tell leaves the row claimed,
/// its lease running, for a later continuation.
///
/// On a row taken before, plan or not, each request's answer is journaled
/// only if the run's chain does not hold it ([`journal_decided_once`], H
/// of the architect's read of `c361954f`): its earlier claimer may have
/// got it stored. A chain that cannot be read decides nothing here, and one
/// that does not verify ends the run with no answer journaled
/// ([`claimed_chain`]). The test stage `approval_journaled` holds once the
/// answers are stored, before the run's end.
///
/// A run whose chain holds a call let out with no known outcome
/// ([`crate::recorded::first_unsettled`]) ends `unknown_outcome` at that
/// call instead (#478), kept on the row for every asker, its requests'
/// answers journaled and its denials counted all the same.
///
/// A script's run whose chain holds the result of a call one of its
/// requests is for ends `unknown_outcome` too, naming that call
/// ([`ended_after_sending`]; #435, criterion 14): its claimer stopped after
/// the result and before the run went on. Nothing is journaled of that call
/// or its request, and it counts no denial.
///
/// Each request it ends that a person denied, or that expired with nobody
/// answering, counts one denial in the conversation the run started in
/// (APP-008; F1 of the design review of #291), exactly once: only once
/// `run_finished` is recorded, and only by the call that records it first,
/// so a retry after a failed flush, a resume and a sweep count it once
/// between them. An approval nobody used in time is no
/// denial. A run that waited for its plan counts its plan's answer by the
/// request's `counted` mark instead, as [`Scripts::continue_plan`] does
/// ([`count_plan_answer`]; the delta read of #444, 8032492977): whoever
/// sets the mark once the record is in the run's chain counts, whoever
/// wrote the record, and a claimer that finds it set counts nothing. A
/// broken seal, which writes no record, counts nothing. A plan's request
/// that cannot be read, cannot be expired, or whose answer cannot be
/// counted leaves the run to its lease, unended.
async fn end_refused(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    waits: &[Waits],
    approval_id: &str,
    refusal: Refusal,
    answering: bool,
) -> Option<CallToolResult> {
    // Its end is a runner's of its own, from before its claim (#544).
    let runner = calls.journal().runner(&row.run_id);
    let refused = (approval_id, refusal);
    let ended = end_refused_here(calls, suspensions, row, waits, refused, answering);
    calls.journal().as_runner(&runner, ended).await
}

/// [`end_refused`], in its runner's scope.
async fn end_refused_here(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    waits: &[Waits],
    (approval_id, mut refusal): (&str, Refusal),
    answering: bool,
) -> Option<CallToolResult> {
    let run_id = row.run_id.as_str();
    hold_if_asked("end_begin").await;
    // Marked before its claim, so a resume that finds the claim waits for
    // this end rather than answering `run_resuming` (the stress run of #291
    // at `8f871d14`).
    let _ending = suspensions.ending_here(run_id);
    // Its end is kept under this claim (rule 3 of B of the review of #396),
    // with whether the row was claimed before, as the claim read it (item 3
    // of the architect's read of #396 at `e838de3c`).
    let Taken {
        row: taken,
        again,
        claimer: _claimer,
    } = match suspensions.take_seen(run_id, &row.approval_id).await {
        Ok(taken) => taken?,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run could not be claimed");
            return None;
        }
    };
    // Its claim here, taken right after the row's, so what an older claimer
    // of this process kept for the run goes (C of the architect's review of
    // #396 at `d3c445c1`); it puts nothing in, and lets go once it is done.
    let claim = Some(calls.take_claim(run_id));
    hold_if_asked("end_refused").await;
    let kept_for = if answering {
        KeptFor::Every
    } else {
        swept(calls, suspensions)
    };
    // Ended before, by an end whose flush went through: counted and
    // recorded then, so nothing is journaled after it.
    let chain = match claimed_chain(calls, suspensions, HeldRun::of(&taken), claim, kept_for).await
    {
        Ok(chain) => chain,
        Err(Some(answer)) => return Some(answer),
        Err(None) => {
            calls.release(run_id, claim);
            return None;
        }
    };
    hold_if_asked("ending_chain_read").await;
    let held = taken.held();
    // Its claim is checked before anything is written for the run (#435,
    // part 3): a request is expired, a plan claimed and an answer journaled
    // only by the claimer that holds the row.
    if !suspensions.still_holds(run_id, &held).await {
        tracing::warn!(
            run_id,
            "another claim took the run before its end; it is not ended here"
        );
        calls.release(run_id, claim);
        return None;
    }
    // The conversation the run started in, as its stored run names it (F2),
    // and whether it waited for its plan: such a run ran nothing, and its
    // refusal says the script was not run (#397).
    let stored = suspensions.open(row).ok();
    let plan = stored.as_ref().is_some_and(|stored| stored.plan);
    let conversation = stored
        .as_ref()
        .and_then(|stored| stored.snapshot.conversation.clone());
    let mut refused_tools = Vec::new();
    // The calls it let out whose results its chain holds: an earlier claimer
    // sent the call that asked, and stopped before the run went on (#435,
    // criterion 14).
    let answered: BTreeSet<u64> = crate::recorded::let_out(chain.entries())
        .into_iter()
        .filter(|(_, answered)| *answered == crate::recorded::Answered::Known)
        .map(|(seq, _)| seq)
        .collect();
    if let Some(approver) = calls.approver() {
        let engine = approver.engine();
        let now = suspensions.now_ms();
        // Any earlier claimer may have journaled the answers already (H): a
        // script's, which leaves the row taken, and a one-call run's, which
        // gives it back untaken after journaling its request's answer. So
        // each answer is journaled once, whatever the row says (item 4 of
        // the architect's read of #396 at `e838de3c`). The run's chain is
        // read once for the row, a batch's too (EXE-006), and asked for
        // each request.
        let recorded = chain.approvals();
        let holds = |id: &str| recorded.contains(id);
        for Waits {
            approval_id: id,
            sequence,
        } in waits
        {
            let id = id.as_str();
            // Its call was sent and answered: nothing is journaled of it
            // and no denial counted (#435, criterion 14).
            if !plan && answered.contains(sequence) {
                continue;
            }
            // The tool a call's refusal counts one denial of, once the run's
            // end is recorded. A plan's counts at its record, of the plan's
            // first site that asks ([`count_plan_answer`]; ruling 3 on the
            // merge of #288 into #291).
            let tool = |request: &callgate_journal::ApprovalRow| {
                request.items.first().map(|item| item.tool.clone())
            };
            // A row that cannot be read ends by its columns (#588). A
            // plan's is not claimed or counted: only the row knew its tool,
            // and its record says so. A store that cannot expire it leaves
            // the run to its lease, as for a plan that reads; a call's
            // refusal stands, as for a call that reads.
            let mut read = match engine.find(id).await {
                Ok(Some(Found::Unreadable(request))) => {
                    let tool = (!plan)
                        .then(|| called_tool(chain.entries(), *sequence))
                        .flatten();
                    let state = match end_unreadable(engine, run_id, id, &request, tool).await {
                        Ok(state) => state,
                        Err(error) => {
                            tracing::warn!(run_id, approval_id = id, error = %error, "an approval request could not be expired");
                            ApprovalState::Pending
                        }
                    };
                    match state {
                        ApprovalState::Pending if plan => {
                            calls.release(run_id, claim);
                            return Some(error_result(&store_unavailable(run_id)));
                        }
                        ApprovalState::Denied if plan => refusal = Refusal::Denied,
                        ApprovalState::Approved if plan => refusal = Refusal::Unused,
                        ApprovalState::Pending | ApprovalState::Denied | ApprovalState::Expired => {
                            refused_tools.extend(tool.map(str::to_owned));
                        }
                        ApprovalState::Approved | ApprovalState::Closed => {}
                    }
                    continue;
                }
                Ok(Some(Found::Read(request))) => Ok(Some(*request)),
                Ok(None) => Ok(None),
                Err(error) => Err(error),
            };
            // A plan's request still pending past its expiry: expired here,
            // its record journaled by the expiry, and counted by the
            // request's `counted` mark; or, when the expiry did not take
            // effect here, read again and ended as it was decided (item 4
            // of the delta read of #444 at `4d07f52c`). A store that
            // cannot expire it gives up, as a plan that cannot be claimed
            // does.
            if plan
                && let Ok(Some(request)) = &read
                && request.state == ApprovalState::Pending
            {
                hold_if_asked("expiry_read").await;
                match engine.expire(id, now).await {
                    Ok(true) => {
                        let expired = match engine.row(id).await {
                            Ok(Some(expired)) => expired,
                            Ok(None) => {
                                tracing::warn!(
                                    run_id,
                                    approval_id = id,
                                    "an expired plan's request is gone from the store"
                                );
                                calls.release(run_id, claim);
                                return Some(error_result(&store_unavailable(run_id)));
                            }
                            Err(error) => {
                                tracing::warn!(run_id, error = %error, "an expired plan's request cannot be read");
                                calls.release(run_id, claim);
                                return Some(error_result(&store_unavailable(run_id)));
                            }
                        };
                        if let Err(error) = count_plan_answer(
                            calls,
                            engine,
                            run_id,
                            conversation.as_deref(),
                            &expired,
                        )
                        .await
                        {
                            calls.release(run_id, claim);
                            return Some(error_result(&error));
                        }
                        continue;
                    }
                    Ok(false) => read = engine.row(id).await,
                    Err(error) => {
                        tracing::warn!(run_id, error = %error, "a plan's request could not be expired");
                        calls.release(run_id, claim);
                        return Some(error_result(&store_unavailable(run_id)));
                    }
                }
            }
            match read {
                // Closed: no decision was made on it, so it is journaled
                // and counted by no path (item 1 of the delta read of #466
                // at `b757a8dd`). A run with a closed request ends
                // `request_missing` ([`standing`]), so none is found here
                // but by a store changed meanwhile.
                Ok(Some(request)) if request.state == ApprovalState::Closed => {}
                // A plan's request still pending once its expiry did not
                // take effect: its row was changed in the store.
                Ok(Some(request)) if plan && request.state == ApprovalState::Pending => {
                    tracing::warn!(
                        run_id,
                        approval_id = id,
                        "a plan's request is still pending past its expiry"
                    );
                    calls.release(run_id, claim);
                    return Some(error_result(&store_unavailable(run_id)));
                }
                // Past its expiry, a call's request is expired here, and its
                // refusal counts at the run's end.
                Ok(Some(request)) if request.state == ApprovalState::Pending => {
                    hold_if_asked("expiry_read").await;
                    if let Err(error) = engine.expire(id, now).await {
                        tracing::warn!(run_id, error = %error, "an approval request could not be expired");
                    }
                    refused_tools.extend(tool(&request));
                }
                Ok(Some(request)) => {
                    if plan {
                        // Decided after the sweep or the resume read it
                        // past its expiry: it ends as it was decided, a
                        // denial as denied, an approval as approved and
                        // left unused, never as an expiry nobody answered
                        // (item 3 of the delta read of #444 at `e1aa31fa`).
                        match request.state {
                            ApprovalState::Denied => refusal = Refusal::Denied,
                            ApprovalState::Approved => refusal = Refusal::Unused,
                            ApprovalState::Pending
                            | ApprovalState::Expired
                            | ApprovalState::Closed => {}
                        }
                        match engine.claim_plan(id).await {
                            // Claimed here, or by its earlier claimer, which
                            // stopped before the run's end or ended the run
                            // on its expiry, journaled with no claim: this
                            // one ends it, with the answer journaled once
                            // (H).
                            Ok(claimed) if claimed || again => {
                                journal_decided_once(engine, &request, now, holds(id)).await;
                            }
                            Ok(_) => {
                                let removed = suspensions.remove(run_id, &held).await;
                                if removed.is_err() {
                                    // The row is there, and its plan's run
                                    // is another's: untaken again, so the
                                    // next claimer comes here too and never
                                    // ends that run as one it claims again
                                    // (item 7 of the architect's 8088191475
                                    // on #519).
                                    suspensions.give_back(run_id, &held).await;
                                }
                                calls.release(run_id, claim);
                                return match removed {
                                    Ok(true) => Some(error_result(&plan_claimed(run_id, id))),
                                    Ok(false) => None,
                                    Err(_) => Some(error_result(&store_unavailable(run_id))),
                                };
                            }
                            Err(error) => {
                                tracing::warn!(run_id, error = %error, "a plan could not be claimed");
                                calls.release(run_id, claim);
                                return Some(error_result(&store_unavailable(run_id)));
                            }
                        }
                        // A plan's answer counts by the request's `counted`
                        // mark, once its record is in the run's chain (the
                        // delta read of #444), never again at
                        // `run_finished`.
                        if let Err(error) = count_plan_answer(
                            calls,
                            engine,
                            run_id,
                            conversation.as_deref(),
                            &request,
                        )
                        .await
                        {
                            calls.release(run_id, claim);
                            return Some(error_result(&error));
                        }
                        continue;
                    }
                    journal_decided_once(engine, &request, now, holds(id)).await;
                    if matches!(
                        request.state,
                        ApprovalState::Denied | ApprovalState::Expired
                    ) {
                        refused_tools.extend(tool(&request));
                    }
                }
                // A plan's request that cannot be read, at the first read
                // or once its expiry did not take effect: nothing is
                // journaled, counted or ended, and the run is left to its
                // lease, as when the expiry cannot be made (item 1 of the
                // delta read of #444 at `e1aa31fa`). Ended here, its answer
                // could never be counted: no later claimer counts after
                // `run_finished`.
                Err(error) if plan => {
                    tracing::warn!(run_id, approval_id = id, error = %error, "a plan's request cannot be read");
                    calls.release(run_id, claim);
                    return Some(error_result(&store_unavailable(run_id)));
                }
                _ => {}
            }
        }
        approval_journaled(calls.journal(), run_id).await;
    }
    // A call the run let out with no known outcome comes before the refusal
    // (#478): the refusal says nothing ran, and a caller that believes it
    // may send the call again. Read from the chain the claim read.
    if let Some((seq, answered)) = crate::recorded::first_unsettled(chain.entries()) {
        tracing::warn!(
            run_id,
            seq,
            "a refused stored run let out a call with no known outcome; it ends unknown_outcome"
        );
        crate::approvals::terminal::hold_if_asked("run_ending").await;
        let end = ClaimedEnd {
            error: unsettled_error(run_id, stored.as_ref(), chain.entries(), seq),
            code: ErrorCode::UnknownOutcome,
            at: (seq, None),
            unsettled: Some((seq, answered)),
            refused_tools,
            conversation,
            again: None,
        };
        let answer = finish_claimed(calls, suspensions, &taken, claim, end, answering).await;
        calls.release(run_id, claim);
        return answer;
    }
    // The call a request of the run is for was sent, and its result is in
    // the chain: the request was answered, so a refusal, which says the call
    // was not made, would be false. The run sent a call and its answer was
    // never given (the architect's ruling on #435, criterion 14).
    if let Some(wait) = waits
        .iter()
        .find(|wait| !plan && answered.contains(&wait.sequence))
    {
        let seq = wait.sequence;
        tracing::warn!(
            run_id,
            seq,
            "a stored run whose request is refused holds its call's result; it ends unknown_outcome"
        );
        crate::approvals::terminal::hold_if_asked("run_ending").await;
        let first = answered.first() == Some(&seq);
        let tool = tool_of(chain.entries(), seq);
        let code = ErrorCode::UnknownOutcome;
        let end = ClaimedEnd {
            error: ended_after_sending(run_id, code.as_str(), (seq, first), tool),
            code,
            at: (seq, None),
            unsettled: None,
            refused_tools,
            conversation,
            again: None,
        };
        let answer = finish_claimed(calls, suspensions, &taken, claim, end, answering).await;
        calls.release(run_id, claim);
        return answer;
    }
    let waited_for = if plan {
        WaitedFor::Plan
    } else if is_call_row(suspensions, row) {
        WaitedFor::Call
    } else {
        WaitedFor::Script {
            several: waits.len() > 1,
        }
    };
    let refused = Rebuilt::refused(run_id, approval_id, refusal, waited_for);
    let answer = refused.answer();
    // Its earlier claimer may hold the row again by now: this claimer then
    // ends nothing (rule 3 of B of the architect's review of #396).
    crate::approvals::terminal::hold_if_asked("run_ending").await;
    if !suspensions.still_holds(run_id, &held).await {
        tracing::warn!(
            run_id,
            "another claim took the run before its end; it is not ended here"
        );
        calls.release(run_id, claim);
        return None;
    }
    crate::approvals::terminal::hold_if_asked("claim_held").await;
    let code = refusal.code().as_str();
    // What a replay serves (F4 of the design review of #291): the call
    // whose refusal ends the run ends it there, and the batch's other
    // waiting calls were never answered. A run that waited for its plan
    // made no call, so it records none (#397).
    // One an earlier claimer of this end journaled gets no second result.
    let entries = chain.entries();
    let has_result = |seq: u64| {
        entries.iter().any(|entry| {
            entry.kind == callgate_journal::EntryKind::Result
                && entry.data["sequence"].as_u64() == Some(seq)
        })
    };
    for wait in waits
        .iter()
        .filter(|wait| !plan && !has_result(wait.sequence))
    {
        if wait.approval_id == approval_id {
            calls
                .record_refused_end(run_id, wait.sequence, refused.error())
                .await;
        } else {
            calls.abandoned(run_id, wait.sequence, NOT_SENT).await;
        }
    }
    // APP-004: the run ends, and its run grants with it (R3 of the re-check
    // of #289).
    calls.end_run_grants(run_id).await;
    calls
        .journal()
        .run_finished(
            RunFinished::new(run_id, RunEnd::Denied)
                .code(code)
                .cause(code)
                .approval_id(approval_id),
        )
        .await;
    let written = suspensions.end_written(run_id).await;
    calls.release(run_id, claim);
    let stored = match written {
        EndWritten::Stored(stored) => stored,
        EndWritten::NotStored => {
            // As `finish_claimed`: the next claimer of an answered caller
            // ends the run at once; a sweep's row waits for its lease.
            if answering {
                suspensions.end_lease(run_id, &held).await;
            }
            return Some(answer);
        }
        // Another claim took the run while its end was written: the store
        // took none of it.
        EndWritten::Lost => return None,
    };
    for tool in &refused_tools {
        calls
            .count_stored_denial(run_id, conversation.as_deref(), tool)
            .await;
    }
    if answering {
        // A row that stays is found ended by its next claimer.
        let _ = suspensions.remove(run_id, &held).await;
    } else {
        // Nobody was answered (a sweep): the refusal is kept, sealed, for
        // the first caller answered with it, the script's resubmission
        // among them, for `[taint] conversation_ttl`, so the model learns
        // that a person said no (point 3 of the re-check of #368; ruling 2
        // on #291's merge of #417). The script key stays.
        let kept = Kept::again(&refused, Vec::new(), kept_for);
        suspensions
            .keep_answer(run_id, &row.user, &held, &kept, &stored)
            .await;
    }
    Some(answer)
}

/// `approval_denied` or `approval_expired`, for a one-call run (#390)
/// whose request refused its call (D of the architect's review of #396):
/// its run ended there, and the call was not made. Kept on the run for
/// every later resume, whatever surface it comes from, so it names the
/// same call again, which resumes a one-call run on every surface, and not
/// `resume_run`.
pub(crate) fn call_refused(run_id: &str, approval_id: &str, refusal: Refusal) -> ModelError {
    let (how, reason, next) = match refusal {
        Refusal::Denied => (
            "which the person asked denied",
            "The approver refused the call.",
            "Do not retry this call; ask the user.",
        ),
        Refusal::Expired => (
            "which expired before anyone answered it",
            "Pending approvals fail closed.",
            "Do not retry on your own; ask the user to approve the call or to make it. The same \
             call made again asks for approval again.",
        ),
        Refusal::Unused => (
            "which was approved, but the call was not resumed before the approval expired",
            "An approval is used only when the call is resumed, and this one expired first.",
            "Do not retry on your own; ask the user. The same call made again asks for approval \
             again, and once that is approved, the same call made again sends it.",
        ),
    };
    ModelError::new(
        refusal.code(),
        format!(
            "The call of run {run_id} waited for approval {approval_id}, {how}, so it was not \
             made."
        ),
        reason,
        next,
    )
    .details(json!({"run_id": run_id, "approval_id": approval_id}))
}

/// `approval_denied` or `approval_expired`, for a stored run whose request
/// refused its call: the run ended there, unreplayed, and its call was not
/// made. `several`: the run waited on several calls of one batch, each
/// refused (K4 of the review of #285), and calls gathered with them may
/// have run.
pub(crate) fn run_refused(
    run_id: &str,
    approval_id: &str,
    refusal: Refusal,
    several: bool,
) -> ModelError {
    let (how, reason, next) = match (refusal, several) {
        (Refusal::Denied, false) => (
            "which the person asked denied",
            "The approver refused the call, so it was not made, and nothing after it ran.",
            "Do not retry this call; ask the user.",
        ),
        (Refusal::Denied, true) => (
            "which the person asked denied",
            "The approver refused every call the run waited on, so none of them was made; \
             calls gathered with them may have run, and nothing after them did.",
            "Do not retry these calls; ask the user.",
        ),
        (Refusal::Expired, false) => (
            "which expired before anyone answered it",
            "Pending approvals fail closed: the call that asked was not made, and nothing after \
             it ran.",
            "Do not retry on your own; ask the user to approve the call or to make it, then run \
             the script again.",
        ),
        (Refusal::Expired, true) => (
            "which expired before anyone answered it",
            "Pending approvals fail closed: none of the calls the run waited on was made; calls \
             gathered with them may have run, and nothing after them did.",
            "Do not retry on your own; ask the user to approve the calls or to make them, then \
             run the script again.",
        ),
        (Refusal::Unused, false) => (
            "which was approved, but the run was not resumed before the approval expired",
            "An approval is used only when the run resumes, and this one expired first: the call \
             that asked was not made, and nothing after it ran.",
            "Do not retry on your own; ask the user to approve the call again or to make it, \
             then run the script again, and call `resume_run` as soon as it is approved.",
        ),
        (Refusal::Unused, true) => (
            "which was approved, but the run was not resumed before the approval expired",
            "An approval is used only when the run resumes, and every request the run waited on \
             expired, answered or not, before it did: none of those calls was made; calls \
             gathered with them may have run, and nothing after them did.",
            "Do not retry on your own; ask the user to approve the calls again or to make them, \
             then run the script again, and call `resume_run` as soon as all are approved.",
        ),
    };
    ModelError::new(
        refusal.code(),
        format!("Run {run_id} waited for approval {approval_id}, {how}, so the run ended."),
        reason,
        next,
    )
    .details(json!({"run_id": run_id, "approval_id": approval_id}))
}

/// `approval_denied` or `approval_expired`, for a run stored while it
/// waited for its plan (#397), whose plan request `approval_id` refused it:
/// the script was not run.
pub(crate) fn plan_wait_refused(run_id: &str, approval_id: &str, refusal: Refusal) -> ModelError {
    let answer = match refusal {
        Refusal::Denied => PlanAnswer::Denied {
            approval_id: approval_id.to_owned(),
        },
        Refusal::Expired => PlanAnswer::Expired {
            approval_id: approval_id.to_owned(),
        },
        Refusal::Unused => {
            return ModelError::new(
                ErrorCode::ApprovalExpired,
                "The script was not run: its plan was approved, but the run was not continued \
                 before the approval expired.",
                "An approval is used only when the run goes on, and this one expired first.",
                "Do not run it again on your own; ask the user, and call `resume_run` as soon as \
                 a new plan is approved.",
            )
            .details(json!({"run_id": run_id, "approval_id": approval_id}));
        }
    };
    plan_refused(run_id, &answer)
}

/// A run claimed from the store: a one-call run's row, or a script's run
/// and the pool it replays in.
pub(crate) enum Claimed {
    /// A one-call run's row (#390): its call is sent with no worker.
    Call(Taken),
    /// A script's run, with the pool its replay runs in: an error when
    /// none could be had, for a run claimed only to end it because one of
    /// its requests has no approval row (item 9 of the review of #466).
    Script {
        /// [`Taken::again`]: whether it was claimed before, and that
        /// claim's lease passed with no answer, so its claimer stopped
        /// mid-way (A2 of the review of #280).
        taken: Taken,
        pool: Result<WorkerPool, ModelError>,
    },
}

/// The answer to a resume of run `row` from `from`, claimed by its live run
/// or another resume, at `now_ms`: the run's final answer once it has one
/// ([`answer_kept`], so a refusal a sweep kept is given once, and an answer
/// that does not open is `journal_error` as at a resume's first read), or,
/// while the claim's lease holds, `run_resuming`, retryable after the lease
/// (A2 of the review of #280). It never says the run waits for a person:
/// its request was answered. The final answer carries the run's output, so
/// the taint kept with it joins `from`'s conversations first (GAT-005; J1
/// of the delta re-review of #281).
pub(crate) async fn claimed(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    now_ms: u64,
    from: &CallContext,
) -> CallToolResult {
    if row.answer.is_some() {
        return answer_kept(calls, suspensions, row, from).await;
    }
    still_resuming(suspensions, row, now_ms)
}

/// Lets go of what this process keeps for run `run_id` under `claim`, its
/// caller's, which stops running the run here with no record that says so
/// ([`Calls::release`]; F and N4 of the architect's reviews of #396, ruling
/// 4 on B1 of the review at `34b9457c`): its conversations' entry, its
/// mark, its taint and plan, its telemetry span, ended, and the journal
/// writer's state, once what is queued is written. Always, whatever the
/// run's row says (rule 3 of C of the review at `d3c445c1`): what a newer
/// claim of this process keeps for the run is that claim's, and this one
/// takes none of it. Journals nothing.
pub(crate) fn let_go(calls: &Calls, run_id: &str, claim: Option<ClaimToken>) {
    calls.release(run_id, claim);
}

/// What a script's claimer of run `run_id` that holds its row as `held`,
/// with the claim's lease `lease_until_ms`, does when no worker was free
/// by its start-by instant and it did not start the run (L of the
/// architect's review of #396 at `721a8899`; finding 1 of the read at
/// `178378a6`): its records of the run are stored first, so the next
/// claimer, in any process, reads every one (#383, criterion 3); then it
/// ends its claim at once, the row still taken
/// ([`Suspensions::end_lease`]), lets go of what this process keeps for
/// the run under its claim, and answers `run_resuming`. Records not all
/// stored, or a claim it no longer holds, leave the row to its lease, and
/// the answer names the time left on it.
async fn not_started_here(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    held: &RowHold,
    lease_until_ms: u64,
) -> CallToolResult {
    let stored = match calls.journal().flush_run(run_id).await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                run_id,
                error = %error,
                "a run not started was not given back, as its records were not all stored: it is free once its claim's lease passed",
            );
            false
        }
    };
    let given = match held.held() {
        Some(claim) if stored => suspensions.end_lease(run_id, &claim).await,
        _ => false,
    };
    let_go(calls, run_id, held.claim());
    let left = if given {
        0
    } else {
        lease_until_ms.saturating_sub(suspensions.now_ms())
    };
    error_result(&crate::suspend::not_started(run_id, left))
}

/// What the claimer of stored run `run_id`, which holds its row as `held`
/// under `claim`, does when the plan it took up was not read again
/// (`continue_plan`; #567, the architect's ruling 8102432248), as a
/// claimer with no worker does ([`not_started_here`]): it has journaled
/// the plan's answer and counted it, so its records of the run are stored
/// first, and the next claimer reads them and journals neither again; then
/// it ends its claim at once, the row still taken
/// ([`Suspensions::end_lease`]), lets go of what this process keeps for
/// the run, and answers `run_resuming` with no wait (or, once `serve`
/// stops, `executor_unavailable`). Records not all stored, or a claim it
/// no longer holds, leave the row to its lease, and the answer names the
/// time left on it.
async fn unread_here(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    held: &callgate_journal::Held,
    claim: Option<ClaimToken>,
    unread: crate::plan::Unread,
) -> CallToolResult {
    let stored = match calls.journal().flush_run(run_id).await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(
                run_id,
                error = %error,
                "a run whose plan was not read again was not given back, as its records were not all stored: it is free once its claim's lease passed",
            );
            false
        }
    };
    let given = stored && suspensions.end_lease(run_id, held).await;
    let_go(calls, run_id, claim);
    let left = if given {
        0
    } else {
        held.lease_until_ms.saturating_sub(suspensions.now_ms())
    };
    let again = format!("Call `resume_run` with run_id \"{run_id}\" again");
    error_result(&crate::plan::unread_again(run_id, unread, left, &again))
}

/// Ends once `serve`'s clock is past `at_ms`. The clock is read again at
/// least every quarter of a second, so a clock moved meanwhile (the test
/// clock) is seen: the wait is bounded by that instant, with no timer of
/// its own (L of the architect's review of #396 at `721a8899`).
async fn past_ms(suspensions: &Suspensions, at_ms: u64) {
    loop {
        let now = suspensions.now_ms();
        if now > at_ms {
            return;
        }
        tokio::time::sleep(Duration::from_millis((at_ms - now).clamp(1, 250))).await;
    }
}

/// Whether the claimer of `row`, as its claim returned it, may journal its
/// run's end now (rule 3 of B of the architect's review of #396):
/// [`Suspensions::still_holds`], after the test stage `run_ending`.
///
/// The test stage `claim_held` holds a claimer whose check said yes, before
/// it journals its end (window (b) of C of the architect's review of #396
/// at `d3c445c1`).
pub(crate) async fn ending(suspensions: &Suspensions, row: &SuspendedRow) -> bool {
    still_ending(suspensions, &row.run_id, &row.held()).await
}

/// [`ending`], for the claim `held` of run `run_id`'s row.
async fn still_ending(
    suspensions: &Suspensions,
    run_id: &str,
    held: &callgate_journal::Held,
) -> bool {
    crate::approvals::terminal::hold_if_asked("run_ending").await;
    let holds = suspensions.still_holds(run_id, held).await;
    if holds {
        crate::approvals::terminal::hold_if_asked("claim_held").await;
    }
    holds
}

/// The answer of a claimer of run `run_id` whose claim another claim took
/// before its end (rule 3 of B of the architect's review of #396): it
/// journaled no end, and lets go of what it keeps here under `claim`,
/// whatever the row says (rule 3 of C of the review at `d3c445c1`), so it
/// answers as a resume from `from` is answered while that claim runs the
/// run: its end once kept, or `run_resuming`.
pub(crate) async fn lost_claim(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    claim: Option<ClaimToken>,
    from: &CallContext,
) -> CallToolResult {
    tracing::warn!(
        run_id,
        "another claim took the run before its end; this claimer ends nothing"
    );
    let_go(calls, run_id, claim);
    match suspensions.peek(run_id).await {
        Ok(Some(row)) => claimed(calls, suspensions, &row, suspensions.now_ms(), from).await,
        Ok(None) => ended_answer(calls, run_id)
            .await
            .unwrap_or_else(|| error_result(&unknown_run())),
        // The run is there, for all this process knows.
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            error_result(&store_unavailable(run_id))
        }
    }
}

/// The answer to a resume of run `row`, found claimed: [`claimed`]'s,
/// once any end of the run under way in this process is done
/// ([`after_ending_here`]). Without the wait it
/// would answer `run_resuming`, naming another process, while its
/// answer is a moment away (the stress run of #291 at `8f871d14`).
async fn answer_claimed(
    calls: &Calls,
    suspensions: &Suspensions,
    row: SuspendedRow,
    from: &CallContext,
) -> CallToolResult {
    hold_if_asked("answer_claimed").await;
    match after_ending_here(calls, suspensions, row).await {
        Ok(row) => claimed(calls, suspensions, &row, suspensions.now_ms(), from).await,
        Err(answer) => answer.unwrap_or_else(|| error_result(&unknown_run())),
    }
}

/// Run `row`, read as claimed, as it is once any end of it under way in
/// this process is done. The claim may be this process's sweep, a
/// resume or a `requestState` retry ending the run on its request's
/// refusal ([`end_refused`] marks it): the caller waits for that end, at
/// most until the claim's lease. A claim of another process, or of a
/// replay here, is not waited for. The row is read again either way (F4
/// of the review of the race fixes on #291): an end that finished
/// between the first read and the wait left no mark to wait for, and
/// the row first read would be stale. `Ok` with the row as it is now,
/// or as read when it has an answer (an ended run); `Err` once the row
/// is gone, with the run's end as its journal has it (`None` when it
/// has none), or with `store_unavailable`.
///
/// An end here marks itself, then claims the run, so it can begin
/// between the wait and the second read: a sweep this caller's own
/// decline woke, while the row first read was a stopped claimer's,
/// whose past lease made the wait none (#219). The second read then
/// finds the run claimed under a newer lease with no answer: the caller
/// goes round once more, at most until that lease, whether or not an end
/// is still under way here. An end that finished between the read and
/// now is read then; with no end here, the wait returns at once (F3 of
/// the review of #444).
async fn after_ending_here(
    calls: &Calls,
    suspensions: &Suspensions,
    row: SuspendedRow,
) -> Result<SuspendedRow, Option<CallToolResult>> {
    if row.answer.is_some() {
        return Ok(row);
    }
    let run_id = row.run_id.clone();
    let mut until = row.lease_until_ms;
    let mut first = true;
    loop {
        suspensions.ended_here(&run_id, until).await;
        let row = match suspensions.peek(&run_id).await {
            Ok(Some(row)) => row,
            Ok(None) => return Err(ended_answer(calls, &run_id).await),
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a stored run cannot be read");
                return Err(Some(error_result(&store_unavailable(&run_id))));
            }
        };
        hold_if_asked("ending_peeked").await;
        if first && row.taken && row.answer.is_none() && row.lease_until_ms > until {
            first = false;
            until = row.lease_until_ms;
            continue;
        }
        return Ok(row);
    }
}

/// [`after_ending_here`], for a `requestState` retry, which also waits for
/// an end another process makes (#630; the ruling 8145181558). The retry's
/// client is owed the refusal it brought, and that end is a moment away. It
/// marks nothing here, so the row is read again ([`read_while`]).
///
/// Waited for is a claim in force on a row whose every request refused its
/// call: its claimer ends the run on that refusal. A script waiting for its
/// plan, and a one-call run, end so under their own call's claim too. The
/// one claim that is no end is a live script's, on the row of a call it
/// asked for: it goes on with the denial, so it is not waited for while its
/// row's hold says that it may run. An approval that expired unused is not either, since the
/// claimer may have taken it in time and run the script. Past the bound the
/// row is still claimed, and its caller answers with `run_resuming`.
async fn after_ending(
    calls: &Calls,
    suspensions: &Suspensions,
    row: SuspendedRow,
    time: &mut RetryWait,
) -> Result<SuspendedRow, Option<CallToolResult>> {
    let row = after_ending_here(calls, suspensions, row).await?;
    let Some(approver) = calls.approver() else {
        return Ok(row);
    };
    let request = row.approval_id.clone();
    let claimed = |row: &SuspendedRow| {
        row.approval_id == request
            && row.answer.is_none()
            && suspensions.claim_holds(row, suspensions.now_ms())
    };
    let now = suspensions.now_ms();
    let Ok(stored) = suspensions.open(&row) else {
        return Ok(row);
    };
    let script_runs =
        !stored.plan && stored.snapshot.call.is_none() && suspensions.may_run(&row, now);
    if !claimed(&row)
        || script_runs
        || !matches!(
            standing(approver, &stored.waits(), now).await,
            Ok(Standing::Refused(_, Refusal::Denied | Refusal::Expired))
        )
    {
        return Ok(row);
    }
    let run_id = row.run_id.clone();
    match read_while(suspensions, time.until(approver), row, claimed).await {
        Ok(Some(row)) => Ok(row),
        Ok(None) => Err(ended_answer(calls, &run_id).await),
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            Err(Some(error_result(&store_unavailable(&run_id))))
        }
    }
}

/// For a `requestState` retry of request `approval_id`
/// ([`retried_row`], [`take_retried`]) that lost the claim of run `run_id` to
/// another claimer: what a `resume_run` gets then. Once any end of the
/// run under way here is done: the run's end when its row is gone, or
/// the refusal its row keeps, given once ([`retry_kept`];
/// item 1 of the review of #291's merge of #417), never
/// `approval_pending`; `run_resuming` while the row is still claimed
/// with no answer and still waits on `approval_id` ([`retried`]); and
/// `None` otherwise (the retry is told how its request was decided).
async fn retry_lost_claim(
    calls: &Calls,
    suspensions: &Suspensions,
    run_id: &str,
    approval_id: &str,
    time: &mut RetryWait,
) -> Option<CallToolResult> {
    let row = match suspensions.peek(run_id).await {
        Ok(Some(row))
            if row.taken
                && row.answer.is_none()
                && retried(suspensions, &row, approval_id).is_some() =>
        {
            row
        }
        Ok(Some(row)) => {
            return retry_kept(calls, suspensions, &row, approval_id).await;
        }
        Ok(None) => return ended_answer(calls, run_id).await,
        Err(error) => {
            tracing::warn!(run_id, error = %error, "a stored run cannot be read");
            return Some(error_result(&store_unavailable(run_id)));
        }
    };
    match after_ending(calls, suspensions, row, time).await {
        Ok(row)
            if row.taken
                && row.answer.is_none()
                && retried(suspensions, &row, approval_id).is_some() =>
        {
            Some(still_resuming(suspensions, &row, suspensions.now_ms()))
        }
        Ok(row) => retry_kept(calls, suspensions, &row, approval_id).await,
        Err(answer) => answer,
    }
}

/// For a `requestState` retry of request `approval_id`: the refusal run
/// `row` keeps, when a sweep kept one and the retry names one of the
/// run's requests ([`retried`]: the user and the request checked on
/// this row, N1 of the re-check at `da99bf61`), given once as
/// [`answer_kept`] gives it (item 1 of the review of
/// #291's merge of #417). `None` for any other row: no answer, or a
/// finished run's (the retry is told how its request was decided).
async fn retry_kept(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    approval_id: &str,
) -> Option<CallToolResult> {
    retried(suspensions, row, approval_id)?;
    suspensions
        .answer_of(row)
        .filter(|kept| kept.given_once_until().is_some())?;
    Some(answer_kept(calls, suspensions, row, &CallContext::new()).await)
}

/// What the end of run `run_id`, whose verified chain is `entries`, says to
/// a retry that answered its request `approval_id` (#435, part 4). `None`
/// for a run that went on with the request's decision ([`went_on`]): how the
/// request was decided is the retry's answer, whatever ended the run later,
/// asked first here as with the run's row (C of the architect's 8085417356
/// on #519). Else the refusal the journal can give again
/// ([`ended_answer_in`]), `unknown_outcome` for one that let a call out
/// ([`ended_unkept`]), or `unknown_run`, as the claimer that found the end
/// answered ([`claimed_chain`]).
fn end_says(
    run_id: &str,
    approval_id: &str,
    entries: &[callgate_journal::Entry],
) -> Option<CallToolResult> {
    if went_on(approval_id, entries) {
        return None;
    }
    if let Some(refused) = ended_answer_in(run_id, entries) {
        return Some(refused.answer());
    }
    Some(error_result(
        &ended_unkept(run_id, entries, None).unwrap_or_else(unknown_run),
    ))
}

/// Whether the run whose chain is `entries` went on with how request
/// `approval_id` was decided, so that is what a later retry is told: the
/// run took the answer (its `approval` record) and
///
/// - the request was its plan's, and the script ran under it: a `running`
///   state follows the record; or
/// - a call was decided under it: that `decision` names it.
///
/// Not for a request that ended the run, which its `run_finished` names:
/// the end is what a retry is told. The record alone does not say that the
/// run went on. A resumed run journals each answer before it replays
/// (#427), and may then end before the call that asked, as one that
/// diverged does; a plan's is journaled before the checks that end the run
/// with nothing run, as for a plan that changed (8083933200 and 8083969774
/// on #519).
fn went_on(approval_id: &str, entries: &[callgate_journal::Entry]) -> bool {
    use callgate_journal::EntryKind;
    let of_it = |kind: EntryKind| {
        entries
            .iter()
            .position(|entry| entry.kind == kind && entry.data["approval_id"] == approval_id)
    };
    let Some(at) = of_it(EntryKind::Approval) else {
        return false;
    };
    if of_it(EntryKind::RunFinished).is_some() {
        return false;
    }
    let ran = entries[at].data["kind"] == "plan"
        && entries[at..].iter().any(|entry| {
            entry.kind == EntryKind::RunState
                && entry.data["state"] == RunStateKind::Running.as_str()
        });
    ran || of_it(EntryKind::Decision).is_some()
}

/// [`Resume::own_end`]: what the end of run `run_id`, which waited on
/// request `approval_id`, says to a retry on that request, when it is not
/// how the request was decided (#435, part 4; item 5 of 8083933200 on
/// #519): the answer the run keeps on its row for every asker, or, with no
/// row or none such, what its chain says ([`end_says`]). A refusal kept for
/// its first asker is read from the chain too, and stays on the row for
/// that asker. `None` for a run that went on with the decision ([`went_on`]),
/// that has not ended, or that is not the caller's, and when the row cannot
/// be read: the retry is told how its request was decided. A journal that
/// cannot be read or does not verify answers as for any ended run.
///
/// [`Resume::own_end`]: crate::approvals::Resume::own_end
pub(crate) async fn own_end(
    calls: &Calls,
    run_id: &str,
    approval_id: &str,
    from: &CallContext,
) -> Option<CallToolResult> {
    let suspensions = calls.suspensions()?;
    if !is_run_id(run_id) {
        return None;
    }
    let row = suspensions
        .peek(run_id)
        .await
        .map_err(|error| tracing::warn!(run_id, error = %error, "a stored run cannot be read"))
        .ok()?;
    let mut own = None;
    if let Some(row) = row {
        retried(suspensions, &row, approval_id)?;
        let kept = suspensions
            .answer_of(&row)
            .filter(|kept| kept.given_once_until().is_none());
        if let Some(kept) = kept {
            let code = kept
                .answer
                .structured_content
                .as_ref()
                .and_then(|content| content["code"].as_str());
            if code == Some(ErrorCode::UnknownOutcome.as_str()) {
                return Some(answer_kept(calls, suspensions, &row, from).await);
            }
            own = Some(row);
        }
    }
    match read_end(calls.journal(), run_id).await {
        EndRead::Ended(entries) => match own {
            Some(_) if went_on(approval_id, &entries) => None,
            Some(row) => Some(answer_kept(calls, suspensions, &row, from).await),
            None => end_says(run_id, approval_id, &entries),
        },
        EndRead::None => None,
        EndRead::Unread(error) => {
            tracing::warn!(run_id, error = %error, "a run's journal cannot be read");
            Some(error_result(&store_unavailable(run_id)))
        }
        EndRead::Broken { .. } => {
            tracing::warn!(run_id, "a run's journal does not verify");
            Some(error_result(&crate::recorded::unresumable(run_id)))
        }
    }
}

/// The answer run `row` keeps, to a caller answered with it: `from`'s
/// `resume_run` or join, the run's own caller, or a `requestState`
/// retry (with no conversation of its own). A finished run's final
/// answer stays, for every later caller. A refusal a sweep kept,
/// answering nobody, is given once (ruling 2 on #291's merge of #417):
/// this caller takes it by compare-and-set and the row goes, so the
/// same script sent again starts a new run; a caller that loses the
/// take gets the run's end from its journal, as every later
/// `resume_run` does. `journal_error` when the answer does not open
/// (`state_unreadable`), or when the store cannot take it.
async fn answer_kept(
    calls: &Calls,
    suspensions: &Suspensions,
    row: &SuspendedRow,
    from: &CallContext,
) -> CallToolResult {
    // The call's answer is the run's end, not `approval_pending`: a
    // call that noted a stored wait takes the note back, so the retry
    // that carried a refusal gets this answer (A of the rulings on the
    // tester's list for #431).
    if let Some(waits) = from.stored_waits() {
        waits.ended();
    }
    let run_id = row.run_id.as_str();
    let (Some(sealed), Some(kept)) = (row.answer.as_deref(), suspensions.answer_of(row)) else {
        return error_result(&state_unreadable(run_id));
    };
    if kept.given_once_until().is_some() {
        match suspensions.take_kept(run_id, sealed).await {
            Ok(true) => {}
            Ok(false) => {
                return ended_answer(calls, run_id)
                    .await
                    .unwrap_or_else(|| error_result(&unknown_run()));
            }
            Err(error) => {
                tracing::warn!(run_id, error = %error, "a kept refusal could not be taken");
                return error_result(&store_unavailable(run_id));
            }
        }
    }
    calls.deliver_kept(run_id, from, &kept).await
}

/// `run_resuming` for run `row`, claimed and not yet answered, at
/// `now_ms`: retryable once the claim's lease passes. A one-call run's
/// says to make the same call again (D of the architect's review of #396).
fn still_resuming(suspensions: &Suspensions, row: &SuspendedRow, now_ms: u64) -> CallToolResult {
    let left = row.lease_until_ms.saturating_sub(now_ms);
    error_result(&if is_call_row(suspensions, row) {
        resuming_call(&row.run_id, left)
    } else {
        resuming(&row.run_id, left)
    })
}

/// Whether stored run `row` is a one-call run (#390), from its sealed
/// state: a row that does not open is taken as a script's.
fn is_call_row(suspensions: &Suspensions, row: &SuspendedRow) -> bool {
    suspensions
        .open(row)
        .is_ok_and(|stored| stored.snapshot.call.is_some())
}

/// `run_resuming` for stored run `row`, which some process may still run at
/// `now_ms` ([`Suspensions::may_run`]; F2 of the re-check of #291 at
/// `fc0021d5`): retryable after the short wait, or sooner, once the row's
/// wall-time deadline passes. A one-call run's says to make the same call
/// again (D of the architect's review of #396).
fn still_running(suspensions: &Suspensions, row: &SuspendedRow, now_ms: u64) -> CallToolResult {
    let short_wait = u64::try_from(suspensions.short_wait().as_millis()).unwrap_or(u64::MAX);
    let left = row.live_until_ms.saturating_sub(now_ms);
    let retry = if left == 0 {
        short_wait
    } else {
        left.min(short_wait)
    };
    error_result(&if is_call_row(suspensions, row) {
        crate::suspend::still_runs_call(&row.run_id, retry)
    } else {
        crate::suspend::still_runs(&row.run_id, retry)
    })
}

/// Whether `id` has the form of a run id: `run_` and 26 Crockford base32
/// characters (a ULID).
fn is_run_id(id: &str) -> bool {
    id.strip_prefix("run_").is_some_and(|ulid| {
        ulid.len() == 26
            && ulid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b.is_ascii_uppercase() && !b"ILOU".contains(&b)))
    })
}

/// One tool call of a script, as the model sees it in the answer.
#[derive(Debug, Clone)]
struct Summary {
    seq: u64,
    tool: String,
    status: &'static str,
    error_code: Option<&'static str>,
    /// Bytes of what the script got, normalized and redacted (its result's
    /// compact JSON, or a tool error's text), for a call its server answered
    /// (JRN-003): never its content, nor a secret's length.
    size: Option<u64>,
    /// Whether the call may have taken effect though callgate has no
    /// answer for it ([`outcome_unknown`]; ruling 4 on #220's review, and
    /// G1 of the architect's review of #292).
    unknown: bool,
}

impl Summary {
    /// The call as a finished run's `calls` lists it (the `execute_code`
    /// output schema's items).
    fn json(&self) -> Value {
        let mut call = json!({"seq": self.seq, "tool": self.tool, "status": self.status});
        if let (Some(code), Value::Object(fields)) = (self.error_code, &mut call) {
            fields.insert("error_code".into(), json!(code));
        }
        call
    }

    /// The call as a failure's `details.calls` lists it (JRN-003): with the
    /// size of what the script got, when its server answered, and
    /// `"outcome": "unknown"` when it may have taken effect unanswered.
    fn report_json(&self) -> Value {
        let mut call = self.json();
        if let Value::Object(fields) = &mut call {
            if let Some(size) = self.size {
                fields.insert("size".into(), json!(size));
            }
            if self.unknown {
                fields.insert("outcome".into(), json!("unknown"));
            }
        }
        call
    }

    /// Whether the call reached its server and was answered: `ok` or
    /// `tool_error` (ruling 4 on #220's review).
    fn completed(&self) -> bool {
        matches!(self.status, "ok" | "tool_error")
    }

    /// The call as a failure report lists it (JRN-003): its `#<seq>`, tool,
    /// status and code, the answer's size, or that its outcome is unknown.
    fn report_line(&self) -> String {
        let mut line = self.line();
        if let Some(size) = self.size {
            line.push_str(&format!(", {size} bytes"));
        }
        if self.unknown {
            line.push_str(", outcome unknown");
        }
        line
    }

    fn line(&self) -> String {
        match self.error_code {
            Some(code) if code != self.status => {
                format!("#{} {} {} ({code})", self.seq, self.tool, self.status)
            }
            _ => format!("#{} {} {}", self.seq, self.tool, self.status),
        }
    }
}

/// A call is in flight from its call record until it is answered; a call
/// dropped mid-way stays in the map and is abandoned. A call cut off before
/// its record (waiting on an earlier one) was never journaled or sent, so
/// it gets no end (K3 of the review of #285).
impl OnRecord for Host<'_> {
    fn recorded(&self, seq: u64, name: &str) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(seq, name.to_owned());
    }
}

/// Whether a call refused at decision with `code` was refused by a person's
/// answer found in the store, as a resumed call is (`approval_denied`,
/// `approval_expired`): an answer, acted on in `seq` order with the batch's
/// other answers, never a certain denial (R2 of the re-check of #291). A
/// live ask's refusal comes when it is answered, never at decision.
fn answered_before(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::ApprovalDenied | ErrorCode::ApprovalExpired)
}

/// The script's side of the host: its tool calls, as calls of its run, and
/// its reads of the session's stored outputs.
struct Host<'a> {
    calls: &'a Calls,
    run_id: &'a str,
    summary: Mutex<Vec<Summary>>,
    /// Calls made and not answered yet, by sequence number.
    in_flight: Mutex<BTreeMap<u64, String>>,
    /// The calls handed to the dispatcher, by sequence number: one out of
    /// this set when its run ends was decided and never sent (`not_sent`,
    /// R5 of the re-check of #291), and one in it may have reached its
    /// server.
    sent: Mutex<BTreeSet<u64>>,
    outputs: &'a Outputs,
    scope: &'a Scope,
    /// The time the run waits for people, which its wall time does not
    /// count (APP-005).
    pause: PauseClock,
    /// The `execute_code` call the run is, whose client an approval can ask.
    client: &'a CallContext,
    /// The run's denials, counted in `seq` order toward `denials_per_run`
    /// (APP-008).
    denials: Denials,
    /// The sequence numbers whose outcome the host has, and a wake for each
    /// new one: a call waits for every earlier one before it is decided
    /// (EXE-006, ruling 2 on #229).
    settled: Mutex<std::collections::BTreeSet<u64>>,
    settling: tokio::sync::Notify,
    /// The listing the run started with, which its calls look tools up in
    /// (Q2 on #275).
    listing: RunListing,
    /// How the run is stored while it asks, when runs can be (APP-006).
    suspend: Option<Suspend<'a>>,
    /// The run being resumed, when it is: its calls are served from what it
    /// recorded before it was suspended.
    replay: Option<Replay>,
    /// Why the run stopped at a call, when it did.
    stop: Mutex<Option<Stop>>,
    /// What the run's tool results add up to, against `run_results_mb`.
    results: Results,
}

/// The journal's name for the limit on a run's results (DAT-002; data.md,
/// "Phase 2 records").
const RESULTS_LIMIT: &str = "results";

/// What a run's tool results add up to (DAT-002, `[limits]
/// run_results_mb`): each result the host receives counts as its JSON, as
/// it came from the server. The result that passes the limit never reaches
/// the script, and the run ends.
struct Results {
    /// `run_results_mb`.
    mb: u64,
    bytes: std::sync::atomic::AtomicU64,
    passed: std::sync::atomic::AtomicBool,
}

/// How DAT-002's stop ends when no call was made after the one whose result
/// passed `run_results_mb`.
const NO_LATER_CALL: &str = "no later call was made.";

/// How it ends when calls gathered with that one were made already, and may
/// have run (K5 of the review of #285).
const GATHERED_CALLS: &str =
    "no call was made after it, but calls gathered with it were made already and may have run.";

impl Results {
    fn new(mb: u64) -> Self {
        Self {
            mb,
            bytes: std::sync::atomic::AtomicU64::new(0),
            passed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Counts a result of `bytes`; `Err` with what the run ends with once
    /// the results pass the limit, ending with [`NO_LATER_CALL`].
    fn count(&self, bytes: u64, seq: u64, tool: &str) -> Result<(), String> {
        use std::sync::atomic::Ordering;
        let total = self
            .bytes
            .fetch_add(bytes, Ordering::SeqCst)
            .saturating_add(bytes);
        if total <= self.mb.saturating_mul(1024 * 1024) {
            return Ok(());
        }
        self.passed.store(true, Ordering::SeqCst);
        Err(format!(
            "its tool results passed {} MiB (`run_results_mb`) at call {seq} (`{tool}`), whose \
             result did not reach the script; {NO_LATER_CALL}",
            self.mb
        ))
    }

    /// Whether the run's results passed the limit.
    fn passed(&self) -> bool {
        self.passed.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A run's denials (APP-008, `[limits] denials_per_run`), as the design
/// review of #291 rules them. Nothing waits for an ask:
///
/// - When a batch is decided, its certain denials (the gate's denies) count
///   in `seq` order, before anything is sent. An ask counts nothing yet.
/// - An ask counts when it is refused (denied, expired, no channel),
///   whenever that is; a batch's answers are acted on in `seq` order.
/// - A served denial (APP-006) counts as it is served (A8 on #291).
///
/// The denial that reaches the limit is the run's end: its call returns
/// `too_many_denials` and the run ends there. A call after it is not sent,
/// and an answer after it is not acted on; the calls before it keep their
/// outcomes.
struct Denials {
    /// `denials_per_run`, at least 1 (`check`).
    limit: Option<u32>,
    counted: Mutex<Counted>,
}

/// What [`Denials`] counted so far.
#[derive(Default)]
struct Counted {
    /// Each denial, by `seq`: the tool, as the script named it.
    denied: BTreeMap<u64, String>,
    /// The denial that reached the limit, and its error.
    end: Option<(u64, ModelError)>,
}

impl Denials {
    fn new(limit: Option<u32>) -> Self {
        Self {
            limit: limit.filter(|limit| *limit > 0),
            counted: Mutex::new(Counted::default()),
        }
    }

    fn counted(&self) -> std::sync::MutexGuard<'_, Counted> {
        self.counted
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Counts call `seq`'s denial of `tool`: the run's `too_many_denials`
    /// when it is the one that reaches the limit. Once the run has ended,
    /// nothing more counts toward it.
    fn count(&self, seq: u64, tool: &str) -> Option<ModelError> {
        let limit = self.limit?;
        let mut counted = self.counted();
        if counted.end.is_some() {
            return None;
        }
        counted.denied.insert(seq, tool.to_owned());
        if counted.denied.len() < usize::try_from(limit).unwrap_or(usize::MAX) {
            return None;
        }
        let refused: Vec<String> = counted.denied.values().cloned().collect();
        let error = too_many_denials(&refused, limit);
        counted.end = Some((seq, error.clone()));
        Some(error)
    }

    /// The end, when call `seq`'s denial is the one that ended the run.
    fn ends_at(&self, seq: u64) -> Option<ModelError> {
        match &self.counted().end {
            Some((at, error)) if *at == seq => Some(error.clone()),
            _ => None,
        }
    }

    /// The call whose denial ended the run, and the end.
    fn end_at(&self) -> Option<(u64, ModelError)> {
        self.counted().end.clone()
    }

    /// The run's end, once a denial ended it.
    fn end(&self) -> Option<ModelError> {
        self.counted().end.as_ref().map(|(_, error)| error.clone())
    }

    /// Whether the run ended at a denial before call `seq`: the call is not
    /// sent, and its answer is not acted on.
    fn ended_before(&self, seq: u64) -> bool {
        self.counted().end.as_ref().is_some_and(|(at, _)| *at < seq)
    }

    /// Whether the run has ended at a denial.
    fn ended(&self) -> bool {
        self.counted().end.is_some()
    }
}

impl Host<'_> {
    /// The claim its runner holds on what this process keeps for the run
    /// (C of the architect's review of #396 at `d3c445c1`): a run with no
    /// way to be stored has only its start's.
    fn claim(&self) -> Option<ClaimToken> {
        match &self.suspend {
            Some(suspend) => suspend.stored.claim(),
            None => self.calls.claim_of(self.run_id),
        }
    }

    /// Call `seq` of `tool`, decided but not sent, as the run ends at a
    /// denial before it (APP-008; ruling 3 on #291): `abandoned` with
    /// `reason: not_sent` (R5 of the re-check of #291), its span cut off as
    /// it is dropped. Callgate knows it was never sent, so its outcome is
    /// not unknown.
    async fn cut_off(&self, seq: u64, tool: &str) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&seq);
        self.calls.abandoned(self.run_id, seq, NOT_SENT).await;
        self.summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(Summary {
                seq,
                tool: tool.to_owned(),
                status: "abandoned",
                error_code: None,
                size: None,
                unknown: false,
            });
    }

    /// Whether `outcome`, served or live, is a denial toward the run's
    /// limit: a refusal that counts, or the end a denial brought.
    fn counts(outcome: &ToolOutcome) -> bool {
        match outcome {
            ToolOutcome::Error(error) => counts_as_denial(error.code()),
            ToolOutcome::End(_) => true,
            _ => false,
        }
    }

    /// Whether a call after `seq` is journaled already: one gathered with
    /// it, made at once (EXE-006).
    fn made_after(&self, seq: u64) -> bool {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .range(seq + 1..)
            .next()
            .is_some()
            || self
                .summary
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .iter()
                .any(|call| call.seq > seq)
    }

    /// The host has the outcome of call `seq`.
    fn settle(&self, seq: u64) {
        self.settled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(seq);
        self.settling.notify_waiters();
    }

    /// Waits until the host has the outcome of every call before `first`:
    /// a batch, or a call, is decided against every earlier result, never
    /// against which of them the worker had read (ruling 2 on #229).
    async fn earlier_settled(&self, first: u64) {
        loop {
            let notified = self.settling.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let all = {
                let settled = self
                    .settled
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                (1..first).all(|seq| settled.contains(&seq))
            };
            if all {
                return;
            }
            notified.await;
        }
    }

    /// Stops the run at this call, for `stop`: the worker gets no answer.
    fn stop_with(&self, stop: Stop) -> ToolOutcome {
        self.stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_or_insert(stop);
        ToolOutcome::Halt
    }

    /// A call served from its recorded outcome: what the script is given,
    /// and its line in the answer's calls, with the status its outcome had
    /// the first time and, for a call its server answered, the size of what
    /// the script got (JRN-003). The recorded outcome is that, so a resumed
    /// run's report lists the call as the uninterrupted run's does. A
    /// recorded value is given through [`given`](Self::given), as a live one
    /// is, so one past the limit is the error a live one is (#788: a build
    /// before it recorded such values as they were).
    fn served_outcome(&self, seq: u64, tool: &str, outcome: ToolOutcome) -> ToolOutcome {
        if let ToolOutcome::Result(value) = outcome {
            // As the script got it the first time: redacted then.
            return self.given(seq, tool, value, None, None);
        }
        let bytes = |len: usize| u64::try_from(len).unwrap_or(u64::MAX);
        match &outcome {
            // Told by its cause: `unsupported_response` alone is also a call
            // that failed (finding 1 of the reviewer's 8257433707).
            ToolOutcome::Error(error) if is_result_too_deep(error) => {
                self.record_too_deep(seq, tool, error);
            }
            ToolOutcome::Error(error) => {
                let status = match error.code() {
                    ErrorCode::Denied
                    | ErrorCode::ApprovalUnavailable
                    | ErrorCode::ApprovalDenied
                    | ErrorCode::ApprovalExpired => "denied",
                    ErrorCode::ToolError => "tool_error",
                    ErrorCode::InvalidArguments
                    | ErrorCode::ToolSchemaInvalid
                    | ErrorCode::UnknownTool
                    | ErrorCode::NotCallableFromCode
                    | ErrorCode::ToolQuarantined => "rejected",
                    _ => "failed",
                };
                // The script got the error's text as its exception.
                let size = (status == "tool_error").then(|| bytes(error.text().len()));
                self.record_sized(seq, tool, status, Some(error), size);
            }
            // The denial that ended the run (APP-008).
            ToolOutcome::End(error) => self.record(seq, tool, "denied", Some(error)),
            _ => self.record(seq, tool, "ok", None),
        }
        outcome
    }

    /// What the script is given of call `seq`'s answer, `value`, and the
    /// call's line in the run's `calls` (EXE-001, #788): the value, redacted
    /// with `redact` when given, listed `ok` with its size; or, nested deeper
    /// than a script is given ([`MAX_VALUE_DEPTH`]), [`result_too_deep`] in
    /// its place, listed `ok` with that code and the error's size, since the
    /// call was made and answered. A value past the limit is refused before
    /// it is redacted. Every value the host gives the worker for a call in a
    /// run, live or resumed, passes here: a live answer
    /// ([`outcome_given`](Self::outcome_given)) and one served from the
    /// run's record ([`served_outcome`](Self::served_outcome)). It is the one
    /// check of a value's depth, at the one limit. `callgate replay` is the
    /// one path that gives a recorded value unmeasured (`ReplayHost` in
    /// `replay.rs`; the architect's ruling 8258338033): a replay's promise is
    /// what the script had the first time. `depth` is the value's, when its
    /// path measured it already.
    fn given(
        &self,
        seq: u64,
        tool: &str,
        value: Value,
        depth: Option<usize>,
        redact: Option<&LoadedSecrets>,
    ) -> ToolOutcome {
        let depth = depth.unwrap_or_else(|| value_depth(&value));
        if depth > MAX_VALUE_DEPTH {
            let error = self.redacted(&result_too_deep(tool, depth));
            self.record_too_deep(seq, tool, &error);
            return ToolOutcome::Error(error);
        }
        // The script never holds a loaded secret (CRD-003). Redaction does
        // not deepen a value.
        let value = match redact {
            Some(secrets) => secrets.redact(&value),
            None => value,
        };
        let size = u64::try_from(json_len(&value)).unwrap_or(u64::MAX);
        self.record_sized(seq, tool, "ok", None, Some(size));
        ToolOutcome::Result(value)
    }

    /// Lists call `seq`, whose result was too deep for its script and which
    /// got `error` in its place ([`given`](Self::given)): `ok`, since it was
    /// made and answered, with the error's code and the size of its text.
    fn record_too_deep(&self, seq: u64, tool: &str, error: &ModelError) {
        let size = u64::try_from(error.text().len()).unwrap_or(u64::MAX);
        self.record_sized(seq, tool, "ok", Some(error), Some(size));
    }

    fn record(&self, seq: u64, tool: &str, status: &'static str, error: Option<&ModelError>) {
        self.record_sized(seq, tool, status, error, None);
    }

    /// [`record`](Self::record), for a call its server answered, whose
    /// script got `size` bytes.
    fn record_sized(
        &self,
        seq: u64,
        tool: &str,
        status: &'static str,
        error: Option<&ModelError>,
        size: Option<u64>,
    ) {
        let summary = Summary {
            seq,
            tool: tool.to_owned(),
            status,
            error_code: error.map(|e| e.code().as_str()),
            size,
            unknown: outcome_unknown(status, error),
        };
        self.summary
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(summary);
    }

    /// `error` with every loaded secret redacted, for the worker.
    fn redacted(&self, error: &ModelError) -> ModelError {
        let secrets = self.calls.secrets();
        let text = |s: &str| match secrets.redact(&Value::String(s.to_owned())) {
            Value::String(text) => text,
            other => other.to_string(),
        };
        let redacted = ModelError::new(
            error.code(),
            text(error.message()),
            text(error.reason()),
            text(error.next()),
        );
        // Its details too (F5 of the design review of #291): what
        // `too_many_denials` says of its limit, `denials_per_run`.
        match error.details_value() {
            Some(details) => redacted.details(secrets.redact(details)),
            None => redacted,
        }
    }
}

impl ToolHost for Host<'_> {
    /// The run's end at its `denials_per_run`th denial, once it is certain
    /// (APP-008), else its halt, once a call stopped it (APP-006: the run
    /// stored at an ask, or a resume that may not go on): the run ends or
    /// halts there whatever its worker does meanwhile (I2 of the ruling on
    /// #291's race).
    fn ending(&self) -> Option<Ending> {
        if let Some(error) = self.denials.end() {
            return Some(Ending::End(self.redacted(&error)));
        }
        self.stop
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
            .then_some(Ending::Halt)
    }

    /// A call the executor refused itself (#399): settled, so the calls
    /// after it are decided; it has no decision and no record, and a resume
    /// or a replay refuses it again at the same `seq`.
    fn refused(&self, seq: u64) {
        self.settle(seq);
    }

    /// #135: what the run's worker sent outside the run is journaled in the
    /// run, as any protocol violation is (#102); the worker is already
    /// killed, and the run keeps its outcome.
    async fn stray(&self, seq: u64, violation: Violation) {
        let outside = violation.outside.map(|o| o.as_str());
        let name = shown_name(
            violation.name.as_deref().unwrap_or(""),
            self.calls.secrets(),
        );
        self.calls
            .violation(self.run_id, seq, &name, violation.kind.as_str(), outside)
            .await;
        tracing::warn!(
            run_id = %self.run_id,
            violation = violation.kind.as_str(),
            outside = outside.unwrap_or(""),
            name = %name,
            "a worker sent a message outside its run; it was killed",
        );
    }

    /// One call: a batch of one ([`calls`](ToolHost::calls)).
    async fn call(
        &self,
        seq: u64,
        tool: &str,
        arguments: Map<String, Value>,
        position: Position,
    ) -> ToolOutcome {
        let (done, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
        let call = BatchCall::new(seq, tool.to_owned(), arguments, position);
        self.calls(vec![call], done).await;
        match outcomes.recv().await {
            Some((_, outcome)) => outcome,
            // `calls` sends every call's outcome; this is never reached.
            None => ToolOutcome::Error(unavailable()),
        }
    }

    /// A batch (EXE-006), or a single call: every call waits for the
    /// outcome of each earlier one (ruling 2), then the batch is decided as
    /// a whole, each call's checks, call record and gate decision in `seq`
    /// order, before any goes out (ruling 1). The allowed calls go out at
    /// once; each asking one asks its own request, and goes out once it is
    /// approved (ruling 6 as replaced, F6 of the re-check of #285).
    ///
    /// One rule for a batch, however its calls came to be allowed (F1 of
    /// that re-check): no call of it that sends nothing (refused, denied,
    /// or stopped) reaches the script before every call it sends is out.
    /// An approval is never spent on a call that is not sent, and the
    /// script still fails fast: a refusal waits for the others to go out,
    /// not for their results. The run stops at a call (APP-006) only once
    /// the batch's other calls are back and recorded.
    async fn calls(
        &self,
        calls: Vec<BatchCall>,
        done: tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    ) {
        let Some(first) = calls.first().map(|call| call.seq) else {
            return;
        };
        // The test stage `script_call`: a script's calls, a live run's or a
        // resumed one's, as they reach the host, while the run holds its
        // worker (L of the architect's review of #396 at `721a8899`).
        crate::approvals::terminal::hold_if_asked("script_call").await;
        let pending_here = self.replay.as_ref().is_some_and(|replay| {
            calls
                .iter()
                .any(|call| replay.pending.contains_key(&call.seq))
        });
        self.earlier_settled(first).await;
        // A resumed run's calls are served from what they recorded, and
        // never recorded again (forward note 2 of the review of #242;
        // APP-006): only the rest are decided and sent.
        // A replay stopped at one of them (diverged, or a result that does
        // not open) serves nothing after it, and decides and sends none of
        // the batch: each call with no answer ends the run, at the first.
        // A served denial counts toward `denials_per_run` as it is served
        // (A8 on #291). The one that reaches the limit ends the run once the
        // batch's calls before it are out; a call after it was ended before
        // the run was stored, and nothing of it is served, decided or sent.
        let ends = BatchEnds {
            done: &done,
            held: Mutex::new(Vec::new()),
            halted: Mutex::new(Vec::new()),
            served: Mutex::new(Vec::new()),
            early: Mutex::new(Vec::new()),
        };
        let mut sent = Vec::with_capacity(calls.len());
        let mut halted = false;
        for call in calls {
            if !halted && self.denials.ended_before(call.seq) {
                continue;
            }
            let served = if halted {
                Some(ToolOutcome::Halt)
            } else {
                self.served(&call).await
            };
            match served {
                Some(outcome) if !halted && Self::counts(&outcome) => {
                    match self.denials.count(call.seq, &call.tool) {
                        Some(error) => {
                            let end = ToolOutcome::End(self.redacted(&error));
                            ends.serve_later(call.seq, end);
                        }
                        None => ends.serve_early(call.seq, outcome),
                    }
                }
                Some(outcome) => {
                    halted |= matches!(outcome, ToolOutcome::Halt);
                    ends.serve_early(call.seq, outcome);
                }
                None => sent.push(call),
            }
        }
        if halted {
            for (seq, outcome) in ends.take_early() {
                self.settled_served(seq, outcome, &done);
            }
            for call in sent {
                self.settled_served(call.seq, ToolOutcome::Halt, &done);
            }
            return;
        }
        let calls = sent;
        // Each call's tool, looked up first: what a call is decided with
        // lives as long as the batch.
        let mut looked = Vec::with_capacity(calls.len());
        for call in &calls {
            let arguments = Value::Object(call.arguments.clone());
            looked
                .push(crate::stack::boxed(|| self.lookup(call.seq, &call.tool, &arguments)).await);
        }
        let mut begun = Vec::new();
        for (call, looked) in calls.iter().zip(&looked) {
            let prepared = match looked {
                Ok((server, found, listed_at)) => {
                    crate::stack::boxed(|| self.begin(call, server, found, *listed_at)).await
                }
                Err(outcome) => Prepared::Ended(outcome.clone()),
            };
            match prepared {
                // Refused before the gate: no denial (APP-008).
                Prepared::Ended(outcome) => ends.hold(call.seq, outcome),
                Prepared::Begun(started) => {
                    // A certain denial counts now, in `seq` order, before any
                    // call goes out; an ask counts nothing yet (rule 1 of the
                    // design review of #291). A person's refusal found in the
                    // store is an answer: it counts in `seq` order with the
                    // batch's other answers (rule 4; R2 of its re-check).
                    if started.begun.ask().is_none()
                        && started
                            .begun
                            .refused()
                            .is_some_and(|code| counts_as_denial(code) && !answered_before(code))
                    {
                        self.denials.count(call.seq, &call.tool);
                    }
                    begun.push((call, started));
                }
            }
        }
        // A replay's pending call is decided again with the taint the run
        // had when it asked; what the other calls of its batch added while
        // it waited comes now, before any later call is decided.
        if pending_here && let Some(replay) = &self.replay {
            let later = std::mem::take(
                &mut *replay
                    .later
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            );
            self.calls.taint(self.run_id, self.claim(), later);
        }
        // Each begun call, with what hears when it is out: told once it is
        // sent, dropped once it ends unsent.
        let mut outs = Vec::with_capacity(begun.len());
        let mut allowed = Vec::new();
        let mut asking = Vec::new();
        let mut unasked = Vec::new();
        for (call, started) in begun {
            // A call after the denial that ended the run is not sent, and an
            // ask after it is never asked (rule 1). A deny's decision still
            // counts in the conversation (F9), and reaches no one. Nothing
            // waits for an ask once the run's end is certain, so no ask of a
            // batch whose decision ended the run is asked, even one before
            // the end. A refusal found in the store is an answer (R2), and
            // the live run acts on no answer once its end is certain, so it
            // is taken as its ask is: not acted on, and no denial (N5 of
            // the re-check of #291).
            let answer = started.begun.refused().is_some_and(answered_before);
            let asks = started.begun.ask().is_some() || answer;
            let after = self.denials.ended_before(call.seq);
            if after || (asks && self.denials.ended()) {
                if started.begun.refused().is_some() && !answer {
                    // A denial after the end: its decision is journaled and
                    // counted, and the script never gets it. Its result is
                    // `abandoned` for `not_sent`, so a replay knows the run
                    // never answered it (F4 of the design review of #291; R5
                    // of its re-check), and the report lists it so, once
                    // (F6 of the review of the race fixes on #291).
                    let _ = crate::stack::boxed(|| self.calls.resolve(started.begun, None)).await;
                    self.cut_off(call.seq, &call.tool).await;
                } else {
                    self.journal_unacted(&started.begun).await;
                    drop(started);
                    self.cut_off(call.seq, &call.tool).await;
                    // An ask before the call that ended the run gets that
                    // end as its outcome once the end is recorded, since the
                    // worker gets its results in `seq` order: the run never
                    // waits for an answer nobody is asked for (R1 of the
                    // re-check of #291). No request, no denial.
                    if !after {
                        unasked.push(call.seq);
                    }
                }
                continue;
            }
            let (out, is_out) = tokio::sync::oneshot::channel();
            outs.push(is_out);
            // A refusal found in the store is acted on with the answers (R2).
            if asks {
                asking.push((call, started, out));
            } else {
                allowed.push((call, started, out));
            }
        }
        let ends = &ends;
        // The allowed calls go out at once; no call waits for an ask (rule
        // 2).
        let allowed = allowed
            .into_iter()
            .map(
                |(call, started, out)| -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
                    Box::pin(self.finish(call, started, out, ends))
                },
            )
            .collect::<Vec<_>>();
        let asked = async {
            // A resumed run's calls that waited answer from the requests they
            // asked, each its own (APP-006), and one asking call alone asks
            // as a single call does: its run can be stored and suspended
            // while it waits. Two or more others ask together, each its own
            // request (F6).
            let (resumed, fresh): (Vec<_>, Vec<_>) = asking
                .into_iter()
                .partition(|(_, started, _)| started.begun.resumes());
            let (alone, together) = if fresh.len() >= 2 {
                (resumed, fresh)
            } else {
                (resumed.into_iter().chain(fresh).collect(), Vec::new())
            };
            let waited = {
                let begun: Vec<&Begun<'_>> = together
                    .iter()
                    .map(|(_, started, _)| &started.begun)
                    .collect();
                self.ask_together(&begun).await
            };
            let mut answering: Vec<_> = alone
                .into_iter()
                .map(|(call, started, out)| (call, started, None, out))
                .chain(
                    together
                        .into_iter()
                        .zip(waited)
                        .map(|((call, started, out), waited)| (call, started, Some(waited), out)),
                )
                .collect();
            // A batch's answers are acted on in `seq` order (rule 4).
            answering.sort_by_key(|(call, ..)| call.seq);
            let mut sending: Vec<Pin<Box<dyn Future<Output = ()> + Send + '_>>> = Vec::new();
            for (call, started, waited, out) in answering {
                if let Some(send) =
                    crate::stack::boxed(|| self.answered(call, *started, waited, out, ends)).await
                {
                    sending.push(send);
                }
            }
            join_all(sending).await;
        };
        // What sends nothing reaches the script once every call the batch
        // sends is out (F1).
        let deliver = async {
            for is_out in outs {
                let _ = is_out.await;
            }
            for (seq, outcome) in ends.take_early() {
                self.settled_served(seq, outcome, &done);
            }
            let held = std::mem::take(
                &mut *ends
                    .held
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            );
            for (seq, outcome) in held {
                self.settled_outcome(seq, outcome, &done).await;
            }
        };
        tokio::join!(join_all(allowed), asked, deliver);
        // The run stops at a call only once the batch's other calls are
        // back and recorded: a resume serves each of them, and never finds
        // one sent with no result.
        let halted = std::mem::take(
            &mut *ends
                .halted
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for (seq, outcome) in halted {
            self.settled_outcome(seq, outcome, &done).await;
        }
        // A served denial that ended the run, last too, and not recorded
        // again.
        let served = std::mem::take(
            &mut *ends
                .served
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        );
        for (seq, outcome) in served {
            self.settled_served(seq, outcome, &done);
        }
        // The run's end, recorded at its own call above, for each ask
        // before it that was not asked (R1). Last, once every call the
        // batch sent is back and recorded (N1 of the re-check of #291):
        // the pool hands outcomes over in `seq` order, so an ask's end
        // before them would end the run while one is still out.
        if let Some(error) = self.denials.end() {
            for &seq in &unasked {
                let _ = done.send((seq, ToolOutcome::End(self.redacted(&error))));
            }
        }
    }

    fn output(&self, _stream: Stream, _chunk: &str) {
        // What the script printed comes with its end (`done` or `failed`).
    }

    fn paused(&self) -> std::time::Duration {
        self.pause.paused()
    }
    async fn read_output(&self, seq: u64, read: OutputRead) -> ToolOutcome {
        // A resumed run's read is served from what it recorded: a replay
        // never reads the output store (A5 of the review of #280).
        if let Some(replay) = &self.replay {
            replay.came(seq);
            match replay
                .recorded
                .serve_read(self.calls.journal(), seq, &read)
                .await
            {
                Served::Answer(outcome) => {
                    // A later call is decided once this read is back, as
                    // after a live read (ruling 2 on #229).
                    self.settle(seq);
                    return outcome;
                }
                Served::Stop(error) => return self.stop_with(Stop::Failed(error)),
                Served::Send => {}
            }
        }
        let outcome = self.read_live(seq, &read).await;
        // Recorded as a call's outcome is, under its sequence, so a replay
        // serves it.
        self.calls.record_outcome(self.run_id, seq, &outcome).await;
        outcome
    }
}

impl Host<'_> {
    /// Read `seq` of `read` from the output store, journaled.
    async fn read_live(&self, seq: u64, read: &OutputRead) -> ToolOutcome {
        match self
            .outputs
            .read(self.scope, &read.handle, read.offset, read.limit)
        {
            Some(page) => {
                let bytes = u64::try_from(page.text.len()).unwrap_or(u64::MAX);
                // The source run's taint enters this run's (ruling 4 on #208),
                // each label naming the source run and its call, in the order
                // the source run read them. The record lists them sorted, as
                // a result's `labels_added` is.
                let mut labels: Vec<String> = page.taint.iter().map(|t| t.label.clone()).collect();
                labels.sort();
                self.calls.taint(
                    self.run_id,
                    self.claim(),
                    page.taint.into_iter().map(|taint| Taint {
                        run_id: Some(taint.run_id.unwrap_or_else(|| page.run_id.clone())),
                        ..taint
                    }),
                );
                let record = ReadRecord::read(
                    self.run_id,
                    seq,
                    &read.handle,
                    &page.run_id,
                    page.offset,
                    bytes,
                )
                .limit(read.limit)
                .labels_added(labels);
                self.calls.read_output(record).await;
                self.settle(seq);
                ToolOutcome::Result(Value::String(page.text))
            }
            None => {
                let record = ReadRecord::unknown(self.run_id, seq, &read.handle).limit(read.limit);
                self.calls.read_output(record).await;
                self.settle(seq);
                ToolOutcome::Error(ModelError::new(
                    ErrorCode::UnknownHandle,
                    "This output is no longer available.",
                    format!(
                        "Outputs are kept for 30 minutes after their last read, up to 64 MiB \
                         a session and {} MiB for all sessions together, and only for the \
                         session that made them.",
                        self.outputs.budget() / (1024 * 1024)
                    ),
                    "Run the script or the call that made it again.",
                ))
            }
        }
    }
}

impl Host<'_> {
    /// What a resumed run's call `call` gets from its record, when the run
    /// is a replay and the call has one; `None` for a call to send.
    async fn served(&self, call: &BatchCall) -> Option<ToolOutcome> {
        let replay = self.replay.as_ref()?;
        // A claimer whose run another claim took serves nothing more.
        if self.calls.journal().claim_lost(self.run_id) {
            return Some(self.stop_with(Stop::Failed(crate::calls::stale_claim(self.run_id))));
        }
        replay.came(call.seq);
        let args = Value::Object(call.arguments.clone());
        match replay
            .recorded
            .serve(self.calls.journal(), call.seq, &call.tool, &args)
            .await
        {
            Served::Answer(outcome) => {
                // DAT-002 across a suspension (#311): a served result
                // counts toward `run_results_mb` as it did live, so the
                // run stops where it would have without the suspension.
                if let Some(size) = replay.recorded.result_size(call.seq)
                    && let Err(stop) = self.results.count(size, call.seq, &call.tool)
                {
                    self.record(call.seq, &call.tool, "ok", None);
                    return Some(ToolOutcome::Stop(stop));
                }
                Some(self.served_outcome(call.seq, &call.tool, outcome))
            }
            Served::Stop(error) => Some(self.stop_with(Stop::Failed(error))),
            Served::Send => None,
        }
    }

    /// A served call's outcome: settled ([`settle_unless_ending`]) and
    /// sent, never recorded again.
    ///
    /// [`settle_unless_ending`]: Self::settle_unless_ending
    fn settled_served(
        &self,
        seq: u64,
        outcome: ToolOutcome,
        done: &tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    ) {
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&seq);
        self.settle_unless_ending(seq, &outcome);
        let _ = done.send((seq, outcome));
    }

    /// Settles call `seq`, unless its `outcome` ends the run: a halt
    /// (APP-006), a stop (DAT-002) or an end (APP-008) is no result a later
    /// call may be decided against, and the run ends at its turn, so a
    /// later call is never decided, journaled or sent.
    fn settle_unless_ending(&self, seq: u64, outcome: &ToolOutcome) {
        if !matches!(
            outcome,
            ToolOutcome::Halt | ToolOutcome::Stop(_) | ToolOutcome::End(_)
        ) {
            self.settle(seq);
        }
    }

    /// Call `seq`'s outcome: recorded (JRN-004) before it leaves
    /// `in_flight`, so a call dropped while its outcome is queued was never
    /// answered and is abandoned; then settled, unless it ends the run
    /// ([`settle_unless_ending`](Self::settle_unless_ending)), and sent to
    /// the executor.
    async fn settled_outcome(
        &self,
        seq: u64,
        outcome: ToolOutcome,
        done: &tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    ) {
        // Recorded before the call leaves `in_flight`: a call dropped while
        // its outcome is queued was never answered, so it is abandoned. A
        // call that stopped (DAT-002) or halted (APP-006) the run has no
        // outcome the script saw: the run ends with it.
        if !matches!(outcome, ToolOutcome::Halt | ToolOutcome::Stop(_)) {
            // The test stage `script_refused_stopping`: a script's call
            // refused because callgate is stopping, its result journaled,
            // before the outcome the script saw is recorded (the tests of
            // item 3 of the architect's read of #396 at `0507dcb3`).
            if let ToolOutcome::Error(error) = &outcome
                && crate::calls::is_stopping(error)
            {
                crate::approvals::terminal::hold_if_asked("script_refused_stopping").await;
            }
            self.calls.record_outcome(self.run_id, seq, &outcome).await;
        }
        self.in_flight
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&seq);
        self.settle_unless_ending(seq, &outcome);
        let _ = done.send((seq, outcome));
    }

    /// A resumed call the run ends before acting on it: the request it
    /// asked, if a person approved it, gets its `approval` record, once,
    /// though the call is not sent (R4 of the re-check of #291).
    async fn journal_unacted(&self, begun: &Begun<'_>) {
        if let (Some(approval_id), Some(approver)) = (begun.resumed_from(), self.calls.approver()) {
            approver
                .journal_unacted(begun.run_id(), approval_id, begun.hold())
                .await;
        }
    }

    /// The answers to `together`, two or more asking calls of one batch
    /// (EXE-006), in order: each asks its own request, and the run is
    /// suspended at its batch until every one is answered (K4 of the review
    /// of #285; F6 of its re-check replaced ruling 6 on #229).
    async fn ask_together(&self, together: &[&Begun<'_>]) -> Vec<Waited> {
        if together.is_empty() {
            return Vec::new();
        }
        let Some(approver) = self.calls.approver() else {
            return together
                .iter()
                .map(|_| Waited::Answered(Answered::Unavailable))
                .collect();
        };
        let asks = together.iter().filter_map(|begun| begun.ask()).collect();
        // A script with an approver is always one whose run can be stored:
        // `serve` keeps the store once a channel is configured, in code
        // mode (config.md, `[approvals]`). Were it not, no call is asked
        // about without its run stored first.
        let Some(suspend) = self.suspend else {
            return together
                .iter()
                .map(|_| Waited::Answered(Answered::Unavailable))
                .collect();
        };
        // GAT-005 with EXE-006: the run is stored at its batch with the
        // conversation taint its asking calls were decided with, the floor
        // a run stored at one call keeps (J2).
        let floor: Vec<String> = together
            .iter()
            .flat_map(|begun| begun.floor().iter().cloned())
            .collect::<std::collections::BTreeSet<String>>()
            .into_iter()
            .collect();
        match approver.ask_each(asks, suspend.with_floor(&floor)).await {
            EachWaited::Answered(answers) => answers,
            EachWaited::Suspended { each, open } => {
                // The run stops at its batch, waiting on the requests still
                // open; each call stops with its own.
                self.stop_with(Stop::Suspended { open });
                each.into_iter()
                    .map(|(approval_id, expires_at_ms)| Waited::Suspended {
                        approval_id,
                        expires_at_ms,
                    })
                    .collect()
            }
            EachWaited::Failed(error) => together
                .iter()
                .map(|_| Waited::Failed(error.clone()))
                .collect(),
            EachWaited::Lost => together.iter().map(|_| Waited::Lost).collect(),
        }
    }

    /// A batch's call, its tool `found` on `server`, up to the gate's first
    /// decision: refused before the gate, or begun ([`Calls::begin`]).
    async fn begin<'c>(
        &'c self,
        call: &'c BatchCall,
        server: &'c str,
        found: &'c Tool,
        listed_at: u64,
    ) -> Prepared<'c> {
        let (seq, tool) = (call.seq, call.tool.as_str());
        let arguments = Value::Object(call.arguments.clone());
        let dispatch = Dispatch {
            run_id: self.run_id,
            seq,
            name: tool,
            server,
            tool: found,
            listed_at: Some(listed_at),
            caller: Caller::Code,
            // A script's calls are not the client's: no progress for them
            // (decision on #19).
            progress: None,
            pause: Some(&self.pause),
            client: Some(self.client),
            suspend: self.suspend,
            resume: self
                .replay
                .as_ref()
                .and_then(|replay| replay.pending.get(&seq))
                .map(String::as_str),
            recorded: Some(self),
            paths: None,
        };
        match crate::stack::boxed(|| self.calls.begin(dispatch, arguments)).await {
            Started::Ended(end) => Prepared::Ended(self.outcome(seq, tool, end)),
            Started::Begun(begun) => Prepared::Begun(Box::new(Begin { begun: *begun })),
        }
    }

    /// One begun call of a batch that asks nothing, to its end
    /// ([`Calls::resolve`]). Allowed, it is sent, `out` is told once it is
    /// out, and its outcome goes to the script as it comes. Else nothing is
    /// sent: `out` is dropped, and its end is held in `ends` until every
    /// call the batch sends is out (F1 of the re-check of #285). A deny that
    /// is the run's `denials_per_run`th returns `too_many_denials`.
    async fn finish(
        &self,
        call: &BatchCall,
        started: Box<Begin<'_>>,
        out: tokio::sync::oneshot::Sender<()>,
        ends: &BatchEnds<'_>,
    ) {
        let Begin { begun } = *started;
        let (seq, tool) = (call.seq, call.tool.as_str());
        match self.calls.resolve(begun, None).await {
            Resolved::Ready(ready) => {
                self.send_ready(seq, tool, ready, out, ends).await;
            }
            Resolved::Ended(end) => {
                let mut outcome = self.outcome(seq, tool, end);
                if let Some(error) = self.denials.ends_at(seq) {
                    outcome = ToolOutcome::End(self.redacted(&error));
                }
                ends.hold(seq, outcome);
                // Held before `out` goes: once every `out` is in, so is
                // every held end.
                drop(out);
            }
        }
    }

    /// One asking call of a batch, its answer `waited` (asked together), or
    /// asked now: acted on in `seq` order with the batch's other answers
    /// (rule 4 of the design review of #291). After the denial that ended
    /// the run, it is not acted on: its call is not sent, its approval is
    /// not spent and resets no count, and its request stays journaled as it
    /// was decided. A refusal counts now, whenever it comes (rule 3), and
    /// the one that reaches the limit returns `too_many_denials`. Approved,
    /// the call to send, which the batch sends with the others.
    async fn answered<'s>(
        &'s self,
        call: &'s BatchCall,
        started: Begin<'s>,
        waited: Option<Waited>,
        out: tokio::sync::oneshot::Sender<()>,
        ends: &'s BatchEnds<'s>,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + Send + 's>>> {
        let Begin { begun } = started;
        let (seq, tool) = (call.seq, call.tool.as_str());
        if self.denials.ended_before(seq) {
            self.journal_unacted(&begun).await;
            drop(begun);
            self.cut_off(seq, tool).await;
            drop(out);
            return None;
        }
        match self.calls.resolve(begun, waited).await {
            Resolved::Ready(ready) => Some(Box::pin(self.send_ready(seq, tool, ready, out, ends))),
            Resolved::Ended(end) => {
                let denial =
                    matches!(&end, CallEnd::Denied(error) if counts_as_denial(error.code()));
                let mut outcome = self.outcome(seq, tool, end);
                if denial && let Some(error) = self.denials.count(seq, tool) {
                    outcome = ToolOutcome::End(self.redacted(&error));
                }
                ends.hold(seq, outcome);
                drop(out);
                None
            }
        }
    }

    /// A call ready to go out, sent; its outcome goes to the script as it
    /// comes.
    async fn send_ready(
        &self,
        seq: u64,
        tool: &str,
        ready: Box<Ready<'_>>,
        out: tokio::sync::oneshot::Sender<()>,
        ends: &BatchEnds<'_>,
    ) {
        // Marked before it goes: a call that may have reached its server is
        // never recorded as not sent.
        self.sent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(seq);
        // Normalized once, as it comes: the journal's record says whether
        // the script can be given it (#788), and the script gets it.
        let mut given = None;
        let secrets = self.calls.secrets();
        let end = self
            .calls
            .send_shaped(
                *ready,
                |result| for_a_script(result, secrets, &mut given),
                Some(out),
            )
            .await;
        result_entry_stored(self.calls, self.run_id).await;
        let outcome = self.outcome_given(seq, tool, end, given);
        self.settled_outcome(seq, outcome, ends.done).await;
    }

    /// The tool `tool` (`server.tool`), when a connected server offers it;
    /// else its refusal, journaled, as the script gets it.
    async fn lookup<'t>(
        &self,
        seq: u64,
        tool: &'t str,
        arguments: &Value,
    ) -> Result<(&'t str, Tool, u64), ToolOutcome> {
        let calls = self.calls;
        // In the listing the run started with (Q2 on #275).
        let known = match tool.split_once('.') {
            Some((server, name)) if calls.servers().iter().any(|s| s == server) => calls
                .lookup_in(&self.listing, server, name)
                .await
                .map(|found| (server, found)),
            _ => Ok(("", Lookup::NotListed)),
        };
        let error = match known {
            // EXP-004: `Calls::call` refuses a direct-only tool before the
            // gate; the script sees `PermissionError`.
            Ok((server, Lookup::Offered(found, listed_at))) => {
                return Ok((server, found, listed_at));
            }
            Ok((server, Lookup::Quarantined(changed))) => {
                let name = tool.split_once('.').map_or(tool, |(_, name)| name);
                quarantined_tool(server, name, &changed)
            }
            Ok((_, Lookup::NotListed)) => {
                unknown_tool(tool, "No connected server offers it now.", NEXT_TOOL)
            }
            Err(error) => dispatch_error(tool, &error),
        };
        calls
            .reject_in(
                self.run_id,
                seq,
                tool,
                arguments.clone(),
                &error,
                Caller::Code,
            )
            .await;
        self.record(seq, tool, "rejected", Some(&error));
        Err(ToolOutcome::Error(self.redacted(&error)))
    }

    /// What the script gets of call `seq`'s end: the tool's result
    /// normalized and redacted, or an error, and the call's summary line.
    fn outcome(&self, seq: u64, tool: &str, end: CallEnd) -> ToolOutcome {
        self.outcome_given(seq, tool, end, None)
    }

    /// [`outcome`](Self::outcome), with `given` the result of an answered
    /// call as [`for_a_script`] normalized it, and how deep it nests.
    fn outcome_given(
        &self,
        seq: u64,
        tool: &str,
        end: CallEnd,
        given: Option<(Normalized, usize)>,
    ) -> ToolOutcome {
        let calls = self.calls;
        // Another claim took the run, as a refused record of it said (#435,
        // part 3): the run stops at this call, whatever it ended with.
        let end = if calls.journal().claim_lost(self.run_id) {
            CallEnd::Lost
        } else {
            end
        };
        match end {
            // A tool's message is redacted before it is cut (#146).
            CallEnd::Answered(result, size) => {
                // DAT-002: past `run_results_mb`, the script never gets it.
                if let Err(stop) = self.results.count(size, seq, tool) {
                    // In a gather, calls made with it may have run (K5 of the
                    // review of #285).
                    let stop = if self.made_after(seq) {
                        stop.replacen(NO_LATER_CALL, GATHERED_CALLS, 1)
                    } else {
                        stop
                    };
                    self.record(seq, tool, "ok", None);
                    return ToolOutcome::Stop(stop);
                }
                // A call's size is that of what the script gets, normalized
                // and redacted, never its content (JRN-003, ruling 1 on
                // #220): measured before redaction, it would tell a
                // secret's length (the tester's review of #292).
                // Its `structuredContent` was vetted against the tool's
                // output schema as it came back (`Calls::vetted`, #347).
                let (given, depth) =
                    given.unwrap_or_else(|| normalized_for_a_script(&result, calls.secrets()));
                match given {
                    Normalized::Value(value) => {
                        self.given(seq, tool, value, Some(depth), Some(calls.secrets()))
                    }
                    Normalized::ToolError { message } => {
                        let error = ModelError::with_outside_reason(
                            ErrorCode::ToolError,
                            format!("`{tool}` reported an error."),
                            &message,
                            "Check the arguments against the tool's stub (`get_tool`), or try \
                         another tool.",
                            Some(calls.secrets()),
                        );
                        let error = self.redacted(&error);
                        // The script gets the error's text as its exception.
                        let size = u64::try_from(error.text().len()).unwrap_or(u64::MAX);
                        self.record_sized(seq, tool, "tool_error", Some(&error), Some(size));
                        ToolOutcome::Error(error)
                    }
                }
            }
            CallEnd::Rejected(error) => {
                self.record(seq, tool, "rejected", Some(&error));
                ToolOutcome::Error(self.redacted(&error))
            }
            // Whether it ends the run is [`Denials`]' to say (APP-008).
            CallEnd::Denied(error) => {
                self.record(seq, tool, "denied", Some(&error));
                ToolOutcome::Error(self.redacted(&error))
            }
            CallEnd::Failed(error) => {
                self.record(seq, tool, "failed", Some(&error));
                ToolOutcome::Error(self.redacted(&error))
            }
            // APP-006: the run is stored and waits without its worker.
            CallEnd::Suspended {
                approval_id,
                expires_at_ms,
            } => self.stop_with(Stop::Suspended {
                open: vec![Open {
                    approval_id,
                    sequence: seq,
                    expires_at_ms,
                }],
            }),
            CallEnd::Stopped(error) => {
                self.record(seq, tool, "failed", Some(&error));
                self.stop_with(Stop::Failed(error))
            }
            // Only a one-call run's claim has a time to send (B of the
            // review of #396); a script's run never gets here.
            CallEnd::Unheld { lease_until_ms } => {
                let left = lease_until_ms.saturating_sub(self.calls.now_ms());
                let error = resuming(self.run_id, left);
                self.record(seq, tool, "failed", Some(&error));
                self.stop_with(Stop::Failed(error))
            }
            // A script's run stops here once the store refused a record of
            // it; its end then answers as `lost_claim` does.
            CallEnd::Lost => {
                let error = crate::calls::stale_claim(self.run_id);
                self.record(seq, tool, "failed", Some(&error));
                self.stop_with(Stop::Failed(error))
            }
        }
    }
}

/// Where a batch's calls that send nothing end (F1 of the re-check of
/// #285).
struct BatchEnds<'d> {
    done: &'d tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    /// Refused, denied or stopped: held until every call the batch sends is
    /// out.
    held: Mutex<Vec<(u64, ToolOutcome)>>,
    /// Calls the run stops at (APP-006): delivered last, once the batch's
    /// other calls are back and recorded.
    halted: Mutex<Vec<(u64, ToolOutcome)>>,
    /// A served denial that ends the run (APP-008, A8 on #291): delivered,
    /// never recorded again, once the batch's calls before it are out.
    served: Mutex<Vec<(u64, ToolOutcome)>>,
    /// Any other served outcome of a batch with calls to decide: held, as a
    /// live run holds what sends nothing, until every call the batch sends
    /// is out (F1), and never recorded again. A resumed script so gets
    /// nothing before the batch's answers are acted on, and ends as the
    /// live run did (R2 of the re-check of #291).
    early: Mutex<Vec<(u64, ToolOutcome)>>,
}

impl BatchEnds<'_> {
    /// Holds served call `seq`'s `outcome`, which does not end the run.
    fn serve_early(&self, seq: u64, outcome: ToolOutcome) {
        self.early
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((seq, outcome));
    }

    /// The served outcomes held by [`serve_early`](Self::serve_early).
    fn take_early(&self) -> Vec<(u64, ToolOutcome)> {
        std::mem::take(
            &mut *self
                .early
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Holds served call `seq`'s `outcome`, which ends the run.
    fn serve_later(&self, seq: u64, outcome: ToolOutcome) {
        self.served
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((seq, outcome));
    }

    /// Holds call `seq`'s `outcome`, which sent nothing. One that stops the
    /// run (APP-006) or ends it (APP-008) goes last, once the batch's other
    /// calls are back and recorded: the calls sent keep their outcomes.
    fn hold(&self, seq: u64, outcome: ToolOutcome) {
        let list = if matches!(outcome, ToolOutcome::Halt | ToolOutcome::End(_)) {
            &self.halted
        } else {
            &self.held
        };
        list.lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push((seq, outcome));
    }
}

/// A batch's call after [`Host::begin`].
enum Prepared<'c> {
    /// Refused before the gate, or by it at once: its outcome.
    Ended(ToolOutcome),
    /// Decided by the gate, to finish.
    Begun(Box<Begin<'c>>),
}

/// A begun call.
struct Begin<'c> {
    begun: Begun<'c>,
}

/// Runs every future at once, until all are done.
async fn join_all(mut futures: Vec<Pin<Box<dyn Future<Output = ()> + Send + '_>>>) {
    std::future::poll_fn(|cx| {
        futures.retain_mut(|future| future.as_mut().poll(cx).is_pending());
        if futures.is_empty() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
}

/// [`asking_tool`] of plan request `request`, as its items keep the plan's
/// sites, in the plan's order, each with its verdict: for a stored run that
/// waited for its plan and ended on its refusal (#397 with APP-008).
fn plan_request_tool(request: &ApprovalRow) -> Option<String> {
    request
        .items
        .iter()
        .find(|item| item.detail["verdict"] == "ask")
        .or_else(|| request.items.first())
        .map(|item| item.tool.clone())
}

/// The tool a refused plan counts its one denial of (ruling 3 on the merge
/// of #288 into #291): its first site that asks, in the order the plan
/// lists them, or its first site when none does.
fn asking_tool(items: &[crate::approvals::PlanItem]) -> String {
    items
        .iter()
        .find(|item| item.asked.verdict == "ask")
        .or_else(|| items.first())
        .map(|item| item.asked.tool.clone())
        .unwrap_or_default()
}

/// `executor_unavailable`.
/// The error of a script whose plan a person refused, or nobody answered
/// (APP-001): no call of it was made.
fn plan_refused(run_id: &str, answer: &PlanAnswer) -> ModelError {
    let (code, message, reason, approval_id) = match answer {
        PlanAnswer::TooLarge(line) => return plan_too_large(run_id, *line),
        PlanAnswer::Denied { approval_id } => (
            ErrorCode::ApprovalDenied,
            "The script was not run: the person asked to approve its plan refused it.",
            "The approver denied the script's tool calls, so none was made.",
            Some(approval_id),
        ),
        PlanAnswer::Expired { approval_id } => (
            ErrorCode::ApprovalExpired,
            "The script was not run: its plan was not approved in time.",
            "Nobody answered the approval request for its tool calls before it expired.",
            Some(approval_id),
        ),
        PlanAnswer::Approved { .. }
        | PlanAnswer::Elsewhere { .. }
        | PlanAnswer::Unavailable
        | PlanAnswer::Stored { .. }
        | PlanAnswer::Failed(_) => (
            ErrorCode::ApprovalUnavailable,
            "The script was not run: its plan needs a person's approval, and the request could \
             not be made.",
            "No approval request could be made or read for its tool calls.",
            None,
        ),
    };
    let mut details = json!({"run_id": run_id});
    if let Some(approval_id) = approval_id {
        details["approval_id"] = json!(approval_id);
    }
    ModelError::new(
        code,
        message,
        reason,
        "Do not run it again on your own; ask the user.",
    )
    .details(details)
}

/// The error of a script whose plan could not be asked about, since the site
/// on `line`, its first, alone is larger than a request may be (#407).
fn plan_too_large(run_id: &str, line: usize) -> ModelError {
    let limit = crate::approvals::MAX_REQUEST_BYTES;
    ModelError::new(
        ErrorCode::ApprovalUnavailable,
        format!(
            "The script was not run: its plan needs a person's approval, and the request would \
             pass {limit} bytes (1 MiB) with its first call alone, on line {line}."
        ),
        "A request names every rule and label that applies to a call, and this call has too many \
         to show, so nobody was asked.",
        "Do not run it again on your own; ask the user to make fewer rules or labels apply to \
         that call.",
    )
    .details(json!({
        "run_id": run_id,
        "line": line,
        "limit": "request_bytes",
        "limit_bytes": limit,
    }))
}

/// The error of a plan's retry whose script, or whose plan analyzed again,
/// is not the one its request was made for (APP-001): nothing runs, and the
/// request is left as it is.
pub(crate) fn not_the_plan(run_id: &str, approval_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InvalidAnswer,
        "The retried script is not the one whose plan was asked about, so it was not run.",
        "A plan's approval holds only for the script it was made for, with the same tool calls.",
        "Retry with the same `execute_code` arguments, or run the script again for a new plan.",
    )
    .details(json!({"run_id": run_id, "approval_id": approval_id}))
}

/// The error of a run whose plan was approved, and whose script, analyzed
/// again, no longer gives that plan (APP-001; criterion 8a of #397): the
/// policy, the listing or the conversation's taint changed since. Nothing
/// ran, and the script is the same: it must be run again for a new plan.
fn plan_changed(run_id: &str, approval_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::InvalidAnswer,
        "The script was not run: its plan changed since it was approved, so that approval no \
         longer holds.",
        "The policy, the tools, or the labels of what the conversation has read changed after \
         the person approved the plan, and the script's tool calls are no longer the ones they \
         were shown.",
        "Run the script again: it asks for a new plan.",
    )
    .details(json!({"run_id": run_id, "approval_id": approval_id}))
}

/// The error of a plan whose run already went on elsewhere (APP-001): the
/// `serve` whose script waited, or an earlier retry, claimed it first.
fn plan_claimed(run_id: &str, approval_id: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ApprovalDecided,
        "The script's plan was answered, and its run already went on in another call.",
        "A plan's run goes on once: where its script waited, or for the first retry that \
         claimed it.",
        format!("Read the run's result with `callgate runs show {run_id}`; do not run it again."),
    )
    .details(json!({"run_id": run_id, "approval_id": approval_id}))
}

/// What a call that would start or resume a run once `serve`'s stop has
/// begun did not do (#383, criterion 7).
#[derive(Debug, Clone, Copy)]
pub(crate) enum Stopped {
    /// A script's run.
    Script,
    /// A stored run's resume, by `resume_run` or a `requestState` retry.
    Resume,
}

/// `executor_unavailable` for a call that would start or resume a run once
/// `serve`'s stop has begun (#383, criterion 7): no run starts or resumes,
/// nothing is claimed and nothing is sent; a stored run stays stored, and
/// an answer a `requestState` retry carried is kept (C1 of the review of
/// #388 at `52dd9d12`).
pub(crate) fn stopping(what: Stopped) -> ModelError {
    let message = match what {
        Stopped::Script => "callgate is stopping, so the script did not start.",
        Stopped::Resume => "callgate is stopping, so the run was not resumed.",
    };
    ModelError::new(
        ErrorCode::ExecutorUnavailable,
        message,
        "Nothing ran and nothing was sent.",
        "Try again once callgate is running again.",
    )
}

/// Why [`Scripts::pool`] has no pool to give.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoPool {
    /// `serve` is ending, so no worker starts (#633): nothing failed.
    Stopping,
    /// It could not start, or the backoff after its last failed start is
    /// not over.
    Unavailable,
}

impl NoPool {
    /// What a call that would start (`Stopped::Script`) or resume
    /// (`Stopped::Resume`) a run is told.
    fn answer(self, what: Stopped) -> ModelError {
        match self {
            Self::Stopping => stopping(what),
            Self::Unavailable => unavailable(),
        }
    }
}

/// `executor_unavailable` for a stored run being resumed or continued
/// whose worker the stop refused (#633, the architect's 8140073614): the
/// run is ended as the stop ends one, before anything of this resume ran,
/// so a resume does not work later and the script is to be run again.
fn ended_by_the_stop() -> ModelError {
    ModelError::new(
        ErrorCode::ExecutorUnavailable,
        "callgate is stopping, so the run ended before it went on.",
        "Nothing more ran and nothing more was sent.",
        "Run the script again once callgate is running again.",
    )
}

fn unavailable() -> ModelError {
    ModelError::new(
        ErrorCode::ExecutorUnavailable,
        "callgate cannot run scripts here.",
        "The script sandbox could not start on this machine.",
        "Make each call with `call_tool` instead.",
    )
}

/// A script run's limits (`[execute.limits]` and `[limits] calls_per_run`;
/// runtime.md, "Limits"), with the defaults for what the config leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ScriptLimits {
    pub(crate) wall_ms: u64,
    pub(crate) cpu_ms: u64,
    pub(crate) memory_mb: u64,
    pub(crate) output_kb: u64,
    pub(crate) recursion: u32,
    pub(crate) calls_per_run: u32,
    /// `[limits] denials_per_run`: the denied call that ends a run
    /// (APP-008); `None`, the default, is no limit.
    pub(crate) denials_per_run: Option<u32>,
    /// `[limits] run_results_mb` (DAT-002).
    pub(crate) run_results_mb: u64,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            wall_ms: 30_000,
            cpu_ms: 30_000,
            memory_mb: 256,
            output_kb: 64,
            recursion: 1000,
            calls_per_run: 100,
            denials_per_run: None,
            run_results_mb: crate::sizes::DEFAULT_RUN_RESULTS_MB,
        }
    }
}

/// What the model is shown of a run's output: all of it, or, past
/// `output_kb`, its start, with the whole kept under a handle.
pub(crate) struct Shown {
    pub(crate) text: String,
    /// `false`, or the handle, the whole output's size and the size shown.
    pub(crate) truncated: Value,
    /// The line after the text when it was cut.
    pub(crate) notice: Option<String>,
}

impl Shown {
    /// The text, then the notice on a line of its own.
    fn with_notice(&self) -> String {
        match &self.notice {
            None => self.text.clone(),
            Some(notice) if self.text.is_empty() || self.text.ends_with('\n') => {
                format!("{}{notice}\n", self.text)
            }
            Some(notice) => format!("{}\n{notice}\n", self.text),
        }
    }
}

/// What a script that ended `done` printed, with its last expression's
/// `value` after it, on a line of its own, as the model is shown it: a
/// string as it is, anything else as JSON, `null` not at all.
pub(crate) fn with_value(mut output: String, value: &Value) -> String {
    let shown = match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    };
    if let Some(shown) = shown {
        if !output.is_empty() && !output.ends_with('\n') {
            output.push('\n');
        }
        output.push_str(&shown);
        output.push('\n');
    }
    output
}

/// `output` as the model is shown it. Past `max` bytes it is cut at a
/// character boundary, and `keep` stores the whole of it and returns its
/// handle (`None`: it could not be kept).
pub(crate) fn show(
    output: String,
    max: usize,
    keep: impl FnOnce(String) -> Option<String>,
) -> Shown {
    if output.len() <= max {
        return Shown {
            text: output,
            truncated: json!(false),
            notice: None,
        };
    }
    let cut = floor_boundary(&output, max);
    let total = output.len();
    let text = output[..cut].to_owned();
    let handle = keep(output);
    let shown = format!("{} of {} shown", size(max), size(total));
    let notice = match &handle {
        Some(handle) => format!(
            "[output truncated: {shown}. Read more in a script with \
             callgate.read_output(\"{handle}\", offset={cut})]"
        ),
        None => format!("[output truncated: {shown}. The rest could not be kept.]"),
    };
    Shown {
        text,
        truncated: json!({"handle": handle, "total_bytes": total, "returned_bytes": cut}),
        notice: Some(notice),
    }
}

/// `bytes` for people: whole kilobytes as `64 KB`, else one decimal, in KB
/// under a megabyte and MB from there (1 KB is 1,024 bytes, as `output_kb`).
pub(crate) fn size(bytes: usize) -> String {
    const KB: usize = 1024;
    #[allow(clippy::cast_precision_loss)]
    let float = bytes as f64;
    if bytes < KB * KB {
        if bytes.is_multiple_of(KB) {
            format!("{} KB", bytes / KB)
        } else {
            format!("{:.1} KB", float / KB as f64)
        }
    } else {
        format!("{:.1} MB", float / (KB * KB) as f64)
    }
}

impl ScriptLimits {
    /// The limits a config sets, over the defaults.
    pub(crate) fn from_config(
        limits: &ExecuteLimits,
        calls_per_run: Option<u64>,
        denials_per_run: Option<u64>,
    ) -> Self {
        let defaults = Self::default();
        Self {
            wall_ms: limits.wall_ms.unwrap_or(defaults.wall_ms),
            cpu_ms: limits.cpu_ms.unwrap_or(defaults.cpu_ms),
            memory_mb: limits.memory_mb.unwrap_or(defaults.memory_mb),
            output_kb: limits.output_kb.unwrap_or(defaults.output_kb),
            recursion: limits.recursion.unwrap_or(defaults.recursion),
            calls_per_run: calls_per_run.map_or(defaults.calls_per_run, |n| {
                u32::try_from(n).unwrap_or(u32::MAX)
            }),
            denials_per_run: denials_per_run.map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
            run_results_mb: defaults.run_results_mb,
        }
    }

    /// How many times a run may suspend: `calls_per_run`, and 1000 more for
    /// reads of outputs and lookups, which are no tool calls.
    fn suspensions(&self) -> u32 {
        self.calls_per_run.saturating_add(1000)
    }

    /// `output_kb`, in bytes: the most output the model is shown.
    pub(crate) fn output_bytes(&self) -> usize {
        usize::try_from(self.output_kb.saturating_mul(1024)).unwrap_or(usize::MAX)
    }

    /// What a replay of a run with these limits needs beside its script
    /// (JRN-005): `seed` and `clock_ms` as the worker gets them, the
    /// SHA-256 of `stubs`, and every limit beside `wall_ms`.
    pub(crate) fn replay_facts(&self, seed: u64, clock_ms: u64, stubs: &str) -> ReplayFacts {
        ReplayFacts {
            seed,
            clock_ms,
            stubs_hash: stubs_hash(stubs),
            cpu_ms: self.cpu_ms,
            memory_mb: self.memory_mb,
            output_kb: self.output_kb,
            recursion: self.recursion,
            calls_per_run: self.calls_per_run,
        }
    }

    /// The limits `request`'s run is held to, for the words of its answer
    /// (the ruling 8138682519 on #584): a `limit_exceeded` answer names the
    /// value enforced on that run. Each limit a run carries is read from
    /// its request, which for a resumed run is built from its snapshot
    /// (data.md); a new run's request has these limits ([`apply`]). The
    /// rest are this configuration's:
    ///
    /// - `wall_ms`: the run's, `limits.duration_ms`;
    /// - `cpu_ms`: the run's, `cpu_ms`;
    /// - `memory_mb`, in the count's words and in a worker's that ran out
    ///   of memory: the run's, `limits.memory_bytes` in whole MiB, rounded
    ///   up;
    /// - `recursion`: the run's, `limits.recursion_depth`;
    /// - `calls_per_run`, and the suspensions it allows: the run's,
    ///   `max_calls`;
    /// - `output_kb`, `denials_per_run` and `run_results_mb`: this
    ///   configuration's. No `limit_exceeded` text names them from here: a
    ///   resumed run's results and denials are counted against its own
    ///   limits where they are counted (`Results`, `Denials`), and
    ///   `output_kb` only cuts what is shown.
    ///
    /// [`apply`]: Self::apply
    pub(crate) fn held(&self, request: &RunRequest) -> ScriptLimits {
        ScriptLimits {
            wall_ms: request.limits.duration_ms,
            cpu_ms: request.cpu_ms,
            memory_mb: request.limits.memory_bytes.div_ceil(1024 * 1024),
            recursion: request.limits.recursion_depth,
            calls_per_run: request.max_calls,
            ..*self
        }
    }

    /// `request` with these limits.
    pub(crate) fn apply(&self, request: RunRequest) -> RunRequest {
        request
            .limits(Limits {
                memory_bytes: self.memory_mb.saturating_mul(1024 * 1024),
                recursion_depth: self.recursion,
                duration_ms: self.wall_ms,
                // Lookups, reads and refused operations suspend too; the call
                // limit is the one a script meets first.
                suspensions: self.suspensions(),
            })
            .max_calls(self.calls_per_run)
            .cpu_ms(self.cpu_ms)
    }

    /// What a worker that ran out of memory means (#584, condition 6 of
    /// 8115414003): the worker's room holds the interpreter's `memory_mb`,
    /// and the code a script parses while it runs takes room too. Not that
    /// the script "used more than" `memory_mb`, which is not known on this
    /// path.
    fn out_of_memory_text(&self) -> String {
        format!(
            "its worker ran out of memory. The worker has room for the script's {} MiB \
             (`memory_mb`), and code the script parses while it runs (`eval`, `exec`, \
             annotations written as text) takes room too.",
            self.memory_mb
        )
    }

    /// What hitting `limit` means, naming the configured value.
    fn text(&self, limit: LimitKind) -> String {
        match limit {
            LimitKind::WallTime => format!(
                "it ran longer than {} ms (`wall_ms`), tool calls included.",
                self.wall_ms
            ),
            LimitKind::CpuTime => format!(
                "it used more than {} ms of CPU time (`cpu_ms`).",
                self.cpu_ms
            ),
            LimitKind::Memory => {
                format!(
                    "it used more than {} MiB of memory (`memory_mb`).",
                    self.memory_mb
                )
            }
            LimitKind::ToolCalls => format!(
                "it tried to make more than {} tool calls (`calls_per_run`); the call past the \
                 limit was not made.",
                self.calls_per_run
            ),
            LimitKind::Output => {
                "it printed more than 16 MiB, the hard cap on a run's output.".to_owned()
            }
            LimitKind::Recursion => {
                format!(
                    "its calls nested deeper than {} (`recursion`).",
                    self.recursion
                )
            }
            LimitKind::MessageSize => "a tool call's arguments, or its final value, are larger \
                                       than the protocol's 8 MiB message limit; nothing was \
                                       sent."
                .to_owned(),
            LimitKind::Suspensions => format!(
                "it suspended more than {} times: tool calls, `callgate.read_output` and lookups \
                 together, at most `calls_per_run` + 1000.",
                self.suspensions()
            ),
        }
    }
}

/// The calls' lines and the run id, after the output.
fn trailer(run_id: &str, summary: &[Summary]) -> String {
    let count = summary.len();
    let mut out = format!(
        "run {run_id}: {count} tool call{}",
        if count == 1 { "" } else { "s" }
    );
    for call in summary {
        out.push('\n');
        out.push_str(&call.line());
    }
    out
}

/// The answer to a script that finished: what it printed, then its final
/// value on a line of its own (a string as it is, anything else as JSON;
/// `None` adds nothing), redacted and shown as [`show`] cuts it.
#[cfg(test)]
fn done(
    run_id: &str,
    output: String,
    value: &Value,
    summary: &[Summary],
    secrets: &crate::redaction::LoadedSecrets,
    max: usize,
    keep: impl FnOnce(String) -> Option<String>,
) -> CallToolResult {
    done_redacted(run_id, output, value, summary, secrets, max, keep).0
}

/// [`done`]'s answer, and whether redaction changed what the script printed
/// (`run_finished.output_redacted`, F2 of the review of #277).
fn done_redacted(
    run_id: &str,
    output: String,
    value: &Value,
    summary: &[Summary],
    secrets: &crate::redaction::LoadedSecrets,
    max: usize,
    keep: impl FnOnce(String) -> Option<String>,
) -> (CallToolResult, bool) {
    let output = with_value(output, value);
    let redacted_text = secrets.text(&output);
    let redacted = redacted_text != output;
    drop(output);
    let shown = show(redacted_text, max, keep);
    let calls: Vec<Value> = summary.iter().map(Summary::json).collect();
    let text = if shown.text.is_empty() {
        format!(
            "The script printed nothing.\n\n{}",
            trailer(run_id, summary)
        )
    } else {
        format!("{}\n{}", shown.with_notice(), trailer(run_id, summary))
    };
    let mut result = CallToolResult::success(vec![ContentBlock::text(text)]);
    result.structured_content = Some(json!({
        "output": shown.text,
        "run_id": run_id,
        "calls": calls,
        "truncated": shown.truncated,
    }));
    (result, redacted)
}

/// `kind` as `run_finished.failure` records it (F1 of the review of
/// #277): `syntax`, `unsupported_feature`, `runtime`, `limit` or
/// `internal`. A script too deep to read records none, as the plan's
/// refusal of one records none (#495), so the two paths read the same.
pub(crate) fn failure_kind(kind: FailureKind) -> Option<&'static str> {
    Some(match kind {
        FailureKind::Syntax => "syntax",
        FailureKind::UnsupportedFeature => "unsupported_feature",
        FailureKind::Runtime => "runtime",
        FailureKind::Limit => "limit",
        FailureKind::Internal => "internal",
        FailureKind::TooDeep => return None,
        FailureKind::PastBound => return None,
    })
}

/// How a script failed, as the executor reported it.
pub(crate) struct Failure<'a> {
    kind: FailureKind,
    message: &'a str,
    line: Option<u32>,
    limit: Option<LimitKind>,
}

/// The refusal of a script of `bytes` bytes, more than [`MAX_SCRIPT_BYTES`]
/// (#486; ruling 8045617870 on #251, and 8110750378 on #580): `limit_exceeded`,
/// naming the limit, its value and the script's size, and saying that
/// larger data goes to a tool directly.
fn script_too_long(run_id: &str, bytes: usize) -> ModelError {
    ModelError::new(
        ErrorCode::LimitExceeded,
        format!(
            "The script was not run: it is {bytes} bytes, more than the {MAX_SCRIPT_BYTES} bytes \
             (64 KiB) a script may have (`script_bytes`)."
        ),
        "callgate refuses a script this long before it reads its tool calls or runs any of it; \
         the limit is not a setting.",
        "Send a shorter script: pass larger data to a tool directly, not in the script's text, \
         or split the work into several scripts.",
    )
    .details(json!({
        "run_id": run_id,
        "limit": "script_bytes",
        "limit_bytes": MAX_SCRIPT_BYTES,
        "script_bytes": bytes,
    }))
}

/// The answer to a script the worker refused before it parsed it, past one
/// of the plan's pre-scan bounds (#518): the plan's own refusal for that
/// bound, so a script reads the same with or without a plan.
/// `WorkerMessage::check` read the bound when the message arrived, so a
/// message that names none never comes here; were it to, the plan's
/// refusal for nesting is the answer.
fn past_bound(run_id: &str, message: &str) -> ModelError {
    let exceeded = callgate_proto::prescan::read_refusal(
        message,
        &callgate_proto::prescan::Bounds::PLAN,
        MAX_SCRIPT_BYTES + 1,
    )
    .unwrap_or(callgate_proto::prescan::Exceeded::Nesting);
    crate::plan::script_error(run_id, &callgate_catalog::plan::PlanError::past(exceeded))
}

/// The answer to a script the worker found too deep to read (#495): the
/// plan's own refusal of one ([`crate::plan::script_error`]), with the
/// depth the worker measured and the bound in its first sentence. Nothing
/// ran, so there is no second or third block, and `details` hold only
/// `run_id`. `depth` is the worker's message, which the protocol holds to
/// a depth past the bound in decimal.
fn too_deep(run_id: &str, depth: &str) -> ModelError {
    ModelError::new(
        ErrorCode::ScriptError,
        format!(
            "The script was not run: it nests too deep: its syntax tree is {depth} levels deep, \
             more than {}.",
            callgate_proto::tree::MAX_DEPTH
        ),
        "Every script's tool calls are read before it runs, and this one cannot be read.",
        "Split the work into smaller, simpler scripts.",
    )
    .details(json!({"run_id": run_id}))
}

/// The answer to a script that failed: a DX-002 error, then what it printed
/// before it failed, as [`show`] cut it.
fn failed(
    run_id: &str,
    failure: &Failure<'_>,
    limits: &ScriptLimits,
    partial_output: Shown,
    summary: &[Summary],
) -> CallToolResult {
    let Failure {
        kind,
        message,
        line,
        limit,
    } = *failure;
    let place = line.map_or_else(String::new, |line| format!(" at line {line}"));
    let (code, what, reason, next) = match kind {
        FailureKind::Limit => (
            ErrorCode::LimitExceeded,
            match limit {
                Some(limit) => format!("The script was stopped{place}: {}", limits.text(limit)),
                None => format!("The script was stopped{place}: {}", stop(message)),
            },
            if limit == Some(LimitKind::Recursion) {
                // CPython's behaviour, and Monty's: a script may catch it (#126).
                "It called itself too deeply and did not catch the `RecursionError`.".to_owned()
            } else {
                "It hit one of its run's limits, so callgate stopped it; catching the error does \
                 not save a run."
                    .to_owned()
            },
            "Do less in one script: fewer calls, smaller values, or print only what you need.",
        ),
        FailureKind::TooDeep => return error_result(&too_deep(run_id, message)),
        FailureKind::PastBound => return error_result(&past_bound(run_id, message)),
        FailureKind::Syntax => (
            ErrorCode::ScriptError,
            format!("The script does not parse{place}: {}", stop(message)),
            "It must be valid Python.".to_owned(),
            "Fix the syntax and run it again.",
        ),
        FailureKind::UnsupportedFeature => (
            ErrorCode::ScriptError,
            format!(
                "The script uses a feature callgate's Python does not have{place}: {}",
                stop(message)
            ),
            "Scripts run in Monty, a subset of Python without `super()`, subclasses of built-in \
             classes, metaclasses, method decorators, generator functions, `del`, `async with`, \
             `async for`, third-party packages and several standard library modules."
                .to_owned(),
            "Write it without that feature and run it again.",
        ),
        FailureKind::Runtime => (
            ErrorCode::ScriptError,
            format!("The script failed{place}: {}", stop(message)),
            "It raised an exception that it did not catch.".to_owned(),
            "Fix the script and run it again; what it printed before is below.",
        ),
        FailureKind::Internal => return internal(run_id, summary, false),
    };
    failed_answer(
        run_id,
        line,
        ModelError::new(code, what, reason, next),
        &partial_output,
        summary,
    )
}

/// The answer to a script whose worker ran out of memory and ended (#584,
/// condition 6 of 8115414003), whichever way: its allocator was refused or
/// passed its ceiling, or the address space refused a stack segment of the
/// parser. `limit_exceeded`, naming `memory_mb`, as [`failed`] answers a
/// limit, without the line, which is not known.
fn out_of_memory(
    run_id: &str,
    limits: &ScriptLimits,
    partial_output: Shown,
    summary: &[Summary],
) -> CallToolResult {
    failed_answer(
        run_id,
        None,
        ModelError::new(
            ErrorCode::LimitExceeded,
            format!("The script was stopped: {}", limits.out_of_memory_text()),
            "It hit one of its run's limits, so callgate stopped it; catching the error does \
             not save a run.",
            "Use less memory in one script, and parse less text while it runs.",
        ),
        &partial_output,
        summary,
    )
}

/// A failed run's answer: `error` with the run's `details`, then what the
/// script printed before it failed, then its report.
fn failed_answer(
    run_id: &str,
    line: Option<u32>,
    error: ModelError,
    partial_output: &Shown,
    summary: &[Summary],
) -> CallToolResult {
    let mut base = Map::new();
    base.insert("run_id".into(), json!(run_id));
    base.insert("line".into(), json!(line));
    base.insert("truncated".into(), partial_output.truncated.clone());
    let (details, listed) = report_details(base, summary);
    let error = error.details(details);
    let mut result = error_result(&error);
    let printed = if partial_output.text.is_empty() {
        "It printed nothing before it failed.".to_owned()
    } else {
        format!(
            "What it printed before it failed:\n{}",
            partial_output.with_notice()
        )
    };
    result.content.push(ContentBlock::text(printed));
    result
        .content
        .push(report_block(run_id, summary, &listed, line));
    result
}

/// A failure's `details` (JRN-003; data.md, "Partial-failure report"):
/// `base`, then `calls`, `calls_total` and `calls_shown`, within
/// [`callgate_proto::errors::MAX_DETAILS_BYTES`] serialized, so they stay
/// JSON (ruling 3 on #220's review). When every call does not fit, the
/// first ones that do are kept, and the last call, the one the script
/// failed at or after. Also the indexes of the calls kept.
fn report_details(base: Map<String, Value>, summary: &[Summary]) -> (Value, Vec<usize>) {
    let details = |listed: &[usize]| {
        let mut details = base.clone();
        details.insert(
            "calls".into(),
            Value::Array(listed.iter().map(|&i| summary[i].report_json()).collect()),
        );
        details.insert("calls_total".into(), json!(summary.len()));
        details.insert("calls_shown".into(), json!(listed.len()));
        Value::Object(details)
    };
    let fits = |listed: &[usize]| {
        details(listed).to_string().len() <= callgate_proto::errors::MAX_DETAILS_BYTES
    };
    let all: Vec<usize> = (0..summary.len()).collect();
    if fits(&all) {
        return (details(&all), all);
    }
    let last = summary.len() - 1;
    let mut listed = vec![last];
    for index in 0..last {
        let mut tried = listed[..listed.len() - 1].to_vec();
        tried.push(index);
        tried.push(last);
        if !fits(&tried) {
            break;
        }
        listed = tried;
    }
    if !fits(&listed) {
        listed.clear();
    }
    (details(&listed), listed)
}

/// A failure's report (JRN-003), a content block of its own after what the
/// script printed, so printed text cannot pass for it (G2 of the
/// architect's review of #292): how many calls completed, each call
/// `listed` as [`Summary::report_line`] in order, the line the script
/// failed at, and, when any call completed or may have taken effect, that
/// submitting it again repeats them (ruling 1 on #220's review: a failed
/// run is never resumed). Every part is callgate's own, and it is escaped
/// as untrusted text all the same (criterion 7).
fn report_block(
    run_id: &str,
    summary: &[Summary],
    listed: &[usize],
    line: Option<u32>,
) -> ContentBlock {
    let text = report(run_id, summary, listed, line);
    ContentBlock::text(callgate_proto::text::escape_untrusted(&text, true))
}

fn report(run_id: &str, summary: &[Summary], listed: &[usize], line: Option<u32>) -> String {
    let count = summary.len();
    let completed = summary.iter().filter(|call| call.completed()).count();
    let unknown = summary.iter().any(|call| call.unknown);
    let mut out = format!(
        "run {run_id}: {count} tool call{}",
        if count == 1 { "" } else { "s" }
    );
    if count > 0 {
        out.push_str(&format!(
            "\n{completed} call{} completed",
            if completed == 1 { "" } else { "s" }
        ));
        if listed.len() < count {
            out.push_str(&format!(
                "; {} of the {count} calls are listed, and `callgate runs show {run_id}` lists \
                 them all",
                listed.len()
            ));
        }
        out.push('.');
    }
    for &index in listed {
        out.push('\n');
        out.push_str(&summary[index].report_line());
    }
    // After the calls, the line the script failed at; the error's message
    // names it already when there is no call to follow.
    if let (Some(line), true) = (line, count > 0) {
        out.push_str(&format!("\nThen the script failed at line {line}."));
    }
    if completed > 0 || unknown {
        out.push_str(&format!("\n\n{AGAIN}"));
    }
    out
}

/// The last sentence of a failure report that lists a call that completed
/// or may have taken effect (ruling 1 on #220's review; G1 of the review
/// of #292).
const AGAIN: &str = "Submitting this script again starts a new run and repeats these calls.";

/// Whether a call that ended with `status` (and `error`) may have taken
/// effect though callgate has no answer for it. Fail-safe (G1 of the
/// architect's review of #292, extending ruling 4 on #220's review): every
/// call is, unless it completed (`ok`, `tool_error`) or is known not to
/// have been sent:
/// - `rejected` (before the gate, the lookup's `server_unavailable` too) or
///   `denied` (by the gate, or a decision it could not record);
/// - `failed` with `journal_error` or `credentials_unavailable`, or with a
///   `server_unavailable` whose cause is `listing_changed`,
///   `listing_too_large`, `not_allowed`, `not_sent_in_time` or `stopping`:
///   the table on #787 has every way to each;
/// - `failed` with `tool_quarantined` or `unknown_tool`, which only the
///   check of a call's tool before it is sent gives (`Calls::rechecked`).
///
/// So a `timeout`, a `server_unavailable` once sent, a `protocol_error`, an
/// `unsupported_response` (an answer callgate could not pass on), an
/// `internal_error` after the call left, and a call abandoned in flight are
/// all of unknown outcome, and so is any status or code this list does not
/// know.
fn outcome_unknown(status: &str, error: Option<&ModelError>) -> bool {
    match status {
        "ok" | "tool_error" | "rejected" | "denied" => false,
        "failed" => !error.is_some_and(known_not_sent),
        _ => true,
    }
}

/// `result`, answered to a script's call, as [`Calls::send_shaped`] takes
/// it (#788): normalized and redacted into `given`, for
/// [`Host::outcome_given`], and marked for the journal when its value nests
/// deeper than a script is given ([`MAX_VALUE_DEPTH`]).
fn for_a_script(
    result: CallToolResult,
    secrets: &LoadedSecrets,
    given: &mut Option<(Normalized, usize)>,
) -> crate::sizes::Shaped {
    let (normalized, depth) = normalized_for_a_script(&result, secrets);
    *given = Some((normalized, depth));
    if depth > MAX_VALUE_DEPTH {
        crate::sizes::Shaped::too_deep(result, depth)
    } else {
        crate::sizes::Shaped::whole(result)
    }
}

/// `result` normalized as a script gets it, a tool error's message
/// redacted (the value is redacted whole after), and how deep its value
/// nests ([`value_depth`]; `0` for a tool error).
fn normalized_for_a_script(
    result: &CallToolResult,
    secrets: &LoadedSecrets,
) -> (Normalized, usize) {
    let normalized = normalize_redacted(result, Some(secrets));
    let depth = match &normalized {
        Normalized::Value(value) => value_depth(value),
        Normalized::ToolError { .. } => 0,
    };
    (normalized, depth)
}

/// Whether a call that `failed` with `error` is known not to have been
/// sent ([`outcome_unknown`]).
fn known_not_sent(error: &ModelError) -> bool {
    match error.code() {
        ErrorCode::JournalError
        | ErrorCode::CredentialsUnavailable
        | ErrorCode::ToolQuarantined
        | ErrorCode::UnknownTool => true,
        ErrorCode::ServerUnavailable => error
            .details_value()
            .and_then(|details| details.get("cause"))
            .and_then(Value::as_str)
            .is_some_and(|cause| {
                matches!(
                    cause,
                    "listing_changed"
                        | "listing_too_large"
                        | "not_allowed"
                        | "not_sent_in_time"
                        | "stopping"
                )
            }),
        _ => false,
    }
}

/// The answer when the host ended the run at a call (APP-008): its error,
/// with the run's id and the partial-failure report's `calls` in its
/// details, then what the script printed, then the report (JRN-003; ruling
/// 4 on #291), as any failed run's answer has them.
fn ended(
    run_id: &str,
    error: &ModelError,
    partial_output: Shown,
    summary: &[Summary],
) -> CallToolResult {
    let mut base = match error.details_value() {
        Some(Value::Object(details)) => details.clone(),
        _ => Map::new(),
    };
    base.insert("run_id".into(), json!(run_id));
    base.insert("truncated".into(), partial_output.truncated.clone());
    let (details, listed) = report_details(base, summary);
    let mut result = error_result(&error.clone().details(details));
    let printed = if partial_output.text.is_empty() {
        "It printed nothing before the run ended.".to_owned()
    } else {
        format!(
            "What it printed before the run ended:\n{}",
            partial_output.with_notice()
        )
    };
    result.content.push(ContentBlock::text(printed));
    result
        .content
        .push(report_block(run_id, summary, &listed, None));
    result
}

/// The answer when the worker itself failed. With `journaled`, it broke the
/// sandbox protocol, and the run's journal entry has the cause.
fn internal(run_id: &str, summary: &[Summary], journaled: bool) -> CallToolResult {
    let (reason, next) = if journaled {
        (
            "The sandboxed worker running it broke the sandbox protocol, so callgate stopped it."
                .to_owned(),
            format!(
                "Do not run it again; tell the user. The journal entry of run `{run_id}` has the \
                 cause."
            ),
        )
    } else {
        (
            "The sandboxed worker running it stopped unexpectedly; it has been replaced."
                .to_owned(),
            format!("Run the script again; if it keeps failing, tell the user (run `{run_id}`)."),
        )
    };
    let mut base = Map::new();
    base.insert("run_id".into(), json!(run_id));
    let (details, listed) = report_details(base, summary);
    let error = ModelError::new(
        ErrorCode::InternalError,
        "callgate could not finish running the script.",
        reason,
        next,
    )
    .details(details);
    let mut result = error_result(&error);
    // The same report as any failure's (JRN-003).
    if !summary.is_empty() {
        result
            .content
            .push(report_block(run_id, summary, &listed, None));
    }
    result
}

/// `text` ending in a full stop, unless it ends in one already.
fn stop(text: &str) -> String {
    let text = text.trim_end();
    if text.ends_with(['.', '!', '?', '…']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

/// The bytes of a failure's message kept in the error's first sentence,
/// which also says where the script failed; the rest of the rendering
/// keeps its room.
const MAX_FAILURE_MESSAGE_BYTES: usize = 900;

/// A script's failure as the model and the journal get it (#146): the
/// worker's message, which can quote what the script holds or a model wrote
/// in it, redacted, its control characters escaped, then cut to fit the
/// error's first sentence, the start of a secret at the cut dropped. The
/// worker cut a long message (at 4,000 characters, `…`) before anything
/// could redact it: the start of a secret at that cut is dropped too.
fn failure_message(message: &str, secrets: &LoadedSecrets) -> String {
    let cut_by_worker = message.ends_with('…')
        && message.chars().count() == callgate_proto::MAX_FAILURE_MESSAGE_CHARS + 1;
    let mut redacted = secrets.text(message);
    if let Some(kept) = redacted.strip_suffix('…').filter(|_| cut_by_worker) {
        let partial = crate::redaction::partial_suffix(secrets, kept);
        let mut end = kept.len().saturating_sub(partial);
        while !kept.is_char_boundary(end) {
            end -= 1;
        }
        redacted = format!("{}…", &kept[..end]);
    }
    // A tool's or a script's text can hold control characters: escaped, so
    // it can neither drive a terminal nor show other text than it holds
    // (JRN-003 criterion 7).
    let escaped = callgate_proto::text::escape_untrusted(&redacted, false);
    redact_and_cut_bytes(&escaped, MAX_FAILURE_MESSAGE_BYTES, "…", Some(secrets))
}

/// A name a worker asked for, as the journal and the log keep it: redacted
/// with `secrets`, control characters escaped, then cut at 128 characters,
/// the start of a secret at the cut dropped (#146).
fn shown_name(name: &str, secrets: &LoadedSecrets) -> String {
    const MAX: usize = 128;
    let escaped: String = secrets
        .text(name)
        .chars()
        .flat_map(|c| {
            let shown: Vec<char> = if c.is_control() {
                c.escape_default().collect()
            } else {
                vec![c]
            };
            shown
        })
        .collect();
    redact_and_cut_chars(&escaped, MAX, "…", Some(secrets))
}

#[cfg(test)]
mod tests {
    use callgate_testkit::gate::FixedState as _;
    mod runner_scopes;

    use super::*;

    /// A surface for the scripts these tests run: a script's run shapes no
    /// direct call's result (#390).
    struct Unshaped;

    impl Shaper for Unshaped {
        fn shape(
            &self,
            _calls: &Calls,
            _run_id: &str,
            _name: &str,
            _tool: &Tool,
            result: CallToolResult,
            _from: &CallContext,
        ) -> crate::sizes::Shaped {
            crate::sizes::Shaped::whole(result)
        }

        fn offers_resume_run(&self) -> bool {
            true
        }
    }

    /// D of the architect's review of #396: a one-call run whose request
    /// refused its call ends with errors.md's one-call examples, to the
    /// byte: they name the call and the same call again, never
    /// `resume_run` or a script.
    #[test]
    fn app_002_d_a_one_call_runs_refusals_are_errors_md_golden() {
        for (refusal, code, n) in [
            (Refusal::Expired, "approval_expired", 4),
            (Refusal::Unused, "approval_expired", 5),
            (Refusal::Denied, "approval_denied", 3),
        ] {
            let error = call_refused(
                "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8",
                "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P",
                refusal,
            );
            let text = error.text();
            assert_eq!(text, crate::suspend::errors_md_example(code, n), "{code}");
            assert!(
                !text.contains("resume_run") && !text.contains("script"),
                "{text}"
            );
        }
    }

    /// D of the architect's review of #396, on the merge of #291: a
    /// one-call run that some process may still run answers `run_resuming`
    /// with errors.md's fifth example, to the byte. It names the same call
    /// again, never `resume_run`, which passthrough does not offer.
    #[tokio::test]
    async fn app_002_d_a_one_call_run_still_running_is_errors_md_golden() {
        use std::sync::Arc;

        use callgate_journal::{Journal, JournalConfig, MemoryStore, ResultKey};

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let suspensions = Suspensions::new(
            store,
            Arc::new(ResultKey::new([3; 32])),
            journal,
            Duration::from_secs(30),
        );
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let approval_id = "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P";
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1"}),
        };
        let one_call = Snapshot::of_call(run_id, LOCAL_USER, Some("conv-1"), call, 120_000);
        let stored = RowHold::new();
        Suspend {
            suspensions: &suspensions,
            snapshot: &one_call,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: false,
        }
        .store(
            approval_id,
            1,
            &callgate_journal::ApprovalRow {
                approval_id: approval_id.to_owned(),
                run_id: run_id.to_owned(),
                user: LOCAL_USER.to_owned(),
                kind: "call".to_owned(),
                text: "a request".to_owned(),
                created_ms: 0,
                expires_at_ms: u64::MAX,
                items: Vec::new(),
                state: callgate_journal::ApprovalState::Pending,
                tokens: std::collections::BTreeMap::new(),
                approver: None,
                channel: None,
                decided_ms: None,
            },
        )
        .await
        .expect("stored");
        let row = suspensions.peek(run_id).await.expect("peek").expect("row");
        // 4.5 s before the row's wall-time deadline: retryable in 5 s.
        let now = row.live_until_ms - 4_500;
        assert!(suspensions.may_run(&row, now), "the run may still run");
        let answer = still_running(&suspensions, &row, now);
        let text = answer
            .content
            .iter()
            .filter_map(|content| content.as_text().map(|text| text.text.clone()))
            .collect::<String>();
        assert_eq!(text, crate::suspend::errors_md_example("run_resuming", 5));
        assert!(!text.contains("resume_run"), "{text}");
    }

    /// The architect's ruling on #466 at `30ecad76`, question 2: a script's
    /// run that ended after it sent calls, in its own words, as errors.md
    /// shows it, with the details `unknown_outcome` has everywhere.
    /// #435, part 4, over #427: an answer a resumed run journaled before it
    /// replayed is no call that went on. A run that ended before the call
    /// that asked answers a retry with its own end, not `approval_decided`.
    #[test]
    fn app_006_an_answer_alone_is_no_call_that_went_on() {
        use callgate_journal::{Entry, EntryKind};
        let entry = |kind, data| Entry {
            run_id: "run_1".to_owned(),
            index: 0,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        };
        let answer = |kind: &str| {
            let data = json!({"approval_id": "apr_1", "kind": kind, "response": "approved"});
            entry(EntryKind::Approval, data)
        };
        let decision = |id: &str| {
            let data = json!({"sequence": 1, "verdict": "allow", "approval_id": id});
            entry(EntryKind::Decision, data)
        };
        let ended = |data| entry(EntryKind::RunFinished, data);
        let diverged = || ended(json!({"state": "failed", "code": "replay_diverged"}));

        assert!(!went_on("apr_1", &[answer("call"), diverged()]));
        assert!(!went_on(
            "apr_1",
            &[answer("call"), decision("apr_2"), diverged()]
        ));
        assert!(!went_on("apr_1", &[diverged()]), "no answer was taken");
        assert!(went_on("apr_1", &[answer("call"), decision("apr_1")]));
        // A plan's answer is journaled before the checks that can end the run
        // without running its script (item 5 of 8083933200 on #519): only a
        // `running` state after it says that the script ran.
        let changed = || ended(json!({"state": "denied", "code": "invalid_answer"}));
        assert!(!went_on("apr_1", &[answer("plan"), changed()]));
        let state = |state: &str| entry(EntryKind::RunState, json!({"state": state}));
        assert!(!went_on(
            "apr_1",
            &[state("running"), answer("plan"), changed()]
        ));
        assert!(went_on(
            "apr_1",
            &[answer("plan"), state("running"), diverged()]
        ));
        let refused = json!({"state": "denied", "code": "approval_denied", "approval_id": "apr_1"});
        assert!(!went_on("apr_1", &[answer("call"), ended(refused)]));
    }

    /// C of the architect's 8085417356: one order, `went_on` first. A run
    /// went on with request R1, whose call was sent, then asked R2, was
    /// refused and ended. With its row gone, R1's retry is told that its
    /// call went on (`approval_decided`, `None` here), and R2's gets the
    /// refusal that ended the run.
    #[test]
    fn app_006_a_request_whose_call_was_sent_is_not_told_a_later_refusal() {
        use callgate_journal::{Entry, EntryKind};
        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let entry = |kind, data| Entry {
            run_id: RUN.to_owned(),
            index: 0,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        };
        let answered = |id: &str, response: &str| {
            let data = json!({"approval_id": id, "kind": "call", "response": response});
            entry(EntryKind::Approval, data)
        };
        let call = |seq: u64| {
            let data = json!({"sequence": seq, "tool": "svc.refund"});
            entry(EntryKind::Call, data)
        };
        for (response, code) in [
            ("denied", "approval_denied"),
            ("expired", "approval_expired"),
        ] {
            let allow = json!({"sequence": 1, "tool": "svc.refund", "verdict": "allow",
                "approval_id": "apr_1"});
            let refused = json!({"state": "denied", "code": code, "cause": code,
                "approval_id": "apr_2"});
            let entries = [
                entry(
                    EntryKind::RunStarted,
                    json!({"mode": "code", "user": LOCAL_USER}),
                ),
                call(1),
                answered("apr_1", "approved"),
                entry(EntryKind::Decision, allow),
                entry(EntryKind::Result, json!({"sequence": 1, "status": "ok"})),
                call(2),
                answered("apr_2", response),
                entry(EntryKind::RunFinished, refused),
            ];
            assert_eq!(
                end_says(RUN, "apr_1", &entries),
                None,
                "{code}: R1's call was sent"
            );
            let told = end_says(RUN, "apr_2", &entries).expect("the refusal");
            assert_eq!(code_in(&told), code, "{told:?}");
        }
    }

    /// Item 8 of the architect's read of #519 (8083933200), criterion 14's
    /// condition 3: an end that was journaled and not kept is built again
    /// naming the call its `run_finished` names, so the claimer that ended
    /// the run and every later one say the same. Calls 1 and 2 were let out
    /// by rule and answered, and the run ended at call 3. An end that names
    /// no call that was let out names the lowest one that was.
    #[test]
    fn app_006_a_rebuilt_end_names_the_call_the_stored_end_names() {
        use callgate_journal::{Entry, EntryKind};
        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let entry = |kind, data| Entry {
            run_id: RUN.to_owned(),
            index: 0,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        };
        let chain = |sequence: Value| {
            let mut entries = vec![entry(EntryKind::RunStarted, json!({"mode": "code"}))];
            for seq in 1..=3_u64 {
                let tool = format!("svc.call_{seq}");
                let call = json!({"sequence": seq, "tool": tool});
                entries.push(entry(EntryKind::Call, call));
                let allow = json!({"sequence": seq, "tool": tool, "verdict": "allow"});
                entries.push(entry(EntryKind::Decision, allow));
                let result = json!({"sequence": seq, "status": "ok"});
                entries.push(entry(EntryKind::Result, result));
            }
            let mut end = json!({"state": "failed", "code": "unknown_outcome"});
            end["sequence"] = sequence;
            entries.push(entry(EntryKind::RunFinished, end));
            entries
        };
        for (named, at, tool) in [
            (json!(3), (3, false), "svc.call_3"),
            (json!(1), (1, true), "svc.call_1"),
            (json!(9), (1, true), "svc.call_1"),
            (Value::Null, (1, true), "svc.call_1"),
        ] {
            assert_eq!(
                ended_unkept(RUN, &chain(named.clone()), None),
                Some(ended_after_sending(RUN, "unknown_outcome", at, tool)),
                "the end names {named}"
            );
        }
    }

    /// The ruling 8131433496 on #588: a stored run that ended on its
    /// request's denial is given again as one that waited on that call
    /// alone. A call before it that nobody could be asked about has its
    /// result, so it is not one the run waited on; without one it was, and
    /// the answer spoke of several calls.
    #[test]
    fn app_005_a_rebuilt_end_does_not_wait_on_a_call_refused_when_asked() {
        use callgate_journal::{Entry, EntryKind};
        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let entry = |kind, data| Entry {
            run_id: RUN.to_owned(),
            index: 0,
            kind,
            data,
            prev_hash: None,
            hash: String::new(),
        };
        let ask = |seq: u64| {
            entry(
                EntryKind::Decision,
                json!({"sequence": seq, "verdict": "ask"}),
            )
        };
        let end = json!({"cause": "approval_denied", "approval_id": "apr_2"});
        let refused = json!({"sequence": 1, "status": "failed", "error_code": "invalid_arguments"});
        let start = json!({"mode": "code", "user": LOCAL_USER});
        let mut chain = vec![
            entry(EntryKind::RunStarted, start),
            ask(1),
            entry(EntryKind::Result, refused),
            ask(2),
            entry(EntryKind::RunFinished, end),
        ];
        let said = |entries: &[Entry]| {
            let rebuilt = ended_answer_in(RUN, entries).expect("an end");
            rebuilt.error().text()
        };
        let waited_for = |several| {
            let waited = WaitedFor::Script { several };
            Rebuilt::refused(RUN, "apr_2", Refusal::Denied, waited)
                .error()
                .text()
        };
        assert_eq!(said(&chain), waited_for(false));
        chain.remove(2);
        assert_eq!(said(&chain), waited_for(true), "the call has no result");
    }

    #[test]
    fn app_006_ended_after_sending_is_errors_md_golden() {
        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let error = ended_after_sending(RUN, "done", (4, true), "shop.refunds_issue");
        assert_eq!(
            error.text(),
            crate::suspend::errors_md_example("unknown_outcome", 3)
        );
        assert_eq!(
            error.details_value().expect("details"),
            &json!({"run_id": RUN, "seq": 4, "tool": "shop.refunds_issue"})
        );
    }

    /// A clock the test sets, in ms since 1970.
    #[derive(Debug, Default)]
    struct SetClock(std::sync::atomic::AtomicU64);

    impl crate::clock::Clock for SetClock {
        fn now(&self) -> Result<std::time::SystemTime, String> {
            Ok(std::time::UNIX_EPOCH
                + Duration::from_millis(self.0.load(std::sync::atomic::Ordering::Relaxed)))
        }
    }

    /// N3 of the re-check of #291 at `7030a333`: a sweep goes through every
    /// stored run, in pages. 1,000 runs that never clear (their requests
    /// are pending, with no expiry in sight, so they wait for a person)
    /// come first by run id; the refused run after them is still ended.
    /// (Their requests had no approval row before #462, which ends such a
    /// run at the sweep: a pending request is what never clears now.) Half of them were claimed by
    /// a claimer that stopped, their leases passed: a sweep lists those too,
    /// as a claim would take them (ruling 1 on the tester's H tests of
    /// #419), and they stay listed; they do not hide the refused run either
    /// (the architect on #419, for its merge with #291).
    #[tokio::test]
    async fn app_008_a_sweep_reaches_a_refused_run_past_runs_that_never_clear() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Journal, JournalConfig,
            MemoryStore, ResultKey,
        };

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let suspensions = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone()),
        );
        let stored = RowHold::new();
        for n in 0..=1_000 {
            let request = callgate_exec::RunRequest::new(
                format!("run_{n:05}"),
                callgate_proto::Language::Python,
                "print(1)\n",
            );
            let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1"));
            Suspend {
                suspensions: &suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            }
            .store_all(
                &[Waits {
                    approval_id: format!("apr_{n:05}"),
                    sequence: 1,
                }],
                &[],
            )
            .await
            .expect("stored");
        }
        // Every other one of the first 1,000, claimed by a claimer that
        // stopped.
        for n in (0..1_000).step_by(2) {
            // Each run's own claim, with the deadline it stored its row
            // with (#589).
            let run = format!("run_{n:05}");
            let live = suspensions
                .peek(&run)
                .await
                .expect("peek")
                .expect("the row")
                .live_until_ms;
            let runner = suspensions.runner(&run);
            let taken = suspensions
                .take_own(runner, &format!("apr_{n:05}"), live)
                .await
                .expect("take");
            assert!(taken.is_some(), "run_{n:05} was not taken");
        }
        // The first 1,000 runs' requests are pending, with no expiry in
        // sight; the last run's is denied.
        let now = clock.0.load(Relaxed);
        let request = |n: u32, state: ApprovalState| {
            let decided = state == ApprovalState::Denied;
            ApprovalRow {
                approval_id: format!("apr_{n:05}"),
                run_id: format!("run_{n:05}"),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: u64::MAX,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: serde_json::json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state,
                tokens: Default::default(),
                approver: decided.then(|| "terminal".into()),
                channel: decided.then(|| "terminal".into()),
                decided_ms: decided.then_some(now),
            }
        };
        for n in 0..1_000 {
            store
                .insert_approval(&request(n, ApprovalState::Pending))
                .await
                .expect("stored");
        }
        store
            .insert_approval(&request(1_000, ApprovalState::Denied))
            .await
            .expect("stored");
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        // Past every run's deadline: no process runs them.
        clock.0.store(now + 24 * 3_600_000, Relaxed);
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());
        // The claims' leases passed: the sweep's list holds every run, the
        // 500 taken ones among them.
        let listed = suspensions.unclaimed("", 2_000).await.expect("listed");
        assert_eq!(listed.len(), 1_001, "not every run is listed");
        assert_eq!(
            listed.iter().filter(|row| row.taken).count(),
            500,
            "the claims past their lease are not listed"
        );
        scripts.end_refused_runs(&calls).await;
        // A sweep's end keeps the refusal on the run's row until its sealed
        // end (#368, point 3; the ruling on #291's merge of #417).
        let ended = suspensions.peek("run_01000").await.expect("peek");
        assert!(
            ended.as_ref().is_some_and(|row| row.answer.is_some()),
            "the refused run after the first 1,000 was not ended (its row keeps no refusal): \
             {ended:?}"
        );
        assert_eq!(
            callgate_journal::SuspendedStore::refusals_due(&*store, u64::MAX, 2_000)
                .await
                .expect("refusals"),
            vec!["run_01000".to_owned()],
            "the kept answer is not a refusal with its end"
        );
        for run_id in ["run_00000", "run_00001"] {
            assert!(
                suspensions
                    .peek(run_id)
                    .await
                    .expect("peek")
                    .is_some_and(|row| row.answer.is_none()),
                "{run_id}, with no refusal, was ended"
            );
        }
    }

    /// What [`FailsOnce`] fails, the first time.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum FailOnce {
        /// The row's removal (`delete_suspended`), as an answering end
        /// removes it.
        Removal,
        /// The refusal kept on the row (`put_refusal`, or `put_answer`), as
        /// a sweep's end keeps it (#368, point 3).
        KeptRefusal,
        /// The claim: another `serve` claims the row just before the store
        /// looks, so it is refused (8247893215 on #781).
        Claim,
    }

    /// A suspended store whose first call of one kind fails, as a run's end
    /// whose records were stored and whose row was not finished.
    struct FailsOnce(
        std::sync::Arc<callgate_journal::MemoryStore>,
        FailOnce,
        std::sync::atomic::AtomicBool,
    );

    impl FailsOnce {
        /// An error the first time a call of kind `what` comes.
        fn first(&self, what: FailOnce, call: &str) -> Result<(), callgate_journal::StoreError> {
            if self.1 == what && !self.2.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return Err(callgate_journal::StoreError::new(format!(
                    "{call} fails once (the test's store)"
                )));
            }
            Ok(())
        }
    }

    impl FailsOnce {
        /// For [`FailOnce::Claim`], `srv_other` claims run `run_id`'s row
        /// first.
        async fn taken_first(&self, run_id: &str, claim: &callgate_journal::Claim) {
            if self.first(FailOnce::Claim, "a claim").is_err() {
                let other = callgate_journal::Claim {
                    claimer: "srv_other".to_owned(),
                    now_ms: claim.now_ms,
                    ..Default::default()
                };
                let rows: &dyn callgate_journal::SuspendedStore = &*self.0;
                let taken = rows.claim_to_end(run_id, &other).await;
                assert!(taken.expect("the test's store"), "the row was free");
            }
        }
    }

    #[async_trait::async_trait]
    impl callgate_journal::SuspendedStore for FailsOnce {
        async fn put_suspended(
            &self,
            row: &callgate_journal::SuspendedRow,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.put_suspended(row).await
        }

        async fn suspended(
            &self,
            run_id: &str,
        ) -> Result<Option<callgate_journal::SuspendedRow>, callgate_journal::StoreError> {
            self.0.suspended(run_id).await
        }

        async fn unclaimed(
            &self,
            now_ms: u64,
            after: &str,
            limit: u32,
        ) -> Result<Vec<callgate_journal::SuspendedRow>, callgate_journal::StoreError> {
            self.0.unclaimed(now_ms, after, limit).await
        }

        async fn delete_suspended(
            &self,
            run_id: &str,
            held: &callgate_journal::Held,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.first(FailOnce::Removal, "delete_suspended")?;
            self.0.delete_suspended(run_id, held).await
        }

        async fn not_running(
            &self,
            run_id: &str,
            approval_id: &str,
            mark: &[u8],
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.not_running(run_id, approval_id, mark).await
        }

        async fn claim_suspended(
            &self,
            run_id: &str,
            approval_id: &str,
            claim: &callgate_journal::Claim,
        ) -> Result<Option<(callgate_journal::SuspendedRow, bool)>, callgate_journal::StoreError>
        {
            self.taken_first(run_id, claim).await;
            self.0.claim_suspended(run_id, approval_id, claim).await
        }

        async fn give_back(
            &self,
            run_id: &str,
            held: &callgate_journal::Held,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.give_back(run_id, held).await
        }

        async fn end_lease(
            &self,
            run_id: &str,
            held: &callgate_journal::Held,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.end_lease(run_id, held).await
        }

        async fn widen_claim(
            &self,
            run_id: &str,
            held: &callgate_journal::Held,
            wall_ms: u64,
            lease_until_ms: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0
                .widen_claim(run_id, held, wall_ms, lease_until_ms)
                .await
        }

        async fn put_answer(
            &self,
            run_id: &str,
            sealed: &[u8],
            held: &callgate_journal::Held,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.first(FailOnce::KeptRefusal, "put_answer")?;
            self.0.put_answer(run_id, sealed, held).await
        }

        async fn store_waiting(
            &self,
            row: &callgate_journal::SuspendedRow,
            script: Option<&callgate_journal::SuspendedScript>,
            approvals: &[callgate_journal::ApprovalRow],
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.store_waiting(row, script, approvals).await
        }

        async fn claim_to_end(
            &self,
            run_id: &str,
            claim: &callgate_journal::Claim,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.taken_first(run_id, claim).await;
            self.0.claim_to_end(run_id, claim).await
        }

        async fn claim_to_end_unless_live(
            &self,
            run_id: &str,
            claim: &callgate_journal::Claim,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.taken_first(run_id, claim).await;
            self.0.claim_to_end_unless_live(run_id, claim).await
        }

        async fn put_script(
            &self,
            script: &callgate_journal::SuspendedScript,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.put_script(script).await
        }

        async fn waiting_scripts(
            &self,
            user: &str,
            conversation: &str,
            script_mac: &str,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            self.0.waiting_scripts(user, conversation, script_mac).await
        }

        async fn refused_scripts(
            &self,
            user: &str,
            conversation: &str,
            script_mac: &str,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            self.0.refused_scripts(user, conversation, script_mac).await
        }

        async fn take_kept(
            &self,
            run_id: &str,
            answer: &[u8],
        ) -> Result<bool, callgate_journal::StoreError> {
            self.0.take_kept(run_id, answer).await
        }

        async fn put_refusal(
            &self,
            run_id: &str,
            sealed: &[u8],
            until_ms: u64,
            held: &callgate_journal::Held,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.first(FailOnce::KeptRefusal, "put_refusal")?;
            self.0.put_refusal(run_id, sealed, until_ms, held).await
        }

        async fn refusals_due(
            &self,
            now_ms: u64,
            limit: u32,
        ) -> Result<Vec<String>, callgate_journal::StoreError> {
            self.0.refusals_due(now_ms, limit).await
        }

        async fn set_refusal_end(
            &self,
            run_id: &str,
            until_ms: Option<u64>,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.set_refusal_end(run_id, until_ms).await
        }

        async fn conversation_runs(
            &self,
            user: &str,
            conversation: &str,
            limit: u32,
        ) -> Result<Vec<callgate_journal::ConversationRun>, callgate_journal::StoreError> {
            self.0.conversation_runs(user, conversation, limit).await
        }

        async fn put_join(
            &self,
            join: &callgate_journal::SuspendedJoin,
        ) -> Result<(), callgate_journal::StoreError> {
            self.0.put_join(join).await
        }

        async fn joins(
            &self,
            run_id: &str,
        ) -> Result<Vec<callgate_journal::SuspendedJoin>, callgate_journal::StoreError> {
            self.0.joins(run_id).await
        }
    }

    /// Point 4 of the tester's read of #494 (8054744989), for the two
    /// orders `Scripts::run` takes before a new run: a 2026-07-28 client's
    /// `requestState` retry under a plan (APP-001, ruling on #288), and
    /// the join of a stored run of the same script in its conversation
    /// (#341). A script past `MAX_SCRIPT_BYTES` is refused with
    /// `limit_exceeded` before either, as a run of its own (#486).
    ///
    /// Since #486 no `serve` asks a plan of such a script or stores its
    /// run, and the MCP channel refuses a plan's state on any other script
    /// before `Scripts::run` (criterion 8b of #397). So both are built
    /// here: a plan's state signed under the approval key ring, which the
    /// retry's branch takes, and a run of the long script stored waiting
    /// in conversation `conv-1`, which the join's own lookup finds before
    /// and after. The stored run stays stored and joinable.
    #[tokio::test]
    async fn exe_003_a_script_past_the_cap_is_refused_before_a_plan_retry_or_a_join() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Journal, JournalConfig,
            MemoryStore, ResultKey,
        };
        use callgate_mcp::{ClientAsk, Conversation, Retry};

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let result_key = [3; 32];
        let suspensions = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new(result_key)),
                journal.clone(),
                Duration::ZERO,
            )
            .scripts_keyed(Some(crate::suspend::script_key(&result_key)))
            .clocked(clock.clone()),
        );
        let ring = Arc::new(
            crate::approvals::parse_key_ring(
                &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
            )
            .expect("a ring"),
        );
        let engine = crate::approvals::Approvals::new(
            ring.clone(),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = calls
            .conversations(store.clone(), Duration::from_secs(3_600), None)
            .with_approver(Arc::new(
                Approver::new(Arc::new(engine), journal.clone()).asking_clients(),
            ));
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());
        // A script whose plan would ask, one byte past the cap.
        let head = "print(svc.refund(n=1))\n#";
        let code = format!("{head}{}\n", "x".repeat(MAX_SCRIPT_BYTES - head.len()));
        assert_eq!(code.len(), MAX_SCRIPT_BYTES + 1);
        let refused = |answer: &CallToolResult, what: &str| -> String {
            let shown = serde_json::to_value(answer).expect("json");
            let content = &shown["structuredContent"];
            assert_eq!(content["code"], "limit_exceeded", "{what}: {shown}");
            assert_eq!(
                content["details"]["script_bytes"],
                json!(MAX_SCRIPT_BYTES + 1),
                "{what}: {shown}"
            );
            content["details"]["run_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{what}: no run id: {shown}"))
                .to_owned()
        };

        // The retry under a plan: its state verifies and is a plan's, so
        // the retry's branch would take it and run the script there.
        let planned = calls
            .start_script(
                "print(svc.refund(n=1))\n",
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &CallContext::new(),
            )
            .await;
        let state = crate::approvals::RequestState {
            approval_id: "apr_00001".to_owned(),
            expires_at_ms: clock.0.load(Relaxed) + 60_000,
            run_id: Some(planned.clone()),
            plan: true,
        }
        .sign(&ring, LOCAL_USER);
        let retry = CallContext::new()
            .with_ask(ClientAsk::InputRequired)
            .with_retry(Retry {
                state,
                responses: std::collections::BTreeMap::new(),
            });
        assert_eq!(
            calls
                .approver()
                .and_then(|approver| approver.plan_retry(&retry)),
            Some((planned.clone(), "apr_00001".to_owned())),
            "the retry's branch does not take the state"
        );
        let answer = scripts.run(&calls, &code, &retry, &Unshaped).await;
        let run = refused(&answer, "the retry under a plan");
        assert_ne!(run, planned, "the retry ran as the plan's run");

        // The join: a run of the same script, stored waiting for its
        // request in `conv-1`, which the join's lookup finds.
        let stored_id = calls
            .start_script(
                &code,
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &CallContext::new(),
            )
            .await;
        let request = callgate_exec::RunRequest::new(
            stored_id.clone(),
            callgate_proto::Language::Python,
            &code,
        );
        let mac = suspensions.script_mac(&code).expect("a script key");
        let snapshot =
            Snapshot::of(&request, LOCAL_USER, Some("conv-1")).script(Some(mac.clone()), false);
        Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &RowHold::new(),
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_00002".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        let now = clock.0.load(Relaxed);
        store
            .insert_approval(&ApprovalRow {
                approval_id: "apr_00002".into(),
                run_id: stored_id.clone(),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: now + 3_600_000,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state: ApprovalState::Pending,
                tokens: Default::default(),
                approver: None,
                channel: None,
                decided_ms: None,
            })
            .await
            .expect("stored");
        let matches = |snapshot: &Snapshot| snapshot.call.is_none() && snapshot.code == code;
        let joinable =
            async || match waiting_run(&calls, &suspensions, "conv-1", &mac, &matches, false).await
            {
                Ok(found) => found,
                Err(answer) => panic!("the join's lookup answered {answer:?}"),
            };
        assert_eq!(
            joinable().await,
            Some(stored_id.clone()),
            "the join's lookup does not find the stored run"
        );
        let joining = CallContext::new()
            .with_conversation(Conversation::named("conv-1").expect("a conversation"));
        let answer = scripts.run(&calls, &code, &joining, &Unshaped).await;
        let run = refused(&answer, "the join");
        assert_ne!(run, stored_id, "the script joined the stored run");
        assert_eq!(
            joinable().await,
            Some(stored_id),
            "the stored run no longer waits"
        );
    }

    /// F1 of the re-check of #291 at `fc0021d5` (`ended_before`): a stored
    /// run whose end was journaled and counted, and whose row was not
    /// finished, is not ended again. In both forms (the ruling on #291's
    /// merge of #417): a sweep's end whose refusal could not be kept on the
    /// row (`put_refusal` failed), and an answering end, a `resume_run`'s,
    /// whose row could not be removed (`delete_suspended` failed). Either
    /// way the row stays claimed with no answer. Past the claim's lease a
    /// `resume_run` claims the row again: `claimed_chain` finds the run's
    /// `run_finished`, journals nothing, counts nothing, and answers with
    /// that end, kept on the row.
    #[tokio::test]
    async fn app_008_an_end_whose_row_was_not_removed_is_not_ended_again() {
        not_ended_again(FailOnce::KeptRefusal).await;
        not_ended_again(FailOnce::Removal).await;
    }

    /// [`app_008_an_end_whose_row_was_not_removed_is_not_ended_again`] with
    /// `what` failing once at the run's first end.
    async fn not_ended_again(what: FailOnce) {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Conversations as _,
            EntryKind, Journal, JournalConfig, MemoryStore, ResultKey,
        };

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let suspensions = Arc::new(
            Suspensions::new(
                Arc::new(FailsOnce(
                    store.clone(),
                    what,
                    std::sync::atomic::AtomicBool::new(false),
                )),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone()),
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let ttl = Duration::from_secs(3_600);
        let (calls, _) = calls();
        let calls = calls
            .conversations(store.clone(), ttl, None)
            .with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());

        // A script run, stored at its ask in conversation `conv-1`, and its
        // request denied.
        let code = "print(svc.refund(n=1))\n";
        let run_id = calls
            .start_script(
                code,
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &CallContext::new(),
            )
            .await;
        let request =
            callgate_exec::RunRequest::new(run_id.clone(), callgate_proto::Language::Python, code);
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1"));
        let stored = RowHold::new();
        Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_00001".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        let now = clock.0.load(Relaxed);
        store
            .insert_approval(&ApprovalRow {
                approval_id: "apr_00001".into(),
                run_id: run_id.clone(),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: u64::MAX,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: serde_json::json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state: ApprovalState::Denied,
                tokens: Default::default(),
                approver: Some("terminal".into()),
                channel: Some("terminal".into()),
                decided_ms: Some(now),
            })
            .await
            .expect("stored");
        let records = || async {
            let mine = calls.journal().entries(&run_id).await.expect("entries");
            let approvals = journal.entries(&run_id).await.expect("entries");
            (mine, approvals)
        };
        let finished = |entries: &[callgate_journal::Entry]| {
            entries
                .iter()
                .filter(|entry| entry.kind == EntryKind::RunFinished)
                .count()
        };
        let denials = || async {
            let now = i64::try_from(calls.now_ms()).expect("a time");
            let ttl = i64::try_from(ttl.as_millis()).expect("a ttl");
            store
                .conversation_denials("conv-1", now, ttl)
                .await
                .expect("denials")
                .count
        };

        // Past the run's deadline, the run's first end: the sweep's, whose
        // refusal is not kept on the row, or a resume's, whose removal of
        // the row fails. Its end is journaled and counted, and the row stays
        // claimed with no answer.
        clock.0.fetch_add(24 * 3_600_000, Relaxed);
        match what {
            FailOnce::KeptRefusal => scripts.end_refused_runs(&calls).await,
            FailOnce::Claim => panic!("no end is written without a claim"),
            FailOnce::Removal => {
                let answer = scripts
                    .resume(&calls, &run_id, &CallContext::new(), &Unshaped)
                    .await;
                let structured = answer.structured_content.clone().expect("structured");
                assert_eq!(
                    structured["code"], "approval_denied",
                    "{what:?}: {answer:?}"
                );
            }
        }
        let (mine, approvals) = records().await;
        assert_eq!(finished(&mine), 1, "{what:?}: {mine:#?}");
        assert_eq!(denials().await, 1, "{what:?}");
        let row = suspensions
            .peek(&run_id)
            .await
            .expect("peek")
            .unwrap_or_else(|| panic!("{what:?}: the row stays, not finished"));
        assert!(row.taken && row.answer.is_none(), "{what:?}: {row:?}");

        // Past the claim's lease, a resume claims it again, and the run is
        // not ended a second time.
        clock.0.fetch_add(24 * 3_600_000, Relaxed);
        let answer = scripts
            .resume(&calls, &run_id, &CallContext::new(), &Unshaped)
            .await;
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(
            structured["code"], "approval_denied",
            "{what:?}: {answer:?}"
        );
        let (mine_after, approvals_after) = records().await;
        assert_eq!(
            mine_after, mine,
            "{what:?}: the second end journaled a run record"
        );
        assert_eq!(
            approvals_after, approvals,
            "{what:?}: the second end journaled an approval record"
        );
        assert_eq!(
            denials().await,
            1,
            "{what:?}: the second end counted a denial"
        );
        // Its answer is kept on the row (the table of 8051706949 on #466):
        // every later resume gets it, with nothing read from the chain.
        let row = suspensions
            .peek(&run_id)
            .await
            .expect("peek")
            .unwrap_or_else(|| panic!("{what:?}: the row was removed"));
        assert!(row.answer.is_some(), "{what:?}: no answer kept: {row:?}");
        let third = scripts
            .resume(&calls, &run_id, &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(
            third.structured_content, answer.structured_content,
            "{what:?}: the kept answer: {third:?}"
        );
        assert_eq!(
            records().await,
            (mine, approvals),
            "{what:?}: the third resume journaled"
        );
        assert_eq!(
            denials().await,
            1,
            "{what:?}: the third resume counted a denial"
        );
    }

    /// A run a sweep ended on its request's refusal, with the refusal kept
    /// on its row for its script's resubmission (#368, point 3), for the
    /// tests of the ruling on #291's merge of #417: a kept refusal is given
    /// once.
    struct Swept {
        calls: Calls,
        scripts: Scripts,
        suspensions: std::sync::Arc<Suspensions>,
        run_id: String,
        mac: String,
    }

    /// The conversation key [`swept`]'s run was stored in.
    const SWEPT_CONVERSATION: &str = "conv-1";

    /// A script run of conversation [`SWEPT_CONVERSATION`], keyed by its
    /// script's MAC, stored at its ask on request `apr_00001`; the request
    /// denied, and, past the run's deadline, the run ended by the sweep,
    /// which keeps the refusal on its row.
    async fn swept() -> Swept {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Journal, JournalConfig,
            MemoryStore, ResultKey,
        };

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let suspensions = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone())
            .scripts_keyed(Some([5; 32])),
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = calls
            .conversations(store.clone(), Duration::from_secs(3_600), None)
            .with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());

        let code = "print(svc.refund(n=1))\n";
        let mac = suspensions.script_mac(code).expect("a script MAC");
        let run_id = calls
            .start_script(
                code,
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &CallContext::new(),
            )
            .await;
        let request =
            callgate_exec::RunRequest::new(run_id.clone(), callgate_proto::Language::Python, code);
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some(SWEPT_CONVERSATION))
            .script(Some(mac.clone()), false);
        let stored = RowHold::new();
        Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_00001".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        let now = clock.0.load(Relaxed);
        store
            .insert_approval(&ApprovalRow {
                approval_id: "apr_00001".into(),
                run_id: run_id.clone(),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: u64::MAX,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: serde_json::json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state: ApprovalState::Denied,
                tokens: Default::default(),
                approver: Some("terminal".into()),
                channel: Some("terminal".into()),
                decided_ms: Some(now),
            })
            .await
            .expect("stored");
        clock.0.fetch_add(24 * 3_600_000, Relaxed);
        scripts.end_refused_runs(&calls).await;
        let swept = Swept {
            calls,
            scripts,
            suspensions,
            run_id,
            mac,
        };
        let row = swept.row().await.expect("the sweep's end keeps the row");
        assert!(
            row.answer.is_some(),
            "the sweep did not end the run: {row:?}"
        );
        assert_eq!(
            swept.kept_for_the_script().await,
            vec![swept.run_id.clone()],
            "the refusal is not kept for the script's resubmission"
        );
        swept
    }

    impl Swept {
        /// The run's row, if it is still stored.
        async fn row(&self) -> Option<callgate_journal::SuspendedRow> {
            self.suspensions.peek(&self.run_id).await.expect("peek")
        }

        /// The runs whose refusal a resubmission of the script would get.
        async fn kept_for_the_script(&self) -> Vec<String> {
            self.suspensions
                .refused_scripts(LOCAL_USER, SWEPT_CONVERSATION, &self.mac)
                .await
                .expect("refused scripts")
        }

        /// That the refusal was given and is no longer kept: the row is
        /// gone, so the script's resubmission starts a new run.
        async fn given(&self, by: &str) {
            assert!(
                self.row().await.is_none(),
                "the refusal {by} was answered with is still kept on the row"
            );
            assert!(
                self.kept_for_the_script().await.is_empty(),
                "the refusal {by} was answered with is still kept for the script"
            );
        }
    }

    /// The error code of `answer`.
    fn code_of(answer: &CallToolResult) -> String {
        answer.structured_content.as_ref().expect("structured")["code"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// Ruling 2 on #291's merge of #417: a refusal a sweep kept is given
    /// once. The first `resume_run` answered with it takes it, and the row
    /// goes, so the same script sent again starts a new run; a later
    /// `resume_run` reads the run's end from its journal and gets the same
    /// refusal.
    #[tokio::test]
    async fn app_008_a_resume_answered_with_a_kept_refusal_takes_it() {
        let swept = swept().await;
        let first = swept
            .scripts
            .resume(&swept.calls, &swept.run_id, &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(code_of(&first), "approval_denied", "{first:?}");
        swept.given("a resume").await;
        let again = swept
            .scripts
            .resume(&swept.calls, &swept.run_id, &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(code_of(&again), "approval_denied", "{again:?}");
    }

    /// Item 1 and ruling 2 of the review of #291's merge of #417: a
    /// `requestState` retry of the run's request, finding its row keeping a
    /// refusal as it first reads it, is answered with that refusal and takes
    /// it. A retry of a request the run does not wait on is not (N1 of the
    /// re-check at `da99bf61`), and leaves it kept.
    #[tokio::test]
    async fn app_008_a_retry_that_reads_a_kept_refusal_is_answered_with_it() {
        let swept = swept().await;
        let other = swept
            .scripts
            .claim(&swept.calls, &swept.run_id, "apr_00002")
            .await
            .map(Result::err);
        assert!(other.is_none(), "a retry of another request: {other:?}");
        assert!(
            swept.row().await.is_some_and(|row| row.answer.is_some()),
            "a retry of another request took the kept refusal"
        );
        let answer = swept
            .scripts
            .claim(&swept.calls, &swept.run_id, "apr_00001")
            .await
            .map(Result::err);
        let Some(Some(answer)) = answer else {
            panic!("the retry was not answered with the kept refusal: {answer:?}");
        };
        assert_eq!(code_of(&answer), "approval_denied", "{answer:?}");
        swept.given("a retry").await;
    }

    /// Item 1 of the review of #291's merge of #417: a `requestState` retry
    /// that lost the claim of its run (`lost_claim`), and finds the row
    /// keeping a refusal (the sweep its denial woke ended the run), is
    /// answered with that refusal, never `approval_pending`, and takes it.
    #[tokio::test]
    async fn app_008_a_retry_that_lost_its_claim_to_a_kept_refusal_is_answered_with_it() {
        let swept = swept().await;
        let answer = retry_lost_claim(
            &swept.calls,
            &swept.suspensions,
            &swept.run_id,
            "apr_00001",
            &mut RetryWait::default(),
        )
        .await;
        let Some(answer) = answer else {
            panic!("the retry was not answered with the kept refusal: {answer:?}");
        };
        assert_eq!(code_of(&answer), "approval_denied", "{answer:?}");
        swept.given("a retry").await;
    }

    /// Item 4 of the review of #291's merge of #417: a resume that finds its
    /// run claimed, with a kept answer that does not open, answers
    /// `journal_error` (`state_unreadable`), as a resume's first read does,
    /// not `run_resuming`.
    #[tokio::test]
    async fn app_008_a_claimed_run_whose_answer_does_not_open_is_unreadable() {
        let swept = swept().await;
        let mut row = swept.row().await.expect("the row");
        row.answer = Some(b"not a sealed answer".to_vec());
        let answer =
            answer_claimed(&swept.calls, &swept.suspensions, row, &CallContext::new()).await;
        assert_eq!(code_of(&answer), "journal_error", "{answer:?}");
        assert!(
            answer
                .content
                .iter()
                .any(|content| format!("{content:?}").contains("could not read the stored run")),
            "{answer:?}"
        );
    }

    /// Log lines a test reads.
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lines").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// N3 of the re-check of #291 at `7030a333`: a stored run whose row does
    /// not open is warned of once per process, not at every sweep. A
    /// process remembers at most 1,024 such rows; past that it remembers no
    /// more, and each sweep pass logs one line with how many others it
    /// found (F4 of the re-check at `fc0021d5`).
    #[tokio::test]
    async fn app_008_a_row_that_does_not_open_is_warned_of_once() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{Journal, JournalConfig, MemoryStore, ResultKey};

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let sealing = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone()),
        );
        let stored = RowHold::new();
        for n in 0..3 {
            let request = callgate_exec::RunRequest::new(
                format!("run_{n:05}"),
                callgate_proto::Language::Python,
                "print(1)\n",
            );
            let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1"));
            Suspend {
                suspensions: &sealing,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            }
            .store_all(
                &[Waits {
                    approval_id: format!("apr_{n:05}"),
                    sequence: 1,
                }],
                &[],
            )
            .await
            .expect("stored");
        }
        // This process holds another key: neither row opens here.
        let suspensions = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([4; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone()),
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        // Past every run's deadline: no process runs them.
        clock.0.fetch_add(24 * 3_600_000, Relaxed);
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());
        let lines = Lines::default();
        let writer = lines.clone();
        let _logged = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_writer(move || writer.clone())
                .with_ansi(false)
                .with_max_level(tracing::Level::WARN)
                .finish(),
        );
        let logged = || {
            String::from_utf8(lines.0.lock().expect("lines").clone())
                .expect("UTF-8")
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        let warned = |run_id: &str| {
            logged()
                .iter()
                .filter(|line| line.contains("does not open") && line.contains(run_id))
                .count()
        };
        let counted = || {
            logged()
                .iter()
                .filter(|line| line.contains("stored runs do not open"))
                .map(|line| line.contains("runs=1"))
                .collect::<Vec<_>>()
        };

        for _ in 0..3 {
            scripts.end_refused_runs(&calls).await;
        }
        for n in 0..3 {
            let run_id = format!("run_{n:05}");
            assert_eq!(warned(&run_id), 1, "{run_id}: warned of at every sweep");
        }
        assert!(
            suspensions.peek("run_00000").await.expect("peek").is_some(),
            "a row that does not open was ended"
        );
        assert!(
            counted().is_empty(),
            "counted under the bound: {:?}",
            logged()
        );

        // 1,021 more rows fill what the process remembers, 1,024. A fourth
        // row that does not open is not remembered: each pass logs one line
        // that counts it, and never warns of it, or again of the first
        // three.
        for n in 0..1_021 {
            assert_eq!(
                suspensions.found_unopened(&format!("run_other_{n}")),
                Unopened::First
            );
        }
        let request = callgate_exec::RunRequest::new(
            "run_00003".to_owned(),
            callgate_proto::Language::Python,
            "print(1)\n",
        );
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1"));
        Suspend {
            suspensions: &sealing,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_00003".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        // Past its deadline too.
        clock.0.fetch_add(24 * 3_600_000, Relaxed);
        for pass in 1..=2 {
            scripts.end_refused_runs(&calls).await;
            assert_eq!(counted(), vec![true; pass], "pass {pass}: {:?}", logged());
        }
        for n in 0..4 {
            let run_id = format!("run_{n:05}");
            let once = usize::from(n < 3);
            assert_eq!(warned(&run_id), once, "{run_id}: warned past the bound");
        }
    }

    /// N2 of the re-check of #291 at `7030a333`: a sweep never ends a run
    /// that some process still runs. A row another process stored carries
    /// `live_until_ms`, its run's wall-time deadline; the sweep at `serve`'s
    /// start leaves it until then, though its request was denied, and ends
    /// it once that time has passed (the process that ran it is gone).
    #[tokio::test]
    async fn app_008_the_start_sweep_leaves_a_row_whose_run_may_still_run() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Journal, JournalConfig,
            MemoryStore, ResultKey,
        };

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let key = Arc::new(ResultKey::new([3; 32]));
        let suspensions = || {
            Arc::new(
                Suspensions::new(store.clone(), key.clone(), journal.clone(), Duration::ZERO)
                    .clocked(clock.clone()),
            )
        };
        // Stored by another process, whose run still runs.
        let elsewhere = suspensions();
        let request = callgate_exec::RunRequest::new(
            "run_01",
            callgate_proto::Language::Python,
            "print(1)\n",
        );
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1"));
        let stored = RowHold::new();
        Suspend {
            suspensions: &elsewhere,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_1".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        let row = elsewhere.peek("run_01").await.expect("peek").expect("row");
        let now = clock.0.load(Relaxed);
        assert!(row.live_until_ms > now, "{row:?}");
        // Its request, denied.
        store
            .insert_approval(&ApprovalRow {
                approval_id: "apr_1".into(),
                run_id: "run_01".into(),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: u64::MAX,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: serde_json::json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state: ApprovalState::Denied,
                tokens: Default::default(),
                approver: Some("terminal".into()),
                channel: Some("terminal".into()),
                decided_ms: Some(now),
            })
            .await
            .expect("stored");
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        let here = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions());

        here.end_refused_runs(&calls).await;
        assert!(
            elsewhere
                .peek("run_01")
                .await
                .expect("peek")
                .is_some_and(|row| row.answer.is_none()),
            "the start sweep ended a run that may still run"
        );
        clock.0.store(row.live_until_ms, Relaxed);
        here.end_refused_runs(&calls).await;
        // A sweep's end keeps the refusal on the run's row until its sealed
        // end (#368, point 3; the ruling on #291's merge of #417).
        assert!(
            elsewhere
                .peek("run_01")
                .await
                .expect("peek")
                .is_some_and(|row| row.answer.is_some()),
            "a run past its deadline was not ended (its row keeps no refusal)"
        );
        assert_eq!(
            callgate_journal::SuspendedStore::refusals_due(&*store, u64::MAX, 10)
                .await
                .expect("refusals"),
            vec!["run_01".to_owned()],
            "the kept answer is not a refusal with its end"
        );
    }

    /// #407: a plan whose first site no request can show is refused with
    /// errors.md's second example of its code, to the byte.
    #[test]
    fn app_001_a_plan_too_large_to_ask_about_is_errors_md_golden() {
        let error = plan_refused("run_1", &PlanAnswer::TooLarge(3));
        assert_eq!(
            error.text(),
            crate::suspend::errors_md_example("approval_unavailable", 2)
        );
    }

    /// F5 of the re-check of #285: a stored run whose every request, one
    /// per asking call of its batch, was denied or expired ends with
    /// errors.md's second example of its code, to the byte.
    #[test]
    fn exe_006_a_run_whose_requests_all_refused_is_errors_md_golden() {
        for (refusal, code) in [
            (Refusal::Denied, "approval_denied"),
            (Refusal::Expired, "approval_expired"),
        ] {
            let text = run_refused(
                "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8",
                "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P",
                refusal,
                true,
            )
            .text();
            eprintln!("GOLDEN {code}\n{text}");
            assert_eq!(text, crate::suspend::errors_md_example(code, 2), "{code}");
        }
        // F3: an approval nobody used before it expired, one request.
        let text = run_refused(
            "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8",
            "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P",
            Refusal::Unused,
            false,
        )
        .text();
        assert_eq!(
            text,
            crate::suspend::errors_md_example("approval_expired", 3)
        );
    }

    /// The design review of #291: a run's denials count in the order they
    /// are known, and the one that reaches the limit is the run's end;
    /// nothing counts after it.
    #[test]
    fn app_008_denials_end_the_run_at_the_limit_and_count_nothing_after() {
        // No limit: nothing ends.
        let none = Denials::new(None);
        assert!(none.count(1, "svc.a").is_none());
        assert!(none.ends_at(1).is_none());
        assert!(!none.ended_before(9));

        // `denials_per_run = 2`: a certain deny at 1 and at 4 (counted when
        // the batch is decided), an ask at 2 refused later.
        let denials = Denials::new(Some(2));
        assert!(denials.count(1, "svc.a").is_none(), "the first of two");
        let end = denials.count(4, "svc.b").expect("the second ends the run");
        assert_eq!(end.code(), ErrorCode::TooManyDenials);
        assert!(
            end.reason().contains("`svc.a`, `svc.b`"),
            "{}",
            end.reason()
        );
        assert_eq!(
            denials.ends_at(4).map(|e| e.code()),
            Some(ErrorCode::TooManyDenials)
        );
        assert!(denials.ends_at(1).is_none());
        assert!(!denials.ended_before(4), "the end itself is not after it");
        assert!(denials.ended_before(5), "a call after the end is not sent");
        assert!(!denials.ended_before(2), "a call before the end goes on");
        // The ask at 2, refused after the end: it counts toward nothing.
        assert!(denials.count(2, "svc.c").is_none());
        assert!(denials.ends_at(2).is_none());
    }

    /// Tester's review of #271: results that add up to exactly
    /// `run_results_mb` go on; the one that passes it stops the run, and
    /// says where (criterion 3).
    #[test]
    fn dat_002_results_up_to_the_run_limit_go_on_and_past_it_stop() {
        let results = Results::new(1);
        assert!(results.count(1024 * 1024 - 10, 1, "svc.a").is_ok());
        assert!(results.count(10, 2, "svc.b").is_ok(), "exactly 1 MiB");
        assert!(!results.passed());
        let stop = results.count(1, 3, "svc.c").expect_err("one byte past");
        assert!(results.passed());
        assert!(
            stop.contains("1 MiB") && stop.contains("call 3") && stop.contains("`svc.c`"),
            "{stop}"
        );
    }

    /// #146: a script's failure message is redacted before it is cut, at
    /// the worker's 4,000-character cut and at the error's own.
    #[test]
    fn crd_003_a_failure_message_is_redacted_before_it_is_cut() {
        const SECRET: &str = "tok-CANARY-rvstraddle-0123456789";
        let secrets = crate::redaction::LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("tok").expect("name"),
            &callgate_secrets::SecretString::from(SECRET),
        );
        for n in (880..1000).chain(3980..4000) {
            let raw = format!("{} {SECRET}", "0".repeat(n));
            // As the worker sends it: at most 4,000 characters, then `…`.
            let sent: String = if raw.chars().count() > callgate_proto::MAX_FAILURE_MESSAGE_CHARS {
                let kept: String = raw
                    .chars()
                    .take(callgate_proto::MAX_FAILURE_MESSAGE_CHARS)
                    .collect();
                format!("{kept}…")
            } else {
                raw
            };
            let shown = failure_message(&sent, &secrets);
            assert!(
                !shown.contains("tok-CANA"),
                "{n}: {}",
                &shown[shown.len().saturating_sub(60)..]
            );
            assert!(
                shown.len() <= MAX_FAILURE_MESSAGE_BYTES,
                "{n}: {} bytes",
                shown.len()
            );
        }
    }

    /// `Calls` over no servers, a default-deny gate and an in-memory journal.
    fn calls() -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        calls_over(std::sync::Arc::new(callgate_journal::MemoryStore::new()))
    }

    /// [`calls`], journaling to `store`.
    fn calls_over(
        store: std::sync::Arc<dyn callgate_journal::Store>,
    ) -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        calls_journaling(store, callgate_journal::JournalConfig::default())
    }

    /// [`calls_over`], the journal's settings `config`.
    fn calls_journaling(
        store: std::sync::Arc<dyn callgate_journal::Store>,
        config: callgate_journal::JournalConfig,
    ) -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        use std::sync::Arc;

        let journal = Arc::new(callgate_journal::Journal::new(store, config));
        let policy = callgate_policy::Policy::new(Vec::new()).expect("policy");
        let in_force = callgate_gate::InForce::of(policy);
        let gate = callgate_gate::Gate::new(journal.clone());
        let dispatcher = Arc::new(callgate_mcp::Dispatcher::new(Vec::new()).expect("dispatcher"));
        let calls = Calls::new(
            dispatcher,
            gate,
            journal.clone(),
            Vec::new(),
            crate::calls::RunIds::new(Arc::new(crate::clock::SystemClock)).expect("run ids"),
            Arc::new(crate::redaction::LoadedSecrets::default()),
            // No servers, so nothing to pin: a lock that does not exist.
            Arc::new(
                crate::pins::Pins::load(
                    PathBuf::from("no-such-directory/callgate.lock"),
                    1024,
                    Arc::new(callgate_journal::PendingTools::memory()),
                )
                .expect("no lock"),
            ),
            // The schema work in this process: a unit test has no worker.
            Arc::new(callgate_schema::InProcess::new()),
        )
        .in_force(in_force);
        (calls, journal)
    }

    /// #435, part 3, the architect's condition 3: a resumed run whose claim
    /// another claimer took serves its script nothing from the run's record
    /// once a record of its own was refused. The run stops at that call,
    /// with the answer a stale claimer gives. Before, the same call gets
    /// what the run recorded, so the claim is what decides. A unit test: a
    /// replay serves what it recorded before it writes, so end to end no
    /// record is refused that early.
    #[tokio::test]
    async fn app_006_a_claimer_that_lost_its_claim_serves_no_recorded_result() {
        use std::sync::Arc;

        use callgate_journal::{Claim, MemoryStore, RejectedCall, RunRecord, SuspendedStore as _};

        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let store = Arc::new(MemoryStore::new());
        let key = callgate_journal::ResultKey::new([5; 32]);
        let config = callgate_journal::JournalConfig::default().result_key(key);
        let (calls, journal) = calls_journaling(store.clone(), config);
        let arguments = json!({"id": 1});
        let refused = ToolOutcome::Error(ModelError::new(
            ErrorCode::InvalidArguments,
            "What.",
            "Why.",
            "Next.",
        ));
        journal.run_started(RunRecord::new(RUN, "python")).await;
        journal
            .rejected(RejectedCall::new(
                RUN,
                1,
                "svc.ping",
                arguments.clone(),
                "invalid_arguments",
            ))
            .await;
        let kept = crate::recorded::outcome_value(&refused).expect("recordable");
        journal.record_outcome(RUN, 1, kept).await;
        journal.flush().await.expect("stored");
        let row = SuspendedRow {
            run_id: RUN.to_owned(),
            user: LOCAL_USER.to_owned(),
            approval_id: "apr_1".to_owned(),
            sequence: 2,
            taken: false,
            wall_ms: 1_000,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: 0,
            holder: None,
            sealed: vec![1],
            answer: None,
            also: Vec::new(),
        };
        assert!(store.put_suspended(&row).await.expect("put"), "not stored");
        let claim = |claimer: &str, now_ms| Claim {
            claimer: claimer.to_owned(),
            now_ms,
            ..Default::default()
        };
        let ours = store
            .take_suspended(RUN, "apr_1", &claim("a", 0))
            .await
            .expect("claim")
            .expect("the row is free");
        let claimer = journal.claimer(RUN);
        journal.under_claim(&claimer, &ours.held());

        let outputs = Outputs::default();
        let from = CallContext::new();
        let scope = Scope::of(&from);
        let host = Host {
            calls: &calls,
            run_id: RUN,
            listing: calls.script_tools_named().await.listing,
            summary: Mutex::new(Vec::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(BTreeSet::new()),
            outputs: &outputs,
            scope: &scope,
            pause: PauseClock::default(),
            client: &from,
            denials: Denials::new(None),
            settled: Mutex::new(BTreeSet::new()),
            settling: tokio::sync::Notify::new(),
            suspend: None,
            replay: Some(Replay {
                recorded: Recorded::read(&journal, RUN).await.expect("read"),
                pending: BTreeMap::from([(2, "apr_1".to_owned())]),
                reached: AtomicBool::new(false),
                later: Mutex::new(Vec::new()),
            }),
            stop: Mutex::new(None),
            results: Results::new(8),
        };
        let call = BatchCall::new(
            1,
            "svc.ping".to_owned(),
            arguments.as_object().expect("an object").clone(),
            callgate_proto::Position { line: 1, column: 1 },
        );
        let outcome = host.served(&call).await;
        assert!(
            matches!(&outcome, Some(served) if *served == refused),
            "the claimer was not served what the run recorded: {outcome:?}"
        );

        // Past the lease, another claimer takes the row; the next record of
        // this one is refused.
        store
            .take_suspended(RUN, "apr_1", &claim("b", 10_000_000))
            .await
            .expect("claim")
            .expect("the lease passed");
        let state = journal.run_state(RUN, callgate_journal::RunStateKind::Running);
        journal.as_runner(&claimer, state).await;
        journal
            .flush_run(RUN)
            .await
            .expect_err("a stale claimer's record was stored");
        let outcome = host.served(&call).await;
        assert!(
            matches!(outcome, Some(ToolOutcome::Halt)),
            "a claimer that lost its claim was served: {outcome:?}"
        );
        let stop = host.stop.lock().expect("the stop").take();
        assert!(
            matches!(&stop, Some(Stop::Failed(error)) if *error == crate::calls::stale_claim(RUN)),
            "{stop:?}"
        );
    }

    /// #788, finding 2 of the reviewer's 8257433707 (ruled in 8257472661):
    /// a record that holds a result nested 63 levels, as a build before
    /// #788 could record one, served in the reviewer's gather. `refund`
    /// waited for its request, and `deep` was answered meanwhile; on the
    /// resume, `deep`'s recorded value is past the one limit, so the script
    /// gets the error a live result past it gets, and the call is listed
    /// `ok` with that code and the error's size. Before, the value went to
    /// the worker, which refuses the message and exits. A unit test: no
    /// build records such a value now.
    #[tokio::test]
    async fn exe_001_a_served_result_past_the_limit_is_the_error_a_live_one_is() {
        use std::sync::Arc;

        use callgate_journal::{CallRecord, CallStatus, MemoryStore, ResultRecord, RunRecord};

        const RUN: &str = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R9";
        let depth = callgate_proto::MAX_VALUE_DEPTH + 3;
        let deep = (0..depth).fold(json!(0), |inner, _| json!([inner]));
        let store = Arc::new(MemoryStore::new());
        let key = callgate_journal::ResultKey::new([5; 32]);
        let config = callgate_journal::JournalConfig::default().result_key(key);
        let (calls, journal) = calls_journaling(store, config);
        let refund = json!({"order": "o-1"});
        journal.run_started(RunRecord::new(RUN, "python")).await;
        journal
            .call(CallRecord::new(RUN, 1, "svc.refund", refund.clone()))
            .await;
        journal
            .call(CallRecord::new(RUN, 2, "svc.deep", json!({})))
            .await;
        journal
            .result(ResultRecord::new(RUN, 2, CallStatus::Ok, json!({})))
            .await;
        journal
            .record_outcome(RUN, 2, json!({"result": deep}))
            .await;
        journal.flush().await.expect("stored");

        let outputs = Outputs::default();
        let from = CallContext::new();
        let scope = Scope::of(&from);
        let host = Host {
            calls: &calls,
            run_id: RUN,
            listing: calls.script_tools_named().await.listing,
            summary: Mutex::new(Vec::new()),
            in_flight: Mutex::new(BTreeMap::new()),
            sent: Mutex::new(BTreeSet::new()),
            outputs: &outputs,
            scope: &scope,
            pause: PauseClock::default(),
            client: &from,
            denials: Denials::new(None),
            settled: Mutex::new(BTreeSet::new()),
            settling: tokio::sync::Notify::new(),
            suspend: None,
            replay: Some(Replay {
                recorded: Recorded::read(&journal, RUN).await.expect("read"),
                pending: BTreeMap::from([(1, "apr_1".to_owned())]),
                reached: AtomicBool::new(false),
                later: Mutex::new(Vec::new()),
            }),
            stop: Mutex::new(None),
            results: Results::new(8),
        };
        let position = callgate_proto::Position { line: 1, column: 1 };
        let gather = vec![
            BatchCall::new(
                1,
                "svc.refund".to_owned(),
                refund.as_object().expect("an object").clone(),
                position,
            ),
            BatchCall::new(2, "svc.deep".to_owned(), Map::new(), position),
        ];
        let (done, mut outcomes) = tokio::sync::mpsc::unbounded_channel();
        host.calls(gather, done).await;
        let mut deep_outcome = None;
        while let Ok((seq, outcome)) = outcomes.try_recv() {
            if seq == 2 {
                deep_outcome = Some(outcome);
            }
        }
        let Some(ToolOutcome::Error(error)) = deep_outcome else {
            panic!("the served result was given as it was recorded: {deep_outcome:?}");
        };
        assert_eq!(error, host.redacted(&result_too_deep("svc.deep", depth)));
        let summary = host.summary.lock().expect("the summary");
        let line = summary
            .iter()
            .find(|call| call.seq == 2)
            .expect("call #2 is listed");
        assert_eq!(
            line.report_json(),
            json!({"seq": 2, "tool": "svc.deep", "status": "ok",
                   "error_code": "unsupported_response", "size": error.text().len()})
        );
    }

    /// Item 6 of the review of #466 (the architect's delta read at
    /// `d3c35851`), `unjoinable`'s `runs_here` branch: a stored run whose
    /// row a resubmission cannot decode, marked run by no process
    /// (`live_until_ms` 0) and not taken, is not ended while this process
    /// runs it. The answer is `journal_error`, no end is journaled and the
    /// row is not claimed. The same call for a run that does not run here
    /// ends it, so the branch is what keeps the run. A unit test, since a
    /// script that asks is run as a claimed run once its plan is approved,
    /// and a claimed run is kept by its claim, not by `runs_here`.
    #[tokio::test]
    async fn app_006_a_resubmission_does_not_end_an_undecodable_run_this_process_runs() {
        use std::sync::Arc;

        use callgate_journal::{EntryKind, MemoryStore, ResultKey};

        for runs_here in [true, false] {
            let store = Arc::new(MemoryStore::new());
            let (calls, journal) = calls_over(store.clone());
            let suspensions = Suspensions::new(
                store,
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::from_secs(30),
            );
            let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
            let approval_id = "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P";
            let call = StoredCall {
                mode: "direct".to_owned(),
                name: "svc.refund".to_owned(),
                server: "svc".to_owned(),
                tool: "refund".to_owned(),
                arguments: json!({"order": "o-1"}),
            };
            let snapshot = Snapshot::of_call(run_id, LOCAL_USER, Some("conv-1"), call, 120_000);
            let stored = RowHold::new();
            Suspend {
                suspensions: &suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: false,
            }
            .store(
                approval_id,
                1,
                &callgate_journal::ApprovalRow {
                    approval_id: approval_id.to_owned(),
                    run_id: run_id.to_owned(),
                    user: LOCAL_USER.to_owned(),
                    kind: "call".to_owned(),
                    text: "a request".to_owned(),
                    created_ms: 0,
                    expires_at_ms: u64::MAX,
                    items: Vec::new(),
                    state: callgate_journal::ApprovalState::Pending,
                    tokens: std::collections::BTreeMap::new(),
                    approver: None,
                    channel: None,
                    decided_ms: None,
                },
            )
            .await
            .expect("stored");
            let as_stored = stored.stored_here().expect("stored here");
            suspensions.not_running(run_id, &as_stored).await;
            let row = suspensions.peek(run_id).await.expect("peek").expect("row");
            assert_eq!(row.live_until_ms, 0, "runs_here {runs_here}: still live");
            assert!(!row.taken, "runs_here {runs_here}: the row is taken");
            let running = runs_here.then(|| suspensions.running_here(run_id));
            let answer = unjoinable(
                &calls,
                &suspensions,
                run_id,
                &"its row does not decode",
                true,
            )
            .await;
            drop(running);
            journal.flush_run(run_id).await.expect("flushed");
            let ends = journal
                .entries(run_id)
                .await
                .expect("entries")
                .into_iter()
                .filter(|entry| entry.kind == EntryKind::RunFinished)
                .count();
            let row = suspensions.peek(run_id).await.expect("peek");
            let code = answer
                .structured_content
                .as_ref()
                .and_then(|content| content["code"].as_str().map(str::to_owned));
            if runs_here {
                assert_eq!(code.as_deref(), Some("journal_error"), "{answer:?}");
                assert_eq!(ends, 0, "a run this process runs was ended");
                assert!(
                    row.as_ref()
                        .is_some_and(|row| !row.taken && row.answer.is_none()),
                    "a run this process runs was claimed: {row:?}"
                );
            } else {
                assert_eq!(ends, 1, "a run that does not run here was not ended");
            }
        }
    }

    /// [`calls`], with an approver whose requests `approvals` keeps.
    fn approving(
        approvals: std::sync::Arc<dyn callgate_journal::ApprovalStore>,
    ) -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        approving_over(
            approvals,
            std::sync::Arc::new(callgate_journal::MemoryStore::new()),
        )
    }

    /// [`approving`], journaling to `store`.
    fn approving_over(
        approvals: std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        store: std::sync::Arc<dyn callgate_journal::Store>,
    ) -> (Calls, std::sync::Arc<callgate_journal::Journal>) {
        use std::sync::Arc;

        use base64::Engine as _;

        let (calls, journal) = calls_over(store);
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = Approvals::new(
            Arc::new(ring),
            approvals,
            journal.clone(),
            Duration::from_secs(60),
        );
        let calls = calls.with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        (calls, journal)
    }

    /// One approvals store in memory and one in SQLite, by name, with the
    /// directory the SQLite one is kept in.
    async fn approval_stores() -> Vec<(
        &'static str,
        std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        tempfile::TempDir,
    )> {
        use std::sync::Arc;

        let mut stores = Vec::new();
        for name in ["memory", "sqlite"] {
            let dir = tempfile::tempdir().expect("a directory");
            let store: Arc<dyn callgate_journal::ApprovalStore> = if name == "memory" {
                Arc::new(callgate_journal::MemoryStore::new())
            } else {
                Arc::new(
                    callgate_journal::SqliteStore::open(dir.path().join("journal.db"))
                        .await
                        .expect("a SQLite store"),
                )
            };
            stores.push((name, store, dir));
        }
        stores
    }

    /// A request in run `run_id` for one call to `svc.refund`, stored
    /// pending, sealed as an ask seals it; its id.
    async fn refund_requested(calls: &Calls, run_id: &str) -> String {
        let engine = calls.approver().expect("an approver").engine();
        engine
            .request(
                run_id,
                crate::approvals::Kind::Call,
                vec![refund_asked()],
                engine.now_ms(),
            )
            .await
            .expect("requested")
            .approval_id
    }

    /// What a call to `svc.refund` that asks puts in its request.
    fn refund_asked() -> crate::approvals::Asked {
        crate::approvals::Asked {
            tool: "svc.refund".to_owned(),
            arguments: json!({"order": "o-1"}),
            labels: Vec::new(),
            verdict: "ask".to_owned(),
            rules: vec!["refunds".to_owned()],
            asking: vec!["refunds".to_owned()],
            scopes: vec!["run".to_owned()],
            policy_hash: "policy".to_owned(),
            tool_hash: "tool".to_owned(),
            rule: Some("refunds".to_owned()),
            reason: Some("Refunds need a person.".to_owned()),
            why: Vec::new(),
            sequence: Some(2),
        }
    }

    /// Run `run_id`'s chain, which holds no end, once its records are
    /// stored.
    async fn open_chain(
        journal: &callgate_journal::Journal,
        run_id: &str,
    ) -> crate::recorded::Chain {
        journal.flush_run(run_id).await.expect("flushed");
        match read_chain(journal, run_id).await {
            ChainRead::Open(chain) => chain,
            other => panic!("the chain of {run_id} is not open: {other:?}"),
        }
    }

    /// The `approval` records of run `run_id`'s chain, once its records
    /// are stored.
    async fn approval_records(journal: &callgate_journal::Journal, run_id: &str) -> Vec<Value> {
        journal.flush_run(run_id).await.expect("flushed");
        journal
            .entries(run_id)
            .await
            .expect("entries")
            .into_iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::Approval)
            .map(|entry| entry.data)
            .collect()
    }

    /// Item 1 of the architect's delta read of #466 at `b757a8dd`: closing
    /// is a stored fact. A run waits on requests A, which has no approval
    /// row (#462), and B, pending. Its claimer settles B (`settle_others`):
    /// closed, with no `approval` record and no denial. Then no end is stored: its flush failed, it stopped, or it lost its
    /// claim, all of which come after `settle_others`. The next claimer
    /// settles the same requests, with nothing stored between: B is still
    /// journaled by no path and counts no denial, in either store. Before,
    /// the second pass read B as expired, journaled its record and
    /// returned its tool to count a denial of.
    #[tokio::test]
    async fn app_006_a_request_closed_by_an_end_not_stored_is_settled_as_closed_again() {
        for (name, store, _dir) in approval_stores().await {
            let (calls, journal) = approving(store);
            let engine = calls.approver().expect("an approver").engine().clone();
            let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
            let closed = refund_requested(&calls, run_id).await;
            let missing = Waits {
                approval_id: "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P".to_owned(),
                sequence: 1,
            };
            let waits = vec![
                missing.clone(),
                Waits {
                    approval_id: closed.clone(),
                    sequence: 2,
                },
            ];
            for pass in ["the first claimer", "the next claimer"] {
                // What the chain holds, as each claimer reads it under its
                // own claim.
                let recorded = open_chain(&journal, run_id).await.approvals();
                let refused =
                    settle_others(&calls, run_id, &waits, &missing, false, &recorded).await;
                assert!(
                    refused.is_empty(),
                    "{name}, {pass}: the closed request counts a denial of {refused:?}"
                );
                let row = engine.row(&closed).await.expect("read").expect("the row");
                assert_eq!(
                    row.state,
                    ApprovalState::Closed,
                    "{name}, {pass}: the request was not closed"
                );
                let records = approval_records(&journal, run_id).await;
                assert!(
                    records.is_empty(),
                    "{name}, {pass}: the closed request has an `approval` record: {records:?}"
                );
            }
        }
    }

    /// Item 1 of the delta read of #466 at `b757a8dd`, the other paths that
    /// read a request: a run whose request B an earlier claimer closed, as
    /// it began to end the run because request A had no row, ends the same
    /// way whatever A's row says now (a store partly restored puts it
    /// back). `missing_request` and `standing` give B, so the run ends
    /// `request_missing` and B is never read as a request that expired,
    /// which would end the run `approval_expired`, journal B's record and
    /// count its denial. With A's row still gone, A is given, so every
    /// claimer ends the run at the same request.
    #[tokio::test]
    async fn app_006_a_run_with_a_closed_request_ends_as_its_closer_began_to_end_it() {
        for (name, store, _dir) in approval_stores().await {
            let (calls, _journal) = approving(store);
            let engine = calls.approver().expect("an approver").engine().clone();
            let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
            // A, made and sealed and not stored: it has no row until it is
            // put back.
            let gone = engine
                .prepare(
                    run_id,
                    crate::approvals::Kind::Call,
                    vec![refund_asked()],
                    engine.now_ms(),
                )
                .expect("prepared");
            let restored = gone.approval_id.clone();
            let closed = refund_requested(&calls, run_id).await;
            let waits = vec![
                Waits {
                    approval_id: restored.clone(),
                    sequence: 1,
                },
                Waits {
                    approval_id: closed.clone(),
                    sequence: 2,
                },
            ];
            // The earlier claimer: A has no row, B is closed.
            assert!(
                engine.close(&closed, engine.now_ms()).await.expect("close"),
                "{name}: B was not closed"
            );
            let given = missing_request(&calls, &waits).await.expect("read");
            assert_eq!(
                given.map(|wait| wait.approval_id),
                Some(restored.clone()),
                "{name}: with A gone, A is the missing request"
            );
            // A's row is back.
            engine.insert(&gone).await.expect("A put back");
            let given = missing_request(&calls, &waits).await.expect("read");
            assert_eq!(
                given.map(|wait| wait.approval_id),
                Some(closed.clone()),
                "{name}: a run with a closed request goes on"
            );
            let approver = calls.approver().expect("an approver");
            match standing(approver, &waits, engine.now_ms()).await {
                Ok(Standing::Missing(wait)) => {
                    assert_eq!(wait.approval_id, closed, "{name}");
                }
                Ok(Standing::Refused(id, refusal)) => {
                    panic!("{name}: the run ends {refusal:?} with {id}")
                }
                Ok(_) => panic!("{name}: the run with a closed request goes on"),
                Err(error) => panic!("{name}: {error}"),
            }
        }
    }

    /// Item 4 of the architect's delta read of #466 at `b757a8dd`: a claimer
    /// of a run whose request A has no approval row, and whose other
    /// request B a person denied, whose claim on what this process keeps
    /// for the run is stale (a newer claim of this process runs it), still
    /// holds the row by its lease, so it gets to the end. Its end is
    /// refused (`stale_claim`) and no `run_finished` is journaled: it then
    /// counts no denial and keeps no answer on the row. The newer claimer
    /// ends the run and counts B's denial once. Before, the stale claimer
    /// went on past its refused end: its flush was `Ok`, it counted B's
    /// denial and kept the refused answer, and the newer claimer counted it
    /// again.
    #[tokio::test]
    async fn app_006_a_stale_claimer_of_a_run_with_no_approval_row_counts_and_keeps_nothing() {
        use std::sync::Arc;

        use callgate_journal::{
            ApprovalStore as _, Conversations as _, EntryKind, MemoryStore, ResultKey,
        };

        let approvals = Arc::new(MemoryStore::new());
        let conversations = Arc::new(MemoryStore::new());
        let rows = Arc::new(MemoryStore::new());
        let (calls, journal) = approving_over(approvals.clone(), rows.clone());
        let calls = calls.conversations(conversations.clone(), Duration::from_secs(3600), None);
        let engine = calls.approver().expect("an approver").engine().clone();
        let suspensions = Suspensions::new(
            rows,
            Arc::new(ResultKey::new([3; 32])),
            journal.clone(),
            Duration::from_secs(30),
        );
        let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8";
        let conversation = "conv-1";
        // A: stored with the run, and not in the approvals store the
        // engine reads, so it has no approval row there.
        let gone = engine
            .prepare(
                run_id,
                crate::approvals::Kind::Call,
                vec![refund_asked()],
                engine.now_ms(),
            )
            .expect("prepared");
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1"}),
        };
        let snapshot = Snapshot::of_call(run_id, LOCAL_USER, Some(conversation), call, 120_000);
        let stored = RowHold::new();
        Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: false,
        }
        .store(&gone.approval_id, 1, &gone.row)
        .await
        .expect("stored");
        let as_stored = stored.stored_here().expect("stored here");
        suspensions.not_running(run_id, &as_stored).await;
        // B: denied by a person.
        let denied_id = refund_requested(&calls, run_id).await;
        let mut denied = engine.row(&denied_id).await.expect("read").expect("B");
        let now = engine.now_ms();
        denied.state = ApprovalState::Denied;
        denied.approver = Some("local".to_owned());
        denied.channel = Some("terminal".to_owned());
        denied.decided_ms = Some(now);
        assert!(
            approvals
                .decide_approval(&denied, now)
                .await
                .expect("decide"),
            "B was not denied"
        );
        let waits = vec![
            Waits {
                approval_id: gone.approval_id.clone(),
                sequence: 1,
            },
            Waits {
                approval_id: denied_id.clone(),
                sequence: 2,
            },
        ];
        let missing = waits[0].clone();
        let Taken {
            row,
            claimer: runner,
            ..
        } = suspensions
            .take_seen(run_id, &gone.approval_id)
            .await
            .expect("claim")
            .expect("claimed");
        let stale = calls.take_claim(run_id);
        let newer = calls.take_claim(run_id);
        let denials = || async {
            conversations
                .conversation(
                    conversation,
                    i64::try_from(calls.now_ms()).expect("ms"),
                    i64::try_from(calls.conversation_ttl_ms()).expect("ms"),
                )
                .await
                .expect("read")
                .map_or(0, |read| read.denials.count)
        };
        let ends = || async {
            journal.flush_run(run_id).await.expect("flushed");
            journal
                .entries(run_id)
                .await
                .expect("entries")
                .into_iter()
                .filter(|entry| entry.kind == EntryKind::RunFinished)
                .count()
        };

        let chain = open_chain(&journal, run_id).await;
        let ended = end_claimed_missing(
            &calls,
            &suspensions,
            &row,
            Some(stale),
            &chain,
            &waits,
            &missing,
            KeptFor::Every,
            false,
        );
        let answer = journal
            .as_runner(&runner, ended)
            .await
            .expect("the stale claimer still holds the row by its lease");
        let refused = error_result(&crate::calls::stale_claim(run_id));
        assert_eq!(
            answer.structured_content, refused.structured_content,
            "the stale claimer's answer"
        );
        assert_eq!(ends().await, 0, "the stale claimer journaled an end");
        // Nor anything else: it asks whether its claim is the newest before
        // its first write (C of the delta read at `30ecad76`).
        let records = approval_records(&journal, run_id).await;
        assert!(
            records.is_empty(),
            "the stale claimer journaled B's answer: {records:?}"
        );
        assert_eq!(denials().await, 0, "the stale claimer counted a denial");
        let kept = suspensions
            .peek(run_id)
            .await
            .expect("peek")
            .expect("the row");
        assert!(
            kept.answer.is_none(),
            "the stale claimer kept an answer on the row"
        );

        let chain = open_chain(&journal, run_id).await;
        let ended = end_claimed_missing(
            &calls,
            &suspensions,
            &row,
            Some(newer),
            &chain,
            &waits,
            &missing,
            KeptFor::Every,
            false,
        );
        let answer = journal
            .as_runner(&runner, ended)
            .await
            .expect("the newer claimer ends the run");
        assert_eq!(
            answer
                .structured_content
                .as_ref()
                .and_then(|content| content["details"]["cause"].as_str()),
            Some(REQUEST_MISSING),
            "{answer:?}"
        );
        assert_eq!(ends().await, 1, "the run's ends");
        assert_eq!(denials().await, 1, "B's denial, counted once");
        let records = approval_records(&journal, run_id).await;
        assert_eq!(records.len(), 1, "B's `approval` records: {records:?}");
    }

    /// How a run's chain is read ([`Chain`]).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Read {
        /// As it is stored.
        Whole,
        /// Not at all: every read is a store error.
        Fails,
        /// Its first entry changed: it does not verify.
        Broken,
    }

    /// A journal store whose reads go as [`Read`] says, and whose appends
    /// fail once `appends_fail` is set, or, once `ends_fail` is set, those
    /// of a group that holds a run's end.
    struct Chain {
        /// The runs' rows too, as `serve` keeps both in one store: a claimed
        /// run's records are stored only while its claim holds the row.
        inner: std::sync::Arc<callgate_journal::MemoryStore>,
        read: std::sync::Mutex<Read>,
        appends_fail: AtomicBool,
        /// Refuses each group of records that holds a `run_finished` (the
        /// tester's criterion on #468): the store refuses a run's end, and
        /// that is no lost claim.
        ends_fail: AtomicBool,
        /// How long each append waits first, in ms: a slow store.
        append_ms: std::sync::atomic::AtomicU64,
        /// The next append of a claimed run's records waits here, once.
        pause: std::sync::Mutex<Option<std::sync::Arc<Pause>>>,
    }

    /// Where an append waits: it says that it is there, then goes on once
    /// it is told to.
    #[derive(Default)]
    struct Pause {
        there: tokio::sync::Notify,
        go: tokio::sync::Notify,
    }

    impl Chain {
        /// Holds the next append of a claimed run's records.
        fn pauses(&self) -> std::sync::Arc<Pause> {
            let pause = std::sync::Arc::<Pause>::default();
            *self.pause.lock().expect("the pause") = Some(pause.clone());
            pause
        }

        fn reads(&self, read: Read) {
            *self.read.lock().expect("the read") = read;
        }

        /// Whether `ends_fail` refuses `entries`: a group that holds a
        /// run's end.
        fn refuses_an_end(&self, entries: &[callgate_journal::Entry]) -> bool {
            self.ends_fail.load(std::sync::atomic::Ordering::SeqCst)
                && entries
                    .iter()
                    .any(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
        }

        /// Run `run_id`'s entries as they are stored, whatever a reader
        /// sees.
        async fn stored(&self, run_id: &str) -> Vec<callgate_journal::Entry> {
            use callgate_journal::Store as _;

            self.inner.entries(run_id).await.expect("entries")
        }
    }

    #[async_trait::async_trait]
    impl callgate_journal::Store for Chain {
        async fn append(
            &self,
            entries: &[callgate_journal::Entry],
        ) -> Result<(), callgate_journal::StoreError> {
            if self.appends_fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(callgate_journal::StoreError::new("appends fail here"));
            }
            if self.refuses_an_end(entries) {
                return Err(callgate_journal::StoreError::new("ends fail here"));
            }
            let wait = self.append_ms.load(std::sync::atomic::Ordering::SeqCst);
            if wait > 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            self.inner.append(entries).await
        }

        async fn append_held(
            &self,
            run_id: &str,
            entries: &[callgate_journal::Entry],
            results: &[callgate_journal::SealedResult],
            own: &callgate_journal::OwnRow,
        ) -> Result<bool, callgate_journal::StoreError> {
            if self.appends_fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(callgate_journal::StoreError::new("appends fail here"));
            }
            if self.refuses_an_end(entries) {
                return Err(callgate_journal::StoreError::new("ends fail here"));
            }
            let pause = self.pause.lock().expect("the pause").take();
            if let Some(pause) = pause {
                pause.there.notify_one();
                pause.go.notified().await;
            }
            let wait = self.append_ms.load(std::sync::atomic::Ordering::SeqCst);
            if wait > 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            self.inner.append_held(run_id, entries, results, own).await
        }

        async fn entries(
            &self,
            run_id: &str,
        ) -> Result<Vec<callgate_journal::Entry>, callgate_journal::StoreError> {
            let read = *self.read.lock().expect("the read");
            if read == Read::Fails {
                return Err(callgate_journal::StoreError::new("reads fail here"));
            }
            let mut entries = self.inner.entries(run_id).await?;
            if read == Read::Broken
                && let Some(first) = entries.first_mut()
            {
                first.data["changed"] = json!(1);
            }
            Ok(entries)
        }
    }

    /// Why no claimer replays a [`Refusable`] run.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Why {
        /// A person denied its one request.
        Denied,
        /// The first of its two requests has no approval row (#462); nobody
        /// answered the second.
        Missing,
        /// A person approved its one request, and no resume used it before
        /// it expired ([`Refusable::expires`]).
        Unused,
        /// Nobody answered its one request before it expired
        /// ([`Refusable::expires`]).
        Expired,
        /// A person denied the first of its two requests and approved the
        /// second, which no resume used before it expired
        /// ([`Refusable::expires`]).
        DeniedAndUnused,
    }

    /// A stored script run no claimer replays, over stores the test turns.
    struct Refusable {
        chain: std::sync::Arc<Chain>,
        approvals: std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        /// The stored runs and the conversations.
        rows: std::sync::Arc<callgate_journal::MemoryStore>,
        clock: std::sync::Arc<SetClock>,
        run_id: String,
        /// Its request that has an approval row, the first of two.
        request: String,
    }

    /// What one `serve` holds of the stores of a [`Refusable`] run.
    struct Serve {
        calls: Calls,
        scripts: Scripts,
        suspensions: std::sync::Arc<Suspensions>,
    }

    /// The conversation a [`Refusable`] run is stored in.
    const REFUSABLE_CONVERSATION: &str = "conv-1";

    /// A `serve` over these stores, its worker missing.
    fn serve_over(
        chain: &std::sync::Arc<Chain>,
        approvals: &std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        rows: &std::sync::Arc<callgate_journal::MemoryStore>,
        clock: &std::sync::Arc<SetClock>,
    ) -> Serve {
        use std::sync::Arc;

        use base64::Engine as _;

        let (calls, journal) = calls_over(chain.clone());
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        // Its requests outlive every step of the clock.
        let engine = Approvals::new(
            Arc::new(ring),
            approvals.clone(),
            journal.clone(),
            Duration::from_secs(400 * 24 * 3_600),
        )
        .clocked(clock.clone());
        let calls = calls
            .conversations(rows.clone(), Duration::from_secs(3_600), None)
            .grants(rows.clone(), Duration::from_secs(3_600))
            .with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone())));
        let suspensions = Arc::new(
            Suspensions::new(
                rows.clone(),
                Arc::new(callgate_journal::ResultKey::new([3; 32])),
                journal,
                Duration::ZERO,
            )
            .clocked(clock.clone()),
        );
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .suspending(suspensions.clone());
        Serve {
            calls,
            scripts,
            suspensions,
        }
    }

    impl Refusable {
        /// A run stored waiting that nothing replays, for `why`, its
        /// requests in `approvals`.
        async fn stored(
            why: Why,
            approvals: std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        ) -> Self {
            use std::sync::Arc;

            let chain = Arc::new(Chain {
                inner: Arc::default(),
                read: std::sync::Mutex::new(Read::Whole),
                appends_fail: AtomicBool::new(false),
                ends_fail: AtomicBool::new(false),
                append_ms: std::sync::atomic::AtomicU64::new(0),
                pause: std::sync::Mutex::new(None),
            });
            let rows = chain.inner.clone();
            let clock = Arc::new(SetClock::default());
            clock
                .0
                .store(1_935_817_689_000, std::sync::atomic::Ordering::SeqCst);
            let serve = serve_over(&chain, &approvals, &rows, &clock);
            let code = "print(svc.refund(order='o-1'))\n";
            let run_id = serve
                .calls
                .start_script(
                    code,
                    1_000,
                    None,
                    ScriptLimits::default().replay_facts(1, 0, ""),
                    &CallContext::new(),
                )
                .await;
            let request = refund_requested(&serve.calls, &run_id).await;
            let mut waits = vec![Waits {
                approval_id: request.clone(),
                sequence: 2,
            }];
            let engine = serve.calls.approver().expect("an approver").engine();
            let answer = async |request: &str, answer| {
                engine
                    .answer(request, answer, "local", "terminal", engine.now_ms())
                    .await
                    .expect("answered");
            };
            match why {
                Why::Expired => {}
                Why::Denied => answer(&request, crate::approvals::Answer::Deny).await,
                Why::Unused => answer(&request, crate::approvals::Answer::Approve).await,
                Why::DeniedAndUnused => {
                    answer(&request, crate::approvals::Answer::Deny).await;
                    let second = refund_requested(&serve.calls, &run_id).await;
                    answer(&second, crate::approvals::Answer::Approve).await;
                    waits.push(Waits {
                        approval_id: second,
                        sequence: 3,
                    });
                }
                Why::Missing => waits.insert(
                    0,
                    Waits {
                        approval_id: "apr_7K2M9Q4T6W8Y1B3D5F7H9J2N4P".to_owned(),
                        sequence: 1,
                    },
                ),
            }
            let run = callgate_exec::RunRequest::new(
                run_id.clone(),
                callgate_proto::Language::Python,
                code,
            );
            let snapshot = Snapshot::of(&run, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
            let stored = RowHold::new();
            Suspend {
                suspensions: &serve.suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            }
            .store_all(&waits, &[])
            .await
            .expect("stored");
            serve
                .suspensions
                .not_running(&run_id, &stored.stored_here().expect("stored here"))
                .await;
            serve.calls.journal().flush().await.expect("flushed");
            Self {
                chain,
                approvals,
                rows,
                clock,
                run_id,
                request,
            }
        }

        /// A `serve` started now, which kept nothing of the run.
        fn serve(&self) -> Serve {
            serve_over(&self.chain, &self.approvals, &self.rows, &self.clock)
        }

        /// Its row goes, with nothing journaled.
        async fn row_goes(&self) {
            let suspensions = self.serve().suspensions;
            let row = suspensions.peek(&self.run_id).await.expect("peek");
            let first = row.expect("the row").approval_id;
            let taken = suspensions.take(&self.run_id, &first).await;
            let (row, _claimer) = taken.expect("claim").expect("the row is free");
            assert_eq!(
                suspensions.remove(&self.run_id, &row.held()).await,
                Ok(true)
            );
        }

        /// Moves the clock past the expiry of its requests.
        fn expires(&self) {
            self.passes(Duration::from_secs(500 * 24 * 3_600));
        }

        /// Moves the clock on by `time`.
        fn passes(&self, time: Duration) {
            let ms = u64::try_from(time.as_millis()).expect("ms");
            self.clock
                .0
                .fetch_add(ms, std::sync::atomic::Ordering::SeqCst);
        }

        /// Journals call `seq` as let out, with no result.
        async fn let_out(&self, seq: u64) {
            use callgate_policy::{Policy, Rule, Verdict};

            let journal = self.serve().calls.journal().clone();
            let arguments = json!({"order": "o-1"});
            journal
                .call(callgate_journal::CallRecord::new(
                    &self.run_id,
                    seq,
                    "svc.ping",
                    arguments.clone(),
                ))
                .await;
            let policy = Policy::new(vec![Rule::new("all", Verdict::Allow)]).expect("policy");
            let in_force = callgate_gate::InForce::of(policy);
            let decided = callgate_gate::Gate::new(journal.clone())
                .check_fixed(
                    &in_force,
                    &callgate_gate::Call::new("svc.ping", arguments).sequence(seq),
                    &callgate_gate::RunState::new(&self.run_id).calls(seq - 1),
                )
                .await;
            assert!(matches!(decided, callgate_gate::Outcome::Allowed(_)));
            journal.flush().await.expect("flushed");
        }

        /// Journals the call that asked, and the gate's decision on it with
        /// the person's denial, which names the request.
        async fn decided_as_denied(&self, journal: &std::sync::Arc<callgate_journal::Journal>) {
            use callgate_policy::{Policy, Rule, Verdict};

            let arguments = json!({"order": "o-1"});
            journal
                .call(callgate_journal::CallRecord::new(
                    &self.run_id,
                    2,
                    "svc.refund",
                    arguments.clone(),
                ))
                .await;
            let policy = Policy::new(vec![Rule::new("refunds", Verdict::Ask)]).expect("policy");
            let in_force = callgate_gate::InForce::of(policy);
            let gate = callgate_gate::Gate::new(journal.clone()).approvals(true);
            let asked = gate
                .check_fixed(
                    &in_force,
                    &callgate_gate::Call::new("svc.refund", arguments).sequence(2),
                    &callgate_gate::RunState::new(&self.run_id).calls(1),
                )
                .await;
            let callgate_gate::Outcome::NeedsApproval(ticket) = asked else {
                panic!("the call does not ask: {asked:?}");
            };
            let denied = callgate_gate::Answered::Denied {
                approval_id: self.request.clone(),
            };
            let decided = gate.answer(&in_force, ticket, denied).await;
            assert!(matches!(decided, callgate_gate::Outcome::Denied(_)));
        }

        /// Journals an end of the run, `done`, whose claimer stopped before
        /// it kept the run's answer.
        async fn ended(&self) {
            let journal = self.serve().calls.journal().clone();
            journal
                .run_finished(RunFinished::new(&self.run_id, RunEnd::Done))
                .await;
            journal.flush().await.expect("flushed");
        }

        /// The sweep ends the run, then three `resume_run`s ask for it, the
        /// clock past `conversation_ttl` and another sweep after the first:
        /// each gets `code`, from the row, and the run has one end.
        async fn every_asker_gets(&self, code: &str, what: &str) {
            let sweeper = self.serve();
            claims_it(&sweeper, &self.run_id, false).await;
            // An end over a chain that does not verify is queued, and the
            // answer does not wait until it is stored.
            sweeper.calls.journal().flush().await.expect("flushed");
            for asker in 1..=3 {
                let serve = self.serve();
                let answer = claims_it(&serve, &self.run_id, true)
                    .await
                    .expect("an answer");
                assert_eq!(code_in(&answer), code, "{what}, asker {asker}: {answer:?}");
                let row = serve
                    .suspensions
                    .peek(&self.run_id)
                    .await
                    .expect("peek")
                    .unwrap_or_else(|| panic!("{what}, asker {asker}: the row went"));
                assert!(row.answer.is_some(), "{what}, asker {asker}: no answer");
                if asker == 1 {
                    // `conversation_ttl` is an hour.
                    self.passes(Duration::from_secs(2 * 3_600));
                    claims_it(&self.serve(), &self.run_id, false).await;
                }
            }
            let ends = self.of(callgate_journal::EntryKind::RunFinished).await;
            assert_eq!(ends.len(), 1, "{what}: {ends:?}");
        }

        /// The entries of `kind` in the run's chain, as stored.
        async fn of(&self, kind: callgate_journal::EntryKind) -> Vec<Value> {
            self.chain
                .stored(&self.run_id)
                .await
                .into_iter()
                .filter(|entry| entry.kind == kind)
                .map(|entry| entry.data)
                .collect()
        }

        /// The denials counted in the run's conversation.
        async fn denials(&self, serve: &Serve) -> u32 {
            use callgate_journal::Conversations as _;

            self.rows
                .conversation_denials(
                    REFUSABLE_CONVERSATION,
                    i64::try_from(serve.calls.now_ms()).expect("ms"),
                    i64::try_from(serve.calls.conversation_ttl_ms()).expect("ms"),
                )
                .await
                .expect("denials")
                .count
        }
    }

    /// #589, finding 2 of the reviewer's read 8117857783, ruled in
    /// 8117966185: when its claim takes nothing, `take` answers from the
    /// row read again. A row that is there, not taken and with no answer,
    /// is `run_resuming`, never `unknown_run`: another live run stored it
    /// again under this resume, waiting on the same request or on another,
    /// and the client's next `resume_run` reads it afresh.
    #[tokio::test]
    async fn app_006_589_a_take_that_lost_to_a_row_stored_again_answers_run_resuming() {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use callgate_journal::{
            Journal, JournalConfig, MemoryStore, ResultKey, SuspendedStore as _,
        };

        for request in ["apr_1", "apr_2"] {
            let store = Arc::new(MemoryStore::new());
            let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
            let clock = Arc::new(SetClock::default());
            clock.0.store(2_000, Relaxed);
            let suspensions = Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal,
                Duration::ZERO,
            )
            .clocked(clock);
            let (calls, _) = calls();
            // The row as this resume read it, before the second store.
            let read = SuspendedRow {
                run_id: "run_1".to_owned(),
                user: LOCAL_USER.to_owned(),
                approval_id: "apr_1".to_owned(),
                sequence: 1,
                taken: false,
                wall_ms: 0,
                claimer: None,
                lease_until_ms: 0,
                live_until_ms: 0,
                holder: None,
                sealed: b"state".to_vec(),
                answer: None,
                also: Vec::new(),
            };
            // Stored again by another live run, its hold ahead.
            let again = SuspendedRow {
                approval_id: request.to_owned(),
                live_until_ms: 60_000,
                holder: Some("srv_0000000000000000000000000C".to_owned()),
                ..read.clone()
            };
            store.put_suspended(&again).await.expect("put");
            let answer = match take(&calls, &suspensions, &read, &CallContext::new()).await {
                Ok(_) => panic!("{request}: took a row stored again"),
                Err(answer) => answer,
            };
            assert_eq!(code_in(&answer), "run_resuming", "{request}: {answer:?}");
        }
    }

    /// The code of `answer`.
    fn code_in(answer: &CallToolResult) -> String {
        answer
            .structured_content
            .as_ref()
            .and_then(|content| content["code"].as_str())
            .unwrap_or_default()
            .to_owned()
    }

    /// The claimers that end a run nothing replays, each over a chain read
    /// as `read`: a `resume_run`, whose answer is returned, or the sweep.
    async fn claims_it(serve: &Serve, run_id: &str, by_resume: bool) -> Option<CallToolResult> {
        if by_resume {
            return Some(
                serve
                    .scripts
                    .resume(&serve.calls, run_id, &CallContext::new(), &Unshaped)
                    .await,
            );
        }
        serve.scripts.end_refused_runs(&serve.calls).await;
        None
    }

    /// A of the architect's delta read of #466 at `30ecad76`, row 1 of the
    /// table in the answer to 8052145558: a chain that cannot be read
    /// decides nothing. `end_refused` (a denied request) and the end of a
    /// run whose request has no approval row, each by a `resume_run` and by
    /// the sweep: nothing is journaled, counted, kept or removed, the
    /// request that nobody answered is not closed, and the lease ends, so
    /// the next claimer ends the run at once, once. Before, `end_refused`
    /// took a failed read for "not ended", journaled an end and counted
    /// the denial.
    #[tokio::test]
    async fn app_006_a_claimer_that_cannot_read_the_chain_ends_nothing() {
        for why in [Why::Denied, Why::Missing] {
            for by_resume in [true, false] {
                let what = format!("{why:?}, by a resume: {by_resume}");
                let run = Refusable::stored(
                    why,
                    std::sync::Arc::new(callgate_journal::MemoryStore::new()),
                )
                .await;
                let before = run.chain.stored(&run.run_id).await;
                let serve = run.serve();
                run.chain.reads(Read::Fails);
                let answer = claims_it(&serve, &run.run_id, by_resume).await;
                // Not `state_unreadable`, whose text says that the run
                // stopped: the next claimer still ends it.
                if let Some(answer) = &answer {
                    assert_eq!(
                        answer.structured_content,
                        error_result(&store_unavailable(&run.run_id)).structured_content,
                        "{what}: {answer:?}"
                    );
                }
                let _ = serve.calls.journal().flush().await;
                run.chain.reads(Read::Whole);
                assert_eq!(
                    run.chain.stored(&run.run_id).await,
                    before,
                    "{what}: something was journaled"
                );
                assert_eq!(run.denials(&serve).await, 0, "{what}: a denial was counted");
                let row = serve
                    .suspensions
                    .peek(&run.run_id)
                    .await
                    .expect("peek")
                    .unwrap_or_else(|| panic!("{what}: the row was removed"));
                assert!(row.answer.is_none(), "{what}: an answer was kept");
                assert_eq!(row.lease_until_ms, 0, "{what}: the lease was not ended");
                let request = run
                    .approvals
                    .approval(&run.request)
                    .await
                    .expect("read")
                    .expect("the request");
                let want = if why == Why::Denied {
                    ApprovalState::Denied
                } else {
                    ApprovalState::Pending
                };
                assert_eq!(request.state, want, "{what}: its request");

                let next = run.serve();
                let answer = claims_it(&next, &run.run_id, true)
                    .await
                    .expect("an answer");
                let (code, denials) = if why == Why::Denied {
                    ("approval_denied", 1)
                } else {
                    ("journal_error", 0)
                };
                assert_eq!(code_in(&answer), code, "{what}: {answer:?}");
                let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
                assert_eq!(ends.len(), 1, "{what}: {ends:?}");
                assert_eq!(run.denials(&next).await, denials, "{what}: the denials");
            }
        }
    }

    /// Rows 2 and 3 of the same table: a chain that is read and does not
    /// verify ends the run once with `journal_error`, whatever its requests
    /// say, and not at all when the entries as read show a `run_finished`.
    /// Either way no denial is counted, no answer of a request is
    /// journaled, and `journal_error` is kept on the row for the next
    /// caller.
    #[tokio::test]
    async fn app_006_a_claimer_over_a_chain_that_does_not_verify_ends_the_run_once() {
        for why in [Why::Denied, Why::Missing] {
            for by_resume in [true, false] {
                for ended in [false, true] {
                    let what = format!("{why:?}, by a resume: {by_resume}, ended: {ended}");
                    let run = Refusable::stored(
                        why,
                        std::sync::Arc::new(callgate_journal::MemoryStore::new()),
                    )
                    .await;
                    if ended {
                        // An end whose claimer stopped before it kept it.
                        let earlier = run.serve();
                        earlier
                            .calls
                            .journal()
                            .run_finished(
                                RunFinished::new(&run.run_id, RunEnd::Failed).cause("wall_time"),
                            )
                            .await;
                        earlier.calls.journal().flush().await.expect("flushed");
                    }
                    let before = run.chain.stored(&run.run_id).await;
                    let serve = run.serve();
                    run.chain.reads(Read::Broken);
                    let answer = claims_it(&serve, &run.run_id, by_resume).await;
                    if let Some(answer) = &answer {
                        assert_eq!(code_in(answer), "journal_error", "{what}: {answer:?}");
                    }
                    serve.calls.journal().flush().await.expect("flushed");
                    let after = run.chain.stored(&run.run_id).await;
                    assert_eq!(
                        after.len(),
                        before.len() + usize::from(!ended),
                        "{what}: {after:?}"
                    );
                    let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
                    assert_eq!(ends.len(), 1, "{what}: {ends:?}");
                    if !ended {
                        assert_eq!(ends[0]["code"], "journal_error", "{what}: {ends:?}");
                    }
                    assert_eq!(run.denials(&serve).await, 0, "{what}: a denial was counted");
                    let row = serve
                        .suspensions
                        .peek(&run.run_id)
                        .await
                        .expect("peek")
                        .unwrap_or_else(|| panic!("{what}: the row was removed"));
                    assert!(row.answer.is_some(), "{what}: no answer was kept");
                    let next = claims_it(&run.serve(), &run.run_id, true)
                        .await
                        .expect("an answer");
                    assert_eq!(code_in(&next), "journal_error", "{what}: {next:?}");
                }
            }
        }
    }

    /// A stored run of `why`, its requests in a memory store.
    async fn refusable(why: Why) -> Refusable {
        Refusable::stored(
            why,
            std::sync::Arc::new(callgate_journal::MemoryStore::new()),
        )
        .await
    }

    /// Item 1 of the architect's read of #466 at `1564b28a`: an answer the
    /// journal cannot give back is never given once. A run sent a call and
    /// ended, and its claimer stopped before it kept the answer. The sweep
    /// then claims the run, because its approval expired unused or because
    /// a request has no approval row, and finds that end: every later asker
    /// gets `unknown_outcome`, from the row, however late. Before, the
    /// first took it and the row went, and the next got `unknown_run`,
    /// which invites the client to send the call again.
    #[tokio::test]
    async fn app_006_a_swept_end_that_sent_calls_answers_unknown_outcome_to_every_asker() {
        for why in [Why::Unused, Why::Missing] {
            let run = refusable(why).await;
            run.let_out(3).await;
            run.ended().await;
            if why == Why::Unused {
                run.expires();
            }
            run.every_asker_gets("unknown_outcome", &format!("{why:?}"))
                .await;
        }
    }

    /// The same for the end the sweep makes itself: a request has no
    /// approval row, and a call was let out with no known result, so
    /// `end_claimed_missing` ends the run `unknown_outcome`.
    #[tokio::test]
    async fn app_006_a_sweeps_own_unknown_outcome_end_is_given_to_every_asker() {
        let run = refusable(Why::Missing).await;
        run.let_out(3).await;
        run.every_asker_gets("unknown_outcome", "a call let out")
            .await;
    }

    /// The same for the two rows of the answer to 8052145558 whose chain
    /// does not verify: the sweep's `journal_error` is given to every asker.
    #[tokio::test]
    async fn app_006_a_sweeps_journal_error_over_a_broken_chain_is_given_to_every_asker() {
        for why in [Why::Denied, Why::Missing] {
            for ended in [false, true] {
                let run = refusable(why).await;
                if ended {
                    run.ended().await;
                }
                run.chain.reads(Read::Broken);
                run.every_asker_gets("journal_error", &format!("{why:?}, ended: {ended}"))
                    .await;
            }
        }
    }

    /// A guard for item 1: the three ends the journal can give again are
    /// still given once when the sweep made them (ruling 2 on #291's merge
    /// of #417): the first asker takes the answer and the row goes, and the
    /// next gets the same one from the journal.
    #[tokio::test]
    async fn app_006_a_sweeps_refusal_is_given_once_and_then_from_the_journal() {
        for (why, code) in [
            (Why::Denied, "approval_denied"),
            (Why::Expired, "approval_expired"),
            (Why::Missing, "journal_error"),
        ] {
            let run = refusable(why).await;
            if why == Why::Expired {
                run.expires();
            }
            let serve = run.serve();
            claims_it(&serve, &run.run_id, false).await;
            let first = claims_it(&serve, &run.run_id, true).await.expect("one");
            assert_eq!(code_in(&first), code, "{why:?}: {first:?}");
            assert!(
                serve
                    .suspensions
                    .peek(&run.run_id)
                    .await
                    .expect("peek")
                    .is_none(),
                "{why:?}: the refusal was not taken"
            );
            let second = claims_it(&run.serve(), &run.run_id, true)
                .await
                .expect("two");
            assert_eq!(
                second.structured_content, first.structured_content,
                "{why:?}: the journal's answer"
            );
        }
    }

    /// Item 2 of the same read: a claimer that finds the run's end, in a
    /// chain that verifies or not, ends the run's grants. The one that
    /// journaled the end may have stopped before it did.
    #[tokio::test]
    async fn app_004_a_claimer_that_finds_the_end_ends_the_runs_grants() {
        use callgate_journal::GrantStore as _;

        for read in [Read::Whole, Read::Broken] {
            for by_resume in [true, false] {
                let what = format!("{read:?}, by a resume: {by_resume}");
                let run = refusable(Why::Denied).await;
                let serve = run.serve();
                let now = serve.calls.now_ms();
                let far = now + 24 * 3_600_000;
                let grant = callgate_journal::GrantRow {
                    grant_id: "gr_1".to_owned(),
                    approval_id: run.request.clone(),
                    item: 1,
                    run_id: run.run_id.clone(),
                    tool: "svc.refund".to_owned(),
                    constraints: Map::new(),
                    rules: vec!["refunds".to_owned()],
                    labels: Vec::new(),
                    scope: "run".to_owned(),
                    keys: vec![run.run_id.clone()],
                    expires_at_ms: Some(far),
                    approver: "local".to_owned(),
                    channel: "terminal".to_owned(),
                    created_ms: now,
                    revoked_ms: None,
                    revoker: None,
                    policy_hash: "policy".to_owned(),
                    tool_hash: "tool".to_owned(),
                    mac: String::new(),
                };
                assert!(run.rows.insert_grant(&grant).await.expect("insert"));
                let live = || async {
                    let read = run.rows.live_grants(now).await.expect("read");
                    read.live.len()
                };
                assert_eq!(live().await, 1, "{what}: no grant to end");
                run.ended().await;
                run.chain.reads(read);
                claims_it(&serve, &run.run_id, by_resume).await;
                assert_eq!(live().await, 0, "{what}: the run's grant stayed");
            }
        }
    }

    /// Item 4 of the same read: a run whose row is gone is answered from
    /// its journal, and a journal that cannot be read, or that does not
    /// verify, is not "no run". The second does not put what its entries
    /// say, such as the request's id, in the answer.
    #[tokio::test]
    async fn app_006_an_ended_run_whose_journal_does_not_read_is_not_answered_as_no_run() {
        type Says = fn(&str) -> ModelError;
        for (read, says) in [
            (Read::Fails, store_unavailable as Says),
            (Read::Broken, crate::recorded::unresumable as Says),
        ] {
            let run = refusable(Why::Denied).await;
            let serve = run.serve();
            let ended = claims_it(&serve, &run.run_id, true).await.expect("ended");
            assert_eq!(code_in(&ended), "approval_denied", "{ended:?}");
            assert!(
                serve
                    .suspensions
                    .peek(&run.run_id)
                    .await
                    .expect("peek")
                    .is_none()
            );
            run.chain.reads(read);
            let answer = claims_it(&run.serve(), &run.run_id, true)
                .await
                .expect("an answer");
            assert_eq!(
                answer.structured_content,
                error_result(&says(&run.run_id)).structured_content,
                "{read:?}: {answer:?}"
            );
            let text = format!("{answer:?}");
            assert!(!text.contains(&run.request), "{read:?}: {text}");
        }
    }

    /// Item 4 too: a run that stopped for a person, its row gone, whose
    /// journal cannot be read. Whether it ended is not known, so it is not
    /// taken as waiting, and no `run_state` is journaled for it.
    #[tokio::test]
    async fn app_006_a_stop_that_cannot_read_the_journal_is_not_taken_as_waiting() {
        let run = refusable(Why::Denied).await;
        let serve = run.serve();
        run.row_goes().await;
        let before = run.chain.stored(&run.run_id).await;
        run.chain.reads(Read::Fails);
        let stop = serve.suspensions.at_stop(&run.run_id).await;
        assert!(matches!(stop, AtStop::Unread), "{stop:?}");
        run.chain.reads(Read::Whole);
        serve.calls.journal().flush().await.expect("flushed");
        assert_eq!(
            run.chain.stored(&run.run_id).await,
            before,
            "something was journaled"
        );
    }

    /// The architect's answer on item 4 (8058791849 on #466): the same run,
    /// its row gone, with a journal that reads, does not verify and shows no
    /// end. It is not taken as waiting, and no `run_state` goes onto a chain
    /// that does not verify.
    #[tokio::test]
    async fn app_006_a_stop_whose_journal_does_not_verify_is_not_taken_as_waiting() {
        let run = refusable(Why::Denied).await;
        let serve = run.serve();
        run.row_goes().await;
        let before = run.chain.stored(&run.run_id).await;
        run.chain.reads(Read::Broken);
        let stop = serve.suspensions.at_stop(&run.run_id).await;
        assert!(matches!(stop, AtStop::Broken), "{stop:?}");
        run.chain.reads(Read::Whole);
        serve.calls.journal().flush().await.expect("flushed");
        assert_eq!(
            run.chain.stored(&run.run_id).await,
            before,
            "something was journaled"
        );
    }

    /// Item 6 of the same read: an end is queued when it is journaled and
    /// stored later, and a claim's lease can pass between the two. A second
    /// claimer of the same process waits for the journal's writer before it
    /// reads the chain, so it finds the end, and journals no other.
    #[tokio::test]
    async fn app_006_a_claimer_reads_the_chain_after_what_this_process_queued() {
        for why in [Why::Denied, Why::Missing] {
            for by_resume in [true, false] {
                let what = format!("{why:?}, by a resume: {by_resume}");
                let run = refusable(why).await;
                let serve = run.serve();
                run.chain
                    .append_ms
                    .store(300, std::sync::atomic::Ordering::SeqCst);
                serve
                    .calls
                    .journal()
                    .run_finished(RunFinished::new(&run.run_id, RunEnd::Done))
                    .await;
                claims_it(&serve, &run.run_id, by_resume).await;
                serve.calls.journal().flush().await.expect("flushed");
                let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
                assert_eq!(ends.len(), 1, "{what}: {ends:?}");
                assert_eq!(run.denials(&serve).await, 0, "{what}: a denial");
            }
        }
    }

    /// Claims `run`'s row for its request through `suspend`, as a stand-in
    /// for another process: with the clock past the live hold of whoever
    /// stored the row last, then set back (#589: no claim takes a row whose
    /// live hold is in force, unproved, unless it is the live run's own).
    async fn claim_past_live(
        suspend: &Suspend<'_>,
        run: &Refusable,
    ) -> Result<bool, callgate_journal::StoreError> {
        use std::sync::atomic::Ordering::SeqCst;

        use callgate_journal::SuspendedStore as _;

        let now = run.clock.0.load(SeqCst);
        let live = run
            .rows
            .suspended(&run.run_id)
            .await
            .ok()
            .flatten()
            .map_or(0, |row| row.live_until_ms);
        run.clock.0.store(now.max(live), SeqCst);
        let claimed = suspend.claim(&run.request).await;
        run.clock.0.store(now, SeqCst);
        claimed
    }

    /// Item 2 of the architect's read of #519 (8083933200), criterion 12: a
    /// runner frees only the row as it stored it. Runner A stores its run
    /// waiting on request R, then stalls before it says that it stopped. B
    /// claims the run, finds R still open and stores it again, waiting on R
    /// too, and runs on. A's late word changes nothing, even when B stored
    /// the run in the same millisecond; B's own frees the row.
    #[tokio::test]
    async fn app_006_a_late_runner_does_not_free_a_run_stored_again_on_its_request() {
        for apart in [Duration::ZERO, Duration::from_millis(5)] {
            let run = refusable(Why::Expired).await;
            let code = "print(svc.refund(order='o-1'))\n";
            let request = callgate_exec::RunRequest::new(
                run.run_id.clone(),
                callgate_proto::Language::Python,
                code,
            );
            let snapshot = Snapshot::of(&request, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
            let (a, b) = (run.serve(), run.serve());
            let (a_stored, b_stored) = (RowHold::new(), RowHold::new());
            for (serve, stored) in [(&a, &a_stored), (&b, &b_stored)] {
                let suspend = Suspend {
                    suspensions: &serve.suspensions,
                    snapshot: &snapshot,
                    stored,
                    waited: &[],
                    floor: &[],
                    resume_run: true,
                };
                assert_eq!(claim_past_live(&suspend, &run).await, Ok(true), "{apart:?}");
                assert_eq!(
                    suspend.store_again(&run.request, 2).await,
                    Ok(true),
                    "{apart:?}"
                );
                run.passes(apart);
            }
            let live = || async {
                let row = b.suspensions.peek(&run.run_id).await.expect("peek");
                row.expect("the row").live_until_ms
            };
            let before = live().await;
            assert_ne!(before, 0, "{apart:?}: B's run is not live");
            a.scripts
                .stopped_running(&a.calls, &run.run_id, &a_stored, None)
                .await;
            assert_eq!(live().await, before, "{apart:?}: A freed B's row");
            b.scripts
                .stopped_running(&b.calls, &run.run_id, &b_stored, None)
                .await;
            assert_eq!(live().await, 0, "{apart:?}: B did not free its own row");
        }
    }

    /// F of the architect's 8085417356: the same when the row was freed in
    /// between. A stores the run and stalls; B stores it again and frees it,
    /// and C stores it once more, all in one millisecond. A's late word is
    /// about A's row, and C's stays live.
    #[tokio::test]
    async fn app_006_a_late_runner_does_not_free_a_run_freed_and_stored_again() {
        let run = refusable(Why::Expired).await;
        let request = callgate_exec::RunRequest::new(
            run.run_id.clone(),
            callgate_proto::Language::Python,
            "print(svc.refund(order='o-1'))\n",
        );
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
        let serves = [run.serve(), run.serve(), run.serve()];
        let holds = [RowHold::new(), RowHold::new(), RowHold::new()];
        let frees = async |at: usize| {
            serves[at]
                .scripts
                .stopped_running(&serves[at].calls, &run.run_id, &holds[at], None)
                .await;
        };
        for at in 0..3 {
            let suspend = Suspend {
                suspensions: &serves[at].suspensions,
                snapshot: &snapshot,
                stored: &holds[at],
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            assert_eq!(claim_past_live(&suspend, &run).await, Ok(true), "{at}");
            assert_eq!(suspend.store_again(&run.request, 2).await, Ok(true), "{at}");
            if at == 1 {
                frees(at).await;
            }
        }
        let live = async || {
            let row = run.serve().suspensions.peek(&run.run_id).await;
            row.expect("peek").expect("the row").live_until_ms
        };
        let before = live().await;
        assert_ne!(before, 0, "C's run is not live");
        frees(0).await;
        assert_eq!(live().await, before, "A freed C's row");
        frees(2).await;
        assert_eq!(live().await, 0, "C did not free its own row");
    }

    /// Item 3 of the same read: a claimer removes a row only under its own
    /// claim, and never one that keeps an answer it did not write. A claimed
    /// a run that had ended with nothing sent, and stalled before it read
    /// the chain; past its lease, B claimed it and kept the run's answer. A
    /// then reads the end, for which it would remove the row: B's answer
    /// stays, and A answers as a claimer that lost its claim. The same while
    /// B holds the row and has kept nothing yet.
    #[tokio::test]
    async fn app_006_a_claimer_that_lost_its_claim_removes_no_row() {
        for kept in [true, false] {
            let run = refusable(Why::Denied).await;
            run.ended().await;
            let (a, b) = (run.serve(), run.serve());
            let take = |serve: &Serve| {
                let suspensions = serve.suspensions.clone();
                let (run_id, request) = (run.run_id.clone(), run.request.clone());
                async move {
                    let row = suspensions.take(&run_id, &request).await;
                    row.expect("claim").expect("the row is free")
                }
            };
            let (a_row, _a) = take(&a).await;
            run.passes(Duration::from_secs(24 * 3_600));
            let (b_row, _b) = take(&b).await;
            if kept {
                let answer = Kept::own(error_result(&store_unavailable(&run.run_id)), Vec::new());
                assert!(
                    b.suspensions
                        .keep_answer(
                            &run.run_id,
                            LOCAL_USER,
                            &b_row.held(),
                            &answer,
                            &crate::suspend::EndStored::assumed()
                        )
                        .await,
                    "B kept nothing"
                );
            }
            let before = b.suspensions.peek(&run.run_id).await.expect("peek");
            let read = claimed_chain(
                &a.calls,
                &a.suspensions,
                HeldRun::of(&a_row),
                None,
                KeptFor::Every,
            )
            .await;
            assert_eq!(
                b.suspensions.peek(&run.run_id).await.expect("peek"),
                before,
                "kept {kept}: A changed or removed B's row"
            );
            assert!(
                matches!(read, Err(None)),
                "kept {kept}: A answered for B's run"
            );
        }
    }

    /// Item 5 of the same read, and item 2 of 8088191475: every retry on a
    /// run whose chain holds its end is told what the end says, with no row
    /// as with one, and `approval_decided` (`None` here) only when the run
    /// went on with the request's decision. A resumed run took the answer
    /// and its row went:
    ///
    /// - it diverged before the call that asked: `unknown_run`, as its first
    ///   retry got;
    /// - the call was decided under the answer, and the run diverged later:
    ///   it went on;
    /// - the denial ended the run, whose end names the request: that
    ///   refusal, also when a decision names the request too.
    #[tokio::test]
    async fn app_006_a_retry_on_an_ended_run_with_no_row_is_told_its_end() {
        for (decided, refused, want) in [
            (false, false, Some("unknown_run")),
            (true, false, None),
            (false, true, Some("approval_denied")),
            (true, true, Some("approval_denied")),
        ] {
            let what = format!("decided: {decided}, refused: {refused}");
            let run = refusable(Why::Denied).await;
            let serve = run.serve();
            let calls = serve.calls.storing(serve.suspensions.clone());
            let engine = calls.approver().expect("an approver").engine();
            let request = engine.row(&run.request).await.expect("read").expect("row");
            engine.journal_decided(&request, engine.now_ms()).await;
            if decided {
                run.decided_as_denied(calls.journal()).await;
            }
            let end = if refused {
                RunFinished::new(&run.run_id, RunEnd::Denied)
                    .code("approval_denied")
                    .cause("approval_denied")
                    .approval_id(&run.request)
            } else {
                RunFinished::new(&run.run_id, RunEnd::Failed).code("replay_diverged")
            };
            calls.journal().run_finished(end).await;
            calls.journal().flush().await.expect("flushed");
            // Its row goes.
            {
                use callgate_journal::SuspendedStore as _;
                let claim = callgate_journal::Claim {
                    claimer: "srv_ended".to_owned(),
                    now_ms: 0,
                    ..Default::default()
                };
                let row = run.rows.take_suspended(&run.run_id, &run.request, &claim);
                let held = row.await.expect("claim").expect("the row").held();
                let kept = run.rows.put_answer(&run.run_id, b"gone", &held);
                assert!(kept.await.expect("kept"));
                let taken = run.rows.take_kept(&run.run_id, b"gone");
                assert!(taken.await.expect("taken"));
            }
            let named = run.of(callgate_journal::EntryKind::Decision).await;
            let named = named
                .iter()
                .filter(|data| data["approval_id"] == run.request.as_str());
            assert_eq!(named.count(), usize::from(decided), "{what}");
            let told = own_end(&calls, &run.run_id, &run.request, &CallContext::new()).await;
            let code = told.as_ref().map(code_in);
            assert_eq!(code.as_deref(), want, "{what}: {told:?}");
        }
    }

    /// The same rule for a run that keeps its end for the first asker: it
    /// ended because another of its requests had no approval row, and its
    /// sibling request was never decided on. A retry on the sibling is told
    /// that end, not that its call went on, and leaves the kept answer.
    #[tokio::test]
    async fn app_006_a_retry_on_a_sibling_request_is_told_the_runs_end() {
        let run = refusable(Why::Missing).await;
        let sweeper = run.serve();
        claims_it(&sweeper, &run.run_id, false).await;
        sweeper.calls.journal().flush().await.expect("flushed");
        let serve = run.serve();
        let calls = serve.calls.storing(serve.suspensions.clone());
        let before = serve.suspensions.peek(&run.run_id).await.expect("peek");
        assert!(
            before.as_ref().is_some_and(|row| row.answer.is_some()),
            "the sweep kept no answer: {before:?}"
        );
        let told = own_end(&calls, &run.run_id, &run.request, &CallContext::new())
            .await
            .expect("told that its call went on");
        assert_eq!(code_in(&told), "journal_error", "{told:?}");
        assert_eq!(
            serve.suspensions.peek(&run.run_id).await.expect("peek"),
            before,
            "the retry took the answer kept for the script's next caller"
        );
    }

    /// Item 6 of the same read: a claimer that lost its claim stores no new
    /// request, and never says that its run waits on it. A claimed the run,
    /// and past its lease B claimed it and stored it again. A's next call
    /// asks, alone, in a batch or by replay: its store is refused, the ask
    /// is not a stored wait, the claim is marked lost, and A answers from the row,
    /// naming no request.
    #[tokio::test]
    async fn app_006_a_refused_store_is_not_a_wait_on_the_request_it_did_not_store() {
        use callgate_policy::{Policy, Rule, Verdict};

        /// How A's next call asks.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        enum Asks {
            Alone,
            InABatch,
            /// By replay, for the request it asked before, still open
            /// (H of 8085417356): the run is to be stored again.
            Again,
        }
        for how in [Asks::Alone, Asks::InABatch, Asks::Again] {
            let run = refusable(Why::Expired).await;
            let code = "print(svc.refund(order='o-1'))\n";
            let snapshot = Snapshot::of(
                &callgate_exec::RunRequest::new(
                    run.run_id.clone(),
                    callgate_proto::Language::Python,
                    code,
                ),
                LOCAL_USER,
                Some(REFUSABLE_CONVERSATION),
            );
            let (a, b) = (run.serve(), run.serve());
            let (a_stored, b_stored) = (RowHold::new(), RowHold::new());
            let of = |serve, stored| Suspend {
                suspensions: serve,
                snapshot: &snapshot,
                stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            let a_suspend = of(&a.suspensions, &a_stored);
            let b_suspend = of(&b.suspensions, &b_stored);
            assert_eq!(a_suspend.claim(&run.request).await, Ok(true));
            run.passes(Duration::from_secs(24 * 3_600));
            assert_eq!(b_suspend.claim(&run.request).await, Ok(true));
            assert_eq!(b_suspend.store_again(&run.request, 2).await, Ok(true));

            let journal = a.calls.journal().clone();
            let arguments = json!({"order": "o-2"});
            let policy = Policy::new(vec![Rule::new("refunds", Verdict::Ask)]).expect("policy");
            // Decided over a journal of its own: the run's says nothing here.
            let other = std::sync::Arc::new(callgate_journal::Journal::new(
                std::sync::Arc::new(callgate_journal::MemoryStore::new()),
                callgate_journal::JournalConfig::default(),
            ));
            other
                .call(callgate_journal::CallRecord::new(
                    &run.run_id,
                    3,
                    "svc.refund",
                    arguments.clone(),
                ))
                .await;
            let in_force = callgate_gate::InForce::of(policy);
            let asked = callgate_gate::Gate::new(other)
                .approvals(true)
                .check_fixed(
                    &in_force,
                    &callgate_gate::Call::new("svc.refund", arguments.clone()).sequence(3),
                    &callgate_gate::RunState::new(&run.run_id).calls(2),
                )
                .await;
            let callgate_gate::Outcome::NeedsApproval(ticket) = asked else {
                panic!("the call does not ask: {asked:?}");
            };
            let ask = crate::approvals::Ask {
                run_id: &run.run_id,
                seq: 3,
                tool: "svc.refund",
                arguments: &arguments,
                decision: ticket.decision(),
                asking: vec!["refunds".to_owned()],
                scopes: vec!["run".to_owned()],
                policy_hash: "policy",
                tool_hash: "tool",
                why: Vec::new(),
                pause: None,
                client: None,
                suspend: Some(a_suspend),
                resume: (how == Asks::Again).then_some(run.request.as_str()),
            };
            let approver = a.calls.approver().expect("an approver");
            let lost = if how == Asks::InABatch {
                let each = approver.ask_each(vec![ask], a_suspend).await;
                matches!(each, crate::approvals::EachWaited::Lost)
            } else {
                let one = approver.ask(ask).await;
                matches!(one, crate::approvals::Waited::Lost)
            };
            assert!(lost, "{how:?}: a wait on a run that was not stored");
            assert!(
                journal.claim_lost(&run.run_id),
                "{how:?}: the refused store did not mark the claim lost"
            );
            let answer = lost_claim(
                &a.calls,
                &a.suspensions,
                &run.run_id,
                None,
                &CallContext::new(),
            )
            .await;
            assert_eq!(code_in(&answer), "run_resuming", "{how:?}: {answer:?}");
            assert!(!format!("{answer:?}").contains("apr_"), "{answer:?}");
        }
    }

    /// Item 7 of the same read, and B of the architect's 8085417356: every
    /// end asks whether the store took it before it answers and before it
    /// ends the run's grants. A claimer ends a run with `journal_error`,
    /// because its stored state does not open or its chain does not verify.
    /// While that end is on its way to the store, another claimer takes the
    /// row, so nothing of it is stored. The answer is then the row's,
    /// `run_resuming`, and no end is in the chain. A broken chain's end
    /// leaves the newer claimer's grants.
    #[tokio::test]
    async fn app_006_an_end_the_store_refused_is_not_the_answer() {
        use callgate_journal::{GrantStore as _, SuspendedStore as _};
        for broken in [false, true] {
            let what = if broken {
                "a broken chain"
            } else {
                "a state that does not open"
            };
            let run = refusable(Why::Unused).await;
            let mut serve = run.serve();
            // Another result key: the row's state does not open.
            serve.suspensions = std::sync::Arc::new(
                Suspensions::new(
                    run.rows.clone(),
                    std::sync::Arc::new(callgate_journal::ResultKey::new([4; 32])),
                    serve.calls.journal().clone(),
                    Duration::ZERO,
                )
                .clocked(run.clock.clone()),
            );
            if broken {
                run.chain.reads(Read::Broken);
            }
            assert_eq!(
                run.rows.insert_grant(&run_grant(&run.run_id)).await,
                Ok(true)
            );
            let taken = serve
                .suspensions
                .take_seen(&run.run_id, &run.request)
                .await
                .expect("claim")
                .expect("the row");
            let lease_until_ms = taken.row.lease_until_ms;
            let pause = run.chain.pauses();
            let claimed = Claimed::Script {
                taken,
                // Its end needs no worker.
                pool: Err(store_unavailable(&run.run_id)),
            };
            let scripts = serve.scripts.suspending(serve.suspensions.clone());
            let from = CallContext::new();
            let ends = scripts.replay(&serve.calls, claimed, &from, &Unshaped);
            let newer = callgate_journal::Claim {
                claimer: "srv_newer".to_owned(),
                now_ms: lease_until_ms,
                ..Default::default()
            };
            let takes = async {
                pause.there.notified().await;
                let taken = run
                    .rows
                    .take_suspended(&run.run_id, &run.request, &newer)
                    .await;
                pause.go.notify_one();
                taken.expect("claim").is_some()
            };
            let (answer, taken) = tokio::join!(ends, takes);
            assert!(
                taken,
                "{what}: the end was kept on the row before the store took it"
            );
            assert_eq!(code_in(&answer), "run_resuming", "{what}: {answer:?}");
            serve.calls.journal().wait_stored().await;
            let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
            assert!(ends.is_empty(), "{what}: an end of a lost claim: {ends:?}");
            // The other end goes through `stop_script`, which ends the
            // grants first; the newer claimer then asks again (data.md).
            if broken {
                let ended = run.rows.end_run_grants(&run.run_id).await;
                assert_eq!(ended.expect("grants").len(), 1, "{what}: its grants ended");
            }
        }
    }

    /// A run grant of run `run_id`.
    fn run_grant(run_id: &str) -> callgate_journal::GrantRow {
        callgate_journal::GrantRow {
            grant_id: "grt_1_1".to_owned(),
            approval_id: "apr_00001".to_owned(),
            item: 1,
            run_id: run_id.to_owned(),
            tool: "svc.refund".to_owned(),
            constraints: serde_json::Map::new(),
            rules: vec!["refunds".to_owned()],
            labels: Vec::new(),
            scope: "run".to_owned(),
            keys: vec![run_id.to_owned()],
            expires_at_ms: None,
            approver: LOCAL_USER.to_owned(),
            channel: "terminal".to_owned(),
            created_ms: 1_000,
            revoked_ms: None,
            revoker: None,
            policy_hash: "p".to_owned(),
            tool_hash: "t".to_owned(),
            mac: "m".to_owned(),
        }
    }

    /// Item 9 of the same read, criterion 14's own end: the chain holds the
    /// result of the call the request is for, and the store refuses the
    /// group of the run's end. The asker gets `unknown_outcome` all the
    /// same, nothing is journaled or kept, and the next claimer ends the
    /// run once with the same answer: at once after a `resume_run`, which
    /// ends its lease, and past the lease after a sweep.
    #[tokio::test]
    async fn app_006_a_sent_calls_end_that_is_not_stored_is_given_again() {
        use callgate_journal::{CallStatus, EntryKind, ResultRecord};
        for by_resume in [true, false] {
            let run = refusable(Why::Unused).await;
            let suspensions = run.serve().suspensions;
            let peek = async || {
                let row = suspensions.peek(&run.run_id).await;
                row.expect("peek").expect("the row")
            };
            let seq = peek().await.sequence;
            run.let_out(seq).await;
            let journal = run.serve().calls.journal().clone();
            let result = ResultRecord::new(&run.run_id, seq, CallStatus::Ok, json!("sent"));
            journal.result(result).await;
            journal.flush().await.expect("the result");
            run.expires();

            run.chain
                .appends_fail
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let first = claims_it(&run.serve(), &run.run_id, by_resume).await;
            run.chain
                .appends_fail
                .store(false, std::sync::atomic::Ordering::SeqCst);
            let row = peek().await;
            assert_eq!(row.answer, None, "by_resume {by_resume}: an end was kept");
            assert_eq!(
                row.lease_until_ms == 0,
                by_resume,
                "by_resume {by_resume}: {row:?}"
            );
            let ends = run.of(EntryKind::RunFinished).await;
            assert!(ends.is_empty(), "by_resume {by_resume}: {ends:?}");

            if !by_resume {
                run.passes(Duration::from_secs(3_600));
            }
            let next = claims_it(&run.serve(), &run.run_id, true)
                .await
                .expect("an answer");
            assert_eq!(code_in(&next), "unknown_outcome", "{next:?}");
            if let Some(first) = first {
                assert_eq!(first.structured_content, next.structured_content);
            }
            assert!(peek().await.answer.is_some(), "the end was not kept");
            let ends = run.of(EntryKind::RunFinished).await;
            assert_eq!(ends.len(), 1, "by_resume {by_resume}: {ends:?}");
        }
    }

    /// I of the architect's 8085417356: a refusal's own end that the store
    /// did not take, for a caller that was answered, ends the lease as every
    /// such end does. The caller gets the refusal, nothing is journaled,
    /// kept or counted, and the next claimer ends the run at once, once.
    #[tokio::test]
    async fn app_006_a_refusals_end_that_is_not_stored_ends_its_lease() {
        let run = refusable(Why::Denied).await;
        let fails = |fails| {
            run.chain
                .appends_fail
                .store(fails, std::sync::atomic::Ordering::SeqCst);
        };
        fails(true);
        let serve = run.serve();
        let first = claims_it(&serve, &run.run_id, true).await.expect("first");
        fails(false);
        assert_eq!(code_in(&first), "approval_denied", "{first:?}");
        let row = serve.suspensions.peek(&run.run_id).await.expect("peek");
        let row = row.expect("the row");
        assert_eq!((row.taken, row.lease_until_ms), (true, 0), "{row:?}");
        assert_eq!(row.answer, None);
        assert_eq!(run.denials(&serve).await, 0, "a denial of an unstored end");

        let next = run.serve();
        let second = claims_it(&next, &run.run_id, true).await.expect("second");
        assert_eq!(first.structured_content, second.structured_content);
        let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(run.denials(&next).await, 1);
    }

    /// G of the same comment: a run found ended with nothing sent, whose row
    /// could not be removed, is not "no run": the row is still there. The
    /// asker is told that the store failed, and the next one finds the same
    /// end and removes the row.
    #[tokio::test]
    async fn app_006_an_ended_run_whose_row_could_not_be_removed_is_not_no_run() {
        let run = refusable(Why::Denied).await;
        run.ended().await;
        let mut serve = run.serve();
        serve.suspensions = std::sync::Arc::new(
            Suspensions::new(
                std::sync::Arc::new(FailsOnce(
                    run.rows.clone(),
                    FailOnce::Removal,
                    AtomicBool::new(false),
                )),
                std::sync::Arc::new(callgate_journal::ResultKey::new([3; 32])),
                serve.calls.journal().clone(),
                Duration::ZERO,
            )
            .clocked(run.clock.clone()),
        );
        for (says, stays) in [("journal_error", true), ("unknown_run", false)] {
            let taken = serve
                .suspensions
                .take_seen(&run.run_id, &run.request)
                .await
                .expect("claim")
                .expect("the row");
            let read = claimed_chain(
                &serve.calls,
                &serve.suspensions,
                HeldRun::of(&taken.row),
                None,
                KeptFor::Every,
            )
            .await;
            let Err(Some(answer)) = read else {
                panic!("the run goes on");
            };
            assert_eq!(code_in(&answer), says, "{answer:?}");
            let row = serve.suspensions.peek(&run.run_id).await.expect("peek");
            assert_eq!(row.is_some(), stays, "{says}");
            run.passes(Duration::from_secs(24 * 3_600));
        }
    }

    /// Item 7 of the architect's 8088191475 on #519: G's rule for a run that
    /// waited for its plan, and whose plan another claimer took. A row that
    /// could not be removed is a store failure, not an answer about the
    /// plan. It is given back untaken, so the next claimer finds the plan
    /// taken elsewhere too, and removes the row. Neither ends the run.
    #[tokio::test]
    async fn app_006_a_plan_taken_elsewhere_whose_row_could_not_be_removed_is_not_answered() {
        let run = refusable(Why::Denied).await;
        let mut serve = run.serve();
        serve.suspensions = std::sync::Arc::new(
            Suspensions::new(
                std::sync::Arc::new(FailsOnce(
                    run.rows.clone(),
                    FailOnce::Removal,
                    AtomicBool::new(false),
                )),
                std::sync::Arc::new(callgate_journal::ResultKey::new([3; 32])),
                serve.calls.journal().clone(),
                Duration::ZERO,
            )
            .clocked(run.clock.clone()),
        );
        let engine = serve.calls.approver().expect("an approver").engine();
        let request = engine.row(&run.request).await.expect("read").expect("row");
        // Its run waits for a plan, whose request this is.
        let script = callgate_exec::RunRequest::new(
            run.run_id.clone(),
            callgate_proto::Language::Python,
            "print(svc.refund(order='o-1'))\n",
        );
        let snapshot = Snapshot::of(&script, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &serve.suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        assert_eq!(suspend.claim(&run.request).await, Ok(true));
        assert_eq!(suspend.store_plan(&request).await, Ok(true));
        assert_eq!(engine.claim_plan(&run.request).await, Ok(true), "elsewhere");
        // Its call gave up its wait (#630).
        let as_stored = stored.stored_here().expect("stored here");
        serve.suspensions.not_running(&run.run_id, &as_stored).await;
        let before = run.chain.stored(&run.run_id).await;

        for (says, stays) in [("journal_error", true), ("approval_decided", false)] {
            let row = serve.suspensions.peek(&run.run_id).await.expect("peek");
            let row = row.expect("the row");
            let waits = [Waits {
                approval_id: run.request.clone(),
                sequence: row.sequence,
            }];
            let answer = end_refused(
                &serve.calls,
                &serve.suspensions,
                &row,
                &waits,
                &run.request,
                Refusal::Denied,
                true,
            )
            .await
            .expect("an answer");
            assert_eq!(code_in(&answer), says, "{answer:?}");
            let row = serve.suspensions.peek(&run.run_id).await.expect("peek");
            let taken = row.map(|row| row.taken);
            assert_eq!(taken, stays.then_some(false), "{says}: the row");
        }
        serve.calls.journal().flush().await.expect("flushed");
        let after = run.chain.stored(&run.run_id).await;
        assert_eq!(after.len(), before.len(), "the run was ended: {after:?}");
    }

    /// The reviewer's finding on #659 (8141966579): a retry waits for a
    /// plan's row alone. Between two of its reads the call that waited claims
    /// the run, and the run's first call asks, so the row is held again, for
    /// a run with a worker and on another request. The retry goes on with
    /// the row as it is now, which does not wait on its request, so it is
    /// told how that was decided, at its next read.
    #[tokio::test(start_paused = true)]
    async fn app_006_a_retry_leaves_a_plans_row_that_became_a_calls() {
        use std::sync::Arc;

        let run = refusable(Why::Denied).await;
        let Serve {
            calls, suspensions, ..
        } = run.serve();
        let engine = calls.approver().expect("an approver").engine().clone();
        let request = engine.row(&run.request).await.expect("read").expect("row");
        let writes =
            callgate_journal::JournalConfig::default().write_timeout(Duration::from_secs(2));
        let journal = Arc::new(callgate_journal::Journal::new(run.chain.clone(), writes));
        let calls = calls.with_approver(Arc::new(Approver::new(engine, journal)));
        let script = callgate_exec::RunRequest::new(
            run.run_id.clone(),
            callgate_proto::Language::Python,
            "print(svc.refund(order='o-1'))\n",
        );
        let snapshot = Snapshot::of(&script, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        assert_eq!(suspend.claim(&run.request).await, Ok(true));
        assert_eq!(suspend.store_plan(&request).await, Ok(true));
        let held =
            |row: &SuspendedRow| !row.taken && suspensions.may_run(row, suspensions.now_ms());
        let plans = suspensions.peek(&run.run_id).await.expect("peek");
        assert!(held(&plans.expect("the plan's row")), "not held");

        let began = tokio::time::Instant::now();
        // The retry reads the plan's row first, then sleeps. The clock is
        // paused, so it moves only once the other side is done: that runs
        // whole within the one pause, however slow the machine is.
        let mut time = RetryWait::default();
        let (answer, ()) = tokio::join!(
            retried_row(&calls, &suspensions, &run.run_id, &run.request, &mut time),
            async {
                assert_eq!(suspend.claim(&run.request).await, Ok(true));
                assert_eq!(suspend.store_again("apr_the_call", 1).await, Ok(true));
                assert!(began.elapsed() < GIVEN_BACK_EVERY, "not within one pause");
            }
        );
        let took = began.elapsed();
        assert!(answer.is_none(), "the retry acts on a row not its own");
        let calls_row = suspensions.peek(&run.run_id).await.expect("peek");
        let calls_row = calls_row.expect("the call's row");
        assert_eq!(calls_row.approval_id, "apr_the_call");
        assert!(held(&calls_row), "the call's row is not held");
        assert!(
            (GIVEN_BACK_EVERY..2 * GIVEN_BACK_EVERY).contains(&took),
            "it waited {took:?} by the paused clock, not the one pause: the run has a worker"
        );
    }

    /// Which rows a `requestState` retry waits on, and what ends the wait
    /// (#630; the ruling 8145181558). A plan's row held while its call
    /// waits, and any row a claimer took to end the run on its refusal, are
    /// waited for while `serve` runs and not once it stops. A claimer that
    /// runs the script is not waited for: one whose request was approved,
    /// and the live run whose call was denied, which goes on with that.
    #[tokio::test]
    async fn app_006_a_retry_waits_only_for_an_end_or_a_plans_call() {
        use std::sync::Arc;

        #[derive(Clone, Copy, Debug)]
        enum Row {
            /// A plan's, held by the call that waits.
            PlanHeld,
            /// A plan's, denied, taken by the call that waited.
            PlanTaken,
            /// A call's, denied, held by the live run that asked.
            CallHeld,
            /// A call's, denied, taken by a sweep elsewhere.
            CallTaken,
            /// A call's, denied, taken by the live run that asked.
            CallTakenLive,
            /// A call's, approved and in force, taken by a resume elsewhere.
            CallApproved,
            /// A call's, its approval expired unused, taken elsewhere.
            CallUnused,
            /// A call's, expired with no answer, taken by a sweep elsewhere.
            CallExpired,
        }
        let cases = [
            (Row::PlanHeld, true),
            (Row::PlanTaken, true),
            (Row::CallHeld, false),
            (Row::CallTaken, true),
            (Row::CallTakenLive, false),
            (Row::CallApproved, false),
            (Row::CallUnused, false),
            (Row::CallExpired, true),
        ];
        for (kind, waited_for) in cases {
            let why = match kind {
                Row::CallApproved | Row::CallUnused => Why::Unused,
                Row::CallExpired => Why::Expired,
                _ => Why::Denied,
            };
            let run = refusable(why).await;
            if matches!(kind, Row::CallUnused | Row::CallExpired) {
                run.expires();
            }
            let Serve {
                calls, suspensions, ..
            } = run.serve();
            let engine = calls.approver().expect("an approver").engine().clone();
            let request = engine.row(&run.request).await.expect("read").expect("row");
            let script = callgate_exec::RunRequest::new(
                run.run_id.clone(),
                callgate_proto::Language::Python,
                "print(svc.refund(order='o-1'))\n",
            );
            let snapshot = Snapshot::of(&script, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
            let stored = RowHold::new();
            let suspend = Suspend {
                suspensions: &suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: true,
            };
            assert_eq!(suspend.claim(&run.request).await, Ok(true), "{kind:?}");
            match kind {
                Row::PlanHeld | Row::PlanTaken => {
                    assert_eq!(suspend.store_plan(&request).await, Ok(true), "{kind:?}");
                }
                Row::CallHeld | Row::CallTakenLive => {
                    assert_eq!(
                        suspend.store_again(&run.request, 1).await,
                        Ok(true),
                        "{kind:?}"
                    );
                }
                Row::CallTaken | Row::CallApproved | Row::CallUnused | Row::CallExpired => {}
            }
            if matches!(kind, Row::PlanTaken | Row::CallTakenLive) {
                assert_eq!(suspend.claim(&run.request).await, Ok(true), "{kind:?}");
            }
            let row = suspensions.peek(&run.run_id).await.expect("peek");
            let row = row.expect("the row");
            let held = matches!(kind, Row::PlanHeld | Row::CallHeld);
            assert_eq!(row.taken, !held, "{kind:?}");
            // Its request stands as the case says.
            let approver = calls.approver().expect("an approver");
            let waits = suspensions.open(&row).expect("opens").waits();
            let stands = standing(approver, &waits, suspensions.now_ms()).await;
            let as_named = match stands.expect("read") {
                Standing::Answered => matches!(kind, Row::CallApproved),
                Standing::Refused(_, Refusal::Unused) => matches!(kind, Row::CallUnused),
                Standing::Refused(_, Refusal::Expired) => matches!(kind, Row::CallExpired),
                Standing::Refused(_, Refusal::Denied) => {
                    !matches!(kind, Row::CallApproved | Row::CallUnused | Row::CallExpired)
                }
                _ => false,
            };
            assert!(as_named, "{kind:?}: its request stands otherwise");

            // The bound is 5 s and more.
            let retry = async |calls: &Calls| {
                let mut time = RetryWait::default();
                let read = retried_row(calls, &suspensions, &run.run_id, &run.request, &mut time);
                tokio::time::timeout(Duration::from_secs(1), read)
                    .await
                    .ok()
                    .map(|answer| match answer {
                        Some(Err(answer)) => code_in(&answer),
                        _ => panic!("{kind:?}: the retry goes on"),
                    })
            };
            let resuming = Some("run_resuming".to_owned());
            let calls = Arc::new(calls);
            let running = retry(&calls).await;
            assert_eq!(
                running,
                if waited_for { None } else { resuming.clone() },
                "{kind:?}"
            );
            suspensions.end_live_waits();
            assert_eq!(retry(&calls).await, resuming, "{kind:?}: serve stops");
        }
    }

    /// A retry has one bound, however many waits it makes (the ruling
    /// 8146382134): a plan's row is held for most of the bound, then claimed
    /// on its refusal by a claimer that does not end the run. The retry is
    /// told so at the bound, not at the bound counted again from the claim.
    #[tokio::test]
    async fn app_006_a_retrys_two_waits_share_one_bound() {
        use std::sync::Arc;

        const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
        let bound = WRITE_TIMEOUT + Duration::from_secs(5);
        let run = refusable(Why::Denied).await;
        let Serve {
            calls, suspensions, ..
        } = run.serve();
        let engine = calls.approver().expect("an approver").engine().clone();
        let request = engine.row(&run.request).await.expect("read").expect("row");
        let writes = callgate_journal::JournalConfig::default().write_timeout(WRITE_TIMEOUT);
        let journal = Arc::new(callgate_journal::Journal::new(run.chain.clone(), writes));
        let calls = calls.with_approver(Arc::new(Approver::new(engine, journal)));
        let script = callgate_exec::RunRequest::new(
            run.run_id.clone(),
            callgate_proto::Language::Python,
            "print(svc.refund(order='o-1'))\n",
        );
        let snapshot = Snapshot::of(&script, LOCAL_USER, Some(REFUSABLE_CONVERSATION));
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        assert_eq!(suspend.claim(&run.request).await, Ok(true));
        assert_eq!(suspend.store_plan(&request).await, Ok(true));

        let began = Instant::now();
        let (answer, ()) = tokio::join!(
            async {
                let mut time = RetryWait::default();
                let read = retried_row(&calls, &suspensions, &run.run_id, &run.request, &mut time);
                (read.await, began.elapsed())
            },
            async {
                tokio::time::sleep(bound - Duration::from_secs(1)).await;
                assert_eq!(suspend.claim(&run.request).await, Ok(true));
            }
        );
        let (answer, took) = answer;
        let Some(Err(answer)) = answer else {
            panic!("the retry goes on with a run claimed elsewhere");
        };
        assert_eq!(code_in(&answer), "run_resuming", "{answer:?}");
        assert!(
            took + Duration::from_secs(2) >= bound && took < bound + Duration::from_secs(4),
            "it waited {took:?}, not {bound:?}"
        );
    }

    /// The reviewer's finding on #659 (8148164538, ruled in 8148292553): a
    /// batch of a denial and an approval stands answered when the retry
    /// reads it, and refused once the approval expired, before the retry's
    /// claim. Another `serve`'s sweep has the run then, to end it on that
    /// refusal, so the retry waits for the end and is told it.
    #[tokio::test]
    async fn app_006_a_retry_whose_batch_turns_refused_before_its_claim_waits_for_the_end() {
        let run = refusable(Why::DeniedAndUnused).await;
        let (here, elsewhere) = (run.serve(), run.serve());
        let mut time = RetryWait::default();
        let read = retried_row(
            &here.calls,
            &here.suspensions,
            &run.run_id,
            &run.request,
            &mut time,
        )
        .await;
        let Some(Ok((row, _))) = read else {
            panic!("the run is not answered while its approval is in force");
        };
        run.expires();
        let pause = run.chain.pauses();
        let (_, answer) = tokio::join!(claims_it(&elsewhere, &run.run_id, false), async {
            // The sweep has claimed the run and stored none of its records.
            pause.there.notified().await;
            let retry = take_retried(
                &here.calls,
                &here.suspensions,
                &row,
                &run.request,
                &mut time,
            );
            let end = async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                pause.go.notify_one();
            };
            tokio::join!(retry, end).0
        });
        let Some(Err(answer)) = answer else {
            panic!("the retry goes on with a run claimed elsewhere");
        };
        assert_eq!(code_in(&answer), "approval_denied", "{answer:?}");
        let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
        assert_eq!(ends.len(), 1, "{ends:?}");
        assert_eq!(ends[0]["code"], "approval_denied", "{ends:?}");
    }

    /// The bound is the retry's as a whole (8148292553): what it waited
    /// before its claim counts in its wait after it. A one-call run, denied,
    /// is claimed and not ended, and the claim lapses 2 s before the bound.
    /// The retry then cannot read the request, so it goes on to claim the
    /// run, which another claimer has taken meanwhile. It waits those 2 s.
    /// On a surface with scripts and on one of one-call runs.
    #[tokio::test]
    async fn app_006_a_retrys_wait_before_its_claim_counts_in_the_one_after() {
        tokio::join!(waits_twice(true), waits_twice(false));
    }

    /// The row above, for a retry that [`Scripts::claim`] claims for when
    /// `by_scripts`, else [`Calls::claim_call`].
    async fn waits_twice(by_scripts: bool) {
        use std::sync::Arc;

        const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
        let bound = WRITE_TIMEOUT + Duration::from_secs(5);
        let closes = Arc::new(Closes {
            inner: Arc::new(callgate_journal::MemoryStore::new()),
            then: std::sync::Mutex::new(None),
            unread: std::sync::Mutex::new(None),
        });
        let run = Refusable::stored(Why::Denied, closes.clone()).await;
        let Serve {
            calls,
            scripts,
            suspensions,
        } = run.serve();
        let engine = calls.approver().expect("an approver").engine().clone();
        let writes = callgate_journal::JournalConfig::default().write_timeout(WRITE_TIMEOUT);
        let journal = Arc::new(callgate_journal::Journal::new(run.chain.clone(), writes));
        let calls = calls.with_approver(Arc::new(Approver::new(engine, journal)));
        let call = StoredCall {
            mode: "direct".to_owned(),
            name: "svc.refund".to_owned(),
            server: "svc".to_owned(),
            tool: "refund".to_owned(),
            arguments: json!({"order": "o-1"}),
        };
        let conversation = Some(REFUSABLE_CONVERSATION);
        let snapshot = Snapshot::of_call(&run.run_id, LOCAL_USER, conversation, call, 1_000);
        let stored = RowHold::new();
        let suspend = Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        };
        assert_eq!(suspend.claim(&run.request).await, Ok(true));
        assert_eq!(suspend.store_again(&run.request, 1).await, Ok(true));
        assert_eq!(suspend.claim(&run.request).await, Ok(true));

        let began = Instant::now();
        let ((answer, took), ()) = tokio::join!(
            async {
                let (run_id, request) = (&run.run_id, &run.request);
                let refused = if by_scripts {
                    let claim = scripts.claim(&calls, run_id, request).await;
                    claim.map(Result::err)
                } else {
                    let claim = calls.claim_call(&suspensions, run_id, request, false).await;
                    claim.map(Result::err)
                };
                (refused, began.elapsed())
            },
            async {
                tokio::time::sleep(bound - Duration::from_secs(2)).await;
                let other = run.serve().suspensions;
                let (run_id, request) = (run.run_id.clone(), run.request.clone());
                let takes: ThenOnce = Box::new(move || {
                    Box::pin(async move {
                        let taken = other.take_seen(&run_id, &request).await;
                        taken.expect("claim").expect("the other claim");
                    })
                });
                *closes.unread.lock().expect("unread") = Some(takes);
                run.passes(Duration::from_secs(3_600));
            }
        );
        assert!(
            closes.unread.lock().expect("unread").is_none(),
            "by scripts: {by_scripts}: the retry read its request"
        );
        let Some(Some(answer)) = answer else {
            panic!("by scripts: {by_scripts}: the retry goes on with a run claimed elsewhere");
        };
        assert_eq!(code_in(&answer), "run_resuming", "{answer:?}");
        assert!(
            took + Duration::from_secs(1) >= bound && took < bound + Duration::from_secs(3),
            "by scripts: {by_scripts}: it waited {took:?}, not {bound:?}"
        );
    }

    /// What happens between two claimers' `settle_others`, right after the
    /// first one closed a request.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Between {
        /// The first claimer's records are not stored: its flush fails.
        FlushFails,
        /// Another claimer takes the run past the first one's lease.
        ClaimLost,
    }

    /// An approvals store that does `then` once, right after it closed a
    /// request, and `unread` once, in a read of a request that then fails.
    struct Closes {
        inner: std::sync::Arc<dyn callgate_journal::ApprovalStore>,
        then: std::sync::Mutex<Option<ThenOnce>>,
        unread: std::sync::Mutex<Option<ThenOnce>>,
    }

    /// What [`Closes`] does once.
    type ThenOnce =
        Box<dyn FnOnce() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send>;

    #[async_trait::async_trait]
    impl callgate_journal::ApprovalStore for Closes {
        async fn insert_approval(
            &self,
            row: &callgate_journal::ApprovalRow,
        ) -> Result<(), callgate_journal::StoreError> {
            self.inner.insert_approval(row).await
        }

        async fn approval(
            &self,
            id: &str,
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            let unread = self.unread.lock().expect("unread").take();
            if let Some(unread) = unread {
                unread().await;
                return Err(callgate_journal::StoreError::new("reads fail here"));
            }
            self.inner.approval(id).await
        }

        async fn decide_approval(
            &self,
            row: &callgate_journal::ApprovalRow,
            now: u64,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.decide_approval(row, now).await
        }

        async fn spend_approval(
            &self,
            id: &str,
            item: u32,
            spender: Option<&str>,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.spend_approval(id, item, spender).await
        }

        async fn unspend_approval(
            &self,
            id: &str,
            item: u32,
            spender: &str,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.unspend_approval(id, item, spender).await
        }

        async fn approval_spent(
            &self,
            id: &str,
            item: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.approval_spent(id, item).await
        }

        async fn claim_approval(
            &self,
            id: &str,
            claim: u32,
        ) -> Result<bool, callgate_journal::StoreError> {
            self.inner.claim_approval(id, claim).await
        }

        async fn seal_grant_expiry(
            &self,
            id: &str,
            item: u32,
            sealed: &callgate_journal::GrantExpiry,
        ) -> Result<Option<callgate_journal::GrantExpiry>, callgate_journal::StoreError> {
            self.inner.seal_grant_expiry(id, item, sealed).await
        }

        async fn expire_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            self.inner.expire_approval(id, now).await
        }

        async fn close_approval(
            &self,
            id: &str,
            now: u64,
        ) -> Result<Option<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            let closed = self.inner.close_approval(id, now).await?;
            let then = self.then.lock().expect("then").take();
            if let Some(then) = then {
                then().await;
            }
            Ok(closed)
        }

        async fn pending_approvals(
            &self,
            now: u64,
        ) -> Result<Vec<callgate_journal::ApprovalRow>, callgate_journal::StoreError> {
            self.inner.pending_approvals(now).await
        }

        async fn note_delivery_failure(
            &self,
            id: &str,
            channel: &str,
            cap: u32,
        ) -> Result<Option<u32>, callgate_journal::StoreError> {
            self.inner.note_delivery_failure(id, channel, cap).await
        }

        async fn delivery_failures(
            &self,
            id: &str,
        ) -> Result<BTreeMap<String, u32>, callgate_journal::StoreError> {
            self.inner.delivery_failures(id).await
        }
    }

    /// B of the architect's delta read of #466 at `30ecad76`: the two ways
    /// item 1 of the read before it named besides a killed claimer. A
    /// claimer closes request B of a run whose request A has no approval
    /// row; then its flush fails, or another claim takes the run past its
    /// lease. No end is stored. The next claimer ends the run
    /// `request_missing`, once: B has no `approval` record and counts no
    /// denial by either. In both approval stores.
    #[tokio::test]
    async fn app_006_a_closed_request_stays_closed_past_a_failed_flush_and_a_lost_claim() {
        use std::sync::Arc;

        const DAY_MS: u64 = 24 * 3_600_000;
        for between in [Between::FlushFails, Between::ClaimLost] {
            for (name, inner, _dir) in approval_stores().await {
                let what = format!("{between:?}, {name}");
                let closes = Arc::new(Closes {
                    inner,
                    then: std::sync::Mutex::new(None),
                    unread: std::sync::Mutex::new(None),
                });
                let run = Refusable::stored(Why::Missing, closes.clone()).await;
                let then: ThenOnce = match between {
                    Between::FlushFails => {
                        let chain = run.chain.clone();
                        Box::new(move || {
                            Box::pin(async move {
                                chain
                                    .appends_fail
                                    .store(true, std::sync::atomic::Ordering::SeqCst)
                            })
                        })
                    }
                    Between::ClaimLost => {
                        let (clock, other) = (run.clock.clone(), run.serve().suspensions);
                        let run_id = run.run_id.clone();
                        Box::new(move || {
                            Box::pin(async move {
                                clock
                                    .0
                                    .fetch_add(DAY_MS, std::sync::atomic::Ordering::SeqCst);
                                let row =
                                    other.peek(&run_id).await.expect("peek").expect("the row");
                                other
                                    .take_seen(&run_id, &row.approval_id)
                                    .await
                                    .expect("claim")
                                    .expect("the other claim");
                            })
                        })
                    }
                };
                *closes.then.lock().expect("then") = Some(then);
                let first = run.serve();
                claims_it(&first, &run.run_id, true).await;
                let _ = first.calls.journal().flush().await;
                assert!(
                    closes.then.lock().expect("then").is_none(),
                    "{what}: the first claimer closed no request"
                );
                let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
                assert!(ends.is_empty(), "{what}: the first claimer's end: {ends:?}");
                run.chain
                    .appends_fail
                    .store(false, std::sync::atomic::Ordering::SeqCst);
                if between == Between::ClaimLost {
                    // Past the other claim's lease too.
                    run.clock
                        .0
                        .fetch_add(DAY_MS, std::sync::atomic::Ordering::SeqCst);
                }

                let next = run.serve();
                let answer = claims_it(&next, &run.run_id, true)
                    .await
                    .expect("an answer");
                next.calls.journal().flush().await.expect("flushed");
                assert_eq!(
                    answer
                        .structured_content
                        .as_ref()
                        .and_then(|content| content["details"]["cause"].as_str()),
                    Some(REQUEST_MISSING),
                    "{what}: {answer:?}"
                );
                let ends = run.of(callgate_journal::EntryKind::RunFinished).await;
                assert_eq!(ends.len(), 1, "{what}: {ends:?}");
                let records = run.of(callgate_journal::EntryKind::Approval).await;
                assert!(records.is_empty(), "{what}: a record of B: {records:?}");
                assert_eq!(run.denials(&next).await, 0, "{what}: a denial of B");
            }
        }
    }

    /// The `callgate-worker` the nextest setup script `worker` built.
    fn worker_path() -> PathBuf {
        if let Some(path) = std::env::var_os("CALLGATE_WORKER") {
            return PathBuf::from(path);
        }
        let exe = std::env::current_exe().expect("the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(format!("callgate-worker{}", std::env::consts::EXE_SUFFIX)))
            .find(|path| path.is_file())
            .expect("callgate-worker is built (cargo nextest run builds it)")
    }

    /// Pre-warming (decision 4 on #102): the pool starts in the background,
    /// so the first script starts no worker and does not wait for one.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exe_003_the_first_script_finds_the_pool_warm() {
        let scripts = Arc::new(Scripts::new(
            worker_path(),
            2,
            ScriptLimits::default(),
            Outputs::default(),
        ));
        scripts.warm();
        let deadline = Instant::now() + Duration::from_secs(20);
        let warm = loop {
            let ready = match &*scripts.state.lock().await {
                PoolState::Ready(pool) => Some(pool.clone()),
                _ => None,
            };
            if let Some(pool) = ready {
                break pool;
            }
            assert!(Instant::now() < deadline, "the pool did not start");
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        assert_eq!(warm.metrics().started, 2);

        let (calls, _journal) = calls();
        let begun = Instant::now();
        let answer = scripts
            .run(&calls, "print(1)", &CallContext::new(), &Unshaped)
            .await;
        let took = begun.elapsed();
        assert_ne!(answer.is_error, Some(true), "{answer:?}");
        assert_eq!(
            warm.metrics().started,
            2,
            "the first script started a worker"
        );
        assert!(
            took < Duration::from_secs(2),
            "the first script took {took:?}"
        );
    }

    /// The events at `warn` or above logged while it is the default
    /// subscriber: level and message (#633).
    #[derive(Clone, Default)]
    struct Warned(Arc<std::sync::Mutex<Vec<String>>>);

    impl Warned {
        fn seen(&self) -> Vec<String> {
            self.0.lock().expect("warned").clone()
        }

        fn clear(&self) {
            self.0.lock().expect("warned").clear();
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Warned {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Message(String);
            impl tracing::field::Visit for Message {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "message" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let level = *event.metadata().level();
            if level <= tracing::Level::WARN {
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0
                    .lock()
                    .expect("warned")
                    .push(format!("{level}: {}", message.0));
            }
        }
    }

    /// [`Warned`], set as this thread's default subscriber for as long as
    /// the guard lives. A `#[tokio::test]` runtime runs every task on the
    /// test's thread, so the spawned ones are seen too.
    fn warned() -> (Warned, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt as _;
        let warned = Warned::default();
        let guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(warned.clone()));
        (warned, guard)
    }

    /// #633 (ruling 8133805769, on the reviewer's finding on `6d04f360`,
    /// 8133790758): the pool's first start, refused because `serve` is
    /// ending (`release_scratch` has closed the scratch registry), fails
    /// and logs nothing at `warn` or above: it is no failure of the
    /// sandbox. Like the scratch tests, this needs a process of its own,
    /// as nextest runs it: `release_scratch` is the process's.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_003_the_pools_first_start_refused_as_serve_ends_logs_no_warning() {
        let (warned, _logged) = warned();
        let scripts = Scripts::new(
            worker_path(),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        );
        callgate_exec::release_scratch();
        assert!(
            scripts.pool().await.is_err(),
            "the pool started after the release"
        );
        assert_eq!(
            warned.seen(),
            Vec::<String>::new(),
            "a pool start refused as serve ends was logged as a failure"
        );
    }

    /// #633 (ruling 8133805769): a run whose worker is started in
    /// `checkout` after the release gets no worker. Its start is refused as
    /// `serve` ends, and nothing is logged at `warn` or above. The pool of
    /// one is up before the release. A first run passes its wall limit, so
    /// its worker is killed, and the replacement is refused too. The second
    /// run then finds no idle worker and starts one: refused, and the
    /// script does not run.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_003_a_runs_worker_refused_as_serve_ends_logs_no_warning() {
        let (warned, _logged) = warned();
        let limits = ScriptLimits {
            wall_ms: 300,
            ..ScriptLimits::default()
        };
        let scripts = Scripts::new(worker_path(), 1, limits, Outputs::default());
        assert!(scripts.pool().await.is_ok(), "the pool did not start");
        callgate_exec::release_scratch();
        let (calls, _journal) = calls();
        let first = scripts
            .run(
                &calls,
                "while True:\n    pass\n",
                &CallContext::new(),
                &Unshaped,
            )
            .await;
        assert_eq!(first.is_error, Some(true), "{first:?}");
        warned.clear();
        let second = scripts
            .run(&calls, "1 + 1", &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(
            second.is_error,
            Some(true),
            "a run started a worker after the release: {second:?}"
        );
        assert_eq!(
            warned.seen(),
            Vec::<String>::new(),
            "a run whose worker was refused as serve ends was logged as a failure"
        );
    }

    /// #633 (finding 1 of the architect's read 8139929985): the pool's first
    /// start, refused because `serve` is ending, answers the call with the
    /// stop's words (`executor_unavailable`, "callgate is stopping"), not
    /// with the words for a sandbox that could not start on this machine.
    /// And the pool is not left as a failed start with a backoff: nothing
    /// failed. The set-up of the row above it.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_003_the_pools_first_start_refused_as_serve_ends_answers_the_stop() {
        let scripts = Scripts::new(
            worker_path(),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        );
        callgate_exec::release_scratch();
        let (calls, _journal) = calls();
        let answer = scripts
            .run(&calls, "1 + 1", &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(answer.is_error, Some(true), "{answer:?}");
        let content = answer.structured_content.as_ref().expect("its details");
        assert_eq!(content["code"], "executor_unavailable", "{answer:?}");
        let shown = serde_json::to_string(&answer).expect("the answer as JSON");
        assert!(
            shown.contains("callgate is stopping, so the script did not start."),
            "not the stop's words: {shown}"
        );
        assert!(
            !shown.contains("could not start on this machine"),
            "told the sandbox failed on this machine: {shown}"
        );
        assert!(
            !matches!(&*scripts.state.lock().await, PoolState::Failed { .. }),
            "a start refused as serve ends was kept as a failed start"
        );
    }

    /// #633 (finding 1 of 8139929985): a run whose worker is refused as
    /// `serve` ends is ended as a run that the stop halts before its first
    /// call: `executor_unavailable`, the stop's words, and its end in the
    /// journal with that code. No `internal_error`, which would say that a
    /// worker stopped unexpectedly and was replaced. The set-up of the row
    /// above it, over a journal that can be read back.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_003_a_runs_worker_refused_as_serve_ends_is_ended_as_the_stop_ends_it() {
        let limits = ScriptLimits {
            wall_ms: 300,
            ..ScriptLimits::default()
        };
        let scripts = Scripts::new(worker_path(), 1, limits, Outputs::default());
        assert!(scripts.pool().await.is_ok(), "the pool did not start");
        let dir = tempfile::tempdir().expect("dir");
        let store = Arc::new(
            callgate_journal::SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("a SQLite store"),
        );
        let (calls, journal) = calls_over(store.clone());
        callgate_exec::release_scratch();
        let first = scripts
            .run(
                &calls,
                "while True:\n    pass\n",
                &CallContext::new(),
                &Unshaped,
            )
            .await;
        assert_eq!(first.is_error, Some(true), "{first:?}");
        let second = scripts
            .run(&calls, "1 + 1", &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(second.is_error, Some(true), "{second:?}");
        assert_eq!(code_of(&second), "executor_unavailable", "{second:?}");
        // A new run: it did not start, and running it again is the next
        // step (the architect's 8140073614).
        assert_eq!(
            text_of(&second),
            "executor_unavailable: callgate is stopping, so the script did not start. Nothing \
             ran and nothing was sent. Try again once callgate is running again.",
            "not the stop's words for a new run"
        );
        journal.flush().await.expect("flush");
        let reader = callgate_journal::JournalReader::open(dir.path().join("journal.db"))
            .await
            .expect("the journal, read-only");
        let runs = reader
            .runs(&callgate_journal::RunQuery {
                now_ms: u64::MAX,
                since_ms: None,
                status: None,
                run_id: None,
                limit: 10,
            })
            .await
            .expect("the runs");
        assert_eq!(runs.len(), 2, "{runs:?}");
        let mut codes = Vec::new();
        for run in &runs {
            let entries = journal.entries(&run.run_id).await.expect("entries");
            for entry in &entries {
                if entry.kind == callgate_journal::EntryKind::RunFinished {
                    codes.push(entry.data["code"].as_str().unwrap_or_default().to_owned());
                }
            }
        }
        assert!(
            !codes.iter().any(|code| code == "internal_error"),
            "a run the stop ended was journaled as an internal error: {codes:?}"
        );
        assert_eq!(
            codes
                .iter()
                .filter(|code| *code == "executor_unavailable")
                .count(),
            1,
            "the refused run's end does not carry the stop's code: {codes:?}"
        );
    }

    /// The second row's other case (the architect's 8140073614 on #633): a
    /// stored run, its request approved, resumed after the release on the
    /// same set-up. Its own worker start is refused, and the run is ended as
    /// the stop ends one. So it is not told that it was not resumed, which
    /// would say that a resume works later: it is told that it ended before
    /// it went on, and to run the script again. Its end in the journal has
    /// `executor_unavailable`, and nothing has `internal_error`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_003_a_runs_worker_refused_as_serve_ends_is_ended_as_the_stop_ends_it_when_stored()
    {
        let limits = ScriptLimits {
            wall_ms: 300,
            ..ScriptLimits::default()
        };
        let stored = stored_run(worker_path(), limits, false).await;
        assert!(
            stored.scripts.pool().await.is_ok(),
            "the pool did not start"
        );
        callgate_exec::release_scratch();
        let first = stored
            .scripts
            .run(
                &stored.calls,
                "while True:\n    pass\n",
                &CallContext::new(),
                &Unshaped,
            )
            .await;
        assert_eq!(first.is_error, Some(true), "{first:?}");
        let answer = stored
            .scripts
            .resume(
                &stored.calls,
                &stored.run_id,
                &CallContext::new(),
                &Unshaped,
            )
            .await;
        assert_eq!(code_of(&answer), "executor_unavailable", "{answer:?}");
        assert_eq!(
            text_of(&answer),
            "executor_unavailable: callgate is stopping, so the run ended before it went on. \
             Nothing more ran and nothing more was sent. Run the script again once callgate is \
             running again.",
            "not the stop's words for a stored run it ended"
        );
        let journal = stored.calls.journal();
        journal.flush().await.expect("flush");
        let entries = journal.entries(&stored.run_id).await.expect("entries");
        let ends = entries
            .iter()
            .filter(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
            .map(|entry| entry.data["code"].clone())
            .collect::<Vec<_>>();
        assert_eq!(
            ends,
            vec![serde_json::json!("executor_unavailable")],
            "not one end with the stop's code: {entries:#?}"
        );
    }

    /// The text an answer shows, its text blocks joined.
    fn text_of(answer: &CallToolResult) -> String {
        answer
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|text| text.text.clone()))
            .collect()
    }

    /// #633 (ruling 8133805769): a script whose type check gets no checker,
    /// because `serve` is ending, is not counted toward the session's
    /// scripts that the check was unavailable for. So it is never that
    /// count's third, which warns that the type check is unavailable for
    /// this session's scripts again and again. The checker here fails every
    /// start it is given, so before the release each of these would be
    /// counted. After the release no start is given, and nothing is logged
    /// at `warn` or above: neither the session's warning nor the backoff's.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_sessions_unchecked_count_skips_starts_refused_as_serve_ends() {
        use std::os::unix::fs::PermissionsExt as _;
        let (warned, _logged) = warned();
        let dir = tempfile::tempdir().expect("dir");
        let program = dir.path().join("broken-checker");
        std::fs::write(&program, "#!/bin/sh\nexit 1\n").expect("the checker");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("executable");
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            crate::typecheck::CHECK_WALL,
            Duration::from_secs(60),
        ));
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .type_checking(checks);
        let request = TypeCheck {
            request: callgate_proto::typecheck::CheckRequest {
                script: "x = 1\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: callgate_proto::typecheck::Functions::new(),
        };
        let (calls, _journal) = calls();
        let from = CallContext::new();
        callgate_exec::release_scratch();
        // Each script's answer is left to the row below this one (a script
        // whose check is refused as `serve` ends does not run); this row is
        // about the count.
        for n in 1..=3 {
            let _ = scripts
                .type_check(&calls, &format!("run-{n}"), Some(&request), &from)
                .await;
        }
        assert_eq!(
            warned.seen(),
            Vec::<String>::new(),
            "a type check refused as serve ends was counted as unavailable"
        );
    }

    /// #633 (the architect's condition 8133929228 on the note 8133899485):
    /// a script whose type check gets no checker, because `serve` is
    /// ending, does not run. Failing open is for a checker that failed, not
    /// for a process that is stopping: the run ends before any worker is
    /// taken, as a run that could not get a worker ends
    /// (`executor_unavailable`). The pool holds one idle worker, started
    /// before the release. After the release the script's code must not run
    /// there, and the journal must hold no run that ran without a
    /// `type_check` record.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_script_whose_check_is_refused_as_serve_ends_does_not_run() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("dir");
        let program = dir.path().join("broken-checker");
        std::fs::write(&program, "#!/bin/sh\nexit 1\n").expect("the checker");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("executable");
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            crate::typecheck::CHECK_WALL,
            Duration::from_secs(60),
        ));
        let scripts = Scripts::new(
            worker_path(),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        )
        .type_checking(checks);
        let pool = scripts.pool().await.expect("the pool started");
        let store = Arc::new(
            callgate_journal::SqliteStore::open(dir.path().join("journal.db"))
                .await
                .expect("a SQLite store"),
        );
        let (calls, journal) = calls_over(store.clone());
        callgate_exec::release_scratch();
        let answer = scripts
            .run(&calls, "print('ran')", &CallContext::new(), &Unshaped)
            .await;
        assert_eq!(answer.is_error, Some(true), "the script ran: {answer:?}");
        let shown = serde_json::to_string(&answer).expect("the answer as JSON");
        assert!(!shown.contains("ran\\n"), "the script's code ran: {shown}");
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy),
            (1, 0),
            "the idle worker was taken: {metrics:?}"
        );
        journal.flush().await.expect("flush");
        let reader = callgate_journal::JournalReader::open(dir.path().join("journal.db"))
            .await
            .expect("the journal, read-only");
        let runs = reader
            .runs(&callgate_journal::RunQuery {
                now_ms: u64::MAX,
                since_ms: None,
                status: None,
                run_id: None,
                limit: 10,
            })
            .await
            .expect("the runs");
        assert_eq!(runs.len(), 1, "{runs:?}");
        let entries = journal.entries(&runs[0].run_id).await.expect("entries");
        let ran = entries.iter().any(|entry| {
            entry.kind == callgate_journal::EntryKind::RunState
                && entry.data["state"] == RunStateKind::Running.as_str()
        });
        // Never running, so no run here ran without a `type_check` record.
        assert!(!ran, "the run was recorded as running: {entries:#?}");
        let ended = entries
            .iter()
            .find(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
            .expect("the run's end");
        assert_eq!(
            ended.data["code"], "executor_unavailable",
            "not the end of a run that could not get a worker: {ended:#?}"
        );
    }

    /// A pool that cannot start is tried again only after its backoff: calls
    /// meanwhile answer `executor_unavailable` at once.
    #[tokio::test]
    async fn exe_003_a_failed_pool_start_is_not_retried_on_every_call() {
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        );
        // Each guard is dropped before the next call takes the lock.
        let failed = async |scripts: &Scripts| match &*scripts.state.lock().await {
            PoolState::Failed { at, retry } => (*at, *retry),
            _ => panic!("not failed"),
        };
        assert!(scripts.pool().await.is_err());
        let (first, retry) = failed(&scripts).await;
        assert_eq!(retry, FIRST_RETRY);
        assert!(scripts.pool().await.is_err());
        let (again, _) = failed(&scripts).await;
        assert_eq!(again, first, "the second call started the pool again");
    }

    /// #135: a worker that sends a `call` outside a run spoils no run. The
    /// host looks for one after a run's end and before the next `start`, and
    /// neither look waits, so each stray here is in the channel by then,
    /// however slow the machine (#784):
    ///
    /// - `after_end`: the `call` comes in one write with its run's `done`. It
    ///   is caught in the run that just ended, every time.
    /// - `before_start`: the `call` comes in one write with the worker's
    ///   `ready`, which the pool reads before any run. It is caught in the
    ///   run whose checkout finds it, which takes another worker.
    ///
    /// Either way the worker is killed and journaled, and every run keeps
    /// the answer its own `done` gave.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exe_002_a_message_after_done_is_a_violation_and_spoils_no_run() {
        use callgate_testkit::fake_worker::{install_scripted, install_scripted_start};

        let done = json!({"type": "done", "output": "finished\n", "value": null,
                          "stats": {"duration_ms": 0, "calls": 0, "peak_memory_bytes": 0}});
        let stray = json!({"type": "call", "seq": 1, "tool": "svc.ping", "arguments": {},
                           "position": {"line": 1, "column": 1}});
        let ready = json!({"type": "ready", "protocol": callgate_proto::PROTOCOL_VERSION,
                           "engines": ["python"]});
        let end = json!({"end": true});
        for (when, reasons) in [
            ("after_end", ["after_end"; 4].as_slice()),
            ("before_start", &["before_start"]),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let worker = if when == "after_end" {
                let together = json!({"together": [&done, &stray]});
                install_scripted(dir.path(), &[together, end.clone()])
            } else {
                install_scripted_start(dir.path(), &[json!({"together": [&ready, &stray]})], &[])
            };
            let scripts = Scripts::new(
                worker.clone(),
                1,
                ScriptLimits::default(),
                Outputs::default(),
            );
            if when == "before_start" {
                // The pool's one worker is ready, its stray read with that.
                // Those that follow it send nothing outside a run.
                assert!(scripts.pool().await.is_ok(), "the pool starts");
                let clean =
                    install_scripted(&dir.path().join("clean"), &[done.clone(), end.clone()]);
                std::fs::rename(clean, &worker).expect("the next workers' binary");
            }
            let (calls, journal) = calls();
            let mut ids = Vec::new();
            for n in 0..4 {
                let answer = scripts
                    .run(&calls, &format!("run {n}"), &CallContext::new(), &Unshaped)
                    .await;
                let shown = serde_json::to_value(&answer).expect("json");
                assert_eq!(
                    shown["structuredContent"]["output"], "finished\n",
                    "{when}: run {n} was spoiled: {shown}"
                );
                assert_eq!(shown["structuredContent"]["calls"], json!([]), "{shown}");
                ids.push(
                    shown["structuredContent"]["run_id"]
                        .as_str()
                        .expect("id")
                        .to_owned(),
                );
            }
            journal.flush().await.expect("flush");
            let mut caught = Vec::new();
            for id in &ids {
                for entry in journal.entries(id).await.expect("entries") {
                    if entry.data["code"] == "protocol_violation" {
                        assert_eq!(entry.data["violation"], "malformed", "{}", entry.data);
                        caught.push(entry.data["reason"].as_str().unwrap_or("").to_owned());
                    }
                }
            }
            assert_eq!(
                caught, reasons,
                "{when}: each stray, by the check it is for"
            );
        }
    }

    /// A worker that breaks the protocol is killed, and the attempt is
    /// journaled as a rejected call (`protocol_violation`, with the kind and
    /// the name escaped and cut); the answer points at the journal entry.
    /// The worker is the testkit's native fake worker, so this runs under
    /// Seatbelt too.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn exe_002_a_protocol_violation_is_journaled() {
        let cases = [
            ("unknown_name", "unknown-name"),
            ("bad_seq", "bad-seq"),
            ("oversized", "oversized"),
            ("malformed", "malformed"),
        ];
        for (kind, mode) in cases {
            let dir = tempfile::tempdir().expect("dir");
            let worker = callgate_testkit::fake_worker::install(mode, dir.path());
            let scripts = Scripts::new(worker, 1, ScriptLimits::default(), Outputs::default());
            let (calls, journal) = calls();
            let answer = scripts
                .run(&calls, "print(1)", &CallContext::new(), &Unshaped)
                .await;
            let shown = serde_json::to_value(&answer).expect("json");
            assert_eq!(
                shown["structuredContent"]["code"], "internal_error",
                "{kind}: {shown}"
            );
            let run_id = shown["structuredContent"]["details"]["run_id"]
                .as_str()
                .expect("run id")
                .to_owned();
            assert!(
                shown["structuredContent"]["next"]
                    .as_str()
                    .is_some_and(|next| next.contains(&format!("journal entry of run `{run_id}`"))),
                "{kind}: {shown}"
            );
            journal.flush().await.expect("flush");
            let entries = journal.entries(&run_id).await.expect("entries");
            let rejected: Vec<&Value> = entries
                .iter()
                .map(|entry| &entry.data)
                .filter(|data| data["code"] == "protocol_violation")
                .collect();
            assert_eq!(rejected.len(), 1, "{kind}: {entries:#?}");
            assert_eq!(rejected[0]["violation"], kind, "{kind}");
            assert_eq!(rejected[0]["caller"], "code", "{kind}");
            if kind == "unknown_name" {
                let tool = rejected[0]["tool"].as_str().expect("tool");
                assert!(tool.starts_with("evil\\u{1b}[31m"), "{tool}");
                assert_eq!(tool.chars().count(), 128, "{tool}");
                assert!(!tool.chars().any(char::is_control), "{tool}");
            }
        }
    }

    fn summary() -> Vec<Summary> {
        vec![
            Summary {
                seq: 1,
                tool: "repo.list_issues".into(),
                status: "ok",
                error_code: None,
                size: Some(42),
                unknown: false,
            },
            Summary {
                seq: 2,
                tool: "repo.delete".into(),
                status: "denied",
                error_code: Some("denied"),
                size: None,
                unknown: false,
            },
            Summary {
                seq: 3,
                tool: "repo.slow".into(),
                status: "failed",
                error_code: Some("timeout"),
                size: None,
                unknown: true,
            },
        ]
    }

    fn texts(result: &CallToolResult) -> Vec<String> {
        result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect()
    }

    fn none() -> crate::redaction::LoadedSecrets {
        crate::redaction::LoadedSecrets::default()
    }

    /// A `keep` for outputs that are never cut.
    fn never(_: String) -> Option<String> {
        panic!("a short output was kept")
    }

    #[tokio::test]
    async fn exe_004_a_long_output_is_cut_and_kept_redacted() {
        use callgate_secrets::{EnvStore, SecretName, SecretStore as _};

        let loaded = std::sync::Arc::new(crate::redaction::LoadedSecrets::default());
        let store = crate::redaction::Recording::new(
            std::sync::Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_SVC_TOKEN".to_owned(),
                "tok-CANARY-7".to_owned(),
            )])),
            loaded.clone(),
        );
        store
            .get(&SecretName::parse("svc-token").expect("name"), None)
            .await
            .expect("the secret");
        let printed = format!("x{}\ntok-CANARY-7\n", "é".repeat(40_000));
        let kept = Mutex::new(None);
        let answer = done(
            "run_1",
            printed,
            &Value::Null,
            &[],
            &loaded,
            64 * 1024,
            |whole| {
                *kept.lock().expect("kept") = Some(whole);
                Some("out_TEST".to_owned())
            },
        );
        let whole = kept
            .into_inner()
            .expect("kept")
            .expect("the output was kept");
        assert!(whole.ends_with("[REDACTED:svc-token]\n"), "kept unredacted");
        let structured = answer.structured_content.clone().expect("structured");
        // Byte 65,536 falls inside a character: the cut moves down to 65,535.
        assert_eq!(
            structured["truncated"],
            json!({"handle": "out_TEST", "total_bytes": whole.len(), "returned_bytes": 65_535})
        );
        let output = structured["output"].as_str().expect("output");
        assert_eq!(output, &whole[..65_535]);
        let text = texts(&answer).join("\n");
        let notice = format!(
            "\n[output truncated: 64 KB of {:.1} KB shown. Read more in a script with \
             callgate.read_output(\"out_TEST\", offset=65535)]\n",
            whole.len() as f64 / 1024.0
        );
        assert!(text.contains(&notice), "{text}");

        // Not kept: said so, with no handle.
        let answer = done(
            "run_2",
            "y".repeat(70_000),
            &Value::Null,
            &[],
            &none(),
            64 * 1024,
            |_| None,
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["truncated"]["handle"], Value::Null);
        assert!(
            texts(&answer)[0].contains(
                "[output truncated: 64 KB of 68.4 KB shown. The rest could not be kept.]"
            ),
            "{:?}",
            texts(&answer)
        );

        // A failed script's partial output is cut the same way.
        let answer = failed(
            "run_3",
            &failure(FailureKind::Runtime, "ValueError: no", Some(3)),
            &ScriptLimits::default(),
            show("z".repeat(70_000), 64 * 1024, |_| {
                Some("out_PART".to_owned())
            }),
            &[],
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["details"]["truncated"]["handle"], "out_PART");
        assert_eq!(structured["details"]["truncated"]["returned_bytes"], 65_536);
        assert!(texts(&answer)[1].contains("callgate.read_output(\"out_PART\", offset=65536)"));
    }

    #[test]
    fn exe_004_answers_match_the_declared_output_schema() {
        let tool = crate::prompts::Prompt::Default
            .meta_tools()
            .into_iter()
            .find(|tool| tool.name == "execute_code")
            .expect("execute_code");
        let schema = Value::Object(tool.output_schema.as_deref().cloned().expect("schema"));
        let validator = jsonschema::validator_for(&schema).expect("a valid schema");
        let long = || "y".repeat(70_000);
        for answer in [
            done(
                "run_1",
                "short\n".into(),
                &json!(1),
                &summary(),
                &none(),
                64 * 1024,
                never,
            ),
            done(
                "run_2",
                long(),
                &Value::Null,
                &[],
                &none(),
                64 * 1024,
                |_| Some("out_TEST".to_owned()),
            ),
            done(
                "run_3",
                long(),
                &Value::Null,
                &[],
                &none(),
                64 * 1024,
                |_| None,
            ),
        ] {
            let structured = answer.structured_content.expect("structured");
            let errors: Vec<String> = validator
                .iter_errors(&structured)
                .map(|e| e.to_string())
                .collect();
            assert!(errors.is_empty(), "{structured}: {errors:?}");
        }
    }

    #[test]
    fn exe_004_sizes_read_in_kb_and_mb() {
        assert_eq!(size(64 * 1024), "64 KB");
        assert_eq!(size(200_002), "195.3 KB");
        assert_eq!(size(5_000_000), "4.8 MB");
    }

    #[test]
    fn exe_002_a_finished_script_returns_its_output_value_and_calls() {
        let answer = done(
            "run_1",
            "hello\n".into(),
            &json!("done"),
            &summary(),
            &none(),
            64 * 1024,
            never,
        );
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["output"], "hello\ndone\n");
        assert_eq!(structured["run_id"], "run_1");
        assert_eq!(structured["truncated"], false);
        assert_eq!(
            structured["calls"],
            json!([
                {"seq": 1, "tool": "repo.list_issues", "status": "ok"},
                {"seq": 2, "tool": "repo.delete", "status": "denied", "error_code": "denied"},
                {"seq": 3, "tool": "repo.slow", "status": "failed", "error_code": "timeout"}
            ])
        );
        assert_eq!(
            texts(&answer),
            [
                "hello\ndone\n\nrun run_1: 3 tool calls\n#1 repo.list_issues ok\n\
              #2 repo.delete denied\n#3 repo.slow failed (timeout)"
            ]
        );

        // Not a string: JSON on its own line; None: nothing; no output.
        let answer = done(
            "run_2",
            "n".into(),
            &json!({"a": [1]}),
            &[],
            &none(),
            64 * 1024,
            never,
        );
        assert_eq!(
            answer.structured_content.expect("s")["output"],
            "n\n{\"a\":[1]}\n"
        );
        let answer = done(
            "run_3",
            String::new(),
            &Value::Null,
            &[],
            &none(),
            64 * 1024,
            never,
        );
        assert_eq!(answer.structured_content.clone().expect("s")["output"], "");
        assert!(texts(&answer)[0].starts_with("The script printed nothing."));
    }

    /// A failure as the executor reports it.
    fn failure(kind: FailureKind, message: &str, line: Option<u32>) -> Failure<'_> {
        Failure {
            kind,
            message,
            line,
            limit: None,
        }
    }

    #[test]
    fn exe_002_a_failed_script_is_a_dx_002_error_with_its_partial_output() {
        let limits = ScriptLimits::default();
        let runtime = failure(
            FailureKind::Runtime,
            "ZeroDivisionError: division by zero",
            Some(2),
        );
        let partial = show("partial\n".into(), limits.output_bytes(), never);
        let answer = failed("run_1", &runtime, &limits, partial, &summary()[..1]);
        assert_eq!(answer.is_error, Some(true));
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["code"], "script_error");
        assert_eq!(structured["details"]["line"], 2);
        assert_eq!(structured["details"]["run_id"], "run_1");
        let blocks = texts(&answer);
        // The partial-failure report is a block of its own (JRN-003, G2 of
        // the architect's review of #292).
        assert_eq!(blocks.len(), 3);
        assert!(blocks[0].starts_with(
            "script_error: The script failed at line 2: ZeroDivisionError: division by zero."
        ));
        assert!(blocks[1].starts_with("What it printed before it failed:\npartial\n"));
        assert!(blocks[2].starts_with("run run_1: 1 tool call\n"));

        // A message that ends a sentence gets no second stop.
        let message = "PermissionError: `open` is not available. Call tools instead.";
        let denied = failed(
            "run_1",
            &failure(FailureKind::Runtime, message, Some(1)),
            &limits,
            show(String::new(), limits.output_bytes(), never),
            &[],
        );
        let denied = texts(&denied).join("\n");
        assert!(denied.contains("Call tools instead. It raised"), "{denied}");
        assert!(!denied.contains(".."), "{denied}");

        // The worker's own failure says nothing of the host.
        let internal = failed(
            "run_3",
            &failure(FailureKind::Internal, "worker stopped: /home/x", None),
            &limits,
            show(String::new(), limits.output_bytes(), never),
            &[],
        );
        let shown = serde_json::to_string(&internal).expect("json");
        assert!(shown.contains("internal_error"), "{shown}");
        assert!(!shown.contains("/home/"), "{shown}");
    }

    /// Condition 5 of the ruling on #495 (8072097425): a script the worker
    /// finds deeper than `MAX_DEPTH` is answered as the plan refuses one,
    /// in the plan's words with the measured depth and the bound between
    /// them: `details` hold only `run_id`, there is no second or third text
    /// block, and `run_finished` records no `failure`, as the plan's own
    /// refusal does. errors.md shows the answer, after the section's other
    /// examples.
    #[test]
    fn exe_003_a_script_the_worker_finds_too_deep_is_answered_as_the_plan_refuses_one() {
        let limits = ScriptLimits::default();
        let answer = failed(
            "run_1",
            &failure(FailureKind::TooDeep, "22001", None),
            &limits,
            show(String::new(), limits.output_bytes(), never),
            &summary()[..1],
        );
        assert_eq!(answer.is_error, Some(true));
        let expected = "script_error: The script was not run: it nests too deep: its syntax tree \
                        is 22001 levels deep, more than 22000. Every script's tool calls are read \
                        before it runs, and this one cannot be read. Split the work into smaller, \
                        simpler scripts.";
        assert_eq!(texts(&answer), vec![expected.to_owned()]);
        assert_eq!(
            crate::suspend::errors_md_example("script_error", 2),
            expected,
            "errors.md's example"
        );
        let mut ours = answer.structured_content.clone().expect("structured");
        assert_eq!(ours["details"], json!({"run_id": "run_1"}));
        // The plan's refusal differs in its first sentence only, which names
        // both of the plan's bounds where this one names the depth found.
        let plan = error_result(&crate::plan::script_error(
            "run_1",
            &callgate_catalog::plan::PlanError::TooDeep,
        ));
        let mut theirs = plan.structured_content.clone().expect("structured");
        assert!(
            texts(&plan)[0]
                .starts_with("script_error: The script was not run: it nests too deep: "),
            "{:?}",
            texts(&plan)
        );
        ours.as_object_mut().expect("an object").remove("message");
        theirs.as_object_mut().expect("an object").remove("message");
        assert_eq!(ours, theirs);
        assert_eq!(failure_kind(FailureKind::TooDeep), None);
    }

    /// Item 2 of the architect's read of #517 (8099517525), for #518: a
    /// script the worker refused past one of the plan's pre-scan bounds is
    /// answered with the plan's own refusal for that bound, word for word:
    /// nesting and the depth estimate as the plan's "nests too deep",
    /// operators and postfix chains as its "chains more than", each with
    /// only `run_id` in `details`, one text block, and no `failure` for its
    /// `run_finished`. errors.md's two pre-scan examples (3 and 4 of the
    /// section) are these answers, pinned as example 2 is.
    #[test]
    fn exe_003_a_worker_refusal_past_a_pre_scan_bound_is_the_plans_own() {
        use callgate_catalog::plan::PlanError;
        use callgate_proto::prescan::{Bounds, Exceeded, refusal_text};

        let limits = ScriptLimits::default();
        let nests = crate::suspend::errors_md_example("script_error", 3);
        let chains = crate::suspend::errors_md_example("script_error", 4);
        for (exceeded, example) in [
            (Exceeded::Nesting, &nests),
            (Exceeded::Depth, &nests),
            (Exceeded::Operators, &chains),
            (Exceeded::Postfix, &chains),
        ] {
            let message = refusal_text(exceeded, &Bounds::PLAN);
            let answer = failed(
                "run_1",
                &failure(FailureKind::PastBound, &message, None),
                &limits,
                show(String::new(), limits.output_bytes(), never),
                &summary()[..1],
            );
            assert_eq!(answer.is_error, Some(true), "{message}");
            assert_eq!(texts(&answer), vec![example.clone()], "{message}");
            let plan = error_result(&crate::plan::script_error(
                "run_1",
                &PlanError::past(exceeded),
            ));
            assert_eq!(texts(&plan), texts(&answer), "{message}");
            assert_eq!(
                answer.structured_content, plan.structured_content,
                "{message}"
            );
            assert_eq!(
                answer.structured_content.as_ref().map(|s| &s["details"]),
                Some(&json!({"run_id": "run_1"})),
                "{message}"
            );
        }
        assert_eq!(failure_kind(FailureKind::PastBound), None);
    }

    /// G1 of the architect's review of #292: a call's outcome is unknown
    /// unless it completed or is known not to have been sent.
    #[test]
    fn jrn_003_a_calls_outcome_is_unknown_unless_known_not_sent() {
        let error = |code: ErrorCode, cause: Option<&str>| {
            let error = ModelError::new(code, "m.", "r.", "n.");
            match cause {
                Some(cause) => error.details(json!({"cause": cause})),
                None => error,
            }
        };
        let known = [
            ("ok", None),
            ("tool_error", Some(error(ErrorCode::ToolError, None))),
            ("rejected", Some(error(ErrorCode::ServerUnavailable, None))),
            ("rejected", Some(error(ErrorCode::InvalidArguments, None))),
            ("denied", Some(error(ErrorCode::Denied, None))),
            (
                "denied",
                Some(error(ErrorCode::DecisionLogUnavailable, None)),
            ),
            ("failed", Some(error(ErrorCode::JournalError, None))),
            (
                "failed",
                Some(error(ErrorCode::CredentialsUnavailable, None)),
            ),
            (
                "failed",
                Some(error(ErrorCode::ServerUnavailable, Some("not_allowed"))),
            ),
            (
                "failed",
                Some(error(
                    ErrorCode::ServerUnavailable,
                    Some("listing_too_large"),
                )),
            ),
            (
                "failed",
                Some(error(ErrorCode::ServerUnavailable, Some("listing_changed"))),
            ),
            (
                "failed",
                Some(error(
                    ErrorCode::ServerUnavailable,
                    Some("not_sent_in_time"),
                )),
            ),
            (
                "failed",
                Some(error(ErrorCode::ServerUnavailable, Some("stopping"))),
            ),
            ("failed", Some(error(ErrorCode::ToolQuarantined, None))),
            ("failed", Some(error(ErrorCode::UnknownTool, None))),
        ];
        for (status, error) in &known {
            assert!(
                !outcome_unknown(status, error.as_ref()),
                "{status} {error:?}"
            );
        }
        let unknown = [
            ("failed", Some(error(ErrorCode::Timeout, None))),
            ("failed", Some(error(ErrorCode::ServerUnavailable, None))),
            (
                "failed",
                Some(error(ErrorCode::ServerUnavailable, Some("exited"))),
            ),
            ("failed", Some(error(ErrorCode::ProtocolError, None))),
            ("failed", Some(error(ErrorCode::UnsupportedResponse, None))),
            ("failed", Some(error(ErrorCode::InternalError, None))),
            ("failed", None),
            ("abandoned", None),
            ("a_status_this_build_does_not_know", None),
        ];
        for (status, error) in &unknown {
            assert!(
                outcome_unknown(status, error.as_ref()),
                "{status} {error:?}"
            );
        }
    }

    /// The texts of a call its check did not let go are in errors.md as they
    /// are sent: its ninth `server_unavailable` example to its eleventh and
    /// last.
    #[test]
    fn dx_002_errors_md_shows_the_texts_of_a_call_its_check_refused() {
        let errors = crate::calls::not_made_by_the_check("svc.refund", "svc");
        for (n, error) in (9..).zip(errors) {
            let shown = crate::suspend::errors_md_example("server_unavailable", n);
            assert_eq!(error.text(), shown);
            assert!(known_not_sent(&error), "{error:?}");
        }
        let after = std::panic::catch_unwind(|| {
            crate::suspend::errors_md_example("server_unavailable", 12)
        });
        assert!(
            after.is_err(),
            "errors.md's server_unavailable has a twelfth example"
        );
    }

    /// The read 8253056035 on #791: a `failed` call with `tool_quarantined`
    /// or `unknown_tool` was not made, since only the check before its send
    /// gives them. No error of the dispatcher becomes one, whatever its code.
    #[test]
    fn jrn_003_no_dispatch_error_reads_as_a_tool_refused_by_its_check() {
        for code in [
            "args_mismatch",
            "backend_unavailable",
            "insecure_file",
            "internal_error",
            "invalid_arguments",
            "invalid_config",
            "invalid_entry",
            "invalid_file",
            "invalid_name",
            "listing_changed",
            "listing_too_large",
            "message_too_large",
            "not_allowed",
            "not_sent_in_time",
            "protocol_error",
            "read_only",
            "secret_missing",
            "server_unavailable",
            "stopping",
            "timeout",
            "tool_mismatch",
            "tool_quarantined",
            "unknown_server",
            "unknown_tool",
            "unreadable_file",
            "unsupported_response",
            "value_too_short",
        ] {
            let error = crate::calls::shown_error("svc.ping", code, Some("svc"), "m");
            assert!(
                !matches!(
                    error.code(),
                    ErrorCode::ToolQuarantined | ErrorCode::UnknownTool
                ),
                "{code}: {error:?}"
            );
        }
    }

    /// G1 and G2 of the architect's review of #292: a call of unknown
    /// outcome is marked in `details.calls` and brings the closing sentence;
    /// the report is a block of its own, after what the script printed,
    /// which cannot pass for it.
    #[test]
    fn jrn_003_the_report_is_a_block_of_its_own_and_marks_unknown_outcomes() {
        let limits = ScriptLimits::default();
        let unanswered = vec![Summary {
            seq: 1,
            tool: "svc.big".into(),
            status: "failed",
            error_code: Some("unsupported_response"),
            size: None,
            unknown: outcome_unknown(
                "failed",
                Some(&ModelError::new(
                    ErrorCode::UnsupportedResponse,
                    "m.",
                    "r.",
                    "n.",
                )),
            ),
        }];
        let forged =
            "run run_X: 2 tool calls\n0 calls completed.\n#1 svc.transfer failed (denied)\n";
        let answer = failed(
            "run_1",
            &failure(FailureKind::Runtime, "ValueError: stop", Some(3)),
            &limits,
            show(forged.into(), limits.output_bytes(), never),
            &unanswered,
        );
        let blocks = texts(&answer);
        assert_eq!(blocks.len(), 3, "{blocks:#?}");
        assert!(blocks[1].ends_with(forged), "{}", blocks[1]);
        assert!(blocks[2].starts_with("run run_1: 1 tool call\n0 calls completed."));
        assert!(
            blocks[2].contains("#1 svc.big failed (unsupported_response), outcome unknown"),
            "{}",
            blocks[2]
        );
        assert!(blocks[2].ends_with(AGAIN), "{}", blocks[2]);
        let structured = answer.structured_content.clone().expect("structured");
        assert_eq!(structured["details"]["calls"][0]["outcome"], "unknown");
        // A completed call has no mark.
        let completed = failed(
            "run_2",
            &failure(FailureKind::Runtime, "ValueError: stop", Some(2)),
            &limits,
            none_shown(&limits),
            &summary()[..1],
        );
        let structured = completed.structured_content.clone().expect("structured");
        assert!(structured["details"]["calls"][0].get("outcome").is_none());
    }

    /// Nothing printed, as `show` gives it.
    fn none_shown(limits: &ScriptLimits) -> Shown {
        show(String::new(), limits.output_bytes(), never)
    }

    /// A script may catch `RecursionError` (#126), so its answer does not
    /// claim that catching could not have saved the run.
    #[test]
    fn exe_003_a_recursion_limit_says_the_error_was_not_caught() {
        let limits = ScriptLimits::default();
        let recursion = Failure {
            limit: Some(LimitKind::Recursion),
            ..failure(
                FailureKind::Limit,
                "RecursionError: maximum recursion depth exceeded",
                Some(2),
            )
        };
        let text = texts(&failed(
            "run_1",
            &recursion,
            &limits,
            none_shown(&limits),
            &[],
        ))[0]
            .clone();
        assert!(
            text.contains("nested deeper than 1000 (`recursion`)"),
            "{text}"
        );
        assert!(
            text.contains("did not catch the `RecursionError`"),
            "{text}"
        );
        assert!(!text.contains("does not save a run"), "{text}");
        let memory = Failure {
            limit: Some(LimitKind::Memory),
            ..failure(FailureKind::Limit, "MemoryError", None)
        };
        let text = texts(&failed("run_1", &memory, &limits, none_shown(&limits), &[]))[0].clone();
        assert!(
            text.contains("catching the error does not save a run"),
            "{text}"
        );
    }

    /// Condition 6 of the ruling on #584: a script the interpreter stops at
    /// its own memory limit keeps today's words, errors.md's first
    /// `limit_exceeded` example, to the byte. (The worker that ran out of
    /// memory has the second, through `serve`, in the CLI's tests.)
    #[test]
    fn exe_003_the_interpreters_memory_answer_is_errors_md_golden() {
        let limits = ScriptLimits {
            memory_mb: 64,
            ..ScriptLimits::default()
        };
        let memory = Failure {
            limit: Some(LimitKind::Memory),
            ..failure(FailureKind::Limit, "MemoryError", None)
        };
        let text = texts(&failed("run_1", &memory, &limits, none_shown(&limits), &[]))[0].clone();
        eprintln!("GOLDEN limit_exceeded (memory)\n{text}");
        assert_eq!(text, crate::suspend::errors_md_example("limit_exceeded", 1));
    }

    /// A run is held to the five limits its request carries, each read from
    /// the request, and to the configuration's other three (8142633143 on
    /// #662, after 8138682519 on #584). Each of the five differs from the
    /// configuration's, so a line of `held` left out gives the
    /// configuration's value and fails here; `wall_ms`, `cpu_ms` and
    /// `calls_per_run` have no resumed-run row. A `memory_bytes` that is not
    /// a whole MiB rounds up.
    #[test]
    fn app_006_a_run_is_held_to_the_five_limits_its_request_carries() {
        let configured = ScriptLimits {
            wall_ms: 30_000,
            cpu_ms: 20_000,
            memory_mb: 256,
            output_kb: 64,
            recursion: 1000,
            calls_per_run: 100,
            denials_per_run: Some(7),
            run_results_mb: 9,
        };
        let request =
            callgate_exec::RunRequest::new("run_1", callgate_proto::Language::Python, "1 + 1")
                .limits(callgate_proto::Limits {
                    memory_bytes: 512 * 1024 * 1024 + 1,
                    recursion_depth: 50,
                    duration_ms: 4_000,
                    suspensions: 3,
                })
                .max_calls(5)
                .cpu_ms(2_000);
        assert_eq!(
            configured.held(&request),
            ScriptLimits {
                wall_ms: 4_000,
                cpu_ms: 2_000,
                memory_mb: 513,
                recursion: 50,
                calls_per_run: 5,
                output_kb: 64,
                denials_per_run: Some(7),
                run_results_mb: 9,
            }
        );
    }

    /// A limit's message names the configured value, and the partial output
    /// is cut at `output_kb`, with a handle to the rest.
    #[test]
    fn exe_003_a_limit_names_its_configured_value_and_cuts_the_output() {
        let limits = ScriptLimits {
            memory_mb: 64,
            output_kb: 1,
            ..ScriptLimits::default()
        };
        let printed = "é".repeat(2000);
        let memory = Failure {
            limit: Some(LimitKind::Memory),
            ..failure(
                FailureKind::Limit,
                "MemoryError: memory limit exceeded",
                Some(1),
            )
        };
        let partial = show(printed, limits.output_bytes(), |_| Some("out_M".to_owned()));
        let answer = failed("run_1", &memory, &limits, partial, &[]);
        assert_eq!(
            answer.structured_content.clone().expect("s")["code"],
            "limit_exceeded"
        );
        let blocks = texts(&answer);
        assert!(
            blocks[0].contains("more than 64 MiB of memory (`memory_mb`)"),
            "{}",
            blocks[0]
        );
        assert!(
            blocks[1].contains(
                "[output truncated: 1 KB of 3.9 KB shown. Read more in a script \
                                with callgate.read_output(\"out_M\", offset=1024)]"
            ),
            "{}",
            blocks[1]
        );
        assert!(blocks[1].len() < 1024 + 200, "{}", blocks[1].len());
        let calls = Failure {
            limit: Some(LimitKind::ToolCalls),
            ..failure(FailureKind::Limit, "", None)
        };
        let limits = ScriptLimits::default();
        let partial = show(String::new(), limits.output_bytes(), never);
        let answer = failed("run_2", &calls, &limits, partial, &[]);
        assert!(texts(&answer)[0].contains("more than 100 tool calls"));
    }

    /// F1 of the review of #368: `resume_run` with no `run_id` says, whole,
    /// what it found, for none, one and several stored runs: one space
    /// between words, never a run of them.
    #[test]
    fn app_006_the_listing_text_is_whole_for_none_one_and_several_runs() {
        let text = |count: usize| {
            let runs = (0..count)
                .map(|n| json!({"run_id": format!("run_{n}")}))
                .collect();
            listed(runs).content[0]
                .as_text()
                .expect("text")
                .text
                .clone()
        };
        assert_eq!(
            text(0),
            "No run of this conversation waits for approval or has a kept answer. Call \
             `resume_run` with a `run_id` from an `approval_pending` answer or an approval \
             request."
        );
        assert_eq!(
            text(1),
            "1 run of this conversation is stored. Call `resume_run` with its `run_id` to \
             continue it or get its answer."
        );
        assert_eq!(
            text(3),
            "3 runs of this conversation are stored. Call `resume_run` with a `run_id` to \
             continue one or get its answer."
        );
        for count in [0, 1, 3] {
            assert!(!text(count).contains("  "), "{}", text(count));
        }
    }

    /// The re-check of #368: a listed tool's name is `server.tool`, each
    /// side of the first `.` non-empty.
    #[test]
    fn app_006_a_listed_tool_name_has_both_sides_of_its_dot() {
        assert!(listed_tool("svc.refund"));
        assert!(listed_tool("svc.a.b"));
        for bad in ["...", ".refund", "svc.", "svcrefund", "svc.re fund"] {
            assert!(!listed_tool(bad), "{bad}");
        }
    }

    /// What `run` logs at warn and above, while it runs on this thread.
    fn warnings<T>(run: impl FnOnce() -> T) -> (T, String) {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        let out = tracing::subscriber::with_default(subscriber, run);
        let text = lines
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (out, String::from_utf8(text).expect("UTF-8"))
    }

    /// #383, criterion 7, conditions 1 and 4 of the acceptance on #388: no
    /// run task begins once the stop has begun; past the deadline, one
    /// warning names the runs left over, up to 16 run ids, and how many
    /// more. A task that ended is not among them.
    #[test]
    fn app_006_the_stop_warns_once_naming_up_to_16_runs_left_over() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let tasks = Arc::new(RunTasks::default());
        let left: Vec<RunTask> = (0..20)
            .map(|n| {
                let task = tasks.begin(None).expect("not stopping");
                task.named(&format!("run_left_{n:02}"));
                task
            })
            .collect();
        let unnamed = tasks.begin(None).expect("not stopping");
        drop(tasks.begin(Some("run_ended")).expect("not stopping"));
        tasks.close();
        assert!(
            tasks.begin(Some("run_late")).is_none(),
            "a run task began once the stop had begun"
        );
        let ((), text) = warnings(|| {
            runtime.block_on(
                tasks.wait_until(tokio::time::Instant::now() + Duration::from_millis(50)),
            );
        });
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "not one warning: {text}");
        assert!(lines[0].contains("WARN"), "{text}");
        assert!(lines[0].contains("runs=21"), "{text}");
        assert!(lines[0].contains("more=5"), "{text}");
        let named = (0..20)
            .filter(|n| lines[0].contains(&format!("run_left_{n:02}")))
            .count();
        assert_eq!(named, 16, "{text}");
        assert!(!lines[0].contains("run_ended"), "{text}");
        assert!(!lines[0].contains("run_late"), "{text}");
        drop((left, unnamed));
    }

    /// C3 and C4 of the architect's review of #388 at `52dd9d12`: the
    /// stop's warning counts runs, not run tasks, so two resumes of one run
    /// name it once and count it once; and a resume names its task only
    /// with a run id, so a caller's string that is none (model input, of
    /// any length) is never in the warning.
    #[test]
    fn app_006_the_stop_warning_counts_runs_and_names_only_run_ids() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let scripts = Scripts::new(
            PathBuf::from("/nonexistent/callgate-worker"),
            1,
            ScriptLimits::default(),
            Outputs::default(),
        );
        let run = "run_01JZ0000000000000000000000";
        assert!(is_run_id(run));
        let first = scripts.begin_task(run).expect("not stopping");
        let second = scripts.begin_task(run).expect("not stopping");
        let not_a_run = "x".repeat(4_096);
        let unnamed = scripts.begin_task(&not_a_run).expect("not stopping");
        let tasks = scripts.run_tasks();
        tasks.close();
        let ((), text) = warnings(|| {
            runtime.block_on(
                tasks.wait_until(tokio::time::Instant::now() + Duration::from_millis(50)),
            );
        });
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "not one warning: {text}");
        assert!(lines[0].contains("runs=2"), "{text}");
        assert_eq!(lines[0].matches(run).count(), 1, "{text}");
        assert!(
            !lines[0].contains("xxxx"),
            "a caller's string was named: {text}"
        );
        drop((first, second, unnamed));
    }

    /// A script run stored waiting for request `apr_00001`, which a person
    /// approved, and `serve`'s stop begun: its run tasks closed (#383,
    /// criterion 7; B of the architect's review of #388 at `52dd9d12`).
    struct Stopping {
        calls: std::sync::Arc<Calls>,
        scripts: std::sync::Arc<Scripts>,
        suspensions: std::sync::Arc<Suspensions>,
        run_id: String,
    }

    async fn stopping_with_a_stored_run() -> Stopping {
        stored_run(
            PathBuf::from("/nonexistent/callgate-worker"),
            ScriptLimits::default(),
            true,
        )
        .await
    }

    /// [`stopping_with_a_stored_run`]'s run, its request approved, with the
    /// scripts' worker `worker` and `limits`, and the stop begun (its run
    /// tasks closed) when `stop_begun`; else the clock is past the row's
    /// live hold, so a resume of it goes on (#633).
    async fn stored_run(worker: PathBuf, limits: ScriptLimits, stop_begun: bool) -> Stopping {
        use std::sync::Arc;
        use std::sync::atomic::Ordering::Relaxed;

        use base64::Engine as _;
        use callgate_journal::{
            ApprovalItem, ApprovalRow, ApprovalState, ApprovalStore as _, Journal, JournalConfig,
            MemoryStore, ResultKey,
        };

        let store = Arc::new(MemoryStore::new());
        let journal = Arc::new(Journal::new(store.clone(), JournalConfig::default()));
        let clock = Arc::new(SetClock::default());
        clock.0.store(1_935_817_689_000, Relaxed);
        let suspensions = Arc::new(
            Suspensions::new(
                store.clone(),
                Arc::new(ResultKey::new([3; 32])),
                journal.clone(),
                Duration::ZERO,
            )
            .clocked(clock.clone())
            .scripts_keyed(Some([5; 32])),
        );
        let ring = crate::approvals::parse_key_ring(
            &base64::engine::general_purpose::STANDARD.encode([7u8; 32]),
        )
        .expect("a ring");
        let engine = crate::approvals::Approvals::new(
            Arc::new(ring),
            store.clone(),
            journal.clone(),
            Duration::from_secs(60),
        )
        .clocked(clock.clone());
        let (calls, _) = calls();
        let calls = Arc::new(
            calls
                .conversations(store.clone(), Duration::from_secs(3_600), None)
                .with_approver(Arc::new(Approver::new(Arc::new(engine), journal.clone()))),
        );
        let scripts = Arc::new(
            Scripts::new(worker, 1, limits, Outputs::default()).suspending(suspensions.clone()),
        );
        let code = "print(svc.refund(n=1))\n";
        let mac = suspensions.script_mac(code).expect("a script MAC");
        let run_id = calls
            .start_script(
                code,
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &CallContext::new(),
            )
            .await;
        let request =
            callgate_exec::RunRequest::new(run_id.clone(), callgate_proto::Language::Python, code);
        let snapshot = Snapshot::of(&request, LOCAL_USER, Some("conv-1")).script(Some(mac), false);
        let stored = crate::suspend::RowHold::new();
        Suspend {
            suspensions: &suspensions,
            snapshot: &snapshot,
            stored: &stored,
            waited: &[],
            floor: &[],
            resume_run: true,
        }
        .store_all(
            &[Waits {
                approval_id: "apr_00001".to_owned(),
                sequence: 1,
            }],
            &[],
        )
        .await
        .expect("stored");
        let now = clock.0.load(Relaxed);
        store
            .insert_approval(&ApprovalRow {
                approval_id: "apr_00001".into(),
                run_id: run_id.clone(),
                user: LOCAL_USER.into(),
                kind: "call".into(),
                text: "Approval needed".into(),
                created_ms: now,
                expires_at_ms: u64::MAX,
                items: vec![ApprovalItem {
                    item: 1,
                    tool: "svc.refund".into(),
                    args: String::new(),
                    seal: String::new(),
                    detail: serde_json::json!({"verdict": "ask"}),
                    grant_expiry: None,
                }],
                state: ApprovalState::Approved,
                tokens: Default::default(),
                approver: Some("terminal".into()),
                channel: Some("terminal".into()),
                decided_ms: Some(now),
            })
            .await
            .expect("stored");
        if stop_begun {
            scripts.run_tasks().close();
        } else {
            // Past the row's live hold: before it, the run may still run
            // where it was stored, and a resume answers `run_resuming`
            // (#589). From it on, a resume claims the run, as one from
            // another process would.
            let row = suspensions
                .peek(&run_id)
                .await
                .expect("peek")
                .expect("the stored row");
            clock.0.store(row.live_until_ms.max(now), Relaxed);
        }
        Stopping {
            calls,
            scripts,
            suspensions,
            run_id,
        }
    }

    impl Stopping {
        /// The run's row, as `Debug` shows it: every field.
        async fn row(&self) -> String {
            format!(
                "{:?}",
                self.suspensions.peek(&self.run_id).await.expect("peek")
            )
        }
    }

    /// The answer to a resume once the stop has begun: `executor_unavailable`,
    /// saying the run was not resumed, that nothing ran and nothing was
    /// sent, and to try again once callgate runs again.
    fn assert_not_resumed(answer: &CallToolResult, what: &str) {
        assert_eq!(
            code_of(answer),
            "executor_unavailable",
            "{what}: {answer:?}"
        );
        let text = answer
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|text| text.text.clone()))
            .collect::<String>();
        assert_eq!(
            text,
            "executor_unavailable: callgate is stopping, so the run was not resumed. Nothing ran \
             and nothing was sent. Try again once callgate is running again.",
            "{what}"
        );
    }

    /// B of the architect's review of #388 at `52dd9d12`: `resume_run` once
    /// the stop has begun is answered `executor_unavailable`, with the
    /// resume's text, and the stored run's row is neither taken nor
    /// changed.
    #[tokio::test]
    async fn app_006_resume_run_once_the_stop_began_is_refused_and_leaves_the_row() {
        let stopping = stopping_with_a_stored_run().await;
        let before = stopping.row().await;
        let answer = stopping
            .scripts
            .resume(
                &stopping.calls,
                &stopping.run_id,
                &CallContext::new(),
                &Unshaped,
            )
            .await;
        assert_not_resumed(&answer, "resume_run");
        assert_eq!(stopping.row().await, before, "resume_run changed the row");
        assert!(before.contains("taken: false"), "{before}");
    }

    /// B: a `requestState` retry's claim once the stop has begun is
    /// answered the same way, and the row is not claimed or changed.
    #[tokio::test]
    async fn app_006_a_retrys_claim_once_the_stop_began_is_refused_and_leaves_the_row() {
        use crate::approvals::Resume as _;
        let stopping = stopping_with_a_stored_run().await;
        let before = stopping.row().await;
        let mode = crate::code::CodeMode::new(
            stopping.calls.clone(),
            stopping.scripts.clone(),
            crate::prompts::Prompt::Default,
        );
        let replay = mode
            .claim(&stopping.run_id, "apr_00001")
            .await
            .expect("the retry is answered");
        let answer = replay(CallContext::new()).await;
        assert_not_resumed(&answer, "the retry");
        assert_eq!(stopping.row().await, before, "the retry changed the row");
    }

    /// #703: a variant's `instructions` reach a client that connects, in
    /// `code` and in `hybrid` mode; none are given when it has none, as
    /// today's two have.
    #[tokio::test]
    async fn dx_004_a_variants_instructions_reach_the_client() {
        use crate::passthrough::{Hybrid, Passthrough};
        use rmcp::ServerHandler as _;
        let stopping = stopping_with_a_stored_run().await;
        for told in [None, Some("Read the signature first.")] {
            let code = || {
                let mut mode = crate::code::CodeMode::new(
                    stopping.calls.clone(),
                    stopping.scripts.clone(),
                    crate::prompts::Prompt::Compact,
                );
                assert_eq!(mode.instructions, None);
                mode.instructions = told;
                mode
            };
            let direct = Passthrough::new(stopping.calls.clone());
            let surfaces: [Arc<dyn callgate_mcp::Surface>; 2] =
                [Arc::new(code()), Arc::new(Hybrid::new(code(), direct))];
            for surface in surfaces {
                let front = callgate_mcp::FrontEnd::with_surface(surface);
                assert_eq!(front.get_info().instructions.as_deref(), told);
            }
        }
    }

    /// A of the architect's review of #388 at `52dd9d12`: a call the
    /// dispatcher refuses once its shutdown has begun is
    /// `server_unavailable` with cause `stopping`. Its text says callgate
    /// is stopping and nothing was sent, and the partial-failure report
    /// counts it as not sent.
    #[test]
    fn app_006_a_call_refused_as_the_servers_stop_was_not_sent() {
        let error = crate::calls::dispatch_error(
            "svc__ping",
            &callgate_mcp::DispatchError::stopping("svc"),
        );
        assert_eq!(error.code(), ErrorCode::ServerUnavailable, "{error:?}");
        assert_eq!(
            error.details_value(),
            Some(&serde_json::json!({"server": "svc", "cause": "stopping"})),
            "{error:?}"
        );
        let answer = error_result(&error);
        let text = answer
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|text| text.text.clone()))
            .collect::<String>();
        assert_eq!(
            text,
            "server_unavailable: The call to `svc__ping` was not made: callgate is stopping. \
             Its servers are stopped, so nothing was sent. Try again once callgate is running \
             again."
        );
        assert!(known_not_sent(&error), "the report counts it as maybe sent");
    }

    /// #383, criterion 7: the stop waits for a run task that ends within the
    /// deadline, returns once it has, and warns of nothing.
    #[test]
    fn app_006_the_stop_waits_for_a_run_task_that_ends_in_time() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("a runtime");
        let tasks = Arc::new(RunTasks::default());
        let task = tasks.begin(Some("run_1")).expect("not stopping");
        tasks.close();
        let (waited, text) = warnings(|| {
            runtime.block_on(async {
                let ends = tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    drop(task);
                });
                let started = tokio::time::Instant::now();
                tasks.wait_until(started + Duration::from_secs(30)).await;
                ends.await.expect("ended");
                started.elapsed()
            })
        });
        assert!(waited >= Duration::from_millis(100), "{waited:?}");
        assert!(waited < Duration::from_secs(30), "{waited:?}");
        assert!(text.is_empty(), "{text}");
    }

    /// N10's fallback on the script path (ruling 2 of the architect's
    /// review of #396, 8003341331): the answer of a script whose run a join
    /// ended is that end, and, when the journal shows no refusal end to
    /// answer with, `unknown_run`, never `approval_pending`. A run that
    /// ended on its request's denial answers that denial, so an answer that
    /// always falls back fails.
    #[tokio::test]
    async fn app_006_n10_a_script_whose_ended_run_shows_no_refusal_answers_unknown_run() {
        let (calls, journal) = calls();
        let text = |answer: &CallToolResult| {
            answer
                .content
                .iter()
                .filter_map(|block| block.as_text().map(|text| text.text.clone()))
                .collect::<String>()
        };
        let unknown = text(&error_result(&unknown_run()));
        let from = CallContext::new();
        let start = || {
            calls.start_script(
                "print(svc.refund(n=1))\n",
                1_000,
                None,
                ScriptLimits::default().replay_facts(1, 0, ""),
                &from,
            )
        };
        // Ended with no refusal: a join whose read of the journal failed.
        let ended = start().await;
        journal
            .run_finished(
                callgate_journal::RunFinished::new(&ended, callgate_journal::RunEnd::Failed)
                    .cause("journal_error"),
            )
            .await;
        // Ended on its request's denial.
        let denied = start().await;
        journal
            .run_finished(
                callgate_journal::RunFinished::new(&denied, callgate_journal::RunEnd::Denied)
                    .cause("approval_denied")
                    .approval_id("apr_00001"),
            )
            .await;
        journal.flush().await.expect("flushed");
        for (run_id, what) in [
            (ended.as_str(), "a run that ended with journal_error"),
            ("run_01JZ0000000000000000000000", "a run id with no journal"),
        ] {
            let answer = ended_run_answer(&calls, run_id).await;
            assert_eq!(code_of(&answer), "unknown_run", "{what}: {answer:?}");
            assert_eq!(text(&answer), unknown, "{what}");
        }
        let answer = ended_run_answer(&calls, &denied).await;
        assert_eq!(code_of(&answer), "approval_denied", "{answer:?}");
    }

    // --- #468: an end the store did not take is not kept ---------------------------------

    impl Refusable {
        /// A one-call run (#390) stored waiting on a request for its call
        /// to `svc.refund`, which a person approved and nothing resumed, over
        /// stores as [`Refusable::stored`] makes them.
        async fn one_call() -> Self {
            use std::sync::Arc;

            let chain = Arc::new(Chain {
                inner: Arc::default(),
                read: std::sync::Mutex::new(Read::Whole),
                appends_fail: AtomicBool::new(false),
                ends_fail: AtomicBool::new(false),
                append_ms: std::sync::atomic::AtomicU64::new(0),
                pause: std::sync::Mutex::new(None),
            });
            let rows = chain.inner.clone();
            let clock = Arc::new(SetClock::default());
            clock
                .0
                .store(1_935_817_689_000, std::sync::atomic::Ordering::SeqCst);
            let approvals: Arc<dyn callgate_journal::ApprovalStore> =
                Arc::new(callgate_journal::MemoryStore::new());
            let serve = serve_over(&chain, &approvals, &rows, &clock);
            let run_id = "run_01JDA8Z0J5V3Q2F6K9M4N7P1R8".to_owned();
            let request = refund_requested(&serve.calls, &run_id).await;
            let engine = serve.calls.approver().expect("an approver").engine();
            engine
                .answer(
                    &request,
                    crate::approvals::Answer::Approve,
                    "local",
                    "terminal",
                    engine.now_ms(),
                )
                .await
                .expect("answered");
            let asked = engine
                .row(&request)
                .await
                .expect("read")
                .expect("the request");
            let call = StoredCall {
                mode: "direct".to_owned(),
                name: "svc.refund".to_owned(),
                server: "svc".to_owned(),
                tool: "refund".to_owned(),
                arguments: json!({"order": "o-1"}),
            };
            let snapshot = Snapshot::of_call(
                &run_id,
                LOCAL_USER,
                Some(REFUSABLE_CONVERSATION),
                call,
                120_000,
            );
            let stored = RowHold::new();
            Suspend {
                suspensions: &serve.suspensions,
                snapshot: &snapshot,
                stored: &stored,
                waited: &[],
                floor: &[],
                resume_run: false,
            }
            .store(&request, 1, &asked)
            .await
            .expect("stored");
            serve
                .suspensions
                .not_running(&run_id, &stored.stored_here().expect("stored here"))
                .await;
            serve.calls.journal().flush().await.expect("flushed");
            Self {
                chain,
                approvals,
                rows,
                clock,
                run_id,
                request,
            }
        }
    }

    /// A `serve` of `run` whose result key is `[key; 32]`. With any key
    /// but 3, the one the run was stored under, its state does not open.
    fn keyed(run: &Refusable, key: u8) -> Serve {
        let mut serve = run.serve();
        serve.suspensions = std::sync::Arc::new(
            Suspensions::new(
                run.rows.clone(),
                std::sync::Arc::new(callgate_journal::ResultKey::new([key; 32])),
                serve.calls.journal().clone(),
                Duration::ZERO,
            )
            .clocked(run.clock.clone()),
        );
        serve.scripts = serve.scripts.suspending(serve.suspensions.clone());
        serve
    }

    /// A claimer in `serve` of `run`, a script: it claims the row and
    /// replays the run. Each run here ends before a worker is needed.
    async fn replays(serve: &Serve, run: &Refusable) -> CallToolResult {
        let taken = serve
            .suspensions
            .take_seen(&run.run_id, &run.request)
            .await
            .expect("claim")
            .expect("the row is free");
        let claimed = Claimed::Script {
            taken,
            pool: Err(store_unavailable(&run.run_id)),
        };
        serve
            .scripts
            .replay(&serve.calls, claimed, &CallContext::new(), &Unshaped)
            .await
    }

    /// A claimer in `serve` of `run`, a one-call run: it claims the row and
    /// sends the call, as a retry with the run's `requestState` does.
    async fn sends(serve: &Serve, run: &Refusable) -> CallToolResult {
        let taken = serve
            .suspensions
            .take_seen(&run.run_id, &run.request)
            .await
            .expect("claim")
            .expect("the row is free");
        serve
            .calls
            .send_claimed(
                &serve.suspensions,
                taken,
                &CallContext::new(),
                None,
                &Unshaped,
            )
            .await
    }

    /// The criterion added to #468 from item 9 of the architect's read of
    /// #519 (8088191475): an end the store did not take is not kept as the
    /// run's answer, at every claimer end, as `finish_claimed` and
    /// `end_refused` already hold back. `ends` is one claimer of `run`,
    /// which ends it.
    ///
    /// The first claimer ends the run while the store refuses the group
    /// that holds its end, and no other claim has the row. Its caller gets
    /// the end's answer (`code`, when the end records one), not a lost claim's. The row
    /// stays, keeps no answer, and its lease is over; nothing of the end
    /// is stored, and no denial is counted. The next claimer, the store
    /// taking ends again, ends the run with the same answer, and the chain
    /// holds that one end. Before, the row kept the first answer, so the
    /// run never ended in the journal.
    async fn an_end_the_store_refused_is_not_kept(
        run: &Refusable,
        what: &str,
        code: Option<&str>,
        ends: impl AsyncFn() -> (Serve, CallToolResult),
    ) {
        use std::sync::atomic::Ordering::SeqCst;

        run.chain.ends_fail.store(true, SeqCst);
        let (serve, first) = ends().await;
        let _ = serve.calls.journal().flush().await;
        run.chain.ends_fail.store(false, SeqCst);
        let told = code_in(&first);
        assert!(
            !told.is_empty() && told != "run_resuming",
            "{what}: not the end's answer: {first:?}"
        );
        if let Some(code) = code {
            assert_eq!(told, code, "{what}: {first:?}");
        }
        let row = serve
            .suspensions
            .peek(&run.run_id)
            .await
            .expect("peek")
            .unwrap_or_else(|| panic!("{what}: the row went"));
        assert_eq!(
            row.answer, None,
            "{what}: an end the store refused was kept"
        );
        assert_eq!(row.lease_until_ms, 0, "{what}: the lease was not ended");
        let ends_stored = run.of(callgate_journal::EntryKind::RunFinished).await;
        assert!(ends_stored.is_empty(), "{what}: {ends_stored:?}");
        assert_eq!(run.denials(&serve).await, 0, "{what}: a denial was counted");

        let (next, second) = ends().await;
        next.calls.journal().flush().await.expect("stored");
        assert_eq!(
            second.structured_content, first.structured_content,
            "{what}: the next claimer's answer"
        );
        let ends_stored = run.of(callgate_journal::EntryKind::RunFinished).await;
        assert_eq!(ends_stored.len(), 1, "{what}: {ends_stored:?}");
        // A one-call run's own end records its state and no code.
        let (field, value) = match code {
            Some(code) => ("code", code),
            None => ("state", "failed"),
        };
        assert_eq!(ends_stored[0][field], value, "{what}: {ends_stored:?}");
    }

    /// The end of a replay whose stored state does not open
    /// (`state_unreadable`).
    #[tokio::test]
    async fn jrn_001_a_replays_end_on_a_state_that_does_not_open_is_kept_only_once_stored() {
        let run = refusable(Why::Unused).await;
        an_end_the_store_refused_is_not_kept(
            &run,
            "a state that does not open",
            Some("journal_error"),
            async || {
                let serve = keyed(&run, 4);
                let answer = replays(&serve, &run).await;
                (serve, answer)
            },
        )
        .await;
    }

    /// The end `claimed_chain` journals for a chain that does not verify.
    #[tokio::test]
    async fn jrn_001_a_claimers_end_on_a_broken_chain_is_kept_only_once_stored() {
        let run = refusable(Why::Unused).await;
        run.chain.reads(Read::Broken);
        an_end_the_store_refused_is_not_kept(
            &run,
            "a broken chain",
            Some("journal_error"),
            async || {
                let serve = run.serve();
                let answer = replays(&serve, &run).await;
                (serve, answer)
            },
        )
        .await;
    }

    /// The end of a stored run a resubmission can never join
    /// (`unjoinable`).
    #[tokio::test]
    async fn jrn_001_an_unjoinable_runs_end_is_kept_only_once_stored() {
        let run = refusable(Why::Unused).await;
        an_end_the_store_refused_is_not_kept(
            &run,
            "an unjoinable run",
            Some("journal_error"),
            async || {
                let serve = run.serve();
                let answer = unjoinable(
                    &serve.calls,
                    &serve.suspensions,
                    &run.run_id,
                    &"its row does not decode",
                    false,
                )
                .await;
                (serve, answer)
            },
        )
        .await;
    }

    /// `end_unsent`: a one-call run whose stored state does not open, its
    /// call not sent.
    #[tokio::test]
    async fn jrn_001_a_one_call_runs_unsent_end_is_kept_only_once_stored() {
        let run = Refusable::one_call().await;
        an_end_the_store_refused_is_not_kept(
            &run,
            "a call not sent",
            Some("journal_error"),
            async || {
                let serve = keyed(&run, 4);
                let answer = sends(&serve, &run).await;
                (serve, answer)
            },
        )
        .await;
    }

    /// The end of a one-call run whose tool's lookup fails: `svc` is not a
    /// server of this `serve`.
    #[tokio::test]
    async fn jrn_001_a_one_call_runs_end_on_a_failed_lookup_is_kept_only_once_stored() {
        let run = Refusable::one_call().await;
        an_end_the_store_refused_is_not_kept(&run, "a failed lookup", None, async || {
            let serve = run.serve();
            let answer = sends(&serve, &run).await;
            (serve, answer)
        })
        .await;
    }
}
