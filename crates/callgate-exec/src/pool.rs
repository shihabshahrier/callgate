//! The Tier 0 worker pool (runtime.md, "Worker pool"): pre-warmed,
//! confined `callgate-worker` processes, checked out one per run.
//!
//! - [`WorkerPool::start`] returns once every worker is ready, so a
//!   checkout only takes one from the idle list (target p50 under 5 ms).
//! - A worker goes back to the pool after a run that ended normally. It is
//!   replaced after [`PoolOptions::max_runs`] runs, a limit violation, a
//!   crash or a protocol error; the replacement starts in the background.
//! - Nothing of one run reaches the next: the worker runs each script in a
//!   fresh interpreter.
//! - [`WorkerPool::metrics`] gives the size, the busy workers, start
//!   latency and kills by reason.

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::os::unix::process::ExitStatusExt as _;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::python::READ_OUTPUT;
use callgate_proto::text::join_error_text;
use callgate_proto::{
    CallErrorKind, CallOutcome, FailureKind, HostMessage, LimitKind, PROTOCOL_VERSION,
    ProtocolError, Stats, Stream, ToolCall, WorkerMessage,
};
use tokio::sync::{Notify, mpsc};

use crate::ExecError;
use crate::executor::{
    BatchCall, Ending, Executor, OutputRead, Outside, RunOutcome, RunRequest, RunStats, ToolHost,
    ToolOutcome, Violation, ViolationKind,
};
use crate::sandbox::{Sandbox, Worker};

/// Runs a worker serves before it is replaced, by default (runtime.md).
pub const MAX_RUNS: u32 = 50;

/// How long past a run's wall-time deadline the host waits for the worker
/// to report a script it stopped itself (the interpreter enforces the same
/// limit on its own running time) before it kills the worker.
const REPORT_GRACE: Duration = Duration::from_millis(250);

/// Most bytes a run may log, stdout and stderr together: the hard output
/// cap (runtime.md, "Limits"), as the worker counts it too.
const MAX_LOG_BYTES: usize = 16 * 1024 * 1024;

/// Most calls a run may have out at once: a batch's, with any still out
/// before it (EXE-006, ruling 5 on #229). The worker refuses a gather of
/// more first, so only a worker that breaks the protocol passes it.
pub const MAX_IN_FLIGHT: u64 = callgate_proto::MAX_CALLS_IN_FLIGHT;

/// The exit status a worker over its hard memory ceiling ends with
/// (`monty_types::OOM_EXIT_CODE`).
const OOM_EXIT_CODE: i32 = 65;

/// The memory limit a pool's runs have by default, in MiB: that of
/// [`DEFAULT_LIMITS`](crate::DEFAULT_LIMITS) (runtime.md, "Limits").
pub const DEFAULT_MEMORY_MB: u64 = crate::DEFAULT_LIMITS.memory_bytes / (1024 * 1024);

/// How a pool is sized, how long a worker serves, and the memory limit its
/// runs have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PoolOptions {
    /// Workers kept running (idle, busy or starting).
    pub size: usize,
    /// Runs a worker serves before it is replaced.
    pub max_runs: u32,
    /// The largest memory limit a run of the pool may have, in MiB. Each
    /// worker is started with it (`--memory-mb`) and confines itself to an
    /// address space that follows it (#584), so a run that asks for more is
    /// refused ([`ExecError::MemoryAbovePool`]). A resumed run keeps the
    /// limit it started with: [`WorkerPool::run_resumed_started_by`].
    pub memory_mb: u64,
}

impl PoolOptions {
    /// `size` workers, each serving [`MAX_RUNS`] runs, for runs with at
    /// most [`DEFAULT_MEMORY_MB`] of memory.
    pub fn new(size: usize) -> Self {
        Self {
            size,
            max_runs: MAX_RUNS,
            memory_mb: DEFAULT_MEMORY_MB,
        }
    }

    /// The pool's runs have at most `memory_mb` MiB of memory: the
    /// `[execute.limits] memory_mb` they all run with.
    #[must_use]
    pub fn memory_mb(mut self, memory_mb: u64) -> Self {
        self.memory_mb = memory_mb;
        self
    }

    /// Each worker serves `max_runs` runs (at least 1).
    #[must_use]
    pub fn max_runs(mut self, max_runs: u32) -> Self {
        self.max_runs = max_runs.max(1);
        self
    }
}

/// What a pool is doing and has done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PoolMetrics {
    /// Workers the pool keeps.
    pub size: usize,
    /// Workers ready for a run.
    pub idle: usize,
    /// Workers checked out.
    pub busy: usize,
    /// Workers being started.
    pub starting: usize,
    /// Workers started, the first ones included.
    pub started: u64,
    /// Starts that failed.
    pub start_failures: u64,
    /// How long the latest start took, from spawn to `ready`.
    pub last_start: Duration,
    /// Workers replaced after serving their runs.
    pub recycled: u64,
    /// Workers killed after a run hit a limit.
    pub killed_limit: u64,
    /// Workers that crashed, or were found dead while idle. One that
    /// crashed while its run's end or halt was pending
    /// ([`ToolHost::ending`](crate::ToolHost::ending)) is counted as that end
    /// is, `killed_limit` or `killed_stopped`: the run's end is the host's
    /// (F8 of the review of the race fixes on #291).
    pub killed_crash: u64,
    /// Workers killed for breaking the protocol.
    pub killed_protocol: u64,
    /// Workers killed because the host halted their run mid-call: a run
    /// suspended for approval gives its worker back this way (APP-006).
    /// Also workers whose run was dropped before it concluded, as a panic in
    /// the task that drives it drops it (#653).
    pub killed_stopped: u64,
}

/// Why a worker may not serve another run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kill {
    Limit,
    Crash,
    Protocol,
    Stopped,
}

/// A pool of confined workers. Implements [`Executor`].
#[derive(Debug, Clone)]
pub struct WorkerPool {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    sandbox: Sandbox,
    options: PoolOptions,
    state: Mutex<State>,
    /// Signalled when a worker joins the idle list, or a start fails.
    returned: Notify,
}

#[derive(Debug, Default)]
struct State {
    idle: VecDeque<Worker>,
    metrics: PoolMetrics,
}

impl State {
    fn live(&self) -> usize {
        self.idle.len() + self.metrics.busy + self.metrics.starting
    }
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Starts a worker, counted in `starting` by the caller under
    /// `counted`, and records the start. The count is taken back here,
    /// under the same lock as the start's record, and `counted` with it; a
    /// failed start wakes a checkout waiting for a slot, as `returned`
    /// says.
    async fn start_worker(&self, mut counted: Starting<'_>) -> Result<Worker, ExecError> {
        let began = Instant::now();
        let started = self.sandbox.spawn_for(self.options.memory_mb).await;
        let mut state = self.state();
        state.metrics.starting -= 1;
        counted.armed = false;
        match &started {
            Ok(_) => {
                state.metrics.started += 1;
                state.metrics.last_start = began.elapsed();
            }
            Err(_) => {
                state.metrics.start_failures += 1;
                // Its slot is free again: a checkout waiting for one starts
                // a worker itself, or reports why it cannot.
                drop(state);
                self.returned.notify_one();
            }
        }
        started
    }

    /// Starts a worker for a resumed run's own memory limit, `memory_mb`
    /// MiB, and records the start. It is not counted in `starting`: the
    /// place it takes is already counted as busy, and its ordinary worker
    /// stays there until this one is ready.
    async fn start_for_resumed(&self, memory_mb: u64) -> Result<Worker, ExecError> {
        let began = Instant::now();
        let started = self.sandbox.spawn_for(memory_mb).await;
        let mut state = self.state();
        match &started {
            Ok(_) => {
                state.metrics.started += 1;
                state.metrics.last_start = began.elapsed();
            }
            Err(_) => state.metrics.start_failures += 1,
        }
        started
    }
}

/// The memory limit, in MiB, of the worker a resumed run with a stored
/// limit of `memory_bytes` runs on (condition 3 of the ruling 8130567338 on
/// #584): the limit in whole MiB, rounded up, so the worker's room is never
/// below the run's own ceiling; `None` outside 1 to
/// [`callgate_proto::MAX_MEMORY_MB`], as `replay` holds a recorded one, and
/// then no worker starts.
pub(crate) fn resumed_memory_mb(memory_bytes: u64) -> Option<u64> {
    Some(memory_bytes.div_ceil(1024 * 1024))
        .filter(|mb| (1..=callgate_proto::MAX_MEMORY_MB).contains(mb))
}

/// A worker start counted in `starting`, from the count until
/// [`Inner::start_worker`] takes it back. Dropped before that, because
/// the future that started it was dropped mid-start (a claimer's give-up,
/// L of the architect's review of #396; a dropped request), it takes the
/// count back itself and wakes a checkout that waits for a slot, which
/// may have seen this one as taken (the tester's L finding on #396,
/// ruled in 8009420316). The half-started process goes with the spawn's
/// future (`kill_on_drop`).
struct Starting<'a> {
    inner: &'a Inner,
    armed: bool,
}

impl<'a> Starting<'a> {
    /// A start the caller has just counted in `inner`'s `starting`.
    fn counted(inner: &'a Inner) -> Self {
        Self { inner, armed: true }
    }
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.inner.state().metrics.starting -= 1;
            self.inner.returned.notify_one();
        }
    }
}

impl WorkerPool {
    /// Starts `size` workers, each serving [`MAX_RUNS`] runs, and returns
    /// once every one is ready.
    ///
    /// # Errors
    ///
    /// `size` is 0, or a worker could not start or confine itself.
    pub async fn start(sandbox: Sandbox, size: usize) -> Result<Self, ExecError> {
        Self::start_with(sandbox, PoolOptions::new(size)).await
    }

    /// [`start`](Self::start) with `options`.
    ///
    /// # Errors
    ///
    /// `options.size` is 0, or a worker could not start or confine itself.
    pub async fn start_with(sandbox: Sandbox, options: PoolOptions) -> Result<Self, ExecError> {
        if options.size == 0 {
            return Err(ExecError::EmptyPool);
        }
        let inner = Arc::new(Inner {
            sandbox,
            options,
            state: Mutex::new(State::default()),
            returned: Notify::new(),
        });
        {
            let mut state = inner.state();
            state.metrics.size = options.size;
            state.metrics.starting = options.size;
        }
        let mut starting = tokio::task::JoinSet::new();
        for _ in 0..options.size {
            let inner = inner.clone();
            starting.spawn(async move { inner.start_worker(Starting::counted(&inner)).await });
        }
        while let Some(started) = starting.join_next().await {
            let worker = started_worker(started)?;
            inner.state().idle.push_back(worker);
        }
        Ok(Self { inner })
    }

    /// A ready worker, for one run. Dropping it unused returns it to the
    /// pool.
    ///
    /// # Errors
    ///
    /// No worker was idle and a new one could not start.
    pub async fn checkout(&self) -> Result<PooledWorker, ExecError> {
        loop {
            let returned = self.inner.returned.notified();
            tokio::pin!(returned);
            returned.as_mut().enable();
            let start_one = {
                let mut state = self.inner.state();
                while let Some(mut worker) = state.idle.pop_front() {
                    if worker.is_alive() {
                        state.metrics.busy += 1;
                        return Ok(PooledWorker::new(&self.inner, worker));
                    }
                    // It died while idle; one is started below.
                    state.metrics.killed_crash += 1;
                }
                let start_one = state.live() < self.inner.options.size;
                if start_one {
                    state.metrics.starting += 1;
                }
                start_one
            };
            if start_one {
                let worker = self
                    .inner
                    .start_worker(Starting::counted(&self.inner))
                    .await?;
                self.inner.state().metrics.busy += 1;
                return Ok(PooledWorker::new(&self.inner, worker));
            }
            returned.await;
        }
    }

    /// The pool's metrics now.
    pub fn metrics(&self) -> PoolMetrics {
        let state = self.inner.state();
        PoolMetrics {
            idle: state.idle.len(),
            ..state.metrics
        }
    }
}

/// A worker checked out of a [`WorkerPool`]. Dropped, it goes back to the
/// pool, or is replaced if it may not serve another run.
#[derive(Debug)]
pub struct PooledWorker {
    inner: Arc<Inner>,
    worker: Option<Worker>,
    /// Why it may not serve another run, if it may not.
    kill: Option<Kill>,
    /// Started for a resumed run's own memory limit, not the pool's: it
    /// serves that run only, and the place gets an ordinary worker after it
    /// (condition 5 of the ruling 8130567338 on #584).
    own_limit: bool,
    /// A run is in flight on it: from before its `start` is sent until its
    /// exchange returns (#653). Dropped while it is, the run's future was
    /// dropped before the run concluded (a panic in the task that drives
    /// it, a timeout or select around it), so its script may still be
    /// running in the worker: it is killed, as a halted run's is
    /// (`Kill::Stopped`), never put back for the next run to read.
    in_flight: bool,
}

impl PooledWorker {
    fn new(inner: &Arc<Inner>, worker: Worker) -> Self {
        Self {
            inner: inner.clone(),
            worker: Some(worker),
            kill: None,
            own_limit: false,
            in_flight: false,
        }
    }

    fn worker(&mut self) -> &mut Worker {
        self.worker.as_mut().expect("present until drop")
    }

    /// Marks the worker as not to be used again: it is killed when this is
    /// dropped.
    fn discard(&mut self, kill: Kill) {
        self.kill.get_or_insert(kill);
    }
}

impl Drop for PooledWorker {
    fn drop(&mut self) {
        let Some(mut worker) = self.worker.take() else {
            return;
        };
        let alive = worker.is_alive();
        let mut state = self.inner.state();
        state.metrics.busy -= 1;
        let kill = self
            .kill
            .or(self.in_flight.then_some(Kill::Stopped))
            .or((!alive).then_some(Kill::Crash));
        match kill {
            None if !self.own_limit && worker.runs < self.inner.options.max_runs => {
                state.idle.push_back(worker);
                drop(state);
                self.inner.returned.notify_one();
                return;
            }
            None => state.metrics.recycled += 1,
            Some(Kill::Limit) => state.metrics.killed_limit += 1,
            Some(Kill::Crash) => state.metrics.killed_crash += 1,
            Some(Kill::Protocol) => state.metrics.killed_protocol += 1,
            Some(Kill::Stopped) => state.metrics.killed_stopped += 1,
        }
        // Killed when dropped (`kill_on_drop`); a replacement starts in the
        // background so the pool stays warm.
        drop(worker);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        state.metrics.starting += 1;
        drop(state);
        let inner = self.inner.clone();
        // The guard is made inside the task: `Starting` borrows the `Inner`
        // the task owns, so it cannot be made before the `spawn` without an
        // owned form. Only a runtime shutting down drops a spawned task
        // before its first poll, and then it leaves this count with the
        // pool it belongs to (small item of the architect's read of #396 at
        // `e838de3c`).
        runtime.spawn(async move {
            if let Ok(worker) = inner.start_worker(Starting::counted(&inner)).await {
                inner.state().idle.push_back(worker);
            }
            // On a failed start, a waiting checkout starts one itself and
            // reports why it cannot.
            inner.returned.notify_one();
        });
    }
}

impl Executor for WorkerPool {
    async fn run<H: ToolHost>(
        &self,
        request: RunRequest,
        host: &H,
    ) -> Result<RunOutcome, ExecError> {
        self.fits(&request)?;
        let pooled = self.checkout_clean(host).await?;
        Ok(self.run_on(pooled, request, host).await)
    }
}

impl WorkerPool {
    /// [`Executor::run`], only if a worker is checked out before `give_up`
    /// ends: `Ok(None)` when it ends first, and the run never started. So a
    /// resumed run that must start by an instant, to end within its claim's
    /// lease, waits for a worker no longer than that (L of the architect's
    /// review of #396 at `721a8899`). Once `give_up` has ended no worker is
    /// taken, even a free one.
    ///
    /// # Errors
    ///
    /// As [`Executor::run`].
    pub async fn run_started_by<H: ToolHost>(
        &self,
        request: RunRequest,
        host: &H,
        give_up: impl Future<Output = ()>,
    ) -> Result<Option<RunOutcome>, ExecError> {
        self.fits(&request)?;
        let pooled = tokio::select! {
            biased;
            () = give_up => return Ok(None),
            pooled = self.checkout_clean(host) => pooled?,
        };
        Ok(Some(self.run_on(pooled, request, host).await))
    }

    /// [`run_started_by`](Self::run_started_by), for a resumed run: one that
    /// was stored and keeps the limits it started with (data.md). Within
    /// the pool's memory limit it is that. Above it, after `memory_mb` was
    /// lowered while the run waited, it runs on a worker started for its
    /// own limit (the ruling 8130567338 on #584):
    ///
    /// - in a place of the pool, checked out as any run's, so no more runs
    ///   than the pool's size execute at once;
    /// - the wait for the place and the worker's start both before
    ///   `give_up`: `Ok(None)` when it ends first, and the run never
    ///   started, with the place's ordinary worker kept;
    /// - for its limit in whole MiB, rounded up, from 1 to 4096 MiB, and no
    ///   worker at all outside that;
    /// - after the run the place gets an ordinary worker again.
    ///
    /// A new run above the pool's limit is still refused by
    /// [`Executor::run`] and [`run_started_by`](Self::run_started_by).
    ///
    /// # Errors
    ///
    /// As [`Executor::run`], and [`ExecError::MemoryAbovePool`] for a
    /// stored limit past 4096 MiB.
    pub async fn run_resumed_started_by<H: ToolHost>(
        &self,
        request: RunRequest,
        host: &H,
        give_up: impl Future<Output = ()>,
    ) -> Result<Option<RunOutcome>, ExecError> {
        if self.fits(&request).is_ok() {
            return self.run_started_by(request, host, give_up).await;
        }
        let memory_bytes = request.limits.memory_bytes;
        let Some(memory_mb) = resumed_memory_mb(memory_bytes) else {
            return Err(ExecError::MemoryAbovePool {
                memory_bytes,
                memory_mb: self.inner.options.memory_mb,
            });
        };
        let pooled = tokio::select! {
            biased;
            () = give_up => return Ok(None),
            pooled = self.checkout_for(host, memory_mb) => pooled?,
        };
        Ok(Some(self.run_on(pooled, request, host).await))
    }

    /// A place of the pool, for a run of `host` with a memory limit of
    /// `memory_mb` MiB, above the pool's. The place's ordinary worker stays
    /// in it, idle, until a worker for `memory_mb` is ready, then is killed
    /// and replaced by it. Dropped before that (a give-up, a failed start),
    /// the place goes back to the pool with its ordinary worker.
    async fn checkout_for<H: ToolHost>(
        &self,
        host: &H,
        memory_mb: u64,
    ) -> Result<PooledWorker, ExecError> {
        let mut pooled = self.checkout_clean(host).await?;
        let own = self.inner.start_for_resumed(memory_mb).await?;
        // The ordinary worker is killed as it is dropped (`kill_on_drop`),
        // and counted as replaced; the place is still counted as busy, with
        // this run's worker in it.
        drop(std::mem::replace(pooled.worker(), own));
        self.inner.state().metrics.recycled += 1;
        pooled.own_limit = true;
        Ok(pooled)
    }

    /// Refuses `request` when it may use more memory than the pool's
    /// workers were started for: each one's address space follows
    /// [`PoolOptions::memory_mb`], and the worker would refuse the `start`
    /// itself (#584).
    fn fits(&self, request: &RunRequest) -> Result<(), ExecError> {
        let memory_mb = self.inner.options.memory_mb;
        if request.limits.memory_bytes > memory_mb.saturating_mul(1024 * 1024) {
            return Err(ExecError::MemoryAbovePool {
                memory_bytes: request.limits.memory_bytes,
                memory_mb,
            });
        }
        Ok(())
    }

    /// Runs `request` for `host` on `pooled`, a worker checked out for it.
    async fn run_on<H: ToolHost>(
        &self,
        mut pooled: PooledWorker,
        request: RunRequest,
        host: &H,
    ) -> RunOutcome {
        let mut run = Run {
            request: &request,
            calls: 0,
            tool_calls: 0,
            output: String::new(),
            printed_at: BTreeMap::new(),
            logged: 0,
            started: Instant::now(),
        };
        let outcome = run.drive(&mut pooled, host).await;
        // A worker is replaced after any limit violation (runtime.md); crashes
        // and protocol errors are marked where they are found.
        if let RunOutcome::Failed {
            kind: FailureKind::Limit,
            ..
        } = &outcome
        {
            pooled.discard(Kill::Limit);
        }
        // #135: a worker that ended its run goes back to the pool only if it
        // sent nothing after its end. Anything more is killed with it, so no
        // later run reads it as its own; this run keeps its outcome.
        if pooled.kill.is_none()
            && let Some(found) = pooled.worker().channel.pending().await
        {
            pooled.discard(Kill::Protocol);
            let seq = u64::from(run.calls) + 1;
            host.stray(seq, stray(&found, Outside::AfterEnd)).await;
        }
        outcome
    }

    /// [`checkout`](Self::checkout), for a run of `host`: a worker that
    /// sent anything while idle, before its `start` (#135), is killed and
    /// reported, and another one taken.
    async fn checkout_clean<H: ToolHost>(&self, host: &H) -> Result<PooledWorker, ExecError> {
        loop {
            let mut pooled = self.checkout().await?;
            let Some(found) = pooled.worker().channel.pending().await else {
                return Ok(pooled);
            };
            if matches!(found, Err(ExecError::Closed)) {
                // It exited while idle: a crash, not a message.
                pooled.discard(Kill::Crash);
                continue;
            }
            pooled.discard(Kill::Protocol);
            host.stray(0, stray(&found, Outside::BeforeStart)).await;
        }
    }
}

/// What the worker is sent for call `seq`'s `outcome`: [`wire`]'s message,
/// or, when the host stops, halts or ends the run, nothing: the run ends.
fn answer(outcome: ToolOutcome, seq: u64) -> Result<CallOutcome, Broken> {
    match outcome {
        ToolOutcome::Stop(message) => Err(Broken::Stopped(message)),
        ToolOutcome::Halt => Err(Broken::Halted(seq)),
        // The host ended the run here: the worker never hears of it, so the
        // script cannot catch it (APP-008).
        ToolOutcome::End(error) => Err(Broken::Ended { error, limit: None }),
        outcome => Ok(wire(outcome)),
    }
}

/// A call's outcome as the worker sees it: a value, or an error of one of
/// the wire's kinds with the error's rendered text (runtime.md). [`answer`]
/// ends the run on a [`ToolOutcome::Stop`] before it gets here; were one
/// sent, the worker would see it as a tool error.
fn wire(outcome: ToolOutcome) -> CallOutcome {
    match outcome {
        ToolOutcome::Result(value) => CallOutcome::Value(value),
        ToolOutcome::Stop(message) => CallOutcome::Error {
            kind: CallErrorKind::ToolError,
            message,
        },
        ToolOutcome::Halt => CallOutcome::Error {
            kind: CallErrorKind::ToolError,
            message: "the host stopped the run".to_owned(),
        },
        ToolOutcome::TypeError(message) => CallOutcome::Error {
            kind: CallErrorKind::TypeError,
            message,
        },
        // An end never reaches the worker ([`answer`] ends the run first);
        // were it to, the script sees it as the error it is.
        ToolOutcome::Error(error) | ToolOutcome::End(error) => {
            let kind = match error.code() {
                // A direct-only tool's refusal is a denial too (EXP-004),
                // and so are a person's (APP-005), a budget's (GAT-007), an
                // unreadable conversation taint's (GAT-005), a protected
                // path's (#297) and the cost of its arguments' check (#846).
                ErrorCode::Denied
                | ErrorCode::ApprovalUnavailable
                | ErrorCode::ApprovalDenied
                | ErrorCode::NotCallableFromCode
                | ErrorCode::BudgetExceeded
                | ErrorCode::TaintUnavailable
                | ErrorCode::ProtectedPath
                | ErrorCode::ArgumentsTooCostly => CallErrorKind::Denied,
                ErrorCode::ApprovalExpired => CallErrorKind::ApprovalExpired,
                ErrorCode::Timeout => CallErrorKind::Timeout,
                _ => CallErrorKind::ToolError,
            };
            CallOutcome::Error {
                kind,
                message: error.text(),
            }
        }
    }
}

/// One run on one worker.
struct Run<'r> {
    request: &'r RunRequest,
    /// Requests made so far: tool calls and `callgate.read_output`, which
    /// share the run's `seq` numbering.
    calls: u32,
    /// Tool calls made so far, which `max_calls` bounds.
    tool_calls: u32,
    /// What the script printed on stdout, from its `log` chunks.
    output: String,
    /// For each call's `seq`, how much of [`output`](Self::output) there
    /// was when the worker sent it. The worker sends what it printed before
    /// a `call` or `calls` message, so this is what the script had printed
    /// when it made the call (D1 of the ruling on #291's replay: see
    /// [`Run::cut_at`]).
    printed_at: BTreeMap<u64, usize>,
    /// Bytes logged so far, stdout and stderr.
    logged: usize,
    started: Instant,
}

/// Why driving a run stopped before the worker's `done` or `failed`.
enum Broken {
    /// The worker's pipes closed or failed: it most likely exited.
    Exited(String),
    /// The worker sent something the protocol does not allow.
    Protocol(Violation, String),
    /// The worker ran past the run's wall time.
    Timeout,
    /// The run hit a limit the host enforces (tool calls, logged bytes).
    Limit(LimitKind, String),
    /// The host stopped the run at a limit of its own
    /// ([`ToolOutcome::Stop`]).
    Stopped(String),
    /// The host ended the run at a call ([`ToolOutcome::End`]), or the run
    /// concluded while the host's end was pending ([`ToolHost::ending`]):
    /// with [`LimitKind::WallTime`] when the wall time cut the calls still
    /// out.
    Ended {
        error: ModelError,
        limit: Option<LimitKind>,
    },
    /// The host halted the run at call `seq` ([`ToolOutcome::Halt`]).
    Halted(u64),
}

impl From<ExecError> for Broken {
    fn from(error: ExecError) -> Self {
        match &error {
            ExecError::Protocol(ProtocolError::TooLarge { .. }) => {
                Self::Protocol(violation(ViolationKind::Oversized), error.to_string())
            }
            ExecError::Protocol(_) => {
                Self::Protocol(violation(ViolationKind::Malformed), error.to_string())
            }
            other => Self::Exited(other.to_string()),
        }
    }
}

/// A violation of `kind` that is not about one call.
fn violation(kind: ViolationKind) -> Violation {
    Violation {
        kind,
        seq: None,
        name: None,
        outside: None,
    }
}

/// What a worker sent outside a run's exchange (#135), as a violation:
/// `oversized` for a frame too large, else `malformed`, with the name a
/// `call` asked for.
fn stray(found: &Result<WorkerMessage, ExecError>, outside: Outside) -> Violation {
    let (kind, seq, name) = match found {
        Ok(WorkerMessage::Call { seq, tool, .. }) => {
            (ViolationKind::Malformed, Some(*seq), Some(tool.clone()))
        }
        Err(ExecError::Protocol(ProtocolError::TooLarge { .. })) => {
            (ViolationKind::Oversized, None, None)
        }
        _ => (ViolationKind::Malformed, None, None),
    };
    Violation {
        kind,
        seq,
        name,
        outside: Some(outside),
    }
}

impl Run<'_> {
    async fn drive<H: ToolHost>(&mut self, pooled: &mut PooledWorker, host: &H) -> RunOutcome {
        pooled.worker().runs += 1;
        // In flight until the exchange returns: a drop in between kills the
        // worker (#653).
        pooled.in_flight = true;
        let exchanged = self.exchange(pooled.worker(), host).await;
        pooled.in_flight = false;
        match exchanged {
            Ok(outcome) => outcome,
            Err(broken) => {
                pooled.discard(match broken {
                    Broken::Protocol(..) => Kill::Protocol,
                    Broken::Exited(_) => Kill::Crash,
                    // A run the host stopped or ended is stopped mid-script,
                    // as one past a limit is: its worker never serves another.
                    Broken::Timeout
                    | Broken::Limit(..)
                    | Broken::Stopped(_)
                    | Broken::Ended { .. } => Kill::Limit,
                    Broken::Halted(_) => Kill::Stopped,
                });
                if let Broken::Halted(seq) = broken {
                    return RunOutcome::Stopped {
                        seq,
                        stats: self.stats(None),
                    };
                }
                self.broken(pooled.worker(), broken).await
            }
        }
    }

    /// Sends the script and serves the worker until it is done.
    async fn exchange<H: ToolHost>(
        &mut self,
        worker: &mut Worker,
        host: &H,
    ) -> Result<RunOutcome, Broken> {
        let request = self.request;
        let start = HostMessage::Start {
            protocol: PROTOCOL_VERSION,
            run_id: request.run_id.clone(),
            language: request.language,
            code: request.code.clone(),
            stubs: request.stubs.clone(),
            limits: request.limits,
            seed: request.seed,
            clock_ms: request.clock_ms,
        };
        // Wall time counts everything, the tool calls included (EXE-003),
        // but a wait for a person's approval (APP-005): the deadline moves on
        // by the host's paused time.
        let wall_end = tokio::time::Instant::from_std(self.started)
            + Duration::from_millis(request.limits.duration_ms);
        let deadline = || wall_end + host.paused();
        let kill_at = || deadline() + REPORT_GRACE;
        // Fail closed: a run whose CPU budget cannot be set does not start.
        worker
            .limit_cpu(Duration::from_millis(request.cpu_ms))
            .map_err(|error| Broken::Exited(format!("could not set the CPU limit: {error}")))?;
        tokio::time::timeout_at(kill_at(), worker.channel.send(&start))
            .await
            .map_err(|_| Broken::Timeout)?
            .map_err(Broken::from)?;
        // Calls go out concurrently: a batch's (EXE-006), and a call the
        // worker sends while earlier ones are still out. Each outcome comes
        // back on `done`; the worker gets the results in `seq` order (ruling
        // 2 on #229), each once every earlier one has gone back.
        let (done, mut outcomes) = tokio::sync::mpsc::unbounded_channel::<(u64, ToolOutcome)>();
        let mut drivers: Vec<Driver<'_>> = Vec::new();
        let mut ready: BTreeMap<u64, ToolOutcome> = BTreeMap::new();
        // The results the worker has had: every `seq` up to this one.
        let mut answered: u64 = 0;
        // Whether the run has sent a `call`, a `calls` batch or a `log`: it
        // has begun, so it was not refused as too deep (#517, item 1).
        let mut begun = false;
        // How the run would conclude, before the host's pending end is
        // weighed against it ([`ToolHost::ending`]).
        let concluded: Result<RunOutcome, Broken> = 'serve: loop {
            while let Some(outcome) = ready.remove(&(answered + 1)) {
                answered += 1;
                // A host's stop (DAT-002) ends the run at its turn: the
                // worker never gets that result, nor any after it.
                let outcome = match answer(outcome, answered) {
                    Ok(outcome) => outcome,
                    Err(broken) => {
                        if matches!(broken, Broken::Ended { .. }) {
                            self.cut_at(answered);
                        }
                        break 'serve Err(broken);
                    }
                };
                let result = HostMessage::Result {
                    seq: answered,
                    outcome,
                };
                match tokio::time::timeout_at(kill_at(), worker.channel.send(&result)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => break 'serve Err(Broken::from(error)),
                    Err(_) => break 'serve Err(Broken::Timeout),
                }
            }
            // While calls are out the host's deadline holds; while the worker
            // runs, it has a grace to report its own limit.
            let out = u64::from(self.calls) > answered;
            let message = tokio::select! {
                biased;
                Some((seq, outcome)) = outcomes.recv() => {
                    ready.insert(seq, outcome);
                    continue;
                }
                () = drive(&mut drivers), if !drivers.is_empty() => continue,
                // A wait for a person moves the deadline on (APP-005).
                () = expired(|| if out { deadline() } else { kill_at() }) => {
                    break 'serve Err(Broken::Timeout);
                }
                message = worker.channel.recv() => match message {
                    Ok(message) => message,
                    Err(error) => break 'serve Err(Broken::from(error)),
                },
            };
            match message {
                WorkerMessage::Log { stream, chunk } => {
                    begun = true;
                    // A compromised worker could log without end: the bytes
                    // count against the hard output cap (EXE-003).
                    self.logged += chunk.len();
                    if self.logged > MAX_LOG_BYTES {
                        break 'serve Err(Broken::Limit(
                            LimitKind::Output,
                            format!(
                                "the script printed more than {} MiB",
                                MAX_LOG_BYTES / (1024 * 1024)
                            ),
                        ));
                    }
                    if stream == Stream::Stdout {
                        self.output.push_str(&chunk);
                    }
                    host.output(stream, &chunk);
                }
                WorkerMessage::Call {
                    seq,
                    tool,
                    arguments,
                    position,
                } => {
                    begun = true;
                    let call = ToolCall {
                        seq,
                        tool,
                        arguments,
                        position,
                    };
                    match self.admit(vec![call], answered) {
                        Ok(admitted) => {
                            self.mark_printed(&admitted);
                            self.dispatch(admitted, host, &done, &mut drivers);
                        }
                        Err(broken) => break 'serve Err(broken),
                    }
                }
                WorkerMessage::Calls { calls } => {
                    begun = true;
                    match self.admit(calls, answered) {
                        Ok(admitted) => {
                            self.mark_printed(&admitted);
                            self.dispatch(admitted, host, &done, &mut drivers);
                        }
                        Err(broken) => break 'serve Err(broken),
                    }
                }
                // The output is the `log` chunks, then what the worker
                // printed after the last one.
                WorkerMessage::Done {
                    output,
                    value,
                    stats,
                } => {
                    let mut printed = std::mem::take(&mut self.output);
                    printed.push_str(&output);
                    break 'serve Ok(RunOutcome::Done {
                        output: printed,
                        value,
                        stats: self.stats(Some(stats)),
                    });
                }
                // A worker refuses a script too deep, or past a pre-scan
                // bound, before it runs any of it, so a `too_deep` or a
                // `past_bound` from a run that has begun is not a refusal:
                // the worker is wrong or compromised, and the run ends as a
                // violation, its calls reported, never as a script that was
                // not run (item 1 of the architect's read of #517; #518).
                WorkerMessage::Failed {
                    kind: kind @ (FailureKind::TooDeep | FailureKind::PastBound),
                    ..
                } if begun => {
                    let named = if kind == FailureKind::TooDeep {
                        "too_deep"
                    } else {
                        "past_bound"
                    };
                    break 'serve Err(Broken::Protocol(
                        violation(ViolationKind::Malformed),
                        format!(
                            "a `failed` of kind `{named}` after the run made a call or wrote output"
                        ),
                    ));
                }
                WorkerMessage::Failed {
                    kind,
                    message,
                    line,
                    partial_output,
                    limit,
                } => {
                    let mut printed = std::mem::take(&mut self.output);
                    printed.push_str(&partial_output);
                    break 'serve Ok(RunOutcome::Failed {
                        kind,
                        message,
                        line,
                        partial_output: printed,
                        stats: self.stats(None),
                        violation: None,
                        limit,
                        worker_out_of_memory: false,
                    });
                }
                other => {
                    break 'serve Err(Broken::Protocol(
                        violation(ViolationKind::Malformed),
                        format!("`{}` in the middle of a run", other.kind()),
                    ));
                }
            }
        };
        // The run's outcome is what the host decided, not what the worker
        // did first (I2 of the ruling on #291's race): an end or a halt the
        // host decided and has not sent yet wins over the ways the run would
        // conclude that [`ToolHost::ending`] lists.
        let Some(ending) = host.ending() else {
            return concluded;
        };
        let overridden = match (&ending, &concluded) {
            (_, Err(Broken::Ended { .. } | Broken::Halted(_) | Broken::Protocol(..))) => false,
            // A halt does not override a stop that came first in `seq`
            // order, nor the wall time.
            (Ending::Halt, Err(Broken::Stopped(_) | Broken::Timeout)) => false,
            _ => true,
        };
        if !overridden {
            return concluded;
        }
        // What the script printed stays its partial output.
        if let Ok(
            RunOutcome::Done { output, .. }
            | RunOutcome::Failed {
                partial_output: output,
                ..
            },
        ) = &concluded
        {
            self.output.clone_from(output);
        }
        let ended_at_wall_time = |ending: Ending, concluded| match ending {
            Ending::End(error) => Err(Broken::Ended {
                error,
                limit: Some(LimitKind::WallTime),
            }),
            _ => concluded,
        };
        if matches!(concluded, Err(Broken::Timeout)) {
            return ended_at_wall_time(ending, concluded);
        }
        // The host's outcomes, taken in `seq` order as the worker would
        // have had them, until the end or the halt: every call the host
        // sent before it is back and recorded first (N1 of the re-check of
        // #291). Nothing more is read from the worker or sent to it.
        let mut taken = answered;
        loop {
            while let Some(outcome) = ready.remove(&(taken + 1)) {
                taken += 1;
                match outcome {
                    ToolOutcome::End(error) => {
                        self.cut_at(taken);
                        return Err(Broken::Ended { error, limit: None });
                    }
                    ToolOutcome::Halt => return Err(Broken::Halted(taken)),
                    // An end certain before a stop's turn wins over it.
                    ToolOutcome::Stop(message) if matches!(ending, Ending::Halt) => {
                        return Err(Broken::Stopped(message));
                    }
                    _ => {}
                }
            }
            if drivers.is_empty() {
                // Every batch is over: what it sent is on `done` already.
                let mut more = false;
                while let Ok((seq, outcome)) = outcomes.try_recv() {
                    ready.insert(seq, outcome);
                    more = true;
                }
                if more {
                    continue;
                }
                return match ending {
                    Ending::End(error) => {
                        // The call that ended it is held behind one whose
                        // outcome never came: its end is still at that call.
                        let at = ready.iter().find_map(|(seq, outcome)| {
                            matches!(outcome, ToolOutcome::End(_)).then_some(*seq)
                        });
                        if let Some(at) = at {
                            self.cut_at(at);
                        }
                        Err(Broken::Ended { error, limit: None })
                    }
                    _ => concluded,
                };
            }
            tokio::select! {
                biased;
                Some((seq, outcome)) = outcomes.recv() => {
                    ready.insert(seq, outcome);
                }
                () = drive(&mut drivers) => {}
                () = expired(deadline) => return ended_at_wall_time(ending, Err(Broken::Timeout)),
            }
        }
    }

    /// Notes, for each call of a `call` or `calls` message that
    /// [`admit`](Self::admit) accepted, how much the script had printed
    /// when it sent the message: only for those, so a worker that is not
    /// ours cannot grow the map past what `admit` allows (N2 of the
    /// re-check of #291 at `da99bf61`).
    fn mark_printed(&mut self, admitted: &[Admitted]) {
        let printed = self.output.len();
        for call in admitted {
            let seq = match call {
                Admitted::Read(seq, _) => *seq,
                Admitted::Tool(call) => call.seq,
                // A call the executor refuses itself (#399) never reaches
                // the host, so it cannot end the run and needs no mark; and
                // since it does not count toward `max_calls`, marking it
                // would let the map grow past what `admit` allows.
                Admitted::Refused(..) => continue,
            };
            self.printed_at.insert(seq, printed);
        }
    }

    /// Cuts the output back to what the script had printed when it sent
    /// call `seq`, the one whose end ended the run (D1 of the architect's
    /// ruling on the replay of #291's ended runs). What the run does after
    /// it sent the call that ended it is not part of the run: the script
    /// may have printed on, catching an earlier result while calls were out,
    /// and a replay, which has every outcome at once, never runs that far.
    /// The same cut holds live and in a replay, so they print the same.
    fn cut_at(&mut self, seq: u64) {
        if let Some(&printed) = self.printed_at.get(&seq)
            && printed <= self.output.len()
            && self.output.is_char_boundary(printed)
        {
            self.output.truncate(printed);
        }
    }

    /// Checks the calls of one `call` or `calls` message before any goes
    /// out: each `seq` the next one (none reused, no gap), at most
    /// [`MAX_IN_FLIGHT`] out at once, each a name the run's stubs offer
    /// (`callgate.read_output` with the arguments the worker sends), and the
    /// tool calls within `calls_per_run`. A batch that would pass the limit
    /// ends the run, and none of it goes out (ruling 3 on #229). What passes
    /// is counted and returned with each tool's name mapped back.
    fn admit(&mut self, calls: Vec<ToolCall>, answered: u64) -> Result<Vec<Admitted>, Broken> {
        let request = self.request;
        let first = u64::from(self.calls) + 1;
        for (index, call) in calls.iter().enumerate() {
            let expected = first + u64::try_from(index).unwrap_or(u64::MAX);
            if call.seq != expected {
                return Err(Broken::Protocol(
                    Violation {
                        kind: ViolationKind::BadSeq,
                        seq: Some(call.seq),
                        name: Some(call.tool.clone()),
                        outside: None,
                    },
                    format!("call {} where call {expected} was next", call.seq),
                ));
            }
        }
        let count = u64::try_from(calls.len()).unwrap_or(u64::MAX);
        let out = u64::from(self.calls).saturating_sub(answered);
        if out.saturating_add(count) > MAX_IN_FLIGHT {
            return Err(Broken::Protocol(
                Violation {
                    kind: ViolationKind::BadSeq,
                    seq: calls.last().map(|call| call.seq),
                    name: None,
                    outside: None,
                },
                format!("more than {MAX_IN_FLIGHT} calls in flight at once"),
            ));
        }
        let mut admitted = Vec::with_capacity(calls.len());
        let mut tool_calls = 0u32;
        for call in calls {
            // callgate's own function: answered by the host, never a tool
            // (EXE-004).
            if call.tool == READ_OUTPUT {
                let Some(read) = OutputRead::from_arguments(&call.arguments) else {
                    return Err(Broken::Protocol(
                        Violation {
                            kind: ViolationKind::Malformed,
                            seq: Some(call.seq),
                            name: Some(call.tool),
                            outside: None,
                        },
                        "a `read_output` call with arguments the worker never sends".to_owned(),
                    ));
                };
                admitted.push(Admitted::Read(call.seq, read));
                continue;
            }
            let Some(name) = request.names.get(&call.tool) else {
                return Err(Broken::Protocol(
                    Violation {
                        kind: ViolationKind::UnknownName,
                        seq: Some(call.seq),
                        name: Some(call.tool),
                        outside: None,
                    },
                    "a call to a name the run's stubs do not offer".to_owned(),
                ));
            };
            // The keywords back to the tool's property names, with the
            // renaming the run's stubs were written with (#399): what the
            // host, the gate and the server get. Two that land on one
            // property are the script's `TypeError`; the host never sees
            // the call.
            let parameters = request
                .parameters
                .get(&call.tool)
                .map_or(&[][..], Vec::as_slice);
            let arguments = match callgate_proto::python::map_keywords(parameters, call.arguments) {
                Ok(arguments) => arguments,
                Err(property) => {
                    admitted.push(Admitted::Refused(
                        call.seq,
                        format!(
                            "{}() got multiple values for argument '{}'",
                            call.tool,
                            property.escape_default()
                        ),
                    ));
                    continue;
                }
            };
            tool_calls += 1;
            admitted.push(Admitted::Tool(BatchCall::new(
                call.seq,
                name.clone(),
                arguments,
                call.position,
            )));
        }
        // `[limits] calls_per_run`: no call past it is made, and the run
        // ends (EXE-003).
        if self.tool_calls.saturating_add(tool_calls) > request.max_calls {
            return Err(Broken::Limit(
                LimitKind::ToolCalls,
                format!("the script made more than {} tool calls", request.max_calls),
            ));
        }
        self.calls = self
            .calls
            .saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
        self.tool_calls += tool_calls;
        Ok(admitted)
    }

    /// Starts the admitted calls: each read of an output on its own, the tool
    /// calls as one batch the host decides as a whole (EXE-006). Each
    /// outcome comes back on `done`.
    fn dispatch<'h, H: ToolHost>(
        &self,
        admitted: Vec<Admitted>,
        host: &'h H,
        done: &mpsc::UnboundedSender<(u64, ToolOutcome)>,
        drivers: &mut Vec<Driver<'h>>,
    ) {
        let mut batch = Vec::new();
        for call in admitted {
            match call {
                Admitted::Read(seq, read) => {
                    let done = done.clone();
                    drivers.push(Box::pin(async move {
                        let outcome = host.read_output(seq, read).await;
                        let _ = done.send((seq, outcome));
                    }));
                }
                Admitted::Tool(call) => batch.push(call),
                Admitted::Refused(seq, message) => {
                    host.refused(seq);
                    let _ = done.send((seq, ToolOutcome::TypeError(message)));
                }
            }
        }
        if !batch.is_empty() {
            drivers.push(Box::pin(host.calls(batch, done.clone())));
        }
    }

    /// The outcome of a run whose worker stopped answering as it should.
    async fn broken(&mut self, worker: &mut Worker, broken: Broken) -> RunOutcome {
        let mut violation = None;
        let mut limit = None;
        let mut worker_out_of_memory = false;
        let (kind, message) = match broken {
            Broken::Ended { error, limit } => {
                return RunOutcome::Ended {
                    error,
                    partial_output: std::mem::take(&mut self.output),
                    stats: self.stats(None),
                    limit,
                };
            }
            Broken::Timeout => {
                limit = Some(LimitKind::WallTime);
                (
                    FailureKind::Limit,
                    format!(
                        "the script ran longer than {} ms",
                        self.request.limits.duration_ms
                    ),
                )
            }
            Broken::Limit(hit, message) => {
                limit = Some(hit);
                (FailureKind::Limit, message)
            }
            Broken::Stopped(message) => (FailureKind::Limit, message),
            // `drive` answers a halt itself; this is only its text.
            Broken::Halted(seq) => (
                FailureKind::Internal,
                format!("the host stopped the run at call {seq}"),
            ),
            Broken::Protocol(broke, reason) => {
                violation = Some(broke);
                (
                    FailureKind::Internal,
                    format!("the worker broke the protocol: {reason}"),
                )
            }
            Broken::Exited(reason) => match worker.exit_status().await {
                // Its allocator was refused or passed its ceiling, or the
                // address space refused a stack segment (#584): the worker
                // ran out of memory, whichever way.
                Some(status) if status.code() == Some(OOM_EXIT_CODE) => {
                    limit = Some(LimitKind::Memory);
                    worker_out_of_memory = true;
                    (
                        FailureKind::Limit,
                        format!(
                            "the script's worker ran out of memory (a memory limit of {} bytes)",
                            self.request.limits.memory_bytes
                        ),
                    )
                }
                Some(status) if status.signal() == Some(libc::SIGXCPU) => {
                    limit = Some(LimitKind::CpuTime);
                    (
                        FailureKind::Limit,
                        format!(
                            "the script used more than {} ms of CPU time",
                            self.request.cpu_ms
                        ),
                    )
                }
                Some(status) => (
                    FailureKind::Internal,
                    format!(
                        "the worker stopped ({status}): {reason}; {}",
                        worker.stderr().await
                    ),
                ),
                None => (
                    FailureKind::Internal,
                    format!("the worker stopped answering: {reason}"),
                ),
            },
        };
        RunOutcome::Failed {
            kind,
            message,
            line: None,
            partial_output: std::mem::take(&mut self.output),
            stats: self.stats(None),
            violation,
            limit,
            worker_out_of_memory,
        }
    }

    fn stats(&self, worker: Option<Stats>) -> RunStats {
        RunStats {
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
            calls: self.calls,
            peak_memory_bytes: worker.map(|stats| stats.peak_memory_bytes),
        }
    }
}

/// The worker a start task gave, or why there is none.
fn started_worker(
    started: Result<Result<Worker, ExecError>, tokio::task::JoinError>,
) -> Result<Worker, ExecError> {
    started.map_err(|e| {
        ExecError::WorkerStart(format!("start task: {}", join_error_text(e.is_panic())))
    })?
}

/// `future`'s output, if it finishes by `deadline()`. The deadline is read
/// again when it passes: a wait for a person's approval moves it on
/// (APP-005), and the future then has until the new one.
/// A batch of calls, or a read of an output, in flight: driven beside the
/// worker until its outcomes are all sent.
type Driver<'h> = Pin<Box<dyn Future<Output = ()> + Send + 'h>>;

/// A call admitted to go out.
enum Admitted {
    /// `callgate.read_output`, answered by the host.
    Read(u64, OutputRead),
    /// A tool call, its name mapped back to `server.tool` and its keywords
    /// to the tool's property names (#399).
    Tool(BatchCall),
    /// A call the executor refuses itself, with the script's `TypeError`:
    /// two of its keywords land on one property (#399).
    Refused(u64, String),
}

/// Polls every driver; ready when one of them finishes, which it drops.
fn drive<'a, 'h>(drivers: &'a mut Vec<Driver<'h>>) -> impl Future<Output = ()> + 'a {
    std::future::poll_fn(move |cx| {
        let before = drivers.len();
        drivers.retain_mut(|driver| driver.as_mut().poll(cx).is_pending());
        if drivers.len() < before {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
}

/// Ready once `deadline` has passed and not moved on: it is read again when
/// it passes, so a wait for a person that moved it on (APP-005) gives the
/// run until the new one.
async fn expired(deadline: impl Fn() -> tokio::time::Instant) {
    loop {
        let at = deadline();
        tokio::time::sleep_until(at).await;
        if deadline() <= at {
            return;
        }
    }
}

/// `future`'s value, or `None` once [`expired`] says `deadline` passed.
#[cfg(test)]
async fn within<T>(
    deadline: impl Fn() -> tokio::time::Instant,
    future: impl Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        value = future => Some(value),
        () = expired(deadline) => None,
    }
}

#[cfg(test)]
mod tests {
    /// APP-005: a call's deadline is read again when it passes, so a wait
    /// for a person that moved it on gives the call until the new one; a
    /// deadline that did not move ends the call.
    #[tokio::test]
    async fn app_005_a_pause_moves_the_deadline_on() {
        use std::time::Duration;

        let start = tokio::time::Instant::now();
        // The whole wait is a pause, as while a person decides: the
        // deadline is always 50 ms past now.
        let deadline = || start + Duration::from_millis(50) + start.elapsed();
        let waiting = async {
            tokio::time::sleep(Duration::from_millis(300)).await;
            "answered"
        };
        assert_eq!(within(deadline, waiting).await, Some("answered"));

        let unpaused = || start + Duration::from_millis(50);
        let slow = tokio::time::sleep(Duration::from_secs(5));
        assert_eq!(within(unpaused, slow).await, None);
    }

    /// #43 (the tester's point on #174): a `JoinError`'s `Display` carries a
    /// panic's payload, which the panic hook never sees, so the error a
    /// start task's panic becomes shows only fixed text, never the payload.
    #[tokio::test]
    async fn crd_003_a_start_task_panic_shows_only_fixed_text() {
        let task = tokio::spawn(async {
            if std::hint::black_box(true) {
                panic!("tok-JOIN-canary-secret");
            }
            Err::<Worker, ExecError>(ExecError::WorkerStart(String::new()))
        });
        let joined = task.await;
        let Err(error) = started_worker(joined) else {
            panic!("a start task that panicked gave a worker");
        };
        let shown = error.to_string();
        assert!(!shown.contains("canary"), "{shown}");
        assert_eq!(
            shown,
            "the worker did not start: start task: the task panicked"
        );
    }

    use std::path::PathBuf;

    use callgate_proto::errors::{ErrorCode, ModelError};
    use callgate_proto::{Language, Limits, Position};
    use serde_json::{Map, Value, json};

    use super::*;
    use crate::executor::DEFAULT_LIMITS;

    /// Finding 12 on #241: `approval_expired` reaches the worker as its own
    /// wire kind, as runtime.md lists it; the worker raises
    /// `PermissionError` for it, as for `denied`.
    #[test]
    fn app_003_approval_expired_keeps_its_wire_kind() {
        for (code, kind) in [
            (ErrorCode::ApprovalExpired, CallErrorKind::ApprovalExpired),
            (ErrorCode::Denied, CallErrorKind::Denied),
            (ErrorCode::ApprovalUnavailable, CallErrorKind::Denied),
            (ErrorCode::Timeout, CallErrorKind::Timeout),
        ] {
            let outcome = wire(ToolOutcome::Error(ModelError::new(
                code,
                "the call was refused",
                "a reason",
                "a next step",
            )));
            let CallOutcome::Error { kind: wired, .. } = outcome else {
                panic!("{code:?} is an error on the wire");
            };
            assert_eq!(wired, kind, "{code:?}");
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

    /// The architect's ruling on the tester's L finding on #396
    /// (`178378a6`): a checkout dropped while it starts a worker takes its
    /// count back and wakes a checkout that waits for that slot, which then
    /// starts a worker itself, with no other event. The pool of one starts
    /// with a copy of the real worker, and that worker leaves it with no
    /// replacement. The copy's path then holds a program that never says
    /// `ready`, so the first checkout's start stays pending (up to
    /// `READY_LIMIT`, 10 s) while the second waits. The real worker is put
    /// back before the first is dropped. Before, the first's `starting` was
    /// never taken back and the second waited for good.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn app_006_a_checkout_dropped_mid_start_wakes_one_waiting_for_its_slot() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("callgate-worker");
        let put = |content: &[u8]| {
            let next = dir.path().join("next");
            std::fs::write(&next, content).expect("write the worker");
            std::fs::set_permissions(&next, std::fs::Permissions::from_mode(0o755))
                .expect("make it executable");
            std::fs::rename(&next, &path).expect("replace the worker");
        };
        let real = std::fs::read(worker_path()).expect("the worker binary");
        put(&real);
        let root = tempfile::tempdir().expect("scratch root");
        let pool = WorkerPool::start(Sandbox::new(&path).scratch_root(root.path()), 1)
            .await
            .expect("the pool");
        // Its one worker leaves, dropped where no runtime runs, so no
        // replacement starts.
        let mut only = pool.checkout().await.expect("a worker");
        only.discard(Kill::Stopped);
        std::thread::spawn(move || drop(only))
            .join()
            .expect("dropped");
        assert_eq!(pool.metrics().idle + pool.metrics().busy, 0);
        put(b"#!/bin/sh\nexec /bin/sleep 30\n");

        let first = tokio::spawn({
            let pool = pool.clone();
            async move { pool.checkout().await.map(drop) }
        });
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while pool.metrics().starting == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the first checkout never started a worker"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let second = tokio::spawn({
            let pool = pool.clone();
            async move { pool.checkout().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !second.is_finished(),
            "the second did not wait for the slot"
        );
        assert!(
            !first.is_finished(),
            "the first's start did not stay pending"
        );
        put(&real);
        first.abort();
        assert!(first.await.is_err_and(|e| e.is_cancelled()));

        let got = tokio::time::timeout(Duration::from_secs(8), second)
            .await
            .expect("the second checkout was never woken")
            .expect("the task")
            .expect("a worker");
        let metrics = pool.metrics();
        assert_eq!((metrics.busy, metrics.starting), (1, 0), "{metrics:?}");
        drop(got);
    }

    async fn pool(size: usize) -> (WorkerPool, tempfile::TempDir) {
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start(sandbox, size).await.expect("the pool");
        (pool, root)
    }

    /// A call the host got: its sequence number, tool, arguments and place.
    type Call = (u64, String, Map<String, Value>, Position);

    /// Answers `repo.list_issues` with two issues and denies anything else.
    #[derive(Default)]
    struct Host {
        calls: Mutex<Vec<Call>>,
        output: Mutex<String>,
    }

    impl ToolHost for Host {
        async fn call(
            &self,
            seq: u64,
            tool: &str,
            arguments: Map<String, Value>,
            position: Position,
        ) -> ToolOutcome {
            self.calls
                .lock()
                .expect("calls")
                .push((seq, tool.to_owned(), arguments, position));
            if tool == "repo.list-issues" {
                ToolOutcome::Result(json!({"issues": [1, 2]}))
            } else {
                ToolOutcome::Error(ModelError::new(
                    ErrorCode::Denied,
                    format!("{tool} is denied."),
                    "Policy denies it.",
                    "Ask the user.",
                ))
            }
        }

        fn output(&self, stream: Stream, chunk: &str) {
            if stream == Stream::Stdout {
                self.output.lock().expect("output").push_str(chunk);
            }
        }
    }

    const STUBS: &str = "# server: repo · 2 tools\n\
                         def list_issues(*, owner: str) -> Any: ...\n\
                         def delete_repo(*, name: str) -> Any: ...\n";

    fn names() -> Vec<(String, String)> {
        vec![
            ("repo.list_issues".into(), "repo.list-issues".into()),
            ("repo.delete_repo".into(), "repo.delete-repo".into()),
        ]
    }

    /// Stores one output, `out_a`, and answers `read_output` from it.
    #[derive(Default)]
    struct Reader {
        reads: Mutex<Vec<(u64, OutputRead)>>,
    }

    impl ToolHost for Reader {
        async fn call(
            &self,
            _: u64,
            tool: &str,
            _: Map<String, Value>,
            _: Position,
        ) -> ToolOutcome {
            ToolOutcome::Error(ModelError::new(
                ErrorCode::Denied,
                format!("{tool} is denied."),
                "Policy denies it.",
                "Ask the user.",
            ))
        }

        fn output(&self, _: Stream, _: &str) {}

        async fn read_output(&self, seq: u64, read: OutputRead) -> ToolOutcome {
            self.reads.lock().expect("reads").push((seq, read.clone()));
            let text = "abcdefgh";
            let start = usize::try_from(read.offset)
                .unwrap_or(usize::MAX)
                .min(text.len());
            let end = start
                .saturating_add(usize::try_from(read.limit).unwrap_or(usize::MAX))
                .min(text.len());
            ToolOutcome::Result(json!(&text[start..end]))
        }
    }

    #[tokio::test]
    async fn exe_004_read_output_is_answered_by_the_host() {
        let (pool, _root) = pool(1).await;
        let host = Reader::default();
        let code = "import callgate\n\
                    print(callgate.read_output('out_a', 2, limit=3))\n\
                    print(callgate.read_output(handle='out_a'))\n\
                    try:\n    repo.list_issues(owner='o')\n\
                    except PermissionError:\n    print('denied')\n";
        let request = RunRequest::new("run-r", Language::Python, code).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Done { output, stats, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "cde\nabcdefgh\ndenied\n");
        // One sequence for reads and calls, as the worker numbers them.
        assert_eq!(stats.calls, 3);
        assert_eq!(
            *host.reads.lock().expect("reads"),
            [
                (1, OutputRead::new("out_a", 2, 3)),
                (2, OutputRead::new("out_a", 0, 65536)),
            ]
        );

        // A host that stores no outputs answers `unknown_handle`.
        let host = Host::default();
        let code = "try:\n    callgate.read_output('out_a')\n\
                    except RuntimeError as e:\n    print(str(e).split(':')[0])\n";
        let request = RunRequest::new("run-u", Language::Python, code).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Done { output, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "unknown_handle\n");
        assert!(
            host.calls.lock().expect("calls").is_empty(),
            "a read became a tool call"
        );
    }

    #[tokio::test]
    async fn exe_004_reads_do_not_count_against_max_calls() {
        let (pool, _root) = pool(1).await;
        let host = Reader::default();
        let code = "for _ in range(5):\n    callgate.read_output('out_a')\n\
                    try:\n    repo.list_issues(owner='o')\n\
                    except PermissionError:\n    print('called')\n";
        let request = RunRequest::new("run-m", Language::Python, code)
            .tools(STUBS, names())
            .max_calls(1);
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Done { output, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "called\n");
        assert_eq!(host.reads.lock().expect("reads").len(), 5);
    }

    #[test]
    fn exe_004_a_read_request_has_exactly_its_three_arguments() {
        let read = |value: Value| OutputRead::from_arguments(value.as_object().expect("object"));
        assert_eq!(
            read(json!({"handle": "out_a", "offset": 1, "limit": 2})),
            Some(OutputRead::new("out_a", 1, 2))
        );
        for wrong in [
            json!({"handle": "out_a", "offset": 1}),
            json!({"handle": "out_a", "offset": 1, "limit": 2, "x": 3}),
            json!({"handle": 7, "offset": 1, "limit": 2}),
            json!({"handle": "out_a", "offset": -1, "limit": 2}),
            json!({"handle": "out_a", "offset": 1, "limit": 2.5}),
            json!({"handle": "h".repeat(129), "offset": 1, "limit": 2}),
        ] {
            assert_eq!(read(wrong.clone()), None, "{wrong}");
        }
    }

    #[tokio::test]
    async fn exe_002_a_script_calls_tools_by_their_server_names() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        let code = "issues = repo.list_issues(owner=\"acme\")\n\
                    print(len(issues[\"issues\"]))\n\
                    try:\n    repo.delete_repo(name=\"site\")\n\
                    except PermissionError as e:\n    print(\"denied\")\n";
        let request = RunRequest::new("run-1", Language::Python, code).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Done { output, stats, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "2\ndenied\n");
        assert_eq!(*host.output.lock().expect("output"), output);
        assert_eq!(stats.calls, 2);
        let calls = host.calls.lock().expect("calls").clone();
        assert_eq!(
            calls,
            [
                (
                    1,
                    "repo.list-issues".to_owned(),
                    json!({"owner": "acme"})
                        .as_object()
                        .expect("object")
                        .clone(),
                    Position {
                        line: 1,
                        column: 10
                    }
                ),
                (
                    2,
                    "repo.delete-repo".to_owned(),
                    json!({"name": "site"}).as_object().expect("object").clone(),
                    Position { line: 4, column: 5 }
                ),
            ]
        );
    }

    #[tokio::test]
    async fn exe_002_the_clock_is_frozen_at_the_runs_start() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        let code = "import time\nfrom datetime import datetime, timezone\n\
                    t = time.time()\ntime.sleep(3)\n\
                    [t, time.time(), datetime.now(timezone.utc).isoformat()]";
        let request = RunRequest::new("run-1", Language::Python, code).clock_ms(1_793_606_400_250);
        let started = Instant::now();
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(started.elapsed() < Duration::from_secs(2), "sleep waited");
        let RunOutcome::Done { value, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(
            value,
            json!([
                1_793_606_400.25,
                1_793_606_400.25,
                "2026-11-02T08:00:00.250000+00:00"
            ])
        );
    }

    #[tokio::test]
    async fn exe_002_a_worker_that_hits_a_limit_is_replaced() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        let limits = Limits {
            duration_ms: 200,
            ..DEFAULT_LIMITS
        };
        let request =
            RunRequest::new("run-1", Language::Python, "while True:\n    pass\n").limits(limits);
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(
            matches!(
                &outcome,
                RunOutcome::Failed {
                    kind: FailureKind::Limit,
                    ..
                }
            ),
            "{outcome:?}"
        );
        // The pool still serves runs, on a fresh worker.
        let request = RunRequest::new("run-2", Language::Python, "1 + 1");
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(
            matches!(&outcome, RunOutcome::Done { value, .. } if *value == json!(2)),
            "{outcome:?}"
        );
    }

    /// Answers every call after 5 s.
    struct SlowHost;

    impl ToolHost for SlowHost {
        async fn call(&self, _: u64, _: &str, _: Map<String, Value>, _: Position) -> ToolOutcome {
            tokio::time::sleep(Duration::from_secs(5)).await;
            ToolOutcome::Result(Value::Null)
        }

        fn output(&self, _: Stream, _: &str) {}
    }

    #[tokio::test]
    async fn exe_002_wall_time_counts_the_time_in_tool_calls() {
        let (pool, _root) = pool(1).await;
        let limits = Limits {
            duration_ms: 300,
            ..DEFAULT_LIMITS
        };
        let request = RunRequest::new(
            "run-1",
            Language::Python,
            "print(\"before\")\nrepo.list_issues(owner=\"a\")\nprint(\"after\")",
        )
        .tools(STUBS, names())
        .limits(limits);
        let started = Instant::now();
        let outcome = pool.run(request, &SlowHost).await.expect("ran");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        match outcome {
            RunOutcome::Failed {
                kind: FailureKind::Limit,
                partial_output,
                ..
            } => assert_eq!(partial_output, "before\n"),
            other => panic!("{other:?}"),
        }
        assert_eq!(pool.metrics().killed_limit, 1);
    }

    /// The run's end at its second call (APP-008), or its halt there
    /// (APP-006), decided from the start ([`ToolHost::ending`]): a batch's
    /// first call fails at once, and its second is out for `out` (never
    /// back for `None`) and comes back as the end or the halt.
    struct Pending {
        out: Option<Duration>,
        halts: bool,
        back: std::sync::atomic::AtomicBool,
    }

    impl Pending {
        fn new(out: Option<Duration>) -> Self {
            Self {
                out,
                halts: false,
                back: std::sync::atomic::AtomicBool::new(false),
            }
        }

        fn halting(out: Duration) -> Self {
            Self {
                halts: true,
                ..Self::new(Some(out))
            }
        }

        fn end() -> ModelError {
            ModelError::new(
                ErrorCode::TooManyDenials,
                "The run was stopped.",
                "Too many denials.",
                "Ask the user.",
            )
        }
    }

    impl ToolHost for Pending {
        async fn call(
            &self,
            _: u64,
            tool: &str,
            _: Map<String, Value>,
            _: Position,
        ) -> ToolOutcome {
            ToolOutcome::Error(ModelError::new(
                ErrorCode::Denied,
                format!("{tool} is denied."),
                "Policy denies it.",
                "Ask the user.",
            ))
        }

        async fn calls(
            &self,
            calls: Vec<BatchCall>,
            done: tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
        ) {
            for call in calls {
                if call.seq == 1 {
                    let outcome = self
                        .call(1, &call.tool, call.arguments, call.position)
                        .await;
                    let _ = done.send((1, outcome));
                    continue;
                }
                match self.out {
                    Some(out) => tokio::time::sleep(out).await,
                    None => std::future::pending::<()>().await,
                }
                self.back.store(true, std::sync::atomic::Ordering::SeqCst);
                let outcome = if self.halts {
                    ToolOutcome::Halt
                } else {
                    ToolOutcome::End(Self::end())
                };
                let _ = done.send((call.seq, outcome));
            }
        }

        fn output(&self, _: Stream, _: &str) {}

        fn ending(&self) -> Option<Ending> {
            Some(if self.halts {
                Ending::Halt
            } else {
                Ending::End(Self::end())
            })
        }
    }

    /// The script catches the first call's error and finishes while the
    /// second is out.
    const CAUGHT: &str = "import asyncio\n\
                          try:\n\
                          \x20   await asyncio.gather(repo.delete_repo(name='a'), \
                          repo.list_issues(owner='b'))\n\
                          except Exception:\n\
                          \x20   print('caught')\n";

    #[tokio::test]
    async fn app_008_a_run_whose_end_is_pending_ends_there_once_its_calls_are_back() {
        // I2 of the ruling on #291's race: the worker's `done` comes first,
        // and the run still ends with the host's end, once the call out is
        // back.
        let (pool, _root) = pool(1).await;
        let host = Pending::new(Some(Duration::from_millis(300)));
        let request = RunRequest::new("run-p", Language::Python, CAUGHT).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Ended {
            error,
            partial_output,
            limit,
            ..
        } = outcome
        else {
            panic!("{outcome:?}");
        };
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        assert_eq!(limit, None);
        // D1 of the ruling on #291's replay: the run's output is what the
        // script had printed when it sent the call that ended it (#2,
        // gathered with #1 before anything was printed). Its `print` in the
        // handler came after, and is not part of the run.
        assert_eq!(
            partial_output, "",
            "what the script printed after the ending call was sent is dropped"
        );
        assert!(
            host.back.load(std::sync::atomic::Ordering::SeqCst),
            "the call out was dropped"
        );
        assert_eq!(pool.metrics().killed_limit, 1);
    }

    #[tokio::test]
    async fn app_008_a_run_whose_halt_is_pending_halts_there_once_its_calls_are_back() {
        // The halt's form of the race: the worker's `done` comes first, and
        // the run still halts at the call the host stopped it at.
        let (pool, _root) = pool(1).await;
        let host = Pending::halting(Duration::from_millis(300));
        let request = RunRequest::new("run-h", Language::Python, CAUGHT).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(
            matches!(outcome, RunOutcome::Stopped { seq: 2, .. }),
            "{outcome:?}"
        );
        assert!(host.back.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(pool.metrics().killed_stopped, 1);
    }

    /// D1's cut at the two other places an `End` is taken (the tester, on
    /// #291's re-check at `da99bf61`): a host whose end is decided from the
    /// start, and whose calls come back as `back` says: the outcome and
    /// after how long, or never (`None`), the batch still ending.
    struct Ends {
        back: fn(u64) -> Option<(Duration, ToolOutcome)>,
    }

    impl ToolHost for Ends {
        async fn call(
            &self,
            seq: u64,
            tool: &str,
            _: Map<String, Value>,
            _: Position,
        ) -> ToolOutcome {
            match (self.back)(seq) {
                Some((after, outcome)) => {
                    tokio::time::sleep(after).await;
                    outcome
                }
                None => ToolOutcome::Error(ModelError::new(
                    ErrorCode::Denied,
                    format!("{tool} is denied."),
                    "Policy denies it.",
                    "Ask the user.",
                )),
            }
        }

        async fn calls(
            &self,
            calls: Vec<BatchCall>,
            done: tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
        ) {
            for call in calls {
                if let Some((after, outcome)) = (self.back)(call.seq) {
                    tokio::time::sleep(after).await;
                    let _ = done.send((call.seq, outcome));
                }
            }
        }

        fn output(&self, _: Stream, _: &str) {}

        fn ending(&self) -> Option<Ending> {
            Some(Ending::End(Pending::end()))
        }
    }

    fn denied() -> ToolOutcome {
        ToolOutcome::Error(ModelError::new(
            ErrorCode::Denied,
            "denied.",
            "Policy denies it.",
            "Ask the user.",
        ))
    }

    #[tokio::test]
    async fn app_008_an_end_taken_at_its_turn_cuts_what_was_printed_after_its_call() {
        // D1, the end taken at its turn in the serve loop: the script
        // catches #1's denial while #2 (the end) is out, prints, and waits
        // on #3, whose result is held behind #2. When #2 is back, the run
        // ends there, and its output is what the script had printed when it
        // sent #2: nothing.
        const AFTER: &str = "import asyncio\n\
                             try:\n\
                             \x20   await asyncio.gather(repo.delete_repo(name='a'), \
                             repo.list_issues(owner='b'))\n\
                             except Exception:\n\
                             \x20   print('caught')\n\
                             print(repo.list_issues(owner='c'))\n";
        let (pool, _root) = pool(1).await;
        let host = Ends {
            back: |seq| match seq {
                1 | 3 => Some((Duration::ZERO, denied())),
                _ => Some((Duration::from_millis(300), ToolOutcome::End(Pending::end()))),
            },
        };
        let request = RunRequest::new("run-t", Language::Python, AFTER).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Ended {
            error,
            partial_output,
            limit,
            ..
        } = outcome
        else {
            panic!("{outcome:?}");
        };
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        assert_eq!(limit, None);
        assert_eq!(
            partial_output, "",
            "what was printed after #2 was sent is kept"
        );
    }

    #[tokio::test]
    async fn app_008_an_end_held_behind_a_call_that_never_came_back_cuts_at_its_call() {
        // D1, the end held behind a call whose outcome never came: [#1
        // denied, #2 never back, #3 the end]. The script catches #1's
        // denial, prints, and finishes; every batch is over, and #3's end
        // is still behind #2. The run ends at #3, and its output is what
        // the script had printed when it sent #3: nothing.
        const HELD: &str = "import asyncio\n\
                            try:\n\
                            \x20   await asyncio.gather(repo.delete_repo(name='a'), \
                            repo.list_issues(owner='b'), repo.list_issues(owner='c'))\n\
                            except Exception:\n\
                            \x20   print('caught')\n";
        let (pool, _root) = pool(1).await;
        let host = Ends {
            back: |seq| match seq {
                1 => Some((Duration::ZERO, denied())),
                2 => None,
                _ => Some((Duration::ZERO, ToolOutcome::End(Pending::end()))),
            },
        };
        let request = RunRequest::new("run-n", Language::Python, HELD).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Ended {
            error,
            partial_output,
            limit,
            ..
        } = outcome
        else {
            panic!("{outcome:?}");
        };
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        assert_eq!(limit, None);
        assert_eq!(
            partial_output, "",
            "what was printed after #3 was sent is kept"
        );
    }

    #[tokio::test]
    async fn app_008_a_pending_end_at_the_wall_time_ends_the_run_with_that_limit() {
        // The call out never comes back: at the wall time the run ends with
        // the host's end, and the wall time as its limit.
        let (pool, _root) = pool(1).await;
        let host = Pending::new(None);
        let limits = Limits {
            duration_ms: 300,
            ..DEFAULT_LIMITS
        };
        let request = RunRequest::new("run-w", Language::Python, CAUGHT)
            .tools(STUBS, names())
            .limits(limits);
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Ended { error, limit, .. } = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        assert_eq!(limit, Some(LimitKind::WallTime));
        assert!(!host.back.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Ends the run at its second call (APP-008's `denials_per_run`).
    #[derive(Default)]
    struct Ender {
        calls: Mutex<u64>,
    }

    impl ToolHost for Ender {
        async fn call(
            &self,
            _: u64,
            tool: &str,
            _: Map<String, Value>,
            _: Position,
        ) -> ToolOutcome {
            let mut calls = self.calls.lock().expect("calls");
            *calls += 1;
            let error = ModelError::new(
                ErrorCode::Denied,
                format!("{tool} is denied."),
                "Policy denies it.",
                "Ask the user.",
            );
            if *calls == 2 {
                ToolOutcome::End(ModelError::new(
                    ErrorCode::TooManyDenials,
                    "The run was stopped.",
                    "Too many denials.",
                    "Ask the user.",
                ))
            } else {
                ToolOutcome::Error(error)
            }
        }

        fn output(&self, _: Stream, _: &str) {}
    }

    #[tokio::test]
    async fn app_008_a_run_the_host_ends_stops_its_worker_and_the_script_cannot_catch_it() {
        let (pool, _root) = pool(1).await;
        let host = Ender::default();
        // The script catches every error, and would print and call again.
        let code = "for i in range(5):\n    print('try', i)\n    try:\n        repo.delete_repo(name='x')\n    except Exception:\n        print('caught', i)\n";
        let request = RunRequest::new("run-e", Language::Python, code).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Ended {
            error,
            partial_output,
            stats,
            limit,
        } = outcome
        else {
            panic!("{outcome:?}");
        };
        assert_eq!(error.code(), ErrorCode::TooManyDenials);
        // Ended at its call's turn (`answer`), not at the wall time (F7 of
        // the review of the race fixes on #291).
        assert_eq!(limit, None);
        // The first denial was caught; the second call ended the run before
        // the script heard of it.
        assert_eq!(partial_output, "try 0\ncaught 0\ntry 1\n");
        assert_eq!(stats.calls, 2);
        assert_eq!(
            *host.calls.lock().expect("calls"),
            2,
            "a call after the end"
        );
        // Stopped mid-script, as past a limit: never returned to the pool.
        assert_eq!(pool.metrics().killed_limit, 1);
        // The pool still serves the next run.
        let next =
            RunRequest::new("run-f", Language::Python, "print('next')").tools(STUBS, names());
        let RunOutcome::Done { output, .. } = pool.run(next, &Host::default()).await.expect("ran")
        else {
            panic!("the next run did not finish");
        };
        assert_eq!(output, "next\n");
    }

    #[tokio::test]
    async fn exe_002_a_call_the_run_does_not_map_is_an_internal_failure() {
        // The stubs offer a function the names table does not map: the
        // worker's `call` cannot be routed, and the worker is replaced.
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        let request = RunRequest::new("run-1", Language::Python, "repo.list_issues(owner=\"a\")")
            .tools(STUBS, Vec::new());
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(
            matches!(
                &outcome,
                RunOutcome::Failed {
                    kind: FailureKind::Internal,
                    ..
                }
            ),
            "{outcome:?}"
        );
        assert!(host.calls.lock().expect("calls").is_empty());
        let outcome = pool
            .run(RunRequest::new("run-2", Language::Python, "2"), &host)
            .await
            .expect("ran");
        assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");
    }

    /// L of the architect's review of #396 at `721a8899`: a run that gives
    /// up waiting for a worker while the pool is starting one for it leaves
    /// the pool able to start workers. `run_started_by` drops its checkout
    /// when `give_up` ends; dropped inside `start_worker`, the start it
    /// counted in `starting` must not stay counted, or `live()` stays one
    /// over and a pool of one never starts a worker again.
    #[tokio::test]
    async fn app_006_a_give_up_during_a_worker_start_keeps_the_pools_slot() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        // The one worker goes, so the next checkout starts one. Dropped on
        // a thread with no runtime, it starts no replacement in the
        // background: the checkout below starts the worker itself.
        let mut pooled = pool.checkout().await.expect("checkout");
        pooled.discard(Kill::Crash);
        std::thread::spawn(move || drop(pooled))
            .join()
            .expect("the worker dropped");
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.starting),
            (0, 0, 0),
            "{metrics:?}"
        );
        let request = RunRequest::new("run-given-up", Language::Python, "x = 1\nx");
        let outcome = pool
            .run_started_by(request, &host, tokio::time::sleep(Duration::from_millis(1)))
            .await
            .expect("no error");
        assert!(
            outcome.is_none(),
            "the worker started within 1 ms, so the give-up did not land in its start"
        );
        let metrics = pool.metrics();
        assert_eq!(
            metrics.starting, 0,
            "a start the give-up dropped is still counted: {metrics:?}"
        );
        let request = RunRequest::new("run-after", Language::Python, "x = 1\nx");
        let ran = tokio::time::timeout(Duration::from_secs(30), pool.run(request, &host)).await;
        let outcome = ran
            .unwrap_or_else(|_| panic!("no worker in 30 s after a give-up: {:?}", pool.metrics()))
            .expect("ran");
        assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");
    }

    /// Finding 3 of the architect's read of #396 at `178378a6` (8009769789):
    /// once `give_up` has ended, `run_started_by` takes no worker, even a
    /// free one. A pool of one with its worker idle and a `give_up` already
    /// ended: the run does not start, and the worker stays idle and unused.
    /// It holds at `178378a6` by reading (the `select!` is biased to
    /// `give_up`); the test keeps it.
    #[tokio::test]
    async fn app_006_a_free_worker_past_give_up_is_not_taken() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        let before = pool.metrics();
        assert_eq!(
            (before.idle, before.busy, before.starting),
            (1, 0, 0),
            "{before:?}"
        );
        let request = RunRequest::new("run-past", Language::Python, "print('ran')");
        let outcome = pool
            .run_started_by(request, &host, std::future::ready(()))
            .await
            .expect("no error");
        assert!(
            outcome.is_none(),
            "a run started past its give-up: {outcome:?}"
        );
        let after = pool.metrics();
        assert_eq!(
            (after.idle, after.busy, after.starting),
            (1, 0, 0),
            "{after:?}"
        );
        assert_eq!(after.started, before.started, "{after:?}");
        assert!(
            host.output.lock().expect("output").is_empty(),
            "the script ran"
        );
    }

    #[tokio::test]
    async fn exe_002_workers_are_recycled_after_max_runs() {
        let (pool, _root) = pool(1).await;
        let host = Host::default();
        for run in 0..=MAX_RUNS + 1 {
            let request = RunRequest::new(format!("run-{run}"), Language::Python, "x = 1\nx");
            let outcome = pool.run(request, &host).await.expect("ran");
            assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");
        }
        let metrics = pool.metrics();
        assert_eq!(metrics.recycled, 1, "{metrics:?}");
        assert_eq!(metrics.started, 2, "{metrics:?}");
        assert_eq!((metrics.idle, metrics.busy, metrics.starting), (1, 0, 0));
    }

    /// Halts the run at its first call (APP-006: a run suspended for
    /// approval), and answers every later run's calls.
    #[derive(Default)]
    struct Stopper {
        stopped: std::sync::atomic::AtomicBool,
    }

    impl ToolHost for Stopper {
        async fn call(&self, _: u64, _: &str, _: Map<String, Value>, _: Position) -> ToolOutcome {
            if self.stopped.swap(true, std::sync::atomic::Ordering::SeqCst) {
                ToolOutcome::Result(json!("pong"))
            } else {
                ToolOutcome::Halt
            }
        }

        fn output(&self, _: Stream, _: &str) {}
    }

    /// APP-006 criterion 3: a run the host halts at a call ends `Stopped`
    /// at that call, its worker killed and replaced, so a pool of one
    /// serves the next run.
    #[tokio::test]
    async fn app_006_a_stopped_run_gives_its_worker_back() {
        let (pool, _root) = pool(1).await;
        let host = Stopper::default();
        let code = "print('before')\nrepo.list_issues(owner='a')\nprint('after')\n";
        let request = RunRequest::new("run-1", Language::Python, code).tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Stopped { seq, stats } = outcome else {
            panic!("not stopped: {outcome:?}");
        };
        assert_eq!((seq, stats.calls), (1, 1));
        let request = RunRequest::new(
            "run-2",
            Language::Python,
            "print(repo.list_issues(owner='a'))",
        )
        .tools(STUBS, names());
        let outcome = pool.run(request, &host).await.expect("ran");
        let RunOutcome::Done { output, .. } = outcome else {
            panic!("the next run did not run: {outcome:?}");
        };
        assert_eq!(output.trim(), "pong");
        let metrics = pool.metrics();
        assert_eq!(metrics.killed_stopped, 1, "{metrics:?}");
        assert_eq!(metrics.busy, 0, "{metrics:?}");
    }

    #[tokio::test]
    async fn exe_002_metrics_count_kills_by_reason() {
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(2).max_runs(3))
            .await
            .expect("the pool");
        let metrics = pool.metrics();
        assert_eq!((metrics.size, metrics.idle, metrics.started), (2, 2, 2));
        let host = Host::default();
        let limited = Limits {
            recursion_depth: 50,
            ..DEFAULT_LIMITS
        };
        let request = RunRequest::new("run-1", Language::Python, "def f(n): return f(n + 1)\nf(0)")
            .limits(limited);
        let outcome = pool.run(request, &host).await.expect("ran");
        assert!(
            matches!(
                &outcome,
                RunOutcome::Failed {
                    kind: FailureKind::Limit,
                    ..
                }
            ),
            "{outcome:?}"
        );
        let request = RunRequest::new("run-2", Language::Python, "repo.list_issues(owner=\"a\")")
            .tools(STUBS, Vec::new());
        pool.run(request, &host).await.expect("ran");
        // Two replacements start in the background; a checkout waits for one.
        drop(pool.checkout().await.expect("a worker"));
        let metrics = pool.metrics();
        assert_eq!(metrics.killed_limit, 1, "{metrics:?}");
        assert_eq!(metrics.killed_protocol, 1, "{metrics:?}");
        assert_eq!(metrics.busy, 0, "{metrics:?}");
        assert!(metrics.last_start > Duration::ZERO, "{metrics:?}");
    }

    /// #584, the reviewer's finding 2 (8130507018): a pool refuses a run
    /// whose memory limit is above the one its workers were started for,
    /// before it takes a worker. Without that, the worker would refuse the
    /// `start` itself, and the host would count it as a broken worker. A run
    /// at the limit runs on the same worker.
    #[tokio::test]
    async fn exe_003_a_run_above_the_pools_memory_limit_is_refused_before_a_worker_is_taken() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let host = Host::default();
        let above = Limits {
            memory_bytes: 64 * MIB + 1,
            ..DEFAULT_LIMITS
        };
        let refused = pool
            .run(
                RunRequest::new("run-1", Language::Python, "print(1)").limits(above),
                &host,
            )
            .await;
        assert!(
            matches!(
                refused,
                Err(ExecError::MemoryAbovePool {
                    memory_bytes,
                    memory_mb: 64,
                }) if memory_bytes == 64 * MIB + 1
            ),
            "{refused:?}"
        );
        let metrics = pool.metrics();
        assert_eq!(
            (
                metrics.idle,
                metrics.busy,
                metrics.started,
                metrics.killed_protocol
            ),
            (1, 0, 1, 0),
            "no worker was taken or lost: {metrics:?}"
        );

        let at = Limits {
            memory_bytes: 64 * MIB,
            ..DEFAULT_LIMITS
        };
        let outcome = pool
            .run(
                RunRequest::new("run-2", Language::Python, "print(1)").limits(at),
                &host,
            )
            .await
            .expect("ran");
        assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");
        assert_eq!(pool.metrics().started, 1, "{:?}", pool.metrics());
    }

    /// #584, condition 3 of the ruling 8130567338: the memory limit a
    /// resumed run's worker is started for is the run's stored limit in
    /// whole MiB, rounded up so the worker's room is never below the run's
    /// own ceiling, and only from 1 to 4096 MiB, as `replay` holds a
    /// recorded one. Anything else starts no worker.
    #[test]
    fn exe_003_a_resumed_runs_worker_limit_is_rounded_up_and_held_to_1_to_4096() {
        const MIB: u64 = 1024 * 1024;
        for (bytes, mb) in [
            (1, Some(1)),
            (MIB, Some(1)),
            (MIB + 1, Some(2)),
            (512 * MIB, Some(512)),
            (512 * MIB + 1, Some(513)),
            (4096 * MIB, Some(4096)),
            (4096 * MIB + 1, None),
            (0, None),
            (u64::MAX, None),
        ] {
            assert_eq!(resumed_memory_mb(bytes), mb, "{bytes} bytes");
        }
    }

    /// #584, conditions 3 and 4 of the ruling 8130567338: a resumed run whose
    /// stored limit is past 4096 MiB starts no worker and takes none; a new
    /// run above the pool's limit is still refused as before.
    #[tokio::test]
    async fn exe_003_a_resumed_run_past_4096_mib_starts_no_worker() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let host = Host::default();
        let past = Limits {
            memory_bytes: 4096 * MIB + 1,
            ..DEFAULT_LIMITS
        };
        let refused = pool
            .run_resumed_started_by(
                RunRequest::new("run-1", Language::Python, "print(1)").limits(past),
                &host,
                std::future::pending(),
            )
            .await;
        assert!(
            matches!(refused, Err(ExecError::MemoryAbovePool { .. })),
            "{refused:?}"
        );
        let above = Limits {
            memory_bytes: 128 * MIB,
            ..DEFAULT_LIMITS
        };
        let new_run = pool
            .run(
                RunRequest::new("run-2", Language::Python, "print(1)").limits(above),
                &host,
            )
            .await;
        assert!(
            matches!(new_run, Err(ExecError::MemoryAbovePool { .. })),
            "{new_run:?}"
        );
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.started),
            (1, 0, 1),
            "a worker was started or taken: {metrics:?}"
        );
    }

    /// #584, conditions 1, 2 and 5 of the ruling 8130567338: a resumed run
    /// above the pool's limit runs in the pool's one place, on a worker
    /// started for its own limit: it holds 80 MiB, more than the pool's 64.
    /// Afterwards the place has an ordinary worker again, a third one
    /// started. A give-up that has already come starts no worker and keeps
    /// the place's own.
    #[tokio::test]
    async fn exe_003_a_resumed_run_above_the_pools_limit_runs_in_a_place_on_its_own_worker() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let host = Host::default();
        let own = Limits {
            memory_bytes: 96 * MIB,
            ..DEFAULT_LIMITS
        };
        let code = "x = 'a' * (80 * 1024 * 1024)\nprint(len(x))\n";

        let given_up = pool
            .run_resumed_started_by(
                RunRequest::new("run-0", Language::Python, code).limits(own),
                &host,
                std::future::ready(()),
            )
            .await;
        assert!(matches!(given_up, Ok(None)), "{given_up:?}");
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.started),
            (1, 0, 1),
            "{metrics:?}"
        );

        let outcome = tokio::time::timeout(
            Duration::from_secs(120),
            pool.run_resumed_started_by(
                RunRequest::new("run-1", Language::Python, code).limits(own),
                &host,
                std::future::pending(),
            ),
        )
        .await
        .expect("within 120 s")
        .expect("ran")
        .expect("started");
        let RunOutcome::Done { output, .. } = &outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "83886080\n", "{outcome:?}");
        // The place's next worker is an ordinary one, started after the run.
        drop(pool.checkout().await.expect("a worker"));
        let metrics = pool.metrics();
        assert_eq!(
            (
                metrics.size,
                metrics.started,
                metrics.recycled,
                metrics.busy
            ),
            (1, 3, 2, 0),
            "{metrics:?}"
        );
    }

    /// #584, the ruling 8137202062 (the tester's first note in 8137058800):
    /// a resumed run whose stored limit fits the pool goes the ordinary way,
    /// on the place's own worker, with no worker started for it. Its limit
    /// here is the pool's own, 64 MiB. After it, and after the next
    /// checkout, `started` and `recycled` are what they were before it.
    #[tokio::test]
    async fn exe_003_a_resumed_run_that_fits_the_pool_starts_no_worker_of_its_own() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let host = Host::default();
        let stored = Limits {
            memory_bytes: 64 * MIB,
            ..DEFAULT_LIMITS
        };
        let before = pool.metrics();
        assert_eq!((before.started, before.recycled), (1, 0), "{before:?}");

        let outcome = tokio::time::timeout(
            Duration::from_secs(120),
            pool.run_resumed_started_by(
                RunRequest::new("run-1", Language::Python, "print(6 * 7)\n").limits(stored),
                &host,
                std::future::pending(),
            ),
        )
        .await
        .expect("within 120 s")
        .expect("ran")
        .expect("started");
        let RunOutcome::Done { output, .. } = &outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(output, "42\n", "{outcome:?}");
        drop(pool.checkout().await.expect("a worker"));
        let after = pool.metrics();
        assert_eq!(
            (after.size, after.started, after.recycled, after.busy),
            (1, before.started, before.recycled, 0),
            "a worker was started or replaced for a run that fits: {after:?}"
        );
    }
    /// The `--memory-mb` of each live worker this test process started:
    /// its children, by `/proc` (Linux, where a worker is started as
    /// itself). A zombie is not live.
    #[cfg(target_os = "linux")]
    fn live_workers_memory_mb() -> Vec<u64> {
        let me = std::process::id().to_string();
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let path = entry.path();
            let Ok(stat) = std::fs::read_to_string(path.join("stat")) else {
                continue;
            };
            // After the command's closing parenthesis: the state, then the
            // parent.
            let Some((_, rest)) = stat.rsplit_once(')') else {
                continue;
            };
            let mut fields = rest.split_whitespace();
            let (Some(state), Some(parent)) = (fields.next(), fields.next()) else {
                continue;
            };
            if parent != me || state == "Z" {
                continue;
            }
            let Ok(cmdline) = std::fs::read(path.join("cmdline")) else {
                continue;
            };
            let args: Vec<&[u8]> = cmdline.split(|byte| *byte == 0).collect();
            let memory_mb = args
                .iter()
                .position(|arg| *arg == b"--memory-mb")
                .and_then(|at| args.get(at + 1))
                .and_then(|value| std::str::from_utf8(value).ok())
                .and_then(|value| value.parse::<u64>().ok());
            found.extend(memory_mb);
        }
        found.sort_unstable();
        found
    }

    /// At each call, the `--memory-mb` of the live workers.
    #[cfg(target_os = "linux")]
    #[derive(Default)]
    struct Looker {
        seen: Mutex<Vec<Vec<u64>>>,
    }

    #[cfg(target_os = "linux")]
    impl ToolHost for Looker {
        async fn call(
            &self,
            _seq: u64,
            _tool: &str,
            _arguments: Map<String, Value>,
            _position: Position,
        ) -> ToolOutcome {
            self.seen
                .lock()
                .expect("seen")
                .push(live_workers_memory_mb());
            ToolOutcome::Result(json!({"issues": []}))
        }

        fn output(&self, _stream: Stream, _chunk: &str) {}
    }

    /// The tester's finding 1 on `30699974` (8131400996), condition 3 of
    /// the ruling 8130567338 from above: a resumed run's worker has room
    /// for the run's own limit and no more. A worker holds a script to the
    /// limit its start names whatever room it has, so the room is read
    /// from the process itself: while the run calls a tool, the one live
    /// worker is `--memory-mb 97` for a stored limit of 96 MiB and one
    /// byte. The place's ordinary worker (64) may not be gone yet; no other
    /// number may be there.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_003_a_resumed_runs_worker_has_room_for_its_own_limit_and_no_more() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let own = Limits {
            memory_bytes: 96 * MIB + 1,
            ..DEFAULT_LIMITS
        };
        let host = Looker::default();
        let outcome = pool
            .run_resumed_started_by(
                RunRequest::new(
                    "run-1",
                    Language::Python,
                    "repo.list_issues(owner='o')\nprint('ok')\n",
                )
                .tools(STUBS, names())
                .limits(own),
                &host,
                std::future::pending(),
            )
            .await
            .expect("ran")
            .expect("started");
        assert!(
            matches!(&outcome, RunOutcome::Done { output, .. } if output == "ok\n"),
            "{outcome:?}"
        );
        let seen = host.seen.lock().expect("seen").clone();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert!(
            seen[0].contains(&97) && seen[0].iter().all(|mb| *mb == 97 || *mb == 64),
            "{seen:?}"
        );
    }

    /// The tester's finding 1 on `30699974` (8131400996), as asked: a
    /// resumed run is held to its own limit. Its script holds 120 MiB under
    /// a stored limit of 96, above the pool's 64, and ends as the memory
    /// limit, not `Done`.
    #[tokio::test]
    async fn exe_003_a_resumed_run_is_held_to_its_own_memory_limit() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let own = Limits {
            memory_bytes: 96 * MIB,
            ..DEFAULT_LIMITS
        };
        let outcome = tokio::time::timeout(
            Duration::from_secs(120),
            pool.run_resumed_started_by(
                RunRequest::new(
                    "run-1",
                    Language::Python,
                    "x = 'a' * (120 * 1024 * 1024)\nprint(len(x))\n",
                )
                .limits(own),
                &Host::default(),
                std::future::pending(),
            ),
        )
        .await
        .expect("within 120 s")
        .expect("ran")
        .expect("started");
        assert!(
            matches!(
                &outcome,
                RunOutcome::Failed {
                    kind: FailureKind::Limit,
                    limit: Some(LimitKind::Memory),
                    ..
                }
            ),
            "{outcome:?}"
        );
    }

    /// The tester's finding 2 on `30699974` (8131400996), condition 2 of
    /// the ruling 8130567338: the wait for a place is inside the give-up. A
    /// pool of one whose worker is checked out and held: a resumed run
    /// whose give-up comes 200 ms later returns no outcome while the place
    /// is still held, and starts no worker. A source that checked the
    /// give-up once and then waited would not end within 10 s.
    #[tokio::test]
    async fn exe_003_a_resumed_run_gives_up_while_it_waits_for_a_place() {
        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let sandbox = Sandbox::new(worker_path()).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let taken = pool.checkout().await.expect("the place");
        let own = Limits {
            memory_bytes: 96 * MIB,
            ..DEFAULT_LIMITS
        };
        let began = Instant::now();
        let given_up = tokio::time::timeout(
            Duration::from_secs(10),
            pool.run_resumed_started_by(
                RunRequest::new("run-1", Language::Python, "print(1)").limits(own),
                &Host::default(),
                tokio::time::sleep(Duration::from_millis(200)),
            ),
        )
        .await
        .expect("it gave up within 10 s");
        assert!(matches!(given_up, Ok(None)), "{given_up:?}");
        assert!(began.elapsed() >= Duration::from_millis(200));
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.started),
            (0, 1, 1),
            "{metrics:?}"
        );
        drop(taken);
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.started),
            (1, 0, 1),
            "{metrics:?}"
        );
    }

    /// The tester's finding 2 on `30699974` (8131400996), its second half:
    /// the worker's start is inside the give-up too. Workers start through
    /// a wrapper that waits 5 s before it runs the real worker whenever
    /// the limit is not the pool's 64. A give-up 300 ms in returns no
    /// outcome well before the 5 s, and the place keeps its ordinary
    /// worker: no other started. The half-started one goes with the
    /// give-up: within 1 s no process of this test is left with
    /// `--memory-mb 96` (the wrapper's own command line carries it while it
    /// waits), so no start is left running with no owner (the tester's
    /// finding on `6f5312a7`, 8131526286). Linux, where a worker is started
    /// as itself.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_003_a_resumed_run_gives_up_while_its_worker_starts() {
        use std::os::unix::fs::PermissionsExt as _;

        const MIB: u64 = 1024 * 1024;
        let root = tempfile::tempdir().expect("scratch root");
        let wrapper = root.path().join("slow-worker");
        std::fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nif [ \"$2\" != 64 ]; then /bin/sleep 5; fi\nexec '{}' \"$@\"\n",
                worker_path().display()
            ),
        )
        .expect("the wrapper");
        std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755))
            .expect("its mode");
        let sandbox = Sandbox::new(wrapper).scratch_root(root.path());
        let pool = WorkerPool::start_with(sandbox, PoolOptions::new(1).memory_mb(64))
            .await
            .expect("the pool");
        let own = Limits {
            memory_bytes: 96 * MIB,
            ..DEFAULT_LIMITS
        };
        let began = Instant::now();
        let given_up = tokio::time::timeout(
            Duration::from_secs(10),
            pool.run_resumed_started_by(
                RunRequest::new("run-1", Language::Python, "print(1)").limits(own),
                &Host::default(),
                tokio::time::sleep(Duration::from_millis(300)),
            ),
        )
        .await
        .expect("it gave up within 10 s");
        assert!(matches!(given_up, Ok(None)), "{given_up:?}");
        assert!(
            began.elapsed() < Duration::from_secs(4),
            "{:?}",
            began.elapsed()
        );
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.idle, metrics.busy, metrics.started),
            (1, 0, 1),
            "{metrics:?}"
        );
        let mut left = live_workers_memory_mb();
        for _ in 0..10 {
            if !left.contains(&96) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            left = live_workers_memory_mb();
        }
        assert!(
            !left.contains(&96),
            "the start outlived its give-up: {left:?}"
        );
    }

    // --- #653: a run dropped before it concluded leaves no worker to reuse ---
    //
    // Builder 2's rows and helpers (`wip/653-red-rows`, `dab9079a`), taken
    // over by the architect's order (8149221893): the panic row no longer
    // waits to see `busy`, which its run gives back before a test can look,
    // and each aborted row aborts once its script is under way by a sign
    // from its host, not by a count.

    /// The pid of the worker at the front of the pool's idle list, if one is
    /// idle.
    fn idle_pid(pool: &WorkerPool) -> Option<u32> {
        pool.inner.state().idle.front().and_then(Worker::pid)
    }

    /// Whether process `pid` is still there. A zombie counts: it keeps its
    /// pid until it is reaped.
    fn exists(pid: u32) -> bool {
        i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .is_some_and(|pid| rustix::process::test_kill_process(pid).is_ok())
    }

    /// Never answers a call: the worker waits for its result. `asked` says
    /// that the call is out.
    #[derive(Default)]
    struct NeverAnswers {
        asked: std::sync::atomic::AtomicBool,
    }

    impl ToolHost for NeverAnswers {
        async fn call(&self, _: u64, _: &str, _: Map<String, Value>, _: Position) -> ToolOutcome {
            self.asked.store(true, std::sync::atomic::Ordering::SeqCst);
            std::future::pending().await
        }

        fn output(&self, _: Stream, _: &str) {}
    }

    /// Panics in its side of a call, as a bug in the gate, the journal or
    /// the dispatcher would, inside the task that drives the run.
    struct Panics;

    impl ToolHost for Panics {
        async fn call(&self, _: u64, _: &str, _: Map<String, Value>, _: Position) -> ToolOutcome {
            panic!("#653: the host's side of a call panicked");
        }

        fn output(&self, _: Stream, _: &str) {}
    }

    /// A script whose first call [`Host`] answers at once, which then
    /// computes for a second or more and prints. A run of it dropped after
    /// its call was answered leaves it computing in its worker; reused, that
    /// worker would send the next run what this script prints.
    const CALLS_THEN_COMPUTES: &str = "repo.list_issues(owner=\"a\")\n\
                                       x = 0\n\
                                       for i in range(3000000):\n    \
                                           x = (x + i) % 1000003\n\
                                       print(\"earlier\", x)\n";

    /// How a test's run is dropped before it concludes.
    enum Dropped {
        /// Its task is aborted once `under_way` holds, and 200 ms more have
        /// passed for the worker to be on its way with what it was sent.
        Aborted(Box<dyn Fn() -> bool + Send>),
        /// Its task panics; nothing is waited for but the task's end.
        Panicked,
    }

    /// #653, criteria 1 to 3: in a pool of one, `host` serves a run of `code`
    /// in a spawned task, which ends before the run concludes as `dropped`
    /// says. After it the worker is not idle, its pid is gone within 2 s, the
    /// kill is counted (`killed_stopped`), and the next run is served by
    /// another pid and gets its own output and nothing of the earlier
    /// script's.
    async fn a_dropped_run_leaves_no_worker_to_reuse<H: ToolHost + Send + Sync + 'static>(
        pool: WorkerPool,
        code: &str,
        host: Arc<H>,
        dropped: Dropped,
    ) {
        let first = idle_pid(&pool).expect("the pool's one worker is idle");
        let request = RunRequest::new("run-dropped", Language::Python, code)
            .tools(STUBS, names())
            .limits(Limits {
                duration_ms: 60_000,
                ..DEFAULT_LIMITS
            });
        let running = tokio::spawn({
            let pool = pool.clone();
            async move { pool.run(request, &*host).await }
        });
        let panicked = match dropped {
            Dropped::Aborted(under_way) => {
                let began = Instant::now();
                while !under_way() {
                    assert!(
                        began.elapsed() < Duration::from_secs(10),
                        "the run's script was not under way within 10 s"
                    );
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
                running.abort();
                false
            }
            Dropped::Panicked => true,
        };
        let ended = tokio::time::timeout(Duration::from_secs(10), running)
            .await
            .expect("the run's task ended within 10 s");
        match &ended {
            Err(error) if panicked => assert!(error.is_panic(), "{error:?}"),
            Err(error) => assert!(error.is_cancelled(), "{error:?}"),
            Ok(outcome) => panic!("the run concluded: {outcome:?}"),
        }
        assert_ne!(
            idle_pid(&pool),
            Some(first),
            "the dropped run's worker went back to the idle list, still running its script"
        );
        let gone = Instant::now();
        while exists(first) && gone.elapsed() < Duration::from_secs(2) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !exists(first),
            "the dropped run's worker ({first}) is still there 2 s after"
        );
        assert_eq!(pool.metrics().killed_stopped, 1, "{:?}", pool.metrics());

        let host = Host::default();
        let next = RunRequest::new("run-next", Language::Python, "print(\"own\")");
        let outcome = tokio::time::timeout(Duration::from_secs(30), pool.run(next, &host))
            .await
            .expect("the next run ended within 30 s")
            .expect("the next run ran");
        assert!(matches!(outcome, RunOutcome::Done { .. }), "{outcome:?}");
        assert_eq!(*host.output.lock().expect("output"), "own\n");
        let served = idle_pid(&pool).expect("the next run's worker is idle again");
        assert_ne!(
            served, first,
            "the next run was served by the dropped run's worker"
        );
    }

    /// #653, criterion 1: dropped while its script computes, after its one
    /// call was answered.
    #[tokio::test]
    async fn exe_002_a_run_dropped_while_its_script_computes_leaves_no_worker_to_reuse() {
        let (pool, _root) = pool(1).await;
        let host = Arc::new(Host::default());
        let asked = host.clone();
        let under_way = move || !asked.calls.lock().expect("calls").is_empty();
        a_dropped_run_leaves_no_worker_to_reuse(
            pool,
            CALLS_THEN_COMPUTES,
            host,
            Dropped::Aborted(Box::new(under_way)),
        )
        .await;
    }

    /// #653, criterion 2: dropped while a call is out and the worker waits
    /// for its result.
    #[tokio::test]
    async fn exe_002_a_run_dropped_while_a_call_is_out_leaves_no_worker_to_reuse() {
        let (pool, _root) = pool(1).await;
        let host = Arc::new(NeverAnswers::default());
        let asked = host.clone();
        let under_way = move || asked.asked.load(std::sync::atomic::Ordering::SeqCst);
        a_dropped_run_leaves_no_worker_to_reuse(
            pool,
            "repo.list_issues(owner=\"a\")\nprint(\"earlier\")\n",
            host,
            Dropped::Aborted(Box::new(under_way)),
        )
        .await;
    }

    /// #653, criterion 3: dropped by a panic in the host's side of a call,
    /// in a spawned task that tokio catches; the pool serves the next run.
    #[tokio::test]
    async fn exe_002_a_run_dropped_by_a_panic_in_its_host_leaves_no_worker_to_reuse() {
        let (pool, _root) = pool(1).await;
        a_dropped_run_leaves_no_worker_to_reuse(
            pool,
            "repo.list_issues(owner=\"a\")\nprint(\"earlier\")\n",
            Arc::new(Panics),
            Dropped::Panicked,
        )
        .await;
    }

    /// #653, criterion 4, must pass unchanged: a checkout dropped before
    /// anything was sent to its worker (as `run_started_by`'s give-up drops
    /// one taken while it gave up) puts the worker back on the idle list,
    /// unused: the same pid, alive, and no kill counted.
    #[tokio::test]
    async fn exe_002_a_checkout_dropped_before_its_run_starts_goes_back_unused() {
        let (pool, _root) = pool(1).await;
        let first = idle_pid(&pool).expect("the pool's one worker is idle");
        let pooled = pool.checkout().await.expect("a worker");
        drop(pooled);
        assert_eq!(idle_pid(&pool), Some(first));
        assert!(exists(first), "the unused worker ({first}) was killed");
        let metrics = pool.metrics();
        assert_eq!(
            (metrics.started, metrics.recycled, metrics.killed_stopped),
            (1, 0, 0),
            "{metrics:?}"
        );
    }

    // --- #615: a worker the pool discards is waited for by the host ---

    /// #615, the row the ruling 8143242573 asks for (point 5): it needs no
    /// luck. The only worker of a pool is discarded twice over (the worker,
    /// then its replacement), and nothing exits after them. Within 5 s the
    /// host has waited for both itself ([`crate::children_waited`]), and
    /// neither pid is there any more, not even as a zombie. Two, since the
    /// first child a process lets go is always checked by tokio as it
    /// starts its listener for `SIGCHLD`, so only a later one could stay a
    /// zombie (the reviewer's 8149555072 on #653).
    #[tokio::test]
    async fn exe_002_a_discarded_worker_is_waited_for_by_the_host() {
        let (pool, _root) = pool(1).await;
        let before = crate::children_waited();
        let mut discarded = Vec::new();
        for _ in 0..2 {
            let began = Instant::now();
            while pool.metrics().idle == 0 {
                assert!(
                    began.elapsed() < Duration::from_secs(30),
                    "no worker was idle within 30 s: {:?}",
                    pool.metrics()
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let mut pooled = pool.checkout().await.expect("a worker");
            discarded.push(pooled.worker().pid().expect("its pid"));
            pooled.discard(Kill::Protocol);
            drop(pooled);
        }
        let began = Instant::now();
        while crate::children_waited() < before + 2 && began.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let waited = crate::children_waited() - before;
        assert!(
            waited >= 2,
            "the host waited itself for {waited} of the 2 discarded workers ({discarded:?}) within 5 s"
        );
        for pid in discarded {
            assert!(
                !exists(pid),
                "the discarded worker {pid} is still there, as a zombie, though it was waited for"
            );
        }
        assert_eq!(pool.metrics().killed_protocol, 2, "{:?}", pool.metrics());
    }
}
