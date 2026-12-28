//! The executor interface (runtime.md, "Executor interface"): what a run
//! asks for, what the host does for it, and how it ends. Every tier
//! implements [`Executor`]; the run manager does not care which ran a script.

use std::collections::BTreeMap;
use std::future::Future;
use std::time::Duration;

use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{FailureKind, Language, LimitKind, Limits, Position, Stream};
use serde_json::{Map, Value};

use crate::ExecError;

/// Runs scripts.
///
/// Return-position `impl Future + Send`, so callers can spawn runs on the
/// multi-thread runtime; implementations may still be written with
/// `async fn`.
pub trait Executor: Send + Sync {
    /// Runs `request`, making its tool calls through `host`.
    ///
    /// Script problems (syntax, an unsupported feature, a runtime error, a
    /// limit) and a worker that crashes or breaks the protocol are
    /// `Ok(RunOutcome::Failed)`; `Err` means the script could not be run at
    /// all.
    fn run<H: ToolHost>(
        &self,
        request: RunRequest,
        host: &H,
    ) -> impl Future<Output = Result<RunOutcome, ExecError>> + Send;
}

/// What a run needs from the host.
pub trait ToolHost: Send + Sync {
    /// Makes one tool call. `seq` counts the run's calls from 1, in request
    /// order. `tool` is `server.tool`, mapped back from the script's names
    /// ([`RunRequest::tools`]).
    fn call(
        &self,
        seq: u64,
        tool: &str,
        arguments: Map<String, Value>,
        position: Position,
    ) -> impl Future<Output = ToolOutcome> + Send;

    /// Makes every call of one batch: an `asyncio.gather`'s (EXE-006), or a
    /// single call. The host decides all of them before it dispatches any
    /// (ruling 1 on #229), and sends each call's outcome on `done` as
    /// `(seq, outcome)` when it has one, in any order: the executor gives
    /// them to the worker in `seq` order. The returned future drives the
    /// batch, and the executor polls it beside the worker; dropping it (the
    /// run ended) abandons the calls still out. The default makes each call
    /// with [`call`](Self::call), one after another.
    fn calls(
        &self,
        calls: Vec<BatchCall>,
        done: tokio::sync::mpsc::UnboundedSender<(u64, ToolOutcome)>,
    ) -> impl Future<Output = ()> + Send {
        async move {
            for call in calls {
                let outcome = self
                    .call(call.seq, &call.tool, call.arguments, call.position)
                    .await;
                let _ = done.send((call.seq, outcome));
            }
        }
    }

    /// A chunk the script printed. The worker bounds the run's output.
    fn output(&self, stream: Stream, chunk: &str);

    /// Call `seq` was answered by the executor itself, with the script's
    /// `TypeError` (two keywords on one property, #399): the host never gets
    /// it, so it is no decision and is recorded nowhere, but its `seq` is
    /// settled, so a later call that waits for every earlier one goes on. The
    /// default does nothing.
    fn refused(&self, seq: u64) {
        let _ = seq;
    }

    /// Answers `callgate.read_output` (EXE-004): a page of an output an
    /// earlier run stored. It is a host function, not a tool call: `seq`
    /// counts it with the run's calls, but nothing is gated or sent
    /// downstream. A host that stores no outputs (the default) answers
    /// `unknown_handle`.
    fn read_output(&self, seq: u64, read: OutputRead) -> impl Future<Output = ToolOutcome> + Send {
        let _ = (seq, read);
        std::future::ready(ToolOutcome::Error(ModelError::new(
            ErrorCode::UnknownHandle,
            "This output is no longer available.",
            "This host keeps no outputs to read.",
            "Run the script again.",
        )))
    }

    /// The worker checked out for this run sent something outside a run's
    /// exchange (#135; [`Violation::outside`]): after it ended this run, or
    /// before the host started it. The worker is killed; the run's outcome
    /// stands (a run whose worker was found bad before its start runs on
    /// another). `seq` is where the run's record of it goes: after the
    /// run's last request, or 0 before its first. The default records
    /// nothing.
    fn stray(&self, seq: u64, violation: Violation) -> impl Future<Output = ()> + Send {
        let _ = (seq, violation);
        std::future::ready(())
    }

    /// How long the run has spent waiting for a person so far (APP-005:
    /// an approval's live wait), the wait in progress included. Wall time
    /// does not count it: the run's deadline moves on by as much. None by
    /// default.
    fn paused(&self) -> Duration {
        Duration::ZERO
    }

    /// How the run ends, when the host has already decided it but has not
    /// yet sent it at its call's turn: an end (APP-008's `denials_per_run`th
    /// denial) or a halt (APP-006: the run stored at an ask), decided while
    /// other calls of its batch are still out. `None` by default.
    ///
    /// The run's outcome is decided by what the host has decided, not by
    /// what the worker does first (I2 of the ruling on #291's race). When
    /// the run would conclude in any other way while an end or a halt is
    /// pending, the executor reads and answers nothing more from the
    /// worker. It drives the host's batches, and takes their outcomes in
    /// `seq` order, as the worker would have, until it reaches the end or
    /// the halt, so every call the host sent before it is back first. The
    /// run then ends there ([`RunOutcome::Ended`], [`RunOutcome::Stopped`]).
    ///
    /// A pending end overrides the worker's `done` or `failed`, a request
    /// past `calls_per_run`, output past its cap, the worker exiting, a
    /// [`ToolOutcome::Stop`] at its turn, and the wall time. At the wall
    /// time the executor stops waiting, and the run ends with
    /// [`LimitKind::WallTime`] as its `limit`. A pending halt overrides what
    /// the worker does in the same way, but not a `Stop` that came first
    /// in `seq` order, nor the wall time: those end the run as before.
    /// Neither overrides a protocol violation, so a misbehaving worker is
    /// never hidden.
    fn ending(&self) -> Option<Ending> {
        None
    }
}

/// One tool call of a batch (EXE-006), its name mapped back to
/// `server.tool`.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct BatchCall {
    /// Its sequence number in the run.
    pub seq: u64,
    /// The tool, as `server.tool`.
    pub tool: String,
    /// Its arguments.
    pub arguments: Map<String, Value>,
    /// Where in the script it is.
    pub position: Position,
}

impl BatchCall {
    /// Call `seq` of `tool` with `arguments`, at `position`.
    pub fn new(seq: u64, tool: String, arguments: Map<String, Value>, position: Position) -> Self {
        Self {
            seq,
            tool,
            arguments,
            position,
        }
    }
}

/// A `callgate.read_output(handle, offset, limit)` request, as the worker
/// sent it: checked for shape only.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutputRead {
    /// The handle, as the script gave it (at most [`OutputRead::MAX_HANDLE_BYTES`]).
    pub handle: String,
    /// The first byte wanted.
    pub offset: u64,
    /// How many bytes, at most.
    pub limit: u64,
}

impl OutputRead {
    /// The longest handle a request may carry; real ones are far shorter.
    /// The worker refuses a longer one in the script, so one here is from a
    /// worker that is not ours.
    pub const MAX_HANDLE_BYTES: usize = callgate_proto::python::READ_OUTPUT_HANDLE_BYTES;

    /// A request for `limit` bytes of `handle` from `offset`.
    pub fn new(handle: impl Into<String>, offset: u64, limit: u64) -> Self {
        Self {
            handle: handle.into(),
            offset,
            limit,
        }
    }

    /// The request in a `call`'s arguments: exactly `handle` (a string of at
    /// most [`Self::MAX_HANDLE_BYTES`]), `offset` and `limit` (unsigned
    /// integers). Anything else is `None`: the worker never sends it.
    pub fn from_arguments(arguments: &Map<String, Value>) -> Option<Self> {
        if arguments.len() != 3 {
            return None;
        }
        let handle = arguments.get("handle")?.as_str()?;
        if handle.len() > Self::MAX_HANDLE_BYTES {
            return None;
        }
        Some(Self::new(
            handle,
            arguments.get("offset")?.as_u64()?,
            arguments.get("limit")?.as_u64()?,
        ))
    }
}

/// One script to run.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct RunRequest {
    /// The run the script belongs to.
    pub run_id: String,
    /// The script's language.
    pub language: Language,
    /// The script.
    pub code: String,
    /// The stubs of the servers the script may call (`python_stub` modules).
    pub stubs: String,
    /// For each function in `stubs`, as the script calls it
    /// (`module.function`), the tool it is (`server.tool`).
    pub names: BTreeMap<String, String>,
    /// For each function in `stubs` (`module.function`), its parameters'
    /// names in the stub and the property each is (#399; the catalog's
    /// `Parameters`). A call's keywords are mapped back with it before the
    /// host gets the call; a function with none maps nothing.
    pub parameters: BTreeMap<String, Vec<(String, String)>>,
    /// Resource limits (runtime.md, "Limits").
    pub limits: Limits,
    /// Seed for the interpreter's randomness, so a replayed run takes the
    /// same path.
    pub seed: u64,
    /// The run's start, Unix milliseconds (ADR-008). The script's clock is
    /// frozen at it; a replay passes the original run's.
    pub clock_ms: u64,
    /// Most tool calls the run may make (`[limits] calls_per_run`): the
    /// next ends it with the `tool_calls` limit.
    pub max_calls: u32,
    /// CPU time the run may use (`RLIMIT_CPU`, Linux; one-second
    /// granularity). Elsewhere wall time bounds it.
    pub cpu_ms: u64,
}

/// Tool calls per run, by default (runtime.md, "Limits").
pub const DEFAULT_MAX_CALLS: u32 = 100;

/// CPU time per run, by default (runtime.md, "Limits").
pub const DEFAULT_CPU_MS: u64 = 30_000;

/// The default limits (runtime.md, "Limits"): 256 MiB of interpreter
/// memory, a call stack 1,000 deep, 30 s of run time and 1,000 suspensions.
pub const DEFAULT_LIMITS: Limits = Limits {
    memory_bytes: 256 * 1024 * 1024,
    recursion_depth: 1000,
    duration_ms: 30_000,
    suspensions: 1000,
};

impl RunRequest {
    /// A run of `code`, with no tools, the default limits, seed 0 and the
    /// clock at 0 (1970). The executor reads no clock: the host sets
    /// [`RunRequest::clock_ms`] from its own (#266).
    pub fn new(run_id: impl Into<String>, language: Language, code: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            language,
            code: code.into(),
            stubs: String::new(),
            names: BTreeMap::new(),
            parameters: BTreeMap::new(),
            limits: DEFAULT_LIMITS,
            seed: 0,
            clock_ms: 0,
            max_calls: DEFAULT_MAX_CALLS,
            cpu_ms: DEFAULT_CPU_MS,
        }
    }

    /// Most tool calls the run may make.
    #[must_use]
    pub fn max_calls(mut self, max_calls: u32) -> Self {
        self.max_calls = max_calls;
        self
    }

    /// CPU time the run may use, in milliseconds.
    #[must_use]
    pub fn cpu_ms(mut self, cpu_ms: u64) -> Self {
        self.cpu_ms = cpu_ms;
        self
    }

    /// The tools the script may call: their stubs, and for each function in
    /// them the `server.tool` it calls.
    #[must_use]
    pub fn tools(
        mut self,
        stubs: impl Into<String>,
        names: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        self.stubs = stubs.into();
        self.names = names.into_iter().collect();
        self
    }

    /// For each function in the stubs, its parameters' names in the stub and
    /// the property each is: the renaming the stubs were written with
    /// (#399).
    #[must_use]
    pub fn parameters(mut self, parameters: BTreeMap<String, Vec<(String, String)>>) -> Self {
        self.parameters = parameters;
        self
    }

    /// The run's limits.
    #[must_use]
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// The run's seed.
    #[must_use]
    pub fn seed(mut self, seed: u64) -> Self {
        self.seed = seed;
        self
    }

    /// The run's start, Unix milliseconds: the script's frozen clock.
    #[must_use]
    pub fn clock_ms(mut self, clock_ms: u64) -> Self {
        self.clock_ms = clock_ms;
        self
    }
}

/// The outcome of one tool call, as the host gives it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ToolOutcome {
    /// The tool's (normalized) result.
    Result(Value),
    /// No result; the script sees an exception.
    Error(ModelError),
    /// No result, and the run ends here: the call passed a limit the host
    /// enforces itself, such as DAT-002's `run_results_mb`. The script
    /// never gets an answer, the worker is killed as after any limit, and
    /// the run fails with kind `limit`, this message and no [`LimitKind`]:
    /// the host knows which of its own limits it was.
    Stop(String),
    /// No result, and the run ends at this call: the worker is stopped, so
    /// the script cannot catch it, and no further call is made. The run's
    /// outcome is [`RunOutcome::Ended`] with this error (APP-008: a run's
    /// `denials_per_run`th denial).
    End(ModelError),
    /// No result; the script sees a `TypeError` with this message, and the
    /// host never got the call: two of its keywords landed on one property
    /// once mapped back (#399). The executor answers it itself, so it is no
    /// gate decision and is recorded nowhere; a replay refuses it the same.
    TypeError(String),
    /// No answer at all: the run halts at this call, before the worker gets
    /// anything, and ends [`RunOutcome::Stopped`]. The worker is killed,
    /// since its interpreter waits mid-call, and the pool starts another.
    /// The host keeps why: a run suspended for approval (APP-006), or a
    /// resume that may not go on (a replay that diverged).
    Halt,
}

/// How the host has decided a run ends, before its call's turn
/// ([`ToolHost::ending`]).
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum Ending {
    /// The run ends at a call ([`ToolOutcome::End`]) with this error.
    End(ModelError),
    /// The run halts at a call ([`ToolOutcome::Halt`]).
    Halt,
}

/// How a run ended.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum RunOutcome {
    /// The script finished.
    Done {
        /// Everything it printed on stdout.
        output: String,
        /// Its final value.
        value: Value,
        /// What the run used.
        stats: RunStats,
    },
    /// The script, or the worker running it, failed.
    Failed {
        /// What kind of failure. A worker that crashed or broke the protocol
        /// is `internal`.
        kind: FailureKind,
        /// What went wrong.
        message: String,
        /// The script line, when known.
        line: Option<u32>,
        /// What the script printed on stdout before it failed.
        partial_output: String,
        /// What the run used.
        stats: RunStats,
        /// How the worker broke the sandbox protocol, when it did (the run
        /// is then `internal`, and the worker killed).
        violation: Option<Violation>,
        /// The limit the run hit, for `kind: Limit`.
        limit: Option<LimitKind>,
        /// Whether the worker ran out of memory and ended (#584): its
        /// allocator was refused memory or passed its ceiling, or its
        /// address space refused a stack segment. `limit` is then
        /// [`LimitKind::Memory`]. `false` for a script the interpreter
        /// stopped at its own memory limit, which reports it itself.
        worker_out_of_memory: bool,
    },
    /// The host ended the run at a call ([`ToolOutcome::End`]), and the
    /// worker was stopped. Also a run that would have concluded otherwise
    /// while its host's end was pending ([`ToolHost::ending`]).
    Ended {
        /// Why, as the host gave it.
        error: ModelError,
        /// What the script printed on stdout before the run ended.
        partial_output: String,
        /// What the run used.
        stats: RunStats,
        /// [`LimitKind::WallTime`] when the run's wall time passed while
        /// the host's end was pending and calls were still out: those calls
        /// were cut by the wall time, not by the end. `None` otherwise.
        limit: Option<LimitKind>,
    },
    /// The host halted the run at a call ([`ToolOutcome::Halt`]); its
    /// worker was killed.
    Stopped {
        /// The call it stopped at.
        seq: u64,
        /// What the run used.
        stats: RunStats,
    },
}

/// A way a worker broke the sandbox protocol: the clearest sign that a
/// script escaped the interpreter (threat model A3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Violation {
    /// What it did.
    pub kind: ViolationKind,
    /// The call's sequence number, for a `call` that broke it.
    pub seq: Option<u64>,
    /// The name the worker asked for, for a `call` that broke it. It comes
    /// from the worker: unchecked, unbounded and possibly hostile.
    pub name: Option<String>,
    /// When it came outside the run's exchange: after the worker's `done`
    /// or `failed`, or before the host's `start` (#135). `None` for one
    /// during the run, which ends it.
    pub outside: Option<Outside>,
}

/// When a worker sent something outside a run (#135). Either way the worker
/// is killed and never serves another run, and the run keeps its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outside {
    /// After its `done` or `failed` for the run.
    AfterEnd,
    /// While idle, before the host's `start` of the run it was checked out
    /// for.
    BeforeStart,
}

impl Outside {
    /// `after_end` or `before_start`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AfterEnd => "after_end",
            Self::BeforeStart => "before_start",
        }
    }
}

/// What kind of protocol violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ViolationKind {
    /// A `call` for a name the run's stubs do not offer.
    UnknownName,
    /// A `call` whose sequence number is not the next one.
    BadSeq,
    /// A frame larger than the protocol allows.
    Oversized,
    /// A frame that is not a valid message, or a message that is not
    /// allowed at that point.
    Malformed,
}

impl ViolationKind {
    /// `unknown_name`, `bad_seq`, `oversized` or `malformed`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownName => "unknown_name",
            Self::BadSeq => "bad_seq",
            Self::Oversized => "oversized",
            Self::Malformed => "malformed",
        }
    }
}

/// What a run used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunStats {
    /// Time the run took, waiting on tool calls included.
    pub duration_ms: u64,
    /// Tool calls the script made.
    pub calls: u32,
    /// Peak interpreter memory, when the worker reported it (only a run
    /// that finishes reports it).
    pub peak_memory_bytes: Option<u64>,
}
