//! The executor interface (runtime.md, "Executor interface"): what a run
//! asks for, what the host does for it, and how it ends. Every tier
//! implements [`Executor`]; the run manager does not care which ran a script.

use std::collections::BTreeMap;
use std::future::Future;

use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{CallErrorKind, CallOutcome, FailureKind, Language, Limits, Position, Stream};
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

    /// A chunk the script printed. The worker bounds the run's output.
    fn output(&self, stream: Stream, chunk: &str);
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
    /// Resource limits (runtime.md, "Limits").
    pub limits: Limits,
    /// Seed for the interpreter's randomness, so a replayed run takes the
    /// same path.
    pub seed: u64,
}

/// The default limits (runtime.md, "Limits"): 256 MiB of interpreter
/// memory, a call stack 1,000 deep, 30 s of run time and 1,000 suspensions.
pub const DEFAULT_LIMITS: Limits = Limits {
    memory_bytes: 256 * 1024 * 1024,
    recursion_depth: 1000,
    duration_ms: 30_000,
    suspensions: 1000,
};

impl RunRequest {
    /// A run of `code`, with no tools, the default limits and seed 0.
    pub fn new(run_id: impl Into<String>, language: Language, code: impl Into<String>) -> Self {
        Self {
            run_id: run_id.into(),
            language,
            code: code.into(),
            stubs: String::new(),
            names: BTreeMap::new(),
            limits: DEFAULT_LIMITS,
            seed: 0,
        }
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
}

/// The outcome of one tool call, as the host gives it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub enum ToolOutcome {
    /// The tool's (normalized) result.
    Result(Value),
    /// No result; the script sees an exception.
    Error(ModelError),
}

impl ToolOutcome {
    /// The outcome as the worker sees it: a value, or an error of one of the
    /// wire's kinds with the error's rendered text (runtime.md).
    pub(crate) fn into_wire(self) -> CallOutcome {
        match self {
            Self::Result(value) => CallOutcome::Value(value),
            Self::Error(error) => {
                let kind = match error.code() {
                    ErrorCode::Denied | ErrorCode::ApprovalUnavailable => CallErrorKind::Denied,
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
    },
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
