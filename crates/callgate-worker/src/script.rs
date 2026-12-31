//! One script run in Monty (runtime.md, "How tools appear in a script").
//!
//! - Each server in the run's stubs is a module the script can name, or
//!   import (also as `tools.<server>`). Its functions take keyword arguments
//!   and become `call` messages; the worker waits for each `result`. An
//!   argument with no JSON form (NaN, bytes, a set) is a `TypeError`, and no
//!   call is made.
//! - `callgate` is callgate's own module, in every run: its one function,
//!   `read_output(handle, offset=0, limit=65536)`, takes positional or
//!   keyword arguments and becomes a `call` named `callgate.read_output`,
//!   which the host answers itself (EXE-004). A server cannot take the name.
//! - The script has no file system, network, environment or process: every
//!   such operation Monty hands to the host fails with `PermissionError`, and
//!   any import that is not a server or Monty's own is `ModuleNotFoundError`.
//! - Printed text goes to the host as `log` chunks of at most
//!   [`LOG_CHUNK_BYTES`], and nothing of it stays here. A chunk is sent as
//!   soon as a line is complete, so a worker the kernel kills (`SIGXCPU`
//!   past its CPU budget) loses at most an unfinished line. A script that prints
//!   more than [`MAX_OUTPUT_BYTES`] fails with the `output` limit; catching
//!   the error does not save it.
//! - A tool call, or a final value, too large for one protocol message ends
//!   the run with the `message_size` limit; nothing is sent for it.
//! - The clock is frozen at the run's start (`clock_ms`): `time.time()` and
//!   `datetime.now()` return it throughout, and `sleep` returns at once.
//! - Nothing survives the run: every `start` compiles and runs in a fresh
//!   interpreter.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use callgate_proto::private_key::private_name;
use callgate_proto::python::{
    DIRECT_ONLY_MARK, HOST_MODULE, QUARANTINE_MARK, READ_OUTPUT, READ_OUTPUT_HANDLE_BYTES,
    READ_OUTPUT_LIMIT, identifier,
};
use callgate_proto::{
    CallErrorKind, CallOutcome, FailureKind, HostMessage, LimitKind, Limits, MAX_CALLS_IN_FLIGHT,
    Position, ProtocolError, Stats, Stream, ToolCall, WorkerMessage,
};
use monty::{FunctionCall, MontyRun, NameLookup, ResolveFutures, RunProgress};
use monty_types::{
    AssertMessageAnnotations, CallArgs, CompileOptions, DateTimeSource, ExcType, ExtFunctionResult,
    LIVE_MEMORY, MontyException, MontyObject, MontyUuid, NameLookupResult, OsFunctionCall,
    OsPolicy, PrintWriter, PrintWriterCallback, ProcessTime, RandomSeed, RandomStart,
    ResourceLimits, ResourceTracker, SOURCE_SCAN_THRESHOLD, SandboxTimeZone, SleepMode,
    memory_limit_with_headroom,
};
use serde_json::{Map, Value};

use crate::builtins::{NOT_HERE, is_missing};
use crate::gather::FutureCalls;
use crate::serve::{Fatal, recv, send, write_frame};
use crate::value::{json_form, to_json, to_monty};

/// Most bytes a run may print, stdout and stderr together: the hard output
/// cap (runtime.md, "Limits"; EXE-003). The host counts the `log` bytes
/// against the same cap, and shows the model far less (EXE-004).
const MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// A `log` is sent when a line is complete, when this much is pending, and
/// before every suspension.
const LOG_CHUNK_BYTES: usize = 16 * 1024;

/// Longest failure message kept, in characters (a message can quote values).
const MAX_MESSAGE_CHARS: usize = callgate_proto::MAX_FAILURE_MESSAGE_CHARS;

/// The script's file name in tracebacks.
const SCRIPT_NAME: &str = "main.py";

/// The module that holds every server module (`import tools`).
const TOOLS_MODULE: &str = "tools";

/// `callgate.read_output`'s parameters, in order.
const READ_OUTPUT_PARAMETERS: [&str; 3] = ["handle", "offset", "limit"];

/// Runs one script before the worker confines itself, so whatever Monty
/// sets up on first use is in place while it still may.
pub(crate) fn warm_up() {
    if let Ok(mut run) = MontyRun::new(
        "x = [n * n for n in range(3)]\nstr(sum(x))".to_owned(),
        SCRIPT_NAME,
        Vec::new(),
        compile_options(),
    ) {
        let _ = run.run_no_limits(Vec::new());
    }
}

/// How a run ended: its `done` or `failed`, and the calls whose results it
/// never read.
pub(crate) struct Ended {
    pub(crate) message: WorkerMessage,
    /// The results the host may still send for this run: the worker drops
    /// exactly these before the next `start` (K2 of the review of #285).
    pub(crate) unread: BTreeSet<u64>,
}

/// Runs `code` and returns its `done` or `failed`.
pub(crate) fn run(
    code: &str,
    stubs: &str,
    limits: Limits,
    seed: u64,
    clock_ms: u64,
) -> Result<Ended, Fatal> {
    let started = Instant::now();
    let memory = usize::try_from(limits.memory_bytes).unwrap_or(usize::MAX);
    // The allocator's ceiling sits above the interpreter's own limit, so a
    // script normally gets `MemoryError` and the ceiling only catches what
    // happens between the interpreter's checks.
    let _ = monty_alloc::set_hard_limit(memory_limit_with_headroom(Some(memory), false));
    let baseline = LIVE_MEMORY.load(Ordering::Relaxed);
    // A script past one of the plan's pre-scan bounds is refused before it
    // is parsed, naming the bound (#518); a tree deeper than the worker
    // reads, before the interpreter sees it, naming its depth (#495).
    let futures = FutureCalls::of(code);
    if let Some(exceeded) = futures.past_bound() {
        return Ok(Ended {
            message: past_bound(exceeded),
            unread: BTreeSet::new(),
        });
    }
    if let Some(depth) = futures.too_deep() {
        return Ok(Ended {
            message: too_deep(depth),
            unread: BTreeSet::new(),
        });
    }
    let mut script = Script {
        code,
        modules: Modules::parse(stubs),
        printer: Printer::default(),
        calls: 0,
        suspensions: 0,
        max_suspensions: limits.suspensions,
        baseline,
        peak: 0,
        futures,
        unsent: Vec::new(),
        outstanding: BTreeMap::new(),
        buffered: Vec::new(),
    };
    let message = execute(&mut script, limits, (seed, clock_ms), started)?;
    Ok(Ended {
        message,
        unread: script.unread(),
    })
}

/// The answer to a script the pre-scan refused at the plan's bounds,
/// before it was parsed (#518): `past_bound`, with the bound it passed
/// ([`callgate_proto::prescan::refusal_text`]) and nothing else. The host
/// words it as the plan's own refusal for that bound, so a script has one
/// answer whichever process scanned it.
fn past_bound(exceeded: callgate_proto::prescan::Exceeded) -> WorkerMessage {
    WorkerMessage::Failed {
        kind: FailureKind::PastBound,
        message: callgate_proto::prescan::refusal_text(
            exceeded,
            &callgate_proto::prescan::Bounds::PLAN,
        ),
        line: None,
        partial_output: String::new(),
        limit: None,
    }
}

/// The answer to a script whose syntax tree is `depth` levels deep, deeper
/// than [`crate::MAX_DEPTH`] (#495): `too_deep`, with the depth in decimal
/// and nothing else. The host words it as the plan's own refusal, so a
/// script has one answer whichever process measured it.
fn too_deep(depth: usize) -> WorkerMessage {
    WorkerMessage::Failed {
        kind: FailureKind::TooDeep,
        message: depth.to_string(),
        line: None,
        partial_output: String::new(),
        limit: None,
    }
}

/// [`run`]'s script, from its compilation to its end.
fn execute(
    script: &mut Script<'_>,
    limits: Limits,
    (seed, clock_ms): (u64, u64),
    started: Instant,
) -> Result<WorkerMessage, Fatal> {
    let memory = usize::try_from(limits.memory_bytes).unwrap_or(usize::MAX);
    let runner = match MontyRun::new(
        script.code.to_owned(),
        SCRIPT_NAME,
        Vec::new(),
        compile_options(),
    ) {
        Ok(runner) => runner.with_os_policy(os_policy(seed, clock_ms)),
        Err(exception) => return Ok(script.failed(&exception, true)),
    };
    // Every field is written out (no `..default()`), so a field a later
    // Monty adds fails to compile here and a person decides its value. The
    // tracker keeps `ResourceTracker::new`'s wall clock: monty-types'
    // `cpu-clock` feature is compiled in, but nothing selects its clock.
    let tracker = ResourceTracker::new(ResourceLimits {
        max_feed_duration: Some(Duration::from_millis(limits.duration_ms)),
        // A turn is the stretch between two host calls; the host's
        // wall-time kill of the worker bounds it.
        max_turn_duration: None,
        max_memory: Some(memory),
        // Monty's own interval, `DEFAULT_GC_INTERVAL`.
        gc_interval: None,
        max_recursion_depth: usize::try_from(limits.recursion_depth).unwrap_or(usize::MAX),
        max_suspensions: usize::try_from(limits.suspensions).unwrap_or(usize::MAX),
        // `SleepMode::Zero` (`os_policy`): no sleep is real, so none is
        // counted.
        max_total_sleep: None,
    });
    let mut progress = runner.start(
        Vec::new(),
        tracker,
        PrintWriter::Callback(&mut script.printer),
    );
    loop {
        script.sample_memory();
        // The output limit is final, even if the script caught its error.
        if script.printer.limit_hit && progress.is_ok() {
            return Ok(script.limit(LimitKind::Output, output_limit_message()));
        }
        let step = match progress {
            Err(exception) => return Ok(script.failed(&exception, false)),
            Ok(RunProgress::Complete(value)) => return script.done(&value, started),
            Ok(step) => step,
        };
        script.printer.flush()?;
        script.suspensions += 1;
        if script.suspensions > script.max_suspensions {
            return Ok(script.limit(
                LimitKind::Suspensions,
                format!(
                    "the script suspended more than {} times (tool calls, reads of outputs and \
                     lookups)",
                    script.max_suspensions
                ),
            ));
        }
        progress = match step {
            RunProgress::FunctionCall(call) => match script.call(call)? {
                Step::Progress(progress) => *progress,
                Step::End(message) => return Ok(message),
            },
            RunProgress::OsCall(call) => {
                let result = script.modules.os_call(&call.function_call);
                call.resume(result, PrintWriter::Callback(&mut script.printer))
            }
            RunProgress::NameLookup(lookup) => {
                let result = script.modules.lookup(&lookup);
                lookup.resume(result, PrintWriter::Callback(&mut script.printer))
            }
            RunProgress::ResolveFutures(futures) => match script.resolve(futures)? {
                Step::Progress(progress) => *progress,
                Step::End(message) => return Ok(message),
            },
            RunProgress::Complete(_) => unreachable!("handled above"),
        };
    }
}

/// The interpreter's clock, sleep and randomness for a run: the clock frozen
/// at the run's start, no waiting, and `random` seeded by the host, so a
/// replayed run takes the same path (ADR-008).
fn os_policy(seed: u64, clock_ms: u64) -> OsPolicy {
    let unix_seconds = i64::try_from(clock_ms / 1000).unwrap_or(i64::MAX);
    let microsecond = u32::try_from(clock_ms % 1000).unwrap_or(0) * 1000;
    OsPolicy {
        datetime: DateTimeSource::Fixed {
            unix_seconds,
            microsecond,
        },
        // UTC, never the host's zone.
        timezone: SandboxTimeZone::utc(),
        sleep: SleepMode::Zero,
        process_time: ProcessTime::Zero,
        random_start: RandomStart::Seed(RandomSeed::Int(seed.into())),
    }
}

/// How the interpreter compiles a script, every field written out (no
/// `..default()`), so a field a later Monty adds fails to compile here and
/// a person decides its value.
fn compile_options() -> CompileOptions {
    CompileOptions {
        // Monty's default: a failed `assert` names its operands' values,
        // each cut to 120 bytes; the message is the script's own output.
        assert_message_annotations: AssertMessageAnnotations::MaxBytes(
            AssertMessageAnnotations::DEFAULT_MAX_BYTES,
        ),
        // Monty's default: a source over this many bytes is scanned for
        // nesting before the parser reads it.
        source_scan_threshold: SOURCE_SCAN_THRESHOLD,
    }
}

/// The state of one run.
struct Script<'c> {
    code: &'c str,
    modules: Modules,
    printer: Printer,
    calls: u32,
    suspensions: u32,
    max_suspensions: u32,
    /// Live allocator bytes when the run started.
    baseline: usize,
    /// Most live bytes above `baseline` seen at a suspension or the end.
    peak: usize,
    /// The calls whose value is a future: gathered or awaited (EXE-006).
    futures: FutureCalls,
    /// Future calls made and not sent yet, by Monty's call id: they go as one
    /// `calls` message when every task waits.
    unsent: Vec<(u32, ToolCall)>,
    /// Calls sent as futures and not answered yet: `seq` to call id.
    outstanding: BTreeMap<u64, u32>,
    /// Answers to futures that no task awaits yet, by call id.
    buffered: Vec<(u32, ExtFunctionResult)>,
}

impl Script<'_> {
    fn sample_memory(&mut self) {
        let live = LIVE_MEMORY.load(Ordering::Relaxed);
        self.peak = self.peak.max(live.saturating_sub(self.baseline));
    }

    fn stats(&self, started: Instant) -> Stats {
        Stats {
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            calls: self.calls,
            peak_memory_bytes: u64::try_from(self.peak).unwrap_or(u64::MAX),
        }
    }

    fn done(&mut self, value: &MontyObject, started: Instant) -> Result<WorkerMessage, Fatal> {
        self.printer.flush()?;
        let done = WorkerMessage::Done {
            output: String::new(),
            value: to_json(value.as_ref()),
            stats: self.stats(started),
        };
        if let Err(ProtocolError::TooLarge { max, .. }) = done.encode() {
            return Ok(self.limit(
                LimitKind::MessageSize,
                format!(
                    "the script's final value is larger than the protocol's {} MiB message limit",
                    max / (1024 * 1024)
                ),
            ));
        }
        Ok(done)
    }

    /// `failed` for an exception the script raised, or that compiling it
    /// raised (`compiling`).
    fn failed(&mut self, exception: &MontyException, compiling: bool) -> WorkerMessage {
        let message = exception.message().unwrap_or_default();
        let limit = match exception.exc_type() {
            _ if self.printer.limit_hit => Some(LimitKind::Output),
            // The interpreter's own limits (monty's `ResourceError`).
            ExcType::RecursionError => Some(LimitKind::Recursion),
            ExcType::MemoryError if message.starts_with("memory limit exceeded") => {
                Some(LimitKind::Memory)
            }
            ExcType::TimeoutError if message.contains("time limit exceeded") => {
                Some(LimitKind::WallTime)
            }
            _ => None,
        };
        let kind = match exception.exc_type() {
            _ if limit.is_some() => FailureKind::Limit,
            ExcType::SyntaxError => FailureKind::Syntax,
            ExcType::NotImplementedError if compiling => FailureKind::UnsupportedFeature,
            _ => FailureKind::Runtime,
        };
        let _ = self.printer.flush();
        // A name Monty found undefined, but that a module has as a tool,
        // names the call it meant (the comments on #228): `f = list_issues`.
        // A built-in Monty does not have is said to be one (#739).
        let hint = (exception.exc_type() == ExcType::NameError)
            .then(|| {
                message
                    .strip_prefix("name '")
                    .and_then(|rest| rest.strip_suffix("' is not defined"))
                    .map(|name| self.modules.undefined_note(name))
            })
            .flatten()
            .unwrap_or_default();
        WorkerMessage::Failed {
            kind,
            message: bounded(&format!("{}{hint}", exception.summary())),
            line: exception.traceback().last().map(|frame| frame.start.line),
            partial_output: String::new(),
            limit,
        }
    }

    fn limit(&mut self, limit: LimitKind, message: String) -> WorkerMessage {
        let _ = self.printer.flush();
        WorkerMessage::Failed {
            kind: FailureKind::Limit,
            message,
            line: None,
            partial_output: String::new(),
            limit: Some(limit),
        }
    }

    /// A call to a server function, or to `callgate.read_output`: one
    /// `call`, then the host's `result`.
    fn call(&mut self, call: FunctionCall) -> Result<Step, Fatal> {
        let name = call.function_name.clone();
        let host = name == READ_OUTPUT;
        let refusal = if !host && !self.modules.is_function(&name) {
            Some(MontyException::new(
                ExcType::NameError,
                Some(self.modules.uncallable(&name)),
            ))
        } else if !host && call.args.args().len() > 0 {
            Some(MontyException::new(
                ExcType::TypeError,
                Some(format!(
                    "{name}() takes keyword arguments only, as its stub shows"
                )),
            ))
        } else {
            None
        };
        if let Some(exception) = refusal {
            return Ok(Step::Progress(Box::new(call.resume(
                ExtFunctionResult::Error(exception),
                PrintWriter::Callback(&mut self.printer),
            ))));
        }
        let arguments = if host {
            read_output_arguments(&call.args)
        } else {
            keyword_arguments(&name, &call.args)
        };
        let arguments = match arguments {
            Ok(arguments) => arguments,
            Err(exception) => {
                return Ok(Step::Progress(Box::new(call.resume(
                    ExtFunctionResult::Error(exception),
                    PrintWriter::Callback(&mut self.printer),
                ))));
            }
        };
        self.calls += 1;
        let seq = u64::from(self.calls);
        let at = position(self.code, call.position.start);
        // EXE-006: a gathered or awaited call is a future. Unless it is awaited
        // at once with nothing else to run, it waits to go out with the rest
        // of its batch, when every task waits on one.
        let future = self
            .futures
            .contains(call.position.start, call.position.end);
        if future && !call.allow_eager_await {
            self.unsent.push((
                call.call_id,
                ToolCall {
                    seq,
                    tool: name,
                    arguments,
                    position: at,
                },
            ));
            return Ok(Step::Progress(Box::new(
                call.resume_pending(PrintWriter::Callback(&mut self.printer)),
            )));
        }
        // The futures made before this call have lower `seq`s, and the host
        // takes each `seq` in turn: they go first (K1 of the review of
        // #285), and this call waits for room among the calls out.
        if let Some(end) = self.flush()? {
            return Ok(Step::End(end));
        }
        while u64::try_from(self.outstanding.len()).unwrap_or(u64::MAX) >= MAX_CALLS_IN_FLIGHT {
            self.keep_next_result()?;
        }
        let message = WorkerMessage::Call {
            seq,
            tool: name,
            arguments,
            position: at,
        };
        if let Some(end) = self.send_calls(&message)? {
            return Ok(Step::End(end));
        }
        let outcome = self.await_result(seq)?;
        let print = PrintWriter::Callback(&mut self.printer);
        Ok(Step::Progress(Box::new(if future {
            call.resume_eager(settled(outcome), print)
        } else {
            call.resume(result_of(outcome), print)
        })))
    }

    /// Sends a `call` or `calls` message; the run's end instead when it is
    /// too large for the protocol (EXE-003): nothing is sent for it.
    fn send_calls(&mut self, message: &WorkerMessage) -> Result<Option<WorkerMessage>, Fatal> {
        match message.encode() {
            Ok(frame) => {
                // What the script printed so far goes first, a line not yet
                // ended included: the host keeps the output as it was when
                // each call was made, and a run that a call ends prints only
                // that much (D1 of the ruling on #291's replay).
                self.printer.flush()?;
                write_frame(&frame)?;
                Ok(None)
            }
            Err(ProtocolError::TooLarge { max, .. }) => Ok(Some(self.limit(
                LimitKind::MessageSize,
                format!(
                    "a tool call's arguments are larger than the protocol's {} MiB message limit",
                    max / (1024 * 1024)
                ),
            ))),
            Err(error) => Err(error.into()),
        }
    }

    /// The host's next `result`, which must be for an outstanding call.
    fn next_result(&mut self) -> Result<(u64, CallOutcome), Fatal> {
        match recv()? {
            Some(HostMessage::Result { seq, outcome }) => Ok((seq, outcome)),
            Some(other) => Err(Fatal::Protocol(format!(
                "`{}` while calls wait for their results",
                other.kind()
            ))),
            None => Err(Fatal::Protocol(
                "the host closed the channel while calls wait".into(),
            )),
        }
    }

    /// Call `seq`'s outcome. The host answers in `seq` order, so the results
    /// of earlier futures may come first: they are kept for the task that
    /// awaits them.
    fn await_result(&mut self, seq: u64) -> Result<CallOutcome, Fatal> {
        loop {
            let (answered, outcome) = self.next_result()?;
            if answered == seq {
                return Ok(outcome);
            }
            let Some(call_id) = self.outstanding.remove(&answered) else {
                return Err(Fatal::Protocol(format!(
                    "a result for call {answered} while call {seq} waits"
                )));
            };
            self.buffered.push((call_id, result_of(outcome)));
        }
    }

    /// Every task waits on a future (EXE-006): the answers kept for them go
    /// in; else the futures not sent yet go as one `calls` message, at most
    /// [`MAX_CALLS_IN_FLIGHT`] out at once (ruling 5 on #229: a gather of
    /// more is a `script_error`, and nothing of it is sent), and the next
    /// result is read.
    fn resolve(&mut self, futures: ResolveFutures) -> Result<Step, Fatal> {
        let pending: BTreeSet<u32> = futures.pending_call_ids().iter().copied().collect();
        loop {
            let (ready, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.buffered)
                .into_iter()
                .partition(|(call_id, _)| pending.contains(call_id));
            self.buffered = kept;
            if !ready.is_empty() {
                return Ok(Step::Progress(Box::new(
                    futures.resume(ready, PrintWriter::Callback(&mut self.printer)),
                )));
            }
            if let Some(end) = self.flush()? {
                return Ok(Step::End(end));
            }
            if self.outstanding.is_empty() {
                // A future no call of this worker made: never the case.
                return Ok(Step::Progress(Box::new(futures.abort(
                    MontyException::new(
                        ExcType::RuntimeError,
                        Some("the script waits on a call that was never made".into()),
                    ),
                    PrintWriter::Callback(&mut self.printer),
                ))));
            }
            self.keep_next_result()?;
        }
    }

    /// Sends the futures not sent yet as one `calls` message, at most
    /// [`MAX_CALLS_IN_FLIGHT`] out at once (ruling 5 on #229: a gather of
    /// more is a `script_error`, and nothing of it is sent). The run's end
    /// instead when they cannot go.
    fn flush(&mut self) -> Result<Option<WorkerMessage>, Fatal> {
        if self.unsent.is_empty() {
            return Ok(None);
        }
        let out = u64::try_from(self.unsent.len() + self.outstanding.len()).unwrap_or(u64::MAX);
        if out > MAX_CALLS_IN_FLIGHT {
            let exception = MontyException::new(
                ExcType::RuntimeError,
                Some(format!(
                    "the script awaits {out} tool calls at once; at most \
                     {MAX_CALLS_IN_FLIGHT} can be out together, so gather fewer"
                )),
            );
            return Ok(Some(self.failed(&exception, false)));
        }
        let unsent = std::mem::take(&mut self.unsent);
        for (call_id, call) in &unsent {
            self.outstanding.insert(call.seq, *call_id);
        }
        let message = WorkerMessage::Calls {
            calls: unsent.into_iter().map(|(_, call)| call).collect(),
        };
        self.send_calls(&message)
    }

    /// Reads the host's next result, for a future that is out, and keeps it
    /// for the task that awaits it.
    fn keep_next_result(&mut self) -> Result<(), Fatal> {
        let (answered, outcome) = self.next_result()?;
        let Some(call_id) = self.outstanding.remove(&answered) else {
            return Err(Fatal::Protocol(format!(
                "a result for call {answered}, which is not out"
            )));
        };
        self.buffered.push((call_id, result_of(outcome)));
        Ok(())
    }

    /// The calls sent whose results the run never read: when it ends with
    /// some out (a gather that raised, its error caught), the host may
    /// already have sent them (K2 of the review of #285).
    pub(crate) fn unread(&self) -> BTreeSet<u64> {
        self.outstanding.keys().copied().collect()
    }
}

/// A call's outcome as the script gets it: its value, or the exception
/// it raises.
fn result_of(outcome: CallOutcome) -> ExtFunctionResult {
    match settled(outcome) {
        Ok(value) => ExtFunctionResult::Return(value),
        Err(exception) => ExtFunctionResult::Error(exception),
    }
}

/// [`result_of`] as a settled awaitable's value or exception.
fn settled(outcome: CallOutcome) -> Result<MontyObject, MontyException> {
    match outcome {
        CallOutcome::Value(value) => Ok(to_monty(&value)),
        CallOutcome::Error { kind, message } => {
            let exc_type = match kind {
                CallErrorKind::Denied | CallErrorKind::ApprovalExpired => ExcType::PermissionError,
                CallErrorKind::ToolError | CallErrorKind::Timeout => ExcType::RuntimeError,
                // Two keywords on one argument (#399), as Python says it.
                CallErrorKind::TypeError => ExcType::TypeError,
            };
            Err(MontyException::new(exc_type, Some(message)))
        }
    }
}

/// What a tool call leads to: the run going on, or its end.
enum Step {
    Progress(Box<Result<RunProgress, MontyException>>),
    End(WorkerMessage),
}

/// The output limit's message.
fn output_limit_message() -> String {
    format!(
        "the script printed more than {} MiB",
        MAX_OUTPUT_BYTES / (1024 * 1024)
    )
}

/// `message`, cut to [`MAX_MESSAGE_CHARS`].
fn bounded(message: &str) -> String {
    if message.chars().count() <= MAX_MESSAGE_CHARS {
        return message.to_owned();
    }
    let mut out: String = message.chars().take(MAX_MESSAGE_CHARS).collect();
    out.push('…');
    out
}

/// The line and column (from 1, in characters) of byte `offset` in `code`.
fn position(code: &str, offset: u32) -> Position {
    let offset = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(code.len());
    let offset = (0..=offset)
        .rev()
        .find(|at| code.is_char_boundary(*at))
        .unwrap_or(0);
    let before = &code[..offset];
    let line_start = before.rfind('\n').map_or(0, |at| at + 1);
    let line = before.matches('\n').count() + 1;
    let column = before[line_start..].chars().count() + 1;
    Position {
        line: u32::try_from(line).unwrap_or(u32::MAX),
        column: u32::try_from(column).unwrap_or(u32::MAX),
    }
}

/// A server function's arguments, by name: keyword arguments only, each a
/// value with a JSON form (#113). Anything else is a `TypeError` that names
/// the parameter, and no call is made: a value is never turned into a
/// string to fit.
fn keyword_arguments(name: &str, args: &CallArgs) -> Result<Map<String, Value>, MontyException> {
    let mut arguments = Map::new();
    for (key, value) in args.kwargs() {
        let Some(key) = key.as_str().filter(|_| key.type_name() == "str") else {
            return Err(MontyException::new(
                ExcType::TypeError,
                Some(format!("{name}() keywords must be strings")),
            ));
        };
        // The arguments are an object too: from `**{…}`, a keyword can be
        // a key serde_json keeps for itself, which the host refuses (#588).
        if let Some(private) = private_name(key) {
            return Err(MontyException::new(
                ExcType::TypeError,
                Some(format!(
                    "{name}() got a keyword argument '{private}', which serde_json keeps for \
                     itself, so no tool can be sent it"
                )),
            ));
        }
        let value = json_form(value).map_err(|what| {
            MontyException::new(
                ExcType::TypeError,
                Some(format!(
                    "{name}() argument '{key}' is {what}, which a tool cannot take: pass None, a \
                     bool, an int, a finite float, a str, or a list or dict of those"
                )),
            )
        })?;
        arguments.insert(key.to_owned(), value);
    }
    Ok(arguments)
}

/// The arguments of `callgate.read_output(handle, offset=0, limit=65536)`,
/// positional or keyword as in Python: `handle` a `str`, `offset` and
/// `limit` whole numbers of bytes, 0 or more.
fn read_output_arguments(args: &CallArgs) -> Result<Map<String, Value>, MontyException> {
    let type_error = |message: String| MontyException::new(ExcType::TypeError, Some(message));
    if args.args().len() > READ_OUTPUT_PARAMETERS.len() {
        return Err(type_error(format!(
            "read_output() takes at most {} arguments ({} given)",
            READ_OUTPUT_PARAMETERS.len(),
            args.args().len()
        )));
    }
    let mut given = [None, None, None];
    for (slot, value) in given.iter_mut().zip(args.args()) {
        *slot = Some(value);
    }
    for (key, value) in args.kwargs() {
        let Some(key) = key.as_str().filter(|_| key.type_name() == "str") else {
            return Err(type_error("read_output() keywords must be strings".into()));
        };
        let Some(index) = READ_OUTPUT_PARAMETERS.iter().position(|p| *p == key) else {
            return Err(type_error(format!(
                "read_output() got an unexpected keyword argument '{key}'"
            )));
        };
        if given[index].replace(value).is_some() {
            return Err(type_error(format!(
                "read_output() got multiple values for argument '{key}'"
            )));
        }
    }
    let [handle, offset, limit] = given;
    let handle = match handle {
        Some(handle) if handle.type_name() == "str" => handle.as_str().unwrap_or("").to_owned(),
        Some(_) => return Err(type_error("read_output() handle must be a str".into())),
        None => {
            return Err(type_error(
                "read_output() missing required argument: 'handle'".into(),
            ));
        }
    };
    // The host takes no longer handle: one from the worker would be a
    // protocol violation, which a script must not be able to cause (F1 of
    // the review of the race fixes on #291).
    if handle.len() > READ_OUTPUT_HANDLE_BYTES {
        return Err(MontyException::new(
            ExcType::ValueError,
            Some(format!(
                "read_output() handle must be at most {READ_OUTPUT_HANDLE_BYTES} bytes"
            )),
        ));
    }
    let bytes = |name: &str, value: Option<monty_types::ObjectRef<'_>>, default: u64| match value {
        None => Ok(default),
        Some(value) if value.type_name() == "int" => value
            .as_int()
            .and_then(|n| u64::try_from(n).ok())
            .ok_or_else(|| {
                MontyException::new(
                    ExcType::ValueError,
                    Some(format!(
                        "read_output() {name} must be from 0 to {}",
                        i64::MAX
                    )),
                )
            }),
        Some(_) => Err(type_error(format!("read_output() {name} must be an int"))),
    };
    let offset = bytes("offset", offset, 0)?;
    let limit = bytes("limit", limit, READ_OUTPUT_LIMIT)?;
    let mut arguments = Map::new();
    arguments.insert("handle".into(), Value::String(handle));
    arguments.insert("offset".into(), Value::from(offset));
    arguments.insert("limit".into(), Value::from(limit));
    Ok(arguments)
}

// --- server modules -------------------------------------------------------------------

/// The server modules a run's stubs declare: for each module name (the
/// server's identifier), its functions.
#[derive(Debug, Default, PartialEq, Eq)]
struct Modules {
    modules: BTreeMap<String, BTreeSet<String>>,
    /// The module names, in the order the stubs declare them.
    order: Vec<String>,
    /// For each module, its functions a script cannot call: their `def` has
    /// [`DIRECT_ONLY_MARK`] or [`QUARANTINE_MARK`] on the line directly
    /// above. The hint for a bare name leaves them out, and nothing else
    /// reads this: a call to one still goes to the host, which refuses it
    /// (B2 of the architect's review of #251, and the ruling on it).
    marked: BTreeMap<String, BTreeSet<String>>,
}

impl Modules {
    /// The modules in `stubs`: each starts at a `# server: <name> · …` line,
    /// and its functions are its top-level `def <name>(` lines. A mark counts
    /// only as the whole line, at column 0, directly above such a line.
    fn parse(stubs: &str) -> Modules {
        let mut modules: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut marked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut order = Vec::new();
        let mut current: Option<String> = None;
        let mut above: Option<&str> = None;
        for line in stubs.lines() {
            if let Some(header) = line.strip_prefix("# server: ") {
                let server = header.split(" · ").next().unwrap_or(header).trim();
                let name = identifier(server);
                if !modules.contains_key(&name) && name != HOST_MODULE {
                    order.push(name.clone());
                }
                modules.entry(name.clone()).or_default();
                current = Some(name);
            } else if let Some(rest) = line.strip_prefix("def ") {
                let function = rest.split('(').next().unwrap_or("").trim();
                if let Some(module) = current
                    .as_ref()
                    .filter(|_| identifier(function) == function)
                {
                    modules
                        .entry(module.clone())
                        .or_default()
                        .insert(function.to_owned());
                    if above
                        .is_some_and(|above| above == DIRECT_ONLY_MARK || above == QUARANTINE_MARK)
                    {
                        marked
                            .entry(module.clone())
                            .or_default()
                            .insert(function.to_owned());
                    }
                }
            }
            above = Some(line);
        }
        // The name is callgate's own module (`callgate check` refuses such a
        // server); no stub takes it.
        modules.remove(HOST_MODULE);
        marked.remove(HOST_MODULE);
        Modules {
            modules,
            order,
            marked,
        }
    }

    /// What a script that called the bare name `name` meant: `; call it as
    /// `<module>.<name>(...)``, or one of several, for every module with that
    /// function, in stub order, up to five; empty when no module has it.
    fn bare_name_hint(&self, name: &str) -> String {
        match self.with_function(name).as_slice() {
            [] => String::new(),
            [one] => format!("; call it as `{one}.{name}(...)`"),
            several => format!(
                "; call it as one of {}",
                several
                    .iter()
                    .map(|module| format!("`{module}.{name}(...)`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    /// What a script that called `name`, which is no function of a module, is
    /// told: that it is no tool, or that it is a built-in Monty does not have
    /// (#739), which no tool stands for. A bare tool name names the call it
    /// meant (the comments on #228).
    fn uncallable(&self, name: &str) -> String {
        let hint = self.bare_name_hint(name);
        if is_missing(name) {
            format!("`{name}` is {NOT_HERE}{hint}")
        } else {
            format!("`{name}` is not a tool this script may call{hint}")
        }
    }

    /// What follows Monty's "name '`name`' is not defined": that it is a
    /// built-in Monty does not have (#739), and the call a bare tool name
    /// meant.
    fn undefined_note(&self, name: &str) -> String {
        let hint = self.bare_name_hint(name);
        if is_missing(name) {
            format!(": it is {NOT_HERE}{hint}")
        } else {
            hint
        }
    }

    /// The modules that have a function `name` a script can call, for a
    /// bare name a script called: in stub order, at most five; none for a
    /// name with a module. A marked function is left out.
    fn with_function(&self, name: &str) -> Vec<&str> {
        if name.contains('.') {
            return Vec::new();
        }
        self.order
            .iter()
            .filter(|module| {
                self.modules
                    .get(module.as_str())
                    .is_some_and(|functions| functions.contains(name))
                    && !self
                        .marked
                        .get(module.as_str())
                        .is_some_and(|functions| functions.contains(name))
            })
            .take(5)
            .map(String::as_str)
            .collect()
    }

    /// Whether `name` (`module.function`) is a function of a module.
    fn is_function(&self, name: &str) -> bool {
        name.split_once('.').is_some_and(|(module, function)| {
            self.modules
                .get(module)
                .is_some_and(|functions| functions.contains(function))
        })
    }

    /// The module `name` as an interpreter object: a server module, or
    /// `callgate`.
    fn module(&self, name: &str) -> Option<MontyObject> {
        if name == HOST_MODULE {
            return Some(MontyObject::module(
                HOST_MODULE,
                module_id(HOST_MODULE_INDEX),
                [(
                    MontyObject::string("read_output".to_owned()),
                    MontyObject::function(READ_OUTPUT.to_owned(), None),
                )],
            ));
        }
        let (index, (_, functions)) = self
            .modules
            .iter()
            .enumerate()
            .find(|(_, (module, _))| module.as_str() == name)?;
        Some(MontyObject::module(
            name,
            module_id(index + 1),
            functions.iter().map(|function| {
                (
                    MontyObject::string(function.clone()),
                    MontyObject::function(format!("{name}.{function}"), None),
                )
            }),
        ))
    }

    /// `tools`: every server module.
    fn tools(&self) -> MontyObject {
        MontyObject::module(
            TOOLS_MODULE,
            module_id(0),
            self.modules
                .keys()
                .filter_map(|name| Some((MontyObject::string(name.clone()), self.module(name)?))),
        )
    }

    /// A name the script reads that is not its own: a server module, or
    /// undefined (`NameError`).
    fn lookup(&self, lookup: &NameLookup) -> NameLookupResult {
        if lookup.object_id().is_some() {
            return NameLookupResult::Undefined;
        }
        self.module(&lookup.name)
            .map_or(NameLookupResult::Undefined, NameLookupResult::Value)
    }

    /// What the worker answers for an operation Monty hands to the host.
    ///
    /// An import is answered from the host modules only, by its module name:
    /// since Monty 1.5 it also sends a search path for a `.py` file, which the worker
    /// never reads (scripts have no files), so any other module is not found.
    fn os_call(&self, call: &OsFunctionCall) -> ExtFunctionResult {
        match call {
            OsFunctionCall::Import(import) if import.module == TOOLS_MODULE => {
                ExtFunctionResult::Return(self.tools())
            }
            OsFunctionCall::Import(import) => match self.module(&import.module) {
                Some(module) => ExtFunctionResult::Return(module),
                None => ExtFunctionResult::NotFound(import.module.clone()),
            },
            // `typing.get_type_hints()` of a tool function (Monty 1.5 on): no
            // hints, as Monty gives when a host does not handle it. A tool's
            // types are in its stub, which `get_tool` shows.
            OsFunctionCall::GetTypeHints(_) => ExtFunctionResult::Return(MontyObject::dict([])),
            OsFunctionCall::ImportStubs(names) => {
                ExtFunctionResult::NotFound(names.first().cloned().unwrap_or_default())
            }
            other => {
                let operation: &'static str = other.into();
                ExtFunctionResult::Error(MontyException::new(
                    ExcType::PermissionError,
                    Some(format!(
                        "`{operation}` is not available: scripts have no files, network, \
                         environment or processes. Call tools instead."
                    )),
                ))
            }
        }
    }
}

/// The `callgate` module's index for [`module_id`], past any server's.
const HOST_MODULE_INDEX: usize = 0xffff_ffff;

/// A module's interpreter identity: fixed per run, so runs replay.
fn module_id(index: usize) -> MontyUuid {
    MontyUuid::from_u128(0xca11_9a7e_0000_0000_0000_0000_0000_0000 | index as u128)
}

// --- printed output -------------------------------------------------------------------

/// Sends what the script prints to the host as `log` chunks, keeping
/// nothing but the chunk being filled.
#[derive(Debug, Default)]
struct Printer {
    /// Printed and not sent yet, and its stream.
    pending: String,
    stream: Option<Stream>,
    /// Bytes printed so far, stdout and stderr.
    printed: usize,
    /// The script printed more than [`MAX_OUTPUT_BYTES`].
    limit_hit: bool,
    /// A send failed; reported at the next suspension or the end.
    failed: Option<Fatal>,
}

impl Printer {
    fn write(&mut self, stream: Stream, text: &str) -> Result<(), MontyException> {
        if self.limit_hit || self.printed + text.len() > MAX_OUTPUT_BYTES {
            self.limit_hit = true;
            return Err(MontyException::new(
                ExcType::MemoryError,
                Some(output_limit_message()),
            ));
        }
        self.printed += text.len();
        if self.stream != Some(stream) {
            self.send_pending();
            self.stream = Some(stream);
        }
        self.pending.push_str(text);
        while self.pending.len() >= LOG_CHUNK_BYTES {
            let mut end = LOG_CHUNK_BYTES;
            while !self.pending.is_char_boundary(end) {
                end -= 1;
            }
            let rest = self.pending.split_off(end);
            let chunk = std::mem::replace(&mut self.pending, rest);
            self.send(stream, chunk);
        }
        // A complete line goes now: the kernel can end the worker at any
        // moment (`SIGXCPU`), and what was printed must not die with it.
        if self.pending.ends_with('\n') {
            self.send_pending();
        }
        Ok(())
    }

    fn send(&mut self, stream: Stream, chunk: String) {
        if self.failed.is_none()
            && let Err(fatal) = send(&WorkerMessage::Log { stream, chunk })
        {
            self.failed = Some(fatal);
        }
    }

    fn send_pending(&mut self) {
        let (Some(stream), false) = (self.stream, self.pending.is_empty()) else {
            return;
        };
        let chunk = std::mem::take(&mut self.pending);
        self.send(stream, chunk);
    }

    /// Sends whatever is pending; reports a send that failed.
    fn flush(&mut self) -> Result<(), Fatal> {
        self.send_pending();
        match self.failed.take() {
            Some(fatal) => Err(fatal),
            None => Ok(()),
        }
    }
}

impl PrintWriterCallback for Printer {
    fn stdout_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.write(Stream::Stdout, &output)
    }

    fn stdout_push(&mut self, end: char) -> Result<(), MontyException> {
        self.write(Stream::Stdout, end.encode_utf8(&mut [0; 4]))
    }

    fn stderr_write(&mut self, output: Cow<'_, str>) -> Result<(), MontyException> {
        self.write(Stream::Stderr, &output)
    }

    fn stderr_push(&mut self, end: char) -> Result<(), MontyException> {
        self.write(Stream::Stderr, end.encode_utf8(&mut [0; 4]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STUBS: &str = "\
# server: repo · 2 tools
\"\"\"Server `repo` is `repo` in scripts.\"\"\"
from typing import Any, Literal, NotRequired, TypedDict


def list_issues(*, owner: str, repo: str) -> Any:
    \"\"\"Lists issues.\"\"\"


def get_issue(
    *,
    number: int,
) -> Any: ...
# server: my-crm · 1 tool
\"\"\"Server `my-crm` is `my_crm` in scripts.\"\"\"


def get_customer(*, id: str) -> Any: ...
";

    /// The comments on #228: a bare tool name finds every module with that
    /// function, in stub order.
    #[test]
    fn exe_005_a_bare_name_finds_its_modules_in_stub_order() {
        let modules = Modules::parse(
            "# server: zeta · 1 tool\ndef lookup(*, key: str) -> Any: ...\n\
             # server: alpha · 2 tools\ndef lookup(*, key: str) -> Any: ...\n\
             def other() -> Any: ...\n",
        );
        assert_eq!(modules.with_function("lookup"), ["zeta", "alpha"]);
        assert_eq!(modules.with_function("other"), ["alpha"]);
        assert!(modules.with_function("nothing").is_empty());
        assert!(modules.with_function("alpha.lookup").is_empty());
    }

    #[test]
    fn exe_002_stubs_name_the_modules_and_their_functions() {
        let modules = Modules::parse(STUBS);
        let names: Vec<(&str, Vec<&str>)> = modules
            .modules
            .iter()
            .map(|(module, functions)| {
                (
                    module.as_str(),
                    functions.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                ("my_crm", vec!["get_customer"]),
                ("repo", vec!["get_issue", "list_issues"])
            ]
        );
        assert!(modules.is_function("repo.list_issues"));
        assert!(modules.is_function("my_crm.get_customer"));
        assert!(!modules.is_function("repo.get_customer"));
        assert!(!modules.is_function("os.system"));
        assert_eq!(Modules::parse(""), Modules::default());
    }

    #[test]
    fn exe_004_callgate_is_the_host_module_and_no_server() {
        let stubs =
            format!("{STUBS}# server: callgate · 1 tool\n\ndef fake(*, x: str) -> Any: ...\n");
        let modules = Modules::parse(&stubs);
        assert!(
            !modules.modules.contains_key(HOST_MODULE),
            "a stub took `callgate`"
        );
        assert!(!modules.is_function("callgate.fake"));
        let host = modules.module(HOST_MODULE).expect("the host module");
        assert_eq!(host.type_name(), "module");
        let tools = to_json(modules.tools().as_ref()).to_string();
        assert!(
            !tools.contains("read_output"),
            "`tools` holds the host module: {tools}"
        );
    }

    /// Monty 1.5 and later (#228 step 2): an import is answered from the host modules
    /// by its module name, and its file search path is never read, so a
    /// module that is not a server's, `tools` or `callgate` is not found,
    /// even with a search path; `typing.get_type_hints()` of a tool function
    /// is `{}`, not an error.
    #[test]
    fn exe_002_imports_name_host_modules_only_and_type_hints_are_empty() {
        let modules = Modules::parse(STUBS);
        let import = |module: &str| {
            modules.os_call(&OsFunctionCall::Import(monty_types::ImportArgs {
                module: module.to_owned(),
                search_path: vec!["/".to_owned(), "/tmp".to_owned()],
            }))
        };
        for found in ["repo", "my_crm", "tools", HOST_MODULE] {
            assert!(
                matches!(import(found), ExtFunctionResult::Return(ref module) if module.type_name() == "module"),
                "{found}"
            );
        }
        for missing in ["os", "sys", "repo.list_issues", "secrets"] {
            assert!(
                matches!(import(missing), ExtFunctionResult::NotFound(ref name) if name == missing),
                "{missing}"
            );
        }
        let hints = modules.os_call(&OsFunctionCall::GetTypeHints(
            monty_types::TypeHintsTarget::Function("repo.list_issues".to_owned()),
        ));
        let ExtFunctionResult::Return(hints) = hints else {
            panic!("get_type_hints: {hints:?}");
        };
        assert_eq!(to_json(hints.as_ref()), serde_json::json!({}));
    }

    /// S2 (i) of the architect's read of #315: a module file planted in a
    /// directory of the search path Monty sends is never read; the import is
    /// not found.
    #[test]
    fn exe_002_a_module_file_on_the_search_path_is_never_imported() {
        let dir =
            std::env::temp_dir().join(format!("callgate-worker-planted-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        std::fs::write(dir.join("planted.py"), "X = 1\n").expect("a module file");
        let found =
            Modules::parse(STUBS).os_call(&OsFunctionCall::Import(monty_types::ImportArgs {
                module: "planted".to_owned(),
                search_path: vec![dir.display().to_string()],
            }));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(found, ExtFunctionResult::NotFound(ref name) if name == "planted"),
            "{found:?}"
        );
    }

    /// S2 (ii) of the architect's read of #315: `open`, and the two OS
    /// calls Monty 1.7 added (an exclusive creation and a write at an
    /// offset), are refused as every other OS call is, and change no file:
    /// none is created, and one that exists keeps its bytes (the re-review
    /// of #315: a handler that wrote and then refused would pass a check of
    /// the answer alone).
    #[test]
    fn exe_002_open_and_the_os_calls_monty_1_7_added_are_refused() {
        let modules = Modules::parse(STUBS);
        let dir =
            std::env::temp_dir().join(format!("callgate-worker-written-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a directory");
        let kept = dir.join("kept");
        std::fs::write(&kept, b"kept\n").expect("a file");
        let listing = || {
            let mut names: Vec<_> = std::fs::read_dir(&dir)
                .expect("the directory")
                .map(|entry| entry.expect("an entry").file_name())
                .collect();
            names.sort();
            names
        };
        let before = listing();
        for target in [dir.join("created"), kept.clone()] {
            let path = || monty_types::MontyPath::from(target.display().to_string());
            for call in [
                OsFunctionCall::Open(monty_types::OpenCallArgs {
                    path: path(),
                    mode: monty_types::FileMode::Write(false),
                }),
                OsFunctionCall::CreateExclusive(monty_types::CreateExclusiveCallArgs {
                    path: path(),
                    mode: monty_types::FileMode::Write(false),
                    permissions: 0o600,
                }),
                OsFunctionCall::WriteBytesAt(monty_types::WriteBytesAtArgs {
                    path: path(),
                    offset: 1,
                    data: b"x".to_vec(),
                }),
            ] {
                let answer = modules.os_call(&call);
                let unchanged = (listing(), std::fs::read(&kept).ok());
                assert!(
                    matches!(answer, ExtFunctionResult::Error(ref error) if error.exc_type() == ExcType::PermissionError),
                    "{call:?}: {answer:?}"
                );
                assert_eq!(
                    unchanged,
                    (before.clone(), Some(b"kept\n".to_vec())),
                    "{call:?} changed a file"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn args(positional: Vec<MontyObject>, keywords: Vec<(&str, MontyObject)>) -> CallArgs {
        let mut args = CallArgs::new();
        for value in positional {
            args.push_arg(value);
        }
        for (name, value) in keywords {
            args.push_kwarg(name, value);
        }
        args
    }

    #[test]
    fn exe_004_read_output_takes_positional_or_keyword_arguments() {
        let handle = || MontyObject::string("out_x".to_owned());
        let read = |positional, keywords| read_output_arguments(&args(positional, keywords));
        let expect = |offset: u64, limit: u64| {
            Value::Object(
                [
                    ("handle".to_owned(), Value::from("out_x")),
                    ("offset".to_owned(), Value::from(offset)),
                    ("limit".to_owned(), Value::from(limit)),
                ]
                .into_iter()
                .collect(),
            )
        };
        let ok = |result: Result<Map<String, Value>, MontyException>| {
            Value::Object(result.unwrap_or_else(|e| panic!("refused: {}", e.summary())))
        };
        assert_eq!(ok(read(vec![handle()], vec![])), expect(0, 65536));
        assert_eq!(
            ok(read(
                vec![handle(), MontyObject::int(7)],
                vec![("limit", MontyObject::int(9))]
            )),
            expect(7, 9)
        );
        assert_eq!(
            ok(read(
                vec![],
                vec![("limit", MontyObject::int(0)), ("handle", handle())]
            )),
            expect(0, 0)
        );
        let refused = |positional, keywords, exc: ExcType, says: &str| {
            let error = read(positional, keywords).expect_err("accepted");
            assert_eq!(error.exc_type(), exc, "{}", error.summary());
            assert!(error.summary().contains(says), "{}", error.summary());
        };
        refused(
            vec![],
            vec![],
            ExcType::TypeError,
            "missing required argument: 'handle'",
        );
        refused(
            vec![MontyObject::int(1)],
            vec![],
            ExcType::TypeError,
            "handle must be a str",
        );
        refused(
            vec![handle()],
            vec![("handle", handle())],
            ExcType::TypeError,
            "multiple values for argument 'handle'",
        );
        refused(
            vec![handle()],
            vec![("size", MontyObject::int(1))],
            ExcType::TypeError,
            "'size'",
        );
        refused(
            vec![
                handle(),
                MontyObject::int(1),
                MontyObject::int(2),
                MontyObject::int(3),
            ],
            vec![],
            ExcType::TypeError,
            "at most 3 arguments (4 given)",
        );
        refused(
            vec![handle(), MontyObject::int(-1)],
            vec![],
            ExcType::ValueError,
            "offset",
        );
        refused(
            vec![handle()],
            vec![("limit", MontyObject::float(1.5))],
            ExcType::TypeError,
            "limit must be an int",
        );
        refused(
            vec![handle()],
            vec![("offset", MontyObject::bool(true))],
            ExcType::TypeError,
            "offset must be an int",
        );
    }

    #[test]
    fn exe_004_read_output_refuses_a_handle_longer_than_the_host_takes() {
        // F1 of the architect's review of the race fixes on #291: the host
        // takes a handle of at most 128 bytes and reads a longer one as a
        // worker that is not ours (a protocol violation). A script must not
        // be able to cause that, so the worker refuses such a handle first:
        // the script gets a `ValueError`, as for a bad `offset` or `limit`,
        // and nothing is sent.
        let read = |handle: String| {
            read_output_arguments(&args(vec![MontyObject::string(handle)], vec![]))
        };
        let longest = "h".repeat(128);
        let taken = read(longest.clone()).unwrap_or_else(|e| panic!("refused: {}", e.summary()));
        assert_eq!(taken["handle"], Value::String(longest));
        // Counted in bytes, as the host counts them: 64 two-byte
        // characters are 128 bytes, 65 are 130.
        assert!(read("é".repeat(64)).is_ok(), "64 two-byte characters");
        for long in ["h".repeat(129), "é".repeat(65)] {
            let error = read(long).expect_err("a handle over 128 bytes was taken");
            assert_eq!(error.exc_type(), ExcType::ValueError, "{}", error.summary());
            assert!(
                error.summary().contains("handle must be at most 128 bytes"),
                "{}",
                error.summary()
            );
        }
    }

    #[test]
    fn exe_002_positions_count_lines_and_characters_from_1() {
        let code = "a = 1\nb = é(x)\n";
        assert_eq!(position(code, 0), Position { line: 1, column: 1 });
        let call = u32::try_from(code.find("é").expect("call")).expect("offset");
        assert_eq!(position(code, call), Position { line: 2, column: 5 });
        assert_eq!(position(code, call + 1), Position { line: 2, column: 5 });
        assert_eq!(position(code, 10_000), Position { line: 3, column: 1 });
    }

    // --- B2 of the architect's review of #251: the stubs say it (the ruling on it)

    /// Stubs with a function of each kind: two marked direct only, one
    /// quarantined, and one owner of `lookup` that a script can call.
    fn marked_stubs() -> String {
        format!(
            "# server: zeta · 3 tools\n\
             {DIRECT_ONLY_MARK}\ndef lookup(*, key: str) -> Any: ...\n\
             {DIRECT_ONLY_MARK}\ndef ping() -> Any: ...\n\
             {QUARANTINE_MARK}\ndef held(**arguments) -> Any: ...\n\
             # server: alpha · 1 tool\n\
             def lookup(*, key: str) -> Any: ...\n"
        )
    }

    /// #739: a built-in Monty does not have is said to be one, called or
    /// only named, and a tool of that name is still hinted at after it. Any
    /// other name keeps the words it had.
    #[test]
    fn exe_004_a_missing_builtin_keeps_the_hint_of_a_tool_of_its_name() {
        let modules = Modules::parse(
            "# server: docs · 2 tools\ndef help(*, topic: str) -> Any: ...\n\
             def lookup(*, key: str) -> Any: ...\n",
        );
        let lacks = "a built-in of Python that this Python does not have";
        for (name, called, named) in [
            (
                "super",
                format!("`super` is {lacks}"),
                format!(": it is {lacks}"),
            ),
            (
                "help",
                format!("`help` is {lacks}; call it as `docs.help(...)`"),
                format!(": it is {lacks}; call it as `docs.help(...)`"),
            ),
            (
                "lookup",
                "`lookup` is not a tool this script may call; call it as `docs.lookup(...)`"
                    .to_owned(),
                "; call it as `docs.lookup(...)`".to_owned(),
            ),
            (
                "nope",
                "`nope` is not a tool this script may call".to_owned(),
                String::new(),
            ),
        ] {
            assert_eq!(modules.uncallable(name), called);
            assert_eq!(modules.undefined_note(name), named);
        }
    }

    /// Condition 2: both marks leave a function out of the hint. A bare name
    /// whose only owners are marked gets no hint; with one marked and one
    /// callable owner, the hint names the callable one only.
    #[test]
    fn exe_005_a_marked_function_is_left_out_of_the_hint() {
        let modules = Modules::parse(&marked_stubs());
        assert_eq!(modules.with_function("lookup"), ["alpha"]);
        assert_eq!(
            modules.bare_name_hint("lookup"),
            "; call it as `alpha.lookup(...)`"
        );
        for only_marked in ["ping", "held"] {
            assert!(
                modules.with_function(only_marked).is_empty(),
                "{only_marked}"
            );
            assert_eq!(modules.bare_name_hint(only_marked), "", "{only_marked}");
        }
    }

    /// Condition 1: a mark counts only as the whole line, at column 0,
    /// directly above a column-0 `def`; anywhere else it means nothing.
    #[test]
    fn exe_005_a_mark_anywhere_else_means_nothing() {
        for mark in [DIRECT_ONLY_MARK, QUARANTINE_MARK] {
            for above in [
                format!("    {mark}\n"),
                format!("{mark} \n"),
                format!("{mark}.\n"),
                format!("x = 1  {mark}\n"),
                format!("{mark}\n\n"),
                format!("{mark}\n    \"\"\"A docstring.\"\"\"\n"),
            ] {
                let stubs = format!(
                    "# server: zeta · 1 tool\n{above}def lookup(*, key: str) -> Any: ...\n"
                );
                assert_eq!(
                    Modules::parse(&stubs).with_function("lookup"),
                    ["zeta"],
                    "{above:?}"
                );
            }
        }
    }

    /// Condition 3: the mark changes the hint and nothing else. A marked
    /// function is still a function of its module, so a script's call to it
    /// goes to the host, which refuses it (the gate is the rule); the
    /// modules are those of the same stubs without the marks.
    #[test]
    fn exe_005_a_marked_function_is_still_called() {
        let stubs = marked_stubs();
        let modules = Modules::parse(&stubs);
        for name in ["zeta.lookup", "zeta.ping", "zeta.held", "alpha.lookup"] {
            assert!(modules.is_function(name), "{name}");
        }
        let unmarked = stubs
            .replace(&format!("{DIRECT_ONLY_MARK}\n"), "")
            .replace(&format!("{QUARANTINE_MARK}\n"), "");
        let without = Modules::parse(&unmarked);
        assert_eq!(modules.modules, without.modules);
        assert_eq!(modules.order, without.order);
    }
}
