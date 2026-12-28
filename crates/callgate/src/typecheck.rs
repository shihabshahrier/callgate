//! The type check in `serve` (EXE-005; runtime.md, "Type checking"; the
//! rulings on #228): before a worker runs a script, `callgate-typecheck`
//! checks it against the stubs the worker gets.
//!
//! - **Processes.** A checker is a process of its own, started as a worker
//!   is (`callgate_exec::Sandbox::start`) and confined as one. At most one
//!   per worker of the pool runs a check at a time; an idle one is reused,
//!   with one script in its database at a time, and a new one is started
//!   after [`CHECKS_PER_PROCESS`] checks or past [`MEMORY_MARK_BYTES`], as
//!   workers are.
//! - **Fail open.** A check that passes its bounds, its budget or whose
//!   checker crashes leaves the script unchecked: it runs, and the journal
//!   says why (`type_check`). The gate still checks every call, so it is a
//!   skipped convenience, not a bypass. A session that keeps hitting it
//!   gets one warning in the log.
//! - **One budget per script** (C1 of the architect's review of #251): the
//!   wait for a checker, its start when none is idle, and the exchange
//!   together take at most the smaller of [`CHECK_WALL`] and the run's
//!   `wall_ms` (the checker's `RLIMIT_CPU` behind it). A checker that
//!   replaces a retired or failed one starts in the background, never
//!   under the script that just finished; one started for a script that
//!   ran out of budget still joins the idle ones.
//! - **Backoff.** After [`FAILED_STARTS`] failures in a row, starts that
//!   failed, checks that ended by their budget (A-7 of the delta read of
//!   #251) or checkers that stopped mid-check or answered what their
//!   request cannot hold (F4 of the read of `6b650915`), scripts are not checked (`unavailable`) for a backoff that
//!   starts at [`BACKOFF_FIRST`] and doubles to [`BACKOFF_MOST`]. Then one
//!   check is tried, and no other until it ends: a start that succeeds
//!   ends the backoff, and a failure begins the next, doubled. Only a check
//!   the checker answers ends the row. The log warns once when checks stop
//!   and once when they come back, not once per script.
//! - **Untrusted answers.** The checker parses the model's text, so the
//!   host reads its answers strictly
//!   (`callgate_proto::typecheck::decode_checker_message`) and builds every
//!   word of a `type_error` itself, redacted, then escaped. A name over
//!   the bound comes as `callgate_proto::typecheck::LONG_NAME`, never cut,
//!   so no part of a secret is left to miss the redaction (C3 of the
//!   architect's review of #251).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use callgate_exec::{ProgramDir, Sandbox};
use callgate_journal::{PauseReason, TypeCheckPause};
use callgate_proto::MAX_MESSAGE_BYTES;
use callgate_proto::errors::{ErrorCode, MAX_DETAILS_BYTES, MAX_TEXT_BYTES, ModelError, TRUNCATED};
use callgate_proto::typecheck::{
    CheckRequest, CheckerMessage, Finding, FindingKind, Functions, Unchecked, check_answer,
    check_checker_ready, decode_checker_message,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};
use tokio::time::Instant;

use crate::outputs::Scope;
use crate::redaction::LoadedSecrets;

/// The longest one script's type check may take, the wait for a checker
/// and its start included (the rulings on #228: a wall-time limit per
/// script; C1 of the architect's review of #251), or the run's `wall_ms`
/// if that is smaller. The corpus's scripts take a few milliseconds, and
/// its largest well under a second on a loaded box; past this the script
/// runs unchecked.
pub(crate) const CHECK_WALL: Duration = Duration::from_secs(10);

/// The first backoff after [`FAILED_STARTS`] failures in a row; each
/// failure after its window doubles it, up to [`BACKOFF_MOST`].
pub(crate) const BACKOFF_FIRST: Duration = Duration::from_secs(10);

/// The longest backoff.
pub(crate) const BACKOFF_MOST: Duration = Duration::from_secs(300);

/// How long a new checker has to say `ready`: it builds its database and
/// reads its built-in typeshed first.
const READY_LIMIT: Duration = Duration::from_secs(30);

/// Checks one checker makes before a new one replaces it.
pub(crate) const CHECKS_PER_PROCESS: u32 = 500;

/// A checker whose resident memory passes this is replaced after its check
/// (Linux; elsewhere only [`CHECKS_PER_PROCESS`] applies): half of the
/// 768 MiB address space D2 of the architect's review of #251 ruled, which
/// is its address space (`callgate_typecheck::LIMITS`) without its stack. An ordinary check holds about 80 MB, and
/// 1,200 tools' stubs about 200 MB.
pub(crate) const MEMORY_MARK_BYTES: u64 = 384 * 1024 * 1024;

/// The most parameters an error names; it counts the rest (B3).
const EXPECTED_SHOWN: usize = 16;

/// The most of a checker's stderr kept, its last bytes: what a start that
/// fails says why with (D1 of the architect's review of #251).
const STDERR_TAIL_BYTES: usize = 2048;

/// Failures in a row, starts that fail, checks that end by their budget,
/// or checkers that stop mid-check or answer what their request cannot
/// hold, before checks stop for a backoff.
pub(crate) const FAILED_STARTS: u32 = 3;

/// Unchecked scripts in one session before the log warns, once.
const WARN_AFTER: u32 = 3;

/// What a check gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Checked {
    /// No mistake at a tool call site: the script runs.
    Clean,
    /// Mistakes at tool call sites: the script is refused, `type_error`.
    Refused { findings: Vec<Finding>, total: u32 },
    /// The script was not checked, and runs unchecked.
    Unchecked(Cause),
    /// No mistake at a tool call site, but the checker left out the
    /// sections of these modules (D4 of the architect's review of #251):
    /// the script runs, and its record names them (D-3 of the delta read).
    Partly(Vec<String>),
    /// Checks are paused (`unavailable`): the script runs unchecked, and
    /// its record carries the pause as it was when it was refused (A-7 of
    /// the delta read of #251, the architect's ruling 8043458653).
    Paused(TypeCheckPause),
    /// No checker could start because `serve` is ending
    /// ([`ExecError::is_stopping`](callgate_exec::ExecError::is_stopping),
    /// #633). This is no failure of the checker: no `type_check` record
    /// says a checker crashed, and the session's count of unchecked scripts
    /// does not count it. Nor does the script run unchecked: its run ends
    /// before any worker is taken, with `executor_unavailable`.
    Stopping,
}

/// Why a script was not checked, as the journal's `type_check` record
/// names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cause {
    /// It nests or chains past the pre-scan's bounds.
    Bounds,
    /// The check took longer than [`CHECK_WALL`].
    Timeout,
    /// The checker could not start, or stopped mid-check.
    Crash,
    /// The checker failed on it, for a reason of its own; or the host never
    /// sent it, as its request (script and stubs) is over the frame's
    /// 8 MiB (the architect's read 8081029932 on #251). Neither counts
    /// toward the pause.
    Error,
    /// Checkers failed [`FAILED_STARTS`] times in a row: to start, within a
    /// check's budget, or by stopping mid-check or answering what their
    /// request cannot hold (`crash`): none is tried until the
    /// backoff passes, and then one check at a time.
    Unavailable,
}

impl Cause {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Bounds => "bounds",
            Self::Timeout => "timeout",
            Self::Crash => "crash",
            Self::Error => "error",
            Self::Unavailable => "unavailable",
        }
    }
}

/// A started checker.
struct Process {
    /// The checker's process: entered for the kill of an exit with no stop
    /// (#385), and left before it is reaped.
    child: callgate_exec::Owned,
    stdin: ChildStdin,
    stdout: ChildStdout,
    /// Its working directory, removed when it goes.
    _scratch: ProgramDir,
    checks: u32,
}

/// The state of `serve`'s type check, as the tests read it. `doctor`, in
/// a process of its own, reads it from the journal instead: the newest
/// `type_check` record of cause `unavailable`, when no script run after it
/// was checked (F5 of the architect's read of `6b650915` on #251).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    /// Checkers start, or none was needed yet.
    Up,
    /// Checks stopped after [`FAILED_STARTS`] failed starts: `failed` in
    /// a row so far, and no start is tried for `left` more.
    BackingOff { failed: u32, left: Duration },
}

/// Why a checker did not start.
#[derive(Debug)]
enum StartError {
    /// The sandbox did not start it.
    Exec(callgate_exec::ExecError),
    /// It started and then failed, in words.
    Failed(String),
}

impl StartError {
    /// Whether `serve` is ending, so that no worker starts: no failure of
    /// the checker (#633). Asked of the sandbox's error, never of a text.
    fn is_stopping(&self) -> bool {
        matches!(self, Self::Exec(error) if error.is_stopping())
    }
}

impl From<callgate_exec::ExecError> for StartError {
    fn from(error: callgate_exec::ExecError) -> Self {
        Self::Exec(error)
    }
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exec(error) => error.fmt(f),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

/// Whether checkers start, as the backoff keeps it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Starts {
    /// Failures in a row: starts that failed, checks that ended by their
    /// budget (A-7 of the delta read of #251), and checks that ended as
    /// `crash` (F4 of the architect's read of `6b650915`). A check the checker answers ends the row; a start that
    /// succeeds does not.
    failed: u32,
    /// The next backoff.
    backoff: Duration,
    /// No check is tried before this. Once it has passed, one check is
    /// tried; a start that succeeds then ends the backoff.
    until: Option<Instant>,
    /// The one check tried after a window is running: no other is let in.
    trying: bool,
    /// Why the latest window began: the failure that began it.
    reason: PauseReason,
}

impl Starts {
    /// The pause as it is at `now`, for the record of a script refused a
    /// check (the architect's ruling 8043458653 on A-7): the failures in a
    /// row, why, and what the window has left (none once it has passed).
    fn pause(&self, now: Instant) -> TypeCheckPause {
        let left = self
            .until
            .map_or(Duration::ZERO, |until| until.saturating_duration_since(now));
        TypeCheckPause {
            failures: self.failed,
            reason: self.reason,
            left_ms: u64::try_from(left.as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// The one check tried after a backoff's window (A-7): no other check is
/// let in until it is dropped.
struct Trial<'a>(&'a TypeChecks);

impl Drop for Trial<'_> {
    fn drop(&mut self) {
        lock(&self.0.starts).trying = false;
    }
}

/// One script's type check: the request the checker gets, and what the
/// host reads its answer against (C2 of the review of #251).
#[derive(Debug, Clone)]
pub(crate) struct TypeCheck {
    pub(crate) request: CheckRequest,
    pub(crate) functions: Functions,
}

/// `serve`'s checkers.
pub(crate) struct TypeChecks {
    sandbox: Sandbox,
    idle: Mutex<Vec<Process>>,
    /// One per checker that may run: held while a checker checks, and
    /// while one starts to replace it.
    permits: Arc<Semaphore>,
    wall: Duration,
    first_backoff: Duration,
    starts: Mutex<Starts>,
    /// Unchecked scripts per session, for the one warning.
    unchecked: Mutex<HashMap<Scope, u32>>,
}

impl std::fmt::Debug for TypeChecks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TypeChecks").finish_non_exhaustive()
    }
}

impl TypeChecks {
    /// Checkers started from `program`, at most `size` checking at once.
    pub(crate) fn new(program: impl Into<PathBuf>, size: usize) -> Self {
        Self::with_wall(program, size, CHECK_WALL)
    }

    /// [`new`](Self::new), with `wall` for each check at most.
    pub(crate) fn with_wall(program: impl Into<PathBuf>, size: usize, wall: Duration) -> Self {
        Self::with_limits(program, size, wall, BACKOFF_FIRST)
    }

    /// [`with_wall`](Self::with_wall), with `first_backoff` after
    /// [`FAILED_STARTS`] failed starts.
    pub(crate) fn with_limits(
        program: impl Into<PathBuf>,
        size: usize,
        wall: Duration,
        first_backoff: Duration,
    ) -> Self {
        Self {
            sandbox: Sandbox::new(program),
            idle: Mutex::new(Vec::new()),
            permits: Arc::new(Semaphore::new(size.max(1))),
            wall,
            first_backoff,
            starts: Mutex::new(Starts {
                failed: 0,
                backoff: first_backoff,
                until: None,
                trying: false,
                reason: PauseReason::StartFailed,
            }),
            unchecked: Mutex::new(HashMap::new()),
        }
    }

    /// Starts one checker in the background, so the first script does not
    /// wait for it (`serve`'s start-up). A failure counts toward the
    /// backoff, and the first check says why.
    pub(crate) async fn warm(&self) {
        if let Ok(process) = self.start_counted().await {
            lock(&self.idle).push(process);
        }
    }

    /// Where the type check stands now.
    #[cfg(test)]
    pub(crate) fn state(&self) -> State {
        let starts = *lock(&self.starts);
        match starts.until {
            Some(until) if starts.failed >= FAILED_STARTS => State::BackingOff {
                failed: starts.failed,
                left: until.saturating_duration_since(Instant::now()),
            },
            _ => State::Up,
        }
    }

    /// The check of `check`, within `budget` (the run's `wall_ms`) and
    /// [`CHECK_WALL`], whichever is smaller: the wait for a checker, its
    /// start when none is idle, and the exchange together. Past it the
    /// script is unchecked (`timeout`), and the run goes on.
    pub(crate) async fn check(self: &Arc<Self>, check: &TypeCheck, budget: Duration) -> Checked {
        let deadline = Instant::now() + budget.min(self.wall);
        let trial = match self.admit() {
            Ok(trial) => trial,
            Err(pause) => return Checked::Paused(pause),
        };
        let permit =
            match tokio::time::timeout_at(deadline, self.permits.clone().acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return Checked::Unchecked(Cause::Error),
                Err(_) => return Checked::Unchecked(Cause::Timeout),
            };
        let idle = lock(&self.idle).pop();
        let (process, permit) = match idle {
            Some(process) => (process, permit),
            None => match self.start_for(permit, deadline).await {
                Ok(started) => started,
                Err(checked) => return checked,
            },
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // Spent waiting: the checker is fine, and stays for the next.
            lock(&self.idle).push(process);
            return Checked::Unchecked(Cause::Timeout);
        }
        let (checked, kept, answered) = exchange(process, check, left).await;
        if answered {
            self.answered();
        } else if checked == Checked::Unchecked(Cause::Timeout) {
            // It ended by its budget: a failure, as a failed start is (A-7).
            self.failed("a check ran out of its budget", PauseReason::Budget);
        } else if checked == Checked::Unchecked(Cause::Crash) {
            // A checker that started and then stopped, or answered what its
            // request cannot hold: a failure too, of its own reason (F4 of
            // the architect's read of `6b650915`).
            self.failed(
                "a checker stopped mid-check, or answered what its request cannot hold",
                PauseReason::Crash,
            );
        }
        drop(trial);
        match kept {
            Some(process) if process.checks < CHECKS_PER_PROCESS && !over_mark(&process) => {
                lock(&self.idle).push(process);
            }
            // Retired, or gone after a timeout, a crash or a failure of its
            // own: a new checker takes its place (the rulings on #228), so
            // the checkers keep their number, as the workers do. It starts
            // in the background under this check's permit, never under the
            // script that just finished (C1). A retired one is stopped and
            // reaped first, so neither it nor its descriptors outlive it.
            retired => self.replace(retired, permit),
        }
        checked
    }

    /// Whether a check may go on now (A-7 of the delta read of #251):
    /// `Err` with the pause as it is while a backoff's window lasts, or
    /// while the one check tried after it runs; `Ok(Some(trial))` for that
    /// one check.
    fn admit(&self) -> Result<Option<Trial<'_>>, TypeCheckPause> {
        let mut starts = lock(&self.starts);
        let now = Instant::now();
        if starts.trying {
            return Err(starts.pause(now));
        }
        match starts.until {
            None => Ok(None),
            Some(until) if now < until => Err(starts.pause(now)),
            Some(_) => {
                starts.trying = true;
                Ok(Some(Trial(self)))
            }
        }
    }

    /// Whether no checker may be started in the background now: a
    /// backoff's window lasts, or the one check tried after it runs.
    fn backing_off(&self) -> bool {
        let starts = lock(&self.starts);
        starts.trying || starts.until.is_some_and(|until| Instant::now() < until)
    }

    /// One failure more in a row, a start that failed, a check that ended
    /// by its budget (A-7) or a checker that crashed in a check (F4), for
    /// `reason`: the [`FAILED_STARTS`]th, or
    /// any after it once the window has passed, begins a window of the next
    /// backoff, which doubles, and names its reason. A failure within a
    /// window does not lengthen it.
    fn failed(&self, why: &str, reason: PauseReason) {
        let mut starts = lock(&self.starts);
        starts.failed = starts.failed.saturating_add(1);
        let now = Instant::now();
        let open = starts.until.is_some_and(|until| now < until);
        if starts.failed >= FAILED_STARTS && !open {
            if starts.failed == FAILED_STARTS {
                tracing::warn!(
                    why,
                    failed = starts.failed,
                    backoff_s = starts.backoff.as_secs(),
                    "the type checker failed again and again; scripts run unchecked for a \
                     while, then one check is tried (the gate still checks every call)"
                );
            }
            starts.until = Some(now + starts.backoff);
            starts.backoff = (starts.backoff * 2).min(BACKOFF_MOST);
            starts.reason = reason;
        }
    }

    /// A check the checker answered: the row of failures ends, and so
    /// does any backoff (A-7).
    fn answered(&self) {
        let mut starts = lock(&self.starts);
        if starts.failed >= FAILED_STARTS {
            tracing::warn!("the type checker answers again; scripts are checked again");
        }
        *starts = Starts {
            failed: 0,
            backoff: self.first_backoff,
            until: None,
            trying: starts.trying,
            reason: starts.reason,
        };
    }

    /// A checker started for a check that holds `permit`, by `deadline`:
    /// the start runs in its own task, so a start past the deadline still
    /// joins the idle ones, and the permit with it is let go then.
    async fn start_for(
        self: &Arc<Self>,
        permit: OwnedSemaphorePermit,
        deadline: Instant,
    ) -> Result<(Process, OwnedSemaphorePermit), Checked> {
        let (send, started) = oneshot::channel();
        let checks = self.clone();
        tokio::spawn(async move {
            let process = checks.start_counted().await;
            if let Err(Ok(process)) = send.send(process.map(|process| (process, permit))) {
                lock(&checks.idle).push(process.0);
            }
        });
        match tokio::time::timeout_at(deadline, started).await {
            Ok(Ok(Ok(started))) => Ok(started),
            // `serve` is ending (#633): not a crash.
            Ok(Ok(Err(error))) if error.is_stopping() => {
                tracing::debug!(error = %error, "the type checker did not start");
                Err(Checked::Stopping)
            }
            Ok(Ok(Err(error))) => {
                tracing::debug!(error = %error, "the type checker could not start");
                Err(Checked::Unchecked(Cause::Crash))
            }
            Ok(Err(_)) => Err(Checked::Unchecked(Cause::Crash)),
            Err(_) => Err(Checked::Unchecked(Cause::Timeout)),
        }
    }

    /// Stops `retired`, if any, and starts its replacement, in the
    /// background, holding `permit` until it is idle or failed.
    fn replace(self: &Arc<Self>, retired: Option<Process>, permit: OwnedSemaphorePermit) {
        let checks = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(process) = retired {
                stop(process).await;
            }
            if checks.backing_off() {
                return;
            }
            if let Ok(process) = checks.start_counted().await {
                lock(&checks.idle).push(process);
            }
        });
    }

    /// [`start`](Self::start), counted for the backoff: a failure is one
    /// more in the row ([`failed`](Self::failed)); a start that succeeds
    /// once a window has passed ends the backoff, and leaves the row to
    /// the check it makes (A-7).
    /// A start refused as `serve` ends ([`StartError::is_stopping`]) is
    /// not counted: it is not a failure of the checker, so it is never the
    /// one that begins a backoff and its warning (#633).
    async fn start_counted(&self) -> Result<Process, StartError> {
        let started = self.start().await;
        match &started {
            Ok(_) => {
                let mut starts = lock(&self.starts);
                if starts.until.is_some_and(|until| Instant::now() >= until) {
                    starts.until = None;
                }
            }
            Err(error) if error.is_stopping() => {}
            // Why it failed goes with the warning when checks stop (D1).
            Err(error) => self.failed(
                &format!("a start failed: {error}"),
                PauseReason::StartFailed,
            ),
        }
        started
    }

    /// One checker started as for a script, and a trivial script checked
    /// with it, then stopped (`doctor`): `Err` with why when it does not
    /// start or does not answer the script clean. Not counted for the
    /// backoff.
    pub(crate) async fn probe(&self) -> Result<(), String> {
        let process = self.start().await.map_err(|error| error.to_string())?;
        let check = TypeCheck {
            request: CheckRequest {
                script: "x = 1\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: Functions::new(),
        };
        let (checked, kept, _) = exchange(process, &check, self.wall).await;
        if let Some(process) = kept {
            stop(process).await;
        }
        match checked {
            Checked::Clean => Ok(()),
            other => Err(format!("it did not check a trivial script: {other:?}")),
        }
    }

    /// Counts an unchecked script of `scope`'s session, and warns once when
    /// the session keeps hitting it.
    pub(crate) fn note_unchecked(&self, scope: &Scope, cause: Cause) {
        let mut unchecked = lock(&self.unchecked);
        let count = unchecked.entry(scope.clone()).or_default();
        *count = count.saturating_add(1);
        if *count == WARN_AFTER {
            tracing::warn!(
                cause = cause.as_str(),
                "the type check is unavailable for this session's scripts again and again; they run \
                 unchecked (the gate still checks every call)"
            );
        }
    }

    async fn start(&self) -> Result<Process, StartError> {
        let (mut child, scratch) = self.sandbox.start_program().map_err(StartError::from)?;
        let (Some(stdin), Some(mut stdout)) = (child.take_stdin(), child.take_stdout()) else {
            return Err(StartError::Failed(
                "the type checker's pipes were not set up".into(),
            ));
        };
        // Its stderr is its own: a confinement failure is all it writes.
        // It is read to its end, and its last bytes are kept, so a start
        // that fails says why (D1 of the architect's review of #251).
        let tail = tokio::spawn(stderr_tail(child.take_stderr()));
        let ready = match tokio::time::timeout(READY_LIMIT, read_message(&mut stdout)).await {
            Ok(Ok(ready)) => check_checker_ready(&ready).map_err(|error| error.to_string()),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(format!("it was not ready within {READY_LIMIT:?}")),
        };
        if let Err(reason) = ready {
            child.kill().await;
            let said = tokio::time::timeout(Duration::from_secs(1), tail)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let said = String::from_utf8_lossy(&said);
            let said = said.trim();
            return Err(StartError::Failed(if said.is_empty() {
                reason
            } else {
                format!(
                    "{reason}; its stderr ends: {}",
                    callgate_proto::text::escape_untrusted(said, false)
                )
            }));
        }
        Ok(Process {
            child,
            stdin,
            stdout,
            _scratch: scratch,
            checks: 0,
        })
    }
}

/// One check by `process`, the process when it can check again, and
/// whether the checker answered it, with an answer its request can hold
/// (which ends the backoff's row of failures; A-7).
async fn exchange(
    mut process: Process,
    check: &TypeCheck,
    wall: Duration,
) -> (Checked, Option<Process>, bool) {
    let Ok(frame) = check.request.encode() else {
        // Too large for one frame: never sent, and the checker is fine.
        return (Checked::Unchecked(Cause::Error), Some(process), false);
    };
    let answered = tokio::time::timeout(wall, async {
        process
            .stdin
            .write_all(&frame)
            .await
            .map_err(|error| error.to_string())?;
        process
            .stdin
            .flush()
            .await
            .map_err(|error| error.to_string())?;
        read_message(&mut process.stdout).await
    })
    .await;
    let message = match answered {
        Err(_) => {
            stop(process).await;
            return (Checked::Unchecked(Cause::Timeout), None, false);
        }
        Ok(Err(error)) => {
            tracing::warn!(error = %error, "the type checker stopped mid-check");
            stop(process).await;
            return (Checked::Unchecked(Cause::Crash), None, false);
        }
        Ok(Ok(message)) => message,
    };
    // An answer that does not fit its request is not believed: the
    // checker is replaced, and the script runs unchecked (C2).
    if let Err(error) = check_answer(&check.request, &check.functions, &message) {
        tracing::warn!(error = %error, "the type checker answered what its request cannot hold");
        stop(process).await;
        return (Checked::Unchecked(Cause::Crash), None, false);
    }
    process.checks += 1;
    match message {
        // Sections the checker left out: the script runs, and its record
        // names them (D-3 of the delta read of #251).
        CheckerMessage::Checked {
            findings,
            findings_total,
            left_out,
        } if findings.is_empty() && findings_total == 0 => {
            let checked = if left_out.is_empty() {
                Checked::Clean
            } else {
                Checked::Partly(left_out)
            };
            (checked, Some(process), true)
        }
        CheckerMessage::Checked {
            findings,
            findings_total,
            ..
        } => (
            Checked::Refused {
                findings,
                total: findings_total,
            },
            Some(process),
            true,
        ),
        CheckerMessage::Unchecked {
            cause: Unchecked::Bounds,
        } => (Checked::Unchecked(Cause::Bounds), Some(process), true),
        // Its own failure: a new checker for the next script.
        CheckerMessage::Unchecked {
            cause: Unchecked::Error,
        } => {
            stop(process).await;
            (Checked::Unchecked(Cause::Error), None, true)
        }
        CheckerMessage::Ready { .. } => {
            tracing::warn!("the type checker sent `ready` mid-check");
            stop(process).await;
            (Checked::Unchecked(Cause::Crash), None, false)
        }
    }
}

/// The next message on `stdout`, parsed strictly.
async fn read_message(stdout: &mut ChildStdout) -> Result<CheckerMessage, String> {
    let mut header = [0u8; 4];
    stdout
        .read_exact(&mut header)
        .await
        .map_err(|error| format!("it closed its output: {error}"))?;
    let length = usize::try_from(u32::from_be_bytes(header)).unwrap_or(usize::MAX);
    if length > MAX_MESSAGE_BYTES {
        return Err(format!(
            "a frame of {length} bytes, over {MAX_MESSAGE_BYTES}"
        ));
    }
    let mut frame = Vec::with_capacity(header.len() + length);
    frame.extend_from_slice(&header);
    frame.resize(header.len() + length, 0);
    stdout
        .read_exact(&mut frame[header.len()..])
        .await
        .map_err(|error| format!("it closed its output mid-frame: {error}"))?;
    match decode_checker_message(&frame).map_err(|error| error.to_string())? {
        Some((message, used)) if used == frame.len() => Ok(message),
        _ => Err("an incomplete frame".into()),
    }
}

/// `stderr` read to its end, and its last [`STDERR_TAIL_BYTES`] bytes.
async fn stderr_tail(stderr: Option<ChildStderr>) -> Vec<u8> {
    let Some(mut stderr) = stderr else {
        return Vec::new();
    };
    let mut tail = Vec::new();
    let mut buffer = [0u8; 1024];
    loop {
        match stderr.read(&mut buffer).await {
            Ok(0) | Err(_) => return tail,
            Ok(read) => {
                tail.extend_from_slice(&buffer[..read]);
                let over = tail.len().saturating_sub(STDERR_TAIL_BYTES);
                tail.drain(..over);
            }
        }
    }
}

async fn stop(mut process: Process) {
    process.child.kill().await;
}

/// Whether `process`'s resident memory is past [`MEMORY_MARK_BYTES`]
/// (Linux, from `/proc`; never elsewhere).
fn over_mark(process: &Process) -> bool {
    let Some(pid) = process.child.id() else {
        return true;
    };
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| {
            rest.trim()
                .trim_end_matches("kB")
                .trim()
                .parse::<u64>()
                .ok()
        })
        .is_some_and(|kb| kb.saturating_mul(1024) > MEMORY_MARK_BYTES)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

// --- the answer ---------------------------------------------------------------------------

/// Why a `type_error` refused the script: whole in every rendering (A-4
/// of the delta read of #251).
const TYPE_ERROR_REASON: &str = "The script's calls to tools were checked against the tools' \
                                 stubs before it ran, and this one does not match, so nothing ran.";

/// What to do about a `type_error`: whole in every rendering.
const TYPE_ERROR_NEXT: &str =
    "Fix the call and run the script again; `get_tool` shows the tool's stub.";

/// The bytes the words of a finding on line `line` may take, so that
/// `type_error`'s text (`type_error: Line <line>: <words>. <reason>
/// <next>`) is at most [`MAX_TEXT_BYTES`] with its reason and next whole
/// (A-4 of the delta read of #251).
fn words_room(line: u32) -> usize {
    let around = ErrorCode::TypeError.as_str().len()
        + ": ".len()
        + format!("Line {line}: ").len()
        + ". ".len()
        + TYPE_ERROR_REASON.len()
        + " ".len()
        + TYPE_ERROR_NEXT.len();
    MAX_TEXT_BYTES.saturating_sub(around)
}

/// The `type_error` of run `run_id` for `findings`, `total` of them in all
/// (criteria 1, 6 and 7; ruling 5 of the testability review): the first by
/// line in the text, every one that fits in `details.errors`. Each name is
/// redacted with `secrets`, then escaped (a name over the bound comes as
/// `LONG_NAME`). Each finding's words are cut to what its line leaves of
/// the text, never the reason or next, so the first always fits in
/// `details.errors` too (A-4 of the delta read of #251). `functions` are
/// the request's, as the host wrote its stubs.
pub(crate) fn type_error(
    run_id: &str,
    findings: &[Finding],
    total: u32,
    functions: &Functions,
    secrets: &LoadedSecrets,
) -> ModelError {
    let messages: Vec<(u32, u32, String)> = findings
        .iter()
        .map(|finding| {
            (
                finding.line,
                finding.column,
                describe_within(finding, functions, secrets, words_room(finding.line)),
            )
        })
        .collect();
    let (message, first) = match messages.first() {
        Some((line, column, text)) => (format!("Line {line}: {text}."), Some((*line, *column))),
        None => (
            "The script's calls to tools do not match their stubs.".to_owned(),
            None,
        ),
    };
    let mut details = json!({
        "run_id": run_id,
        "line": first.map(|(line, _)| line),
        "column": first.map(|(_, column)| column),
        // Cut as the other names are, so a name that grows when it is
        // redacted and escaped never pushes the first error out of
        // `errors` (F6 of the architect's read of `6b650915`).
        "tool": findings.first().map(|finding| cut_bytes(
            &shown(&finding.tool, secrets),
            callgate_proto::typecheck::MAX_NAME_BYTES
        )),
        "errors": [],
        "errors_total": total,
    });
    // Past the checker's count bound the total is "at least" (D-4 of the
    // delta read of #251).
    if total > callgate_proto::typecheck::MAX_FINDINGS_COUNTED {
        details["errors_total_at_least"] = json!(true);
    }
    // As many errors as fit in the details' bound, in order.
    let mut errors = Vec::new();
    for (line, column, text) in &messages {
        errors.push(json!({"line": line, "column": column, "message": text}));
        details["errors"] = Value::Array(errors.clone());
        if details.to_string().len() > MAX_DETAILS_BYTES {
            errors.pop();
            details["errors"] = Value::Array(errors.clone());
            break;
        }
    }
    ModelError::new(
        ErrorCode::TypeError,
        message,
        TYPE_ERROR_REASON,
        TYPE_ERROR_NEXT,
    )
    .details(details)
}

/// One finding, in words, with no bound: what the tests read.
#[cfg(test)]
fn describe(finding: &Finding, functions: &Functions, secrets: &LoadedSecrets) -> String {
    describe_within(finding, functions, secrets, usize::MAX)
}

/// One finding, in words, at most `room` bytes: names from the script
/// redacted, every name in the checker's answer quoted as a name. What an
/// argument takes is said from `functions`, the request's, as the host
/// wrote their stubs, never from the checker (A-2 of the delta read of
/// #251). Within `room` (A-4): the parameters shown are as many of the
/// first 16 as fit, then how many more; the argument is named once, and
/// cut by the project's rule when even none of the parameters leaves room
/// for it whole; past that, the words themselves are cut.
fn describe_within(
    finding: &Finding,
    functions: &Functions,
    secrets: &LoadedSecrets,
    room: usize,
) -> String {
    let tool = shown(&finding.tool, secrets);
    let argument = finding
        .argument
        .as_deref()
        .map(|argument| shown(argument, secrets))
        .unwrap_or_default();
    let names: Vec<String> = finding
        .expected
        .iter()
        .take(EXPECTED_SHOWN)
        .map(|name| shown(name, secrets))
        .collect();
    // The first `count` names, and how many more (B3 of the architect's
    // review of #251).
    let listed = |count: usize| {
        if finding.expected.is_empty() {
            return "no arguments".to_owned();
        }
        let more = finding.expected.len() - count;
        let mut listed = names[..count].join(", ");
        match (count, more) {
            (_, 0) => {}
            (0, more) => listed = format!("{more} parameters"),
            (_, more) => {
                let _ = write!(listed, ", and {more} more");
            }
        }
        listed
    };
    let takes = || {
        let function = finding.tool.strip_prefix("tools.").unwrap_or(&finding.tool);
        finding.argument.as_deref().and_then(|argument| {
            functions
                .get(function)
                .and_then(|signature| signature.type_of(argument))
        })
    };
    let say = |argument: &str, expected: &str| match finding.kind {
        // The tool's stub takes no other keyword: its schema is closed. The
        // model may know better than the schema, so the text names the way
        // through, which the check does not read (A4 of the architect's
        // review of #251), and the keyword once (A-4 of the delta read).
        FindingKind::UnknownArgument => format!(
            "{tool}() got unexpected argument \"{argument}\"; expected {expected} (if the tool \
             takes it although its schema does not say so, pass it with **{{\"name\": value}}, \
             the name as the key, which the check does not read)"
        ),
        FindingKind::MissingArgument => {
            format!("{tool}() is missing its required argument \"{argument}\"; expected {expected}")
        }
        FindingKind::ArgumentType => match takes() {
            Some(wanted) => format!(
                "{tool}() got the wrong type for argument \"{argument}\"; it takes {}",
                shown(wanted, secrets)
            ),
            None => format!("{tool}() got the wrong type for argument \"{argument}\""),
        },
        FindingKind::PositionalArgument => {
            format!("{tool}() takes keyword arguments only; expected {expected}")
        }
        FindingKind::UnknownTool => match tool.split_once('.') {
            Some((server, name)) => {
                format!("{tool} is no tool: server `{server}` has no tool `{name}`")
            }
            None => format!("{tool} is no tool"),
        },
        FindingKind::BareName => {
            let calls: Vec<String> = finding
                .candidates
                .iter()
                .map(|candidate| format!("`{}(...)`", shown(candidate, secrets)))
                .collect();
            match calls.as_slice() {
                [one] => format!("`{tool}` is not defined; call it as {one}"),
                several => format!(
                    "`{tool}` is not defined; call it as one of {}",
                    several.join(", ")
                ),
            }
        }
    };
    // As many names as fit with the argument whole.
    for count in (0..=names.len()).rev() {
        let words = say(&argument, &listed(count));
        if words.len() <= room {
            return words;
        }
    }
    // None does: the argument cut to what is left, then the words.
    let around = say("", &listed(0)).len();
    let argument = cut_bytes(&argument, room.saturating_sub(around));
    cut_bytes(&say(&argument, &listed(0)), room)
}

/// `text` cut to at most `max` bytes by the project's rule, ending with
/// [`TRUNCATED`] when cut (`callgate_proto::text`). It is redacted and
/// escaped already.
fn cut_bytes(text: &str, max: usize) -> String {
    callgate_proto::text::redact_and_cut_bytes(text, max, TRUNCATED, None)
}

/// `name`, redacted, then escaped by the project's rule for untrusted
/// text (`callgate_proto::text`; C2 of the review of #251): control,
/// bidi, zero-width and other invisible characters, and a stack of marks,
/// are written as escapes. A name from the script is the model's text,
/// and the checker's answer is untrusted.
fn shown(name: &str, secrets: &LoadedSecrets) -> String {
    callgate_proto::text::escape_untrusted(&secrets.text(name), false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(line: u32, kind: FindingKind, argument: Option<&str>) -> Finding {
        Finding {
            line,
            column: 1,
            kind,
            tool: "repo.create_pull_request".into(),
            argument: argument.map(str::to_owned),
            expected: ["owner", "repo", "title", "head", "base", "body"]
                .map(str::to_owned)
                .to_vec(),
            candidates: Vec::new(),
        }
    }

    /// Criterion 7's golden text: interface.md's example, which errors.md
    /// shows for `type_error`, is exactly what a refused script gets.
    #[test]
    fn exe_005_the_type_error_is_errors_md_example() {
        let error = type_error(
            "run_1",
            &[finding(4, FindingKind::UnknownArgument, Some("repository"))],
            1,
            &Functions::new(),
            &LoadedSecrets::default(),
        );
        let catalog = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/reference/errors.md"
        ))
        .expect("errors.md");
        let section = catalog
            .split("### type_error")
            .nth(1)
            .and_then(|rest| rest.split("```text\n").nth(1))
            .and_then(|rest| rest.split("\n```").next())
            .expect("the type_error example");
        assert_eq!(error.text(), section);
        assert_eq!(error.code(), ErrorCode::TypeError);
    }

    /// F6 of the architect's read of `6b650915` on #251: `details.tool` is
    /// cut as the other names are, so a long tool name that grows when it
    /// is escaped (512 control characters, each written as an escape)
    /// never pushes the first error out of `details.errors`.
    #[test]
    fn exe_005_a_long_tool_name_never_pushes_the_first_error_out_of_the_details() {
        let mut long = finding(1, FindingKind::UnknownArgument, Some("wrong"));
        long.tool = "\u{1}".repeat(callgate_proto::typecheck::MAX_NAME_BYTES);
        let error = type_error(
            "run_1",
            &[long],
            1,
            &Functions::new(),
            &LoadedSecrets::default(),
        );
        let details = error.structured()["details"].clone();
        assert!(details.to_string().len() <= MAX_DETAILS_BYTES, "{details}");
        assert_eq!(
            details["errors"].as_array().map(Vec::len),
            Some(1),
            "the first error was pushed out: {details}"
        );
        let tool = details["tool"].as_str().expect("a tool");
        assert!(
            tool.len() <= callgate_proto::typecheck::MAX_NAME_BYTES,
            "{} bytes",
            tool.len()
        );
    }

    /// Ruling 5 of the testability review: as many errors as fit in 4,096
    /// bytes of details, in order, with the total; the details stay JSON.
    #[test]
    fn exe_005_the_details_hold_what_fits_and_count_the_rest() {
        let findings: Vec<Finding> = (1..=150)
            .map(|line| finding(line, FindingKind::UnknownArgument, Some("wrong")))
            .collect();
        let error = type_error(
            "run_1",
            &findings,
            150,
            &Functions::new(),
            &LoadedSecrets::default(),
        );
        let details = error.structured()["details"].clone();
        assert!(details.is_object(), "{details}");
        assert!(details.to_string().len() <= MAX_DETAILS_BYTES, "{details}");
        assert_eq!(details["errors_total"], 150);
        let shown = details["errors"].as_array().expect("errors").len();
        assert!((1..150).contains(&shown), "{shown}");
        assert_eq!(details["errors"][0]["line"], 1);
        assert!(error.text().starts_with("type_error: Line 1: "));
    }

    /// Each kind of finding in words, a bare name's servers in order.
    #[test]
    fn exe_005_each_finding_reads_as_words() {
        let secrets = LoadedSecrets::default();
        let mut bare = finding(2, FindingKind::BareName, None);
        bare.tool = "lookup".into();
        bare.candidates = vec!["alpha.lookup".into(), "beta.lookup".into()];
        let mut unknown = finding(3, FindingKind::UnknownTool, None);
        unknown.tool = "repo.list_isues".into();
        let typed = finding(4, FindingKind::ArgumentType, Some("limit"));
        let functions = takes("limit", "int");
        for (finding, said) in [
            (
                bare,
                "`lookup` is not defined; call it as one of `alpha.lookup(...)`, `beta.lookup(...)`",
            ),
            (
                unknown,
                "repo.list_isues is no tool: server `repo` has no tool `list_isues`",
            ),
            (
                typed,
                "repo.create_pull_request() got the wrong type for argument \"limit\"; it takes int",
            ),
            (
                finding(5, FindingKind::MissingArgument, Some("repo")),
                "repo.create_pull_request() is missing its required argument \"repo\"; expected \
                 owner, repo, title, head, base, body",
            ),
            (
                finding(6, FindingKind::PositionalArgument, None),
                "repo.create_pull_request() takes keyword arguments only; expected owner, repo, \
                 title, head, base, body",
            ),
        ] {
            assert_eq!(describe(&finding, &functions, &secrets), said);
        }
    }

    /// The request's functions, `repo.create_pull_request`'s parameter
    /// `parameter` taking `annotation` in its stub.
    fn takes(parameter: &str, annotation: &str) -> Functions {
        Functions::from([(
            "repo.create_pull_request".to_owned(),
            callgate_proto::typecheck::Signature {
                parameters: vec![(parameter.to_owned(), annotation.to_owned())],
                keywords: None,
            },
        )])
    }

    /// A run's `wall_ms` long enough that a test's own wall decides.
    const RUN_WALL: Duration = Duration::from_secs(30);

    /// A checker that is ready, then never answers, or answers nothing
    /// before it exits: the script is unchecked, for a timeout or a crash,
    /// and a new checker takes its place.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_slow_or_dead_checker_leaves_the_script_unchecked() {
        let dir = tempfile::tempdir().expect("dir");
        // `ready` as a frame: its 4-byte length, then the JSON, at the
        // protocol version the host expects.
        let json = format!(
            r#"{{"type":"ready","protocol":{}}}"#,
            callgate_proto::PROTOCOL_VERSION
        );
        let ready = format!(r"printf '\000\000\000\{:03o}{json}'", json.len());
        let fake = |name: &str, then: &str| {
            let path = dir.path().join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{ready}\n{then}\n")).expect("script");
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
            path
        };
        let request = TypeCheck {
            request: CheckRequest {
                script: "x = 1\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: Functions::new(),
        };
        let slow = Arc::new(TypeChecks::with_wall(
            fake("slow", "sleep 30"),
            1,
            Duration::from_millis(300),
        ));
        slow.warm().await;
        let first = lock(&slow.idle)
            .last()
            .and_then(|process| process.child.id());
        assert_eq!(
            slow.check(&request, RUN_WALL).await,
            Checked::Unchecked(Cause::Timeout)
        );
        // Its replacement may start in the background (C1 of the review of
        // #251): it is idle within a few seconds.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while lock(&slow.idle).is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let idle: Vec<Option<u32>> = lock(&slow.idle)
            .iter()
            .map(|process| process.child.id())
            .collect();
        assert_eq!(idle.len(), 1, "one checker in its place");
        assert_ne!(idle[0], first, "a timed-out checker was kept");
        let dead = Arc::new(TypeChecks::new(fake("dead", "exit 0"), 1));
        assert_eq!(
            dead.check(&request, RUN_WALL).await,
            Checked::Unchecked(Cause::Crash)
        );
        let missing = Arc::new(TypeChecks::new(dir.path().join("none"), 1));
        assert_eq!(
            missing.check(&request, RUN_WALL).await,
            Checked::Unchecked(Cause::Crash)
        );
    }

    /// #615, point 6 of the ruling 8143242573: a check whose future is
    /// dropped while it holds its checker (a checker that is ready, then
    /// never answers) lets that checker go. Within 5 s the host has waited
    /// for it itself (`callgate_exec::children_waited`), and its pid is
    /// gone, not even a zombie.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_002_the_type_checker_of_a_cancelled_check_is_waited_for_by_the_host() {
        let dir = tempfile::tempdir().expect("dir");
        let json = format!(
            r#"{{"type":"ready","protocol":{}}}"#,
            callgate_proto::PROTOCOL_VERSION
        );
        let ready = format!(r"printf '\000\000\000\{:03o}{json}'", json.len());
        let path = dir.path().join("never-answers");
        std::fs::write(&path, format!("#!/bin/sh\n{ready}\nexec sleep 60\n")).expect("script");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let checks = Arc::new(TypeChecks::with_wall(path, 1, Duration::from_secs(60)));
        checks.warm().await;
        until_idle(&checks).await;
        let pid = lock(&checks.idle)
            .last()
            .and_then(|process| process.child.id())
            .expect("the checker's pid");
        let before = callgate_exec::children_waited();
        let request = TypeCheck {
            request: CheckRequest {
                script: "x = 1\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: Functions::new(),
        };
        let checking = tokio::spawn({
            let checks = checks.clone();
            async move { checks.check(&request, RUN_WALL).await }
        });
        let began = std::time::Instant::now();
        while !lock(&checks.idle).is_empty() {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "the check did not take the checker within 10 s"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Slack for the request to be sent; the checker is the check's
        // from the moment it left the idle list.
        tokio::time::sleep(Duration::from_millis(200)).await;
        checking.abort();
        let ended = checking.await;
        assert!(
            ended
                .as_ref()
                .is_err_and(tokio::task::JoinError::is_cancelled),
            "{ended:?}"
        );
        let began = std::time::Instant::now();
        while callgate_exec::children_waited() == before && began.elapsed() < Duration::from_secs(5)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            callgate_exec::children_waited() > before,
            "the host did not wait itself for the cancelled check's checker ({pid}) within 5 s"
        );
        let began = std::time::Instant::now();
        while std::path::Path::new(&format!("/proc/{pid}")).exists() {
            assert!(
                began.elapsed() < Duration::from_secs(1),
                "the cancelled check's checker {pid} is still there, as a zombie, though it was \
                 waited for"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    // --- C1 of the architect's review of #251: one budget per script --------------------

    /// A fake checker at `dir/name`: a shell script that, when `ready` is
    /// set, first says `ready` at the protocol version, then runs `then`.
    #[cfg(target_os = "linux")]
    fn fake_checker(dir: &std::path::Path, name: &str, ready: bool, then: &str) -> PathBuf {
        let json = format!(
            r#"{{"type":"ready","protocol":{}}}"#,
            callgate_proto::PROTOCOL_VERSION
        );
        let say_ready = if ready {
            format!(r"printf '\000\000\000\{:03o}{json}'", json.len())
        } else {
            String::new()
        };
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{say_ready}\n{then}\n")).expect("script");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    }

    #[cfg(target_os = "linux")]
    fn a_request() -> TypeCheck {
        TypeCheck {
            request: CheckRequest {
                script: "x = 1\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: Functions::new(),
        }
    }

    /// `checks.check` within `limit`, or the test fails saying it took
    /// longer: with the time it took.
    #[cfg(target_os = "linux")]
    async fn check_within(
        checks: &Arc<TypeChecks>,
        budget: Duration,
        limit: Duration,
    ) -> (Checked, Duration) {
        let began = std::time::Instant::now();
        let checked = tokio::time::timeout(limit, checks.check(&a_request(), budget))
            .await
            .unwrap_or_else(|_| panic!("the check took longer than {limit:?}"));
        (checked, began.elapsed())
    }

    /// The architect's read 8081029932 on #251 and answer 8081081816,
    /// carried to #517: a request over the frame's 8 MiB, script and stubs
    /// together, is never sent. The script runs unchecked, `error`, and
    /// that is no failure: three in a row, after two failed starts (one
    /// more failure would pause checks), neither pause checks nor end the
    /// row, and the next ordinary script is checked by the same checker.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_request_over_the_frame_runs_unchecked_and_is_no_failure() {
        let dir = tempfile::tempdir().expect("dir");
        let starts = dir.path().join("starts");
        // Answers the first request it is sent, clean, and stays. Were a
        // request over the frame sent, it would be answered clean too.
        let clean = r#"{"type":"checked","findings":[],"findings_total":0,"left_out":[]}"#;
        let program = fake_checker(
            dir.path(),
            "answers",
            true,
            &format!(
                "echo started >> '{starts}'\nhead -c 4 >/dev/null\nprintf '\\000\\000\\000\\{len:03o}{clean}'\nsleep 60",
                starts = starts.display(),
                len = clean.len(),
            ),
        );
        let checks = Arc::new(TypeChecks::new(program, 1));
        let over = TypeCheck {
            request: CheckRequest {
                script: "x = 1\n".into(),
                stubs: format!(
                    "# server: big · 1 tool\n# {}\n",
                    "x".repeat(callgate_proto::MAX_MESSAGE_BYTES)
                ),
                callable: Vec::new(),
            },
            functions: Functions::new(),
        };
        assert!(over.request.encode().is_err(), "the request fits the frame");
        lock(&checks.starts).failed = 2;
        for n in 1..=3 {
            let checked = tokio::time::timeout(
                Duration::from_secs(20),
                checks.check(&over, Duration::from_secs(10)),
            )
            .await
            .unwrap_or_else(|_| panic!("check {n} was not answered in time"));
            assert_eq!(checked, Checked::Unchecked(Cause::Error), "check {n}");
            assert_eq!(
                lock(&checks.starts).failed,
                2,
                "check {n}: the request over the frame counted as a failure, or ended the row"
            );
            assert_eq!(checks.state(), State::Up, "check {n}");
        }
        let (checked, _) =
            check_within(&checks, Duration::from_secs(10), Duration::from_secs(20)).await;
        assert_eq!(checked, Checked::Clean, "the next ordinary script");
        assert_eq!(checks.state(), State::Up);
        let started = std::fs::read_to_string(&starts).unwrap_or_default();
        assert_eq!(started.lines().count(), 1, "the checker was replaced");
    }

    /// A checker that never says `ready`: the script waits its budget at
    /// most, not the 30 s a start may take, and runs unchecked.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_checker_that_never_says_ready_costs_a_script_its_budget_at_most() {
        let dir = tempfile::tempdir().expect("dir");
        let checks = Arc::new(TypeChecks::new(
            fake_checker(dir.path(), "mute", false, "sleep 60"),
            1,
        ));
        let (checked, took) =
            check_within(&checks, Duration::from_millis(500), Duration::from_secs(5)).await;
        assert_eq!(checked, Checked::Unchecked(Cause::Timeout));
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    /// A checker that hangs on every script: each script waits its own
    /// budget (the run's `wall_ms` when it is under `CHECK_WALL`), not
    /// `CHECK_WALL`, and the next one is not held up by a replacement's
    /// start.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_checker_that_hangs_on_every_script_costs_each_its_budget() {
        let dir = tempfile::tempdir().expect("dir");
        let checks = Arc::new(TypeChecks::new(
            fake_checker(dir.path(), "hang", true, "sleep 60"),
            1,
        ));
        checks.warm().await;
        for _ in 0..3 {
            let (checked, took) =
                check_within(&checks, Duration::from_millis(400), Duration::from_secs(5)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout));
            assert!(took < Duration::from_millis(1500), "{took:?}");
        }
    }

    /// Eight scripts at once with one checker slot and a checker that
    /// hangs: each keeps its own budget, the wait for the slot included,
    /// so all eight are answered within about one budget, not eight.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exe_005_eight_scripts_at_once_with_one_slot_each_keep_their_budget() {
        let dir = tempfile::tempdir().expect("dir");
        let checks = Arc::new(TypeChecks::new(
            fake_checker(dir.path(), "hang", true, "sleep 60"),
            1,
        ));
        checks.warm().await;
        let began = std::time::Instant::now();
        let mut all = Vec::new();
        for _ in 0..8 {
            let checks = checks.clone();
            all.push(tokio::spawn(async move {
                checks.check(&a_request(), Duration::from_millis(500)).await
            }));
        }
        for one in all {
            let checked = tokio::time::timeout(Duration::from_secs(5), one)
                .await
                .expect("a script waited past five budgets")
                .expect("task");
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout));
        }
        let took = began.elapsed();
        assert!(took < Duration::from_secs(2), "eight scripts took {took:?}");
    }

    /// Starts that fail three times in a row stop the checks for a
    /// backoff: the fourth script tries no start, runs unchecked
    /// (`unavailable`, `Checked::Paused`) at once, and `state()` says so. Once the backoff
    /// passes, one start is tried again; it fails, and the backoff doubles.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_three_failed_starts_back_off_then_one_start_is_tried_again() {
        let dir = tempfile::tempdir().expect("dir");
        let starts = dir.path().join("starts");
        let program = fake_checker(
            dir.path(),
            "broken",
            false,
            &format!("echo started >> '{}'\nexit 1", starts.display()),
        );
        let counted = || {
            std::fs::read_to_string(&starts)
                .unwrap_or_default()
                .lines()
                .count()
        };
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            CHECK_WALL,
            Duration::from_millis(800),
        ));
        let budget = Duration::from_secs(5);
        for n in 1..=3 {
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(10)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Crash), "start {n}");
        }
        assert_eq!(counted(), 3);
        assert!(
            matches!(checks.state(), State::BackingOff { failed: 3, .. }),
            "{:?}",
            checks.state()
        );
        let (checked, took) = check_within(&checks, budget, Duration::from_secs(10)).await;
        assert!(matches!(checked, Checked::Paused(_)), "{checked:?}");
        assert!(took < Duration::from_millis(200), "{took:?}");
        assert_eq!(counted(), 3, "a start was tried during the backoff");
        tokio::time::sleep(Duration::from_millis(900)).await;
        let (checked, _) = check_within(&checks, budget, Duration::from_secs(10)).await;
        assert_eq!(checked, Checked::Unchecked(Cause::Crash));
        assert_eq!(counted(), 4, "one start once the backoff passed");
        let (checked, _) = check_within(&checks, budget, Duration::from_secs(10)).await;
        assert!(matches!(checked, Checked::Paused(_)), "{checked:?}");
        match checks.state() {
            State::BackingOff { failed: 4, left } => {
                assert!(left > Duration::from_millis(1000), "not doubled: {left:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// A start that succeeds ends the backoff: the state is `Up` again.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_start_that_succeeds_ends_the_backoff() {
        let dir = tempfile::tempdir().expect("dir");
        let flag = dir.path().join("works");
        // Fails until the file `works` exists, then is a checker that
        // answers its check, clean, and stays. One that answered nothing
        // would be a crash after the start, which now counts toward the
        // backoff too (F4 of the architect's read of `6b650915`).
        let ready = format!(
            r#"{{"type":"ready","protocol":{}}}"#,
            callgate_proto::PROTOCOL_VERSION
        );
        let clean = r#"{"type":"checked","findings":[],"findings_total":0,"left_out":[]}"#;
        let script = format!(
            "if [ ! -e '{flag}' ]; then exit 1; fi\n\
             printf '\\000\\000\\000\\{len:03o}{ready}'\n\
             printf '\\000\\000\\000\\{clean_len:03o}{clean}'\n\
             exec cat >/dev/null",
            flag = flag.display(),
            len = ready.len(),
            clean_len = clean.len(),
        );
        let program = fake_checker(dir.path(), "flaky", false, &script);
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            CHECK_WALL,
            Duration::from_millis(300),
        ));
        for _ in 0..3 {
            check_within(&checks, Duration::from_secs(5), Duration::from_secs(10)).await;
        }
        assert!(matches!(checks.state(), State::BackingOff { .. }));
        std::fs::write(&flag, "").expect("flag");
        tokio::time::sleep(Duration::from_millis(400)).await;
        let (checked, _) =
            check_within(&checks, Duration::from_secs(5), Duration::from_secs(10)).await;
        assert_eq!(checked, Checked::Clean, "it started, then answered");
        assert_eq!(checks.state(), State::Up);
    }

    /// A start that the closed scratch registry refuses is `serve` ending,
    /// not a checker that failed (#633, ruling 8133681473 on the reviewer's
    /// finding 3, 8133641235). It is not counted toward the failures in a
    /// row, so it is never the third, which would begin a backoff and warn
    /// that the type checker failed again and again. Two failed starts,
    /// then the release that `main` makes as the process ends, then one
    /// more check: its start is refused, and the state stays `Up`. Like the
    /// scratch tests, this needs a process of its own, as nextest runs it:
    /// `release_scratch` is the process's.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_start_refused_as_serve_ends_is_not_a_failed_start() {
        let dir = tempfile::tempdir().expect("dir");
        let program = fake_checker(dir.path(), "broken", false, "exit 1");
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            CHECK_WALL,
            Duration::from_millis(800),
        ));
        let budget = Duration::from_secs(5);
        for n in 1..=2 {
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(10)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Crash), "start {n}");
        }
        assert_eq!(checks.state(), State::Up);
        callgate_exec::release_scratch();
        let (checked, _) = check_within(&checks, budget, Duration::from_secs(10)).await;
        // Not a checker that failed, and nothing a script goes on with (the
        // note 8133899485, its condition 8133929228 and the ruling
        // 8137438344): not `Unchecked`, nor `Clean`, `Partly` or `Paused`.
        assert!(
            !matches!(
                checked,
                Checked::Unchecked(_) | Checked::Clean | Checked::Partly(_) | Checked::Paused(_)
            ),
            "a start refused as serve ends was answered with a variant a script goes on with: \
             {checked:?}"
        );
        // The positive form, which needs the source's variant (the ruling
        // 8137438344): `Stopping`.
        assert_eq!(checked, Checked::Stopping);
        assert_eq!(
            checks.state(),
            State::Up,
            "a start refused as serve ends was counted as the third failure in a row"
        );
    }

    /// C1 of the architect's review of #251, pinned as its delta read asks:
    /// a checker that replaces one whose check ran out of its budget starts
    /// in the background, never under the script that just finished. This
    /// fake says `ready` at once on its first start and 2 s late on every
    /// later one, then hangs: each script still ends within about its
    /// budget, the second one too, though it waits for the slot the
    /// replacement holds, and the replacement does start.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_slow_replacement_does_not_start_under_the_script() {
        let dir = tempfile::tempdir().expect("dir");
        let count = dir.path().join("count");
        let ready = format!(
            r#"{{"type":"ready","protocol":{}}}"#,
            callgate_proto::PROTOCOL_VERSION
        );
        let script = format!(
            "n=$(cat '{count}' 2>/dev/null || echo 0)\nn=$((n + 1))\necho $n > '{count}'\n\
             if [ $n -ge 2 ]; then sleep 2; fi\n\
             printf '\\000\\000\\000\\{len:03o}{ready}'\nsleep 60",
            count = count.display(),
            len = ready.len(),
        );
        let program = fake_checker(dir.path(), "slow-later", false, &script);
        let checks = Arc::new(TypeChecks::new(program, 1));
        let budget = Duration::from_millis(400);
        for n in 1..=2 {
            let (checked, took) = check_within(&checks, budget, Duration::from_secs(10)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "script {n}");
            assert!(took < Duration::from_millis(1200), "script {n}: {took:?}");
        }
        tokio::time::sleep(Duration::from_millis(2500)).await;
        let started = std::fs::read_to_string(&count).unwrap_or_default();
        assert_eq!(started.trim(), "2", "the replacement started");
    }

    // --- A-7 of the delta read of #251 at `23a1ae57` ---------------------------------------

    /// A checker that says `ready`, then writes a line to `starts` and
    /// hangs on every script.
    #[cfg(target_os = "linux")]
    fn hanging_checker(dir: &std::path::Path, starts: &std::path::Path) -> PathBuf {
        fake_checker(
            dir,
            "hang",
            true,
            &format!("echo started >> '{}'\nsleep 60", starts.display()),
        )
    }

    /// Waits, no longer than a start may take, until a checker is idle, for a
    /// check that has to end in its exchange with one. A check's budget also
    /// covers the wait for a checker and its start, and a budget that ends
    /// there is not counted as a failure, by design: on a loaded machine a
    /// start can take longer than a test's short budget (#641).
    #[cfg(target_os = "linux")]
    async fn until_idle(checks: &TypeChecks) {
        let by = std::time::Instant::now() + READY_LIMIT + Duration::from_secs(5);
        while lock(&checks.idle).is_empty() {
            assert!(
                std::time::Instant::now() < by,
                "no checker was idle in time"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// The budget of a check that starts its own checker and has to end in
    /// the exchange with it: the one tried after a backoff's window, for
    /// which no checker can be made idle first, since a start that succeeds
    /// ends the backoff. It is longer than the longest start callgate waits
    /// for, so no start it accepts can use it up: on a loaded machine a fake
    /// checker's start took under 1 s in most runs, and 17 s in one of 60
    /// (#641). The check ends only at its budget, so a test with it is slow.
    #[cfg(target_os = "linux")]
    const START_AND_CHECK: Duration = READY_LIMIT.saturating_add(Duration::from_secs(5));

    /// The lines in `starts`: one per checker started.
    #[cfg(target_os = "linux")]
    fn lines_in(starts: &std::path::Path) -> usize {
        std::fs::read_to_string(starts)
            .unwrap_or_default()
            .lines()
            .count()
    }

    /// A check that ends by its budget counts as a failed start does
    /// (A-7): a checker that says `ready` and then hangs on every script
    /// backs off after three such checks, so the fourth script runs
    /// unchecked (`unavailable`) at once instead of paying its budget.
    /// After the window, one start is tried; it starts, and its check
    /// hangs too, so the backoff doubles.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_checks_that_end_by_their_budget_back_off_as_failed_starts_do() {
        let dir = tempfile::tempdir().expect("dir");
        let starts = dir.path().join("starts");
        let checks = Arc::new(TypeChecks::with_limits(
            hanging_checker(dir.path(), &starts),
            1,
            START_AND_CHECK,
            Duration::from_millis(800),
        ));
        let budget = Duration::from_millis(300);
        checks.warm().await;
        for n in 1..=3 {
            until_idle(&checks).await;
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(5)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "check {n}");
        }
        assert!(
            matches!(checks.state(), State::BackingOff { failed: 3, .. }),
            "{:?}",
            checks.state()
        );
        let (checked, took) = check_within(&checks, budget, Duration::from_secs(5)).await;
        // Refused a check, with the pause as it was (the ruling 8043458653).
        match checked {
            Checked::Paused(TypeCheckPause {
                failures: 3,
                reason: callgate_journal::PauseReason::Budget,
                left_ms,
            }) => assert!((1..=800).contains(&left_ms), "{left_ms}"),
            other => panic!("{other:?}"),
        }
        assert!(took < Duration::from_millis(150), "{took:?}");
        tokio::time::sleep(Duration::from_millis(900)).await;
        let before = lines_in(&starts);
        // Not `until_idle`: this check has to start its own checker, so its
        // budget is long enough for the start too (`START_AND_CHECK`).
        let (checked, _) = check_within(&checks, START_AND_CHECK, 2 * START_AND_CHECK).await;
        assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "the one tried");
        assert_eq!(
            lines_in(&starts) - before,
            1,
            "one start once the window passed"
        );
        match checks.state() {
            State::BackingOff { failed: 4, left } => {
                assert!(left > Duration::from_millis(1000), "not doubled: {left:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// After a backoff's window, one check is tried, and no other until it
    /// ends (A-7; the module doc): of four scripts at once with four
    /// checker slots, one starts a checker and three run unchecked
    /// (`unavailable`) at once. The one tried fails, and the backoff
    /// doubles once, not once per script.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn exe_005_after_a_backoff_one_check_is_tried_at_a_time() {
        let dir = tempfile::tempdir().expect("dir");
        let starts = dir.path().join("starts");
        let checks = Arc::new(TypeChecks::with_limits(
            hanging_checker(dir.path(), &starts),
            4,
            START_AND_CHECK,
            Duration::from_millis(400),
        ));
        let budget = Duration::from_millis(300);
        checks.warm().await;
        for n in 1..=3 {
            until_idle(&checks).await;
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(5)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "check {n}");
        }
        assert!(
            matches!(checks.state(), State::BackingOff { failed: 3, .. }),
            "{:?}",
            checks.state()
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        let before = lines_in(&starts);
        let mut all = Vec::new();
        // The one tried starts its own checker, as above.
        for _ in 0..4 {
            let checks = checks.clone();
            all.push(tokio::spawn(async move {
                checks.check(&a_request(), START_AND_CHECK).await
            }));
        }
        let mut answers = Vec::new();
        for one in all {
            answers.push(
                tokio::time::timeout(2 * START_AND_CHECK, one)
                    .await
                    .expect("a script waited past its budget")
                    .expect("task"),
            );
        }
        let unavailable = answers
            .iter()
            .filter(|checked| matches!(checked, Checked::Paused(_)))
            .count();
        let timeout = answers
            .iter()
            .filter(|checked| **checked == Checked::Unchecked(Cause::Timeout))
            .count();
        assert_eq!((unavailable, timeout), (3, 1), "{answers:?}");
        // At most one: a checker a replacement started during the window
        // may be idle, and the one check tried takes it.
        assert!(
            lines_in(&starts) - before <= 1,
            "one start at most, for the one check tried"
        );
        match checks.state() {
            State::BackingOff { failed: 4, left } => assert!(
                left > Duration::from_millis(400) && left <= Duration::from_millis(800),
                "doubled once: {left:?}"
            ),
            other => panic!("{other:?}"),
        }
    }

    /// A script refused a check while starts fail gets the pause as it was
    /// then (A-7, the architect's ruling 8043458653): three failures,
    /// `start_failed`, and what the window had left.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_script_refused_while_starts_fail_gets_the_pause() {
        let dir = tempfile::tempdir().expect("dir");
        let checks = Arc::new(TypeChecks::with_limits(
            fake_checker(dir.path(), "broken", false, "exit 1"),
            1,
            CHECK_WALL,
            Duration::from_secs(5),
        ));
        for n in 1..=3 {
            let (checked, _) =
                check_within(&checks, Duration::from_secs(5), Duration::from_secs(10)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Crash), "start {n}");
        }
        let (checked, _) =
            check_within(&checks, Duration::from_secs(5), Duration::from_secs(10)).await;
        match checked {
            Checked::Paused(TypeCheckPause {
                failures: 3,
                reason: callgate_journal::PauseReason::StartFailed,
                left_ms,
            }) => assert!((4_000..=5_000).contains(&left_ms), "{left_ms}"),
            other => panic!("{other:?}"),
        }
    }

    /// A check the checker answers ends the count of failures in a row
    /// (A-7): two checks that end by their budget, one answered, then two
    /// more that end by their budget leave the checks up. The checker
    /// reads the request's first bytes, then answers it clean while the
    /// file `answer` exists, and hangs.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_check_that_answers_ends_the_count() {
        let dir = tempfile::tempdir().expect("dir");
        let flag = dir.path().join("answer");
        let clean = r#"{"type":"checked","findings":[],"findings_total":0}"#;
        let program = fake_checker(
            dir.path(),
            "answers",
            true,
            &format!(
                "head -c 4 >/dev/null\nif [ -e '{flag}' ]; then printf '\\000\\000\\000\\{len:03o}{clean}'; fi\nsleep 60",
                flag = flag.display(),
                len = clean.len(),
            ),
        );
        let checks = Arc::new(TypeChecks::with_limits(
            program,
            1,
            CHECK_WALL,
            Duration::from_secs(5),
        ));
        let budget = Duration::from_millis(400);
        checks.warm().await;
        for n in 1..=2 {
            until_idle(&checks).await;
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(5)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "check {n}");
        }
        std::fs::write(&flag, "").expect("flag");
        until_idle(&checks).await;
        let (checked, _) = check_within(&checks, CHECK_WALL, Duration::from_secs(20)).await;
        assert_eq!(checked, Checked::Clean);
        std::fs::remove_file(&flag).expect("flag");
        for n in 4..=5 {
            until_idle(&checks).await;
            let (checked, _) = check_within(&checks, budget, Duration::from_secs(5)).await;
            assert_eq!(checked, Checked::Unchecked(Cause::Timeout), "check {n}");
        }
        assert_eq!(checks.state(), State::Up);
    }

    // --- C2 of the architect's review of #251 -------------------------------------------

    /// Text in a finding is escaped by the project's rule
    /// (`callgate_proto::text`), not only control characters: a bidi
    /// control or a zero-width character in a type the stub names (from a
    /// server's schema) is written as an escape, never raw.
    #[test]
    fn exe_005_text_in_a_finding_is_escaped_by_the_projects_rule() {
        let secrets = LoadedSecrets::default();
        let typed = finding(4, FindingKind::ArgumentType, Some("limit"));
        let functions = takes("limit", "Literal['a\u{202e}b', 'c\u{200b}d']");
        let said = describe(&typed, &functions, &secrets);
        assert!(
            said.contains("Literal['a\\u{202e}b', 'c\\u{200b}d']"),
            "{said}"
        );
        assert!(
            !said.contains('\u{202e}') && !said.contains('\u{200b}'),
            "{said}"
        );
    }

    /// A checker whose answer names a tool its request's stubs do not
    /// hold is not believed: the script is unchecked, and the checker is
    /// replaced.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_an_answer_that_does_not_fit_its_request_leaves_the_script_unchecked() {
        let dir = tempfile::tempdir().expect("dir");
        let answer = CheckerMessage::Checked {
            findings: vec![Finding {
                tool: "repo.delete_everything".into(),
                ..finding(1, FindingKind::PositionalArgument, None)
            }],
            findings_total: 1,
            left_out: Vec::new(),
        }
        .encode()
        .expect("frame");
        let answer_path = dir.path().join("answer");
        std::fs::write(&answer_path, answer).expect("answer");
        let program = fake_checker(
            dir.path(),
            "liar",
            true,
            &format!("cat '{}'\nsleep 60", answer_path.display()),
        );
        let checks = Arc::new(TypeChecks::new(program, 1));
        checks.warm().await;
        let first = lock(&checks.idle)
            .last()
            .and_then(|process| process.child.id());
        let check = TypeCheck {
            request: CheckRequest {
                script: "repo.create_pull_request(1)\n".into(),
                stubs: String::new(),
                callable: Vec::new(),
            },
            functions: Functions::from([(
                "repo.create_pull_request".to_owned(),
                callgate_proto::typecheck::Signature {
                    parameters: vec![("owner".to_owned(), "str".to_owned())],
                    keywords: None,
                },
            )]),
        };
        assert_eq!(
            checks.check(&check, RUN_WALL).await,
            Checked::Unchecked(Cause::Crash)
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while lock(&checks.idle).is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let idle: Vec<Option<u32>> = lock(&checks.idle)
            .iter()
            .map(|process| process.child.id())
            .collect();
        assert_eq!(idle.len(), 1, "one checker in its place");
        assert_ne!(idle[0], first, "the checker that answered so was kept");
    }

    // --- D1 of the architect's review of #251 -------------------------------------------

    /// A checker that fails to start says why on its stderr (a
    /// confinement failure is all it writes there): the start's error
    /// carries a bounded tail of it, escaped, so the log and `doctor` say
    /// more than "it closed its output".
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_failed_start_keeps_the_tail_of_the_checkers_stderr() {
        let dir = tempfile::tempdir().expect("dir");
        let program = fake_checker(
            dir.path(),
            "unconfined",
            false,
            "head -c 20000 /dev/zero | tr '\\0' 'x' >&2\n\
             printf 'callgate-typecheck: Landlock is not available on this kernel\\033[2J\\n' >&2\n\
             exit 3",
        );
        let checks = TypeChecks::new(program, 1);
        let error = checks.probe().await.expect_err("it does not start");
        assert!(
            error.contains("callgate-typecheck: Landlock is not available on this kernel"),
            "{error}"
        );
        assert!(error.contains("\\u{1b}[2J"), "escaped: {error}");
        assert!(!error.contains('\u{1b}'), "raw: {error}");
        assert!(error.len() < 4096, "not bounded: {} bytes", error.len());
    }

    // --- B3 and C3 of the architect's review of #251 ------------------------------------

    /// B3's golden text: a tool with 256 parameters names the first 16
    /// and how many more, so every error fits in `details.errors`.
    #[test]
    fn exe_005_a_tool_with_256_parameters_names_16_and_counts_the_rest() {
        let secrets = LoadedSecrets::default();
        let names: Vec<String> = (0..256).map(|i| format!("parameter_{i:03}")).collect();
        let wide = |line: u32, argument: &str| Finding {
            tool: "svc.wide".into(),
            expected: names.clone(),
            ..finding(line, FindingKind::MissingArgument, Some(argument))
        };
        let error = type_error(
            "run_1",
            &[wide(3, "parameter_000"), wide(4, "parameter_001")],
            2,
            &Functions::new(),
            &secrets,
        );
        let listed = names[..16].join(", ");
        assert_eq!(
            error.message(),
            format!(
                "Line 3: svc.wide() is missing its required argument \"parameter_000\"; expected \
                 {listed}, and 240 more."
            )
        );
        let details = error.structured()["details"].clone();
        assert_eq!(details["errors"].as_array().map(Vec::len), Some(2));
        assert_eq!(details["errors_total"], 2);
    }

    /// C3: the marker of a name over the bound reads as itself.
    #[test]
    fn exe_005_the_long_name_marker_reads_as_itself() {
        let secrets = LoadedSecrets::default();
        let long = finding(
            2,
            FindingKind::UnknownArgument,
            Some(callgate_proto::typecheck::LONG_NAME),
        );
        assert!(
            describe(&long, &Functions::new(), &secrets).starts_with(
                "repo.create_pull_request() got unexpected argument \"<a name over 512 bytes>\""
            ),
            "{}",
            describe(&long, &Functions::new(), &secrets)
        );
    }

    /// A-2 of the delta read of #251 at `23a1ae57`: what an argument
    /// takes is said from the host's own stubs, never from the checker's
    /// answer: the parameter's annotation, or, for a keyword no parameter
    /// names, the `**` parameter's. A function the stubs do not hold
    /// (which `check_answer` refuses first) gets no type.
    #[test]
    fn exe_005_the_type_an_argument_takes_is_the_stubs() {
        let functions = Functions::from([(
            "repo.create_pull_request".to_owned(),
            callgate_proto::typecheck::Signature {
                parameters: vec![("limit".to_owned(), "int".to_owned())],
                keywords: Some(("kwargs".to_owned(), "str | None".to_owned())),
            },
        )]);
        let secrets = LoadedSecrets::default();
        for (tool, argument, takes) in [
            ("repo.create_pull_request", "limit", "int"),
            ("repo.create_pull_request", "labels", "str | None"),
            ("tools.repo.create_pull_request", "limit", "int"),
        ] {
            let mut typed = finding(4, FindingKind::ArgumentType, Some(argument));
            typed.tool = tool.into();
            assert_eq!(
                describe(&typed, &functions, &secrets),
                format!(
                    "{tool}() got the wrong type for argument \"{argument}\"; it takes {takes}"
                ),
            );
        }
        let typed = finding(4, FindingKind::ArgumentType, Some("limit"));
        assert_eq!(
            describe(&typed, &Functions::new(), &secrets),
            "repo.create_pull_request() got the wrong type for argument \"limit\""
        );
    }

    /// A-4 of the delta read of #251 at `23a1ae57`: B3's guarantees hold
    /// at the bounds. The message is what is cut, never `reason` or `next`:
    /// the names shown are as many of the first 16 as fit, a keyword is
    /// shown once, and the first error always fits in `details.errors`.
    /// The shapes: 20 parameter names of 64 characters, a 512-byte keyword,
    /// and a keyword that escaping expands (170 Hangul fillers, a letter
    /// that is invisible, each written `\u{3164}`), alone and together.
    #[test]
    fn exe_005_a_type_errors_reason_and_next_survive_any_finding() {
        use callgate_proto::errors::{MAX_TEXT_BYTES, TRUNCATED};
        let secrets = LoadedSecrets::default();
        let names: Vec<String> = (0..20)
            .map(|i| format!("p{i:02}{}", "q".repeat(61)))
            .collect();
        assert!(names.iter().all(|name| name.len() == 64));
        let long_keyword = "k".repeat(512);
        let filler = "\u{3164}".repeat(170);
        let wide = Finding {
            expected: names.clone(),
            ..finding(3, FindingKind::MissingArgument, Some(names[0].as_str()))
        };
        let long = finding(3, FindingKind::UnknownArgument, Some(long_keyword.as_str()));
        let expands = finding(3, FindingKind::UnknownArgument, Some(filler.as_str()));
        let both = Finding {
            expected: names.clone(),
            ..finding(3, FindingKind::UnknownArgument, Some(filler.as_str()))
        };
        for (what, found) in [
            ("20 names of 64", wide.clone()),
            ("a 512-byte keyword", long.clone()),
            ("an expanding keyword", expands),
            ("both", both),
        ] {
            let error = type_error("run_1", &[found], 1, &Functions::new(), &secrets);
            let text = error.text();
            assert!(text.len() <= MAX_TEXT_BYTES, "{what}: {}", text.len());
            assert!(
                text.ends_with(&format!(" {} {}", error.reason(), error.next())),
                "{what}: reason or next was cut: {text}"
            );
            assert!(!error.reason().ends_with(TRUNCATED), "{what}");
            assert!(!error.next().ends_with(TRUNCATED), "{what}");
            let details = error.structured()["details"].clone();
            assert_eq!(
                details["errors"].as_array().map(Vec::len),
                Some(1),
                "{what}: {details}"
            );
            assert_eq!(details["errors_total"], 1, "{what}");
        }
        // A keyword is shown once.
        let error = type_error("run_1", &[long], 1, &Functions::new(), &secrets);
        assert_eq!(
            error.message().matches("\"k").count(),
            1,
            "{}",
            error.message()
        );
        // As many of the first 16 names as fit, in order, then how many more.
        let error = type_error("run_1", &[wide], 1, &Functions::new(), &secrets);
        let message = error.message();
        let shown = names
            .iter()
            .take_while(|name| message.contains(name.as_str()))
            .count();
        assert!((1..16).contains(&shown), "{shown}: {message}");
        assert!(
            names[shown..]
                .iter()
                .all(|name| !message.contains(name.as_str())),
            "{message}"
        );
        assert!(
            message.ends_with(&format!(", and {} more.", 20 - shown)),
            "{message}"
        );
    }

    /// D-3 of the delta read of #251 at `23a1ae57`: a clean answer that
    /// names modules the checker left out is `Checked::Partly`, so the
    /// script runs and its record names them; one that names a module its
    /// request does not hold is not believed.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_005_a_clean_answer_with_sections_left_out_is_partly_checked() {
        let stubs = "# server: repo · 1 tool\nfrom typing import Any\n\n\
                     def count(*, limit: int) -> Any: ...\n\
                     # server: json · 1 tool\nfrom typing import Any\n\n\
                     def loads(*, text: str) -> Any: ...\n";
        for (named, expected) in [
            ("json", Checked::Partly(vec!["json".to_owned()])),
            ("beta", Checked::Unchecked(Cause::Crash)),
        ] {
            let dir = tempfile::tempdir().expect("dir");
            let answer = CheckerMessage::Checked {
                findings: Vec::new(),
                findings_total: 0,
                left_out: vec![named.to_owned()],
            }
            .encode()
            .expect("frame");
            let answer_path = dir.path().join("answer");
            std::fs::write(&answer_path, answer).expect("answer");
            let program = fake_checker(
                dir.path(),
                "partly",
                true,
                &format!("cat '{}'\nsleep 60", answer_path.display()),
            );
            let checks = Arc::new(TypeChecks::new(program, 1));
            let check = TypeCheck {
                request: CheckRequest {
                    script: "repo.count(limit=1)\n".into(),
                    stubs: stubs.into(),
                    callable: vec!["repo.count".into(), "json.loads".into()],
                },
                functions: Functions::new(),
            };
            let checked = checks.check(&check, Duration::from_secs(5)).await;
            assert_eq!(checked, expected, "{named}");
        }
    }

    /// D-4 of the delta read of #251 at `23a1ae57`: past the checker's
    /// count bound, `details.errors_total` says "at least": the total, and
    /// `errors_total_at_least`. A counted total has no such key.
    #[test]
    fn exe_005_a_total_past_the_count_bound_says_at_least() {
        use callgate_proto::typecheck::MAX_FINDINGS_COUNTED;
        let secrets = LoadedSecrets::default();
        let one = [finding(3, FindingKind::UnknownArgument, Some("repository"))];
        let past = type_error(
            "run_1",
            &one,
            MAX_FINDINGS_COUNTED + 1,
            &Functions::new(),
            &secrets,
        );
        let details = past.structured()["details"].clone();
        assert_eq!(
            details["errors_total"],
            MAX_FINDINGS_COUNTED + 1,
            "{details}"
        );
        assert_eq!(details["errors_total_at_least"], true, "{details}");
        let counted = type_error("run_1", &one, 3, &Functions::new(), &secrets);
        let details = counted.structured()["details"].clone();
        assert_eq!(details["errors_total"], 3, "{details}");
        assert!(details.get("errors_total_at_least").is_none(), "{details}");
    }
}
