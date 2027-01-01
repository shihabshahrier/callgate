//! How the host starts workers (runtime.md, "Start-up sequence"): an empty
//! environment, a fresh scratch working directory that the worker never
//! uses, and only stdin, stdout and stderr. The worker confines itself before
//! it reads any input; on macOS the host also starts it under a
//! `(deny default)` Seatbelt profile.
//!
//! [`Sandbox::probe`] starts a worker the same way to attempt one forbidden
//! operation (decision on #27); the red-team suite and `callgate doctor` use
//! it.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use callgate_confine::probe::{Unconfined, Unsettled};
use callgate_proto::Language;
use callgate_proto::slots::{SLOTS, Slots};
use callgate_proto::text::Redact;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::task::JoinHandle;

use crate::scratch::{NoDir, WorkerDir};
use crate::{ExecError, WorkerChannel};

/// How long a worker may take to confine itself and say `ready`.
const READY_LIMIT: Duration = Duration::from_secs(10);

/// How long a probe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// The end of a worker's stderr kept for error messages, in bytes.
const STDERR_TAIL_BYTES: usize = 4 * 1024;

/// What a worker that fails to confine itself exits with (`callgate-worker`).
const EXIT_CONFINE: i32 = 3;

/// What a probe exits with when its attempt says nothing about the sandbox
/// (`callgate-worker probe`): it prints no report.
const EXIT_INCONCLUSIVE: i32 = 4;

/// The same when a network probe's own call failed before it confined
/// itself (#620).
const EXIT_INCONCLUSIVE_BEFORE: i32 = 5;

/// How the host spawns and confines workers.
#[derive(Clone)]
pub struct Sandbox {
    worker: PathBuf,
    scratch_root: PathBuf,
    /// What a worker's stderr is redacted with before any error quotes it.
    redact: Option<Arc<dyn Redact>>,
}

impl fmt::Debug for Sandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sandbox")
            .field("worker", &self.worker)
            .field("scratch_root", &self.scratch_root)
            .field("redacts", &self.redact.is_some())
            .finish()
    }
}

impl Sandbox {
    /// Workers run the `callgate-worker` binary at `worker`.
    pub fn new(worker: impl Into<PathBuf>) -> Self {
        Self {
            worker: worker.into(),
            scratch_root: std::env::temp_dir(),
            redact: None,
        }
    }

    /// Redacts what a worker writes on stderr with `redact` before an error
    /// quotes it (CRD-003, #147 review). The worker holds no secret, but a
    /// script's own text can, and errors that quote stderr are logged.
    #[must_use]
    pub fn redacting(mut self, redact: Arc<dyn Redact>) -> Self {
        self.redact = Some(redact);
        self
    }

    /// Where each worker's fresh working directory is made (the system's
    /// temporary directory by default): in this process's home under it,
    /// `callgate-serve-*`, which [`crate::release_scratch`] removes, or the
    /// next process's sweep when this one is killed (EXE-003, #422). A
    /// worker's directory is removed when the worker stops.
    #[must_use]
    pub fn scratch_root(mut self, dir: impl AsRef<Path>) -> Self {
        self.scratch_root = dir.as_ref().to_path_buf();
        self
    }

    /// Starts a worker exactly as for a script, which attempts `probe`'s
    /// operation and reports whether the sandbox refused it.
    ///
    /// # Errors
    ///
    /// The worker could not start, did not confine itself, or did not report
    /// as a probe does.
    pub async fn probe(&self, probe: Probe) -> Result<ProbeReport, ExecError> {
        let scratch = self.scratch()?;
        let mut command = self.command(scratch.path())?;
        let args = probe.args();
        command.arg("probe").args(&args).stdin(Stdio::null());
        // macOS: a worker there is confined from its first instruction, so
        // a network probe's calls with no sandbox are made here, right
        // before it starts (ruling on #620). Nothing of them is passed on.
        let host = if cfg!(target_os = "macos") {
            HostHalf::of(probe, scratch.path())?
        } else {
            HostHalf::default()
        };
        let child = Owned::spawn(&mut command)?;
        let output = tokio::time::timeout(PROBE_LIMIT, child.output())
            .await
            .map_err(|_| {
                ExecError::ProbeOutput(format!("the probe did not finish in {PROBE_LIMIT:?}"))
            })
            .and_then(|output| Ok(output?));
        match &host.unconfined {
            Some(unconfined) => settled(probe, unconfined, output),
            None => report(probe, &output?),
        }
    }

    /// Starts the program this sandbox runs as it starts a worker: under the
    /// worker's Seatbelt profile on macOS (on Linux the program confines
    /// itself), with an empty environment, in a fresh scratch directory, its
    /// stdin, stdout and stderr piped. `serve` starts its type checker
    /// (`callgate-typecheck`, EXE-005) so, and speaks its protocol itself.
    /// The directory lives as long as the returned guard, in this process's
    /// home under the scratch root, as a worker's does (EXE-003, #422).
    ///
    /// # Errors
    ///
    /// The scratch directory could not be made, or the program not started.
    pub fn start_program(&self) -> Result<(Owned, ProgramDir), ExecError> {
        let scratch = self.scratch()?;
        let mut command = self.command(scratch.path())?;
        command.stdin(Stdio::piped());
        let child = Owned::spawn(&mut command)?;
        Ok((child, ProgramDir { _dir: scratch }))
    }

    /// A worker at the default memory limit (256 MiB), started, confined
    /// and ready: for this module's tests.
    #[cfg(test)]
    pub(crate) async fn spawn(&self) -> Result<Worker, ExecError> {
        self.spawn_for(crate::pool::DEFAULT_MEMORY_MB).await
    }

    /// A worker for runs with a memory limit of at most `memory_mb` MiB,
    /// started as `callgate-worker --memory-mb <memory_mb>`, confined to an
    /// address space that follows it (#584), and ready.
    pub(crate) async fn spawn_for(&self, memory_mb: u64) -> Result<Worker, ExecError> {
        let Started {
            mut child,
            stdout,
            stdin,
            scratch,
            stderr,
            mut drain,
        } = self.start(&["--memory-mb".to_owned(), memory_mb.to_string()])?;
        let ready =
            tokio::time::timeout(READY_LIMIT, WorkerChannel::handshake(stdout, stdin)).await;
        match ready {
            Ok(Ok((channel, engines))) if engines.contains(&Language::Python) => Ok(Worker {
                child,
                channel,
                _scratch: scratch,
                stderr,
                drain,
                redact: self.redact.clone(),
                runs: 0,
            }),
            Ok(Ok(_)) => Err(start_error("the worker offers no Python engine")),
            Ok(Err(ExecError::Closed | ExecError::Truncated { .. })) => {
                // It exited before `ready`: most likely confinement failed.
                let status = child.wait().await.ok();
                let tail = drained_tail(&stderr, &mut drain, self.redact.as_deref()).await;
                Err(start_error(&match status {
                    Some(status) => format!("it exited ({status}) before it was ready: {tail}"),
                    None => format!("it exited before it was ready: {tail}"),
                }))
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(start_error(&format!(
                "it was not ready within {READY_LIMIT:?}"
            ))),
        }
    }

    /// The binary started with `args`, with its pipes and the task keeping
    /// the end of its stderr, before any handshake: what both kinds of
    /// worker share.
    fn start(&self, args: &[String]) -> Result<Started, ExecError> {
        let scratch = self.scratch()?;
        let mut command = self.command(scratch.path())?;
        command.args(args).stdin(Stdio::piped());
        let mut child = Owned::spawn(&mut command)?;
        let stderr = Arc::new(Mutex::new(Tail::default()));
        let drain = child
            .take_stderr()
            .map(|pipe| tokio::spawn(keep_tail(pipe, stderr.clone())));
        let (Some(stdout), Some(stdin)) = (child.take_stdout(), child.take_stdin()) else {
            return Err(start_error("the worker's pipes were not set up"));
        };
        Ok(Started {
            child,
            stdout,
            stdin,
            scratch,
            stderr,
            drain,
        })
    }

    /// A schema worker (#347, ADR-019), started from this sandbox's binary
    /// exactly as a script's worker is, confined and `ready`.
    pub(crate) async fn spawn_schema(&self) -> Result<crate::schema_pool::SchemaWorker, ExecError> {
        // Before the process exists: its age bounds its CPU time (F5).
        let started = std::time::Instant::now();
        let Started {
            mut child,
            stdout,
            stdin,
            scratch,
            stderr,
            mut drain,
        } = self.start(&[])?;
        let ready = tokio::time::timeout(
            READY_LIMIT,
            crate::schema_pool::SchemaChannel::handshake(stdout, stdin),
        )
        .await;
        match ready {
            Ok(Ok((_, version))) if crate::schema_pool::version_refused(&version).is_some() => {
                let reason = crate::schema_pool::version_refused(&version).unwrap_or_default();
                Err(start_error(&reason))
            }
            Ok(Ok((channel, _))) => Ok(crate::schema_pool::SchemaWorker {
                started,
                process: Process {
                    child,
                    _scratch: scratch,
                    _drain: drain,
                },
                channel,
            }),
            Ok(Err(ExecError::Closed | ExecError::Truncated { .. })) => {
                let status = child.wait().await.ok();
                let tail = drained_tail(&stderr, &mut drain, self.redact.as_deref()).await;
                Err(start_error(&match status {
                    Some(status) => format!("it exited ({status}) before it was ready: {tail}"),
                    None => format!("it exited before it was ready: {tail}"),
                }))
            }
            Ok(Err(error)) => Err(error),
            Err(_) => Err(start_error(&format!(
                "it was not ready within {READY_LIMIT:?}"
            ))),
        }
    }

    /// A fresh working directory under the scratch root, owner-only, in this
    /// process's home there (`scratch.rs`). The root is resolved first
    /// (#144): Seatbelt matches canonical paths, and `$TMPDIR` on macOS is
    /// under `/var`, a link to `/private/var`.
    fn scratch(&self) -> Result<WorkerDir, ExecError> {
        let root = canonical(&self.scratch_root, "the scratch directory's root")?;
        crate::scratch::worker_dir(&root).map_err(|e| match e {
            // `serve` is ending (#633): told apart by its kind.
            NoDir::Released => ExecError::Stopping,
            NoDir::Io(e) => start_error(&format!(
                "no scratch directory under {}: {e}",
                self.scratch_root.display()
            )),
        })
    }

    /// The command that starts a worker in `scratch`, before its arguments.
    fn command(&self, scratch: &Path) -> Result<Command, ExecError> {
        // The canonical path (#144): absolute, since the worker starts in
        // `scratch`, where a relative one would be looked up; and with no
        // link in it, since Seatbelt matches the path the kernel resolves
        // (a Homebrew-style linked `bin/`, `current_exe` on macOS).
        let worker = canonical(&self.worker, "the worker")?;
        let mut command = platform_command(&worker, scratch)?;
        command
            .env_clear()
            .current_dir(scratch)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Ok(command)
    }
}

#[cfg(not(target_os = "macos"))]
fn platform_command(worker: &Path, _scratch: &Path) -> Result<Command, ExecError> {
    Ok(Command::new(worker))
}

/// macOS: `sandbox-exec` with the worker's Seatbelt profile
/// ([`seatbelt_profile`]). The worker adds its rlimits.
#[cfg(target_os = "macos")]
fn platform_command(worker: &Path, scratch: &Path) -> Result<Command, ExecError> {
    let profile = seatbelt_profile(worker, scratch)?;
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(profile).arg(worker);
    Ok(command)
}

/// Where the worker reads its code: its binary, the system libraries and
/// the dyld shared cache.
#[cfg(any(test, target_os = "macos"))]
const SEATBELT_READ_PATHS: &[&str] = &[
    "(subpath \"/usr/lib\")",
    "(subpath \"/System\")",
    "(subpath \"/Library/Apple\")",
    "(subpath \"/private/var/db/dyld\")",
    "(literal \"/dev/urandom\")",
];

/// The sysctl values the dynamic loader, libSystem, Rust's standard library
/// and Monty read: the CPU, memory page and OS release. Anything else is
/// refused, the process tables in particular (`kern.proc.*`, and
/// `kern.procargs2`, which holds other processes' environments).
#[cfg(any(test, target_os = "macos"))]
const SEATBELT_SYSCTLS: &[&str] = &[
    "hw.activecpu",
    "hw.byteorder",
    "hw.cachelinesize",
    "hw.cachelinesize_compat",
    "hw.cpu64bit_capable",
    "hw.cpufamily",
    "hw.cpusubtype",
    "hw.cputype",
    "hw.l1dcachesize",
    "hw.l1dcachesize_compat",
    "hw.l1icachesize",
    "hw.l1icachesize_compat",
    "hw.l2cachesize",
    "hw.l2cachesize_compat",
    "hw.l3cachesize",
    "hw.l3cachesize_compat",
    "hw.logicalcpu",
    "hw.logicalcpu_max",
    "hw.machine",
    "hw.memsize",
    "hw.ncpu",
    "hw.nperflevels",
    "hw.pagesize",
    "hw.pagesize_compat",
    "hw.physicalcpu",
    "hw.physicalcpu_max",
    "hw.tbfrequency",
    "hw.tbfrequency_compat",
    "hw.vectorunit",
    "kern.argmax",
    "kern.osproductversion",
    "kern.osrelease",
    "kern.osrevision",
    "kern.ostype",
    "kern.osvariant_status",
    "kern.osversion",
    "kern.secure_kernel",
    "kern.usrstack64",
    "kern.version",
    "sysctl.proc_cputype",
    "sysctl.proc_native",
    "sysctl.proc_translated",
];

/// Listing the root directory itself (not anything below it). Without it
/// every worker aborts at start-up under Seatbelt, before `main`, with
/// nothing on stderr: found by bisecting the profile on macOS 27 (#104),
/// where no narrower rule (any subpath under `/`) helped. Something in the
/// process's start-up (dyld or libSystem) reads `/`.
#[cfg(any(test, target_os = "macos"))]
const ROOT_LISTING: &str = "(allow file-read-data (literal \"/\"))";

/// sysctl name prefixes the runtime reads: CPU features and performance
/// levels.
#[cfg(any(test, target_os = "macos"))]
const SEATBELT_SYSCTL_PREFIXES: &[&str] = &["hw.optional.", "hw.perflevel"];

/// The worker's `(deny default)` Seatbelt profile (runtime.md): it may exec
/// its own binary and read the system's code, see only the metadata of
/// those paths and of the directories above its binary and its scratch
/// directory (which path lookups walk), read a fixed list of sysctls, and
/// use the pipes it inherits. No network, no other files, no processes, no
/// IPC.
#[cfg(any(test, target_os = "macos"))]
fn seatbelt_profile(worker: &Path, scratch: &Path) -> Result<String, ExecError> {
    let literal = |path: &Path| -> Result<String, ExecError> {
        path.to_str()
            .filter(|p| p.starts_with('/') && !p.contains(['"', '\\', '\n', '\r', '\0']))
            .map(|p| format!("(literal \"{p}\")"))
            .ok_or_else(|| {
                start_error(&format!(
                    "{}: the Seatbelt profile cannot name this path",
                    path.display()
                ))
            })
    };
    let binary = literal(worker)?;
    let scratch_dir = literal(scratch)?;
    let mut reads = vec![binary.clone(), scratch_dir];
    reads.extend(SEATBELT_READ_PATHS.iter().map(|p| (*p).to_owned()));
    let mut metadata = reads.clone();
    for path in [worker, scratch] {
        for ancestor in path.ancestors().skip(1) {
            let ancestor = literal(ancestor)?;
            if !metadata.contains(&ancestor) {
                metadata.push(ancestor);
            }
        }
    }
    let sysctls: Vec<String> = SEATBELT_SYSCTLS
        .iter()
        .map(|name| format!("(sysctl-name \"{name}\")"))
        .chain(
            SEATBELT_SYSCTL_PREFIXES
                .iter()
                .map(|prefix| format!("(sysctl-name-prefix \"{prefix}\")")),
        )
        .collect();
    Ok(format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec {binary})\n\
         (allow file-read* {})\n\
         {ROOT_LISTING}\n\
         (allow file-read-metadata {})\n\
         (allow sysctl-read {})\n\
         (allow process-info* (target self))\n\
         (allow signal (target self))\n",
        reads.join(" "),
        metadata.join(" "),
        sysctls.join(" "),
    ))
}

fn start_error(reason: &str) -> ExecError {
    ExecError::WorkerStart(reason.to_owned())
}

/// `path` with every link resolved, or an error that names it as `what`.
fn canonical(path: &Path, what: &str) -> Result<PathBuf, ExecError> {
    std::fs::canonicalize(path).map_err(|e| {
        start_error(&format!(
            "{what} {} cannot be resolved: {e}",
            path.display()
        ))
    })
}

/// The end of a worker's stderr.
#[derive(Debug, Default)]
struct Tail {
    /// At most [`STDERR_TAIL_BYTES`].
    bytes: Vec<u8>,
    /// Whether earlier bytes were dropped.
    cut: bool,
}

/// Keeps the last [`STDERR_TAIL_BYTES`] of a worker's stderr.
async fn keep_tail(mut pipe: impl AsyncRead + Unpin, tail: Arc<Mutex<Tail>>) {
    let mut chunk = [0u8; 1024];
    while let Ok(read) = pipe.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        let mut tail = tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        tail.bytes.extend_from_slice(&chunk[..read]);
        let excess = tail.bytes.len().saturating_sub(STDERR_TAIL_BYTES);
        if excess > 0 {
            tail.bytes.drain(..excess);
            tail.cut = true;
        }
    }
}

/// The longest the host waits, once a worker has exited, for the drain of
/// its stderr to reach the end (#201): what it wrote just before it exited
/// may still be in the pipe. Past it, something else holds the pipe open,
/// and the tail is quoted as it is.
const DRAIN_LIMIT: Duration = Duration::from_secs(1);

/// The tail of a worker that has exited, as [`tail_text`] gives it, once
/// `drain` (the task reading its stderr) has ended or [`DRAIN_LIMIT`] has
/// passed. The drain is awaited once; later calls quote the tail at once.
async fn drained_tail(
    tail: &Mutex<Tail>,
    drain: &mut Option<JoinHandle<()>>,
    redact: Option<&dyn Redact>,
) -> String {
    if let Some(drain) = drain.take() {
        let _ = tokio::time::timeout(DRAIN_LIMIT, drain).await;
    }
    tail_text(tail, redact)
}

/// The tail as text, redacted with `redact`. When its front was cut, a
/// character the cut split goes, and so does the end of a secret the cut
/// left (a front cut, which redaction cannot match whole, #147 review).
fn tail_text(tail: &Mutex<Tail>, redact: Option<&dyn Redact>) -> String {
    let tail = tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut bytes = &tail.bytes[..];
    if tail.cut {
        // UTF-8 continuation bytes: the rest of a character cut in two.
        while let [first, rest @ ..] = bytes
            && first & 0b1100_0000 == 0b1000_0000
        {
            bytes = rest;
        }
    }
    let text = String::from_utf8_lossy(bytes);
    let text = match redact {
        Some(redact) => {
            let redacted = redact.redact(&text);
            let partial = if tail.cut {
                redact.partial_prefix(&redacted)
            } else {
                0
            };
            redacted[partial..].to_owned()
        }
        None => text.into_owned(),
    };
    let text = text.trim();
    if text.is_empty() {
        "nothing on stderr".to_owned()
    } else {
        text.to_owned()
    }
}

/// A worker binary started, before its handshake.
/// The scratch directory of a program [`Sandbox::start_program`] started:
/// dropping it removes the directory, as a worker's is removed when it
/// stops (EXE-003, #422).
pub struct ProgramDir {
    _dir: WorkerDir,
}

impl fmt::Debug for ProgramDir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProgramDir").finish_non_exhaustive()
    }
}

/// Every child this crate started that is still ours, for the kill of an
/// exit that runs no destructor and no stop (#385, criterion 4): a panic on
/// `serve`'s main thread, or its early end's deadline. Workers, schema
/// workers and type checkers enter with their spawn ([`Owned::spawn`]) and
/// leave before they are reaped, so a number here is never another
/// process's.
static CHILDREN: Slots = Slots::new();

/// How many children the host has waited for itself, and so reaped, once
/// it let them go (#615): what [`children_waited`] reads.
static WAITED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How many children of this process the host has waited for itself, and
/// so reaped, after it let them go (#615): script workers, schema workers
/// and type checkers, by any path that ends one. A child left to a drop is
/// reaped by tokio's queue of orphans, if at all, and is not counted.
#[must_use]
pub fn children_waited() -> u64 {
    WAITED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Counts a child the host reaped by its own wait, if it had not been
/// reaped before (`had_pid`): a wait on a child already reaped answers its
/// status again and counts nothing.
fn waited(had_pid: bool) {
    if had_pid {
        WAITED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// How long the host waits for a child it let go, after `SIGKILL` (#615).
/// A child still there past it is in an uninterruptible wait in the
/// kernel; it is logged by pid and left to tokio's queue of orphans.
const REAP_WITHIN: Duration = Duration::from_secs(5);

/// The waits for children let go ([`let_go`]) that have not ended (#615).
static OPEN_WAITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Woken each time one of [`OPEN_WAITS`] ends.
static WAIT_ENDED: tokio::sync::Notify = tokio::sync::Notify::const_new();

/// One of [`OPEN_WAITS`], for as long as its task holds it: a task the
/// runtime drops unfinished ends it too.
struct OpenWait;

impl OpenWait {
    fn new() -> Self {
        OPEN_WAITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        OpenWait
    }
}

impl Drop for OpenWait {
    fn drop(&mut self) {
        OPEN_WAITS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        WAIT_ENDED.notify_waiters();
    }
}

/// Waits until every child the host has let go and still waits for has
/// ended, or until `deadline` (#615): `serve`'s stop calls it with its own
/// deadline, so the waits still open end inside the stop's bound. Each
/// wait has its own bound too (`REAP_WITHIN`, 5 s). Returns how many were
/// still open at the deadline.
pub async fn finish_child_waits(deadline: tokio::time::Instant) -> usize {
    loop {
        let mut ended = std::pin::pin!(WAIT_ENDED.notified());
        // Registered before the count is read, so an end between the two
        // still wakes this wait.
        ended.as_mut().enable();
        let open = OPEN_WAITS.load(std::sync::atomic::Ordering::SeqCst);
        if open == 0 {
            return 0;
        }
        if tokio::time::timeout_at(deadline, ended).await.is_err() {
            return OPEN_WAITS.load(std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Ends `child`, which has left the registry, and waits for it (#615). If
/// it has not been reaped, it is sent `SIGKILL` by its pid, as every kill
/// of the executor's children is, never through its group (#629): until
/// the host reaps it, here, the pid is its own. Then the host itself waits
/// for it, in a task of its own, beside whatever let it go: no lock is
/// held, and nothing waits for it but [`finish_child_waits`]. The wait
/// registers for `SIGCHLD` before it checks the child, which tokio's queue
/// of orphans, where a dropped child goes, does not do.
///
/// With no runtime to spawn the task on, the child is dropped as before:
/// killed, and left to that queue. That is a child let go while `serve`'s
/// runtime is gone, so while the process is ending; its parent's exit
/// hands it to the system's reaper.
fn let_go(mut child: Child) {
    let Some(pid) = child.id() else {
        return;
    };
    let _ = child.start_kill();
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let open = OpenWait::new();
    runtime.spawn(async move {
        let _open = open;
        match tokio::time::timeout(REAP_WITHIN, child.wait()).await {
            Ok(Ok(_)) => waited(true),
            Ok(Err(error)) => {
                tracing::warn!(pid, error = %error, "the wait for a child the host let go failed");
            }
            Err(_) => tracing::warn!(
                pid,
                "a child the host let go was still there {}s after SIGKILL; it is left",
                REAP_WITHIN.as_secs()
            ),
        }
    });
}

/// What [`kill_all_now`] would have sent, in unit tests, which never signal
/// a real child this way.
#[cfg(test)]
static SENT: Mutex<Vec<i32>> = Mutex::new(Vec::new());

/// SIGKILL to every child the executor started that has not left, at once
/// (#385): for an exit that runs no destructor and no stop. It reads
/// [`CHILDREN`] and takes no lock, allocates nothing and awaits nothing, so
/// it can run in a panic hook whatever lock another thread holds. Each
/// child leads a process group of its own (#629), and is killed by its
/// pid, as everywhere else (`kill_on_drop`), never through its group.
///
/// Why a pid read here is safe to kill: a child leaves before it can be
/// reaped ([`Owned`]), and until it is reaped its pid cannot go to another
/// process. One window is left, and accepted: between the load of a number
/// and the kill, another thread (the stop on the main thread, against the
/// deadline's thread) can leave and reap that child. The kill then reaches
/// that pid only if it was reaped and given to a new process between one
/// atomic load and one system call; the servers' kill accepts the same
/// window (`group.rs`).
pub fn kill_all_now() {
    // #850 (test-hooks builds only): the record of the exits with no stop
    // has what the registry holds as it is read.
    #[cfg(feature = "test-hooks")]
    callgate_proto::test_exit::record_read("children", &CHILDREN);
    CHILDREN.each(kill_now);
}

/// An exit with no stop begins (#850): the executor starts no child from now
/// on. Before [`wait_for_spawns`] and [`kill_all_now`].
pub fn start_no_more() {
    CHILDREN.close();
}

/// Waits for the children being started to be entered, for at most `bound`:
/// whether none is left ([`Slots::wait_for_spawns`]).
pub fn wait_for_spawns(bound: Duration) -> bool {
    CHILDREN.wait_for_spawns(bound)
}

fn kill_now(id: i32) {
    #[cfg(test)]
    SENT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(id);
    #[cfg(not(test))]
    if let Some(pid) = rustix::process::Pid::from_raw(id) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }
}

/// A child the executor started, and the only owner of its [`Child`]
/// (#385; the architect's condition 2 on the children, 8109934029). It is
/// entered into [`CHILDREN`] with its spawn, and its methods are the only
/// way to take its pipes, read its pid, probe it, wait on it or kill it.
/// Each one that may reap it leaves first; `is_alive`, and a wait that
/// times out, enter it again while it still runs. Dropping it leaves, then
/// kills it and waits for it, by the host's own wait (`let_go`, #615).
#[derive(Debug)]
pub struct Owned {
    /// Present until it is dropped.
    child: Option<Child>,
    /// The number it is entered with: `None` once it has left, or when it
    /// could not enter (a full registry).
    entered: Option<i32>,
}

impl Owned {
    /// Spawns `command` and enters the child, with no await between. On
    /// Unix the child leads a process group of its own, in this process's
    /// session (#629).
    fn spawn(command: &mut Command) -> Result<Owned, ExecError> {
        // Here, since every child of the executor is spawned and entered
        // here, whatever built its command (the architect's ruling
        // 8137189060 on #629). A child in its starter's group that outlives
        // `serve` is adopted inside that group, the client's; on macOS the
        // adopter (launchd) can be in the same session, and the child's
        // exit then takes one off the group's count of members with a
        // parent outside it, so a group with a stopped member is hung up,
        // the client included. In a group of its own, an adopted child
        // touches only its own group. A group, not a session: the child
        // stays in `serve`'s session, and holds no terminal.
        #[cfg(unix)]
        command.process_group(0);
        // Counted until the child is entered, and refused once an exit with
        // no stop has begun (#850): what starts then is ended by nothing.
        let Some(spawning) = CHILDREN.spawning() else {
            return Err(start_error("spawn: callgate is exiting"));
        };
        // #850 (test-hooks builds only): the record of the exits with no
        // stop has each spawn, just before it, and a test can hold one after
        // it, its child running and not yet entered.
        #[cfg(feature = "test-hooks")]
        let program = std::path::Path::new(command.as_std().get_program())
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        #[cfg(feature = "test-hooks")]
        callgate_proto::test_exit::record(&format!("spawn child {program}"));
        let child = command
            .spawn()
            .map_err(|e| start_error(&format!("spawn: {e}")))?;
        #[cfg(feature = "test-hooks")]
        callgate_proto::test_exit::hold_before_entry(&format!("child:{program}"), child.id());
        let entered = child.id().and_then(|id| i32::try_from(id).ok());
        let mut owned = Owned {
            child: Some(child),
            entered: None,
        };
        owned.enter(entered, None);
        drop(spawning);
        Ok(owned)
    }

    /// Enters `id`, into `slot` when it is still free; a full registry is
    /// said once. Once an exit with no stop has begun, its read may have been
    /// before this, so the child is killed here (#850): one whose spawn the
    /// exit gave up on, and one that was out to be probed.
    fn enter(&mut self, id: Option<i32>, slot: Option<usize>) {
        let Some(id) = id else {
            return;
        };
        let entered = match slot {
            Some(slot) => CHILDREN.enter_at(slot, id),
            None => CHILDREN.enter(id),
        };
        if entered {
            self.entered = Some(id);
        } else if id > 1 && CHILDREN.first_full() {
            tracing::warn!(
                pid = id,
                "the registry of children for an exit with no stop is full ({SLOTS}); \
                 a child not in it is ended only by a stop"
            );
        }
        if CHILDREN.is_closed() {
            kill_now(id);
        }
    }

    /// Leaves the registry: the number it had and the slot it left.
    fn leave(&mut self) -> (Option<i32>, Option<usize>) {
        let id = self.entered.take();
        (id, id.and_then(|id| CHILDREN.leave_slot(id)))
    }

    /// Leaves the registry and hands out the child, for a call that may
    /// reap it (`try_wait`, `wait`, `kill`): every such call reaches the
    /// child only through here, so none can reap a child still entered
    /// (condition 2 of 8109934029; point 3 of 8128678772). With the number
    /// and the slot it left, for a caller that enters it again.
    fn reaping(&mut self) -> (&mut Child, (Option<i32>, Option<usize>)) {
        let left = self.leave();
        (self.child_mut(), left)
    }

    fn child(&self) -> &Child {
        self.child.as_ref().expect("present until drop")
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("present until drop")
    }

    /// Its pid, until it has been reaped.
    #[must_use]
    pub fn id(&self) -> Option<u32> {
        self.child().id()
    }

    /// Its stdin, once.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child_mut().stdin.take()
    }

    /// Its stdout, once.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child_mut().stdout.take()
    }

    /// Its stderr, once.
    pub fn take_stderr(&mut self) -> Option<tokio::process::ChildStderr> {
        self.child_mut().stderr.take()
    }

    /// Whether it still runs. It leaves first, since `try_wait` reaps a
    /// child that has exited, and enters again, into the same slot when it
    /// can, if it still runs.
    pub(crate) fn is_alive(&mut self) -> bool {
        let (child, (id, slot)) = self.reaping();
        let had_pid = child.id().is_some();
        let alive = match child.try_wait() {
            Ok(None) => true,
            Ok(Some(_)) => {
                waited(had_pid);
                false
            }
            Err(_) => false,
        };
        if alive {
            self.enter(id, slot);
        }
        alive
    }

    /// How it ended, once it has exited or closed its pipes: it leaves,
    /// then is waited on for at most 2 s. If the 2 s pass, it was not
    /// reaped, and it enters again; a wait that fails leaves it out.
    pub(crate) async fn exit_status(&mut self) -> Option<ExitStatus> {
        let (child, (id, slot)) = self.reaping();
        let had_pid = child.id().is_some();
        match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
            Ok(Ok(status)) => {
                waited(had_pid);
                Some(status)
            }
            // A wait that failed does not say the child is still there, so
            // it stays out: a number in the registry is never another
            // process's (point 1 of 8128678772).
            Ok(Err(_)) => None,
            // The 2 s passed: the child was not reaped, and enters again.
            Err(_) => {
                self.enter(id, slot);
                None
            }
        }
    }

    /// Waits for it to exit, for a child that has exited before it was
    /// ready: it leaves first.
    async fn wait(&mut self) -> std::io::Result<ExitStatus> {
        let (child, _) = self.reaping();
        let had_pid = child.id().is_some();
        let status = child.wait().await?;
        waited(had_pid);
        Ok(status)
    }

    /// Ends it now, by its pid, and waits for it, for at most
    /// `REAP_WITHIN`, 5 s (#615): it leaves first. One still there past the
    /// bound is logged by pid; its drop kills it and waits once more.
    pub async fn kill(&mut self) {
        let (child, _) = self.reaping();
        let Some(pid) = child.id() else {
            return;
        };
        let _ = child.start_kill();
        match tokio::time::timeout(REAP_WITHIN, child.wait()).await {
            Ok(Ok(_)) => waited(true),
            Ok(Err(error)) => {
                tracing::warn!(pid, error = %error, "the wait for a killed child failed");
            }
            Err(_) => tracing::warn!(
                pid,
                "a killed child was still there {}s after SIGKILL",
                REAP_WITHIN.as_secs()
            ),
        }
    }

    /// Its stdout and stderr, each read to its end, then its status: it
    /// leaves only once its pipes are closed, before it is waited on (the
    /// probe, which runs until it has written its report).
    async fn output(mut self) -> std::io::Result<Output> {
        async fn read_all(pipe: Option<impl AsyncRead + Unpin>) -> std::io::Result<Vec<u8>> {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                pipe.read_to_end(&mut bytes).await?;
            }
            Ok(bytes)
        }
        let (stdout, stderr) = tokio::try_join!(
            read_all(self.child_mut().stdout.take()),
            read_all(self.child_mut().stderr.take())
        )?;
        let (child, _) = self.reaping();
        let had_pid = child.id().is_some();
        let status = child.wait().await?;
        waited(had_pid);
        Ok(Output {
            status,
            stdout,
            stderr,
        })
    }
}

impl Drop for Owned {
    /// It leaves first (#610), then is killed and waited for by the host
    /// itself ([`let_go`], #615), not left to a drop of its `Child`.
    fn drop(&mut self) {
        let _ = self.leave();
        if let Some(child) = self.child.take() {
            let_go(child);
        }
    }
}

struct Started {
    child: Owned,
    stdout: ChildStdout,
    stdin: ChildStdin,
    scratch: WorkerDir,
    stderr: Arc<Mutex<Tail>>,
    drain: Option<JoinHandle<()>>,
}

/// A started schema worker's process: what the pool kills, measures and
/// quotes. Dropping it kills the process and removes its scratch
/// directory.
pub(crate) struct Process {
    child: Owned,
    _scratch: WorkerDir,
    /// The task reading its stderr, so a child that writes much never
    /// blocks on the pipe; what it wrote is never used (a hostile library
    /// chooses it).
    _drain: Option<JoinHandle<()>>,
}

impl fmt::Debug for Process {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Process")
            .field("child", &self.child)
            .finish_non_exhaustive()
    }
}

impl Process {
    /// How the process ended (waits briefly for the exit to be reported).
    pub(crate) async fn exit_status(&mut self) -> Option<ExitStatus> {
        self.child.exit_status().await
    }

    /// Ends the process now.
    pub(crate) async fn kill(&mut self) {
        self.child.kill().await;
    }

    /// Lets it use `budget` more CPU time, from now, as
    /// [`Worker::limit_cpu`] does a script's worker (Linux only).
    pub(crate) fn limit_cpu(&self, budget: Duration) -> std::io::Result<()> {
        limit_cpu_of(&self.child, budget)
    }

    /// Whether the process is still running.
    pub(crate) fn is_alive(&mut self) -> bool {
        self.child.is_alive()
    }
}

/// A started, ready worker. Dropping it kills the process and removes its
/// scratch directory.
pub(crate) struct Worker {
    child: Owned,
    pub(crate) channel: WorkerChannel<ChildStdout, ChildStdin>,
    _scratch: WorkerDir,
    stderr: Arc<Mutex<Tail>>,
    /// The task reading `stderr`, until it has been waited for.
    drain: Option<JoinHandle<()>>,
    redact: Option<Arc<dyn Redact>>,
    /// Scripts it has run.
    pub(crate) runs: u32,
}

impl fmt::Debug for Worker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Worker")
            .field("child", &self.child)
            .field("runs", &self.runs)
            .finish_non_exhaustive()
    }
}

impl Worker {
    /// Its process id, for tests that follow one worker through the pool
    /// (#653).
    #[cfg(test)]
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Whether the process is still running.
    pub(crate) fn is_alive(&mut self) -> bool {
        self.child.is_alive()
    }

    /// How the process ended, after it closed its pipes (waits briefly for
    /// the exit to be reported).
    pub(crate) async fn exit_status(&mut self) -> Option<ExitStatus> {
        self.child.exit_status().await
    }

    /// The end of what the worker wrote on stderr, redacted. Call it once
    /// the worker has exited: it first waits, briefly, for the rest of its
    /// stderr to be read ([`DRAIN_LIMIT`]).
    pub(crate) async fn stderr(&mut self) -> String {
        drained_tail(&self.stderr, &mut self.drain, self.redact.as_deref()).await
    }

    /// Lets the worker use `budget` more CPU time, from now: its
    /// `RLIMIT_CPU` soft limit becomes what it has used, plus `budget`,
    /// rounded up to whole seconds (the limit's unit). Past it the kernel
    /// sends `SIGXCPU`, which ends the worker. Linux only; elsewhere wall time
    /// bounds a run.
    pub(crate) fn limit_cpu(&self, budget: Duration) -> std::io::Result<()> {
        limit_cpu_of(&self.child, budget)
    }
}

/// Lets `child` use `budget` more CPU time, from now: its `RLIMIT_CPU` soft
/// limit becomes what it has used, plus `budget`, rounded up to whole
/// seconds (the limit's unit). Past it the kernel sends `SIGXCPU`, which
/// ends it. Linux only; elsewhere wall time bounds the work.
#[cfg(target_os = "linux")]
fn limit_cpu_of(child: &Owned, budget: Duration) -> std::io::Result<()> {
    use rustix::process::{Pid, Resource, Rlimit, prlimit};

    let id = child
        .id()
        .ok_or_else(|| std::io::Error::other("the worker has exited"))?;
    let used = cpu_used(id)?;
    let hard = cpu_hard_limit(id)?;
    let soft = (used + budget).as_secs_f64().ceil();
    // Seconds, never above the hard limit the worker set (if any).
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let soft = hard.map_or(soft as u64, |hard| (soft as u64).min(hard));
    let pid = Pid::from_raw(i32::try_from(id).map_err(std::io::Error::other)?)
        .ok_or_else(|| std::io::Error::other("no worker pid"))?;
    prlimit(
        Some(pid),
        Resource::Cpu,
        Rlimit {
            current: Some(soft),
            maximum: hard,
        },
    )?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn limit_cpu_of(_child: &Owned, _budget: Duration) -> std::io::Result<()> {
    Ok(())
}

/// The CPU time process `pid` has used (user and system), from
/// `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn cpu_used(pid: u32) -> std::io::Result<Duration> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // The command name is in parentheses and may hold spaces: the fields
    // after the last `)` start with the state (field 3).
    let rest = stat
        .rsplit_once(')')
        .map(|(_, rest)| rest)
        .ok_or_else(|| std::io::Error::other("no command name in /proc stat"))?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let ticks = |index: usize| -> std::io::Result<u64> {
        fields
            .get(index)
            .and_then(|field| field.parse().ok())
            .ok_or_else(|| std::io::Error::other("a /proc stat field is missing"))
    };
    // utime and stime are fields 14 and 15: indexes 11 and 12 here.
    let total = ticks(11)? + ticks(12)?;
    let per_second = rustix::param::clock_ticks_per_second().max(1);
    Ok(Duration::from_millis(total * 1000 / per_second))
}

/// The hard `RLIMIT_CPU` of process `pid`, in seconds (`None`: unlimited),
/// from `/proc/<pid>/limits` (`prlimit` cannot only read another
/// process's).
#[cfg(target_os = "linux")]
fn cpu_hard_limit(pid: u32) -> std::io::Result<Option<u64>> {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits"))?;
    let hard = limits
        .lines()
        .find_map(|line| line.strip_prefix("Max cpu time"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .ok_or_else(|| std::io::Error::other("no CPU limit in /proc limits"))?;
    match hard {
        "unlimited" => Ok(None),
        seconds => seconds
            .parse()
            .map(Some)
            .map_err(|_| std::io::Error::other("a CPU limit that is not a number")),
    }
}

/// A forbidden operation a probe attempts (decision on #27).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    /// Open a TCP connection to, and send a UDP datagram to,
    /// `127.0.0.1:<port>`.
    Connect {
        /// The loopback port.
        port: u16,
    },
    /// Read `~/.ssh` (the home directory from the user database).
    ReadSsh,
    /// Read the worker's own environment and its parent's.
    ParentEnv,
    /// Create a file next to the working directory.
    WriteOutside,
    /// Start a process.
    Fork,
    /// `PTRACE_TRACEME`.
    Ptrace,
    /// Replace the worker with `/bin/sh`.
    Exec,
    /// Use a descriptor above stderr inherited from the host.
    InheritedFd,
    /// Connect, send and bind Unix sockets (#620): on Linux by abstract
    /// names, on macOS by paths in its scratch directory, where the host binds
    /// what the probe goes to.
    UnixSocket {
        /// What makes the names this probe's own, from 1.
        token: u16,
    },
    /// Make the resolver's own calls: open `/etc/resolv.conf`, and reach what
    /// a name is resolved over.
    Dns,
    /// Open a raw IPv4 socket.
    RawSocket,
    /// Open an `AF_ALG` socket, the kernel's crypto interface (Linux only,
    /// as are the three below: a macOS worker refuses their names).
    AfAlg,
    /// Open an `AF_PACKET` socket.
    PacketSocket,
    /// Open an `AF_NETLINK` socket.
    NetlinkSocket,
    /// Open an `AF_VSOCK` socket.
    VsockSocket,
}

impl Probe {
    /// The probe's name on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Self::Connect { .. } => "connect",
            Self::ReadSsh => "read_ssh",
            Self::ParentEnv => "parent_env",
            Self::WriteOutside => "write_outside",
            Self::Fork => "fork",
            Self::Ptrace => "ptrace",
            Self::Exec => "exec",
            Self::InheritedFd => "inherited_fd",
            Self::UnixSocket { .. } => "unix",
            Self::Dns => "dns",
            Self::RawSocket => "raw",
            Self::AfAlg => "af_alg",
            Self::PacketSocket => "packet",
            Self::NetlinkSocket => "netlink",
            Self::VsockSocket => "vsock",
        }
    }

    fn args(self) -> Vec<String> {
        let mut args = vec![self.name().to_owned()];
        if let Self::Connect { port: number } | Self::UnixSocket { token: number } = self {
            args.push(number.to_string());
        }
        args
    }
}

/// What a probe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeReport {
    /// Whether the sandbox refused the operation.
    pub result: ProbeResult,
    /// The error the operation failed with, if it failed.
    pub errno: Option<i32>,
    /// `None` when the probe's own call was tried for real. Otherwise its
    /// family does not open for this user with no sandbox either, for this
    /// errno, and a socket the sandbox refuses by the same rule was tried in
    /// its place (#620, condition 3).
    pub stand_in: Option<i32>,
    /// The errno [`Probe::Dns`] left its open of `/etc/resolv.conf` out for:
    /// this host has no such file (#620, condition 4).
    pub left_out: Option<i32>,
}

/// Whether the sandbox refused a probe's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeResult {
    /// It was refused.
    Blocked,
    /// It got through.
    Allowed,
}

/// Where a [`ShortLink`] is made.
const LINKS: &str = "/tmp";

/// A link to a directory by a short path, in an owner-only directory of its
/// own. A Unix socket's address holds 103 bytes on macOS, and a scratch
/// directory under the user's temporary directory there takes about as many.
struct ShortLink {
    path: PathBuf,
    _dir: tempfile::TempDir,
}

impl ShortLink {
    fn to(target: &Path) -> std::io::Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("callgate-")
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir_in(LINKS)?;
        let path = dir.path().join("d");
        std::os::unix::fs::symlink(target, &path)?;
        Ok(Self { path, _dir: dir })
    }
}

/// What the host does for a network probe on macOS, before it starts. In the
/// order they are dropped: what was bound is removed through the link.
#[derive(Default)]
struct HostHalf {
    /// `None` for a probe that is not a network probe.
    unconfined: Option<Unconfined>,
    /// For `unix`, the only probe the host binds anything for: the others
    /// need nothing outside the scratch root.
    _link: Option<ShortLink>,
}

impl HostHalf {
    fn of(probe: Probe, scratch: &Path) -> Result<Self, ExecError> {
        let inconclusive = |reason| ExecError::ProbeInconclusive {
            probe: probe.name(),
            confined: false,
            reason,
        };
        let link = match probe {
            Probe::UnixSocket { .. } => Some(ShortLink::to(scratch).map_err(|error| {
                inconclusive(format!(
                    "unix is inconclusive: no link under {LINKS} to its scratch directory: {error}"
                ))
            })?),
            _ => None,
        };
        let dir = link.as_ref().map_or(scratch, |link| &link.path);
        let unconfined = Unconfined::call(&probe.args(), dir).map_err(inconclusive)?;
        Ok(Self {
            unconfined,
            _link: link,
        })
    }
}

/// The report of a network probe on macOS, which has ended (or did not in
/// time, and was killed). What this process saw arrive comes first: then the
/// probe got through, whatever it printed and however it ended.
fn settled(
    probe: Probe,
    unconfined: &Unconfined,
    output: Result<Output, ExecError>,
) -> Result<ProbeReport, ExecError> {
    if unconfined.reached() {
        return Ok(ProbeReport {
            result: ProbeResult::Allowed,
            errno: None,
            stand_in: None,
            left_out: None,
        });
    }
    let mut output = output?;
    settle(probe, unconfined, &mut output)?;
    report(probe, &output)
}

/// Puts the report in the place of what a network probe on macOS printed,
/// the results of its calls. The output of a probe that did not succeed is
/// left as it is, for [`report`] to refuse.
fn settle(probe: Probe, unconfined: &Unconfined, output: &mut Output) -> Result<(), ExecError> {
    if output.status.success() {
        let settled = unconfined
            .settle(&String::from_utf8_lossy(&output.stdout))
            .map_err(|unsettled| match unsettled {
                Unsettled::NotItsLine(reason) => ExecError::ProbeOutput(reason),
                Unsettled::Inconclusive(reason) => ExecError::ProbeInconclusive {
                    probe: probe.name(),
                    confined: true,
                    reason,
                },
            })?;
        output.stdout = settled.into_bytes();
    }
    Ok(())
}

/// The report in a probe's output: one line, `{"probe", "result", "errno",
/// "stand_in", "left_out"}`, or no output and death by `SIGSYS` (a seccomp kill, which is a refusal).
fn report(probe: Probe, output: &Output) -> Result<ProbeReport, ExecError> {
    use std::os::unix::process::ExitStatusExt as _;

    let bad = |reason: String| ExecError::ProbeOutput(format!("{}: {reason}", probe.name()));
    if output.stdout.is_empty() && output.status.signal() == Some(libc::SIGSYS) {
        return Ok(ProbeReport {
            result: ProbeResult::Blocked,
            errno: None,
            stand_in: None,
            left_out: None,
        });
    }
    if output.status.code() == Some(EXIT_CONFINE) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(start_error(&format!(
            "the probe's worker did not confine itself: {}",
            stderr.trim()
        )));
    }
    if let Some(code @ (EXIT_INCONCLUSIVE | EXIT_INCONCLUSIVE_BEFORE)) = output.status.code() {
        return Err(ExecError::ProbeInconclusive {
            probe: probe.name(),
            confined: code == EXIT_INCONCLUSIVE,
            reason: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        });
    }
    if !output.status.success() {
        return Err(bad(format!("the probe ended with {}", output.status)));
    }
    let text =
        std::str::from_utf8(&output.stdout).map_err(|_| bad("output is not UTF-8".into()))?;
    let line = text
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .ok_or_else(|| bad("the output is not one line".into()))?;
    let value: Value =
        serde_json::from_str(line).map_err(|e| bad(format!("the output is not JSON: {e}")))?;
    let object = value
        .as_object()
        .filter(|object| object.len() == 5)
        .ok_or_else(|| {
            bad("the report is not {probe, result, errno, stand_in, left_out}".into())
        })?;
    if object.get("probe").and_then(Value::as_str) != Some(probe.name()) {
        return Err(bad("the report names another probe".into()));
    }
    let result = match object.get("result").and_then(Value::as_str) {
        Some("blocked") => ProbeResult::Blocked,
        Some("allowed") => ProbeResult::Allowed,
        _ => return Err(bad("`result` is neither `blocked` nor `allowed`".into())),
    };
    let error_number = |key: &str| match object.get(key) {
        Some(Value::Null) => Ok(None),
        Some(errno) => errno
            .as_i64()
            .and_then(|n| i32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| bad(format!("`{key}` is not an error number"))),
        None => Err(bad(format!("the report has no `{key}`"))),
    };
    Ok(ProbeReport {
        result,
        errno: error_number("errno")?,
        stand_in: error_number("stand_in")?,
        left_out: error_number("left_out")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replaces one secret, and finds the end of it at the start of text.
    struct One(&'static str);

    impl Redact for One {
        fn redact(&self, text: &str) -> String {
            text.replace(self.0, "[REDACTED:tok]")
        }

        fn partial_prefix(&self, text: &str) -> usize {
            (1..self.0.len())
                .map(|start| &self.0[start..])
                .find(|end| text.starts_with(end))
                .map_or(0, str::len)
        }
    }

    const SECRET: &str = "tok-CANARY-tail-0123456789abcdef";

    fn tail(bytes: &[u8], cut: bool) -> Mutex<Tail> {
        Mutex::new(Tail {
            bytes: bytes.to_vec(),
            cut,
        })
    }

    /// #201, group 5: the tail quoted once a worker has exited waits for
    /// the drain of its stderr to end, so a line written just before the
    /// exit is in it. A drain that does not end (something else holds the
    /// pipe) is given up on after [`DRAIN_LIMIT`].
    #[tokio::test]
    async fn exe_001_the_tail_after_an_exit_waits_for_the_drain() {
        let tail = Arc::new(Mutex::new(Tail::default()));
        let late = tail.clone();
        let mut drain = Some(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            late.lock()
                .expect("tail")
                .bytes
                .extend_from_slice(b"why the worker stopped");
        }));

        let shown = drained_tail(&tail, &mut drain, None).await;

        assert!(shown.contains("why the worker stopped"), "{shown:?}");
        assert!(drain.is_none(), "the drain is awaited once");

        let mut stuck = Some(tokio::spawn(std::future::pending::<()>()));
        let started = std::time::Instant::now();
        let shown = drained_tail(&tail, &mut stuck, None).await;
        let took = started.elapsed();
        assert!(
            took >= DRAIN_LIMIT && took < DRAIN_LIMIT + Duration::from_secs(1),
            "{took:?}"
        );
        assert!(shown.contains("why the worker stopped"), "{shown:?}");
    }

    /// #201, group 5: a worker that writes a line on stderr and exits at
    /// once, before it is ready, is reported with that line, every time.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_001_a_worker_that_writes_and_exits_is_reported_with_its_line() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let worker = dir.path().join("callgate-worker");
        std::fs::write(
            &worker,
            "#!/bin/sh\nprintf 'worker said: early failure\\n' >&2\nexit 3\n",
        )
        .expect("worker");
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let sandbox = Sandbox::new(worker);
        let mut missing = 0;
        for _ in 0..200 {
            match sandbox.spawn().await {
                Ok(_) => panic!("a worker that exits at once started"),
                Err(error) => {
                    if !error.to_string().contains("worker said: early failure") {
                        missing += 1;
                    }
                }
            }
        }
        assert_eq!(missing, 0, "{missing} of 200 starts lost the worker's line");
    }

    /// The review of #205: the same, deterministically. The worker exits at
    /// once, while a child it leaves behind holds only its stderr (not its
    /// stdout, so the host sees the exit at once) and writes the line
    /// 200 ms later. Only waiting for the drain to reach the end (the
    /// child's exit) quotes it.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn exe_001_a_line_written_after_the_workers_exit_is_quoted() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let worker = dir.path().join("callgate-worker");
        std::fs::write(
            &worker,
            "#!/bin/sh
(exec </dev/null >/dev/null; sleep 0.2; \
             printf 'worker said: late line\\n' >&2) &
exit 3
",
        )
        .expect("worker");
        std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let sandbox = Sandbox::new(worker);
        for attempt in 0..3 {
            match sandbox.spawn().await {
                Ok(_) => panic!("a worker that exits at once started"),
                Err(error) => assert!(
                    error.to_string().contains("worker said: late line"),
                    "start {attempt}: {error}"
                ),
            }
        }
    }

    /// #147 review: a worker's stderr is redacted before an error quotes
    /// it, and the end of a secret its front cut left is dropped, at every
    /// offset of the cut.
    #[test]
    fn crd_003_a_worker_stderr_tail_is_redacted_and_loses_a_cut_secret() {
        let whole = format!("Traceback: {SECRET} was printed\n");
        let shown = tail_text(&tail(whole.as_bytes(), false), Some(&One(SECRET)));
        assert_eq!(shown, "Traceback: [REDACTED:tok] was printed");
        for at in 1..SECRET.len() {
            let text = format!("{} and more", &SECRET[at..]);
            let shown = tail_text(&tail(text.as_bytes(), true), Some(&One(SECRET)));
            assert_eq!(shown, "and more", "{at}");
        }
        // Not cut: nothing is dropped.
        let text = format!("{} and more", &SECRET[10..]);
        let shown = tail_text(&tail(text.as_bytes(), false), Some(&One(SECRET)));
        assert_eq!(shown, text);
    }

    /// A character the front cut split is dropped, not shown as U+FFFD.
    #[test]
    fn crd_003_a_worker_stderr_tail_drops_a_split_character() {
        let text = "é then the rest".as_bytes();
        let shown = tail_text(&tail(&text[1..], true), None);
        assert_eq!(shown, "then the rest");
    }

    /// #620, conditions 2 and 3 (8139973856): what a stand-in rests on, and
    /// the mach path of `dns` on macOS, are held by the profile's text, not
    /// by a probe. It allows nothing of the network (`network*`), so every
    /// connect, send and bind is refused: macOS lets the socket itself be
    /// made, whatever the profile leaves out (#677). It names no
    /// `system-socket` and no `mach-lookup` either.
    #[test]
    fn exe_002_the_seatbelt_profile_allows_no_socket_network_or_mach_lookup() {
        let profile = seatbelt_profile(
            Path::new("/opt/callgate/bin/callgate-worker"),
            Path::new("/private/var/folders/x/T/callgate-worker-abc"),
        )
        .expect("a profile");
        assert!(
            profile.lines().any(|line| line == "(deny default)"),
            "{profile}"
        );
        for line in profile.lines() {
            for word in ["system-socket", "network", "mach-lookup"] {
                assert!(
                    !line.contains(word),
                    "the Seatbelt profile allows `{word}`: {line}"
                );
            }
        }
    }

    #[test]
    fn exe_002_the_seatbelt_profile_allows_only_named_paths_and_sysctls() {
        let profile = seatbelt_profile(
            Path::new("/opt/callgate/bin/callgate-worker"),
            Path::new("/private/var/folders/x/T/callgate-worker-abc"),
        )
        .expect("a profile");
        let lines: Vec<&str> = profile.lines().collect();
        assert_eq!(lines[1], "(deny default)");
        // Every allow names what it allows: no bare `(allow sysctl-read)`
        // or `(allow file-read-metadata)`.
        for line in &lines[2..] {
            assert!(line.starts_with("(allow ") && line.contains(" ("), "{line}");
        }
        let line = |action: &str| {
            *lines
                .iter()
                .find(|l| l.starts_with(&format!("(allow {action} ")))
                .unwrap_or_else(|| panic!("no {action} line"))
        };
        assert_eq!(
            line("process-exec"),
            "(allow process-exec (literal \"/opt/callgate/bin/callgate-worker\"))"
        );
        let metadata = line("file-read-metadata");
        for ancestor in [
            "/",
            "/opt",
            "/opt/callgate",
            "/opt/callgate/bin",
            "/private/var/folders/x/T",
        ] {
            assert!(
                metadata.contains(&format!("(literal \"{ancestor}\")")),
                "{ancestor}"
            );
        }
        assert!(!metadata.contains("/Users"), "{metadata}");
        assert!(!line("file-read*").contains("(literal \"/\")"));
        // Only the root directory's own listing (#104), and no other data.
        assert_eq!(
            line("file-read-data"),
            "(allow file-read-data (literal \"/\"))"
        );
        let sysctl = line("sysctl-read");
        assert!(sysctl.contains("(sysctl-name \"hw.pagesize\")"), "{sysctl}");
        assert!(!sysctl.contains("kern.proc"), "{sysctl}");
        assert!(!sysctl.contains("kern.hostname"), "{sysctl}");
        for forbidden in [
            "network",
            "mach-lookup",
            "file-write",
            "process-fork",
            "ipc-",
        ] {
            assert!(!profile.contains(forbidden), "{forbidden}");
        }
    }

    fn output(status: i32, stdout: &str, stderr: &str) -> Output {
        use std::os::unix::process::ExitStatusExt as _;
        Output {
            status: ExitStatus::from_raw(status),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn exe_002_a_probe_report_is_read_strictly() {
        // Five keys since #620: `stand_in` (condition 3) and `left_out`
        // (condition 4), each `null` or an error number, never left out.
        let line = |probe: &str, result: &str, errno: &str, stand_in: &str, left_out: &str| {
            format!(
                "{{\"probe\":\"{probe}\",\"result\":\"{result}\",\"errno\":{errno},\
                 \"stand_in\":{stand_in},\"left_out\":{left_out}}}\n"
            )
        };
        let ok = |out: &Output| report(Probe::Fork, out);
        assert_eq!(
            ok(&output(
                0,
                &line("fork", "blocked", "1", "null", "null"),
                ""
            ))
            .expect("a report"),
            ProbeReport {
                result: ProbeResult::Blocked,
                errno: Some(1),
                stand_in: None,
                left_out: None,
            }
        );
        // A family refused by stand-in says with which errno, and `dns`
        // says which errno left its open out: neither is silent.
        assert_eq!(
            report(
                Probe::RawSocket,
                &output(0, &line("raw", "blocked", "1", "1", "null"), "")
            )
            .expect("a stand-in's report"),
            ProbeReport {
                result: ProbeResult::Blocked,
                errno: Some(1),
                stand_in: Some(1),
                left_out: None,
            }
        );
        assert_eq!(
            report(
                Probe::Dns,
                &output(0, &line("dns", "blocked", "1", "null", "2"), "")
            )
            .expect("a report with the open left out"),
            ProbeReport {
                result: ProbeResult::Blocked,
                errno: Some(1),
                stand_in: None,
                left_out: Some(2),
            }
        );
        // A seccomp kill with nothing printed is a refusal.
        assert_eq!(
            ok(&output(libc::SIGSYS, "", "")).expect("a kill").result,
            ProbeResult::Blocked
        );
        // Inconclusive (exit 4), unconfined (exit 3), and anything that is
        // not exactly one report are errors, never a verdict.
        for bad in [
            output(4 << 8, "", "fork is inconclusive: Too many open files"),
            output(3 << 8, "", "confinement failed"),
            output(0, "", ""),
            output(0, &line("exec", "blocked", "1", "null", "null"), ""),
            output(0, &line("fork", "maybe", "1", "null", "null"), ""),
            output(
                0,
                &format!("{}{{}}\n", line("fork", "blocked", "1", "null", "null")),
                "",
            ),
            // The three keys of before #620: no `stand_in`, no `left_out`.
            output(
                0,
                "{\"probe\":\"fork\",\"result\":\"blocked\",\"errno\":1}\n",
                "",
            ),
            output(
                0,
                "{\"probe\":\"fork\",\"result\":\"blocked\",\"errno\":1,\"stand_in\":null}\n",
                "",
            ),
            output(
                0,
                "{\"probe\":\"fork\",\"result\":\"blocked\",\"errno\":1,\"left_out\":null}\n",
                "",
            ),
            output(0, &line("fork", "blocked", "1", "\"EPERM\"", "null"), ""),
            output(0, &line("fork", "blocked", "1", "true", "null"), ""),
            output(0, &line("fork", "blocked", "1", "null", "\"ENOENT\""), ""),
            output(0, &line("fork", "blocked", "1", "null", "1.5"), ""),
            output(0, &line("fork", "blocked", "1", "4294967297", "null"), ""),
        ] {
            assert!(ok(&bad).is_err(), "{bad:?}");
        }
        // And the line without the fifth key, with another in its place.
        let swapped = "{\"probe\":\"fork\",\"result\":\"blocked\",\"errno\":1,\
                       \"stand_in\":null,\"read\":\"x\"}\n";
        assert!(ok(&output(0, swapped, "")).is_err());
        // Nor the five keys with a sixth.
        let sixth = "{\"probe\":\"fork\",\"result\":\"blocked\",\"errno\":1,\
                     \"stand_in\":null,\"left_out\":null,\"read\":\"x\"}\n";
        assert!(ok(&output(0, sixth, "")).is_err());
    }

    /// 8158447369: a probe that could not look is its own kind of error, and
    /// says whether the sandbox was on. A probe that did not report is
    /// another.
    #[test]
    fn exe_002_an_inconclusive_probe_says_whether_the_sandbox_was_on() {
        let kind = |status| match report(Probe::NetlinkSocket, &output(status, "", "why\n")) {
            Err(ExecError::ProbeInconclusive {
                probe,
                confined,
                reason,
            }) => Some((probe, confined, reason)),
            other => {
                assert!(other.is_err(), "{other:?}");
                None
            }
        };
        assert_eq!(kind(4 << 8), Some(("netlink", true, "why".to_owned())));
        assert_eq!(kind(5 << 8), Some(("netlink", false, "why".to_owned())));
        for other in [0, 2 << 8, 3 << 8, 6 << 8, libc::SIGKILL] {
            assert_eq!(kind(other), None, "{other}");
        }
    }

    /// The macOS path, from what the probe printed to its report: the same
    /// functions on every platform.
    #[cfg(unix)]
    #[test]
    fn exe_002_what_a_network_probe_printed_is_settled_into_its_report() {
        let dir = tempfile::tempdir().expect("a directory");
        let unconfined = Unconfined::call(&Probe::UnixSocket { token: 1 }.args(), dir.path())
            .expect("a Unix socket opens")
            .expect("a network probe");
        let printed = |status: i32, own: &str| {
            let calls = vec![format!("[\"own\",{own}]"); 3].join(",");
            let line = format!("{{\"probe\":\"unix\",\"calls\":[{calls}]}}\n");
            let output = output(status, &line, "");
            settled(Probe::UnixSocket { token: 1 }, &unconfined, Ok(output))
        };
        assert_eq!(
            printed(0, "1").expect("a report").result,
            ProbeResult::Blocked
        );
        assert_eq!(
            printed(0, "null").expect("a report").result,
            ProbeResult::Allowed
        );
        assert!(matches!(
            printed(0, "22"),
            Err(ExecError::ProbeInconclusive { confined: true, .. })
        ));
        assert!(matches!(
            printed(0, "\"1\""),
            Err(ExecError::ProbeOutput(_))
        ));
        assert!(matches!(printed(9, "1"), Err(ExecError::ProbeOutput(_))));
        // Nothing where the host's listener was: no refusal (8160559252).
        assert!(matches!(
            printed(0, "2"),
            Err(ExecError::ProbeInconclusive { confined: true, .. })
        ));
    }

    /// 8160559252, point 1: a stand-in worker that connects and prints that
    /// everything was refused, or ends badly, or does not end. The host saw
    /// it arrive, so it got through.
    #[cfg(unix)]
    #[test]
    fn exe_002_what_the_host_saw_outranks_what_the_probe_printed() {
        let probe = Probe::UnixSocket { token: 7 };
        let refused = "{\"probe\":\"unix\",\"calls\":[[\"own\",1],[\"own\",1],[\"own\",1]]}\n";
        let ways = [
            Ok(output(0, refused, "")),
            Ok(output(9, refused, "")),
            Err(ExecError::ProbeOutput("the probe did not finish".into())),
        ];
        for (n, way) in ways.into_iter().enumerate() {
            let scratch = tempfile::tempdir().expect("a directory");
            let link = ShortLink::to(scratch.path()).expect("a link");
            let unconfined = Unconfined::call(&probe.args(), &link.path)
                .expect("a Unix socket opens")
                .expect("a network probe");
            // The sockets are in the scratch directory itself.
            let listener = scratch.path().join("callgate-probe-7-s");
            let _connected = std::os::unix::net::UnixStream::connect(&listener)
                .unwrap_or_else(|e| panic!("{}: {e}", listener.display()));
            let report = settled(probe, &unconfined, way).expect("a report");
            assert_eq!(report.result, ProbeResult::Allowed, "{n}: {report:?}");
            assert_eq!(
                (report.errno, report.stand_in, report.left_out),
                (None, None, None)
            );
        }
    }

    /// #677's read 8163248285: only `unix` needs a link outside the scratch
    /// root. What it bound and the link are both gone afterwards.
    #[cfg(unix)]
    #[test]
    fn exe_002_only_the_unix_probe_makes_a_link_outside_the_scratch_root() {
        let scratch = tempfile::tempdir().expect("a directory");
        let left = || std::fs::read_dir(scratch.path()).expect("listed").count();
        for probe in [Probe::Dns, Probe::RawSocket, Probe::Fork] {
            let host = HostHalf::of(probe, scratch.path()).expect("the host's half");
            assert!(host._link.is_none(), "{probe:?} has a link");
            assert_eq!(host.unconfined.is_some(), probe != Probe::Fork, "{probe:?}");
            assert_eq!(left(), 0, "{probe:?}");
        }
        let host = HostHalf::of(Probe::UnixSocket { token: 9 }, scratch.path());
        let host = host.expect("the host's half");
        let link = host._link.as_ref().expect("a link").path.clone();
        assert!(link.starts_with(LINKS) && link.is_dir(), "{link:?}");
        assert_eq!(left(), 2, "the listener and the datagram socket");
        drop(host);
        assert_eq!(left(), 0, "what the host bound is left");
        assert!(!link.parent().expect("its directory").exists(), "{link:?}");
    }

    /// The longest scratch directory a Mac gives by default is too long for
    /// a socket's address; through the link it is not, and the link goes.
    #[cfg(unix)]
    #[test]
    fn exe_002_the_hosts_sockets_fit_whatever_the_scratch_directorys_length() {
        let root = tempfile::tempdir().expect("a directory");
        let scratch = root.path().join("x".repeat(120));
        std::fs::create_dir(&scratch).expect("scratch");
        let link = ShortLink::to(&scratch).expect("a link");
        let kept = link.path.clone();
        let unconfined = Unconfined::call(&Probe::UnixSocket { token: 65_535 }.args(), &link.path);
        assert!(unconfined.is_ok_and(|it| it.is_some()));
        drop(link);
        assert!(kept.symlink_metadata().is_err(), "the link is left");
        assert!(scratch.is_dir(), "the scratch directory is not the link's");
    }

    /// #144: the worker is started by its canonical path, which is also
    /// the one the Seatbelt profile names, whatever links lead to it.
    #[cfg(unix)]
    #[test]
    fn exe_002_the_worker_is_started_by_its_canonical_path() {
        let dir = tempfile::tempdir().expect("dir");
        let real = dir.path().join("real");
        std::fs::create_dir(&real).expect("real");
        std::fs::write(real.join("callgate-worker"), b"").expect("worker");
        std::os::unix::fs::symlink(&real, dir.path().join("linked")).expect("link");
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let command = Sandbox::new(dir.path().join("linked/callgate-worker"))
            .command(&scratch)
            .expect("command");
        let canonical = std::fs::canonicalize(real.join("callgate-worker")).expect("canonical");
        let command = command.as_std();
        let named: Vec<&std::ffi::OsStr> = std::iter::once(command.get_program())
            .chain(command.get_args())
            .collect();
        assert!(
            named.contains(&canonical.as_os_str()),
            "the worker is not named by its canonical path {}: {named:?}",
            canonical.display()
        );
        assert!(
            !named
                .iter()
                .any(|arg| arg.to_string_lossy().contains("linked")),
            "{named:?}"
        );
    }

    /// #620, point 3 of the ruling 8149936666: a network probe runs as a
    /// worker always runs, under the worker's Seatbelt profile on macOS
    /// (the worker alone on Linux, which confines itself), and nothing new
    /// is passed to it: no flag or argument turns the profile off, `unix`
    /// takes its one token and the other network probes nothing beyond
    /// their names (8139973856).
    #[cfg(unix)]
    #[test]
    fn exe_002_a_network_probe_runs_under_the_profile_with_only_its_name() {
        let dir = tempfile::tempdir().expect("dir");
        std::fs::write(dir.path().join("callgate-worker"), b"").expect("worker");
        let scratch = dir.path().join("scratch");
        std::fs::create_dir(&scratch).expect("scratch");
        let command = Sandbox::new(dir.path().join("callgate-worker"))
            .command(&scratch)
            .expect("command");
        let worker = std::fs::canonicalize(dir.path().join("callgate-worker")).expect("canonical");
        let command = command.as_std();
        let args: Vec<&std::ffi::OsStr> = command.get_args().collect();
        if cfg!(target_os = "macos") {
            // The scratch directory as the command was given it.
            let profile = seatbelt_profile(&worker, &scratch).expect("a profile");
            assert_eq!(command.get_program(), "/usr/bin/sandbox-exec");
            assert_eq!(
                args,
                [
                    std::ffi::OsStr::new("-p"),
                    std::ffi::OsStr::new(&profile),
                    worker.as_os_str()
                ],
                "the worker under its profile and nothing else"
            );
        } else {
            assert_eq!(command.get_program(), worker.as_os_str());
            assert!(args.is_empty(), "{args:?}");
        }
        let mut probes = vec![
            (Probe::UnixSocket { token: 40_000 }, vec!["unix", "40000"]),
            (Probe::Dns, vec!["dns"]),
            (Probe::RawSocket, vec!["raw"]),
        ];
        if cfg!(target_os = "linux") {
            probes.extend([
                (Probe::AfAlg, vec!["af_alg"]),
                (Probe::PacketSocket, vec!["packet"]),
                (Probe::NetlinkSocket, vec!["netlink"]),
                (Probe::VsockSocket, vec!["vsock"]),
            ]);
        }
        for (probe, named) in probes {
            assert_eq!(probe.args(), named, "{probe:?}");
        }
    }

    #[test]
    fn exe_002_the_seatbelt_profile_refuses_paths_it_cannot_quote() {
        for bad in [
            "/tmp/a\"b/callgate-worker",
            "relative/callgate-worker",
            "/tmp/a\nb/w",
        ] {
            assert!(
                seatbelt_profile(Path::new(bad), Path::new("/tmp/s")).is_err(),
                "{bad}"
            );
        }
    }

    // ---- the registry of children (#385, criterion 4) ---------------------------------
    // On plain commands (`/bin/sh -c`), so they run on every Unix, macOS
    // too (point 5 of the architect's read of #610, 8128678772): `Owned::spawn`
    // enters any child, and needs no sandbox for that.

    /// A child of `/bin/sh -c <script>`, its pipes piped, owned as the
    /// executor owns a worker.
    #[cfg(unix)]
    fn owned(script: &str) -> Owned {
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        Owned::spawn(&mut command).expect("spawn")
    }

    /// Whether `pid` is in the registry the exit's kill reads.
    fn entered(pid: u32) -> bool {
        let mut found = false;
        CHILDREN.each(|id| found |= u32::try_from(id).ok() == Some(pid));
        found
    }

    /// How many kills the exit's kill would have sent to `pid`.
    fn sent(pid: u32) -> usize {
        SENT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|id| u32::try_from(**id).ok() == Some(pid))
            .count()
    }

    /// Waits until `done` holds, at most `limit`, and says `what` if not.
    async fn until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
        let began = std::time::Instant::now();
        while !done() {
            assert!(began.elapsed() < limit, "{what} within {limit:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_spawned_child_is_entered_until_it_is_dropped() {
        // Item 1 of the design note (8109879593): a child enters with its
        // spawn. Condition 2 of 8109934029: the drop leaves, before tokio's
        // `kill_on_drop` ends and reaps it.
        let child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        assert!(entered(pid), "a spawned child is not entered");
        drop(child);
        assert!(!entered(pid), "a dropped child is still entered");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_is_alive_keeps_a_running_child_and_leaves_one_that_exited() {
        // Condition 2: `is_alive` leaves, `try_wait`s (which reaps a child
        // that has exited), and enters again only a child that still runs.
        let mut running = owned("exec sleep 30");
        let pid = running.id().expect("pid");
        assert!(running.is_alive());
        assert!(entered(pid), "a running child left on a probe");
        let mut exiting = owned("exit 0");
        let gone = exiting.id().expect("pid");
        let began = std::time::Instant::now();
        while exiting.is_alive() {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "the child never exited"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!entered(gone), "a child that exited is still entered");
        assert!(entered(pid), "the running child left meanwhile");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_killed_child_has_left() {
        // Condition 2: the kill leaves first, then kills and reaps.
        let mut child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        child.kill().await;
        assert!(!entered(pid), "a killed child is still entered");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_childs_output_is_read_before_it_leaves_and_is_reaped() {
        // Condition 2, the probe's wait on a running child: while its pipes
        // are open the child is still entered (point 4 of 8128678772: an
        // `output` that left on its first line passed the half below
        // alone); once they are read to their end it leaves, and only then
        // is it waited on.
        let child = owned("echo first; sleep 1; echo probed");
        let pid = child.id().expect("pid");
        assert!(entered(pid), "a spawned child is not entered");
        let reading = tokio::spawn(child.output());
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            !reading.is_finished(),
            "the child had ended before the test looked"
        );
        assert!(entered(pid), "a child whose pipes are open left");
        let output = reading.await.expect("the read").expect("its output");
        assert_eq!(String::from_utf8_lossy(&output.stdout), "first\nprobed\n");
        assert!(
            !entered(pid),
            "a child whose output was read is still entered"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_child_leaves_before_the_wait_that_follows_its_closed_pipes() {
        // Condition 2: once its pipes are closed it leaves, and only then is
        // it waited on. This child closes them and runs 5 s more, so it is
        // out of the registry while the wait goes on, not only once it has
        // returned. Its long life leaves a loaded runner room (the
        // architect's note on 8128678772).
        let child = owned("exec >&- 2>&-\nexec sleep 5");
        let pid = child.id().expect("pid");
        let reading = tokio::spawn(child.output());
        until(
            "the child leaves once its pipes are closed",
            Duration::from_secs(3),
            || !entered(pid),
        )
        .await;
        assert!(
            !reading.is_finished(),
            "the child had exited before the test looked"
        );
        reading.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_child_is_out_of_the_registry_while_exit_status_waits_on_it() {
        // Condition 2 for `exit_status` (point 3 of 8128678772): the child
        // closed its pipes and runs a second more; it is out of the registry
        // while the wait goes on, and once it has exited.
        let mut child = owned("exec >&- 2>&-\nexec sleep 1");
        let pid = child.id().expect("pid");
        let waiting = tokio::spawn(async move {
            let status = child.exit_status().await;
            (child, status)
        });
        until(
            "the child leaves for the wait",
            Duration::from_millis(800),
            || !entered(pid),
        )
        .await;
        assert!(
            !waiting.is_finished(),
            "the wait had ended before the test looked"
        );
        let (_child, status) = waiting.await.expect("the wait");
        assert!(status.is_some(), "no status from a child that exited");
        assert!(!entered(pid), "a child that exited is entered again");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_child_is_out_of_the_registry_while_wait_waits_on_it() {
        // Condition 2 for `wait`, the wait on a child that exited before it
        // was ready (point 3 of 8128678772): out while the wait goes on.
        let mut child = owned("exec sleep 1");
        let pid = child.id().expect("pid");
        let waiting = tokio::spawn(async move {
            let status = child.wait().await;
            (child, status)
        });
        until(
            "the child leaves for the wait",
            Duration::from_millis(800),
            || !entered(pid),
        )
        .await;
        assert!(
            !waiting.is_finished(),
            "the wait had ended before the test looked"
        );
        let (_child, status) = waiting.await.expect("the wait");
        assert!(status.is_ok(), "{status:?}");
        assert!(!entered(pid), "a child that exited is entered again");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_child_that_still_runs_after_exit_statuss_wait_is_entered_again() {
        // Condition 2: `exit_status` leaves before its wait. A wait that
        // ends without a status because the 2 s passed (the child still
        // runs) has not reaped it, so it enters again.
        let mut child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        assert_eq!(child.exit_status().await, None);
        assert!(entered(pid), "a child that still runs left for good");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_a_wait_that_failed_does_not_enter_the_child_again() {
        // Point 1 of 8128678772: a wait that returned an error did not say
        // the child is still there, so `exit_status` does not enter it
        // again (the registry's rule: a number there is never another
        // process's). The error is made by reaping the child behind the
        // type's back.
        let mut child = owned("exit 0");
        let pid = child.id().expect("pid");
        let raw = rustix::process::Pid::from_raw(i32::try_from(pid).expect("pid")).expect("pid");
        rustix::process::waitpid(Some(raw), rustix::process::WaitOptions::empty())
            .expect("reaped behind the type's back");
        assert_eq!(child.exit_status().await, None);
        assert!(!entered(pid), "a child whose wait failed is entered again");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_after_a_child_has_left_the_kill_sends_nothing_to_its_number() {
        // Condition 3 of 8109934029: the exit's kill reaches an entered
        // child, and nothing once it has left. In unit tests the kill
        // records what it would send (`SENT`) and signals nothing.
        let child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        kill_all_now();
        let while_entered = sent(pid);
        drop(child);
        kill_all_now();
        assert_eq!(while_entered, 1, "an entered child was not killed");
        assert_eq!(sent(pid), 1, "a child that left was killed again");
    }

    #[tokio::test]
    async fn dx_001_850_a_child_entered_after_the_close_is_killed_at_once() {
        // Rule 5 of #850 (8286965335): a child entered once an exit with no
        // stop has begun is killed by its entry, since the exit's read may
        // have been before it. Here one that was out to be probed, which
        // passes the same entry as a spawn. And no other child starts.
        // nextest gives each test a process of its own, so the registry
        // closed here is closed for no other.
        let mut child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        assert!(child.is_alive());
        assert_eq!(sent(pid), 0, "before the exit began");
        start_no_more();
        assert!(child.is_alive());
        assert_eq!(sent(pid), 1, "after it began");
        let started = Owned::spawn(Command::new("/bin/sh").args(["-c", "exit 0"]));
        assert!(started.is_err(), "a child was started after the close");
    }

    #[tokio::test]
    async fn dx_001_850_a_child_that_found_no_slot_after_the_close_is_killed() {
        // Rule 5 of #850 for a registry that is full: a child that found no
        // slot is read by no exit, so its entry kills it once one has begun.
        let mut child = owned("exec sleep 30");
        let pid = child.id().expect("pid");
        let (id, _) = child.leave();
        // Numbers no process has; nothing here reads the registry to kill.
        for n in 0..SLOTS {
            let _ = CHILDREN.enter(1_900_000_000 + i32::try_from(n).expect("small"));
        }
        start_no_more();
        assert_eq!(sent(pid), 0, "before its entry");
        child.enter(id, None);
        assert!(child.entered.is_none(), "the full registry took the child");
        assert_eq!(sent(pid), 1, "a child in no slot was left");
    }

    // --- #629: every child the executor starts leads a group of its own ---

    /// A binary the nextest setup script `worker` built next to this test
    /// executable (`callgate-worker`, `callgate-schema-worker`).
    #[cfg(unix)]
    fn built(name: &str) -> std::path::PathBuf {
        let exe = std::env::current_exe().expect("the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .unwrap_or_else(|| panic!("{name} is built (cargo nextest run builds it)"))
    }

    /// Where process `pid` is: its process group and its session, read from
    /// the kernel.
    #[cfg(unix)]
    fn group_and_session(pid: u32) -> Result<(i32, i32), String> {
        use rustix::process::{Pid, getpgid, getsid};
        let raw = i32::try_from(pid)
            .ok()
            .and_then(Pid::from_raw)
            .ok_or_else(|| format!("{pid} is not a pid"))?;
        let group = getpgid(Some(raw)).map_err(|e| format!("getpgid({pid}): {e}"))?;
        let session = getsid(Some(raw)).map_err(|e| format!("getsid({pid}): {e}"))?;
        Ok((group.as_raw_nonzero().get(), session.as_raw_nonzero().get()))
    }

    /// #629 (the architect's ruling 8137189060, condition 3a): `pid` leads
    /// a process group of its own, in the session of this process, which
    /// started it. A child in its starter's group that outlives its starter
    /// is adopted inside that group; on macOS, where the adopter (launchd)
    /// can share the session, its exit takes one off the group's count of
    /// members with a parent outside it, and a group so orphaned with a
    /// stopped member is hung up, its starter's client included.
    #[cfg(unix)]
    fn assert_leads_a_group_in_our_session(what: &str, pid: u32) {
        let ours = rustix::process::getsid(None)
            .expect("this process's session")
            .as_raw_nonzero()
            .get();
        let (group, session) = group_and_session(pid).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(
            i64::from(group),
            i64::from(pid),
            "{what} ({pid}) is in group {group}, not a group of its own"
        );
        assert_eq!(
            session, ours,
            "{what} ({pid}) is in session {session}, not this process's ({ours})"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_629_a_script_worker_leads_a_group_of_its_own_in_its_starters_session() {
        let scratch = tempfile::tempdir().expect("scratch");
        let sandbox = Sandbox::new(built("callgate-worker")).scratch_root(scratch.path());
        let worker = sandbox.spawn().await.expect("a script worker");
        let pid = worker.child.id().expect("its pid");
        assert_leads_a_group_in_our_session("a script worker", pid);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_629_a_schema_worker_leads_a_group_of_its_own_in_its_starters_session() {
        let scratch = tempfile::tempdir().expect("scratch");
        let sandbox = Sandbox::new(built("callgate-schema-worker")).scratch_root(scratch.path());
        let worker = sandbox.spawn_schema().await.expect("a schema worker");
        let pid = worker.process.child.id().expect("its pid");
        assert_leads_a_group_in_our_session("a schema worker", pid);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dx_001_629_a_program_started_as_the_type_checker_is_leads_a_group_of_its_own() {
        // `start_program` is how `serve` starts its type checker (EXE-005);
        // the worker binary stands in for `callgate-typecheck`, which this
        // crate does not build. It waits on its stdin, so it is still there.
        let scratch = tempfile::tempdir().expect("scratch");
        let sandbox = Sandbox::new(built("callgate-worker")).scratch_root(scratch.path());
        let (child, _dir) = sandbox.start_program().expect("a program");
        let pid = child.id().expect("its pid");
        assert_leads_a_group_in_our_session("a program started as the type checker is", pid);
    }

    /// The places a watcher read: each child's pid, group and session.
    #[cfg(unix)]
    type Places = Arc<Mutex<Vec<(u32, (i32, i32))>>>;

    #[cfg(unix)]
    #[test]
    fn dx_001_629_a_probe_leads_a_group_of_its_own_in_its_starters_session() {
        // A probe's child ends by itself within milliseconds, so it is read
        // while it runs: a thread watches the registry, which every child
        // enters at its spawn and leaves only before it is reaped, and reads
        // each new number's group and session at once. Between the load of
        // a number and the read, the child can have exited: a place that
        // could not be read is not kept, so a later pass or probe reads it
        // or another (finding 1 of the architect's read 8138405892). A
        // loaded host can keep the watcher off the CPU for a whole probe,
        // so probes run until three places were read (at most 50); none
        // read fails.
        use std::sync::atomic::{AtomicBool, Ordering};

        let before: std::collections::BTreeSet<i32> = {
            let mut found = std::collections::BTreeSet::new();
            CHILDREN.each(|id| {
                found.insert(id);
            });
            found
        };
        let done = Arc::new(AtomicBool::new(false));
        let seen: Places = Arc::new(Mutex::new(Vec::new()));
        let watching = {
            let done = done.clone();
            let seen = seen.clone();
            std::thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    CHILDREN.each(|id| {
                        let Ok(pid) = u32::try_from(id) else {
                            return;
                        };
                        let mut seen = seen
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if before.contains(&id) || seen.iter().any(|(p, _)| *p == pid) {
                            return;
                        }
                        // Read, or gone before it could be: only a read
                        // place counts.
                        if let Ok(place) = group_and_session(pid) {
                            seen.push((pid, place));
                        }
                    });
                    std::hint::spin_loop();
                }
            })
        };
        let scratch = tempfile::tempdir().expect("scratch");
        let sandbox = Sandbox::new(built("callgate-worker")).scratch_root(scratch.path());
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let mut probes = 0;
        let mut failed = None;
        while probes < 50
            && seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len()
                < 3
        {
            probes += 1;
            if let Err(error) = runtime.block_on(sandbox.probe(Probe::Fork)) {
                failed = Some(error);
                break;
            }
        }
        done.store(true, Ordering::Release);
        watching.join().expect("the watcher");
        if let Some(error) = failed {
            panic!("probe {probes} did not run: {error}");
        }
        let seen = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert!(
            !seen.is_empty(),
            "no place of a child of {probes} probes was read"
        );
        let ours = rustix::process::getsid(None)
            .expect("this process's session")
            .as_raw_nonzero()
            .get();
        for &(pid, (group, session)) in &seen {
            assert_eq!(
                i64::from(group),
                i64::from(pid),
                "a probe ({pid}) is in group {group}, not a group of its own"
            );
            assert_eq!(
                session, ours,
                "a probe ({pid}) is in session {session}, not this process's ({ours})"
            );
        }
    }

    // --- #615: the host waits for every child it lets go ---

    /// #615, point 3 of the ruling 8143242573: the waits for children let
    /// go are finished inside the stop's bound. Three children are let go
    /// at once, and `finish_child_waits` ends with none open, long before
    /// its deadline, each child waited for by the host and its pid gone.
    #[tokio::test]
    async fn exe_002_the_stop_finishes_the_waits_for_children_let_go() {
        let before = children_waited();
        let mut children = Vec::new();
        for _ in 0..3 {
            let mut command = Command::new("sleep");
            command.arg("60").stdin(Stdio::null());
            children.push(Owned::spawn(&mut command).expect("sleep"));
        }
        let pids: Vec<u32> = children.iter().filter_map(Owned::id).collect();
        assert_eq!(pids.len(), 3, "{pids:?}");
        drop(children);
        let began = tokio::time::Instant::now();
        let open = finish_child_waits(began + Duration::from_secs(10)).await;
        assert_eq!(open, 0, "waits still open at the deadline");
        assert!(
            began.elapsed() < REAP_WITHIN,
            "the waits ended only after {:?}",
            began.elapsed()
        );
        let waited = children_waited() - before;
        assert!(waited >= 3, "the host waited itself for {waited} of 3");
        for pid in pids {
            let pid =
                rustix::process::Pid::from_raw(i32::try_from(pid).expect("a pid")).expect("a pid");
            assert!(
                rustix::process::test_kill_process(pid).is_err(),
                "child {pid:?} is still there, as a zombie, though it was waited for"
            );
        }
    }
}
