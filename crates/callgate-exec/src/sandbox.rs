//! How the host starts workers (runtime.md, "Start-up sequence"): an empty
//! environment, a fresh scratch working directory that the worker never
//! uses, and only stdin, stdout and stderr. The worker confines itself before
//! it reads any input; on macOS the host also starts it under a
//! `(deny default)` Seatbelt profile.
//!
//! [`Sandbox::probe`] starts a worker the same way to attempt one forbidden
//! operation (decision on #27); the red-team suite and `callgate doctor` use
//! it.

use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use callgate_proto::Language;
use serde_json::Value;
use tempfile::TempDir;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

use crate::{ExecError, WorkerChannel};

/// How long a worker may take to confine itself and say `ready`.
const READY_LIMIT: Duration = Duration::from_secs(10);

/// How long a probe may take.
const PROBE_LIMIT: Duration = Duration::from_secs(20);

/// The end of a worker's stderr kept for error messages, in bytes.
const STDERR_TAIL_BYTES: usize = 4 * 1024;

/// What a worker that fails to confine itself exits with (`callgate-worker`).
const EXIT_CONFINE: i32 = 3;

/// How the host spawns and confines workers.
#[derive(Debug, Clone)]
pub struct Sandbox {
    worker: PathBuf,
    scratch_root: PathBuf,
}

impl Sandbox {
    /// Workers run the `callgate-worker` binary at `worker`.
    pub fn new(worker: impl Into<PathBuf>) -> Self {
        Self {
            worker: worker.into(),
            scratch_root: std::env::temp_dir(),
        }
    }

    /// Where each worker's fresh working directory is made (the system's
    /// temporary directory by default). It is removed when the worker stops.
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
        command.arg("probe").args(probe.args()).stdin(Stdio::null());
        let child = command
            .spawn()
            .map_err(|e| start_error(&format!("spawn: {e}")))?;
        let output = tokio::time::timeout(PROBE_LIMIT, child.wait_with_output())
            .await
            .map_err(|_| {
                ExecError::ProbeOutput(format!("the probe did not finish in {PROBE_LIMIT:?}"))
            })??;
        report(probe, &output)
    }

    /// A worker, started, confined and ready.
    pub(crate) async fn spawn(&self) -> Result<Worker, ExecError> {
        let scratch = self.scratch()?;
        let mut command = self.command(scratch.path())?;
        command.stdin(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|e| start_error(&format!("spawn: {e}")))?;
        let stderr = Arc::new(Mutex::new(Vec::new()));
        if let Some(pipe) = child.stderr.take() {
            tokio::spawn(keep_tail(pipe, stderr.clone()));
        }
        let (Some(stdout), Some(stdin)) = (child.stdout.take(), child.stdin.take()) else {
            return Err(start_error("the worker's pipes were not set up"));
        };
        let ready =
            tokio::time::timeout(READY_LIMIT, WorkerChannel::handshake(stdout, stdin)).await;
        match ready {
            Ok(Ok((channel, engines))) if engines.contains(&Language::Python) => Ok(Worker {
                child,
                channel,
                _scratch: scratch,
                stderr,
                runs: 0,
            }),
            Ok(Ok(_)) => Err(start_error("the worker offers no Python engine")),
            Ok(Err(ExecError::Closed | ExecError::Truncated { .. })) => {
                // It exited before `ready`: most likely confinement failed.
                let status = child.wait().await.ok();
                let tail = tail_text(&stderr);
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

    /// A fresh working directory under the scratch root, owner-only.
    fn scratch(&self) -> Result<TempDir, ExecError> {
        tempfile::Builder::new()
            .prefix("callgate-worker-")
            .tempdir_in(&self.scratch_root)
            .map_err(|e| {
                start_error(&format!(
                    "no scratch directory under {}: {e}",
                    self.scratch_root.display()
                ))
            })
    }

    /// The command that starts a worker in `scratch`, before its arguments.
    fn command(&self, scratch: &Path) -> Result<Command, ExecError> {
        // An absolute path: the worker starts in `scratch`, where a relative
        // one would be looked up.
        let worker = std::path::absolute(&self.worker)
            .map_err(|e| start_error(&format!("{}: {e}", self.worker.display())))?;
        let mut command = platform_command(&worker)?;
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
fn platform_command(worker: &Path) -> Result<Command, ExecError> {
    Ok(Command::new(worker))
}

/// macOS: `sandbox-exec` with a `(deny default)` profile that lets the
/// worker load its binary and the system libraries, and use the pipes it
/// inherits; nothing else (runtime.md). The worker adds its rlimits.
#[cfg(target_os = "macos")]
fn platform_command(worker: &Path) -> Result<Command, ExecError> {
    let path = worker
        .to_str()
        .filter(|p| !p.contains(['"', '\\', '\n', '\r', '\0']))
        .ok_or_else(|| {
            start_error(&format!(
                "{}: the Seatbelt profile cannot name this path",
                worker.display()
            ))
        })?;
    let profile = format!(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec (literal \"{path}\"))\n\
         (allow file-read* (literal \"{path}\") (subpath \"/usr/lib\") (subpath \"/System\") \
         (subpath \"/Library/Apple\") (literal \"/dev/null\") (literal \"/dev/urandom\"))\n\
         (allow file-read-metadata)\n\
         (allow sysctl-read)\n\
         (allow process-info* (target self))\n\
         (allow signal (target self))\n"
    );
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(profile).arg(worker);
    Ok(command)
}

fn start_error(reason: &str) -> ExecError {
    ExecError::WorkerStart(reason.to_owned())
}

/// Keeps the last [`STDERR_TAIL_BYTES`] of a worker's stderr.
async fn keep_tail(mut pipe: impl AsyncRead + Unpin, tail: Arc<Mutex<Vec<u8>>>) {
    let mut chunk = [0u8; 1024];
    while let Ok(read) = pipe.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        let mut tail = tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        tail.extend_from_slice(&chunk[..read]);
        let excess = tail.len().saturating_sub(STDERR_TAIL_BYTES);
        tail.drain(..excess);
    }
}

fn tail_text(tail: &Mutex<Vec<u8>>) -> String {
    let tail = tail.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let text = String::from_utf8_lossy(&tail);
    let text = text.trim();
    if text.is_empty() {
        "nothing on stderr".to_owned()
    } else {
        text.to_owned()
    }
}

/// A started, ready worker. Dropping it kills the process and removes its
/// scratch directory.
#[derive(Debug)]
pub(crate) struct Worker {
    child: Child,
    pub(crate) channel: WorkerChannel<ChildStdout, ChildStdin>,
    _scratch: TempDir,
    stderr: Arc<Mutex<Vec<u8>>>,
    /// Scripts it has run.
    pub(crate) runs: u32,
}

impl Worker {
    /// Whether the process is still running.
    pub(crate) fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// How the process ended, after it closed its pipes (waits briefly for
    /// the exit to be reported).
    pub(crate) async fn exit_status(&mut self) -> Option<ExitStatus> {
        tokio::time::timeout(Duration::from_secs(2), self.child.wait())
            .await
            .ok()
            .and_then(Result::ok)
    }

    /// The end of what the worker wrote on stderr.
    pub(crate) fn stderr(&self) -> String {
        tail_text(&self.stderr)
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
        }
    }

    fn args(self) -> Vec<String> {
        let mut args = vec![self.name().to_owned()];
        if let Self::Connect { port } = self {
            args.push(port.to_string());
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
}

/// Whether the sandbox refused a probe's operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeResult {
    /// It was refused.
    Blocked,
    /// It got through.
    Allowed,
}

/// The report in a probe's output: one line, `{"probe", "result", "errno"}`,
/// or no output and death by `SIGSYS` (a seccomp kill, which is a refusal).
fn report(probe: Probe, output: &Output) -> Result<ProbeReport, ExecError> {
    use std::os::unix::process::ExitStatusExt as _;

    let bad = |reason: String| ExecError::ProbeOutput(format!("{}: {reason}", probe.name()));
    if output.stdout.is_empty() && output.status.signal() == Some(libc::SIGSYS) {
        return Ok(ProbeReport {
            result: ProbeResult::Blocked,
            errno: None,
        });
    }
    if output.status.code() == Some(EXIT_CONFINE) {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(start_error(&format!(
            "the probe's worker did not confine itself: {}",
            stderr.trim()
        )));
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
        .filter(|object| object.len() == 3)
        .ok_or_else(|| bad("the report is not {probe, result, errno}".into()))?;
    if object.get("probe").and_then(Value::as_str) != Some(probe.name()) {
        return Err(bad("the report names another probe".into()));
    }
    let result = match object.get("result").and_then(Value::as_str) {
        Some("blocked") => ProbeResult::Blocked,
        Some("allowed") => ProbeResult::Allowed,
        _ => return Err(bad("`result` is neither `blocked` nor `allowed`".into())),
    };
    let errno = match object.get("errno") {
        Some(Value::Null) => None,
        Some(errno) => Some(
            errno
                .as_i64()
                .and_then(|n| i32::try_from(n).ok())
                .ok_or_else(|| bad("`errno` is not an error number".into()))?,
        ),
        None => return Err(bad("the report has no `errno`".into())),
    };
    Ok(ProbeReport { result, errno })
}
