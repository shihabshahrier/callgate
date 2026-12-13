//! The schema workers (#347, ADR-019): `serve` never runs the schema
//! library on a server's schema in its own process. A [`SchemaPool`] keeps
//! a few confined `callgate-schema-worker` children, started by
//! [`Sandbox`] as a script's worker is, and sends each compile and check to
//! one of them.
//!
//! **Limits** (the architect's ruling of 06:56, B), fixed:
//! - a check may take [`CHECK_CPU`] of the child's CPU time and a compile
//!   [`COMPILE_CPU`]: on Linux the kernel ends the child past them
//!   (`RLIMIT_CPU`, set before each request as for a script's run);
//! - ten times those in wall time ([`CHECK_WALL`], [`COMPILE_WALL`]), past
//!   which the host kills the child: one that sleeps, or never runs on a
//!   starved box, and elsewhere than Linux the only bound;
//! - 512 MiB of address space, which the child sets itself.
//!
//! **Fail closed:** a child that passes a limit, crashes, or answers out of
//! turn, too much or nonsense is killed, its request fails with the reason
//! ([`SchemaFailure`]), and the next request gets a fresh child. What a
//! child answers is untrusted (it read a hostile schema): every string is
//! for the caller to redact and cut, and a pointer is checked against the
//! caller's own value.
//!
//! **A check carries no schema** (change A): a child that does not keep the
//! schema answers `unknown`, and the pool sends `compile`, then the check
//! once more, its limit starting again.

use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use callgate_proto::schema::{
    CheckPath, Problem, SchemaAnswer, SchemaRequest, check_schema_ready, decode_schema_answer,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::{ChildStdin, ChildStdout};
use tokio::sync::Semaphore;

use crate::ExecError;
use crate::sandbox::{Process, Sandbox};

/// The CPU time one check may take.
pub const CHECK_CPU: Duration = Duration::from_secs(1);

/// The CPU time one compile may take.
pub const COMPILE_CPU: Duration = Duration::from_secs(5);

/// The wall time one check may take: ten times its CPU time.
pub const CHECK_WALL: Duration = Duration::from_secs(10);

/// The wall time one compile may take: ten times its CPU time.
pub const COMPILE_WALL: Duration = Duration::from_secs(50);

/// The address space of a schema worker, which it sets itself
/// (`callgate_schema::worker::LIMITS`).
pub const SCHEMA_MEMORY_MIB: u64 = 512;

/// Most schema workers a pool keeps.
pub const MAX_SCHEMA_WORKERS: usize = 4;

/// Bytes asked of the reader at a time.
const READ_CHUNK: usize = 16 * 1024;

/// A request a schema worker could not answer: the request fails closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaFailure {
    /// It passed its CPU time, `1 s` for a check or `5 s` for a compile.
    CpuTime(Duration),
    /// It passed its wall time, `10 s` or `50 s`.
    WallTime(Duration),
    /// It ran out of its 512 MiB.
    Memory,
    /// It ended otherwise (a crash, a stack overflow, a kill from outside),
    /// or broke the protocol; the reason is callgate's own words.
    Failed(String),
}

impl fmt::Display for SchemaFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CpuTime(limit) => write!(f, "{} s of CPU time", limit.as_secs()),
            Self::WallTime(limit) => write!(f, "{} s", limit.as_secs()),
            Self::Memory => write!(f, "{SCHEMA_MEMORY_MIB} MiB"),
            Self::Failed(reason) => f.write_str(reason),
        }
    }
}

impl SchemaFailure {
    /// Whether it is one of the limits ruled on #347 (as opposed to a
    /// crash or a broken protocol).
    pub fn is_limit(&self) -> bool {
        !matches!(self, Self::Failed(_))
    }
}

/// A check's verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaVerdict {
    /// The value is valid.
    Valid,
    /// It is not: the first problem on the arguments path, `None` on the
    /// result path. Untrusted text.
    Invalid(Option<Problem>),
    /// The schema does not compile, its own fault: the library's reason,
    /// untrusted text.
    Refused(String),
    /// Compiling passed a limit or failed: the schema is refused for it.
    CompileFailed(SchemaFailure),
    /// Checking passed a limit or failed: the value is refused (arguments)
    /// or not vouched for (a result).
    CheckFailed(SchemaFailure),
}

/// The host's end of a schema worker's pipes: requests out, answers in,
/// each answer read strictly and bounded ([`decode_schema_answer`]).
/// [`recv`](Self::recv) is cancel-safe, as [`crate::WorkerChannel`]'s is.
#[derive(Debug)]
pub(crate) struct SchemaChannel<R, W> {
    reader: R,
    writer: W,
    buffer: Vec<u8>,
    chunk: Box<[u8]>,
}

impl<R, W> SchemaChannel<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Reads the child's first message, which must be a `ready` of this
    /// protocol version.
    pub(crate) async fn handshake(reader: R, writer: W) -> Result<Self, ExecError> {
        let mut channel = Self {
            reader,
            writer,
            buffer: Vec::new(),
            chunk: vec![0; READ_CHUNK].into_boxed_slice(),
        };
        let first = channel.recv().await?;
        check_schema_ready(&first)?;
        Ok(channel)
    }

    /// Sends one request and flushes it.
    pub(crate) async fn send(&mut self, request: &SchemaRequest) -> Result<(), ExecError> {
        let frame = request.encode()?;
        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Receives the next answer.
    pub(crate) async fn recv(&mut self) -> Result<SchemaAnswer, ExecError> {
        loop {
            if let Some((answer, used)) = decode_schema_answer(&self.buffer)? {
                self.buffer.drain(..used);
                return Ok(answer);
            }
            let read = self.reader.read(&mut self.chunk).await?;
            self.buffer.extend_from_slice(&self.chunk[..read]);
            if read == 0 {
                return Err(if self.buffer.is_empty() {
                    ExecError::Closed
                } else {
                    ExecError::Truncated {
                        received: self.buffer.len(),
                    }
                });
            }
        }
    }
}

/// A started, ready schema worker.
pub(crate) struct SchemaWorker {
    pub(crate) process: Process,
    pub(crate) channel: SchemaChannel<ChildStdout, ChildStdin>,
}

impl fmt::Debug for SchemaWorker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaWorker")
            .field("process", &self.process)
            .finish_non_exhaustive()
    }
}

/// How one request to a child went.
enum Exchange {
    /// It answered this request.
    Answered(SchemaAnswer),
    /// It did not: killed, and why.
    Failed(SchemaFailure),
}

impl SchemaWorker {
    /// Sends `request` and waits for its answer within `cpu` of the child's
    /// CPU time and `wall` of wall time. Any failure kills the child; the
    /// caller drops it.
    async fn exchange(
        &mut self,
        request: &SchemaRequest,
        cpu: Duration,
        wall: Duration,
    ) -> Exchange {
        if self.process.limit_cpu(cpu).is_err() {
            self.process.kill().await;
            return Exchange::Failed(SchemaFailure::Failed(
                "the schema worker's CPU limit could not be set".into(),
            ));
        }
        if self.channel.send(request).await.is_err() {
            return self.ended(cpu).await;
        }
        match tokio::time::timeout(wall, self.channel.recv()).await {
            Err(_) => {
                self.process.kill().await;
                Exchange::Failed(SchemaFailure::WallTime(wall))
            }
            Ok(Err(ExecError::Closed | ExecError::Truncated { .. } | ExecError::Io(_))) => {
                self.ended(cpu).await
            }
            Ok(Err(error)) => {
                self.process.kill().await;
                Exchange::Failed(SchemaFailure::Failed(format!(
                    "the schema worker broke the protocol: {error}"
                )))
            }
            Ok(Ok(answer)) if answer.id() != Some(request.id()) => {
                self.process.kill().await;
                Exchange::Failed(SchemaFailure::Failed(format!(
                    "the schema worker answered `{}` for another request",
                    answer.kind()
                )))
            }
            Ok(Ok(answer)) => Exchange::Answered(answer),
        }
    }

    /// Why a child whose pipe closed ended: its CPU limit (`SIGXCPU`), its
    /// memory (the allocator's abort), or something else.
    async fn ended(&mut self, cpu: Duration) -> Exchange {
        let status = self.process.exit_status().await;
        if status.is_none() {
            self.process.kill().await;
        }
        let tail = self.process.stderr().await;
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            if status.and_then(|status| status.signal()) == Some(libc::SIGXCPU) {
                return Exchange::Failed(SchemaFailure::CpuTime(cpu));
            }
        }
        if tail.contains("memory allocation of") {
            return Exchange::Failed(SchemaFailure::Memory);
        }
        let how = status.map_or_else(|| "ended".to_owned(), |status| format!("ended ({status})"));
        Exchange::Failed(SchemaFailure::Failed(format!("the schema worker {how}")))
    }
}

/// A few schema workers, each holding the schemas it compiled.
pub struct SchemaPool {
    sandbox: Sandbox,
    idle: Mutex<Vec<SchemaWorker>>,
    /// One permit per worker: a request waits for a free one.
    permits: Semaphore,
    next_id: std::sync::atomic::AtomicU64,
}

impl fmt::Debug for SchemaPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaPool")
            .field("sandbox", &self.sandbox)
            .field("workers", &self.permits.available_permits())
            .finish_non_exhaustive()
    }
}

impl SchemaPool {
    /// A pool of up to `workers` (at least 1, at most
    /// [`MAX_SCHEMA_WORKERS`]) children of `sandbox`'s binary, which must be
    /// `callgate-schema-worker`.
    pub fn new(sandbox: Sandbox, workers: usize) -> Self {
        Self {
            sandbox,
            idle: Mutex::new(Vec::new()),
            permits: Semaphore::new(workers.clamp(1, MAX_SCHEMA_WORKERS)),
            next_id: std::sync::atomic::AtomicU64::new(1),
        }
    }

    /// Starts one worker and keeps it: `serve` does not start when this
    /// fails (criterion 11), and the error says why.
    ///
    /// # Errors
    ///
    /// The worker could not start, or did not confine itself and say
    /// `ready`.
    pub async fn start(&self) -> Result<(), ExecError> {
        let worker = self.sandbox.spawn_schema().await?;
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(worker);
        Ok(())
    }

    /// Checks `value` (JSON text) against `schema` (JSON text, keyed by
    /// `hash`, its SHA-256 in lowercase hex), compiling it in the child
    /// first if the child does not keep it, with `format` asserting when
    /// `formats`.
    pub async fn check(
        &self,
        hash: &str,
        schema: &str,
        formats: bool,
        value: &str,
        path: CheckPath,
    ) -> SchemaVerdict {
        let Ok(_permit) = self.permits.acquire().await else {
            return SchemaVerdict::CheckFailed(SchemaFailure::Failed(
                "the schema workers are stopped".into(),
            ));
        };
        let mut worker = match self.checkout().await {
            Ok(worker) => worker,
            Err(error) => {
                return SchemaVerdict::CheckFailed(SchemaFailure::Failed(format!(
                    "no schema worker could start: {error}"
                )));
            }
        };
        let check = SchemaRequest::Check {
            id: self.id(),
            hash: hash.to_owned(),
            value: value.to_owned(),
            path,
        };
        let verdict = match worker.exchange(&check, CHECK_CPU, CHECK_WALL).await {
            Exchange::Failed(failure) => return SchemaVerdict::CheckFailed(failure),
            Exchange::Answered(SchemaAnswer::Unknown { hash: asked, .. }) if asked == hash => {
                let compile = SchemaRequest::Compile {
                    id: self.id(),
                    hash: hash.to_owned(),
                    schema: schema.to_owned(),
                    formats,
                };
                match worker.exchange(&compile, COMPILE_CPU, COMPILE_WALL).await {
                    Exchange::Failed(failure) => return SchemaVerdict::CompileFailed(failure),
                    Exchange::Answered(SchemaAnswer::Refused { reason, .. }) => {
                        SchemaVerdict::Refused(reason)
                    }
                    Exchange::Answered(SchemaAnswer::Compiled { .. }) => {
                        let again = SchemaRequest::Check {
                            id: self.id(),
                            hash: hash.to_owned(),
                            value: value.to_owned(),
                            path,
                        };
                        match worker.exchange(&again, CHECK_CPU, CHECK_WALL).await {
                            Exchange::Failed(failure) => {
                                return SchemaVerdict::CheckFailed(failure);
                            }
                            Exchange::Answered(answer) => match checked(answer) {
                                Some(verdict) => verdict,
                                None => {
                                    worker.process.kill().await;
                                    return SchemaVerdict::CheckFailed(SchemaFailure::Failed(
                                        "the schema worker answered a check with something \
                                         else"
                                            .into(),
                                    ));
                                }
                            },
                        }
                    }
                    Exchange::Answered(_) => {
                        worker.process.kill().await;
                        return SchemaVerdict::CompileFailed(SchemaFailure::Failed(
                            "the schema worker answered a compile with something else".into(),
                        ));
                    }
                }
            }
            Exchange::Answered(answer) => match checked(answer) {
                Some(verdict) => verdict,
                None => {
                    worker.process.kill().await;
                    return SchemaVerdict::CheckFailed(SchemaFailure::Failed(
                        "the schema worker answered a check with something else".into(),
                    ));
                }
            },
        };
        self.checkin(worker);
        verdict
    }

    /// An idle worker, or a new one.
    async fn checkout(&self) -> Result<SchemaWorker, ExecError> {
        let idle = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop();
        match idle {
            Some(worker) => Ok(worker),
            None => self.sandbox.spawn_schema().await,
        }
    }

    fn checkin(&self, worker: SchemaWorker) {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(worker);
    }

    fn id(&self) -> u64 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }
}

/// A check's answer as a verdict; `None` for an answer a check does not
/// get.
fn checked(answer: SchemaAnswer) -> Option<SchemaVerdict> {
    match answer {
        SchemaAnswer::Valid { .. } => Some(SchemaVerdict::Valid),
        SchemaAnswer::Invalid { problem, .. } => Some(SchemaVerdict::Invalid(problem)),
        _ => None,
    }
}
