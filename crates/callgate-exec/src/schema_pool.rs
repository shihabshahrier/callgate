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
//! - 512 MiB of heap, which the child counts itself and ends past with
//!   its own exit status (`SCHEMA_EXIT_MEMORY`), on every platform.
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
//! once more, its limit starting again. A compile that passes a limit is
//! sent once more to a fresh child (F3 of the review of #372): the first
//! child's state (the schemas it keeps, a starved box) may be the cause,
//! and the host remembers a schema refused only for its own fault.
//!
//! **A spent child is retired** (A2; item 1 of the architect's re-check on
//! #372): a compile's answer says when the child is past its cache's bound
//! with nothing kept. The host sends it nothing more and never checks it
//! in; after `compiled` it compiles the schema again in a fresh child and
//! checks there, so the call is answered as if the child had not been
//! spent. A child never ends on its own between two requests of one call.

use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use callgate_proto::schema::{
    CheckFuture, CheckPath, Failure, SCHEMA_EXIT_MEMORY, SCHEMA_WORKER_CPU_SECONDS, SchemaAnswer,
    SchemaCheck, SchemaOutcome, SchemaRequest, check_schema_ready, decode_schema_answer,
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

/// The heap a schema worker may hold, which it counts itself
/// (`callgate_schema::worker::MEMORY_BYTES`).
pub const SCHEMA_MEMORY_MIB: u64 = 512;

/// Most schema workers a pool keeps.
pub const MAX_SCHEMA_WORKERS: usize = 4;

/// The longest one call holds one worker, in wall time: a check, a compile
/// and the check again (a compile sent once more goes to a fresh worker).
const LONGEST_CALL: Duration =
    Duration::from_secs(CHECK_WALL.as_secs() * 2 + COMPILE_WALL.as_secs());

/// The age past which a worker is retired by default: its lifetime CPU
/// limit (F5 of the review of #372; item 3 of the architect's re-check).
/// A worker is one thread that uses CPU only while it handles a request, so
/// its age since the host started it bounds the CPU time it has used, on
/// every platform: retired once its age and [`LONGEST_CALL`] would pass
/// this, it never meets its hard `RLIMIT_CPU` inside a request.
pub const SCHEMA_WORKER_LIFETIME: Duration = Duration::from_secs(SCHEMA_WORKER_CPU_SECONDS);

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

    /// As a [`SchemaOutcome`] carries it. On Linux, where the CPU time is
    /// the bound, a request that passed only its wall time was starved, not
    /// stopped by its schema: it is no limit, so the host never remembers
    /// the schema for it, and the next call tries again (A1 of the
    /// architect's note on #372). Elsewhere wall time is the bound.
    fn failure(&self) -> Failure {
        match self {
            Self::WallTime(limit) if cfg!(target_os = "linux") => Failure {
                limit: false,
                what: format!(
                    "the schema worker passed {} s of wall time inside its CPU time: the box \
                     was busy, and the next call tries again",
                    limit.as_secs()
                ),
            },
            _ => Failure {
                limit: self.is_limit(),
                what: self.to_string(),
            },
        }
    }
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
    /// protocol version, and gives the channel and the child's crate
    /// version.
    pub(crate) async fn handshake(reader: R, writer: W) -> Result<(Self, String), ExecError> {
        let mut channel = Self {
            reader,
            writer,
            buffer: Vec::new(),
            chunk: vec![0; READ_CHUNK].into_boxed_slice(),
        };
        let first = channel.recv().await?;
        let version = check_schema_ready(&first)?.to_owned();
        Ok((channel, version))
    }

    /// Sends one request and flushes it.
    /// Sends an encoded request and flushes it.
    pub(crate) async fn send_frame(&mut self, frame: &[u8]) -> Result<(), ExecError> {
        self.writer.write_all(frame).await?;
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

/// The crate version a schema worker must give in its `ready`: callgate's
/// own (the workspace's crates share one version). A worker of another
/// release can speak the same protocol and give another verdict or
/// another first-error text, so it is refused (the architect's packaging
/// ruling on #347).
pub const SCHEMA_WORKER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Why a worker that says it is `found` is refused, or `None` when it is
/// [`SCHEMA_WORKER_VERSION`]: the reason names both versions and the fix
/// for a crates.io install.
pub(crate) fn version_refused(found: &str) -> Option<String> {
    (found != SCHEMA_WORKER_VERSION).then(|| {
        format!(
            "it is callgate-schema-worker {found}, and this callgate is \
             {SCHEMA_WORKER_VERSION}: install the schema worker of the same version (from \
             crates.io, `cargo install callgate-schema --version {SCHEMA_WORKER_VERSION}`)"
        )
    })
}

/// A started, ready schema worker.
pub(crate) struct SchemaWorker {
    /// When the host started it: its age bounds its CPU time (F5).
    pub(crate) started: std::time::Instant,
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

/// How a compile went.
enum Compiled {
    /// The worker keeps the schema; `spent` when it said it is spent.
    Yes { spent: bool },
    /// The schema does not compile, for its own fault: the library's
    /// reason; `spent` when the worker said it is spent.
    Refused { reason: String, spent: bool },
    /// The worker did not answer; it has been killed.
    Failed(SchemaFailure),
}

/// How one request to a child went.
enum Exchange {
    /// It answered this request.
    Answered(SchemaAnswer),
    /// It did not: killed, and why.
    Failed(SchemaFailure),
    /// The request is past what a frame holds, so it was not sent and the
    /// child is untouched (F4 of the review of #372): callgate's words.
    Unsent(String),
    /// Writing the request failed: the child had ended before it read it,
    /// while it was idle (F5). Killed; a fresh child may take the request.
    Gone(SchemaFailure),
}

impl SchemaWorker {
    /// Sends `request` and waits for its answer within `cpu` of the child's
    /// CPU time and `wall` of wall time, one deadline for the send and the
    /// answer together. Any failure kills the child; the caller drops it.
    async fn exchange(
        &mut self,
        request: &SchemaRequest,
        cpu: Duration,
        wall: Duration,
    ) -> Exchange {
        // Encoded first (F4 of the review of #372): a request past the
        // frame's bound never reaches the child, which stays as it is.
        let frame = match request.encode() {
            Ok(frame) => frame,
            Err(callgate_proto::ProtocolError::TooLarge { length, max }) => {
                return Exchange::Unsent(format!(
                    "the request would be {length} bytes, over the {} MiB a schema worker takes",
                    max / (1024 * 1024)
                ));
            }
            Err(error) => return Exchange::Unsent(format!("the request cannot be sent: {error}")),
        };
        if self.process.limit_cpu(cpu).is_err() {
            self.process.kill().await;
            return Exchange::Failed(SchemaFailure::Failed(
                "the schema worker's CPU limit could not be set".into(),
            ));
        }
        // One wall time for the whole request (F6; item 2 of the architect's
        // re-check on #372, N4): the send and the answer share one
        // deadline, so a child that does not read, or reads slowly and then
        // answers slowly, is killed at `wall`, never at up to twice it.
        let deadline = tokio::time::Instant::now() + wall;
        match tokio::time::timeout_at(deadline, self.channel.send_frame(&frame)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return match self.ended(cpu).await {
                    Exchange::Failed(failure) => Exchange::Gone(failure),
                    other => other,
                };
            }
            Err(_) => {
                self.process.kill().await;
                return Exchange::Failed(SchemaFailure::WallTime(wall));
            }
        }
        match tokio::time::timeout_at(deadline, self.channel.recv()).await {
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
    /// memory ([`SCHEMA_EXIT_MEMORY`]), or something else. Only the exit
    /// status decides: what the child wrote is a hostile library's to
    /// choose.
    async fn ended(&mut self, cpu: Duration) -> Exchange {
        let status = self.process.exit_status().await;
        if status.is_none() {
            self.process.kill().await;
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            if status.and_then(|status| status.signal()) == Some(libc::SIGXCPU) {
                return Exchange::Failed(SchemaFailure::CpuTime(cpu));
            }
        }
        if status.and_then(|status| status.code()) == Some(i32::from(SCHEMA_EXIT_MEMORY)) {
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
    /// How many `compile` requests were sent.
    compiles: std::sync::atomic::AtomicU64,
    /// Per server, the permits of its checks (F7 of the review of #372).
    servers: Mutex<std::collections::HashMap<String, std::sync::Arc<Semaphore>>>,
    /// How many workers one server's checks may hold at once:
    /// `max(1, workers - 1)`.
    per_server: usize,
    /// The age past which a worker is retired ([`SCHEMA_WORKER_LIFETIME`]).
    lifetime: Duration,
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
            compiles: std::sync::atomic::AtomicU64::new(0),
            servers: Mutex::default(),
            per_server: workers
                .clamp(1, MAX_SCHEMA_WORKERS)
                .saturating_sub(1)
                .max(1),
            lifetime: SCHEMA_WORKER_LIFETIME,
        }
    }

    /// Retires each worker at checkout once its age, and the longest a
    /// call holds a worker (70 s), would pass `lifetime`, in place of
    /// [`SCHEMA_WORKER_LIFETIME`]: for tests, which cannot wait an hour.
    #[must_use]
    pub fn lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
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
    ) -> SchemaOutcome {
        self.check_for("", hash, schema, formats, value, path).await
    }

    /// [`check`](Self::check), for a call to a tool of `server`: at most
    /// `max(1, workers - 1)` of the pool's workers serve one server's
    /// checks at a time, so one server's checks at their limits cannot hold
    /// every worker (F7 of the review of #372).
    pub async fn check_for(
        &self,
        server: &str,
        hash: &str,
        schema: &str,
        formats: bool,
        value: &str,
        path: CheckPath,
    ) -> SchemaOutcome {
        let Ok(_server_permit) = self.server_permits(server).acquire_owned().await else {
            return SchemaOutcome::CheckFailed(failed("the schema workers are stopped"));
        };
        let Ok(_permit) = self.permits.acquire().await else {
            return SchemaOutcome::CheckFailed(failed("the schema workers are stopped"));
        };
        let mut worker = match self.checkout().await {
            Ok(worker) => worker,
            Err(error) => {
                return SchemaOutcome::CheckFailed(failed(&format!(
                    "no schema worker could start: {error}"
                )));
            }
        };
        let check = |id| SchemaRequest::Check {
            id,
            hash: hash.to_owned(),
            formats,
            value: value.to_owned(),
            path,
        };
        // Whether `worker` is spent, and is retired once the call is answered.
        let mut retire = false;
        let mut first = worker
            .exchange(&check(self.id()), CHECK_CPU, CHECK_WALL)
            .await;
        // A child that ended while idle never read the request (F5): once
        // more, in a fresh one.
        if matches!(first, Exchange::Gone(_)) {
            worker = match self.sandbox.spawn_schema().await {
                Ok(fresh) => fresh,
                Err(error) => {
                    return SchemaOutcome::CheckFailed(failed(&format!(
                        "no schema worker could start: {error}"
                    )));
                }
            };
            first = worker
                .exchange(&check(self.id()), CHECK_CPU, CHECK_WALL)
                .await;
        }
        let answer = match first {
            Exchange::Unsent(reason) => {
                self.checkin(worker);
                return SchemaOutcome::CheckFailed(failed(&reason));
            }
            Exchange::Failed(failure) | Exchange::Gone(failure) => {
                return SchemaOutcome::CheckFailed(failure.failure());
            }
            Exchange::Answered(SchemaAnswer::Unknown { hash: asked, .. }) if asked == hash => {
                (worker, retire) = match self.compiled_in(worker, hash, schema, formats).await {
                    Ok(compiled) => compiled,
                    Err(outcome) => return outcome,
                };
                match worker
                    .exchange(&check(self.id()), CHECK_CPU, CHECK_WALL)
                    .await
                {
                    Exchange::Unsent(reason) => {
                        self.release(worker, retire).await;
                        return SchemaOutcome::CheckFailed(failed(&reason));
                    }
                    Exchange::Failed(failure) | Exchange::Gone(failure) => {
                        return SchemaOutcome::CheckFailed(failure.failure());
                    }
                    Exchange::Answered(answer) => answer,
                }
            }
            Exchange::Answered(answer) => answer,
        };
        let outcome = match answer {
            SchemaAnswer::Valid { .. } => SchemaOutcome::Valid,
            SchemaAnswer::Invalid { problem, .. } => SchemaOutcome::Invalid(problem),
            _ => {
                worker.process.kill().await;
                return SchemaOutcome::CheckFailed(failed(
                    "the schema worker answered a check with something else",
                ));
            }
        };
        self.release(worker, retire).await;
        outcome
    }

    /// Compiles `schema` for a check in `worker`, and once more in a fresh
    /// worker when that compile passed a limit (F3 of the review of #372)
    /// or left `worker` spent (item 1 of the architect's re-check): a spent
    /// worker is sent nothing more. Gives the worker that keeps the schema
    /// and whether it is spent (a fresh worker spent by this one compile
    /// takes the check, and is retired after it); or the call's outcome,
    /// every worker checked in, retired or killed as it must be.
    async fn compiled_in(
        &self,
        mut worker: SchemaWorker,
        hash: &str,
        schema: &str,
        formats: bool,
    ) -> Result<(SchemaWorker, bool), SchemaOutcome> {
        let mut fresh = false;
        loop {
            match self.compile(&mut worker, hash, schema, formats).await {
                Compiled::Yes { spent } if fresh || !spent => return Ok((worker, spent)),
                // Spent: retired, and the schema compiled in a fresh one.
                Compiled::Yes { .. } => worker.process.kill().await,
                Compiled::Refused { reason, spent } => {
                    self.release(worker, spent).await;
                    return Err(SchemaOutcome::Refused(reason));
                }
                // It may be this worker's state, not the schema (F3): the
                // schemas it keeps, or a starved box. Once more in a fresh
                // worker; a second limit is the schema's, and the host keeps
                // it refused (but for wall time on Linux, A1).
                Compiled::Failed(failure) if failure.is_limit() && !fresh => {}
                Compiled::Failed(failure) => {
                    return Err(SchemaOutcome::CompileFailed(failure.failure()));
                }
            }
            worker = match self.sandbox.spawn_schema().await {
                Ok(started) => started,
                Err(error) => {
                    return Err(SchemaOutcome::CompileFailed(failed(&format!(
                        "no schema worker could start: {error}"
                    ))));
                }
            };
            fresh = true;
        }
    }

    /// Checks `worker` in for the next request, or, when it is spent,
    /// retires it: it is killed and never used again (item 1 of the
    /// architect's re-check on #372).
    async fn release(&self, mut worker: SchemaWorker, spent: bool) {
        if spent {
            worker.process.kill().await;
        } else {
            self.checkin(worker);
        }
    }

    /// The permits of `server`'s checks: `max(1, workers - 1)` (F7).
    fn server_permits(&self, server: &str) -> std::sync::Arc<Semaphore> {
        self.servers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(server.to_owned())
            .or_insert_with(|| std::sync::Arc::new(Semaphore::new(self.per_server)))
            .clone()
    }

    /// Sends `compile` for `schema` to `worker`. On a failure the worker
    /// has been killed.
    async fn compile(
        &self,
        worker: &mut SchemaWorker,
        hash: &str,
        schema: &str,
        formats: bool,
    ) -> Compiled {
        self.compiles
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let compile = SchemaRequest::Compile {
            id: self.id(),
            hash: hash.to_owned(),
            schema: schema.to_owned(),
            formats,
        };
        match worker.exchange(&compile, COMPILE_CPU, COMPILE_WALL).await {
            Exchange::Failed(failure) | Exchange::Gone(failure) => Compiled::Failed(failure),
            // The schema is past what a request carries: its own fault, as
            // the same text never fits (F4).
            Exchange::Unsent(reason) => Compiled::Refused {
                reason,
                spent: false,
            },
            Exchange::Answered(SchemaAnswer::Refused { reason, spent, .. }) => {
                Compiled::Refused { reason, spent }
            }
            Exchange::Answered(SchemaAnswer::Compiled { spent, .. }) => Compiled::Yes { spent },
            Exchange::Answered(_) => {
                worker.process.kill().await;
                Compiled::Failed(SchemaFailure::Failed(
                    "the schema worker answered a compile with something else".into(),
                ))
            }
        }
    }

    /// How many `compile` requests the pool has sent: each worker compiles
    /// a schema once, the first time a check of it reaches that worker, and
    /// a compile that passed a limit is sent once more, to a fresh worker.
    pub fn compiles(&self) -> u64 {
        self.compiles.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// An idle worker, or a new one. `idle` is last in, first out: the
    /// worker just used takes the next request, so a tool's checks in a row
    /// go to the worker that already holds its compiled schema, and a
    /// schema is compiled again only on a worker that has not seen it (the
    /// architect's ruling on #347, criterion 10).
    async fn checkout(&self) -> Result<SchemaWorker, ExecError> {
        loop {
            let idle = self
                .idle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .pop();
            let Some(mut worker) = idle else {
                return self.sandbox.spawn_schema().await;
            };
            // One that ended while idle (a kill from outside) is replaced
            // (F5). One so old that a call could take it past its lifetime
            // CPU limit is retired first, on every platform (item 3 of the
            // architect's re-check on #372).
            if !worker.process.is_alive() {
                continue;
            }
            if worker.started.elapsed() + LONGEST_CALL >= self.lifetime {
                worker.process.kill().await;
                continue;
            }
            return Ok(worker);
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

/// A failure that is not a limit, in callgate's own words.
fn failed(what: &str) -> Failure {
    Failure {
        limit: false,
        what: what.to_owned(),
    }
}

impl SchemaCheck for SchemaPool {
    fn check<'a>(
        &'a self,
        hash: &'a str,
        schema: &'a str,
        formats: bool,
        value: &'a str,
        path: CheckPath,
    ) -> CheckFuture<'a> {
        Box::pin(SchemaPool::check(self, hash, schema, formats, value, path))
    }

    fn check_for<'a>(
        &'a self,
        server: &'a str,
        hash: &'a str,
        schema: &'a str,
        formats: bool,
        value: &'a str,
        path: CheckPath,
    ) -> CheckFuture<'a> {
        Box::pin(SchemaPool::check_for(
            self, server, hash, schema, formats, value, path,
        ))
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    /// The architect's packaging ruling on #347: a worker of another
    /// version is refused, naming both versions and the fix.
    #[test]
    fn gat_002_a_schema_worker_of_another_version_is_refused() {
        assert_eq!(version_refused(SCHEMA_WORKER_VERSION), None);
        let refused = version_refused("9.9.9").expect("refused");
        assert!(refused.contains("9.9.9"), "{refused}");
        assert!(refused.contains(SCHEMA_WORKER_VERSION), "{refused}");
        assert!(
            refused.contains(&format!(
                "cargo install callgate-schema --version {SCHEMA_WORKER_VERSION}"
            )),
            "{refused}"
        );
    }

    /// A1 of the architect's note on #372: on Linux a request that passed
    /// only its wall time was starved, so its failure is no limit and the
    /// host never remembers the schema for it; CPU time and memory are.
    #[test]
    fn gat_002_a_wall_time_failure_on_linux_is_no_limit() {
        let wall = SchemaFailure::WallTime(COMPILE_WALL).failure();
        assert_eq!(wall.limit, !cfg!(target_os = "linux"), "{wall:?}");
        assert!(SchemaFailure::CpuTime(COMPILE_CPU).failure().limit);
        assert!(SchemaFailure::Memory.failure().limit);
    }
}
