//! The MCP front end (EXP-001), as `callgate serve` runs it: stdio, or
//! Streamable HTTP on a loopback address, for 2026-07-28 and 2025-11-25
//! clients.
//!
//! [`Service::start`] opens what a loaded config describes. In passthrough
//! mode (EXP-003) that is the journal, the downstream servers and the gate:
//! every call is journaled, decided and only then dispatched.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::start::{Step, Steps};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use callgate_gate::approvals::{KeyRing, KeyRingError};
use callgate_gate::{Gate, InForce};
use callgate_journal::{
    Conversations, Journal, JournalConfig, PendingTools, ResultKey, SqliteStore,
};
use callgate_mcp::Dispatcher;
use callgate_secrets::{ExposeSecret, SecretName, SecretStore, SecretString};

pub use callgate_mcp::{FrontEnd, FrontEndError, HTTP_PATH, HttpFrontEnd};

use crate::approvals::{Approver, Callback};
use crate::calls::{Calls, RunIds};
use crate::code::CodeMode;
use crate::config::{ExposeMode, Loaded};
use crate::lifetime::{Ended, FirstEnd, Lifetime};
use crate::observed::Observations;
use crate::outputs::Outputs;
use crate::passthrough::{Hybrid, Passthrough};
use crate::pins::Pins;
use crate::redaction::{LoadedSecrets, Recording};
use crate::script::Scripts;
use crate::suspend::Suspensions;
use crate::telemetry::Telemetry;
use crate::typecheck::TypeChecks;

/// The secret that holds the journal MAC key: 32 random bytes, base64
/// (data.md, "Redaction").
pub const JOURNAL_MAC_SECRET: &str = "callgate.journal-mac";

/// The members of `serve`'s set that its start makes (#385; the
/// architect's order on #385, 8109693850): each task kept for the whole
/// life of `serve` that nothing recovers where it runs. The HTTP listener
/// is added by `serve`'s loop, the journal's writer and checkpoint
/// supervisor by the journal (#385, rows 6 and 7a).
fn members(lifetime: &Lifetime, parts: &Parts) {
    if let Some(listener) = &parts.listener {
        lifetime.add("the approval callback's listener", listener.ended().wait());
    }
    if let Some(sweeper) = &parts.sweeper {
        lifetime.add("the sweep of the stored runs", sweeper.ended().wait());
    }
    if let Some(exporter) = parts.telemetry.ended() {
        lifetime.add("the telemetry exporter", exporter.wait());
    }
    lifetime.add(
        "the observed types' writer",
        parts.observations.writer_ended().wait(),
    );
    lifetime.add(
        "the servers' health checks",
        parts.dispatcher.health_checks_ended(),
    );
}

/// How long `stop` waits for observed types' queued samples to be stored
/// (TYP-004).
const STOP_SETTLE: std::time::Duration = std::time::Duration::from_secs(5);

/// How long `stop` waits, in all, for this process's run tasks to end (#383,
/// criterion 7), from the moment the live waits are told to end. Measured
/// on #388 with N runs waiting live, all concluding at once at the stop,
/// on the dev box at a load of 17 to 19: the worst wait seen was 928 ms (64
/// runs, `durability = "fsync"`); 301 ms with `process`, and 492 ms for 16
/// runs with `fsync`.
const STOP_RUNS: std::time::Duration = std::time::Duration::from_secs(5);

/// [`JOURNAL_MAC_SECRET`] as the `env` backend's variable.
pub const JOURNAL_MAC_VARIABLE: &str = "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC";

/// The secret that holds the approval binding key ring: 1 to 8 lines of a
/// base64 key and an optional expiry (data.md, "Keys and cryptography";
/// APP-003).
pub const APPROVAL_KEY_SECRET: &str = "callgate.approval-key";
/// [`APPROVAL_KEY_SECRET`] as the `env` backend's variable.
pub const APPROVAL_KEY_VARIABLE: &str = "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY";

/// The secret that holds the resume key ring, which signs the
/// `requestState` that resumes a suspended run: a ring as the approval key
/// is (data.md, "Keys and cryptography"; OQ3 on #218, Q3 on #280).
pub const RESUME_KEY_SECRET: &str = "callgate.resume-key";
/// [`RESUME_KEY_SECRET`] as the `env` backend's variable.
pub const RESUME_KEY_VARIABLE: &str = "CALLGATE_SECRET_CALLGATE_RESUME_KEY";

/// The secret that holds the result key, which seals recorded results:
/// 32 random bytes, base64 (data.md, "Recorded results"; JRN-004).
pub use callgate_journal::RESULT_KEY_SECRET;
/// [`RESULT_KEY_SECRET`] as the `env` backend's variable.
pub const RESULT_KEY_VARIABLE: &str = "CALLGATE_SECRET_CALLGATE_RESULT_KEY";

/// A key `serve` needs and generates itself where the secrets backend can
/// store it, or names, with how to create it, where it cannot: the journal
/// MAC key, the approval key, the resume key and the result key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostKey {
    /// The secret's name.
    pub secret: &'static str,
    /// The `env` backend's variable for it.
    pub variable: &'static str,
    /// What it is, as messages name it: `journal MAC key`.
    pub noun: &'static str,
}

/// The journal MAC key.
pub const JOURNAL_MAC: HostKey = HostKey {
    secret: JOURNAL_MAC_SECRET,
    variable: JOURNAL_MAC_VARIABLE,
    noun: "journal MAC key",
};

/// The approval binding key.
pub const APPROVAL_KEY: HostKey = HostKey {
    secret: APPROVAL_KEY_SECRET,
    variable: APPROVAL_KEY_VARIABLE,
    noun: "approval key",
};

/// The resume key.
pub const RESUME_KEY: HostKey = HostKey {
    secret: RESUME_KEY_SECRET,
    variable: RESUME_KEY_VARIABLE,
    noun: "resume key",
};

/// The result key.
pub const RESULT_KEY: HostKey = HostKey {
    secret: RESULT_KEY_SECRET,
    variable: RESULT_KEY_VARIABLE,
    noun: "result key",
};

/// The keys `serve` needs for `loaded`: the
/// journal MAC key when redaction can apply, the approval and resume keys
/// when approvals are in use or suspended runs are kept, the result key
/// when results are recorded or suspended runs are kept. `doctor` checks
/// them, and `init` lists them for a backend that cannot create them
/// (Q5 on #280).
pub fn host_keys(loaded: &Loaded) -> Vec<HostKey> {
    let mut keys = Vec::new();
    if loaded.needs_journal_mac() {
        keys.push(JOURNAL_MAC);
    }
    if loaded.needs_approval_key() {
        keys.push(APPROVAL_KEY);
    }
    if loaded.needs_resume_key() {
        keys.push(RESUME_KEY);
    }
    if loaded.needs_result_key() {
        keys.push(RESULT_KEY);
    }
    keys
}

impl HostKey {
    /// Whether its value is a key ring, 1 to 8 lines of a base64 key and an
    /// optional expiry (the approval and resume keys), not one key.
    pub fn is_ring(&self) -> bool {
        *self == APPROVAL_KEY || *self == RESUME_KEY
    }

    /// How to create it in `backend`: what `serve` says when it is missing
    /// from a backend that cannot store it, and what `doctor` and `init`
    /// say too (#179). A new key is 32 random bytes as base64, which is a
    /// valid value of each.
    pub fn how_to(&self, backend: &str) -> String {
        match backend {
            "env" => format!(
                "export {}=\"$(head -c 32 /dev/urandom | base64)\"",
                self.variable
            ),
            "file" => format!(
                "add `\"{}\" = \"<base64>\"` to secrets.toml (mode 600), with 32 random bytes \
                 as base64",
                self.secret
            ),
            _ => format!(
                "head -c 32 /dev/urandom | base64 | callgate secrets set {}",
                self.secret
            ),
        }
    }

    /// Why `text` is not a value `serve` can use, if it is not one: the
    /// message `serve` would stop with, naming the secret, never the value.
    pub fn problem(&self, text: &str) -> Option<String> {
        if self.is_ring() {
            ring_problem(*self, text)
        } else {
            decode_key(*self, text).err().map(|error| error.0)
        }
    }
}

/// What `callgate serve` runs for a loaded config: the front end, and what
/// has to stop with it.
#[derive(Debug)]
pub struct Service {
    front: FrontEnd,
    parts: Option<Parts>,
    /// The tasks `serve` keeps for its whole life that are not recovered
    /// where they run: one that ends before the stop ends `serve` (#385).
    lifetime: Lifetime,
    /// Where the set's first end is read, until `serve`'s loop takes it.
    first_end: std::sync::Mutex<Option<FirstEnd>>,
}

/// A task that is stopped when this is dropped, or when [`abort`](Self::abort)
/// is called. Its end is watched ([`Ended`]), never awaited on its handle,
/// so it can be a member of `serve`'s set (#385).
#[derive(Debug)]
pub(crate) struct Aborting {
    abort: tokio::task::AbortHandle,
    ended: Ended,
}

impl Aborting {
    pub(crate) fn new(task: tokio::task::JoinHandle<()>) -> Self {
        let (abort, ended) = Ended::watch(task);
        Aborting { abort, ended }
    }

    /// Stops the task now.
    pub(crate) fn abort(&self) {
        self.abort.abort();
    }

    /// Its end: `true` when it panicked.
    pub(crate) fn ended(&self) -> Ended {
        self.ended.clone()
    }
}

impl Drop for Aborting {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

#[derive(Debug)]
pub(crate) struct Parts {
    pub(crate) dispatcher: Arc<Dispatcher>,
    pub(crate) journal: Arc<Journal>,
    /// The local callback's answer listener, when it runs (APP-005),
    /// stopped when these parts are dropped (R3 of the architect's read of
    /// #562): a start that fails after it listens leaves nothing listening.
    pub(crate) listener: Option<Aborting>,
    /// The calls whose catalog is loaded once the start is done (CON-001,
    /// #485), when `[servers] load = "start"`; taken by
    /// [`begin_load`](Self::begin_load). `open` starts nothing.
    pub(crate) to_load: std::sync::Mutex<Option<Arc<Calls>>>,
    /// The load, once begun: stopped before the servers, and when these
    /// parts are dropped.
    pub(crate) load: std::sync::Mutex<Option<Aborting>>,
    /// The span exporter, stopped after the servers (JRN-006).
    pub(crate) telemetry: Telemetry,
    /// Observed types (TYP-004): every sample queued is stored before the
    /// journal closes.
    pub(crate) observations: Arc<Observations>,
    /// The pending tools (CON-004), on a pool of their own in the journal's
    /// store: closed before the journal, so the journal's last connection
    /// is the store's last, and its close checkpoints the WAL and removes
    /// `-wal` and `-shm` (#131, #378).
    pub(crate) pending: Arc<PendingTools>,
    /// Where scripts that wait for a person are stored (APP-006): in code
    /// mode with an approval channel configured.
    pub(crate) suspensions: Option<Arc<Suspensions>>,
    /// The sweep that ends refused stored runs while `serve` runs (R6 of
    /// the re-check of #291), stopped first.
    pub(crate) sweeper: Option<crate::script::Sweeper>,
    /// The run tasks `stop` waits for, in code mode (#383, criterion 7).
    pub(crate) run_tasks: Option<Arc<crate::script::RunTasks>>,
    /// The slots scripts' plans are read in, in code mode (#567): a read
    /// that waits when the stop begins gives up.
    pub(crate) plan_reads: Option<Arc<crate::plan::PlanReads>>,
    /// Set when `serve` begins its own shutdown (#350).
    pub(crate) stopping: Arc<std::sync::atomic::AtomicBool>,
    /// The thread that polls the policy files (GAT-009), which ends once
    /// `stopping` is set; the stop waits for it.
    pub(crate) reload: Option<std::thread::JoinHandle<()>>,
}

/// Why `callgate serve` could not start, or did not stop cleanly. The
/// message is for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeError(String);

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ServeError {}

impl ServeError {
    /// An error with `message`, for the operator.
    pub(crate) fn new(message: String) -> ServeError {
        ServeError(message)
    }
}

/// The secret values `serve` loads, shared with what writes its logs, so
/// every log line can be redacted (CRD-003, #103), and with the panic hook
/// (#43). Clones share one set, which grows as servers start and their
/// secrets are resolved.
#[derive(Debug, Clone)]
pub struct Redaction(Arc<LoadedSecrets>);

impl Default for Redaction {
    fn default() -> Self {
        Self(LoadedSecrets::shared())
    }
}

impl Redaction {
    /// `text` with every secret value loaded so far, in any of its encodings,
    /// replaced by `[REDACTED:<name>]`.
    pub fn redact(&self, text: &str) -> String {
        self.0.text(text)
    }

    /// `value` redacted as every path that shows JSON redacts it
    /// (`Redactor::redact_json`): a number that holds a secret becomes the
    /// string of that secret's marker, so the value is still JSON.
    pub fn redact_json(&self, value: &serde_json::Value) -> serde_json::Value {
        callgate_journal::SecretValues::redact(self.0.as_ref(), value)
    }
}

impl Parts {
    /// Begins the load of the catalog, when `[servers] load = "start"` and
    /// it has not begun yet (CON-001; [`Service::begin_load`]).
    pub(crate) fn begin_load(&self) {
        let Some(calls) = self
            .to_load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };
        let task = Aborting::new(tokio::spawn(async move { calls.load().await }));
        *self
            .load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(task);
    }

    /// The load of [`begin_load`](Self::begin_load), awaited here: it
    /// returns once the load has ended (the bench's open, 8251936045 on
    /// #786), or at once when there is none to make.
    #[cfg(feature = "bench")]
    pub(crate) async fn load_now(&self) {
        let calls = self
            .to_load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(calls) = calls {
            calls.load().await;
        }
    }
}

impl Service {
    /// Opens what `loaded` describes. Call it inside a tokio runtime.
    ///
    /// `code` mode (the meta-tools, EXP-002) and `passthrough` mode
    /// (EXP-003) open the secrets backend (when a server setting or journal
    /// redaction needs it), the journal MAC key (when redaction can apply),
    /// the journal database, the dispatcher and the gate. `hybrid` is
    /// refused (EXP-004).
    pub async fn start(loaded: Loaded) -> Result<Service, ServeError> {
        Self::start_with(loaded, Redaction::default()).await
    }

    /// [`start`](Self::start), recording every secret value it loads in
    /// `redaction`, so what logs can redact them too (#103).
    pub async fn start_with(loaded: Loaded, redaction: Redaction) -> Result<Service, ServeError> {
        Self::start_taking(loaded, redaction, crate::prompts::TAKES_UNMEASURED).await
    }

    /// [`start_with`](Self::start_with), `unmeasured` being whether this
    /// build takes a prompt variant that is not measured (#703). The config's
    /// check asked already; a caller may have set the field since.
    async fn start_taking(
        loaded: Loaded,
        redaction: Redaction,
        unmeasured: bool,
    ) -> Result<Service, ServeError> {
        let expose = loaded.expose;
        let prompt = loaded.prompt;
        prompt
            .taken(unmeasured)
            .map_err(|(message, hint)| ServeError::new(format!("{message}; {hint}")))?;
        // Every default applied once, as `config::effective` shows it (#197).
        let resolved = crate::config::resolve(&loaded);
        let limits = resolved.script;
        let outputs = Outputs::from_mb(resolved.output_store_mb);
        // `[execute] pool_size`, else one worker per CPU (runtime.md,
        // "Worker pool").
        let size = loaded
            .pool_size
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
        // Both workers' paths and the type checker's, or `serve` does not
        // start (F10 of the review of #372).
        let schema_worker = schema_worker_path().map_err(ServeError)?;
        let worker = worker_path().map_err(ServeError)?;
        let typecheck = typecheck_path().map_err(ServeError)?;
        // Each step that waits on something outside the process is held
        // to its limit (#441; runtime.md, "Serve's start").
        let steps = crate::start::Steps::new();
        let (calls, mut parts) = open(loaded, redaction, schema_worker, &steps).await?;
        let surface: Arc<dyn callgate_mcp::Surface> = match expose {
            ExposeMode::Passthrough => {
                // Stored one-call runs whose request was refused meanwhile
                // end before `serve` answers anything (#390), as a script's
                // run does below.
                if let Some(suspensions) = &parts.suspensions {
                    steps
                        .run(Step::Sweep, "passthrough", async {
                            crate::script::end_refused_runs(&calls, suspensions).await;
                            Ok(())
                        })
                        .await?;
                    // And while it runs, as in the other modes (R6 of the
                    // re-check of #291).
                    parts.sweeper =
                        crate::script::sweep_refused(calls.clone(), suspensions.clone());
                }
                Arc::new(Passthrough::new(calls))
            }
            mode => {
                // Pre-warmed (runtime.md, "Worker pool"): the first script
                // finds the workers ready.
                // EXE-005: one checker per worker at most, the first one
                // started now, as the workers are.
                let checks = Arc::new(TypeChecks::new(typecheck, size));
                let warming = checks.clone();
                tokio::spawn(async move { warming.warm().await });
                let mut scripts = Scripts::new(worker, size, limits, outputs)
                    .redacting(calls.shared_secrets())
                    .type_checking(checks)
                    .sharing_tasks(calls.run_tasks());
                if let Some(suspensions) = &parts.suspensions {
                    scripts = scripts.suspending(suspensions.clone());
                }
                let scripts = Arc::new(scripts);
                parts.plan_reads = Some(scripts.plan_reads());
                scripts.warm();
                // Stored runs whose request was refused meanwhile (denied,
                // or expired) end before `serve` answers anything, so no
                // request finds one half-ended (A3 and A8 of the review of
                // #280).
                steps
                    .run(Step::Sweep, "code", async {
                        scripts.end_refused_runs(&calls).await;
                        Ok(())
                    })
                    .await?;
                // And while it runs, without a resume: when a request is
                // denied, and soon after one expires (R6 of the re-check of
                // #291).
                parts.sweeper = scripts.sweep_refused(calls.clone());
                if mode == ExposeMode::Hybrid {
                    // The meta-tools, and the tools `[expose] direct` names
                    // (EXP-004).
                    // A direct tool's cut result is kept with the scripts'
                    // outputs, for a script to read (DAT-002).
                    let outputs = scripts.outputs().clone();
                    Arc::new(Hybrid::new(
                        CodeMode::new(calls.clone(), scripts, prompt),
                        Passthrough::hybrid(calls, outputs),
                    ))
                } else {
                    Arc::new(CodeMode::new(calls, scripts, prompt))
                }
            }
        };
        steps.done();
        let (lifetime, first_end) = Lifetime::new();
        members(&lifetime, &parts);
        Ok(Service {
            front: FrontEnd::with_surface(surface),
            parts: Some(parts),
            lifetime,
            first_end: std::sync::Mutex::new(Some(first_end)),
        })
    }

    /// The set of tasks this service keeps for its whole life (#385): `serve`
    /// adds its front end's (the HTTP listener), and reads the first end
    /// from [`first_end`](Self::first_end).
    pub fn lifetime(&self) -> &Lifetime {
        &self.lifetime
    }

    /// Where the set's first end is read: once, by `serve`'s loop.
    pub fn first_end(&self) -> Option<FirstEnd> {
        self.first_end
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    /// The front end to serve. Clones share the service.
    pub fn front_end(&self) -> FrontEnd {
        self.front.clone()
    }

    /// Begins loading the catalog, with `[servers] load = "start"` (CON-001,
    /// #485): every server the config allows started and listed at once, in
    /// the background. The caller calls it once the start is done and its
    /// stop paths are in place, a signal's handler among them, so any stop
    /// from then on stops the load before the servers (8250601740).
    pub fn begin_load(&self) {
        if let Some(parts) = &self.parts {
            parts.begin_load();
        }
    }

    /// Says that `serve` is beginning its own shutdown, before it stops
    /// serving: the calls it then cancels are not clients going away, so
    /// an approval request one of them asked records no failure (#350).
    /// From now on no run task starts (#383, criterion 7): a script's call
    /// that would start a run, and a `resume_run` or a `requestState`
    /// retry that would resume one, is answered `executor_unavailable`
    /// ("callgate is stopping"), so the runs [`stop`](Self::stop) waits for
    /// only end. `stop` says so too.
    pub fn begin_stop(&self) {
        if let Some(parts) = &self.parts {
            let before = parts
                .stopping
                .swap(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(tasks) = &parts.run_tasks {
                tasks.close();
            }
            // A script whose plan is not read yet is refused: its run ends
            // before the stop's wait for run tasks ends (#567).
            if let Some(reads) = &parts.plan_reads {
                reads.stop();
            }
            // Once, when the stop begins: the tests of #383's criterion 7
            // wait for this line before a call goes on.
            if !before {
                tracing::info!("serve is stopping: from now on no run starts or resumes");
            }
        }
    }

    /// Stops the downstream servers. Then each stored run that waits live
    /// for a person stops waiting, and `stop` waits for every run task of
    /// this process to end, its records stored and its row released, up
    /// to `STOP_RUNS`; the next `serve` resumes a stored one at once (#383,
    /// criterion 7). Then waits until the journal has stored every record,
    /// and closes it (its WAL checkpointed).
    pub async fn stop(self) -> Result<(), ServeError> {
        self.begin_stop();
        crate::script::hold_if_asked("stop_began").await;
        let Some(mut parts) = self.parts else {
            return Ok(());
        };
        if let Some(sweeper) = parts.sweeper.take() {
            sweeper.stop().await;
        }
        // `begin_stop` set `stopping`: the poll of the policy files ends at
        // its next turn (GAT-009), once a pass under way has finished, and
        // puts no policy in force after it has ended. It is waited for no
        // longer than `STOP_SETTLE`: a thread that has not ended by then is
        // left, and could still put a policy in force until the process
        // exits.
        // It is waited for no longer than the rest (`STOP_SETTLE`): a read
        // that hangs must not hold the stop.
        if let Some(reload) = parts.reload.take() {
            match crate::reload::end(reload, STOP_SETTLE).await {
                crate::reload::Ended::Cleanly => {}
                crate::reload::Ended::Panicked => {
                    tracing::error!("the poll of the policy files ended with a panic");
                }
                crate::reload::Ended::NotInTime => {
                    tracing::error!(
                        seconds = STOP_SETTLE.as_secs(),
                        "the poll of the policy files did not end in time; the stop goes on \
                         without it"
                    );
                }
            }
        }
        if let Some(listener) = &parts.listener {
            listener.abort();
        }
        // The load stops before the servers do: nothing it started is left,
        // since the dispatcher stops every server it has (#469, #441).
        if let Some(load) = parts
            .load
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            load.abort();
        }
        parts.dispatcher.shutdown().await;
        // Released only now (#383, criterion 3): the front end has stopped
        // and the dispatcher has shut down for good, so a run sends nothing
        // more (a call it makes from now on is refused with cause
        // `stopping`, and no server starts again), and a call it had in
        // flight has ended with its record. The live waits
        // end, and the stop waits for every run task of this process to end
        // (criterion 7): its end or suspension journaled, its conversation
        // written, its row released. One deadline for the whole wait, from
        // the moment the live waits are told to end (condition 2).
        let deadline = tokio::time::Instant::now() + STOP_RUNS;
        if let Some(suspensions) = &parts.suspensions {
            suspensions.end_live_waits();
        }
        if let Some(tasks) = &parts.run_tasks {
            tasks.wait_until(deadline).await;
        }
        // The children let go so far (a worker discarded, a check
        // cancelled) are waited for by the host itself, inside the same
        // deadline (#615).
        #[cfg(unix)]
        {
            let open = callgate_exec::finish_child_waits(deadline).await;
            if open > 0 {
                tracing::warn!(
                    open,
                    "children the host let go had not ended by the stop's deadline; they are left"
                );
            }
        }
        // What is queued is sent within a bound, and never holds the exit.
        parts.telemetry.stop().await;
        // Samples queued before the stop are kept for the next start; a
        // store that hangs never holds the exit past the bound.
        let _ = tokio::time::timeout(STOP_SETTLE, parts.observations.settle()).await;
        // Nothing records a pending tool once the servers are stopped.
        parts.pending.close().await;
        parts
            .journal
            .close()
            .await
            .map_err(|error| ServeError(format!("the journal did not store every record: {error}")))
    }
}

/// The servers `lists` admit, as they will start (CON-006), and each one
/// they exclude, with why, in config order. An excluded server is logged
/// once and never started.
pub(crate) fn admit(
    lists: &Arc<callgate_mcp::ServerLists>,
    servers: Vec<callgate_mcp::ServerConfig>,
) -> (Vec<callgate_mcp::ServerConfig>, Vec<(String, String)>) {
    let path = std::env::var_os("PATH");
    let mut allowed = Vec::new();
    let mut excluded = Vec::new();
    for server in servers {
        match lists.admit(server, path.as_deref()) {
            callgate_mcp::Admission::Allowed(server) => allowed.push(server),
            callgate_mcp::Admission::Excluded { server, reason } => {
                tracing::info!(
                    server = %server,
                    reason = %reason,
                    "the server is excluded by [servers] and is not started",
                );
                excluded.push((server, reason));
            }
        }
    }
    (allowed, excluded)
}

/// Creates the directory of the journal at `path` when it is missing,
/// readable only by this user (the journal holds call arguments).
pub(crate) fn journal_dir(path: &Path, config: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|error| {
            format!(
                "cannot create the journal directory {}: {error}",
                dir.display()
            )
        })?;
    }
    // Refused when others can reach callgate's own journal directory, or
    // a store file is wider than 600 (#299), before anything is made in it.
    let cwd = std::env::current_dir().unwrap_or_default();
    crate::protected::journal_access(path, Some(config), &cwd)
}

/// `serve`'s gate on `log`, its larger checks for protected paths in the slots
/// this machine's cores give (#815).
fn gate_of_this_machine(log: Arc<dyn callgate_gate::DecisionLog>) -> Gate {
    let gate = Gate::new(log).offloading(Arc::new(crate::protected::CheckSlots::of_this_machine()));
    // The test hook `CALLGATE_TEST_CHECK_UNITS=<count>` (test-hooks builds,
    // #846): a lower count past which a call's check refuses it, so a test
    // needs no text that takes seconds to read.
    #[cfg(feature = "test-hooks")]
    if let Some(count) = std::env::var("CALLGATE_TEST_CHECK_UNITS")
        .ok()
        .and_then(|count| count.parse().ok())
    {
        return gate.checking_up_to(count);
    }
    gate
}

/// The journal, the dispatcher and the gate `loaded` describes, as the
/// calls every mode makes.
pub(crate) async fn open(
    loaded: Loaded,
    seen: Redaction,
    schema_worker: PathBuf,
    steps: &Steps,
) -> Result<(Arc<Calls>, Parts), ServeError> {
    // data.md: the MAC key is needed only when redaction can apply, the
    // approval key only when approvals are in use, and the result key only
    // when results are recorded (#206 ruling 4); both of the last two also
    // when suspended runs are kept (Q4 on #280).
    let redaction = loaded.needs_journal_mac();
    let approvals = loaded.needs_approval_key();
    let sealing = loaded.needs_result_key();
    let recording = loaded.records_results();
    // #297 (I4): the paths no call may name, from where `serve` runs.
    let cwd = std::env::current_dir().unwrap_or_default();
    let home = crate::config::home();
    let protected_start = crate::protected::Protected::of(&loaded, &cwd, home.as_deref());
    let protected = protected_start.gate_paths(&cwd, home.clone());
    // GAT-009: what a reload of the policy keeps from this start.
    let reload_start = crate::reload::Start::of(&loaded, protected_start, cwd, home);
    // One time source for everything `serve` dates (#266): run ids, the
    // journal, the worker's clock, approvals and spans.
    let clock = crate::clock::from_env();
    let secrets_loaded = seen.0;
    let secrets = steps
        .run(
            Step::Secrets,
            "open",
            open_secrets(&loaded, &secrets_loaded, redaction || approvals || sealing),
        )
        .await?;
    // The ring is read and checked now, so a missing, malformed or expired
    // key stops `serve` before it answers anything.
    let ring = match (&secrets, approvals) {
        (Some(store), true) => Some(Arc::new(
            steps
                .run(
                    Step::Secrets,
                    "approval_key",
                    key_ring(
                        store.as_ref(),
                        APPROVAL_KEY,
                        crate::clock::now_ms(clock.as_ref()),
                    ),
                )
                .await?,
        )),
        _ => None,
    };
    let telemetry = steps
        .run(
            Step::Secrets,
            "telemetry",
            start_telemetry(&loaded, secrets.as_deref(), &secrets_loaded, clock.clone()),
        )
        .await?;

    let resolved = crate::config::resolve(&loaded);
    let mut config = JournalConfig::default()
        .redact(loaded.journal.redact.iter().cloned())
        .queue_capacity(resolved.queue_capacity)
        .write_timeout(resolved.write_timeout)
        .clock(clock.clone());
    let mac_key = match (&secrets, redaction) {
        (Some(store), true) => Some(
            steps
                .run(
                    Step::Secrets,
                    "journal_mac_key",
                    journal_mac_key(store.as_ref()),
                )
                .await?,
        ),
        _ => None,
    };
    if let Some(key) = mac_key {
        config = config.mac_key(key).secret_values(secrets_loaded.clone());
    }
    // The result key seals recorded results, and runs that wait for a
    // person (APP-006).
    let mut result_key = None;
    // The key a stored run's script MAC is made with (#341), derived from
    // the result key, which every config that stores runs has.
    let mut script_key = None;
    if let (Some(store), true) = (&secrets, sealing) {
        let key = steps
            .run(
                Step::Secrets,
                "result_key",
                host_key_value(store.as_ref(), RESULT_KEY),
            )
            .await?;
        let bytes = decode_key(RESULT_KEY, key.expose_secret())?;
        config = config.result_key(ResultKey::new(bytes));
        result_key = Some(Arc::new(ResultKey::new(bytes)));
        script_key = Some(crate::suspend::script_key(&bytes));
    }
    // The resume key signs the `requestState` that resumes a suspended run
    // (Q3 on #280), needed by the approval key's rule (OQ3 on #218).
    let resume_ring = match (&secrets, loaded.needs_resume_key()) {
        (Some(store), true) => Some(Arc::new(
            steps
                .run(
                    Step::Secrets,
                    "resume_key",
                    key_ring(
                        store.as_ref(),
                        RESUME_KEY,
                        crate::clock::now_ms(clock.as_ref()),
                    ),
                )
                .await?,
        )),
        _ => None,
    };
    let path = loaded.journal.path.as_deref().ok_or_else(|| {
        ServeError(
            "no journal database: set `store = \"sqlite:<path>\"` in [journal] (no user data \
             directory was found for the default)"
                .into(),
        )
    })?;
    let store = Arc::new(
        steps
            .run(
                Step::Journal,
                "store",
                open_store(path, &loaded.path, loaded.journal.durability),
            )
            .await?,
    );
    // The WAL's Case 2 and Case 1 events are dated on the same clock (#378).
    store.date_wal_events(clock.clone());
    let observations = Observations::start(store.clone(), secrets_loaded.clone());
    let journal = Arc::new(Journal::new(reads_fail(slowed(store.clone())), config));
    // APP-005: asks wait for a person, through the store the journal is in,
    // and go to the local callback when `channels` lists it.
    let callback = match (&secrets, &loaded.approvals.callback, approvals) {
        (Some(secret_store), Some(settings), true)
            if loaded.approvals.channels.iter().any(|c| c == "callback") =>
        {
            let key = steps
                .run(Step::Secrets, "callback_secret", async {
                    secret_store
                        .get(&settings.secret, None)
                        .await
                        .map_err(|error| {
                            ServeError(format!(
                                "cannot read the callback's secret, `secret:{}` \
                                 ([approvals.callback] secret): {error}",
                                settings.secret
                            ))
                        })
                })
                .await?;
            Some(Arc::new(
                Callback::new(&settings.url, settings.listen, key, clock.clone())
                    .map_err(ServeError)?,
            ))
        }
        _ => None,
    };
    // A script that asks is stored before its request goes out, and gives
    // its worker back after the short wait (APP-006). In code mode, a
    // configured channel is enough to keep the store and offer
    // `resume_run`, so a run stored before a policy change that stops it
    // asking is resumed, and gets the new verdict (Q4 on #280).
    let suspensions = match (&ring, &result_key) {
        (Some(_), Some(key)) if loaded.keeps_suspended_runs() => Some(Arc::new(
            Suspensions::new(
                store.clone(),
                key.clone(),
                journal.clone(),
                loaded.approvals.short_wait,
            )
            .clocked(clock.clone())
            .held_beside(Some(path))
            .scripts_keyed(script_key),
        )),
        _ => None,
    };
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let approver = ring.map(|ring| {
        let engine = crate::approvals::Approvals::new(
            ring,
            store.clone(),
            journal.clone(),
            loaded.approvals.timeout,
        )
        .clocked(clock.clone())
        .conversation_ttl(loaded.conversation_ttl)
        .stopping_with(stopping.clone());
        let mut approver = Approver::new(Arc::new(engine), journal.clone());
        if let Some(resume_ring) = &resume_ring {
            approver = approver.resuming(resume_ring.clone());
        }
        if let Some(callback) = &callback {
            approver = approver.callback(callback.clone());
        }
        if loaded.approvals.channels.iter().any(|c| c == "mcp") {
            approver = approver.asking_clients();
        }
        Arc::new(approver)
    });
    // Held in a guard from here on, so any error after this point stops it
    // before the error returns (R3 of the architect's read of #562).
    let listener = match (&callback, &approver) {
        (Some(callback), Some(approver)) => callback
            .clone()
            .listen(approver.clone())
            .await
            .map_err(ServeError)?
            .map(Aborting::new),
        _ => None,
    };
    // The pins of the servers' tools (CON-004): a lock that does not parse
    // stops `serve`, naming the file and the place.
    let pending = steps
        .run(Step::Journal, "pins", async {
            PendingTools::open_serving(path, &store)
                .await
                .map_err(|error| {
                    ServeError(format!(
                        "cannot open the journal at {}: {error}",
                        path.display()
                    ))
                })
        })
        .await?;
    let pending = Arc::new(pending);
    let pins = Arc::new(
        Pins::load(
            loaded.lock_path.clone(),
            loaded.lock_bound(),
            pending.clone(),
        )
        .map_err(ServeError)?,
    );

    let listing_ttl_max = loaded.listing_ttl_max;
    let listing_ttl_min = loaded.listing_ttl_min.clone();
    // A run grant lasts at most a run's wall time and one wait for a
    // person (R6 of the re-check of #289).
    let run_grant_lasts =
        std::time::Duration::from_millis(crate::config::resolve(&loaded).script.wall_ms)
            + loaded.approvals.timeout;
    let (servers, excluded) = admit(&loaded.server_lists, loaded.servers);
    let names = servers
        .iter()
        .map(|server| server.name().to_owned())
        .collect();
    let dispatcher = dispatcher(servers, secrets, &secrets_loaded, loaded.listing)?;
    // Budgets count in the journal's store, at `serve`'s one clock (GAT-007;
    // #266): a decision's `at_ms` and a window's `resets_at_ms` agree.
    let ledger = crate::budgets::StoreLedger::new(store.clone(), clock.clone());
    // Scoped grants (APP-004) are kept in the same store, so a conversation
    // grant outlives a restart and applies on every replica.
    let grants: Arc<dyn callgate_journal::GrantStore> = store.clone();
    // The rows no grant needs any more (R6 of the re-check of #289):
    // expired or not readable, from this or an earlier `serve`. A revoked
    // row stays, granting nothing, until its own expiry, so its id is never
    // made again (F1 of the review at `ad454994`). JRN-007's retention will
    // sweep them too.
    // A sweep that fails is said and the start goes on, as before; one
    // that does not end ends the start, as the journal's other steps do.
    steps
        .run(Step::Journal, "grants", async {
            match grants
                .sweep_grants(callgate_proto::clock::now_ms(clock.as_ref()))
                .await
            {
                Ok(0) => {}
                Ok(swept) => tracing::info!(swept, "removed grants that had ended"),
                Err(error) => tracing::warn!(error = %error, "ended grants could not be removed"),
            }
            Ok(())
        })
        .await?;
    // Conversation taint (GAT-005) is kept in the same store, so it outlives
    // a restart and every replica on the store shares it.
    let conversations: Arc<dyn Conversations> = store;
    #[cfg(feature = "test-hooks")]
    let conversations = crate::test_store::from_env(conversations);
    // #298: decision ids unique within the journal, across restarts and
    // every process on the store.
    let instance = crate::calls::gate_instance().map_err(ServeError)?;
    let gate = gate_of_this_machine(journal.clone())
        .with_ledger(Arc::new(ledger))
        .approvals(approvals)
        .instance(&instance);
    // GAT-009: the rules, the labels, the trusted servers and the
    // protected paths, as the one value calls are decided under.
    let in_force =
        InForce::new(loaded.policy, loaded.labels, loaded.trusted_servers).protecting(protected);
    let run_ids = RunIds::new(clock.clone()).map_err(|error| {
        ServeError(format!(
            "no operating-system randomness for run ids: {error}"
        ))
    })?;
    let schemas = steps
        .run(
            Step::SchemaWorker,
            "start",
            start_schema_workers(schema_worker, secrets_loaded.clone()),
        )
        .await?;
    let calls = Calls::new(
        dispatcher.clone(),
        gate,
        journal.clone(),
        names,
        run_ids,
        secrets_loaded,
        pins,
        schemas,
    )
    .telemetry(telemetry.clone())
    .calling_modes(loaded.calling_modes)
    // Passthrough offers no scripts, so no refusal points to one.
    .offering_scripts(loaded.expose != ExposeMode::Passthrough)
    .in_force(in_force)
    .recording(recording)
    // CON-005: listings kept until they expire by `serve`'s clock, each at
    // most `[limits] listing_ttl_max`, and a server's at least its
    // `listing_ttl_min`.
    .listing_cache(clock.clone(), listing_ttl_max, listing_ttl_min)
    .sizes(resolved.sizes)
    .excluding(excluded)
    .conversations(conversations, loaded.conversation_ttl, mac_key)
    .grants(grants, run_grant_lasts)
    .denials_per_conversation(loaded.denials_per_conversation)
    // TYP-004: results teach the types of tools without an
    // `outputSchema`, kept in the journal's store by pin.
    .observing(observations.clone());
    let calls = match approver {
        Some(approver) => calls.with_approver(approver),
        None => calls,
    };
    // A direct or passthrough call that waits for a person past the short
    // wait is stored as a one-call run in the same store (#390).
    let calls = match &suspensions {
        Some(suspensions) => calls.storing(suspensions.clone()),
        None => calls,
    };
    // Every mode's: a one-call run is a run task too (criterion 8 of #390),
    // passthrough's included.
    let run_tasks = Some(calls.run_tasks());
    let calls = Arc::new(calls);
    // CON-001 (#485): the load begins only once the start's last step is
    // done and the stop paths are in place ([`Parts::begin_load`]); `open`
    // starts nothing (8250601740).
    let to_load = (loaded.server_load == crate::config::ServerLoad::Start).then(|| calls.clone());
    // GAT-009: the policy files are polled from now on, until the stop.
    let reload = crate::reload::spawn(Arc::downgrade(&calls), reload_start, stopping.clone())
        .map_err(|error| ServeError(format!("the policy reload thread cannot start: {error}")))?;
    Ok((
        calls,
        Parts {
            dispatcher,
            journal,
            listener,
            to_load: std::sync::Mutex::new(to_load),
            load: std::sync::Mutex::new(None),
            telemetry,
            observations,
            pending,
            suspensions,
            sweeper: None,
            run_tasks,
            plan_reads: None,
            stopping,
            reload: Some(reload),
        },
    ))
}

/// A build without the `telemetry` feature: `check` refuses an endpoint, so
/// a config with one never gets here.
#[cfg(not(feature = "telemetry"))]
async fn start_telemetry(
    loaded: &Loaded,
    _store: Option<&dyn SecretStore>,
    _seen: &Arc<LoadedSecrets>,
    _clock: Arc<dyn crate::clock::Clock>,
) -> Result<Telemetry, ServeError> {
    match &loaded.telemetry {
        None => Ok(Telemetry::off()),
        Some(_) => Err(ServeError(
            "[telemetry] otlp_endpoint is set, but this callgate was built without the \
             `telemetry` feature"
                .into(),
        )),
    }
}

/// The span exporter `[telemetry]` sets up (JRN-006), or none without an
/// endpoint. A `secret:` header is resolved now, from `store`, and joins
/// what logs redact; it is never exported.
#[cfg(feature = "telemetry")]
async fn start_telemetry(
    loaded: &Loaded,
    store: Option<&dyn SecretStore>,
    seen: &Arc<LoadedSecrets>,
    clock: Arc<dyn crate::clock::Clock>,
) -> Result<Telemetry, ServeError> {
    let Some(settings) = &loaded.telemetry else {
        return Ok(Telemetry::off());
    };
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in &settings.headers {
        let value = match value.strip_prefix("secret:") {
            Some(reference) => {
                let missing = |why: String| {
                    ServeError(format!(
                        "cannot resolve `secret:{reference}` for the telemetry header `{name}`: \
                         {why}"
                    ))
                };
                let name = SecretName::parse(reference).map_err(|e| missing(e.to_string()))?;
                let store = store.ok_or_else(|| missing("no secrets backend is open".into()))?;
                let secret = store
                    .get(&name, None)
                    .await
                    .map_err(|e| missing(e.to_string()))?;
                secret.expose_secret().to_owned()
            }
            None => value.clone(),
        };
        let header = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| ServeError(format!("the telemetry header `{name}`: {e}")))?;
        let mut value = reqwest::header::HeaderValue::from_str(&value).map_err(|_| {
            ServeError(format!(
                "the telemetry header `{name}` has an invalid value"
            ))
        })?;
        value.set_sensitive(true);
        headers.insert(header, value);
    }
    Telemetry::start(&settings.endpoint, headers, seen.clone(), clock).map_err(ServeError)
}

/// The secrets backend `backend` could not be opened: its store's own
/// error, which holds no task's payload. Written apart from the open's
/// task, whose `JoinError` must never be formatted (#43): `cargo xtask
/// join-errors` reads the lines after a `spawn_blocking`.
fn backend_failed(backend: &impl std::fmt::Display, failed: &impl std::fmt::Display) -> ServeError {
    ServeError(format!(
        "cannot open the `{backend}` secrets backend: {failed}"
    ))
}

/// The secrets backend `loaded` names, when `needed`, with every value it
/// hands out joining `seen`, so it is redacted from what the model gets and
/// from the journal (CRD-003). Every secret the servers refer to is loaded
/// first, so redacted before any request is answered, including those of
/// servers that start later; one that cannot be resolved is an error (fail
/// closed).
async fn open_secrets(
    loaded: &Loaded,
    seen: &Arc<LoadedSecrets>,
    needed: bool,
) -> Result<Option<Arc<dyn SecretStore>>, ServeError> {
    if !needed {
        return Ok(None);
    }
    // The backend's open can block (a keychain on a locked keyring), so it
    // runs on a blocking thread, and the start's limit holds it (#441).
    let settings = loaded.secrets.clone();
    let recorded = seen.clone();
    // The task's `JoinError` is shown only as whether it panicked: its own
    // text carries a panic's payload, which the hook never redacts (#43).
    let opened = tokio::task::spawn_blocking(move || store_of(&settings, &recorded))
        .await
        .map_err(|joined| {
            ServeError(format!(
                "the secrets backend's open failed: {}",
                callgate_proto::text::join_error_text(joined.is_panic())
            ))
        })?;
    let store = opened.map_err(|failed| backend_failed(&loaded.secrets.backend, &failed))?;
    load_secrets(&loaded.servers, store.as_ref()).await?;
    seen.test_panic_after_loading();
    seen.test_log_after_loading();
    Ok(Some(store))
}

/// The secrets backend `loaded` names, opened, with every value it hands
/// out joining `seen`; nothing is read yet.
pub(crate) fn secrets_store(
    loaded: &Loaded,
    seen: &Arc<LoadedSecrets>,
) -> Result<Arc<dyn SecretStore>, callgate_secrets::SecretError> {
    store_of(&loaded.secrets, seen)
}

/// [`secrets_store`], from the `[secrets]` settings alone.
fn store_of(
    settings: &crate::config::SecretsSettings,
    seen: &Arc<LoadedSecrets>,
) -> Result<Arc<dyn SecretStore>, callgate_secrets::SecretError> {
    let backend = crate::secrets::open(settings)?;
    Ok(Arc::new(Recording::new(
        backend.into_shared(),
        seen.clone(),
    )))
}

/// The dispatcher for `servers`, resolving their `secret:` references in
/// `secrets`, with each tool listing held to `listing` (#162). A stdio
/// server's stderr is logged, redacted with `seen` (#103).
pub(crate) fn dispatcher(
    servers: Vec<callgate_mcp::ServerConfig>,
    secrets: Option<Arc<dyn SecretStore>>,
    seen: &Arc<LoadedSecrets>,
    listing: callgate_mcp::ListingLimits,
) -> Result<Arc<Dispatcher>, ServeError> {
    let mut dispatcher = Dispatcher::new(servers).map_err(|error| ServeError(error.to_string()))?;
    if let Some(store) = secrets {
        dispatcher = dispatcher.with_secrets(store);
    }
    Ok(Arc::new(
        dispatcher
            .with_stderr_redactor(seen.clone())
            .with_listing_limits(listing),
    ))
}

/// The schema workers every compile and check of a server's schema runs in
/// (#347, ADR-019): one started now, so `serve` does not start without
/// one (criterion 11), and up to one per CPU, at most
/// [`MAX_SCHEMA_WORKERS`](callgate_exec::MAX_SCHEMA_WORKERS), as calls need
/// them. A worker's stderr is redacted before an error quotes it.
pub(crate) async fn start_schema_workers(
    schema_worker: PathBuf,
    secrets: Arc<LoadedSecrets>,
) -> Result<Arc<dyn callgate_catalog::SchemaCheck>, ServeError> {
    let workers = std::thread::available_parallelism()
        .map_or(1, std::num::NonZeroUsize::get)
        .min(callgate_exec::MAX_SCHEMA_WORKERS);
    let sandbox = callgate_exec::Sandbox::new(schema_worker).redacting(secrets);
    let pool = callgate_exec::SchemaPool::new(sandbox, workers);
    pool.start().await.map_err(|error| {
        ServeError(format!(
            "the schema worker, callgate-schema-worker, cannot start: {error}. Every tool \
             schema is checked in it, so callgate does not start without it: check that \
             callgate-schema-worker {version} sits next to callgate (or set \
             CALLGATE_SCHEMA_WORKER); from crates.io, `cargo install callgate-schema --version \
             {version}`",
            version = callgate_exec::SCHEMA_WORKER_VERSION
        ))
    })?;
    Ok(Arc::new(pool))
}

/// The `callgate-schema-worker` binary schemas are compiled and checked in
/// (#347): `CALLGATE_SCHEMA_WORKER` when it is set, otherwise the one next
/// to this executable.
pub fn schema_worker_path() -> Result<PathBuf, String> {
    beside_this_binary("callgate-schema-worker", "CALLGATE_SCHEMA_WORKER")
}

/// `env` when it is set, else the binary `name` next to this executable.
/// When callgate cannot find its own executable it says so (F10 of the
/// review of #372): a bare name would resolve in the working directory,
/// where anyone who can write a file there chooses what runs.
fn beside_this_binary(name: &str, env: &str) -> Result<PathBuf, String> {
    beside(std::env::var_os(env), std::env::current_exe(), name, env)
}

/// The path `set` (the variable `env`'s value), else the binary `name` in
/// the directory of `exe`, this executable: an `Err` when `exe` is.
fn beside(
    set: Option<std::ffi::OsString>,
    exe: std::io::Result<PathBuf>,
    name: &str,
    env: &str,
) -> Result<PathBuf, String> {
    if let Some(path) = set {
        return Ok(PathBuf::from(path));
    }
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let exe = exe.map_err(|error| {
        format!("cannot find callgate's own binary, so not {name} beside it: {error}; set {env}")
    })?;
    exe.parent().map(|dir| dir.join(&file)).ok_or_else(|| {
        format!("callgate's own binary has no directory to find {name} in; set {env}")
    })
}

/// The `callgate-worker` binary scripts run in: `CALLGATE_WORKER` when it
/// is set, otherwise the one next to this executable.
pub fn worker_path() -> Result<PathBuf, String> {
    beside_this_binary("callgate-worker", "CALLGATE_WORKER")
}

/// The `callgate-typecheck` binary scripts are checked with (EXE-005):
/// `CALLGATE_TYPECHECK` when it is set, otherwise the one next to this
/// executable, as the worker's.
pub(crate) fn typecheck_path() -> Result<PathBuf, String> {
    beside_this_binary("callgate-typecheck", "CALLGATE_TYPECHECK")
}

/// Opens the journal database at `path`, the default one moved to its new
/// name first (ruling (a) on #309). Missing directories are created,
/// readable only by this user (the journal holds call arguments).
async fn open_store(
    path: &Path,
    config: &Path,
    durability: callgate_journal::Durability,
) -> Result<SqliteStore, ServeError> {
    // The old journal's move waits for its lock on the runtime, so the
    // journal step's limit holds that wait too (R2 of the architect's read
    // of #562).
    crate::journal_store::migrate_waiting(path)
        .await
        .map_err(ServeError)?;
    journal_dir(path, config).map_err(ServeError)?;
    // As `serve` opens it: no commit runs a checkpoint; the WAL's
    // checkpoint task does (#378).
    SqliteStore::open_serving(path, durability)
        .await
        .map_err(|error| {
            ServeError(format!(
                "cannot open the journal at {}: {error}",
                path.display()
            ))
        })
}

/// The journal MAC key from `store`. A missing key is generated and stored
/// when the backend can write; otherwise the error says how to create it.
/// Resolves every secret `servers` refer to from `store`, once each. The
/// error names the server and the secret, never a value.
async fn load_secrets(
    servers: &[callgate_mcp::ServerConfig],
    store: &dyn SecretStore,
) -> Result<(), ServeError> {
    let mut seen = std::collections::BTreeSet::new();
    for server in servers {
        for reference in server.secret_references() {
            if !seen.insert(reference) {
                continue;
            }
            let name = SecretName::parse(reference).map_err(|error| {
                ServeError(format!(
                    "server `{}`: `secret:{reference}` is not a secret name: {error}",
                    server.name()
                ))
            })?;
            store.get(&name, None).await.map_err(|error| {
                ServeError(format!(
                    "server `{}` needs secret `{reference}`, which cannot be resolved: {error}",
                    server.name()
                ))
            })?;
        }
    }
    Ok(())
}

/// `key`'s value from `store`: read, or, when missing, generated as 32
/// random bytes in base64 where the store can write; where it cannot, an
/// error naming the secret and how to create it.
async fn host_key_value(store: &dyn SecretStore, key: HostKey) -> Result<SecretString, ServeError> {
    let HostKey { secret, noun, .. } = key;
    let name = SecretName::parse(secret)
        .map_err(|error| ServeError(format!("secret `{secret}`: {error}")))?;
    let missing = match store.get(&name, None).await {
        Ok(value) => return Ok(value),
        Err(error) if error.code() == "secret_missing" => error,
        Err(error) => {
            return Err(ServeError(format!(
                "cannot read the {noun}, secret `{secret}`: {error}"
            )));
        }
    };
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        ServeError(format!(
            "no operating-system randomness for the {noun}: {error}"
        ))
    })?;
    let encoded = STANDARD.encode(bytes);
    match store
        .put(&name, None, SecretString::from(encoded.clone()))
        .await
    {
        Ok(()) => Ok(SecretString::from(encoded)),
        Err(error) if error.code() == "read_only" => Err(ServeError(format!(
            "the {noun}, secret `{secret}`, is missing ({missing}), and the `{}` backend cannot \
             store it; create it: {}",
            store.backend(),
            key.how_to(store.backend())
        ))),
        Err(error) => Err(ServeError(format!(
            "cannot store a new {noun} as secret `{secret}`: {error}"
        ))),
    }
}

async fn journal_mac_key(store: &dyn SecretStore) -> Result<[u8; 32], ServeError> {
    let value = host_key_value(store, JOURNAL_MAC).await?;
    decode_mac_key(value.expose_secret())
}

/// The approval key ring from `store`, checked at `now_ms` (ruling 3 on
/// #215): a signing key that has expired stops `serve`, and each
/// verify-only key that has gets one `warn`, by its id.
async fn key_ring(
    store: &dyn SecretStore,
    key: HostKey,
    now_ms: u64,
) -> Result<KeyRing, ServeError> {
    let value = host_key_value(store, key).await?;
    let ring = crate::approvals::parse_key_ring(value.expose_secret())
        .map_err(|error| ServeError(ring_message(key, &error)))?;
    let expired = ring
        .check(now_ms)
        .map_err(|error| ServeError(ring_message(key, &error)))?;
    if !expired.is_empty() {
        tracing::warn!(
            secret = key.secret,
            key_ids = ?expired,
            "keys past their expiry verify nothing; remove their lines"
        );
    }
    Ok(ring)
}

/// The approval key ring `loaded`'s secrets backend holds, read only: for
/// another process than `serve` (`callgate approvals`, APP-005), which
/// answers with the ring `serve` signs with and never makes one. Missing,
/// it is an error naming the secret.
pub(crate) async fn read_approval_key_ring(loaded: &Loaded) -> Result<KeyRing, ServeError> {
    let seen = LoadedSecrets::shared();
    let store = secrets_store(loaded, &seen).map_err(|error| {
        ServeError(format!(
            "cannot open the `{}` secrets backend: {error}",
            loaded.secrets.backend
        ))
    })?;
    let name = SecretName::parse(APPROVAL_KEY_SECRET)
        .map_err(|error| ServeError(format!("secret `{APPROVAL_KEY_SECRET}`: {error}")))?;
    let value = store.get(&name, None).await.map_err(|error| {
        ServeError(format!(
            "cannot read the approval key, secret `{APPROVAL_KEY_SECRET}`: {error}"
        ))
    })?;
    parse_approval_key(value.expose_secret())
}

fn parse_approval_key(text: &str) -> Result<KeyRing, ServeError> {
    crate::approvals::parse_key_ring(text)
        .map_err(|error| ServeError(ring_message(APPROVAL_KEY, &error)))
}

/// A key ring error, naming the secret and the line, never the value.
fn ring_message(key: HostKey, error: &KeyRingError) -> String {
    let article = if key.noun.starts_with(['a', 'e', 'i', 'o', 'u']) {
        "an"
    } else {
        "a"
    };
    format!(
        "secret `{}` is not {article} {} ring: {error}",
        key.secret, key.noun
    )
}

/// Why `text` is not an approval key ring `serve` can start with now, if it
/// is not one: the message naming the secret and the line, never the value.
pub fn approval_key_problem(text: &str) -> Option<String> {
    ring_problem(APPROVAL_KEY, text)
}

/// Why `text` is not a ring of `key` that `serve` can start with now, if
/// it is not one: the message naming the secret and the line, never the
/// value.
fn ring_problem(key: HostKey, text: &str) -> Option<String> {
    match crate::approvals::parse_key_ring(text) {
        Err(error) => Some(ring_message(key, &error)),
        Ok(ring) => ring
            .check(crate::clock::now_ms(crate::clock::from_env().as_ref()))
            .err()
            .map(|error| ring_message(key, &error)),
    }
}

/// How to create the journal MAC key in `backend` (data.md, "Journal"):
/// what `serve` says when the key is missing from a backend that cannot
/// store it, and what `doctor` and `init` say too (#179).
pub fn journal_mac_how_to(backend: &str) -> String {
    JOURNAL_MAC.how_to(backend)
}

/// Why `text` is not a journal MAC key, if it is not one: the message
/// `serve` would stop with, naming the secret, never the value.
pub fn journal_mac_problem(text: &str) -> Option<String> {
    JOURNAL_MAC.problem(text)
}

/// `text` as the journal MAC key ([`decode_key`]).
fn decode_mac_key(text: &str) -> Result<[u8; 32], ServeError> {
    decode_key(JOURNAL_MAC, text)
}

/// `text`, `key`'s value, as base64 of exactly 32 bytes, surrounding
/// whitespace ignored: the journal MAC key or the result key. The error
/// names the secret, never the value.
fn decode_key(key: HostKey, text: &str) -> Result<[u8; 32], ServeError> {
    let text = text.trim();
    let bytes = STANDARD
        .decode(text)
        .or_else(|_| STANDARD_NO_PAD.decode(text))
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
    bytes.ok_or_else(|| {
        ServeError(format!(
            "secret `{}` is not a {}: it must be 32 bytes, base64",
            key.secret, key.noun
        ))
    })
}

/// `CALLGATE_TEST_STORE=slow:journal` (test-hooks builds only; #206 ruling
/// 2): the journal's store, each write held back 2 s, so a test sees that a
/// run waits for its records before it is stored (M3 of the review of
/// #280).
#[cfg(feature = "test-hooks")]
fn slowed(store: Arc<SqliteStore>) -> Arc<dyn callgate_journal::Store> {
    if std::env::var("CALLGATE_TEST_STORE").as_deref() == Ok("slow:journal") {
        return Arc::new(SlowJournal(store));
    }
    store
}

#[cfg(not(feature = "test-hooks"))]
fn slowed(store: Arc<SqliteStore>) -> Arc<dyn callgate_journal::Store> {
    store
}

/// `CALLGATE_TEST_READS_FAIL=<file>` (test-hooks builds only; #498): the
/// journal store's entry reads fail while `<file>` exists, and its writes
/// go on. A store that cannot be read, apart from an entry that does not
/// decode, which is a chain that cannot be trusted.
#[cfg(feature = "test-hooks")]
fn reads_fail(store: Arc<dyn callgate_journal::Store>) -> Arc<dyn callgate_journal::Store> {
    match std::env::var_os("CALLGATE_TEST_READS_FAIL") {
        Some(path) => Arc::new(ReadsFail {
            inner: store,
            path: path.into(),
        }),
        None => store,
    }
}

#[cfg(not(feature = "test-hooks"))]
fn reads_fail(store: Arc<dyn callgate_journal::Store>) -> Arc<dyn callgate_journal::Store> {
    store
}

/// A journal store whose entry reads fail while `path` exists (test-hooks
/// builds only).
#[cfg(feature = "test-hooks")]
struct ReadsFail {
    inner: Arc<dyn callgate_journal::Store>,
    path: std::path::PathBuf,
}

#[cfg(feature = "test-hooks")]
impl ReadsFail {
    fn check(&self) -> Result<(), callgate_journal::StoreError> {
        if self.path.exists() {
            return Err(callgate_journal::StoreError::new(
                "the journal cannot be read (CALLGATE_TEST_READS_FAIL)",
            ));
        }
        Ok(())
    }
}

#[cfg(feature = "test-hooks")]
#[async_trait::async_trait]
impl callgate_journal::Store for ReadsFail {
    async fn append(
        &self,
        entries: &[callgate_journal::Entry],
    ) -> Result<(), callgate_journal::StoreError> {
        self.inner.append(entries).await
    }

    async fn entries(
        &self,
        run_id: &str,
    ) -> Result<Vec<callgate_journal::Entry>, callgate_journal::StoreError> {
        self.check()?;
        self.inner.entries(run_id).await
    }

    async fn entries_decoded(
        &self,
        run_id: &str,
    ) -> Result<callgate_journal::DecodedEntries, callgate_journal::StoreError> {
        self.check()?;
        self.inner.entries_decoded(run_id).await
    }

    async fn append_with_results(
        &self,
        entries: &[callgate_journal::Entry],
        results: &[callgate_journal::SealedResult],
    ) -> Result<(), callgate_journal::StoreError> {
        self.inner.append_with_results(entries, results).await
    }

    async fn append_held(
        &self,
        run_id: &str,
        entries: &[callgate_journal::Entry],
        results: &[callgate_journal::SealedResult],
        own: &callgate_journal::OwnRow,
    ) -> Result<bool, callgate_journal::StoreError> {
        self.inner.append_held(run_id, entries, results, own).await
    }

    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, callgate_journal::StoreError> {
        self.inner.sealed_result(run_id, sequence).await
    }

    async fn close(&self) {
        self.inner.close().await;
    }
}

/// A journal store whose every write waits 2 s first (test-hooks builds
/// only).
#[cfg(feature = "test-hooks")]
struct SlowJournal(Arc<SqliteStore>);

#[cfg(feature = "test-hooks")]
#[async_trait::async_trait]
impl callgate_journal::Store for SlowJournal {
    async fn append(
        &self,
        entries: &[callgate_journal::Entry],
    ) -> Result<(), callgate_journal::StoreError> {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        self.0.append(entries).await
    }

    async fn entries(
        &self,
        run_id: &str,
    ) -> Result<Vec<callgate_journal::Entry>, callgate_journal::StoreError> {
        self.0.entries(run_id).await
    }

    async fn entries_decoded(
        &self,
        run_id: &str,
    ) -> Result<callgate_journal::DecodedEntries, callgate_journal::StoreError> {
        self.0.entries_decoded(run_id).await
    }

    async fn append_with_results(
        &self,
        entries: &[callgate_journal::Entry],
        results: &[callgate_journal::SealedResult],
    ) -> Result<(), callgate_journal::StoreError> {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        self.0.append_with_results(entries, results).await
    }

    async fn append_held(
        &self,
        run_id: &str,
        entries: &[callgate_journal::Entry],
        results: &[callgate_journal::SealedResult],
        own: &callgate_journal::OwnRow,
    ) -> Result<bool, callgate_journal::StoreError> {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        self.0.append_held(run_id, entries, results, own).await
    }

    async fn sealed_result(
        &self,
        run_id: &str,
        sequence: u64,
    ) -> Result<Option<Vec<u8>>, callgate_journal::StoreError> {
        self.0.sealed_result(run_id, sequence).await
    }

    async fn close(&self) {
        self.0.close().await;
    }
}

#[cfg(test)]
mod tests {
    use callgate_secrets::{EnvStore, SecretError, UserId, env_var_name};

    use super::*;

    #[test]
    fn jrn_001_the_journal_key_variable_is_the_env_backends_name_for_it() {
        let name = SecretName::parse(JOURNAL_MAC_SECRET).expect("a valid name");
        assert_eq!(env_var_name(&name), JOURNAL_MAC_VARIABLE);
    }

    /// JRN-004: the result key is the `env` backend's variable for
    /// `callgate.result-key`, and a value that is not 32 bytes of base64 is
    /// refused naming the secret, never the value.
    #[test]
    fn jrn_004_the_result_key_is_32_bytes_of_base64_under_its_variable() {
        let name = SecretName::parse(RESULT_KEY_SECRET).expect("a valid name");
        assert_eq!(env_var_name(&name), RESULT_KEY_VARIABLE);
        assert_eq!(RESULT_KEY.problem(&STANDARD.encode([7u8; 32])), None);
        let short = STANDARD.encode([7u8; 16]);
        let problem = RESULT_KEY.problem(&short).expect("16 bytes");
        assert!(
            problem.contains("`callgate.result-key` is not a result key"),
            "{problem}"
        );
        assert!(!problem.contains(&short), "{problem}");
    }

    /// DX-004 (#703, ruling 4): the refusal of a variant that is not
    /// measured stands where the variant is used too, so a caller of the
    /// library that sets the field after `load` is refused, in any mode, and
    /// nothing is opened.
    #[tokio::test]
    async fn dx_004_start_refuses_an_unmeasured_variant_set_after_the_load() {
        use crate::prompts::{Prompt, TAKES_UNMEASURED};
        let dir = tempfile::tempdir().expect("dir");
        let journal = dir.path().join("journal.db");
        for mode in ["code", "passthrough"] {
            let load = || {
                let text = format!(
                    "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {:?}\n",
                    format!("sqlite:{}", journal.display())
                );
                let mut loaded =
                    crate::config::load(&dir.path().join("callgate.toml"), text.as_bytes())
                        .expect("a valid config");
                loaded.prompt = Prompt::Compact;
                loaded
            };
            let refused = Service::start_taking(load(), Redaction::default(), false)
                .await
                .err()
                .unwrap_or_else(|| panic!("{mode}: it started"));
            assert!(
                refused.to_string().contains("prompt `compact`")
                    && refused.to_string().contains("not measured"),
                "{refused}"
            );
            assert!(!journal.exists(), "{mode}: the journal was opened");
            // `start` asks of this build.
            let refused = match Service::start(load()).await {
                Err(error) => error.to_string().contains("not measured"),
                Ok(_) => false,
            };
            assert_eq!(refused, !TAKES_UNMEASURED, "{mode}");
            let _ = std::fs::remove_file(&journal);
        }
    }

    /// A writable store in memory.
    #[derive(Default)]
    struct Memory(std::sync::Mutex<Option<String>>);

    #[async_trait::async_trait]
    impl SecretStore for Memory {
        async fn get(
            &self,
            name: &SecretName,
            _user: Option<&UserId>,
        ) -> Result<SecretString, SecretError> {
            let stored = self.0.lock().expect("lock").clone();
            match stored {
                Some(value) => Ok(SecretString::from(value)),
                // An empty environment store's own `secret_missing`.
                None => EnvStore::from_vars(Vec::new()).get(name, None).await,
            }
        }

        async fn put(
            &self,
            _name: &SecretName,
            _user: Option<&UserId>,
            value: SecretString,
        ) -> Result<(), SecretError> {
            *self.0.lock().expect("lock") = Some(value.expose_secret().to_owned());
            Ok(())
        }

        async fn delete(
            &self,
            _name: &SecretName,
            _user: Option<&UserId>,
        ) -> Result<(), SecretError> {
            *self.0.lock().expect("lock") = None;
            Ok(())
        }

        fn backend(&self) -> &'static str {
            "keychain"
        }
    }

    /// Item 7 of the tester's read of #845: `serve`'s gate runs as many
    /// checks for protected paths at once as half this machine's cores, at
    /// least 1 and at most 4.
    #[test]
    fn gat_002_815_serves_gate_has_the_slots_of_this_machine() {
        let cores = std::thread::available_parallelism().map_or(1, usize::from);
        let wanted = match cores {
            1..=3 => 1,
            4..=7 => cores / 2,
            _ => 4,
        };
        let gate = gate_of_this_machine(Arc::new(callgate_gate::MemoryDecisionLog::default()));
        assert_eq!(gate.check_slots(), Some(wanted), "{cores} cores");
    }

    /// R3 of the architect's read of #562: a start that fails after the
    /// approval callback's listener started stops it before the error
    /// returns, so a library caller of `serve`'s start is left with nothing
    /// listening. The start fails at the schema worker, which comes after
    /// the listener, with a schema worker path that does not exist.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ops_441_a_start_that_fails_after_the_callback_listens_stops_its_listener() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().expect("dir");
        let listen = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port");
        let key = STANDARD.encode([5u8; 32]);
        let secrets = dir.path().join("secrets.toml");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&secrets)
            .expect("secrets file");
        write!(
            file,
            "\"{APPROVAL_KEY_SECRET}\" = \"{key}\"\n\"{RESUME_KEY_SECRET}\" = \"{key}\"\n\
             \"{RESULT_KEY_SECRET}\" = \"{key}\"\n\"approvals-callback\" = \"cb-secret-441-r3\"\n"
        )
        .expect("write secrets");
        drop(file);
        let text = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"file\"\nfile = {secrets:?}\n\n[approvals]\n\
             channels = [\"mcp\", \"callback\"]\n\n[approvals.callback]\n\
             url = \"http://127.0.0.1:9/approvals\"\nlisten = \"{listen}\"\n\
             secret = \"secret:approvals-callback\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            secrets = secrets.display().to_string(),
        );
        let config = dir.path().join("callgate.toml");
        let loaded = crate::config::load(&config, text.as_bytes()).expect("a valid config");
        let steps = Steps::new();
        let opened = open(
            loaded,
            Redaction::default(),
            dir.path().join("no-such-callgate-schema-worker"),
            &steps,
        )
        .await;
        let Err(error) = opened else {
            panic!("the start did not fail at the schema worker");
        };
        assert!(error.to_string().contains("schema worker"), "{error}");
        // Nothing listens on the callback's address any more.
        let free_by = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match tokio::net::TcpListener::bind(listen).await {
                Ok(_) => break,
                Err(bound) => {
                    assert!(
                        std::time::Instant::now() < free_by,
                        "the callback still listens on {listen} after the start failed: {bound}"
                    );
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// data.md: a missing key is generated once and then reused, so MACs
    /// stay the same across restarts.
    #[tokio::test]
    async fn jrn_001_a_missing_mac_key_is_generated_once_where_the_store_can_write() {
        let store = Memory::default();

        let first = journal_mac_key(&store).await.expect("generated");
        let again = journal_mac_key(&store).await.expect("read back");

        assert_eq!(first, again);
        let stored = store.0.lock().expect("lock").clone().expect("stored");
        assert_eq!(STANDARD.decode(stored).expect("base64"), first);
    }

    #[tokio::test]
    async fn jrn_001_a_missing_mac_key_on_a_read_only_store_says_how_to_create_it() {
        let store = EnvStore::from_vars(Vec::new());

        let error = journal_mac_key(&store).await.expect_err("cannot generate");

        assert!(
            error
                .to_string()
                .contains("export CALLGATE_SECRET_CALLGATE_JOURNAL_MAC="),
            "{error}"
        );
    }

    /// Every referenced secret is loaded, and so redacted, before `serve`
    /// answers anything; one that cannot be resolved names itself.
    #[tokio::test]
    async fn crd_003_every_referenced_secret_loads_before_serving() {
        let loaded = Arc::new(LoadedSecrets::default());
        let store = Recording::new(
            Arc::new(EnvStore::from_vars([(
                "CALLGATE_SECRET_ECHO_TOKEN".to_owned(),
                "tok-CANARY-load-7".to_owned(),
            )])),
            loaded.clone(),
        );
        let servers = [
            callgate_mcp::ServerConfig::stdio("echo", "echo").env("TOKEN", "secret:echo-token"),
            callgate_mcp::ServerConfig::stdio("again", "again").env("T", "secret:echo-token"),
        ];
        load_secrets(&servers, &store).await.expect("loaded");
        assert_eq!(
            loaded.text("used tok-CANARY-load-7"),
            "used [REDACTED:echo-token]"
        );

        let missing =
            [callgate_mcp::ServerConfig::stdio("api", "api").env("KEY", "secret:api-key")];
        let error = load_secrets(&missing, &store).await.expect_err("missing");
        let error = error.to_string();
        assert!(
            error.contains("`api`") && error.contains("`api-key`"),
            "{error}"
        );
    }

    #[test]
    fn jrn_001_a_mac_key_is_32_bytes_of_base64_and_never_shown() {
        let key = STANDARD.encode([7u8; 32]);
        assert_eq!(decode_mac_key(&format!("  {key}\n")).ok(), Some([7; 32]));
        assert_eq!(
            decode_mac_key(key.trim_end_matches('=')).ok(),
            Some([7; 32]),
            "unpadded"
        );
        let short = STANDARD.encode([7u8; 16]);
        let error = decode_mac_key(&short).expect_err("16 bytes");
        assert!(!error.to_string().contains(&short), "{error}");
        assert!(decode_mac_key("not base64!").is_err());
    }

    /// F10 of the review of #372: a worker's path is the variable's, else
    /// the binary beside callgate's own; when callgate cannot find its own,
    /// it is an error naming the variable, never a bare name the working
    /// directory would resolve.
    #[test]
    fn gat_002_a_worker_is_never_found_by_a_bare_name() {
        let name = "callgate-schema-worker";
        let env = "CALLGATE_SCHEMA_WORKER";
        assert_eq!(
            beside(
                Some("/opt/w".into()),
                Err(std::io::Error::other("gone")),
                name,
                env
            ),
            Ok(PathBuf::from("/opt/w"))
        );
        let found =
            beside(None, Ok(PathBuf::from("/usr/bin/callgate")), name, env).expect("beside");
        assert_eq!(found.parent(), Some(std::path::Path::new("/usr/bin")));
        let lost =
            beside(None, Err(std::io::Error::other("gone")), name, env).expect_err("no bare name");
        assert!(lost.contains(env), "{lost}");
    }
}
