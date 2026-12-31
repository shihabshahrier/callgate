//! `callgate doctor` (DX-005): what can be checked before `serve` runs.
//! The config, the sandbox, the servers, the secrets and the policy, in
//! that order; `callgate doctor` adds the clients' wiring. Each check is
//! `ok`, `warn` or `fail`, with a fix for anything not ok, or `skip` when
//! it needs a config that is missing or not valid (decision on #133).
//! Secret values are never printed: a secret is checked by name.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use callgate_exec::{
    ExecError, Executor, PoolOptions, Probe, ProbeResult, RunOutcome, RunRequest, Sandbox,
    ToolHost, ToolOutcome, WorkerPool,
};
use callgate_mcp::{Dispatcher, ServerConfig};
use callgate_proto::errors::{ErrorCode, ModelError};
use callgate_proto::{Language, Position, Stream};
use serde_json::{Map, Value, json};

use crate::config::{self, Diagnostic, Loaded};
use crate::redaction::LoadedSecrets;
use crate::script::ScriptLimits;
use crate::secrets::{ExposeSecret, SecretError, SecretName, SecretStore, SecretString, UserId};
use crate::serve::{HostKey, JOURNAL_MAC, RESULT_KEY, RESUME_KEY, host_keys};

/// How long each server has to start and answer, unless `--timeout` says.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// The shortest `--timeout`.
pub const MIN_TIMEOUT: Duration = Duration::from_secs(1);
/// The longest `--timeout`.
pub const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Most problems of an invalid config the message quotes.
const QUOTED_PROBLEMS: usize = 3;

/// What one check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Nothing to fix.
    Ok,
    /// Works, but something should be fixed.
    Warn,
    /// Does not work.
    Fail,
    /// Not checked: it needs a config that is missing or not valid.
    Skip,
}

impl Status {
    /// `ok`, `warn`, `fail` or `skip`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
            Self::Skip => "skip",
        }
    }
}

/// One check: its name, what it found and, when that is not ok, the fix.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    /// `config`, `sandbox`, `servers`, `secrets`, `policy` or
    /// `client_wiring`.
    pub name: &'static str,
    /// What it found.
    pub status: Status,
    /// What it found, for people.
    pub message: String,
    /// How to fix it, for a check that is `warn` or `fail`.
    pub fix: Option<String>,
    /// What it measured, as data.
    pub details: Value,
}

impl Check {
    /// A check that found `status`.
    pub fn new(name: &'static str, status: Status, message: impl Into<String>) -> Self {
        Self {
            name,
            status,
            message: message.into(),
            fix: None,
            details: json!({}),
        }
    }

    /// With how to fix it.
    #[must_use]
    pub fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }

    /// With what it measured.
    #[must_use]
    pub fn details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    /// The check as `doctor --json` lists it: `name`, `status`, `message`,
    /// `fix` when there is one, and `details`.
    pub fn json(&self) -> Value {
        let mut check = Map::new();
        check.insert("name".into(), json!(self.name));
        check.insert("status".into(), json!(self.status.as_str()));
        check.insert("message".into(), json!(self.message));
        if let Some(fix) = &self.fix {
            check.insert("fix".into(), json!(fix));
        }
        check.insert("details".into(), self.details.clone());
        Value::Object(check)
    }
}

/// `path` as the user knows it: relative to `cwd` (`./callgate.toml`) when
/// it is inside it.
pub fn shown(path: &Path, cwd: &Path) -> String {
    match path.strip_prefix(cwd) {
        Ok(relative) if !relative.as_os_str().is_empty() => {
            format!("./{}", relative.display())
        }
        _ => path.display().to_string(),
    }
}

/// What the config check found, for the checks that need it.
enum Config {
    Loaded {
        loaded: Box<Loaded>,
    },
    /// Why the checks that need it are skipped.
    Missing(String),
}

/// The config, sandbox, servers, secrets and policy checks, in order. The
/// config is `flag`, or the one DX-001's discovery finds from `cwd`; each
/// server has `timeout` to start and list its tools.
pub async fn checks(flag: Option<&Path>, cwd: &Path, timeout: Duration) -> Vec<Check> {
    let (check, config) = config_check(flag, cwd);
    let mut checks = vec![check];
    let limits = match &config {
        Config::Loaded { loaded, .. } => config::resolve(loaded).script,
        Config::Missing(_) => ScriptLimits::default(),
    };
    let backend = match &config {
        Config::Loaded { loaded, .. } => Some(loaded.secrets.backend.clone()),
        Config::Missing(_) => None,
    };
    let mut sandbox = sandbox_check(&limits, backend.as_deref()).await;
    // The type checker, where scripts can run (EXE-005).
    if sandbox.status != Status::Fail {
        note_type_checker(&mut sandbox).await;
    }
    // A macOS before 15.4 bounds no worker's address space (#584).
    if let Some(unbounded) = unbounded_address_space() {
        warn_unbounded_address_space(&mut sandbox, &unbounded);
    }
    checks.push(sandbox);
    match config {
        Config::Loaded { loaded } => {
            warn_no_roots(&mut checks[0], &unreachable_without_roots(&loaded));
            // What the journal's store says; one of a newer format is not
            // read (#531).
            match store_newer(&loaded).await {
                Some(refused) => fail_store_newer(&mut checks[0], &refused),
                None => note_store(&mut checks, &loaded).await,
            }
            // Each `secret:` reference is read once, within `timeout`
            // (#133): on macOS every keychain read can prompt, and a backend
            // that never answers must not hold doctor. What is read starts
            // the servers, answers the secrets check, and is redacted from
            // what any server says back (a server can echo its own
            // credential, or another's).
            let opened = crate::secrets::open(&loaded.secrets);
            let read = Read::of(&loaded, &opened, timeout).await;
            let secrets = LoadedSecrets::shared();
            for (name, value) in read.found.values().flatten() {
                secrets.add(name, value);
            }
            secrets.test_panic_after_loading();
            let store: Arc<dyn SecretStore> = Arc::new(read.clone());
            let mut listed = BTreeMap::new();
            checks.push(servers_check(&loaded, timeout, Some(store), &secrets, &mut listed).await);
            checks.push(secrets_check(&loaded, &opened, &read));
            checks.push(policy_check(&loaded, &listed, &secrets));
        }
        Config::Missing(why) => {
            for name in ["servers", "secrets", "policy"] {
                checks.push(Check::new(name, Status::Skip, why.clone()));
            }
        }
    }
    checks
}

/// The callback and the collector of `loaded` that `serve` could not reach,
/// each with why: they are `https://` and the machine has no CA roots (#475).
/// Each client is made as `serve` makes it; no request is sent. The servers
/// check says the same of the servers.
fn unreachable_without_roots(loaded: &Loaded) -> Vec<(&'static str, String)> {
    let callback = loaded
        .approvals
        .callback
        .as_ref()
        .filter(|_| loaded.approvals.channels.iter().any(|c| c == "callback"))
        .map(|callback| {
            (
                "the approval callback ([approvals.callback] url)",
                callback.url.as_str(),
                crate::approvals::Callback::http_client(),
            )
        });
    #[cfg(feature = "telemetry")]
    let collector = loaded.telemetry.as_ref().map(|telemetry| {
        (
            "the collector ([telemetry] otlp_endpoint)",
            telemetry.endpoint.as_str(),
            crate::telemetry::http_client(),
        )
    });
    #[cfg(not(feature = "telemetry"))]
    let collector = None;
    callback
        .into_iter()
        .chain(collector)
        .filter_map(|(what, url, client)| Some((what, client.ok()?.no_roots_for(url)?.to_owned())))
        .collect()
}

/// Warns on `check`, the config check, of each of `unreachable`: `serve`
/// starts, and nothing reaches them.
fn warn_no_roots(check: &mut Check, unreachable: &[(&'static str, String)]) {
    if unreachable.is_empty() {
        return;
    }
    for (what, why) in unreachable {
        let _ = write!(check.message, "; {what} cannot be reached: {why}");
    }
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    let fix = "give callgate a CA bundle, then restart `serve`";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
    if let Value::Object(details) = &mut check.details {
        let names: Vec<&str> = unreachable.iter().map(|(what, _)| *what).collect();
        details.insert("no_ca_roots".into(), json!(names));
    }
}

/// Notes on `checks`, the config and sandbox checks, what the journal's
/// store says.
async fn note_store(checks: &mut [Check], loaded: &Loaded) {
    // `serve`'s type checks paused (C1 of the review of #251; A-7
    // of its delta read, the ruling 8043458653).
    if let Some(pause) = type_check_pause(loaded).await {
        let now = crate::clock::now_ms(crate::clock::from_env().as_ref());
        warn_type_check_pause(&mut checks[1], &pause, now);
    }
    // Runs left suspended with nothing to resume them (Q4 on #280).
    if let Some(stranded) = stranded_runs(loaded).await {
        warn_stranded(&mut checks[0], stranded);
    }
    // Runs whose replay stopped mid-way (A2 of the review of #280).
    let now = crate::clock::now_ms(crate::clock::from_env().as_ref());
    if let Some(interrupted) = interrupted_runs(loaded, now).await {
        warn_interrupted(&mut checks[0], interrupted);
    }
    // The journal's WAL: its size, and what kept it bounded (#378).
    if let Some(wal) = wal_state(loaded).await {
        note_wal(&mut checks[0], &wal, now);
    }
}

/// Found in DX-001's order, and valid by `callgate check`'s validator.
fn config_check(flag: Option<&Path>, cwd: &Path) -> (Check, Config) {
    let path = match config::discover(flag) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| shown(p, cwd)).collect();
            let message = format!("no config found (looked in {})", looked.join(" and "));
            let check = Check::new("config", Status::Fail, &message)
                .fix("run `callgate init` to create one, or pass `--config <FILE>`")
                .details(json!({"looked": looked}));
            return (check, Config::Missing(message));
        }
    };
    let name = shown(&path, cwd);
    let bytes = match config::read_config(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            let message = format!("cannot read {name}: {error}");
            let check = Check::new("config", Status::Fail, &message)
                .fix(format!("make {name} readable, or pass `--config <FILE>`"))
                .details(json!({"file": name}));
            return (check, Config::Missing(message));
        }
    };
    match config::load(&path, &bytes) {
        Ok(loaded) => {
            let servers = loaded.servers.len();
            let summary = config::check(&path, &bytes).ok();
            let rules = summary.as_ref().map_or(0, |s| s.rules);
            let warnings: Vec<String> = loaded.warnings.iter().map(problem).collect();
            let mut message = format!(
                "{name}: {}, {}",
                count(servers, "server"),
                count(rules, "rule")
            );
            // What a model is told of code mode (DX-004); `passthrough` lists
            // none of callgate's own tools.
            let prompt =
                (loaded.expose != config::ExposeMode::Passthrough).then_some(loaded.prompt);
            if let Some(prompt) = prompt {
                let not = if prompt.measured() {
                    ""
                } else {
                    " (not measured)"
                };
                let _ = std::fmt::Write::write_fmt(
                    &mut message,
                    format_args!(", prompt `{}`{not}", prompt.as_str()),
                );
            }
            let mut check = Check::new("config", Status::Ok, "");
            if !warnings.is_empty() {
                let _ = std::fmt::Write::write_fmt(
                    &mut message,
                    format_args!("; {}: {}", count(warnings.len(), "warning"), warnings[0]),
                );
                check.status = Status::Warn;
                check = check.fix(format!(
                    "run `callgate check {name}` and fix what it warns about"
                ));
            }
            // Every command that opens the store refuses it when its files
            // are wider than 600, or others can reach callgate's own journal
            // directory (#299, ruling (B)).
            if let Some(problem) = loaded.journal.path.as_deref().and_then(|journal| {
                let cwd = std::env::current_dir().unwrap_or_default();
                crate::protected::journal_access(journal, Some(&loaded.path), &cwd).err()
            }) {
                let _ = std::fmt::Write::write_fmt(&mut message, format_args!("; {problem}"));
                check.status = Status::Fail;
                check = check.fix(
                    "make the journal's directory (`chmod 700`) and files (`chmod 600`) the \
                     user's alone, as named; every command that opens the store refuses it \
                     until they are",
                );
            }
            // `serve` refuses to start on a lock that does not parse (CON-004).
            if let Err(error) = crate::pins::read_lock(&loaded.lock_path, loaded.lock_bound()) {
                let _ = std::fmt::Write::write_fmt(&mut message, format_args!("; {error}"));
                check.status = Status::Fail;
                check = check.fix(format!(
                    "restore {} from version control, or fix what is named; `callgate tools \
                     accept` writes it, and `serve` refuses to start until it parses",
                    callgate_catalog::lock::LOCK_FILE
                ));
            }
            check.message = message;
            let check = check.details(json!({
                "file": name, "servers": servers, "rules": rules, "warnings": warnings,
                "prompt": prompt.map(|prompt| json!({
                    "name": prompt.as_str(), "measured": prompt.measured(),
                })),
            }));
            (
                check,
                Config::Loaded {
                    loaded: Box::new(loaded),
                },
            )
        }
        Err(diagnostics) => {
            let quoted: Vec<String> = diagnostics
                .iter()
                .take(QUOTED_PROBLEMS)
                .map(problem)
                .collect();
            let message = format!(
                "{name} is not a valid config ({}): {}",
                count(diagnostics.len(), "error"),
                quoted.join("; ")
            );
            let errors: Vec<String> = diagnostics.iter().map(problem).collect();
            let check = Check::new("config", Status::Fail, &message)
                .fix(format!(
                    "run `callgate check {name}` and fix what it reports"
                ))
                .details(json!({"file": name, "errors": errors}));
            (
                check,
                Config::Missing(format!(
                    "{name} is not a valid config; see the config check"
                )),
            )
        }
    }
}

/// Why the journal's store cannot be read by this callgate, when its format
/// is newer than it reads (#531). `None` for a store it reads, one that does
/// not exist yet, and one that cannot be opened for another reason, which
/// the notes that read it say.
async fn store_newer(loaded: &Loaded) -> Option<callgate_journal::StoreError> {
    let path = loaded.journal.path.as_deref()?;
    if !path.exists() {
        return None;
    }
    callgate_journal::JournalReader::open(path)
        .await
        .err()
        .filter(callgate_journal::StoreError::is_newer)
}

/// Fails `check`, the config check: `serve` refuses to start on the store
/// that `refused` names (#531).
fn fail_store_newer(check: &mut Check, refused: &callgate_journal::StoreError) {
    let _ = write!(check.message, "; {refused}");
    check.status = Status::Fail;
    let fix = "use the callgate that wrote the journal's store, or a newer one, or name another \
               store in `[journal] store`; `serve` and every command that opens the store refuse \
               it until then";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
}

/// Why stored script runs are stranded in passthrough with a channel: it
/// offers neither `resume_run` nor `execute_code` (#390).
const PASSTHROUGH_STRANDS_SCRIPTS: &str =
    "`[expose] mode` is passthrough, which offers no `resume_run`";

/// Runs suspended for approval that the config leaves no way to resume
/// (Q4 on #280): the journal holds runs a resume could continue, and the
/// config gives them none. With no channel in `[approvals] channels`,
/// `serve` keeps no stored run, and every one is stranded. In passthrough
/// with a channel, only script runs are: a one-call run is continued by
/// making the same call again (#390, the architect's ruling on #396).
/// Their count and why; `None` when there are none, or when the journal
/// does not exist yet or cannot be read, which `serve` reports itself.
async fn stranded_runs(loaded: &Loaded) -> Option<(u64, &'static str)> {
    if loaded.offers_resume_run() {
        return None;
    }
    let path = loaded.journal.path.as_deref()?;
    if !path.exists() {
        return None;
    }
    let reader = callgate_journal::JournalReader::open(path).await.ok()?;
    let now = crate::clock::now_ms(crate::clock::from_env().as_ref());
    let (count, why) = if loaded.keeps_suspended_runs() {
        (
            reader.suspended_script_runs(now).await.ok()?,
            PASSTHROUGH_STRANDS_SCRIPTS,
        )
    } else {
        (
            reader.suspended_runs(now).await.ok()?,
            "no approval channel configured",
        )
    };
    (count > 0).then_some((count, why))
}

/// How many stored runs went on after their approval and stopped mid-way,
/// past their claim's lease at `now_ms` (A2 of the review of #280): a
/// `resume_run` continues each. `None` when there are none, or when the
/// journal does not exist yet or cannot be read.
async fn interrupted_runs(loaded: &Loaded, now_ms: u64) -> Option<u64> {
    let path = loaded.journal.path.as_deref()?;
    if !path.exists() {
        return None;
    }
    let reader = callgate_journal::JournalReader::open(path).await.ok()?;
    let reader = crate::runs::proving_gone(reader, path).await;
    let count = reader.interrupted_runs(now_ms).await.ok()?;
    (count > 0).then_some(count)
}

/// `check`, the config check, with `count` interrupted runs: a warning (a
/// failure stays one), the fix, and their count in
/// `details.interrupted_runs`.
fn warn_interrupted(check: &mut Check, count: u64) {
    let runs = if count == 1 {
        "1 interrupted run".to_owned()
    } else {
        format!("{count} interrupted runs")
    };
    let _ = write!(
        check.message,
        "; {runs}: callgate stopped while they went on after their approval"
    );
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    let fix = "call `resume_run` with each run's id to continue it; `callgate runs list --status \
               interrupted` lists them";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
    if let Value::Object(details) = &mut check.details {
        details.insert("interrupted_runs".into(), json!(count));
    }
}

/// The newest pause of `serve`'s type checks the journal records, while
/// no script has been checked since (A-7 of the delta read of #251, the
/// architect's ruling 8043458653). `None` otherwise, or when the journal
/// does not exist yet or cannot be read, which `serve` reports itself.
async fn type_check_pause(loaded: &Loaded) -> Option<callgate_journal::PauseSeen> {
    let path = loaded.journal.path.as_deref()?;
    if !path.exists() {
        return None;
    }
    let reader = callgate_journal::JournalReader::open(path).await.ok()?;
    reader
        .latest_type_check_pause()
        .await
        .ok()?
        .filter(|pause| !pause.checked_since)
}

/// A macOS where nothing bounds what a worker holds outside its memory
/// limit (#584): one before 15.4 (the ruling 8128469216), or a build of
/// callgate for another architecture than aarch64 (the ruling 8130926689).
/// What `doctor`'s sandbox check and `callgate check` each say once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnboundedAddressSpace {
    /// The kernel's release.
    pub release: String,
    /// The build's architecture.
    pub architecture: String,
    /// Why no limit is set: `release` or `architecture`. When both would
    /// apply, the architecture is given.
    pub reason: &'static str,
    /// What is not bounded there, which macOS or build bounds it, and why
    /// callgate sets no limit here.
    pub message: String,
    /// The fix.
    pub fix: &'static str,
}

/// [`UnboundedAddressSpace`] when this kernel is a macOS before 15.4
/// (Darwin 24.4) or this build is not for aarch64, by the rule the workers
/// confine themselves by (`callgate_confine::address_space_rule`). An
/// aarch64 build's release that does not parse gets nothing here: the
/// workers refuse to start on it, and the sandbox check fails with their
/// reason. A test-hooks build takes the release from
/// `CALLGATE_TEST_KERNEL_RELEASE` and the architecture from
/// `CALLGATE_TEST_ARCH`, on every platform; a normal build reads macOS's
/// own release and has none elsewhere, and goes by its own architecture.
#[must_use]
pub fn unbounded_address_space() -> Option<UnboundedAddressSpace> {
    use callgate_exec::AddressSpaceRule;
    let release = kernel_release()?;
    let architecture = build_architecture();
    let (reason, message, fix) = match callgate_exec::address_space_rule(&architecture, &release)? {
        AddressSpaceRule::Bounded => return None,
        AddressSpaceRule::UnboundedRelease => (
            "release",
            format!(
                "this macOS (kernel release {release}) does not bound what a worker holds \
                 outside its memory limit, such as the stack of code a script parses while it \
                 runs; macOS 15.4 or later does (before it, an exec under an address-space \
                 limit can panic the kernel, so callgate sets none)"
            ),
            "update to macOS 15.4 or later to bound each worker's address space",
        ),
        AddressSpaceRule::UnboundedArchitecture => (
            "architecture",
            format!(
                "this callgate is a build for {architecture}, which does not bound what a worker \
                 holds outside its memory limit on macOS (kernel release {release}), such as the \
                 stack of code a script parses while it runs; an arm64 build does, on macOS \
                 15.4 or later (under Rosetta 2 the kernel refuses the limit an x86_64 worker \
                 sets, and none has run on an Intel Mac, so callgate sets none)"
            ),
            "on Apple silicon, use the darwin-arm64 build of callgate, on macOS 15.4 or later, \
             to bound each worker's address space; no build bounds it on an Intel Mac yet",
        ),
    };
    Some(UnboundedAddressSpace {
        release,
        architecture,
        reason,
        message,
        fix,
    })
}

/// The architecture this build is for, as the workers' rule takes it, or as
/// `CALLGATE_TEST_ARCH` gives it in a test-hooks build.
fn build_architecture() -> String {
    #[cfg(feature = "test-hooks")]
    if let Ok(architecture) = std::env::var("CALLGATE_TEST_ARCH") {
        return architecture;
    }
    std::env::consts::ARCH.to_owned()
}

/// The kernel's release, where it decides the workers' address-space
/// limit: on macOS, or as `CALLGATE_TEST_KERNEL_RELEASE` gives it in a
/// test-hooks build.
fn kernel_release() -> Option<String> {
    #[cfg(feature = "test-hooks")]
    if let Ok(release) = std::env::var("CALLGATE_TEST_KERNEL_RELEASE") {
        return Some(release);
    }
    #[cfg(target_os = "macos")]
    {
        callgate_exec::kernel_release().ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// The sandbox check, told that this macOS bounds no worker's address
/// space: its message and fix say so and why, an `ok` becomes `warn`, and
/// its details name the release, the architecture and the reason.
fn warn_unbounded_address_space(check: &mut Check, unbounded: &UnboundedAddressSpace) {
    let _ = write!(check.message, "; {}", unbounded.message);
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {}", unbounded.fix),
        None => unbounded.fix.to_owned(),
    });
    if let Value::Object(details) = &mut check.details {
        details.insert("kernel_release".into(), json!(unbounded.release));
        details.insert("architecture".into(), json!(unbounded.architecture));
        details.insert("address_space".into(), json!("unbounded"));
        details.insert("reason".into(), json!(unbounded.reason));
    }
}

/// Notes `pause` on `check`, the sandbox check, at `now_ms` by the host's
/// clock: what the record can support and no more (the ruling
/// 8043458653). A warning, unless it fails already, with the fix, and the
/// pause in `details`.
fn warn_type_check_pause(check: &mut Check, pause: &callgate_journal::PauseSeen, now_ms: u64) {
    let until = pause
        .until_ms
        .and_then(|ms| crate::runs::rfc3339(ms).map(|at| (ms, at)));
    let said = match until {
        Some((ms, at)) if now_ms < ms => {
            let mut said = format!("checks are paused until {at}");
            if let Some(failures) = pause.failures {
                let _ = write!(said, " after {failures} failures");
            }
            if let Some(reason) = &pause.reason {
                let _ = write!(said, " ({reason})");
            }
            said
        }
        Some((_, at)) => format!("checks were paused until {at}; no script has been checked since"),
        None => "checks were paused; no script has been checked since".to_owned(),
    };
    let _ = write!(check.message, "; serve's type check: {said}");
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    let fix = "serve's log (its stderr) says why checks were paused: starts of the type checker \
               that failed, with why, checks that ran out of their budget, or checkers that \
               stopped mid-check or answered what their request cannot hold; meanwhile scripts run unchecked, and the gate still checks \
               every call";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
    if let Value::Object(details) = &mut check.details {
        details.insert("type_check_backoff_run".into(), json!(pause.run_id));
        details.insert(
            "type_check_pause".into(),
            json!({
                "failures": pause.failures,
                "reason": pause.reason,
                "until_ms": pause.until_ms,
            }),
        );
    }
}

/// Starts the type checker as `serve` does and checks a trivial script
/// with it (EXE-005), noting it on `check`, the sandbox check: its path
/// and time in `details`, or, when it does not start, a warning with why
/// and the fix. A checker that does not start leaves every script
/// unchecked, which fails open (the rulings on #228), so it warns and
/// does not fail.
async fn note_type_checker(check: &mut Check) {
    let path = match crate::serve::typecheck_path() {
        Ok(path) => path,
        Err(error) => {
            warn_type_checker(check, &error);
            return;
        }
    };
    if let Value::Object(details) = &mut check.details {
        details.insert("type_checker".into(), json!(path.display().to_string()));
    }
    let began = Instant::now();
    let probed = crate::typecheck::TypeChecks::new(&path, 1).probe().await;
    match probed {
        Ok(()) => {
            if let Value::Object(details) = &mut check.details {
                details.insert("type_check_ms".into(), json!(millis(began.elapsed())));
            }
        }
        Err(error) => warn_type_checker(check, &error),
    }
}

fn warn_type_checker(check: &mut Check, error: &str) {
    let _ = write!(
        check.message,
        "; the type checker, callgate-typecheck, did not start: {error}; scripts run unchecked \
         (the gate still checks every call)"
    );
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    let fix = "check that callgate-typecheck sits next to callgate (or set CALLGATE_TYPECHECK)";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
}

/// How long after a Case 1 or Case 2 event of the journal's WAL `doctor`
/// still warns about it (#378): long enough to be seen on the next day's
/// run, short enough that one old event does not warn for ever.
const WAL_EVENT_RECENT_MS: u64 = 24 * 60 * 60 * 1000;

/// The journal's WAL as `doctor` reads it: the size of `-wal` on disk and
/// `wal_restart`'s row (#378), each with why it could not be read when it
/// could not.
struct WalState {
    /// The bytes of `-wal` (0 when there is none), or why its size could
    /// not be read.
    file_bytes: Result<u64, String>,
    /// `wal_restart`'s row, or why it could not be read.
    counts: Result<callgate_journal::WalCounts, String>,
}

/// The journal's WAL, read without changing it; `None` when the journal
/// does not exist yet. A size or a row that cannot be read is kept with its
/// reason, so the check says so.
async fn wal_state(loaded: &Loaded) -> Option<WalState> {
    let path = loaded.journal.path.as_deref()?;
    if !path.exists() {
        return None;
    }
    // The size alone says whether `-wal` is past its bound now, so it does
    // not depend on the row being readable.
    let file_bytes = match std::fs::metadata(callgate_journal::wal_path(path)) {
        Ok(metadata) => Ok(metadata.len()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(error) => Err(error.to_string()),
    };
    let counts = match callgate_journal::JournalReader::open(path).await {
        Ok(reader) => reader.wal_counts().await.map_err(|error| error.to_string()),
        Err(error) => Err(error.to_string()),
    };
    Some(WalState { file_bytes, counts })
}

/// Bytes in MiB, to one place.
fn mib(bytes: u64) -> String {
    #[allow(clippy::cast_precision_loss)]
    let mib = bytes as f64 / (1024.0 * 1024.0);
    format!("{mib:.1} MiB")
}

/// How long before `now_ms` the time `at_ms` was, in whole minutes or hours;
/// an event dated after `now_ms` (the clock was set back) says so, with its
/// time.
fn ago(now_ms: u64, at_ms: u64) -> String {
    if at_ms > now_ms {
        let at = crate::runs::rfc3339(at_ms).unwrap_or_else(|| format!("{at_ms} ms"));
        return format!("at {at}, an event dated in the future of this host's clock");
    }
    let minutes = now_ms.saturating_sub(at_ms) / 60_000;
    if minutes < 60 {
        format!("{minutes} min ago")
    } else {
        format!("{} h ago", minutes / 60)
    }
}

/// `check`, the config check, with the journal's WAL at `now_ms`: its size
/// and totals in the message and in `details.wal`, and a warning (a failure
/// stays one) with the cause's fix when `-wal` is past the bound now, or
/// when a Case 1 or Case 2 event is under [`WAL_EVENT_RECENT_MS`] old or
/// dated in the future. A close at R is never a warning. The size alone
/// decides "past its bound now": a row that cannot be read leaves out the
/// totals, not that warning.
fn note_wal(check: &mut Check, wal: &WalState, now_ms: u64) {
    let size = match &wal.file_bytes {
        Ok(bytes) => mib(*bytes),
        Err(reason) => format!("of a size that could not be read ({reason})"),
    };
    match &wal.counts {
        Ok(counts) => {
            let _ = write!(
                check.message,
                "; journal WAL {size}: {} WAL restart writes, {} WAL restarts, {} closes at {} \
                 tried ({} fell short), {} bound checkpoints, {} reader warnings",
                counts.restart_writes,
                counts.restarts,
                counts.closes,
                mib(callgate_journal::WAL_CLOSE_AT),
                counts.short_closes,
                counts.bound_checkpoints,
                counts.reader_warnings,
            );
        }
        Err(reason) => {
            let _ = write!(
                check.message,
                "; journal WAL {size}: its totals could not be read ({reason})",
            );
        }
    }
    let counts = wal.counts.clone().unwrap_or_default();
    let recent = |at: Option<u64>| at.filter(|&at| now_ms.saturating_sub(at) < WAL_EVENT_RECENT_MS);
    let mut causes: Vec<(String, &str)> = Vec::new();
    if wal.file_bytes.is_err() {
        causes.push((
            "whether the WAL is past its bound cannot be told".to_owned(),
            "make the journal's `-wal` file readable by this user: `serve` reads its size to \
             keep the WAL's bound",
        ));
    }
    if wal
        .file_bytes
        .as_ref()
        .is_ok_and(|&bytes| bytes > callgate_journal::WAL_BOUND)
    {
        causes.push((
            format!(
                "the WAL is past its bound of {} now",
                mib(callgate_journal::WAL_BOUND)
            ),
            "end what holds the journal open past its bound: a reader (`callgate runs` left \
             running, or another SQLite client of the journal), or a `serve` whose checkpoint \
             task is stopped",
        ));
    }
    if let Some(at) = recent(counts.last_reader_ms) {
        causes.push((
            format!(
                "readers kept the WAL's checkpoints from copying it past its bound {}",
                ago(now_ms, at)
            ),
            "end the reader that holds the journal open: `callgate runs` left running, or \
             another SQLite client of the journal",
        ));
    }
    if let Some(at) = recent(counts.last_bound_ms) {
        causes.push((
            format!(
                "the writers checkpointed the WAL past its bound {}",
                ago(now_ms, at)
            ),
            "`serve`'s checkpoint task was stopped or could not keep up with the writes; its \
             log says which",
        ));
    }
    for (what, fix) in &causes {
        let _ = write!(check.message, "; {what}");
        check.fix = Some(match check.fix.take() {
            Some(earlier) => format!("{earlier}; {fix}"),
            None => (*fix).to_owned(),
        });
    }
    if !causes.is_empty() && check.status == Status::Ok {
        check.status = Status::Warn;
    }
    if let Value::Object(details) = &mut check.details {
        details.insert(
            "wal".into(),
            json!({
                "file_bytes": wal.file_bytes.as_ref().ok(),
                "file_error": wal.file_bytes.as_ref().err(),
                "bound_bytes": callgate_journal::WAL_BOUND,
                "close_at_bytes": callgate_journal::WAL_CLOSE_AT,
                "totals_read": wal.counts.is_ok(),
                "totals_error": wal.counts.as_ref().err(),
                "restart_writes": wal.counts.as_ref().ok().map(|c| c.restart_writes),
                "restarts": wal.counts.as_ref().ok().map(|c| c.restarts),
                "closes": wal.counts.as_ref().ok().map(|c| c.closes),
                "short_closes": wal.counts.as_ref().ok().map(|c| c.short_closes),
                "bound_checkpoints": wal.counts.as_ref().ok().map(|c| c.bound_checkpoints),
                "reader_warnings": wal.counts.as_ref().ok().map(|c| c.reader_warnings),
                "last_bound_ms": counts.last_bound_ms,
                "last_reader_ms": counts.last_reader_ms,
            }),
        );
    }
}

/// `check`, the config check, with `stranded` runs: a warning (a failure
/// stays one), the fix, and their count in `details.suspended_runs`.
fn warn_stranded(check: &mut Check, (count, why): (u64, &'static str)) {
    // Only script runs are counted in passthrough, and the warning says so,
    // so nobody reads the number as every waiting run (#390).
    let kind = if why == PASSTHROUGH_STRANDS_SCRIPTS {
        "suspended script run"
    } else {
        "suspended run"
    };
    let runs = if count == 1 {
        format!("1 {kind}")
    } else {
        format!("{count} {kind}s")
    };
    let _ = write!(check.message, "; {runs}, and {why}");
    if check.status == Status::Ok {
        check.status = Status::Warn;
    }
    let fix = "configure an approval channel in `[approvals] channels`, in code mode, to \
               resume them with `resume_run`; `callgate runs list --status waiting` lists them";
    check.fix = Some(match check.fix.take() {
        Some(earlier) => format!("{earlier}; {fix}"),
        None => fix.to_owned(),
    });
    if let Value::Object(details) = &mut check.details {
        details.insert("suspended_runs".into(), json!(count));
    }
}

/// Why `serve --config <path>` would not start on `path`, if it would not
/// (#189): the file does not exist or cannot be read, or the config does not
/// load (its first problem, as `callgate check` reports it).
pub fn config_problem(path: &Path) -> Option<String> {
    let bytes = match config::read_config(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Some("does not exist".to_owned());
        }
        Err(error) => return Some(format!("cannot be read: {error}")),
    };
    match config::load(path, &bytes) {
        Ok(_) => None,
        Err(diagnostics) => Some(format!(
            "is refused by `callgate check`: {}",
            diagnostics.first().map(problem).unwrap_or_default()
        )),
    }
}

/// A problem `callgate check` found, on one line: `line <l>, column <c>:
/// <message>`.
fn problem(diagnostic: &Diagnostic) -> String {
    match diagnostic.position {
        Some(at) => format!(
            "line {}, column {}: {}",
            at.line, at.column, diagnostic.message
        ),
        None => diagnostic.message.clone(),
    }
}

fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// A run's tools: none. The trivial script makes no call.
struct NoTools;

impl ToolHost for NoTools {
    async fn call(
        &self,
        _seq: u64,
        tool: &str,
        _arguments: Map<String, Value>,
        _position: Position,
    ) -> ToolOutcome {
        ToolOutcome::Error(ModelError::new(
            ErrorCode::UnknownTool,
            format!("There is no tool `{tool}`."),
            "callgate doctor's script has no tools.",
            "None.",
        ))
    }

    fn output(&self, _stream: Stream, _chunk: &str) {}
}

/// The probes a confined worker must refuse: each one forbidden operation
/// (#27). On macOS, Seatbelt does not mediate `KERN_PROCARGS2`, so
/// `parent_env` gets through; that is the warning, not a failure.
fn probes(port: u16) -> Vec<Probe> {
    let mut probes = vec![
        Probe::ReadSsh,
        Probe::WriteOutside,
        Probe::Fork,
        Probe::Ptrace,
        Probe::Exec,
        Probe::InheritedFd,
        Probe::Connect { port },
        // The families `connect` does not try (#620). The token is this
        // process's, so two doctors do not meet on one abstract name.
        Probe::UnixSocket {
            token: unix_token(std::process::id()),
        },
        Probe::Dns,
        Probe::RawSocket,
    ];
    if cfg!(target_os = "linux") {
        probes.extend([
            Probe::AfAlg,
            Probe::PacketSocket,
            Probe::NetlinkSocket,
            Probe::VsockSocket,
        ]);
    }
    if !cfg!(target_os = "macos") {
        probes.push(Probe::ParentEnv);
    }
    probes
}

/// `pid` folded into 1 to 65535, the tokens the `unix` probe takes.
fn unix_token(pid: u32) -> u16 {
    u16::try_from(pid % 65_535 + 1).unwrap_or(1)
}

/// What the message says of the families refused by stand-in: nothing when
/// there is none.
fn by_stand_in(families: &Map<String, Value>) -> String {
    if families.is_empty() {
        return String::new();
    }
    let named: Vec<String> = families
        .iter()
        .map(|(family, errno)| format!("`{family}` (errno {errno})"))
        .collect();
    format!(
        "; refused by stand-in, because they do not open here without the sandbox either: {}",
        named.join(", ")
    )
}

/// The message and the fix for a probe that gave no verdict. One that could
/// not look has not passed, so the check fails; but only a worker that did
/// not start or report is one to look for (ruling 8158447369 on #677).
fn no_verdict(probe: &str, error: &ExecError) -> (String, &'static str) {
    match error {
        ExecError::ProbeInconclusive {
            confined: false,
            reason,
            ..
        } => (
            format!(
                "`{probe}` was not tested on this host: its call failed before the sandbox was \
                 on, for a reason callgate has no rule for ({reason})"
            ),
            "report it, with this line: callgate cannot say whether the sandbox refuses this \
             family on this host",
        ),
        ExecError::ProbeInconclusive { reason, .. } => (
            format!(
                "`{probe}` was not tested on this host: its call failed under the sandbox, for \
                 a reason that does not say whether the sandbox refused it ({reason})"
            ),
            "report it, with this line: callgate cannot say whether the sandbox refuses this \
             operation on this host",
        ),
        error => (
            format!("the probe `{probe}` could not run: {error}"),
            "check that callgate-worker sits next to callgate (or set CALLGATE_WORKER)",
        ),
    }
}

/// The platform's sandbox works: the host supports it, every probe is
/// refused, and a real worker starts and runs a trivial script under
/// `limits`. A test-hooks build takes `CALLGATE_TEST_SANDBOX`.
async fn sandbox_check(limits: &ScriptLimits, backend: Option<&str>) -> Check {
    #[cfg(feature = "test-hooks")]
    if let Some(forced) = forced_sandbox() {
        return forced;
    }
    if cfg!(windows) {
        return Check::new(
            "sandbox",
            Status::Fail,
            "execute_code is unavailable on Windows until EXE-014: there is no worker sandbox",
        )
        .fix(
            "use `[expose] mode = \"passthrough\"` on Windows, or run callgate on Linux or macOS",
        );
    }
    let support = callgate_exec::support();
    let mut details = Map::new();
    if cfg!(target_os = "linux") {
        details.insert("landlock_abi".into(), json!(support.landlock_abi));
        details.insert("seccomp".into(), json!(support.seccomp));
        details.insert("user_namespaces".into(), json!(support.user_namespaces));
        details.insert(
            "cgroup_v2_controllers".into(),
            json!(support.cgroup_v2_controllers),
        );
    }
    let fail = |message: String, fix: &str, details: &Map<String, Value>| {
        Check::new("sandbox", Status::Fail, message)
            .fix(fix)
            .details(Value::Object(details.clone()))
    };
    if cfg!(target_os = "linux") && support.landlock_abi.is_none() {
        return fail(
            "this kernel has no Landlock, so the worker cannot confine itself".into(),
            "use Linux 5.13 or later with Landlock enabled (`lsm=landlock` on the kernel \
             command line)",
            &details,
        );
    }
    let worker = match crate::serve::worker_path() {
        Ok(worker) => worker,
        Err(error) => return fail(error, "set CALLGATE_WORKER to the worker's path", &details),
    };
    details.insert("worker".into(), json!(worker.display().to_string()));
    let sandbox = Sandbox::new(&worker);
    // The connect probe needs a port that would answer.
    let listener = TcpListener::bind("127.0.0.1:0");
    let port = listener
        .as_ref()
        .ok()
        .and_then(|l| l.local_addr().ok())
        .map_or(1, |a| a.port());
    let mut refused: Vec<&str> = Vec::new();
    // Each family that was refused by its stand-in, never silently (#620).
    let mut stand_in = Map::new();
    for probe in probes(port) {
        let (message, fix) = match sandbox.probe(probe).await {
            Ok(report) if report.result == ProbeResult::Blocked => {
                refused.push(probe.name());
                if let Some(errno) = report.stand_in {
                    stand_in.insert(probe.name().into(), json!(errno));
                }
                continue;
            }
            Ok(_) => (
                format!(
                    "the sandbox let a worker through: `{}` was allowed",
                    probe.name()
                ),
                "report it: the worker's confinement does not hold on this host",
            ),
            Err(error) => no_verdict(probe.name(), &error),
        };
        // What came before the probe that failed is still shown.
        details.insert("probes_refused".into(), json!(refused));
        details.insert("stand_in".into(), Value::Object(stand_in));
        return fail(message, fix, &details);
    }
    drop(listener);
    details.insert("probes_refused".into(), json!(refused));
    let by_stand_in = by_stand_in(&stand_in);
    details.insert("stand_in".into(), Value::Object(stand_in));
    let began = Instant::now();
    // A worker for the config's memory limit, as `serve` starts (#584).
    let options = PoolOptions::new(1).memory_mb(limits.memory_mb);
    let pool = match WorkerPool::start_with(Sandbox::new(&worker), options).await {
        Ok(pool) => pool,
        Err(error) => {
            return fail(
                format!("a worker did not start: {error}"),
                "check that callgate-worker sits next to callgate (or set CALLGATE_WORKER)",
                &details,
            );
        }
    };
    let startup = began.elapsed();
    let began = Instant::now();
    let request = limits.apply(RunRequest::new(
        "run_doctor",
        Language::Python,
        "print('ok')",
    ));
    let ran = pool.run(request, &NoTools).await;
    let run = began.elapsed();
    details.insert("startup_ms".into(), json!(millis(startup)));
    details.insert("run_ms".into(), json!(millis(run)));
    match ran {
        Ok(RunOutcome::Done { output, .. }) if output.trim() == "ok" => {}
        other => {
            return fail(
                format!("a worker started but did not run a trivial script: {other:?}"),
                "report it, with the output of `callgate doctor --json`",
                &details,
            );
        }
    }
    // Every mode needs the schema worker (#347, ADR-019, point 6): it is
    // started as `serve` starts it, and checks a trivial schema.
    let schema_worker = match crate::serve::schema_worker_path() {
        Ok(schema_worker) => schema_worker,
        Err(error) => {
            return fail(
                error,
                "set CALLGATE_SCHEMA_WORKER to the schema worker's path",
                &details,
            );
        }
    };
    details.insert(
        "schema_worker".into(),
        json!(schema_worker.display().to_string()),
    );
    // Both versions: a worker of another release is refused (#347).
    let version = callgate_exec::SCHEMA_WORKER_VERSION;
    details.insert("schema_worker_version_needed".into(), json!(version));
    let schemas = callgate_exec::SchemaPool::new(Sandbox::new(&schema_worker), 1);
    if let Err(error) = schemas.start().await {
        return fail(
            format!("the schema worker, callgate-schema-worker, did not start: {error}"),
            &format!(
                "check that callgate-schema-worker {version} sits next to callgate (or set \
                 CALLGATE_SCHEMA_WORKER); from crates.io, `cargo install callgate-schema \
                 --version {version}`"
            ),
            &details,
        );
    }
    details.insert("schema_worker_version".into(), json!(version));
    let schema = json!({"type": "object"});
    let checked = schemas
        .check(
            &callgate_catalog::schema_hash(&schema),
            &schema.to_string(),
            false,
            "{}",
            callgate_catalog::CheckPath::Arguments,
        )
        .await;
    if checked != callgate_catalog::SchemaOutcome::Valid {
        return fail(
            format!(
                "the schema worker, callgate-schema-worker, started but did not check a \
                 trivial schema: {checked:?}"
            ),
            "report it, with the output of `callgate doctor --json`",
            &details,
        );
    }
    let message = format!(
        "a worker started in {} and ran a script in {}{by_stand_in}",
        took(startup),
        took(run)
    );
    let details = Value::Object(details);
    if cfg!(target_os = "macos") {
        // #111: Seatbelt does not mediate `KERN_PROCARGS2`.
        return Check::new(
            "sandbox",
            Status::Warn,
            format!(
                "{message}; on macOS a script that escapes the interpreter, or a server's \
                 schema that takes over the schema worker, can read the arguments and \
                 environment of your other processes (KERN_PROCARGS2)"
            ),
        )
        .fix(if backend == Some("keychain") {
            "your `[secrets]` backend keeps secrets out of callgate's own environment, but a \
             stdio server still gets its `env` secrets in its environment, where such a \
             script can read them: give each stdio server only the credentials it needs, and \
             keep other credentials out of environment variables"
        } else {
            "keep secrets in the keychain (`[secrets] backend = \"keychain\"`), not in \
             environment variables; a stdio server still gets its `env` secrets in its \
             environment, where such a script can read them, so give each only the \
             credentials it needs"
        })
        .details(details);
    }
    match support.landlock_abi {
        Some(abi) if abi < callgate_exec::LANDLOCK_ABI => Check::new(
            "sandbox",
            Status::Warn,
            format!(
                "{message}; Landlock ABI {abi} confines the worker only partly (ABI {} \
                 also scopes signals and sockets)",
                callgate_exec::LANDLOCK_ABI
            ),
        )
        .fix(format!(
            "use Linux 6.12 or later for Landlock ABI {}",
            callgate_exec::LANDLOCK_ABI
        ))
        .details(details),
        _ => Check::new("sandbox", Status::Ok, message).details(details),
    }
}

/// `CALLGATE_TEST_SANDBOX=unavailable|partial` (test-hooks builds only;
/// decision on #42): the sandbox check's outcome, forced.
#[cfg(feature = "test-hooks")]
fn forced_sandbox() -> Option<Check> {
    match std::env::var("CALLGATE_TEST_SANDBOX").ok()?.as_str() {
        "unavailable" => Some(
            Check::new(
                "sandbox",
                Status::Fail,
                "the sandbox is unavailable (CALLGATE_TEST_SANDBOX)",
            )
            .fix("run callgate where the worker can confine itself")
            .details(json!({"forced": "unavailable"})),
        ),
        "partial" => Some(
            Check::new(
                "sandbox",
                Status::Warn,
                "the sandbox confines the worker only partly (CALLGATE_TEST_SANDBOX)",
            )
            .fix("run callgate where the worker can confine itself fully")
            .details(json!({"forced": "partial"})),
        ),
        _ => None,
    }
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// `12 ms`, or `1.5 s` from a second.
fn took(duration: Duration) -> String {
    let ms = millis(duration);
    if ms < 1000 {
        format!("{ms} ms")
    } else {
        #[allow(clippy::cast_precision_loss)]
        let seconds = ms as f64 / 1000.0;
        format!("{seconds:.1} s")
    }
}

/// Each server starts within `timeout` and lists its tools: its negotiated
/// protocol revision, tool count and round trip. All at once.
/// Reads every secret a server refers to through `store`, so each value is
/// known to the redactor before any server can say it back. One that
/// cannot be read is the secrets check's to report.
/// What doctor read of each `secret:` reference, keyed as the config
/// writes it (#133). It is also the store the servers check starts the
/// servers with, so no secret is read from the backend twice.
#[derive(Clone)]
struct Read {
    /// The backend's name, or the configured one if it did not open.
    backend: &'static str,
    /// Why the backend did not open, if it did not.
    unopened: Option<SecretError>,
    found: BTreeMap<String, Result<(SecretName, SecretString), SecretError>>,
}

impl Read {
    /// Each reference of `loaded`'s servers, and the journal MAC key when
    /// `serve` needs it (#179), read from the `opened` backend, one after
    /// another, all within `timeout`. A read still waiting then fails with
    /// `backend_unavailable`, and so does every later one.
    async fn of(
        loaded: &Loaded,
        opened: &Result<crate::secrets::Backend, SecretError>,
        timeout: Duration,
    ) -> Read {
        let store = opened.as_ref().ok();
        let mut wanted: Vec<&str> = loaded
            .servers
            .iter()
            .flat_map(ServerConfig::secret_references)
            .collect();
        for key in host_keys(loaded) {
            wanted.push(key.secret);
        }
        wanted.sort_unstable();
        wanted.dedup();
        let deadline = tokio::time::Instant::now() + timeout;
        let mut found = BTreeMap::new();
        for name in wanted {
            let result = match (SecretName::parse(name), store) {
                (Err(error), _) => Err(error),
                // The secrets check says why the backend did not open.
                (Ok(_), None) => continue,
                (Ok(secret), Some(store)) => {
                    match tokio::time::timeout_at(deadline, store.store().get(&secret, None)).await
                    {
                        Ok(read) => read.map(|value| (secret, value)),
                        Err(_) => Err(SecretError::unavailable(format!(
                            "the `{}` backend did not answer within {} s (`--timeout`)",
                            store.store().backend(),
                            timeout.as_secs()
                        ))),
                    }
                }
            };
            found.insert(name.to_owned(), result);
        }
        let backend = match (store, loaded.secrets.backend.as_str()) {
            (Some(store), _) => store.store().backend(),
            (None, "env") => "env",
            (None, "file") => "file",
            (None, _) => "keychain",
        };
        Read {
            backend,
            unopened: opened.as_ref().err().cloned(),
            found,
        }
    }
}

#[async_trait::async_trait]
impl SecretStore for Read {
    async fn get(
        &self,
        name: &SecretName,
        _user: Option<&UserId>,
    ) -> Result<SecretString, SecretError> {
        match self.found.get(name.as_str()) {
            Some(Ok((_, value))) => Ok(value.clone()),
            Some(Err(error)) => Err(error.clone()),
            None => Err(self.unopened.clone().unwrap_or_else(|| {
                SecretError::unavailable(format!("doctor did not read secret `{name}`"))
            })),
        }
    }

    async fn put(
        &self,
        _name: &SecretName,
        _user: Option<&UserId>,
        _value: SecretString,
    ) -> Result<(), SecretError> {
        Err(SecretError::unavailable("doctor stores no secret"))
    }

    async fn delete(&self, _name: &SecretName, _user: Option<&UserId>) -> Result<(), SecretError> {
        Err(SecretError::unavailable("doctor removes no secret"))
    }

    fn backend(&self) -> &'static str {
        self.backend
    }
}

/// `doctor`'s fix for a quarantined tool whose definition holds a loaded
/// secret's value (#243 review): `accept` refuses to pin it, since the lock
/// would keep the secret.
const SECRET_IN_DEFINITION_FIX: &str = ". A tool whose definition holds a loaded secret's value \
     cannot be accepted: if the secret is short or common text, rotate it to a stronger value, \
     so the definition no longer matches it; otherwise the server puts the secret in its tool \
     definition, so keep the tool quarantined, or deny the server in [servers], and ask its \
     maintainer why";

/// The most servers the `servers` check names as declaring what callgate
/// does not pass on; past them it gives how many more (#381, the
/// architect's ruling 8110163100).
const MOST_NOT_PASSED_ON_NAMED: usize = 5;

/// `doctor`'s entry for server `name`, which failed with `error`, said as
/// `doctor` says it; with `unreadable_lines` when callgate could not read
/// that many of the lines it wrote (#453; point 3 of the architect's
/// 8245698866 on #782).
fn failed_report(name: &str, error: &str, unreadable_lines: u64) -> Value {
    let mut report = json!({"name": name, "status": "fail", "error": error});
    if unreadable_lines > 0 {
        report["unreadable_lines"] = json!(unreadable_lines);
    }
    report
}

/// The note on the servers that wrote lines callgate could not read, with
/// how many each, while `doctor` started and listed them (#453, the
/// architect's ruling 8244720795): such a line is dropped, so the server
/// still works and its status stays `ok`. At most
/// [`MOST_NOT_PASSED_ON_NAMED`] are named, then how many more.
fn unreadable_note(unreadable: &[(String, u64)]) -> Option<String> {
    if unreadable.is_empty() {
        return None;
    }
    let mut named: Vec<String> = unreadable
        .iter()
        .take(MOST_NOT_PASSED_ON_NAMED)
        .map(|(name, lines)| {
            let lines = usize::try_from(*lines).unwrap_or(usize::MAX);
            format!("`{name}` wrote {}", count(lines, "line"))
        })
        .collect();
    let rest = unreadable.len().saturating_sub(MOST_NOT_PASSED_ON_NAMED);
    if rest > 0 {
        named.push(format!(
            "{rest} more {} such lines",
            if rest == 1 {
                "server wrote"
            } else {
                "servers wrote"
            }
        ));
    }
    Some(format!(
        "{} callgate could not read (not JSON, cut short, or a byte that is not UTF-8), and \
         dropped",
        named.join(", ")
    ))
}

/// What the `servers` check says of the servers that declare resources,
/// prompts or completions, which callgate does not pass on (#381, the
/// architect's ruling 8110163100): one sentence a server, in `declaring`'s
/// order, with its name and what it declares; at most
/// [`MOST_NOT_PASSED_ON_NAMED`] servers named, then how many more. `None`
/// when no server declares any. The words are callgate's own
/// ([`callgate_mcp::NOT_PASSED_ON`]), never a server's. The note changes no
/// status and asks no fix: not passing them on is the design.
fn not_passed_on_note(declaring: &[(String, Vec<&'static str>)]) -> Option<String> {
    if declaring.is_empty() {
        return None;
    }
    let listed = |what: &[&str]| match what {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    };
    let mut sentences: Vec<String> = declaring
        .iter()
        .take(MOST_NOT_PASSED_ON_NAMED)
        .map(|(name, what)| {
            format!(
                "`{name}` declares {}, which callgate does not pass on",
                listed(what)
            )
        })
        .collect();
    let rest = declaring.len().saturating_sub(MOST_NOT_PASSED_ON_NAMED);
    if rest > 0 {
        sentences.push(format!(
            "{rest} more {} resources, prompts or completions, which callgate does not pass on",
            if rest == 1 {
                "server declares"
            } else {
                "servers declare"
            }
        ));
    }
    Some(sentences.join("; "))
}

/// `listed` gets each server that answered, with the tools of its listing
/// that `serve` exposes (`listing::usable`).
async fn servers_check(
    loaded: &Loaded,
    timeout: Duration,
    store: Option<Arc<dyn crate::secrets::SecretStore>>,
    secrets: &Arc<LoadedSecrets>,
    listed: &mut BTreeMap<String, Vec<rmcp::model::Tool>>,
) -> Check {
    if loaded.servers.is_empty() {
        return Check::new("servers", Status::Ok, "the config names no servers")
            .details(json!({"servers": []}));
    }
    let servers: Vec<ServerConfig> = loaded
        .servers
        .iter()
        .cloned()
        .map(|server| server.timeout(timeout))
        .collect();
    // CON-006: a server `[servers]` excludes is not started, and is reported
    // with why.
    let (servers, excluded) = crate::serve::admit(&loaded.server_lists, servers);
    let names: Vec<String> = servers.iter().map(|s| s.name().to_owned()).collect();
    let dispatcher = match Dispatcher::new(servers) {
        Ok(dispatcher) => dispatcher,
        Err(error) => {
            return Check::new(
                "servers",
                Status::Fail,
                format!("the servers cannot be set up: {error}"),
            )
            .fix("fix the server settings `callgate check` names");
        }
    };
    let dispatcher = match store {
        Some(store) if loaded.uses_secrets => dispatcher.with_secrets(store),
        _ => dispatcher,
    };
    let dispatcher = Arc::new(
        dispatcher
            .with_stderr_redactor(secrets.clone())
            .with_listing_limits(loaded.listing),
    );
    // What a server sends back is its own text: redacted before it is shown.
    let said = |text: &str| secrets.text(text);
    let mut probing = tokio::task::JoinSet::new();
    for name in names.clone() {
        let dispatcher = dispatcher.clone();
        probing.spawn(async move {
            // The start and the listing each have `timeout`; this bounds both.
            let answer = tokio::time::timeout(timeout * 2 + Duration::from_secs(1), {
                let dispatcher = dispatcher.clone();
                let name = name.clone();
                async move { dispatcher.probe(&name).await }
            })
            .await;
            (name, answer)
        });
    }
    let mut answers = std::collections::BTreeMap::new();
    while let Some(joined) = probing.join_next().await {
        if let Ok((name, answer)) = joined {
            answers.insert(name, answer);
        }
    }
    dispatcher.shutdown().await;
    // CON-004: each tool listed is checked against `callgate.lock` as `serve`
    // checks it. A lock that does not read is the config check's to report.
    let lock = crate::pins::read_lock(&loaded.lock_path, loaded.lock_bound()).ok();
    let mut reports = Vec::new();
    let mut lines = Vec::new();
    let mut failed = Vec::new();
    let mut quarantined = Vec::new();
    let mut held_secret = false;
    // #381: the servers that declare what callgate does not pass on.
    let mut declaring: Vec<(String, Vec<&'static str>)> = Vec::new();
    // #453: the servers that wrote lines callgate could not read, with how
    // many.
    let mut unreadable: Vec<(String, u64)> = Vec::new();
    for name in &names {
        match answers.remove(name) {
            Some(Ok(Ok(answer))) => {
                let revision = answer.revision.map(|r| r.as_str().to_owned());
                // #490: `serve` keeps no listing whose `ttlMs` is 0, unless
                // the server's `listing_ttl_min` says how long.
                let every_request = answer.ttl == callgate_mcp::TtlHint::Ms(0)
                    && !loaded.listing_ttl_min.contains_key(name);
                lines.push(format!(
                    "{name} ({}, {}, {}{})",
                    revision.as_deref().unwrap_or("?"),
                    count(answer.tools, "tool"),
                    took(answer.round_trip),
                    if every_request {
                        "; listed again on every request, `listing_ttl_min` keeps its listing"
                    } else {
                        ""
                    }
                ));
                let usable = crate::listing::usable(name, answer.listed.clone());
                let held: Vec<Value> = lock
                    .as_ref()
                    .map(|lock| {
                        usable
                            .iter()
                            .filter_map(|tool| {
                                let changed = lock.check(name, tool).summary()?;
                                // As `serve` records it: redaction changed the
                                // definition, so `accept` refuses to pin it.
                                let listed = callgate_catalog::lock::definition(tool);
                                let holds_secret = secrets
                                    .tools(vec![tool.clone()])
                                    .pop()
                                    .map(|shown| callgate_catalog::lock::definition(&shown))
                                    != Some(listed);
                                let tool = said(&format!("{name}.{}", tool.name));
                                if holds_secret {
                                    held_secret = true;
                                    quarantined.push(format!(
                                        "{tool} ({changed}; its definition holds a loaded \
                                         secret's value, so it cannot be accepted)"
                                    ));
                                } else {
                                    quarantined.push(format!("{tool} ({changed})"));
                                }
                                Some(json!({
                                    "tool": tool, "changed": changed, "holds_secret": holds_secret,
                                }))
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                listed.insert(name.clone(), usable);
                if !answer.not_passed_on.is_empty() {
                    declaring.push((name.clone(), answer.not_passed_on.clone()));
                }
                if answer.unreadable_lines > 0 {
                    unreadable.push((name.clone(), answer.unreadable_lines));
                }
                reports.push(json!({
                    "name": name, "status": "ok", "revision": revision,
                    "tools": answer.tools, "round_trip_ms": millis(answer.round_trip),
                    "quarantined": held, "listed_on_every_request": every_request,
                    "not_passed_on": answer.not_passed_on,
                    "unreadable_lines": answer.unreadable_lines,
                }));
            }
            Some(Ok(Err(error))) => {
                let lines = error.unreadable_lines();
                let error = said(&error.to_string());
                failed.push(format!("{name}: {error}"));
                reports.push(failed_report(name, &error, lines));
            }
            Some(Err(_)) | None => {
                let error = format!("no answer within {}", took(timeout * 2));
                failed.push(format!("{name}: {error}"));
                reports.push(json!({"name": name, "status": "fail", "error": error}));
            }
        }
    }
    for (name, reason) in &excluded {
        reports.push(json!({"name": name, "status": "excluded", "reason": reason}));
    }
    let details = json!({"servers": reports, "timeout_ms": millis(timeout)});
    let note = [not_passed_on_note(&declaring), unreadable_note(&unreadable)]
        .into_iter()
        .flatten()
        .map(|note| format!("; {note}"))
        .collect::<String>();
    let excluded_text = excluded
        .iter()
        .map(|(name, reason)| format!("`{name}` ({reason})"))
        .collect::<Vec<_>>()
        .join("; ");
    if failed.is_empty() && excluded.is_empty() && quarantined.is_empty() {
        return Check::new(
            "servers",
            Status::Ok,
            format!(
                "{} answered: {}{note}",
                count(names.len(), "server"),
                lines.join(", ")
            ),
        )
        .details(details);
    }
    // What to do about quarantined tools, and about a definition that holds
    // a loaded secret's value, which `accept` refuses to pin.
    let mut accept_fix = "run `callgate tools list` to record the changes, review them with \
                          `callgate tools diff`, and pin what you trust with `callgate tools \
                          accept`"
        .to_owned();
    if held_secret {
        accept_fix.push_str(SECRET_IN_DEFINITION_FIX);
    }
    let held = (!quarantined.is_empty()).then(|| {
        format!(
            "{} quarantined until an operator accepts {}: {}",
            count(quarantined.len(), "tool"),
            if quarantined.len() == 1 { "it" } else { "them" },
            quarantined.join(", ")
        )
    });
    // The servers `[servers]` excluded (CON-006), with their fix.
    let shut_out = (!excluded.is_empty()).then(|| {
        format!(
            "{} excluded by [servers] and not started: {excluded_text}",
            count(excluded.len(), "server")
        )
    });
    let excluded_fix = "change [servers] in the config if an excluded server should run, or \
                        remove the server";
    if failed.is_empty() {
        let answered = if names.is_empty() {
            "no server is allowed".to_owned()
        } else {
            format!(
                "{} answered: {}",
                count(names.len(), "server"),
                lines.join(", ")
            )
        };
        // Both, in one row: the quarantined tools (CON-004) and the
        // excluded servers (CON-006), each with its fix.
        let mut message = format!("{answered}{note}");
        let mut fixes = Vec::new();
        if let Some(held) = &held {
            message.push_str(&format!("; {held}"));
            fixes.push(accept_fix.clone());
        }
        if let Some(shut_out) = &shut_out {
            message.push_str(&format!("; {shut_out}"));
            fixes.push(excluded_fix.to_owned());
        }
        return Check::new("servers", Status::Warn, message)
            .fix(fixes.join("; "))
            .details(details);
    }
    let mut message = format!(
        "{} of {} did not answer: {}{note}",
        failed.len(),
        count(names.len(), "server"),
        failed.join("; ")
    );
    let mut fix = "check each failing server's command or URL and that it runs on its own; \
                   `--timeout` gives slow servers longer"
        .to_owned();
    // The servers that answered still have their quarantined tools listed
    // (criterion 8), with their fix.
    if let Some(held) = held {
        message.push_str(&format!("; {held}"));
        fix.push_str(&format!("; then {accept_fix}"));
    }
    // Excluded servers are reported with their reasons whatever else
    // failed (CON-006, criterion 1).
    if let Some(shut_out) = shut_out {
        message.push_str(&format!("; {shut_out}"));
        fix.push_str(&format!("; {excluded_fix}"));
    }
    Check::new("servers", Status::Fail, message)
        .fix(&fix)
        .details(details)
}

/// Every `secret:` reference of a server is in the configured backend, by
/// name, and so is the journal MAC key wherever `serve` needs it and cannot
/// create it (#179); no value is printed.
fn secrets_check(
    loaded: &Loaded,
    opened: &Result<crate::secrets::Backend, SecretError>,
    read: &Read,
) -> Check {
    let mut wanted: Vec<String> = loaded
        .servers
        .iter()
        .flat_map(ServerConfig::secret_references)
        .map(str::to_owned)
        .collect();
    wanted.sort();
    wanted.dedup();
    let backend = loaded.secrets.backend.clone();
    let keys = host_keys(loaded);
    if wanted.is_empty() && keys.is_empty() {
        return Check::new("secrets", Status::Ok, "no server refers to a secret")
            .details(json!({"backend": backend, "secrets": []}));
    }
    if let Err(error) = opened {
        return Check::new(
            "secrets",
            Status::Fail,
            format!("the `{backend}` secrets backend cannot be opened: {error}"),
        )
        .fix("fix `[secrets]`, or use another backend (keychain, env, file)")
        .details(json!({"backend": backend, "error": error.code()}));
    }
    let mut missing = Vec::new();
    let mut reports = Vec::new();
    // R2 of the architect's review of #293: a short all-digit secret is
    // redacted from every number that holds it. Named, never shown.
    let short: Vec<&String> = wanted
        .iter()
        .filter(|name| {
            read.found.get(*name).is_some_and(|found| {
                found
                    .as_ref()
                    .is_ok_and(|(_, value)| short_numeric(value.expose_secret()))
            })
        })
        .collect();
    for name in &wanted {
        let found = match read.found.get(name) {
            Some(Ok(_)) => Ok(()),
            Some(Err(error)) => Err(error.clone()),
            None => Err(SecretError::unavailable(format!(
                "doctor did not read secret `{name}`"
            ))),
        };
        match found {
            Ok(()) if short.contains(&name) => {
                reports.push(json!({"name": name, "status": "ok", "short_numeric": true}));
            }
            Ok(()) => reports.push(json!({"name": name, "status": "ok"})),
            Err(error) => {
                missing.push(format!("{name} ({})", error.code()));
                reports.push(json!({"name": name, "status": "fail", "error": error.code()}));
            }
        }
    }
    let findings: Vec<(HostKey, KeyFinding)> = keys
        .iter()
        .map(|key| (*key, key_finding(*key, &backend, read)))
        .collect();
    for (_, finding) in &findings {
        reports.push(finding.report.clone());
    }
    let details = json!({"backend": backend, "secrets": reports});
    let key_problems: Vec<(HostKey, String)> = findings
        .iter()
        .filter_map(|(key, finding)| finding.problem.clone().map(|problem| (*key, problem)))
        .collect();
    if missing.is_empty() && key_problems.is_empty() {
        let mut message = if wanted.is_empty() {
            "no server refers to a secret".to_owned()
        } else {
            format!(
                "{} found in the `{backend}` backend: {}",
                count(wanted.len(), "secret"),
                wanted.join(", ")
            )
        };
        for (index, (key, finding)) in findings.iter().enumerate() {
            let HostKey { secret, noun, .. } = key;
            let said = if finding.created_by_serve {
                format!("`serve` creates the {noun} `{secret}` in the keychain at its first start")
            } else if wanted.is_empty() && index == 0 {
                format!("the {noun} `{secret}` is in the `{backend}` backend")
            } else {
                format!("the {noun} `{secret}` too")
            };
            let _ = write!(message, "; {said}");
        }
        if let Some(note) = short_note(&short) {
            return Check::new("secrets", Status::Warn, format!("{message}; {note}"))
                .fix(SHORT_FIX)
                .details(details);
        }
        return Check::new("secrets", Status::Ok, message).details(details);
    }
    let mut problems = Vec::new();
    let mut fixes = Vec::new();
    if !missing.is_empty() {
        problems.push(format!(
            "{} of {} missing from the `{backend}` backend: {}",
            missing.len(),
            count(wanted.len(), "secret"),
            missing.join(", ")
        ));
        fixes.push(match backend.as_str() {
            "env" => "set each missing secret as `CALLGATE_SECRET_<NAME>` in serve's environment"
                .to_owned(),
            "file" => "add each missing secret to the secrets file as a line \
                       `\"<name>\" = \"…\"`, the name in quotes"
                .to_owned(),
            _ => "store each missing secret with `callgate secrets set <NAME>`".to_owned(),
        });
    }
    for (key, problem) in key_problems {
        problems.push(problem);
        fixes.push(format!("create the {}: {}", key.noun, key.how_to(&backend)));
    }
    if let Some(note) = short_note(&short) {
        problems.push(note);
        fixes.push(SHORT_FIX.to_owned());
    }
    Check::new("secrets", Status::Fail, problems.join("; "))
        .fix(fixes.join("; "))
        .details(details)
}

/// An all-digit secret shorter than this is warned about (R2 of the
/// architect's review of #293).
const SHORT_NUMERIC_DIGITS: usize = 8;

const SHORT_FIX: &str = "use a longer secret where the service allows one";

/// Whether `value` is all digits and shorter than [`SHORT_NUMERIC_DIGITS`].
fn short_numeric(value: &str) -> bool {
    !value.is_empty()
        && value.len() < SHORT_NUMERIC_DIGITS
        && value.bytes().all(|b| b.is_ascii_digit())
}

/// What the secrets check says of the short all-digit secrets `names`.
fn short_note(names: &[&String]) -> Option<String> {
    if names.is_empty() {
        return None;
    }
    let names: Vec<String> = names.iter().map(|name| format!("`{name}`")).collect();
    Some(format!(
        "{} all digits and shorter than {SHORT_NUMERIC_DIGITS}: every number in an answer \
         that holds it is redacted, which can turn a number the protocol needs into a string \
         or fail the answer with an error (data.md, \"Redaction\")",
        if names.len() == 1 {
            format!("secret {} is", names[0])
        } else {
            format!("secrets {} are", names.join(", "))
        }
    ))
}

/// What the `secrets` check found for one of `serve`'s own keys.
struct KeyFinding {
    /// Its entry in the check's `details`.
    report: Value,
    /// Why `serve` would stop, if it would.
    problem: Option<String>,
    /// Not there yet, in a backend `serve` creates it in.
    created_by_serve: bool,
}

/// `key` as `serve` will find it in `backend` (#179): there and valid,
/// missing where `serve` can create it (the keychain), or a reason `serve`
/// would stop.
fn key_finding(key: HostKey, backend: &str, read: &Read) -> KeyFinding {
    let HostKey {
        secret: name, noun, ..
    } = key;
    let fail = |problem: String, error: &str| KeyFinding {
        report: json!({"name": name, "status": "fail", "error": error}),
        problem: Some(problem),
        created_by_serve: false,
    };
    let invalid = if key == JOURNAL_MAC {
        "not_a_journal_mac_key"
    } else if key == RESULT_KEY {
        "not_a_result_key"
    } else if key == RESUME_KEY {
        "not_a_resume_key_ring"
    } else {
        "not_an_approval_key_ring"
    };
    match read.found.get(name) {
        Some(Ok((_, value))) => match key.problem(value.expose_secret()) {
            None => KeyFinding {
                report: json!({"name": name, "status": "ok"}),
                problem: None,
                created_by_serve: false,
            },
            Some(problem) => fail(problem, invalid),
        },
        Some(Err(error)) if error.code() == "secret_missing" && backend == "keychain" => {
            KeyFinding {
                report: json!({"name": name, "status": "ok", "created_by_serve": true}),
                problem: None,
                created_by_serve: true,
            }
        }
        Some(Err(error)) if error.code() == "secret_missing" => fail(
            format!(
                "the {noun}, secret `{name}`, is missing from the `{backend}` backend, which \
                 cannot create it, so `serve` would not start"
            ),
            error.code(),
        ),
        Some(Err(error)) => fail(
            format!("the {noun}, secret `{name}`, cannot be read: {error}"),
            error.code(),
        ),
        None => fail(
            format!("doctor did not read the {noun}, secret `{name}`"),
            "backend_unavailable",
        ),
    }
}

/// The tools a `when`-less `[[label]]` entry with a `*` labels with no
/// sink, so that every preset reads them as reads (#346).
#[derive(Debug)]
struct WildcardReads {
    /// The entry's pattern, as written.
    pattern: String,
    /// The listed tools it labels: those no more specific entry labels.
    count: usize,
    /// The names of those whose server does not mark them
    /// `readOnlyHint: true`, redacted, sorted.
    unmarked: Vec<String>,
    /// Whether they are of more than one server.
    servers: usize,
}

/// The most names a warning lists.
const NAMED: usize = 5;

impl WildcardReads {
    fn warning(&self) -> String {
        let mut names = self
            .unmarked
            .iter()
            .take(NAMED)
            .map(|name| format!("`{name}`"))
            .collect::<Vec<_>>()
            .join(", ");
        let rest = self.unmarked.len().saturating_sub(NAMED);
        if rest > 0 {
            names.push_str(&format!(" and {rest} more"));
        }
        let pattern = &self.pattern;
        if self.count == 1 {
            return format!(
                "the entry for `{pattern}` gives no sink label, so the one tool it labels counts \
                 as a read and the presets allow it; its server does not mark it read-only: \
                 {names}"
            );
        }
        let (whose, does) = if self.servers == 1 {
            ("their server", "does")
        } else {
            ("their servers", "do")
        };
        format!(
            "the entry for `{pattern}` gives no sink label, so its {} tools count as reads and \
             the presets allow them; {whose} {does} not mark {} of them read-only: {names}",
            self.count,
            self.unmarked.len()
        )
    }

    /// As `doctor --json`'s policy check lists it in `wildcard_reads`.
    fn json(&self) -> Value {
        json!({
            "pattern": self.pattern,
            "count": self.count,
            "unmarked": self.unmarked.len(),
            "tools": self.unmarked.iter().take(NAMED).collect::<Vec<_>>(),
        })
    }
}

/// #346: each `when`-less entry whose pattern has a `*` and whose labels
/// have no sink, with the tools of `listed` it labels, when its server does
/// not mark at least one of them read-only. Tools are resolved as `serve`
/// resolves them, so a tool with a more specific entry is that entry's.
/// `readOnlyHint` is read whatever `trust_annotations` says: a server that
/// says a tool may write speaks against its own interest. A tool `serve`
/// leaves out of its listing is not in `listed`.
fn wildcard_reads(
    loaded: &Loaded,
    listed: &BTreeMap<String, Vec<rmcp::model::Tool>>,
    secrets: &LoadedSecrets,
) -> Vec<WildcardReads> {
    let labels =
        crate::tool_labels::ToolLabels::new(loaded.labels.clone(), loaded.trusted_servers.clone());
    let mut entries: BTreeMap<String, (WildcardReads, std::collections::BTreeSet<&str>)> =
        BTreeMap::new();
    for (server, tools) in listed {
        for tool in tools {
            let resolved = labels.resolve(server, tool);
            let Some(pattern) = resolved.entry() else {
                continue;
            };
            if !pattern.contains('*') || !resolved.sinks().is_empty() {
                continue;
            }
            let (entry, servers) = entries.entry(pattern.to_owned()).or_insert_with(|| {
                (
                    WildcardReads {
                        pattern: pattern.to_owned(),
                        count: 0,
                        unmarked: Vec::new(),
                        servers: 0,
                    },
                    std::collections::BTreeSet::new(),
                )
            });
            entry.count += 1;
            let read_only = tool
                .annotations
                .as_ref()
                .and_then(|hints| hints.read_only_hint)
                == Some(true);
            if !read_only {
                entry
                    .unmarked
                    .push(secrets.text(&format!("{server}.{}", tool.name)));
                servers.insert(server.as_str());
            }
        }
    }
    entries
        .into_values()
        .filter(|(entry, _)| !entry.unmarked.is_empty())
        .map(|(mut entry, servers)| {
            entry.unmarked.sort();
            entry.servers = servers.len();
            entry
        })
        .collect()
}

/// The policy compiled and each preset is one callgate has (the config
/// check would have failed otherwise, #149); lint: an operator's `allow`
/// rule that matches every tool without a `when`. A preset's rules are
/// gate.md's on purpose (`no-trifecta/base` is such a rule, with the
/// preset's asks beside it), so they are not linted (GAT-006).
fn policy_check(
    loaded: &Loaded,
    listed: &BTreeMap<String, Vec<rmcp::model::Tool>>,
    secrets: &LoadedSecrets,
) -> Check {
    let rules: Vec<Value> = serde_json::from_str(&loaded.policy.canonical()).unwrap_or_default();
    let presets = &loaded.presets;
    let broad: Vec<String> = rules
        .iter()
        .filter(|rule| rule["verdict"] == "allow" && rule["when"].is_null())
        .filter(|rule| {
            !rule["id"]
                .as_str()
                .is_some_and(|id| id.contains(callgate_policy::presets::ID_SEPARATOR))
        })
        .filter(|rule| {
            let tools: Vec<&str> = rule["tools"]
                .as_array()
                .map(|t| t.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            tools.is_empty() || tools.iter().any(|t| *t == "*" || *t == "*.*")
        })
        .filter_map(|rule| rule["id"].as_str().map(str::to_owned))
        .collect();
    let reads = wildcard_reads(loaded, listed, secrets);
    let mut details = json!({
        "rules": rules.len(), "presets": presets, "broad_allows": broad,
    });
    if !reads.is_empty() {
        details["wildcard_reads"] = reads.iter().map(WildcardReads::json).collect();
    }
    let mut warnings = Vec::new();
    let mut fixes = Vec::new();
    for id in &broad {
        warnings.push(format!(
            "rule `{id}` allows every tool without a `when`, so the gate denies nothing"
        ));
    }
    if !broad.is_empty() {
        fixes.push("narrow its `tools`, or give it a `when`".to_owned());
    }
    // #346: a wildcard entry with no sink label, over tools that may write.
    warnings.extend(reads.iter().map(WildcardReads::warning));
    if !reads.is_empty() {
        fixes.push(
            "add the sinks to the entry, give those tools entries of their own, or use `when` \
             if you only meant to add a label"
                .to_owned(),
        );
    }
    // #297 criterion 5: a stdio server whose command, arguments or working
    // directory (callgate's own, which it inherits) lie inside a protected
    // directory would have every call naming its own files refused, and can
    // reach callgate's files besides.
    let cwd = std::env::current_dir().unwrap_or_default();
    let home = crate::config::home();
    let protected = crate::protected::Protected::of(loaded, &cwd, home.as_deref());
    let protected_dirs = protected.dirs_both();
    let works_inside = crate::protected::inside(&cwd, &protected_dirs);
    let inside: Vec<&str> = loaded
        .servers
        .iter()
        .filter(|server| {
            let Some(command) = server.command() else {
                return false;
            };
            works_inside
                || std::iter::once(command.to_path_buf())
                    .chain(
                        server
                            .configured()
                            .args
                            .iter()
                            .map(std::path::PathBuf::from),
                    )
                    .filter(|path| path.is_absolute() || path.components().count() > 1)
                    .any(|path| crate::protected::inside(&cwd.join(path), &protected_dirs))
        })
        .map(|server| server.name())
        .collect();
    for name in &inside {
        warnings.push(format!(
            "server `{name}` runs from inside a protected directory (callgate's journal, \
             secrets or state directory): every call that names a path there is refused"
        ));
    }
    if !inside.is_empty() {
        fixes.push("move the server's program out of callgate's own directories".to_owned());
    }
    // Ruling (B) on #297 and the ruling on #309: a config, journal or
    // secrets file kept in a shared directory (the project's, the home, an
    // ancestor) has only callgate's own files protected there, not the
    // directory; a server with file access can move them about (#313).
    for shared in protected
        .shared
        .iter()
        .filter(|shared| shared.what != "state")
    {
        warnings.push(format!(
            "the {} is kept in `{}`, a directory shared with the project: callgate protects \
             only its own files there, not the directory",
            shared.what,
            shown(&shared.dir, &cwd)
        ));
        fixes.push(match shared.what {
            "config" => "keep the config in callgate's own config directory \
                         (`callgate/callgate.toml` in the user config directory), which is \
                         protected whole"
                .to_owned(),
            "secrets file" => "give the secrets file a directory of its own, such as the \
                               default in the user config directory (`callgate/secrets.toml`)"
                .to_owned(),
            what => format!(
                "give the {what} a directory of its own, such as the default in the user \
                 data directory (`callgate/callgate-journal.db`)"
            ),
        });
    }
    if warnings.is_empty() {
        let message = if presets.is_empty() {
            format!(
                "{} compiled, none that allows everything",
                count(rules.len(), "rule")
            )
        } else {
            format!(
                "{} compiled, with the {} {}, and no `[[rule]]` that allows everything",
                count(rules.len(), "rule"),
                if presets.len() == 1 {
                    "preset"
                } else {
                    "presets"
                },
                presets.join(", ")
            )
        };
        return Check::new("policy", Status::Ok, message).details(details);
    }
    Check::new("policy", Status::Warn, warnings.join("; "))
        .fix(fixes.join("; "))
        .details(details)
}

#[cfg(test)]
mod tests {
    use callgate_journal::{SqliteStore, SuspendedRow, SuspendedStore};

    use super::*;

    /// Ruling 8158447369 on #677: three ways a probe gives no verdict, each
    /// with its own text. Only a worker that is not there is one to look for.
    #[test]
    fn exe_002_a_probe_with_no_verdict_says_which_of_three_it_is() {
        let inconclusive = |confined| ExecError::ProbeInconclusive {
            probe: "vsock",
            confined,
            reason: "Invalid argument (os error 22)".into(),
        };
        let (before, before_fix) = no_verdict("vsock", &inconclusive(false));
        let (under, under_fix) = no_verdict("vsock", &inconclusive(true));
        let (start, start_fix) = no_verdict("vsock", &ExecError::WorkerStart("gone".into()));
        for message in [&before, &under] {
            assert!(message.contains("`vsock`"), "{message}");
            assert!(message.contains("os error 22"), "{message}");
            assert!(message.contains("not tested on this host"), "{message}");
        }
        assert!(before.contains("before the sandbox was on"), "{before}");
        assert!(under.contains("under the sandbox"), "{under}");
        assert!(!under.contains("before the sandbox"), "{under}");
        assert!(start.contains("could not run"), "{start}");
        for fix in [before_fix, under_fix] {
            assert!(fix.starts_with("report it"), "{fix}");
            assert!(!fix.contains("CALLGATE_WORKER"), "{fix}");
        }
        assert!(start_fix.contains("CALLGATE_WORKER"), "{start_fix}");
    }

    /// #346: the warning's words and its `--json` object, by its counts:
    /// one tool, several of one server, several servers, and more than
    /// five unmarked tools.
    #[test]
    fn dx_005_the_wildcard_warning_reads_by_its_counts() {
        let reads = |count, unmarked: &[&str], servers| WildcardReads {
            pattern: "crm.*".to_owned(),
            count,
            unmarked: unmarked.iter().map(|name| (*name).to_owned()).collect(),
            servers,
        };
        assert_eq!(
            reads(1, &["crm.wipe"], 1).warning(),
            "the entry for `crm.*` gives no sink label, so the one tool it labels counts as a \
             read and the presets allow it; its server does not mark it read-only: `crm.wipe`"
        );
        assert_eq!(
            reads(3, &["crm.a", "crm.b"], 1).warning(),
            "the entry for `crm.*` gives no sink label, so its 3 tools count as reads and the \
             presets allow them; their server does not mark 2 of them read-only: `crm.a`, `crm.b`"
        );
        let many = [
            "crm.a", "crm.b", "crm.c", "crm.d", "crm.e", "erp.f", "erp.g",
        ];
        let wide = reads(9, &many, 2);
        assert_eq!(
            wide.warning(),
            "the entry for `crm.*` gives no sink label, so its 9 tools count as reads and the \
             presets allow them; their servers do not mark 7 of them read-only: `crm.a`, \
             `crm.b`, `crm.c`, `crm.d`, `crm.e` and 2 more"
        );
        assert_eq!(
            wide.json(),
            json!({"pattern": "crm.*", "count": 9, "unmarked": 7,
                   "tools": ["crm.a", "crm.b", "crm.c", "crm.d", "crm.e"]})
        );
    }

    /// A config at `dir` whose journal is `dir/journal.db`, with `more`
    /// appended.
    fn stranded_config(dir: &Path, more: &str) -> Loaded {
        let text = format!(
            "version = 1\n\n[journal]\nstore = {store:?}\n\n[[rule]]\nid      = \"all\"\n\
             verdict = \"allow\"\n\n{more}",
            store = format!("sqlite:{}", dir.join("journal.db").display()),
        );
        let path = dir.join("callgate.toml");
        std::fs::write(&path, &text).expect("config");
        config::load(&path, text.as_bytes()).unwrap_or_else(|problems| panic!("{problems:?}"))
    }

    async fn suspend(dir: &Path, run_id: &str) {
        let store = SqliteStore::open(dir.join("journal.db"))
            .await
            .expect("journal");
        let row = SuspendedRow {
            run_id: run_id.to_owned(),
            user: "local".to_owned(),
            approval_id: "apr_1".to_owned(),
            sequence: 1,
            taken: false,
            wall_ms: 1_000,
            claimer: None,
            lease_until_ms: 0,
            live_until_ms: 0,
            holder: None,
            sealed: vec![1],
            answer: None,
            also: Vec::new(),
        };
        store.put_suspended(&row).await.expect("stored");
    }

    /// A2 of the review of #280: a stored run claimed to go on, with no
    /// answer kept past its lease, is an interrupted run, which the config
    /// check names, with `resume_run` as the fix.
    #[tokio::test]
    async fn app_006_doctor_names_interrupted_runs() {
        let dir = tempfile::tempdir().expect("dir");
        let loaded = stranded_config(dir.path(), "[approvals]\nchannels = [\"terminal\"]\n");
        suspend(dir.path(), "run_1").await;
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("journal");
        let claim = callgate_journal::Claim {
            claimer: "srv_a".to_owned(),
            now_ms: 10,
            ..Default::default()
        };
        store
            .take_suspended("run_1", "apr_1", &claim)
            .await
            .expect("claimed")
            .expect("a row");
        let lease = 10 + 1_000 + callgate_journal::LEASE_GRACE_MS;
        assert_eq!(interrupted_runs(&loaded, lease - 1).await, None);
        assert_eq!(interrupted_runs(&loaded, lease).await, Some(1));

        let mut check = Check::new("config", Status::Ok, "./callgate.toml: 0 servers, 1 rule")
            .details(json!({"file": "./callgate.toml"}));
        warn_interrupted(&mut check, 1);
        assert_eq!(check.status, Status::Warn);
        assert!(
            check.message.ends_with(
                "; 1 interrupted run: callgate stopped while they went on after their approval"
            ),
            "{}",
            check.message
        );
        assert!(check.fix.as_deref().expect("fix").contains("resume_run"));
        assert_eq!(check.details["interrupted_runs"], 1);
    }

    /// Finding 1 of the architect's read of #396 at `178378a6`, and its
    /// answer: a script's claimer with no worker in time ends its claim at
    /// once, the row still taken with a lease of 0. It did not stop
    /// mid-way, so the config check does not count it as interrupted, now
    /// or later; a claim past its lease still is counted.
    #[tokio::test]
    async fn app_006_doctor_does_not_count_a_claim_ended_at_once() {
        let dir = tempfile::tempdir().expect("dir");
        let loaded = stranded_config(dir.path(), "[approvals]\nchannels = [\"terminal\"]\n");
        suspend(dir.path(), "run_1").await;
        suspend(dir.path(), "run_2").await;
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("journal");
        let claim = callgate_journal::Claim {
            claimer: "srv_a".to_owned(),
            now_ms: 10,
            ..Default::default()
        };
        let row = store
            .take_suspended("run_1", "apr_1", &claim)
            .await
            .expect("claimed")
            .expect("a row");
        assert!(
            store.end_lease("run_1", &row.held()).await.expect("ended"),
            "the claim was not ended"
        );
        let lease = 10 + 1_000 + callgate_journal::LEASE_GRACE_MS;
        assert_eq!(interrupted_runs(&loaded, lease).await, None);
        assert_eq!(interrupted_runs(&loaded, u64::MAX / 2).await, None);
        store
            .take_suspended("run_2", "apr_1", &claim)
            .await
            .expect("claimed")
            .expect("a row");
        assert_eq!(interrupted_runs(&loaded, lease).await, Some(1));
    }

    /// Q4 on #280: runs suspended while a channel was configured, and a
    /// config that no longer has one, are named by the config check, with
    /// the fix; a config that keeps them resumable is not warned.
    #[tokio::test]
    async fn app_006_doctor_warns_of_suspended_runs_nothing_can_resume() {
        let dir = tempfile::tempdir().expect("dir");
        // No journal yet: nothing to say.
        let none = stranded_config(dir.path(), "");
        assert_eq!(stranded_runs(&none).await, None);
        suspend(dir.path(), "run_1").await;
        suspend(dir.path(), "run_2").await;

        let stranded = stranded_runs(&none).await;
        assert_eq!(stranded, Some((2, "no approval channel configured")));
        let mut check = Check::new("config", Status::Ok, "./callgate.toml: 0 servers, 1 rule")
            .details(json!({"file": "./callgate.toml"}));
        warn_stranded(&mut check, stranded.expect("stranded"));
        assert_eq!(check.status, Status::Warn);
        assert_eq!(
            check.message,
            "./callgate.toml: 0 servers, 1 rule; 2 suspended runs, and no approval channel \
             configured"
        );
        let fix = check.fix.as_deref().expect("a fix");
        for part in [
            "[approvals] channels",
            "callgate runs list --status waiting",
        ] {
            assert!(fix.contains(part), "{part}: {fix}");
        }
        assert_eq!(check.details["suspended_runs"], 2);

        // A failure stays one, and keeps its fix.
        let mut failed = Check::new("config", Status::Fail, "lock").fix("restore the lock");
        warn_stranded(&mut failed, (1, "no approval channel configured"));
        assert_eq!(failed.status, Status::Fail);
        assert!(
            failed
                .message
                .ends_with("; 1 suspended run, and no approval channel configured")
        );
        assert!(
            failed
                .fix
                .as_deref()
                .expect("fix")
                .starts_with("restore the lock; ")
        );

        // A channel in code mode resumes them: no warning.
        let channel = stranded_config(dir.path(), "[approvals]\nchannels = [\"terminal\"]\n");
        assert_eq!(stranded_runs(&channel).await, None);
        // Passthrough offers no `resume_run`, channel or not.
        let passthrough = stranded_config(
            dir.path(),
            "[approvals]\nchannels = [\"terminal\"]\n\n[expose]\nmode = \"passthrough\"\n",
        );
        assert_eq!(
            stranded_runs(&passthrough).await,
            Some((
                2,
                "`[expose] mode` is passthrough, which offers no `resume_run`"
            ))
        );
    }

    /// EXE-005 (C1 of the architect's review of #251; A-7 of its delta
    /// read, the architect's ruling 8043458653): `doctor` reports the pause
    /// the newest `unavailable` record holds, and no more. While its
    /// `until_ms` is ahead of `doctor`'s clock, checks are paused until
    /// then, after its failures, for its reason; once it has passed, they
    /// were paused until then and no script has been checked since. It
    /// does not say `serve` waits, nor that checks work. A later script
    /// that was checked ends the report; one unchecked for another cause
    /// does not; a one-call run is no script, and does not count.
    #[tokio::test]
    async fn exe_005_doctor_says_when_serves_type_check_backs_off() {
        use callgate_journal::{PauseReason, PauseSeen, TypeCheckPause};
        let dir = tempfile::tempdir().expect("dir");
        let loaded = stranded_config(dir.path(), "");
        // No journal yet: nothing to say.
        assert_eq!(type_check_pause(&loaded).await, None);
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_1", "python").mode("code"),
        )
        .await;
        type_check_paused(
            dir.path(),
            "run_1",
            TypeCheckPause {
                failures: 3,
                reason: PauseReason::StartFailed,
                left_ms: 10_000,
            },
        )
        .await;
        started(
            dir.path(),
            callgate_journal::RunRecord::without_script("run_direct").mode("direct"),
        )
        .await;
        let pause = type_check_pause(&loaded).await.expect("the pause is seen");
        assert_eq!(pause.run_id, "run_1");
        assert_eq!(pause.failures, Some(3));
        assert_eq!(pause.reason.as_deref(), Some("start_failed"));
        assert!(!pause.checked_since);
        let until = pause.until_ms.expect("until_ms");
        let until_text = crate::runs::rfc3339(until).expect("a time");

        // Before `until_ms`: paused, with the record's failures and reason.
        let mut check = Check::new("sandbox", Status::Ok, "a worker started in 5 ms")
            .details(json!({"worker": "/bin/callgate-worker"}));
        warn_type_check_pause(&mut check, &pause, until - 1);
        assert_eq!(check.status, Status::Warn);
        assert_eq!(
            check.message,
            format!(
                "a worker started in 5 ms; serve's type check: checks are paused until \
                 {until_text} after 3 failures (start_failed)"
            )
        );
        let fix = check.fix.as_deref().expect("a fix");
        assert!(fix.contains("serve's log"), "{fix}");
        assert!(
            !fix.contains("tries again") && !fix.contains("waits"),
            "{fix}"
        );
        assert_eq!(check.details["type_check_backoff_run"], "run_1");
        assert_eq!(
            check.details["type_check_pause"],
            json!({"failures": 3, "reason": "start_failed", "until_ms": until})
        );

        // After it: they were paused, and no script has been checked since.
        let mut later = Check::new("sandbox", Status::Ok, "a worker started in 5 ms");
        warn_type_check_pause(&mut later, &pause, until + 1);
        assert_eq!(later.status, Status::Warn);
        assert_eq!(
            later.message,
            format!(
                "a worker started in 5 ms; serve's type check: checks were paused until \
                 {until_text}; no script has been checked since"
            )
        );

        // A record from before the pause was recorded supports less.
        let bare = PauseSeen {
            run_id: "run_0".into(),
            failures: None,
            reason: None,
            until_ms: None,
            checked_since: false,
        };
        let mut old = Check::new("sandbox", Status::Ok, "a worker started in 5 ms");
        warn_type_check_pause(&mut old, &bare, until);
        assert_eq!(
            old.message,
            "a worker started in 5 ms; serve's type check: checks were paused; no script has \
             been checked since"
        );

        // A failure stays one.
        let mut failed = Check::new("sandbox", Status::Fail, "no Landlock").fix("use Linux 5.13");
        warn_type_check_pause(&mut failed, &pause, until - 1);
        assert_eq!(failed.status, Status::Fail);
        assert!(
            failed
                .fix
                .as_deref()
                .expect("fix")
                .starts_with("use Linux 5.13; ")
        );

        // A script unchecked for another cause ends nothing: none has been
        // checked since.
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_2", "python").mode("code"),
        )
        .await;
        type_check_skipped(dir.path(), "run_2", "timeout").await;
        assert_eq!(
            type_check_pause(&loaded).await.map(|pause| pause.run_id),
            Some("run_1".to_owned())
        );
        // A script checked after it ends the report.
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_3", "python").mode("code"),
        )
        .await;
        assert_eq!(type_check_pause(&loaded).await, None);
    }

    /// D-3 of the delta read of #251: a script checked but for the
    /// sections the checker left out was checked, so it ends the report of
    /// a pause before it, though its run has a `type_check` record.
    #[tokio::test]
    async fn exe_005_a_partly_checked_script_ends_the_pause_report() {
        let dir = tempfile::tempdir().expect("dir");
        let loaded = stranded_config(dir.path(), "");
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_1", "python").mode("code"),
        )
        .await;
        type_check_paused(
            dir.path(),
            "run_1",
            callgate_journal::TypeCheckPause {
                failures: 3,
                reason: callgate_journal::PauseReason::Budget,
                left_ms: 10_000,
            },
        )
        .await;
        assert!(type_check_pause(&loaded).await.is_some());
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_2", "python").mode("code"),
        )
        .await;
        let store = SqliteStore::open(dir.path().join("journal.db"))
            .await
            .expect("journal");
        let journal = callgate_journal::Journal::new(
            std::sync::Arc::new(store),
            callgate_journal::JournalConfig::default(),
        );
        journal
            .type_check_left_out("run_2", &["json".to_owned()])
            .await;
        journal.flush().await.expect("flushed");
        assert_eq!(type_check_pause(&loaded).await, None);
    }

    /// Journals that run `run_id`'s script ran unchecked while checks were
    /// paused, with `pause`.
    async fn type_check_paused(dir: &Path, run_id: &str, pause: callgate_journal::TypeCheckPause) {
        let store = SqliteStore::open(dir.join("journal.db"))
            .await
            .expect("journal");
        let journal = callgate_journal::Journal::new(
            std::sync::Arc::new(store),
            callgate_journal::JournalConfig::default(),
        );
        journal.type_check_paused(run_id, pause).await;
        journal.flush().await.expect("flushed");
    }

    /// Journals that run `run_id`'s script ran unchecked, for `cause`.
    async fn type_check_skipped(dir: &Path, run_id: &str, cause: &'static str) {
        let store = SqliteStore::open(dir.join("journal.db"))
            .await
            .expect("journal");
        let journal = callgate_journal::Journal::new(
            std::sync::Arc::new(store),
            callgate_journal::JournalConfig::default(),
        );
        journal.type_check_skipped(run_id, cause).await;
        journal.flush().await.expect("flushed");
    }

    /// Journals run `run`'s start in the journal at `dir`, as `serve` does
    /// before it stores a run.
    async fn started(dir: &Path, run: callgate_journal::RunRecord) {
        let store = SqliteStore::open(dir.join("journal.db"))
            .await
            .expect("journal");
        let journal = callgate_journal::Journal::new(
            std::sync::Arc::new(store),
            callgate_journal::JournalConfig::default(),
        );
        journal.run_started(run).await;
        journal.flush().await.expect("flushed");
    }

    /// The architect's ruling on #396 (#390): in passthrough with a
    /// channel, a stored script run cannot be continued (no `resume_run`,
    /// no `execute_code`), and a stored one-call run can, by making the same
    /// call again. Only the script run is stranded: `doctor` counts it
    /// alone and names it a script run. With no channel nothing is kept to
    /// continue either kind, and every stored run is counted, as runs.
    #[tokio::test]
    async fn app_002_doctor_in_passthrough_counts_only_script_runs_as_stranded() {
        let dir = tempfile::tempdir().expect("dir");
        let passthrough = stranded_config(
            dir.path(),
            "[approvals]\nchannels = [\"terminal\"]\n\n[expose]\nmode = \"passthrough\"\n",
        );
        started(
            dir.path(),
            callgate_journal::RunRecord::new("run_script", "python").mode("code"),
        )
        .await;
        started(
            dir.path(),
            callgate_journal::RunRecord::without_script("run_direct").mode("direct"),
        )
        .await;
        started(
            dir.path(),
            callgate_journal::RunRecord::without_script("run_passthrough").mode("passthrough"),
        )
        .await;
        for run_id in ["run_script", "run_direct", "run_passthrough"] {
            suspend(dir.path(), run_id).await;
        }

        let stranded = stranded_runs(&passthrough).await;
        assert_eq!(
            stranded,
            Some((
                1,
                "`[expose] mode` is passthrough, which offers no `resume_run`"
            ))
        );
        let mut check = Check::new("config", Status::Ok, "./callgate.toml: 0 servers, 1 rule")
            .details(json!({"file": "./callgate.toml"}));
        warn_stranded(&mut check, stranded.expect("stranded"));
        assert_eq!(check.status, Status::Warn);
        assert_eq!(
            check.message,
            "./callgate.toml: 0 servers, 1 rule; 1 suspended script run, and `[expose] mode` is \
             passthrough, which offers no `resume_run`"
        );
        assert_eq!(check.details["suspended_runs"], 1);

        let none = stranded_config(dir.path(), "[expose]\nmode = \"passthrough\"\n");
        assert_eq!(
            stranded_runs(&none).await,
            Some((3, "no approval channel configured"))
        );
    }

    /// R2 of the architect's review of #293: a short all-digit secret is
    /// named, never shown.
    #[test]
    fn crd_003_a_short_all_digit_secret_is_named_never_shown() {
        for value in ["1234", "0042", "1234567"] {
            assert!(short_numeric(value), "{value}");
        }
        for value in ["12345678", "12a4", "", "-123"] {
            assert!(!short_numeric(value), "{value}");
        }
        assert_eq!(short_note(&[]), None);
        let pin = "pin".to_owned();
        let note = short_note(&[&pin]).expect("a note");
        assert!(note.starts_with("secret `pin` is all digits"), "{note}");
        let other = "code".to_owned();
        let both = short_note(&[&pin, &other]).expect("a note");
        assert!(both.starts_with("secrets `pin`, `code` are"), "{both}");
    }

    #[test]
    fn dx_005_paths_are_shown_relative_to_the_current_directory() {
        let cwd = Path::new("/work/project");
        assert_eq!(
            shown(Path::new("/work/project/callgate.toml"), cwd),
            "./callgate.toml"
        );
        assert_eq!(
            shown(Path::new("/home/u/.config/callgate/callgate.toml"), cwd),
            "/home/u/.config/callgate/callgate.toml"
        );
    }

    /// #381 (the architect's ruling 8110163100): the `servers` check's note
    /// on what servers declare that callgate does not pass on, by its
    /// counts: no server, one capability, two, all three, five servers
    /// named, and a sixth and a seventh counted, not named.
    #[test]
    fn gat_001_the_note_on_what_is_not_passed_on_names_at_most_five_servers() {
        let declaring = |names: &[&str], what: &[&'static str]| {
            names
                .iter()
                .map(|name| ((*name).to_owned(), what.to_vec()))
                .collect::<Vec<_>>()
        };
        assert_eq!(not_passed_on_note(&[]), None);
        assert_eq!(
            not_passed_on_note(&declaring(&["docs"], &["prompts"])).as_deref(),
            Some("`docs` declares prompts, which callgate does not pass on")
        );
        assert_eq!(
            not_passed_on_note(&declaring(&["docs"], &["resources", "prompts"])).as_deref(),
            Some("`docs` declares resources and prompts, which callgate does not pass on")
        );
        assert_eq!(
            not_passed_on_note(&declaring(&["library"], &callgate_mcp::NOT_PASSED_ON)).as_deref(),
            Some(
                "`library` declares resources, prompts and completions, which callgate does \
                 not pass on"
            )
        );
        let five = ["a", "b", "c", "d", "e"];
        let named = five
            .map(|name| format!("`{name}` declares resources, which callgate does not pass on"))
            .join("; ");
        assert_eq!(
            not_passed_on_note(&declaring(&five, &["resources"])),
            Some(named.clone())
        );
        assert_eq!(
            not_passed_on_note(&declaring(&["a", "b", "c", "d", "e", "f"], &["resources"])),
            Some(format!(
                "{named}; 1 more server declares resources, prompts or completions, which \
                 callgate does not pass on"
            ))
        );
        assert_eq!(
            not_passed_on_note(&declaring(
                &["a", "b", "c", "d", "e", "f", "g"],
                &["resources"]
            )),
            Some(format!(
                "{named}; 2 more servers declare resources, prompts or completions, which \
                 callgate does not pass on"
            ))
        );
    }

    #[test]
    fn dx_005_a_check_s_json_has_a_fix_only_when_it_has_one() {
        let ok = Check::new("config", Status::Ok, "fine").json();
        assert!(ok.get("fix").is_none(), "{ok}");
        assert_eq!(ok["details"], json!({}));
        let warn = Check::new("policy", Status::Warn, "broad")
            .fix("narrow it")
            .json();
        assert_eq!(warn["fix"], "narrow it");
        assert_eq!(Status::Skip.as_str(), "skip");
    }

    /// #453, rule 8 of the architect's 8244720795: `doctor`'s `servers` line
    /// names each server that wrote lines callgate could not read, with its
    /// count, as a note: at most five, then how many more. None when no
    /// server did.
    #[test]
    fn tru_002_doctor_notes_the_servers_that_wrote_unreadable_lines() {
        assert_eq!(unreadable_note(&[]), None);
        assert_eq!(
            unreadable_note(&[("svc".into(), 1)]).as_deref(),
            Some(
                "`svc` wrote 1 line callgate could not read (not JSON, cut short, or a byte that \
                 is not UTF-8), and dropped"
            )
        );
        assert_eq!(
            unreadable_note(&[("a".into(), 2), ("b".into(), 30)]).as_deref(),
            Some(
                "`a` wrote 2 lines, `b` wrote 30 lines callgate could not read (not JSON, cut \
                 short, or a byte that is not UTF-8), and dropped"
            )
        );
        let six: Vec<(String, u64)> = ["a", "b", "c", "d", "e", "f"]
            .iter()
            .map(|name| ((*name).to_owned(), 1))
            .collect();
        let note = unreadable_note(&six).expect("a note");
        assert!(
            note.contains("`e` wrote 1 line, 1 more server wrote such lines"),
            "{note}"
        );
        assert!(!note.contains("`f`"), "{note}");
    }

    /// #453, point 3 of the architect's 8245698866 on #782: `doctor`'s entry
    /// for a server that failed carries `unreadable_lines` when callgate
    /// could not read some of the lines it wrote, as an answered server's
    /// does; otherwise it is as it was.
    #[test]
    fn tru_002_doctor_gives_a_failed_servers_unreadable_lines() {
        assert_eq!(
            failed_report("svc", "it did not answer within 3 s", 0),
            json!({"name": "svc", "status": "fail", "error": "it did not answer within 3 s"})
        );
        assert_eq!(
            failed_report("svc", "it did not answer within 3 s", 2),
            json!({"name": "svc", "status": "fail", "error": "it did not answer within 3 s",
                   "unreadable_lines": 2})
        );
    }
}
