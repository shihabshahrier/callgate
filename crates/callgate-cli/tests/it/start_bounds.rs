//! #441: every step of `serve`'s start that waits on something outside the
//! process is bounded and named.
//!
//! `serve --stdio` reads its first request only after its start has
//! returned, so a step that never returns leaves a client with a server that
//! never answers `initialize`. Each such step has a limit (runtime.md,
//! "Serve's start"): the secrets backend, the journal, the schema worker and
//! the sweep of stored runs refused meanwhile. A test hook
//! (`CALLGATE_TEST_START_HOLD`, test-hooks builds only) holds one step after
//! its work, and `CALLGATE_TEST_START_LIMIT_MS` gives every step a limit
//! short enough for a test. `serve` must exit non-zero with one line that
//! names the step and the limit, and leave no process it started.
//!
//! The tests read `/proc`, so they run on Linux only, as `isolation.rs`'s
//! do.
//!
//! A normal start logs each step with its duration at `debug`, and a start
//! slower than 5 s says so at `info`, naming its slowest step.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// The limit every step gets in the held tests, and how it is said.
const LIMIT_MS: u64 = 3_000;
const LIMIT_SAID: &str = "3 s";

/// Each step: its key (the hook's and the logs' name for it) and how the
/// exit line names it.
const STEPS: [(&str, &str); 4] = [
    ("secrets", "the secrets backend"),
    ("journal", "the journal"),
    ("schema_worker", "the schema worker"),
    ("sweep", "the sweep of stored runs"),
];

/// A config in code mode (so the start warms script workers and sweeps
/// stored runs) with its journal in `dir`.
fn config(dir: &Path) {
    let text = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &text);
}

/// `callgate serve --stdio` in `dir`, with nothing of this process's
/// environment but `PATH`.
fn serve(dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

/// Every process descended from `pid`, by each process's parent in
/// `/proc/<n>/stat`.
fn descendants(pid: u32) -> Vec<u32> {
    let parents: Vec<(u32, u32)> = std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| {
            let child: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).ok()?;
            let after = &stat[stat.rfind(')')? + 1..];
            let parent = after.split_whitespace().nth(1)?.parse().ok()?;
            Some((child, parent))
        })
        .collect();
    let mut found = vec![pid];
    let mut index = 0;
    while index < found.len() {
        let parent = found[index];
        found.extend(
            parents
                .iter()
                .filter(|(_, p)| *p == parent)
                .map(|(child, _)| *child),
        );
        index += 1;
    }
    found.remove(0);
    found
}

/// A program for `serve` to start in place of its worker `name`: it adds
/// its pid to `pids` and becomes the real worker, under that pid.
fn noting(dir: &Path, name: &str, pids: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let real = Path::new(env!("CARGO_BIN_EXE_callgate")).with_file_name(name);
    let noting = dir.join(format!("noting-{name}"));
    let script = format!(
        "#!/bin/sh\necho $$ >> '{}'\nexec '{}' \"$@\"\n",
        pids.display(),
        real.display()
    );
    std::fs::write(&noting, script).expect("the noting worker");
    std::fs::set_permissions(&noting, std::fs::Permissions::from_mode(0o755)).expect("its mode");
    noting
}

/// The pids in `pids`, one for each worker [`noting`] became; none when no
/// such worker started.
fn noted(pids: &Path) -> Vec<u32> {
    std::fs::read_to_string(pids)
        .unwrap_or_default()
        .lines()
        .map(|pid| pid.parse().expect("a pid"))
        .collect()
}

/// Whether `pid` still runs: present in `/proc` and not a zombie.
fn runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| {
        stat.rfind(')')
            .and_then(|end| stat[end + 1..].split_whitespace().next())
            .is_some_and(|state| state != "Z")
    })
}

/// Everything `child` writes to stderr until it closes, within 10 s.
async fn stderr_of(child: &mut tokio::process::Child) -> String {
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ =
            tokio::time::timeout(Duration::from_secs(10), stderr.read_to_string(&mut said)).await;
    }
    said
}

/// `serve` with `step` held past its limit: the exit, its line, and no
/// process left of those `serve` had started when the step was held.
async fn held_past_its_limit(step: &str, named: &str) {
    held_in(Setup::Plain, step, named).await;
}

/// The configs a start is held in.
#[derive(Clone, Copy, Debug)]
enum Setup {
    /// Code mode, no secrets backend ([`config`]).
    Plain,
    /// Code mode with the `env` backend, approval channels (MCP and the
    /// callback) and a journal redaction: every call of the secrets step
    /// is made.
    Keyed,
    /// Passthrough with an approval channel: its own sweep at start.
    Passthrough,
}

/// Callgate's keys and the callback's secret, for the `env` backend.
const KEYS: [(&str, &str); 5] = [
    (
        "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
        "YXBwcm92YWwta2V5LWFwcC0wMDUtdGVzdC1rZXktMzI=",
    ),
    (
        "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
        "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
    ),
    (
        "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
        "cmVzdWx0LWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=",
    ),
    (
        "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
        "cmVzdW1lLWtleS1hcHAtMDA1LXRlc3RzLTMyLWJ5dGU=",
    ),
    (
        "CALLGATE_SECRET_APPROVALS_CALLBACK",
        "cb-secret-441-7f3e9a1c2b4d6e8f",
    ),
];

/// A config with the `env` backend and approval `channels` in `mode`,
/// with the callback's settings when `channels` lists it.
fn keyed_config(dir: &Path, mode: &str, channels: &str) {
    let callback = if channels.contains("callback") {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .expect("a free port")
            .port();
        format!(
            "\n[approvals.callback]\nurl = \"http://127.0.0.1:9/approvals\"\n\
             listen = \"127.0.0.1:{port}\"\nsecret = \"secret:approvals-callback\"\n"
        )
    } else {
        String::new()
    };
    let text = format!(
        "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\
         redact = [\"args.order\"]\n\n[secrets]\nbackend = \"env\"\n\n[approvals]\n\
         channels = {channels}\n{callback}",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &text);
}

/// `serve` in `setup` with `hold` (a step, or `<step>:<site>`) held past
/// its limit: the exit, its line, and no process left of those `serve`
/// had started by its exit.
///
/// While the `schema_worker` and `sweep` steps are held, `serve` holds one
/// schema worker, `ready` before either hold begins. In code mode it also
/// starts, beside the sweep, the script workers and the type checker;
/// passthrough starts neither. Each of them writes its pid down as it
/// starts ([`noting`]), so this test knows it however late it looks (#634,
/// #658): the step's limit counts its work and not its hold alone, and on a
/// loaded machine `serve` can have ended them, and itself, before this
/// test's first look.
async fn held_in(setup: Setup, hold: &str, named: &str) {
    let step = hold.split(':').next().unwrap_or(hold);
    let dir = tempfile::tempdir().expect("dir");
    match setup {
        Setup::Plain => config(dir.path()),
        Setup::Keyed => keyed_config(dir.path(), "code", "[\"mcp\", \"callback\"]"),
        Setup::Passthrough => keyed_config(dir.path(), "passthrough", "[\"mcp\"]"),
    }
    let held: PathBuf = dir.path().join("held");
    let schema_workers = dir.path().join("schema-workers");
    let script_workers = dir.path().join("script-workers");
    let checkers = dir.path().join("checkers");
    let mut command = serve(dir.path());
    if !matches!(setup, Setup::Plain) {
        command.envs(KEYS);
    }
    let mut child = command
        .env("CALLGATE_TEST_START_HOLD", hold)
        .env("CALLGATE_TEST_START_HELD", &held)
        .env("CALLGATE_TEST_START_LIMIT_MS", LIMIT_MS.to_string())
        .env(
            "CALLGATE_SCHEMA_WORKER",
            noting(dir.path(), "callgate-schema-worker", &schema_workers),
        )
        .env(
            "CALLGATE_WORKER",
            noting(dir.path(), "callgate-worker", &script_workers),
        )
        .env(
            "CALLGATE_TYPECHECK",
            noting(dir.path(), "callgate-typecheck", &checkers),
        )
        .spawn()
        .expect("start serve");
    let pid = child.id().expect("serve's pid");
    let began = Instant::now();
    while !held.exists() {
        if let Ok(Some(status)) = child.try_wait() {
            let said = stderr_of(&mut child).await;
            panic!("serve ended ({status}) before {step} was held: {said}");
        }
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "{step} was never held"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let held_at = Instant::now();
    let mut started = descendants(pid);
    // By code mode's sweep, the script workers are warmed beside the schema
    // worker; passthrough warms none.
    let sweep_checked = step == "sweep" && !matches!(setup, Setup::Passthrough);
    // What `serve` starts, read until it exits: workers start in spawned
    // tasks, after the hold has begun (the architect's read of #562).
    let exit_by = held_at + Duration::from_millis(LIMIT_MS) + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        assert!(
            Instant::now() < exit_by,
            "serve did not exit with {step} held past its limit"
        );
        for pid in descendants(pid) {
            if !started.contains(&pid) {
                started.push(pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let ended = held_at.elapsed();
    let said = stderr_of(&mut child).await;
    assert!(!status.success(), "{step}: {status}: {said}");
    assert!(
        ended < Duration::from_millis(LIMIT_MS) + Duration::from_secs(30),
        "{step}: serve took {ended:?} to exit"
    );
    // One line names the step and its limit.
    let lines: Vec<&str> = said.lines().filter(|line| line.contains(named)).collect();
    assert_eq!(lines.len(), 1, "{step}: {said}");
    assert!(lines[0].contains(LIMIT_SAID), "{step}: {said}");
    assert!(lines[0].contains("limit"), "{step}: {said}");
    if let Some((_, site)) = hold.split_once(':') {
        assert!(lines[0].contains(&format!("(at {site})")), "{hold}: {said}");
    }
    // The check below must know each kind `serve` had started by then, or
    // it shows nothing for that kind.
    let schema_workers = noted(&schema_workers);
    let script_workers = noted(&script_workers);
    let checkers = noted(&checkers);
    if matches!(step, "schema_worker" | "sweep") {
        assert_eq!(
            schema_workers.len(),
            1,
            "{step}: serve started other than one schema worker: {schema_workers:?}"
        );
    }
    if sweep_checked {
        assert!(
            !script_workers.is_empty(),
            "{step}: serve started no script worker"
        );
        assert!(
            !checkers.is_empty(),
            "{step}: serve started no type checker"
        );
    }
    for pid in [schema_workers, script_workers, checkers].concat() {
        if !started.contains(&pid) {
            started.push(pid);
        }
    }
    // Nothing `serve` had started outlives it.
    let gone_by = Instant::now() + Duration::from_secs(10);
    let mut left: Vec<u32> = started.clone();
    while !left.is_empty() && Instant::now() < gone_by {
        left.retain(|pid| runs(*pid));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        left.is_empty(),
        "{step}: processes serve started outlived it: {left:?} of {started:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_secrets_backend_that_does_not_answer_ends_the_start_naming_it() {
    held_past_its_limit(STEPS[0].0, STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_journal_that_does_not_open_ends_the_start_naming_it() {
    held_past_its_limit(STEPS[1].0, STEPS[1].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_schema_worker_that_does_not_start_ends_the_start_naming_it() {
    held_past_its_limit(STEPS[2].0, STEPS[2].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_sweep_at_start_that_does_not_end_ends_the_start_naming_it() {
    held_past_its_limit(STEPS[3].0, STEPS[3].1).await;
}

// Every bounded call of a step, past its first, held once (X1 of the
// tester's read of #562): a later call left unbounded fails here.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_approval_key_held_ends_the_start_naming_it() {
    held_in(Setup::Keyed, "secrets:approval_key", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_telemetry_secrets_held_end_the_start_naming_them() {
    held_in(Setup::Plain, "secrets:telemetry", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_journal_mac_key_held_ends_the_start_naming_it() {
    held_in(Setup::Keyed, "secrets:journal_mac_key", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_result_key_held_ends_the_start_naming_it() {
    held_in(Setup::Keyed, "secrets:result_key", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_resume_key_held_ends_the_start_naming_it() {
    held_in(Setup::Keyed, "secrets:resume_key", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_callbacks_secret_held_ends_the_start_naming_it() {
    held_in(Setup::Keyed, "secrets:callback_secret", STEPS[0].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_locks_pins_held_end_the_start_naming_them() {
    held_in(Setup::Plain, "journal:pins", STEPS[1].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_sweep_of_ended_grants_held_ends_the_start_naming_it() {
    held_in(Setup::Plain, "journal:grants", STEPS[1].1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_the_passthrough_sweep_held_ends_the_start_naming_it() {
    held_in(Setup::Passthrough, "sweep:passthrough", STEPS[3].1).await;
}

// R2 of the architect's read of #562: the journal's move waits for the
// lock `<journal>.lock`. While another process holds it, the wait is the
// journal step's, so the start ends at the journal's limit, with nothing
// blocked; no hook holds anything here.

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_journal_lock_another_process_holds_ends_the_start_at_the_journals_limit() {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let dir = tempfile::tempdir().expect("dir");
    // The default journal, with the one from before its rename still there.
    callgate_testkit::home::write_config(
        &dir.path().join("callgate.toml"),
        "version = 1\n\n[expose]\nmode = \"code\"\n",
    );
    let data = dir.path().join(".local/share/callgate");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&data)
        .expect("the data directory");
    let private = |path: &Path| {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)
            .expect("a private file")
    };
    drop(private(&data.join("journal.db")));
    // This process holds the lock, as a second `serve` moving it would.
    let lock = private(&data.join("callgate-journal.db.lock"));
    lock.lock().expect("lock");
    let mut child = serve(dir.path())
        .env("CALLGATE_TEST_START_LIMIT_MS", LIMIT_MS.to_string())
        .spawn()
        .expect("start serve");
    let status = tokio::time::timeout(
        Duration::from_millis(LIMIT_MS) + Duration::from_secs(30),
        child.wait(),
    )
    .await
    .unwrap_or_else(|_| panic!("serve did not end at the journal's limit while the lock was held"))
    .expect("wait");
    let said = stderr_of(&mut child).await;
    drop(lock);
    assert!(!status.success(), "{status}: {said}");
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| line.contains(STEPS[1].1))
        .collect();
    assert_eq!(lines.len(), 1, "{said}");
    assert!(
        lines[0].contains(LIMIT_SAID) && lines[0].contains("limit"),
        "{said}"
    );
    // The old journal is where it was: nothing was moved under the lock.
    assert!(data.join("journal.db").exists(), "the old journal moved");
}

// The architect's read of #562: R1, a step's limit is the whole step's;
// and a step whose real work blocks, with no hook holding it.

/// `serve` in `dir` with `env` and every limit at [`LIMIT_MS`]: its exit
/// status and stderr, within the limit and 30 s.
async fn ended_with(dir: &Path, env: &[(&str, &str)]) -> (std::process::ExitStatus, String) {
    let mut command = serve(dir);
    command.env("CALLGATE_TEST_START_LIMIT_MS", LIMIT_MS.to_string());
    for (name, value) in env {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("start serve");
    let status = tokio::time::timeout(
        Duration::from_millis(LIMIT_MS) + Duration::from_secs(30),
        child.wait(),
    )
    .await
    .unwrap_or_else(|_| panic!("serve did not end within its limit"))
    .expect("wait");
    let said = stderr_of(&mut child).await;
    (status, said)
}

/// The one line of `said` that names `named`, which must say the limit.
fn the_line<'a>(said: &'a str, named: &str) -> &'a str {
    let lines: Vec<&str> = said.lines().filter(|line| line.contains(named)).collect();
    assert_eq!(lines.len(), 1, "{said}");
    assert!(
        lines[0].contains(LIMIT_SAID) && lines[0].contains("limit"),
        "{said}"
    );
    lines[0]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_two_parts_of_one_step_that_together_pass_its_limit_end_the_start() {
    // R1: the journal's store and its pins, each held 2 s, under a limit of
    // 3 s for the step: neither passes it alone, together they do.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let (status, said) = ended_with(
        dir.path(),
        &[
            ("CALLGATE_TEST_START_HOLD", "journal:store,journal:pins"),
            ("CALLGATE_TEST_START_HOLD_MS", "2000"),
        ],
    )
    .await;
    assert!(!status.success(), "{status}: {said}");
    let line = the_line(&said, STEPS[1].1);
    assert!(line.contains("(at pins)"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_three_parts_of_one_step_add_up_to_its_limit() {
    // R1, every part counted: the journal's store, pins and grants, each
    // held 1.2 s under the step's 3 s. The first two take 2.4 s, so the
    // third has 0.6 s left and ends the start; a step that stopped adding
    // its parts' times after the second would let the third through.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let (status, said) = ended_with(
        dir.path(),
        &[
            (
                "CALLGATE_TEST_START_HOLD",
                "journal:store,journal:pins,journal:grants",
            ),
            ("CALLGATE_TEST_START_HOLD_MS", "1200"),
        ],
    )
    .await;
    assert!(!status.success(), "{status}: {said}");
    let line = the_line(&said, STEPS[1].1);
    assert!(line.contains("(at grants)"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_schema_worker_that_never_says_ready_ends_the_start_at_its_limit() {
    // A worker that never says ready, under a step limit of 3 s, below the
    // worker's own 10 s ready limit: the step's limit ends it, with no hook.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let silent = dir.path().join("silent-schema-worker");
    std::fs::write(&silent, "#!/bin/sh\nexec sleep 600\n").expect("write");
    std::fs::set_permissions(
        &silent,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .expect("chmod");
    let (status, said) = ended_with(
        dir.path(),
        &[("CALLGATE_SCHEMA_WORKER", silent.to_str().expect("utf-8"))],
    )
    .await;
    assert!(!status.success(), "{status}: {said}");
    the_line(&said, STEPS[2].1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_keychain_that_never_answers_ends_the_start_at_its_limit() {
    // The keychain's own open blocks (`CALLGATE_TEST_KEYCHAIN=hang`): it
    // runs on a blocking thread, so the secrets step's limit ends the
    // start, and the line says what a person can do.
    let dir = tempfile::tempdir().expect("dir");
    keyed_config(dir.path(), "code", "[\"mcp\"]");
    let text = std::fs::read_to_string(dir.path().join("callgate.toml")).expect("config");
    std::fs::write(
        dir.path().join("callgate.toml"),
        text.replace("backend = \"env\"", "backend = \"keychain\""),
    )
    .expect("config");
    let (status, said) = ended_with(dir.path(), &[("CALLGATE_TEST_KEYCHAIN", "hang")]).await;
    assert!(!status.success(), "{status}: {said}");
    let line = the_line(&said, STEPS[0].1);
    assert!(line.contains("(at open)"), "{said}");
    assert!(line.contains("unlock it and start again"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_fast_start_says_nothing_at_info_of_its_steps() {
    let said = started(&[]).await;
    assert!(!said.contains("serve's start was slow"), "{said}");
    assert!(
        !said
            .lines()
            .any(|line| line.contains("INFO") && line.contains("slowest=")),
        "{said}"
    );
}

/// `serve` started with `CALLGATE_LOG` at `debug` for callgate, and the
/// hook's `extra`; its stderr once it has started, then it is ended by
/// closing its stdin.
async fn started(extra: &[(&str, &str)]) -> String {
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let mut command = serve(dir.path());
    command.env("CALLGATE_LOG", "callgate=debug");
    for (name, value) in extra {
        command.env(name, value);
    }
    let mut child = command.spawn().expect("start serve");
    let mut stderr = child.stderr.take().expect("stderr");
    let mut said = String::new();
    let began = Instant::now();
    let mut buffer = [0u8; 4096];
    while !said.contains("callgate serve started") {
        assert!(
            began.elapsed() < Duration::from_secs(120),
            "serve did not start: {said}"
        );
        let read = tokio::time::timeout(Duration::from_secs(1), stderr.read(&mut buffer)).await;
        match read {
            Ok(Ok(0)) => panic!("serve ended before it started: {said}"),
            Ok(Ok(n)) => said.push_str(&String::from_utf8_lossy(&buffer[..n])),
            Ok(Err(error)) => panic!("stderr: {error}"),
            Err(_) => {}
        }
    }
    drop(child.stdin.take());
    let _ = tokio::time::timeout(Duration::from_secs(30), child.wait()).await;
    let _ = tokio::time::timeout(Duration::from_secs(10), stderr.read_to_string(&mut said)).await;
    said
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_normal_start_logs_each_step_with_its_duration() {
    let said = started(&[]).await;
    for (key, _) in STEPS {
        assert!(
            said.lines()
                .any(|line| line.contains(&format!("step={key}")) && line.contains("took_ms=")),
            "no debug line for {key}: {said}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ops_441_a_start_slower_than_5_s_names_its_slowest_step() {
    // The journal held 7 s, under a limit of 60 s: the start ends, slow.
    // The journal is not the last step (the sweep is), so the line names
    // the slowest step, not the last one (X4 of the tester's read of #562).
    let said = started(&[
        ("CALLGATE_TEST_START_HOLD", "journal"),
        ("CALLGATE_TEST_START_HOLD_MS", "7000"),
        ("CALLGATE_TEST_START_LIMIT_MS", "60000"),
    ])
    .await;
    let slow: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("INFO") && line.contains("slowest=journal"))
        .collect();
    assert_eq!(slow.len(), 1, "{said}");
}
