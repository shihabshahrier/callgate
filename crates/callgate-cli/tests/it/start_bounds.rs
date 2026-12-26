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
//! A normal start logs each step with its duration at `debug`, and a start
//! slower than 5 s says so at `info`, naming its slowest step.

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
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path());
    let held: PathBuf = dir.path().join("held");
    let mut child = serve(dir.path())
        .env("CALLGATE_TEST_START_HOLD", step)
        .env("CALLGATE_TEST_START_HELD", &held)
        .env("CALLGATE_TEST_START_LIMIT_MS", LIMIT_MS.to_string())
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
    let started = descendants(pid);
    // From the schema worker's start on, `serve` holds child processes: the
    // check below must see some, or it shows nothing.
    if matches!(step, "schema_worker" | "sweep") {
        assert!(
            !started.is_empty(),
            "{step}: serve held no process when held"
        );
    }
    let status = tokio::time::timeout(
        Duration::from_millis(LIMIT_MS) + Duration::from_secs(30),
        child.wait(),
    )
    .await
    .unwrap_or_else(|_| panic!("serve did not exit with {step} held past its limit"))
    .expect("wait");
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
    // The sweep held 7 s, under a limit of 60 s: the start ends, slow.
    let said = started(&[
        ("CALLGATE_TEST_START_HOLD", "sweep"),
        ("CALLGATE_TEST_START_HOLD_MS", "7000"),
        ("CALLGATE_TEST_START_LIMIT_MS", "60000"),
    ])
    .await;
    let slow: Vec<&str> = said
        .lines()
        .filter(|line| line.contains("INFO") && line.contains("slowest=sweep"))
        .collect();
    assert_eq!(slow.len(), 1, "{said}");
}
