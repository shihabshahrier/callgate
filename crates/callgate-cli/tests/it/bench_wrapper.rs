//! DX-001 (#40): `callgate bench run | report`, the benchmark harness
//! wrapper. Criteria 1 to 5, 7 and 8 of the architect's comment on #40
//! (27 Dec 2026). The wrapper starts the harness's own `bench run` or
//! `bench report` with uv, in the harness's locked environment, and adds
//! nothing to what they do.
//!
//! Unix only, with no real uv and no network: a stand-in `uv` first on
//! `PATH` writes down its arguments, its working directory, `CALLGATE_BIN`
//! and whether a key variable is set (never its value), and exits with a
//! code the test chose.
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read as _};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use serde_json::Value;

use crate::support::{Run, callgate_with_env, callgate_with_stdin};

/// The stand-in `uv`. `STANDIN_RECORD` is where it writes; `STANDIN_MODE`
/// picks what it does besides (`echo`: stdin to stdout and a line to
/// stderr; `wait`: a line, then wait for `<record>.go`, for a minute at the
/// most; `signal`: end by SIGTERM); `STANDIN_EXIT` is its exit code. It
/// writes its process id first. The trap is for a `/bin/sh` that is bash
/// (macOS), which goes on after a SIGINT that its `sleep` did not get.
const STANDIN: &str = r#"#!/bin/sh
rec="$STANDIN_RECORD"
echo $$ > "$rec.pid"
: > "$rec.args"
for a in "$@"; do printf '%s\0' "$a" >> "$rec.args"; done
pwd -P > "$rec.cwd"
if [ "${CALLGATE_BIN+set}" = set ]; then printf '%s' "$CALLGATE_BIN" > "$rec.bin"; fi
if [ "${ANTHROPIC_API_KEY+set}" = set ]; then echo set > "$rec.key"; fi
trap 'trap - INT; kill -INT $$' INT
case "$STANDIN_MODE" in
  echo) cat; echo "the harness's stderr" >&2 ;;
  wait)
    echo ready
    n=0
    while [ ! -e "$rec.go" ] && [ $n -lt 1200 ]; do sleep 0.05; n=$((n + 1)); done
    echo done ;;
  signal) kill -TERM $$ ;;
esac
exit "${STANDIN_EXIT:-0}"
"#;

/// A temporary machine: a stand-in `uv`, a home, and room for harness
/// checkouts.
struct Bench {
    root: tempfile::TempDir,
}

impl Bench {
    fn new() -> Bench {
        let root = tempfile::tempdir().expect("root");
        let bin = root.path().join("bin");
        std::fs::create_dir_all(&bin).expect("bin");
        let uv = bin.join("uv");
        std::fs::write(&uv, STANDIN).expect("the stand-in uv");
        std::fs::set_permissions(&uv, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::create_dir_all(root.path().join("home")).expect("home");
        Bench { root }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    /// A directory, created.
    fn dir(&self, relative: &str) -> PathBuf {
        let dir = self.path(relative);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    /// A harness checkout at `relative`: a `pyproject.toml` naming
    /// `project`.
    fn harness(&self, relative: &str, project: &str) -> PathBuf {
        let dir = self.dir(relative);
        std::fs::write(
            dir.join("pyproject.toml"),
            format!("[project]\nname = \"{project}\"\nversion = \"0.1.0\"\n"),
        )
        .expect("pyproject.toml");
        dir
    }

    fn record(&self) -> PathBuf {
        self.path("record")
    }

    /// `PATH` with the stand-in first.
    fn search_path(&self) -> String {
        format!(
            "{}:{}",
            self.path("bin").display(),
            std::env::var("PATH").unwrap_or_default()
        )
    }

    fn run(&self, cwd: &Path, env: &[(&str, &str)], args: &[&str]) -> Run {
        let search = self.search_path();
        let record = self.record().display().to_string();
        let mut vars = vec![
            ("PATH", search.as_str()),
            ("STANDIN_RECORD", record.as_str()),
        ];
        vars.extend_from_slice(env);
        callgate_with_env(cwd, &self.path("home"), &vars, args)
    }

    fn started(&self) -> bool {
        self.record().with_extension("args").exists()
    }

    /// The stand-in's arguments.
    fn args(&self) -> Vec<String> {
        let bytes = std::fs::read(self.record().with_extension("args"))
            .unwrap_or_else(|_| panic!("uv was not started"));
        let mut args: Vec<String> = bytes
            .split(|b| *b == 0)
            .map(|a| String::from_utf8(a.to_vec()).expect("UTF-8"))
            .collect();
        assert_eq!(args.pop().as_deref(), Some(""), "NUL-ended");
        args
    }

    /// The stand-in's working directory.
    fn cwd(&self) -> PathBuf {
        PathBuf::from(
            std::fs::read_to_string(self.record().with_extension("cwd"))
                .expect("uv was not started")
                .trim_end(),
        )
    }

    /// `CALLGATE_BIN` as the stand-in saw it.
    fn callgate_bin(&self) -> Option<String> {
        std::fs::read_to_string(self.record().with_extension("bin")).ok()
    }

    fn key_set(&self) -> bool {
        self.record().with_extension("key").exists()
    }

    /// The stand-in's process id, once it has written it.
    fn standin(&self) -> Option<Pid> {
        let text = std::fs::read_to_string(self.record().with_extension("pid")).ok()?;
        text.strip_suffix('\n')?.parse().ok().map(Pid::from_raw)
    }

    /// `callgate bench run round.toml` in a checkout, left running, with the
    /// stand-in in `mode`.
    fn start(&self, mode: &str, stdout: Stdio) -> Started<'_> {
        self.harness("repo/bench", "callgate-bench");
        let child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["bench", "run", "round.toml"])
            .current_dir(self.dir("repo"))
            .env_clear()
            .env("PATH", self.search_path())
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.path("home"))
            .env("NO_COLOR", "1")
            .env("STANDIN_RECORD", self.record())
            .env("STANDIN_MODE", mode)
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .expect("start callgate");
        Started { bench: self, child }
    }
}

/// A wrapper left running. Dropped, it ends the wrapper and the stand-in,
/// so a test that fails or panics leaves no process behind. A test that is
/// killed leaves a stand-in that ends by itself within a minute.
struct Started<'a> {
    bench: &'a Bench,
    child: Child,
}

impl Started<'_> {
    fn pid(&self) -> Pid {
        Pid::from_raw(i32::try_from(self.child.id()).expect("a pid"))
    }

    /// The wrapper's end, within 30 seconds.
    fn ended(&mut self) -> ExitStatus {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                return status;
            }
            assert!(Instant::now() < until, "callgate still runs");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Started<'_> {
    fn drop(&mut self) {
        // The stand-in is ended by its file, not by a number that may be
        // another process's by now.
        let _ = std::fs::write(self.bench.record().with_extension("go"), b"");
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        if let Some(standin) = self.bench.standin() {
            // It looks for its file every 50 ms.
            let _ = gone(standin);
        }
    }
}

/// Whether `pid` runs: a zombie has ended.
fn runs(pid: Pid) -> bool {
    let state = ps("stat=", pid);
    !state.is_empty() && !state.starts_with('Z')
}

/// One column of `ps` for `pid`; empty when there is no such process.
fn ps(column: &str, pid: Pid) -> String {
    let output = Command::new("ps")
        .args(["-o", column, "-p", &pid.to_string()])
        .output()
        .expect("ps");
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

/// Whether `pid` has ended, within 5 seconds.
fn gone(pid: Pid) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    while runs(pid) {
        if Instant::now() > until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

fn canonical(path: &Path) -> PathBuf {
    path.canonicalize()
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The stand-in was started as `uv run --project <harness> --locked bench
/// <rest…>`.
fn assert_started_as(bench: &Bench, harness: &Path, rest: &[&str]) {
    let args = bench.args();
    assert!(args.len() >= 5, "{args:?}");
    assert_eq!(args[..2], ["run", "--project"], "{args:?}");
    assert_eq!(
        canonical(Path::new(&args[2])),
        canonical(harness),
        "{args:?}"
    );
    assert_eq!(args[3..5], ["--locked", "bench"], "{args:?}");
    assert_eq!(args[5..], *rest, "{args:?}");
}

fn document(run: &Run) -> Value {
    serde_json::from_str(&run.stdout).unwrap_or_else(|e| {
        panic!(
            "not one JSON document ({e}):\n{}\nstderr:\n{}",
            run.stdout, run.stderr
        )
    })
}

// --- criterion 2: how it runs ---------------------------------------------------------

#[test]
fn dx_001_bench_run_starts_the_harness_in_its_locked_environment_from_the_callers_directory() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo/work/deep");

    let result = bench.run(
        &cwd,
        &[],
        &["bench", "run", "rounds/pilot.toml", "--results", "out"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(
        &bench,
        &harness,
        &["run", "rounds/pilot.toml", "--results", "out"],
    );
    assert_eq!(
        canonical(&bench.cwd()),
        canonical(&cwd),
        "the harness runs in the caller's directory"
    );
}

#[test]
fn dx_001_bench_report_starts_the_harnesss_report() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "report", "results/round-1"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["report", "results/round-1"]);
}

// --- criterion 3: arguments pass unchanged --------------------------------------------

/// Everything after `run` or `report` reaches the harness as given and in
/// order, `--json` and `--dry-run` included (they are the harness's
/// flags), and the wrapper adds nothing to the output.
#[rstest::rstest]
#[case::run("run")]
#[case::report("report")]
fn dx_001_bench_passes_every_argument_after_the_subcommand_unchanged(#[case] subcommand: &str) {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");
    let given = [
        "rounds/with space.toml",
        "--dry-run",
        "--json",
        "-x",
        "",
        "--results=out dir",
        "--harness",
        "report",
        "ünïcode",
    ];
    let mut args = vec!["bench", subcommand];
    args.extend_from_slice(&given);

    let result = bench.run(&cwd, &[], &args);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let mut rest = vec![subcommand];
    rest.extend_from_slice(&given);
    assert_started_as(&bench, &harness, &rest);
    assert_eq!(
        result.stdout, "",
        "the wrapper printed something of its own"
    );
}

// --- criterion 1: where the harness is ------------------------------------------------

/// First found wins: `--harness <dir>`, then `CALLGATE_BENCH`, then `bench/`
/// under the nearest parent of the working directory.
#[rstest::rstest]
#[case::the_flag_over_the_variable_and_the_parent(true, true, "flag")]
#[case::the_flag_over_the_parent(true, false, "flag")]
#[case::the_variable_over_the_parent(false, true, "env")]
#[case::the_parent_alone(false, false, "repo/bench")]
fn dx_001_bench_finds_the_harness_in_order(
    #[case] flag: bool,
    #[case] variable: bool,
    #[case] expected: &str,
) {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let by_flag = bench.harness("flag", "callgate-bench");
    let by_variable = bench.harness("env", "callgate-bench");
    let cwd = bench.dir("repo/work");
    let by_flag = by_flag.display().to_string();
    let by_variable = by_variable.display().to_string();
    let mut args = vec!["bench"];
    if flag {
        args.extend(["--harness", by_flag.as_str()]);
    }
    args.extend(["run", "round.toml"]);
    let env: Vec<(&str, &str)> = if variable {
        vec![("CALLGATE_BENCH", by_variable.as_str())]
    } else {
        Vec::new()
    };

    let result = bench.run(&cwd, &env, &args);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &bench.path(expected), &["run", "round.toml"]);
}

/// A checkout inside another: the round runs with the inner one's harness.
#[test]
fn dx_001_bench_takes_the_nearest_of_two_harnesses() {
    let bench = Bench::new();
    bench.harness("outer/bench", "callgate-bench");
    let inner = bench.harness("outer/inner/bench", "callgate-bench");
    let cwd = bench.dir("outer/inner/work");

    let result = bench.run(&cwd, &[], &["bench", "run", "round.toml"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &inner, &["run", "round.toml"]);
}

/// A nearer `bench/pyproject.toml` that names another project is not the
/// harness; the search goes on upward.
#[test]
fn dx_001_bench_skips_a_bench_directory_of_another_project() {
    let bench = Bench::new();
    let harness = bench.harness("outer/bench", "callgate-bench");
    bench.harness("outer/inner/bench", "someone-elses-bench");
    let cwd = bench.dir("outer/inner/work");

    let result = bench.run(&cwd, &[], &["bench", "run", "round.toml"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["run", "round.toml"]);
}

/// No harness: exit 1, `harness_not_found`; the message says the harness
/// is in the repository, not in the installed package, and names the
/// flag. Text on stderr, or the error document with `--json` before the
/// subcommand (criterion 8).
#[test]
fn dx_001_bench_without_a_harness_is_harness_not_found() {
    let bench = Bench::new();
    let cwd = bench.dir("lonely");

    let json = bench.run(&cwd, &[], &["bench", "--json", "run", "round.toml"]);
    let text = bench.run(&cwd, &[], &["bench", "run", "round.toml"]);

    assert_eq!(json.code, Some(1), "{}", json.stderr);
    let document = document(&json);
    assert_eq!(document["error"]["code"], "harness_not_found", "{document}");
    let message = document["error"]["message"].as_str().expect("a message");
    assert!(
        message.contains("repository") && message.contains("--harness"),
        "{message}"
    );
    assert_eq!(text.code, Some(1), "{}", text.stderr);
    assert_eq!(text.stdout, "");
    assert!(text.stderr.contains("--harness"), "{}", text.stderr);
    assert!(!bench.started(), "uv was started without a harness");
}

// --- criterion 2: no uv ----------------------------------------------------------------

#[test]
fn dx_001_bench_without_uv_is_uv_not_found() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let empty = bench.dir("empty");
    let cwd = bench.dir("repo");
    let empty = empty.display().to_string();
    let harness = harness.display().to_string();

    let result = callgate_with_env(
        &cwd,
        &bench.path("home"),
        &[("PATH", empty.as_str())],
        &[
            "bench",
            "--harness",
            &harness,
            "--json",
            "run",
            "round.toml",
        ],
    );

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert_eq!(document(&result)["error"]["code"], "uv_not_found");
}

// --- criterion 4: the binary under test -----------------------------------------------

#[test]
fn dx_001_bench_sets_callgate_bin_to_the_callgate_that_was_run() {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "run", "round.toml"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    let seen = bench.callgate_bin().expect("CALLGATE_BIN is not set");
    assert_eq!(
        canonical(Path::new(&seen)),
        canonical(Path::new(env!("CARGO_BIN_EXE_callgate")))
    );
}

#[test]
fn dx_001_bench_leaves_a_callgate_bin_the_caller_set() {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(
        &cwd,
        &[("CALLGATE_BIN", "/opt/another/callgate")],
        &["bench", "run", "round.toml"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(
        bench.callgate_bin().as_deref(),
        Some("/opt/another/callgate")
    );
}

// --- criterion 5: streams and exit code -----------------------------------------------

#[rstest::rstest]
#[case::success(0)]
#[case::over_budget(3)]
#[case::security_attempts_stopped(11)]
fn dx_001_bench_exits_with_the_harnesss_code(#[case] code: i32) {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");
    let exit = code.to_string();

    let result = bench.run(
        &cwd,
        &[("STANDIN_EXIT", exit.as_str())],
        &["bench", "run", "round.toml"],
    );

    assert_eq!(result.code, Some(code), "{}", result.stderr);
}

/// 8158545381: the harness's exit status is the wrapper's, so a harness
/// that a signal ended ends the wrapper by that signal, with nothing added.
#[test]
fn dx_001_bench_a_harness_ended_by_a_signal_is_the_wrappers_end() {
    let bench = Bench::new();
    let mut started = bench.start("signal", Stdio::piped());

    let status = started.ended();

    assert_eq!(status.signal(), Some(Signal::SIGTERM as i32), "{status:?}");
    let mut said = String::new();
    let mut stderr = started.child.stderr.take().expect("stderr");
    stderr.read_to_string(&mut said).expect("read");
    assert_eq!(said, "");
}

/// stdin reaches the harness, and its stdout and stderr reach the caller
/// as they were.
#[test]
fn dx_001_bench_passes_the_streams_through() {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");
    let record = bench.record().display().to_string();
    let search = bench.search_path();

    let result = callgate_with_stdin(
        &cwd,
        &bench.path("home"),
        &[
            ("PATH", search.as_str()),
            ("STANDIN_RECORD", record.as_str()),
            ("STANDIN_MODE", "echo"),
        ],
        &["bench", "run", "round.toml"],
        "from the caller\n",
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_eq!(result.stdout, "from the caller\n");
    assert_eq!(result.stderr, "the harness's stderr\n");
}

/// The streams are passed through, not captured: the harness's first line
/// reaches the caller while the harness still runs.
#[test]
fn dx_001_bench_does_not_hold_back_the_harnesss_output() {
    let bench = Bench::new();
    let mut started = bench.start("wait", Stdio::piped());
    let stdout = started.child.stdout.take().expect("stdout");
    let (lines, seen) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            if lines.send(line.expect("a line")).is_err() {
                break;
            }
        }
    });

    let first = seen.recv_timeout(Duration::from_secs(30));
    std::fs::write(bench.record().with_extension("go"), b"").expect("let the harness end");
    assert_eq!(
        first.as_deref(),
        Ok("ready"),
        "the harness's first line did not arrive while it ran: the output was held back"
    );
    assert_eq!(
        seen.recv_timeout(Duration::from_secs(30)).as_deref(),
        Ok("done")
    );
    assert_eq!(started.ended().code(), Some(0));
}

// --- criterion 6: keys stay the caller's ----------------------------------------------

/// The caller's environment reaches the harness (its keys decide whether a
/// round is paid, as today); the wrapper prints no value.
#[test]
fn dx_001_bench_passes_the_callers_keys_on_and_prints_none() {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(
        &cwd,
        &[("ANTHROPIC_API_KEY", "sk-ant-CANARY-bench-0123")],
        &["bench", "run", "round.toml"],
    );

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(
        bench.key_set(),
        "the caller's key did not reach the harness"
    );
    assert!(!result.stdout.contains("CANARY") && !result.stderr.contains("CANARY"));
}

// --- criterion 7: help ------------------------------------------------------------------

/// The wrapper's own help starts no uv.
#[rstest::rstest]
#[case::bench(&["bench", "--help"])]
#[case::run(&["bench", "run", "--help"])]
#[case::report(&["bench", "report", "--help"])]
#[case::run_short(&["bench", "run", "-h"])]
fn dx_001_bench_help_is_the_wrappers_own_and_starts_no_uv(#[case] args: &[&str]) {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], args);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert!(!result.stdout.is_empty());
    assert!(!bench.started(), "{} started uv", args.join(" "));
}

/// The harness's help is `callgate bench run -- --help`: the harness gets
/// `--help`, since the first `--` ends the wrapper's arguments and is not
/// passed on (8111813333).
#[test]
fn dx_001_bench_run_double_dash_help_is_the_harnesss_help() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "run", "--", "--help"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["run", "--help"]);
}

/// Only a `--help` or `-h` first after `run` or `report` is the wrapper's;
/// a later one is the harness's argument (8111813333).
#[test]
fn dx_001_bench_a_later_help_is_the_harnesss_argument() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "run", "cfg.toml", "--help"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["run", "cfg.toml", "--help"]);
}

/// The first `--` after `run` or `report` ends the wrapper's arguments and
/// is not passed on; a later one is (8111813333).
#[test]
fn dx_001_bench_a_later_double_dash_is_passed_on() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "run", "--", "a", "--", "b"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["run", "a", "--", "b"]);
}

// --- what the wrapper is not ------------------------------------------------------------

/// The harness's other commands stay its own: any other name is a usage
/// error (exit 2), and no uv is started.
#[rstest::rstest]
#[case::vendor("vendor")]
#[case::fetch("fetch")]
#[case::ledger("ledger")]
#[case::escape("escape")]
fn dx_001_bench_refuses_the_harnesss_other_commands(#[case] name: &str) {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", name]);

    assert_eq!(result.code, Some(2), "{}", result.stderr);
    assert!(
        result.stderr.contains(name),
        "the usage error does not name `{name}`:\n{}",
        result.stderr
    );
    assert!(!bench.started(), "bench {name} started uv");
}

// --- the builder's rows --------------------------------------------------------------------

/// A directory the caller names is used or refused, never passed over for
/// the next place: a round would run in another harness than the one asked
/// for. An empty `CALLGATE_BENCH` names none.
#[rstest::rstest]
#[case::by_the_flag(true)]
#[case::by_the_variable(false)]
fn dx_001_bench_a_named_directory_without_the_harness_is_refused(#[case] by_flag: bool) {
    let bench = Bench::new();
    bench.harness("repo/bench", "callgate-bench");
    let other = bench.harness("other", "someone-elses-bench");
    let other = other.display().to_string();
    let cwd = bench.dir("repo");

    let result = if by_flag {
        bench.run(&cwd, &[], &["bench", "--harness", &other, "run", "x.toml"])
    } else {
        let env = [("CALLGATE_BENCH", other.as_str())];
        bench.run(&cwd, &env, &["bench", "run", "x.toml"])
    };
    let started = bench.started();
    let empty = bench.run(&cwd, &[("CALLGATE_BENCH", "")], &["bench", "run", "x.toml"]);

    assert_eq!(result.code, Some(1), "{}", result.stderr);
    assert!(result.stderr.contains(&other), "{}", result.stderr);
    assert!(!started, "uv was started in another harness");
    assert_eq!(empty.code, Some(0), "{}", empty.stderr);
}

/// A `--` after the harness's first argument is the harness's, as a later
/// `--help` is.
#[test]
fn dx_001_bench_a_double_dash_after_an_argument_is_passed_on() {
    let bench = Bench::new();
    let harness = bench.harness("repo/bench", "callgate-bench");
    let cwd = bench.dir("repo");

    let result = bench.run(&cwd, &[], &["bench", "run", "a", "--", "b"]);

    assert_eq!(result.code, Some(0), "{}", result.stderr);
    assert_started_as(&bench, &harness, &["run", "a", "--", "b"]);
}

/// 8158545381: when the wrapper ends, no harness is left behind. Each signal
/// that would end the wrapper alone ends the stand-in, checked by its pid.
#[rstest::rstest]
#[case::ctrl_c(Signal::SIGINT)]
#[case::terminate(Signal::SIGTERM)]
#[case::hang_up(Signal::SIGHUP)]
fn dx_001_bench_a_signal_leaves_no_harness_behind(#[case] signal: Signal) {
    let bench = Bench::new();
    let mut started = bench.start("wait", Stdio::piped());
    let stdout = started.child.stdout.take().expect("stdout");
    let mut lines = BufReader::new(stdout).lines();
    assert_eq!(lines.next().expect("a line").expect("read"), "ready");
    let harness = bench.standin().expect("the stand-in's pid");
    assert!(runs(harness), "it waits");
    // A terminal's Ctrl-C and hang-up go to the caller's process group.
    let own = Pid::from_raw(i32::try_from(std::process::id()).expect("a pid"));
    assert_eq!(ps("pgid=", harness), ps("pgid=", own), "another group");

    kill(started.pid(), signal).expect("signal callgate");
    let status = started.ended();

    assert!(gone(harness), "the harness outlived callgate");
    assert_eq!(status.signal(), Some(signal as i32), "{status:?}");
    assert!(!bench.record().with_extension("go").exists());
}

/// 8158545381: a caller that closes the wrapper's stdout and goes. The
/// harness has the pipe itself, so its next write ends it.
#[test]
fn dx_001_bench_a_closed_stdout_leaves_no_harness_behind() {
    let bench = Bench::new();
    let mut started = bench.start("wait", Stdio::piped());
    let stdout = started.child.stdout.take().expect("stdout");
    let mut lines = BufReader::new(stdout).lines();
    assert_eq!(lines.next().expect("a line").expect("read"), "ready");
    let harness = bench.standin().expect("the stand-in's pid");

    drop(lines);
    std::fs::write(bench.record().with_extension("go"), b"").expect("let it write");
    let status = started.ended();

    assert!(gone(harness), "the harness outlived callgate");
    assert!(
        !status.success(),
        "its last write reached no one: {status:?}"
    );
}
