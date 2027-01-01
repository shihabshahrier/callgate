//! Running the `callgate` binary in a clean environment and checking its output.

use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::AsyncBufReadExt as _;

/// Upper bound for one `callgate` run. A run that hits it is killed and fails
/// the test instead of hanging the suite; what it was doing then is added to
/// its `stderr` ([`run_with_env`]).
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// What one run of the binary produced.
#[derive(Debug)]
pub struct Run {
    /// Exit code; `None` when the process was killed by a signal (or timed out).
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// `tests/fixtures/check/<kind>`.
pub fn fixture_dir(kind: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/check")
        .join(kind)
}

/// Runs `callgate <args>` in `cwd` with an empty environment: only `PATH`,
/// `NO_COLOR` and a fresh, empty home directory. No secrets, no user config.
///
/// Occurrences of `cwd` in the output are replaced with `[DIR]`, so snapshots
/// do not depend on where the test runs.
pub fn callgate(cwd: &Path, args: &[&str]) -> Run {
    callgate_within(cwd, args, TIMEOUT)
}

/// [`callgate`] with its own time limit, for tests where a hang is the failure.
pub fn callgate_within(cwd: &Path, args: &[&str], limit: Duration) -> Run {
    run_within(
        Command::new(env!("CARGO_BIN_EXE_callgate")).args(args),
        cwd,
        limit,
    )
}

/// Runs an arbitrary program the same way as [`callgate`]. Its only caller
/// is a Linux-only test, so it is Linux-only too (dead code elsewhere, #144).
#[cfg(target_os = "linux")]
pub fn run(command: &mut Command, cwd: &Path) -> Run {
    run_within(command, cwd, TIMEOUT)
}

/// [`run`] with its own time limit.
pub fn run_within(command: &mut Command, cwd: &Path, limit: Duration) -> Run {
    let home = tempfile::tempdir().expect("create a temporary home directory");
    run_with_env(command, cwd, home.path(), &[], limit)
}

/// `callgate <args>` with `home` as the home directory and `env` set on top
/// of the clean environment (for example `CALLGATE_CONFIG`).
pub fn callgate_with_env(cwd: &Path, home: &Path, env: &[(&str, &str)], args: &[&str]) -> Run {
    run_with_env(
        Command::new(env!("CARGO_BIN_EXE_callgate")).args(args),
        cwd,
        home,
        env,
        TIMEOUT,
    )
}

/// [`callgate_with_env`] with `stdin` piped to the process.
pub fn callgate_with_stdin(
    cwd: &Path,
    home: &Path,
    env: &[(&str, &str)],
    args: &[&str],
    stdin: &str,
) -> Run {
    run_with_input(
        Command::new(env!("CARGO_BIN_EXE_callgate")).args(args),
        cwd,
        home,
        env,
        stdin,
        TIMEOUT,
    )
}

/// [`callgate_with_env`] with each of `removed` taken out of the
/// environment after the harness has set its own variables, for a test of
/// what callgate does when one of them is unset.
pub fn callgate_with_env_removed(
    cwd: &Path,
    home: &Path,
    env: &[(&str, &str)],
    removed: &[&str],
    args: &[&str],
) -> Run {
    run_with_env_removed(
        Command::new(env!("CARGO_BIN_EXE_callgate")).args(args),
        cwd,
        home,
        env,
        removed,
        "",
        TIMEOUT,
    )
}

/// [`run_within`] with a given home directory and extra variables.
///
/// A process still there at `limit` is killed, and `stderr` then ends with
/// where it was ([`killed_at`], #682), so the failure of the test that
/// prints it says so. The same goes to the test's own stderr at the kill,
/// for a test that prints only something else, or never gets there.
pub fn run_with_env(
    command: &mut Command,
    cwd: &Path,
    home: &Path,
    env: &[(&str, &str)],
    limit: Duration,
) -> Run {
    run_with_input(command, cwd, home, env, "", limit)
}

/// [`run_with_env`] with `stdin` piped to the process, then closed.
pub fn run_with_input(
    command: &mut Command,
    cwd: &Path,
    home: &Path,
    env: &[(&str, &str)],
    stdin: &str,
    limit: Duration,
) -> Run {
    run_with_env_removed(command, cwd, home, env, &[], stdin, limit)
}

/// [`run_with_input`], with each of `removed` taken out of the environment.
fn run_with_env_removed(
    command: &mut Command,
    cwd: &Path,
    home: &Path,
    env: &[(&str, &str)],
    removed: &[&str],
    stdin: &str,
    limit: Duration,
) -> Run {
    command
        .current_dir(cwd)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("NO_COLOR", "1")
        .env("HOME", home)
        // The scratch root of the workers it starts: the test's own
        // directory, so a run the test kills leaves nothing outside it
        // (EXE-003, #422). Every test's own spawn sets it the same way.
        .env("TMPDIR", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        // goose's system file (`/etc/goose/config.yaml`, or under
        // `%PROGRAMDATA%`) is the machine's own: every run names one under
        // the test's home that does not exist, read only by a build for
        // tests (#17, 8114147416). A test of the system file sets its own.
        .env(
            "CALLGATE_TEST_GOOSE_SYSTEM_CONFIG",
            home.join("goose-system/config.yaml"),
        );
    for (key, value) in env {
        command.env(key, value);
    }
    for key in removed {
        command.env_remove(key);
    }
    let ended = finish(command, stdin, limit, &mut |at| eprintln!("{at}"));
    let redact = |bytes: &[u8]| {
        let mut text = String::from_utf8_lossy(bytes).into_owned();
        // The canonical form first: on macOS the given form is a suffix of
        // it (`/var/...` inside `/private/var/...`), and replacing it first
        // would leave `/private[DIR]` (#17).
        for dir in [cwd.canonicalize().unwrap_or_default(), cwd.to_path_buf()] {
            let dir = dir.display().to_string();
            if !dir.is_empty() {
                text = text.replace(&dir, "[DIR]");
            }
        }
        text
    };
    let mut stderr = redact(&ended.stderr);
    if let Some(at) = ended.killed_at {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&at);
    }
    Run {
        code: ended.status.code(),
        stdout: redact(&ended.stdout),
        stderr,
    }
}

/// How a process [`finish`] ran ended.
struct Ended {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    /// [`killed_at`]'s text, when it was still there at the limit.
    killed_at: Option<String>,
}

/// Runs `command` with `stdin` to its end, or kills it at `limit` and tells
/// `say` where it was ([`killed_at`]).
fn finish(command: &mut Command, stdin: &str, limit: Duration, say: &mut dyn FnMut(&str)) -> Ended {
    let started = Instant::now();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start the process");
    let mut input = child.stdin.take().expect("stdin");
    let bytes = stdin.as_bytes().to_vec();
    // On a thread of its own: the process may read none of it. A process
    // that ended without reading it is no failure of the write.
    let writer = std::thread::spawn(move || {
        let _ = input.write_all(&bytes);
    });
    let stdout = Stream::read(child.stdout.take().expect("stdout"));
    let stderr = Stream::read(child.stderr.take().expect("stderr"));
    let mut killed = None;
    let status = loop {
        if let Some(status) = child.try_wait().expect("wait for the process") {
            break status;
        }
        if started.elapsed() >= limit {
            let at = killed_at(child.id(), limit, started, &stdout, &stderr);
            // Now, before the readers are joined: a process it started can
            // hold a stream open past the kill, and the test then waits.
            say(&at);
            killed = Some(at);
            let _ = child.kill();
            break child.wait().expect("wait for the killed process");
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let _ = writer.join();
    Ended {
        status,
        stdout: stdout.finish(),
        stderr: stderr.finish(),
        killed_at: killed,
    }
}

/// A stream of a process, read to its end on a thread of its own: its bytes
/// so far, and when the last of them came.
struct Stream {
    seen: Arc<Mutex<(Vec<u8>, Option<Instant>)>>,
    reader: std::thread::JoinHandle<()>,
}

impl Stream {
    fn read(mut from: impl Read + Send + 'static) -> Stream {
        let seen = Arc::new(Mutex::new((Vec::new(), None)));
        let into = Arc::clone(&seen);
        let reader = std::thread::spawn(move || {
            let mut chunk = [0; 8192];
            loop {
                match from.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut seen = into.lock().expect("seen");
                        seen.0.extend_from_slice(&chunk[..n]);
                        seen.1 = Some(Instant::now());
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
        Stream { seen, reader }
    }

    /// How many bytes came, and when the last did, after `started`.
    fn so_far(&self, started: Instant) -> String {
        let seen = self.seen.lock().expect("seen");
        match seen.1 {
            Some(last) => format!(
                "{} bytes, the last {:.1} s after its start",
                seen.0.len(),
                last.duration_since(started).as_secs_f64()
            ),
            None => "nothing".to_owned(),
        }
    }

    /// Every byte, once the stream has ended.
    fn finish(self) -> Vec<u8> {
        self.reader.join().expect("the reader");
        std::mem::take(&mut self.seen.lock().expect("seen").0)
    }
}

/// Where the process `pid` was at the limit that kills it (#682): what it
/// had printed and when, and on Linux each of its threads. It names no
/// argument and no variable of the process, which can hold a key.
fn killed_at(
    pid: u32,
    limit: Duration,
    started: Instant,
    stdout: &Stream,
    stderr: &Stream,
) -> String {
    format!(
        "[test helper] process {pid} was still there after {limit:?}, and was killed.\n\
         stdout: {}\nstderr: {}\n{}",
        stdout.so_far(started),
        stderr.so_far(started),
        threads_of(pid)
    )
}

/// Each thread of `pid`, a line each: its name, its state, where in the
/// kernel it waits and the number of its system call, as far as `/proc`
/// gives them; under it its kernel stack, which only root may read; then
/// the processes it started that are still there, by name and state.
#[cfg(target_os = "linux")]
fn threads_of(pid: u32) -> String {
    let read = |path: &str| {
        std::fs::read_to_string(path)
            .map(|text| text.trim().to_owned())
            .unwrap_or_default()
    };
    // The state is the first field after the name, which is in brackets and
    // can hold any character.
    let state = |dir: &str| {
        let stat = read(&format!("{dir}/stat"));
        let after = stat.rsplit_once(')').map_or("", |(_, after)| after);
        after.split_whitespace().next().unwrap_or("?").to_owned()
    };
    let mut out = String::new();
    let mut children = Vec::new();
    let mut threads: Vec<u32> = std::fs::read_dir(format!("/proc/{pid}/task"))
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
        .collect();
    threads.sort_unstable();
    for thread in threads {
        let dir = format!("/proc/{pid}/task/{thread}");
        // The number alone: the rest of the line is the call's arguments.
        let call = read(&format!("{dir}/syscall"));
        let call = call.split_whitespace().next().unwrap_or("?");
        out.push_str(&format!(
            "thread {thread} {:?}: state {}, waits in {:?}, system call {call}\n",
            read(&format!("{dir}/comm")),
            state(&dir),
            read(&format!("{dir}/wchan")),
        ));
        for line in read(&format!("{dir}/stack")).lines() {
            out.push_str(&format!("    {line}\n"));
        }
        children.extend(
            read(&format!("{dir}/children"))
                .split_whitespace()
                .map(str::to_owned),
        );
    }
    for child in children {
        let dir = format!("/proc/{child}");
        out.push_str(&format!(
            "child process {child} {:?}: state {}\n",
            read(&format!("{dir}/comm")),
            state(&dir)
        ));
    }
    out
}

/// Nothing: only Linux says it in files.
#[cfg(not(target_os = "linux"))]
fn threads_of(_pid: u32) -> String {
    String::new()
}

/// #682: a command killed at its limit says where it was, and nothing of
/// what it was given.
#[test]
fn dx_001_682_a_command_killed_at_its_limit_says_where_it_was() {
    let dir = tempfile::tempdir().expect("dir");
    let run = run_with_env(
        Command::new("sh").args([
            "-c",
            "echo said; echo warned >&2; exec sleep 60",
            "sh",
            "key-in-an-argument",
        ]),
        dir.path(),
        dir.path(),
        &[("CALLGATE_SECRET_A", "key-in-a-variable")],
        Duration::from_secs(3),
    );
    assert_eq!(run.code, None, "{run:?}");
    assert_eq!(run.stdout, "said\n");
    let said = &run.stderr;
    assert!(said.starts_with("warned\n[test helper] process "), "{said}");
    assert!(
        said.contains("was still there after 3s, and was killed"),
        "{said}"
    );
    assert!(said.contains("stdout: 5 bytes, the last "), "{said}");
    assert!(said.contains("stderr: 7 bytes, the last "), "{said}");
    #[cfg(target_os = "linux")]
    {
        let thread = said
            .lines()
            .find(|line| line.starts_with("thread "))
            .unwrap_or_else(|| panic!("no thread: {said}"));
        assert!(thread.contains("\"sleep\": state S, waits in "), "{said}");
    }
    assert!(!said.contains("key-in-"), "{said}");
}

/// #682: where it was is said at the kill, not once its streams end: a
/// process it started can hold them open past it. This one does for 5 s.
#[test]
fn dx_001_682_where_a_killed_command_was_is_said_before_its_streams_end() {
    let dir = tempfile::tempdir().expect("dir");
    let ended = dir.path().join("ended");
    let mut said = Vec::new();
    let run = finish(
        Command::new("sh")
            .args(["-c", "(sleep 5; : > ended) & exec sleep 60"])
            .current_dir(dir.path()),
        "",
        Duration::from_secs(1),
        &mut |at| said.push((at.to_owned(), ended.exists())),
    );
    assert!(ended.exists(), "the streams ended before the holder did");
    let [(at, late)] = said.as_slice() else {
        panic!("said {} times", said.len());
    };
    assert_eq!(run.killed_at.as_deref(), Some(at.as_str()));
    assert!(!late, "said only once the streams had ended: {at}");
}

/// `callgate check <file>` run from the directory that holds `file`.
pub fn check_fixture(kind: &str, file: &str) -> Run {
    callgate(&fixture_dir(kind), &["check", file])
}

/// A valid config: exit code 0, a line naming the file on stdout, nothing on stderr.
#[track_caller]
pub fn assert_valid(run: &Run, file: &str) {
    assert_no_panic(run);
    assert_eq!(
        run.code,
        Some(0),
        "expected exit code 0 (valid config); stderr:\n{}",
        run.stderr
    );
    assert!(
        run.stdout.contains(file),
        "a valid config prints a line naming {file} on stdout; stdout:\n{}",
        run.stdout
    );
    assert_eq!(
        without_protected_notes(&run.stderr),
        "",
        "a valid config prints nothing on stderr but the protected paths"
    );
}

/// `stderr` without `check`'s notes on the protected paths (#297, criterion
/// 3): each `note:` line and the indented paths under it; and without its
/// warnings of protected files with short names, each with its hint (rule 7
/// of the ruling on #309), which `protected_paths.rs` tests.
pub fn without_protected_notes(stderr: &str) -> String {
    let mut out = String::new();
    let mut in_note = false;
    for line in stderr.lines() {
        if (line.contains(": note: ") && line.contains("protected")) || is_short_name_warning(line)
        {
            in_note = true;
        } else if !(in_note && line.starts_with("  ")) {
            in_note = false;
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// A `check` warning of a protected file whose name is short (rule 7 of the
/// ruling on #309): `protected_paths.rs` tests it, so the other `check`
/// tests set it aside, as they do the notes on the protected paths.
pub fn is_short_name_warning(line: &str) -> bool {
    line.contains(": warning: the protected file") && line.contains("has a short name")
}

/// A valid config with exactly one warning per `(file, line, text)` in
/// `warnings`, each at its position and containing `text`, and nothing else
/// (no error).
#[track_caller]
pub fn assert_valid_with_warnings_saying(run: &Run, file: &str, warnings: &[(&str, u32, &str)]) {
    assert_no_panic(run);
    assert_eq!(
        run.code,
        Some(0),
        "expected exit code 0 (valid config); stderr:\n{}",
        run.stderr
    );
    assert!(
        run.stdout.contains(file),
        "a valid config prints a line naming {file} on stdout; stdout:\n{}",
        run.stdout
    );
    assert!(
        !run.stderr.contains("error"),
        "a valid config has no errors:\n{}",
        run.stderr
    );
    let warning_lines: Vec<&str> = run
        .stderr
        .lines()
        .filter(|l| l.contains(": warning:") && !is_short_name_warning(l))
        .collect();
    assert_eq!(
        warning_lines.len(),
        warnings.len(),
        "expected {} warnings:\n{}",
        warnings.len(),
        run.stderr
    );
    for (warned_file, line, text) in warnings {
        assert!(
            warning_lines
                .iter()
                .any(|l| names_position(l, warned_file, *line) && l.contains(text)),
            "no warning saying {text:?} at {warned_file}:{line}:\n{}",
            run.stderr
        );
    }
}

/// An invalid config: exit code 1, nothing on stdout, and stderr names the file
/// and, when `line` is given, the position as `<file>:<line>:<column>`.
#[track_caller]
pub fn assert_invalid(run: &Run, file: &str, line: Option<u32>) {
    assert_no_panic(run);
    assert_eq!(
        run.code,
        Some(1),
        "expected exit code 1 (invalid config); stderr:\n{}",
        run.stderr
    );
    assert_eq!(run.stdout, "", "an invalid config prints nothing on stdout");
    match line {
        Some(line) => assert!(
            names_position(&run.stderr, file, line),
            "stderr does not name the position as {file}:{line}:<column>; stderr:\n{}",
            run.stderr
        ),
        None => assert!(
            run.stderr.contains(file),
            "stderr does not name {file}; stderr:\n{}",
            run.stderr
        ),
    }
}

/// Each word appears in `text` as a whole word (not inside a longer name).
#[track_caller]
pub fn assert_mentions(text: &str, words: &[&str]) {
    for word in words {
        assert!(
            mentions(text, word),
            "expected {word:?} in the message:\n{text}"
        );
    }
}

#[track_caller]
fn assert_no_panic(run: &Run) {
    assert!(
        !run.stderr.contains("panicked"),
        "callgate panicked:\n{}",
        run.stderr
    );
}

/// `text` contains `<file>:<line>:<digits>`.
pub fn names_position(text: &str, file: &str, line: u32) -> bool {
    let needle = format!("{file}:{line}:");
    text.match_indices(&needle)
        .any(|(at, found)| text[at + found.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

/// `word` appears in `text` with no name character directly before or after it.
pub fn mentions(text: &str, word: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(is_name) && !after.is_some_and(is_name)
    })
}

/// Every entry of every run in the journal `callgate serve` wrote to
/// `<dir>/journal.db`, through the journal API, in run id order (the run ids
/// from one read-only query, as in the EXP-003 tests).
pub async fn journal_entries(dir: &Path) -> Vec<callgate_journal::Entry> {
    use callgate_journal::Store as _;
    let path = dir.join("journal.db");
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&path)
                .read_only(true),
        )
        .await
        .expect("open the journal read-only");
    let ids: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT run_id FROM journal_entries ORDER BY run_id")
            .fetch_all(&pool)
            .await
            .expect("the run ids");
    pool.close().await;
    let store = callgate_journal::SqliteStore::open(&path)
        .await
        .expect("the journal store");
    let mut entries = Vec::new();
    for id in ids {
        entries.extend(store.entries(&id).await.expect("a run's entries"));
    }
    entries
}

/// APP-001 (ruling on #288): approves the plan request a script raises
/// before it runs, through `callgate approvals`, once it is pending, and
/// gives its id and its run's id. `callgate` runs a `callgate` command in
/// the test's project, with its keys. Waits up to 30 s.
pub async fn approve_plan(callgate: impl Fn(&[&str]) -> Run) -> (String, String) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let listed = callgate(&["approvals", "list", "--json"]);
        assert_eq!(listed.code, Some(0), "approvals list: {}", listed.stderr);
        let pending: serde_json::Value =
            serde_json::from_str(&listed.stdout).expect("approvals list --json");
        let plan = pending
            .as_array()
            .into_iter()
            .flatten()
            .find(|request| request["kind"] == "plan");
        if let Some(plan) = plan {
            let id = plan["id"].as_str().expect("id").to_owned();
            let run_id = plan["run_id"].as_str().expect("run_id").to_owned();
            let approved = callgate(&["approvals", "approve", &id]);
            assert_eq!(
                approved.code,
                Some(0),
                "approve the plan: {}",
                approved.stderr
            );
            return (id, run_id);
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no plan request: {pending}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// How long a test waits for `serve`'s script sandbox (#497). On a loaded
/// host the pool's first start can fail: a worker not `ready` within
/// `READY_LIMIT` (10 s, `callgate-exec`'s `sandbox.rs`) fails it, and a
/// script is answered `executor_unavailable`. `serve` starts the pool
/// again on a script once the backoff is over (`FIRST_RETRY`, 1 s,
/// doubling to `MAX_RETRY`, 60 s; `script.rs`). With every start taking
/// its full 10 s, they begin at 0, 11, 23, 37, 55 and 81 s, the last ending
/// at 91 s: 120 s outlasts the first start and five retries, with room.
pub const SANDBOX_DEADLINE: Duration = Duration::from_secs(120);

/// The wait between two tries of a script `serve` had no sandbox for: the
/// first backoff, so a try comes as each backoff ends, and the journal
/// gets at most one refused run a second.
const SANDBOX_TRY: Duration = Duration::from_secs(1);

/// The lines of `serve`'s stderr, each also written to the test's own
/// stderr as an inherited stderr was: what [`with_sandbox`] quotes when
/// the sandbox never starts.
#[derive(Clone, Default)]
pub struct ServeStderr(Arc<Mutex<Vec<String>>>);

impl ServeStderr {
    /// Reads `child`'s stderr, which must be piped, to its end.
    pub fn keep(&self, child: &mut tokio::process::Child) {
        let stderr = child.stderr.take().expect("serve's stderr is piped");
        let kept = Arc::clone(&self.0);
        tokio::spawn(async move {
            let mut lines = tokio::io::BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("{line}");
                kept.lock().expect("serve's stderr").push(line);
            }
        });
    }

    /// The lines read so far that contain `text`.
    pub fn lines_with(&self, text: &str) -> Vec<String> {
        let kept = self.0.lock().expect("serve's stderr");
        kept.iter()
            .filter(|line| line.contains(text))
            .cloned()
            .collect()
    }
}

/// The answer `send` gets for a script, sent again while `serve` answers
/// it `executor_unavailable` (#497): a test that needs a script to run does
/// not assume the pool's first start made it. Only that code is tried
/// again; any other answer is returned as it came, for the test to judge,
/// and a test whose subject is `executor_unavailable` does not use this.
/// Each refused try is a failed run in the journal (`run_started` and
/// `run_finished`, nothing sent), and a refused `resume_run` leaves its run
/// stored, unclaimed. Past [`SANDBOX_DEADLINE`] the test fails, quoting
/// `serve`'s "could not start" line from `stderr`.
pub async fn with_sandbox(
    stderr: &ServeStderr,
    mut send: impl AsyncFnMut() -> serde_json::Value,
) -> serde_json::Value {
    let started = Instant::now();
    loop {
        let answer = send().await;
        if answer["structuredContent"]["code"] != "executor_unavailable" {
            return answer;
        }
        assert!(
            started.elapsed() < SANDBOX_DEADLINE,
            "serve's script sandbox did not start within {SANDBOX_DEADLINE:?}: {:?}; the last \
             answer: {answer}",
            stderr.lines_with("could not start")
        );
        tokio::time::sleep(SANDBOX_TRY).await;
    }
}

/// The pids of the processes whose command line holds `pattern`. `pgrep`
/// ends with 1 when none does; any other failure is its own, and fails the
/// test instead of reading as none (#489).
#[cfg(unix)]
pub fn processes(pattern: &str) -> Vec<String> {
    let out = std::process::Command::new("pgrep")
        .args(["-f", pattern])
        .output()
        .expect("pgrep");
    assert!(
        matches!(out.status.code(), Some(0 | 1)),
        "pgrep -f {pattern:?} failed: {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

/// Whether a process whose command line holds `pattern` runs within
/// `within`. A wrapper's `sleep <mark> &` is the wrapper's own copy until
/// that copy runs `sleep`, which on a loaded machine may be after the
/// server the wrapper became has answered (#489).
#[cfg(unix)]
pub fn runs_within(pattern: &str, within: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + within;
    loop {
        if !processes(pattern).is_empty() {
            return true;
        }
        if std::time::Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The pids of processes whose command line holds `pattern`, after they
/// had `within` to go; then any left are killed, so a failure leaves none.
#[cfg(unix)]
pub fn left_after(pattern: &str, within: std::time::Duration) -> Vec<String> {
    let deadline = std::time::Instant::now() + within;
    loop {
        let pids = processes(pattern);
        if pids.is_empty() || std::time::Instant::now() > deadline {
            for pid in &pids {
                let _ = std::process::Command::new("kill")
                    .args(["-9", pid])
                    .status();
            }
            return pids;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The denials conversation `key` has counted, as the store in `dir` holds
/// them.
pub async fn denials_counted(dir: &std::path::Path, key: &str) -> Option<i64> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store read-only");
    let counted = sqlx::query_scalar("SELECT denials FROM conversations WHERE key = ?")
        .bind(key)
        .fetch_optional(&pool)
        .await
        .expect("read the conversation");
    pool.close().await;
    counted
}

// --- EXE-005: scripts that run unchecked ------------------------------------------------------

/// The variable `serve` takes the type checker's path from (EXE-005).
pub const TYPECHECK_ENV: &str = "CALLGATE_TYPECHECK";

/// A path in `dir` where no type checker is (EXE-005; the architect's
/// ruling 8083816106 on #251). A `serve` started with [`TYPECHECK_ENV`]
/// set to it cannot start a checker, so each script fails open with cause
/// `crash` (runtime.md, "Fail open") and runs unchecked. A test of what
/// comes after the check, for a script the check refuses (a positional
/// argument, say), starts `serve` this way. Then
/// [`assert_scripts_ran_unchecked`] states why the script got that far.
///
/// One script per `serve`: the checker's start at `serve`'s start-up and
/// the script's own start are two failures, below the three that begin
/// the backoff (`unavailable`), so the cause is always `crash`.
pub fn absent_checker(dir: &Path) -> PathBuf {
    dir.join("no-callgate-typecheck-here")
}

/// Checks the journal `callgate serve` wrote to `<dir>/journal.db`: it has
/// at least one script run, and every script run has one `type_check`
/// record, of state `unchecked` and cause `crash`. That is, the scripts
/// ran unchecked because the checker could not start ([`absent_checker`]).
pub async fn assert_scripts_ran_unchecked(dir: &Path) {
    use callgate_journal::EntryKind;
    let entries = journal_entries(dir).await;
    let scripts: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.kind == EntryKind::RunStarted && e.data["language"].is_string())
        .map(|e| e.run_id.as_str())
        .collect();
    assert!(!scripts.is_empty(), "no script run in the journal");
    for run in scripts {
        let checks: Vec<&serde_json::Value> = entries
            .iter()
            .filter(|e| e.kind == EntryKind::TypeCheck && e.run_id == run)
            .map(|e| &e.data)
            .collect();
        assert!(
            matches!(
                checks.as_slice(),
                [check] if check["state"] == "unchecked" && check["cause"] == "crash"
            ),
            "run {run} did not run unchecked by a checker that could not start: {checks:?}"
        );
    }
}

/// The variables a test's `callgate` finds its user directories by, with
/// `home` as its home, as [`callgate_with_env`] sets them.
fn home_env(home: &Path) -> impl Fn(&str) -> Option<std::ffi::OsString> + '_ {
    |name| {
        let dir = match name {
            "HOME" | "USERPROFILE" => home.to_path_buf(),
            "XDG_CONFIG_HOME" => home.join(".config"),
            "XDG_DATA_HOME" => home.join(".local/share"),
            _ => return None,
        };
        Some(dir.into_os_string())
    }
}

/// callgate's own directory in the user config directory of `home`, by the
/// function callgate finds it with: Application Support on macOS (#601).
pub fn own_config_dir(home: &Path) -> std::path::PathBuf {
    callgate::config::user_config_dir(&home_env(home))
        .expect("a user config directory")
        .join("callgate")
}

/// The same in the user data directory: callgate's state directory.
pub fn own_data_dir(home: &Path) -> std::path::PathBuf {
    callgate::config::user_data_dir(&home_env(home))
        .expect("a user data directory")
        .join("callgate")
}

/// Waits until the operating system has let go of the lock of each process
/// that run `run_id`'s stored row names (`holder`, `claimer`; #589). The
/// wait is this test's own shared try on that process's lock file beside
/// the journal in `dir`, let go at once, for at most 10 s. A killed
/// `serve`'s lock can outlive it for a moment: a child it was starting
/// holds the descriptor between `fork` and `exec` (data.md, "Suspended
/// runs"), and Windows frees a killed process's locks a little after the
/// process ends. A lock still held after 10 s fails the test, since that is
/// what a handle kept past an `exec` would look like. The wait is printed
/// as `#589 let go after <n> ms`.
pub(crate) async fn until_let_go(dir: &Path, run_id: &str) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(dir.join("journal.db"))
                .read_only(true),
        )
        .await
        .expect("open the store");
    let row: Option<(Option<String>, Option<String>)> =
        sqlx::query_as("SELECT holder, claimer FROM suspended WHERE run_id = ?1")
            .bind(run_id)
            .fetch_optional(&pool)
            .await
            .expect("the stored run's holders");
    pool.close().await;
    let began = Instant::now();
    let (holder, claimer) = row.unwrap_or_default();
    for name in [holder, claimer].into_iter().flatten() {
        // No file: nothing proves that process gone, and nothing to wait for.
        let Ok(file) = std::fs::File::open(dir.join("held").join(format!("{name}.lock"))) else {
            continue;
        };
        loop {
            match file.try_lock_shared() {
                Ok(()) => {
                    let _ = file.unlock();
                    break;
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    assert!(
                        began.elapsed() < Duration::from_secs(10),
                        "the lock of {name} is still held 10 s after its process ended: a \
                         handle kept past an exec?"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(std::fs::TryLockError::Error(error)) => {
                    panic!("the lock file of {name} cannot be tried: {error}")
                }
            }
        }
    }
    eprintln!("#589 let go after {} ms", began.elapsed().as_millis());
}

/// `CALLGATE_LOG` for a `serve` whose servers' ends a test waits for
/// ([`server_ended`]).
pub const SERVER_ENDS_LOG: &str = "info,callgate_mcp::child=debug";

/// How often the log at `log` says that `server`'s process ended.
pub fn server_ends(log: &std::path::Path, server: &str) -> usize {
    std::fs::read_to_string(log)
        .expect("serve's log")
        .lines()
        .filter(|line| line.contains("the server's process ended") && line.contains(server))
        .count()
}

/// Waits until callgate has seen `server`'s process end once more than
/// `before`, so that its next request starts the server again. Before that,
/// a call may go to the connection that is ending, and is answered
/// `server_unavailable` (#736). The event comes just before rmcp's task
/// returns and closes the connection, with nothing awaited between; nothing
/// tells a test of the return itself. The bound only ends a hung run.
pub async fn server_ended(log: &std::path::Path, server: &str, before: usize) {
    let began = std::time::Instant::now();
    while server_ends(log, server) <= before {
        assert!(
            began.elapsed() < std::time::Duration::from_secs(120),
            "callgate did not see {server}'s process end within 120 s:\n{}",
            std::fs::read_to_string(log).unwrap_or_default()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}
