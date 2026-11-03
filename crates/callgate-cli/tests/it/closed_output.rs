//! DX-001 (#155): a closed stdout or stderr is not a crash. A command whose
//! output has closed stops writing and exits quietly, with 141 (128 +
//! SIGPIPE, what a shell reports for a process SIGPIPE ended), no panic
//! message and no backtrace. The status is the builder's proposal on #155,
//! for the architect to confirm; cli.md's shared conventions must say it.
//!
//! Each test gives the command a pipe whose read end is already closed, as
//! `| head` leaves it once it has read what it wants: the command's first
//! write there fails with EPIPE, however little it prints. (With an open
//! reader, a short output fits in the pipe before the reader closes, and no
//! write fails.) The other stream is captured, to check that nothing was
//! printed there either.

use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};

/// The status a closed output ends a command with (proposed on #155).
const CLOSED: i32 = 141;

/// Which of the command's outputs nobody reads.
#[derive(Clone, Copy, Debug)]
enum Closed {
    Stdout,
    Stderr,
}

/// The exit status of `callgate <args>`, run in `dir` with `home` as its
/// home, with `closed` a pipe whose read end is closed, and what it wrote
/// on the other output.
fn with_closed(dir: &Path, home: &Path, closed: Closed, args: &[&str]) -> (Option<i32>, String) {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command
        .args(args)
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", home)
        .env("NO_COLOR", "1")
        .stdin(Stdio::null());
    match closed {
        Closed::Stdout => command.stdout(Stdio::from(writer)).stderr(Stdio::piped()),
        Closed::Stderr => command.stdout(Stdio::piped()).stderr(Stdio::from(writer)),
    };
    let mut child = command.spawn().expect("callgate");
    drop(command);
    let mut other = match closed {
        Closed::Stdout => {
            Box::new(child.stderr.take().expect("stderr")) as Box<dyn std::io::Read + Send>
        }
        Closed::Stderr => Box::new(child.stdout.take().expect("stdout")),
    };
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = Vec::new();
        let _ = other.read_to_end(&mut text);
        let status = child.wait().expect("wait");
        let _ = send.send((status.code(), String::from_utf8_lossy(&text).into_owned()));
    });
    receive
        .recv_timeout(Duration::from_secs(120))
        .unwrap_or_else(|_| panic!("callgate {} did not exit within 120 s", args.join(" ")))
}

/// The command ended as a closed output should end it.
#[track_caller]
fn assert_quiet_exit(what: &str, (code, other): &(Option<i32>, String)) {
    let lower = other.to_lowercase();
    assert!(
        !lower.contains("panicked") && !lower.contains("backtrace"),
        "{what}: a panic was reported: {other}"
    );
    assert_eq!(
        *code,
        Some(CLOSED),
        "{what}: not the closed-output status (101 is a panic); other output: {other}"
    );
}

/// A project with a valid config, a journal holding one run, and a home.
struct Project {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
}

impl Project {
    async fn new() -> Project {
        let dir = tempfile::tempdir().expect("dir");
        let home = tempfile::tempdir().expect("home");
        let journal = dir.path().join("journal.db");
        std::fs::write(
            dir.path().join("callgate.toml"),
            format!(
                "version = 1\n\n[journal]\nstore = {:?}\n",
                format!("sqlite:{}", journal.display())
            ),
        )
        .expect("config");
        one_run(&journal).await;
        Project { dir, home }
    }

    fn run(&self, closed: Closed, args: &[&str]) -> (Option<i32>, String) {
        with_closed(self.dir.path(), self.home.path(), closed, args)
    }
}

/// A finished direct run in the journal at `path`, so `runs list` has a row
/// to print.
async fn one_run(path: &Path) {
    use callgate_journal::{Journal, JournalConfig, RunEnd, RunFinished, RunRecord, SqliteStore};
    let store = SqliteStore::open(path).await.expect("store");
    let journal = Journal::new(std::sync::Arc::new(store), JournalConfig::default());
    journal
        .run_started(
            RunRecord::without_script("run_CLOSED01")
                .mode("direct")
                .client("fixture"),
        )
        .await;
    journal
        .run_finished(RunFinished::new("run_CLOSED01", RunEnd::Done))
        .await;
    journal.flush().await.expect("flush");
}

#[tokio::test]
async fn dx_001_check_with_a_closed_stdout_exits_quietly() {
    let project = Project::new().await;
    for args in [&["check"][..], &["check", "--json"][..]] {
        let result = project.run(Closed::Stdout, args);
        assert_quiet_exit(&args.join(" "), &result);
        assert_eq!(
            result.1,
            "",
            "{}: wrote on stderr: {}",
            args.join(" "),
            result.1
        );
    }
}

#[tokio::test]
async fn dx_001_check_with_a_closed_stderr_exits_quietly() {
    // An invalid config: `check` reports it on stderr, which is closed.
    let project = Project::new().await;
    std::fs::write(
        project.dir.path().join("callgate.toml"),
        "version = 1\n\n[[rule]]\nid = \"r\"\nverdict = \"perhaps\"\n",
    )
    .expect("config");
    let result = project.run(Closed::Stderr, &["check"]);
    assert_quiet_exit("check (invalid config)", &result);
}

#[tokio::test]
async fn dx_001_runs_list_with_a_closed_stdout_exits_quietly() {
    let project = Project::new().await;
    for args in [&["runs", "list"][..], &["runs", "list", "--json"][..]] {
        let result = project.run(Closed::Stdout, args);
        assert_quiet_exit(&args.join(" "), &result);
        assert_eq!(
            result.1,
            "",
            "{}: wrote on stderr: {}",
            args.join(" "),
            result.1
        );
    }
}

#[tokio::test]
async fn dx_001_a_failing_command_with_a_closed_output_exits_quietly() {
    // A failure is printed too: as an error document on stdout with
    // `--json`, as a message on stderr without it.
    let project = Project::new().await;
    let json = project.run(Closed::Stdout, &["runs", "show", "run_NOSUCH9", "--json"]);
    assert_quiet_exit("runs show <unknown> --json", &json);
    let text = project.run(Closed::Stderr, &["runs", "show", "run_NOSUCH9"]);
    assert_quiet_exit("runs show <unknown>", &text);
}

#[tokio::test]
async fn dx_001_doctor_json_with_a_closed_stdout_exits_quietly() {
    let project = Project::new().await;
    let result = project.run(Closed::Stdout, &["doctor", "--json"]);
    assert_quiet_exit("doctor --json", &result);
    assert_eq!(result.1, "", "doctor --json: wrote on stderr: {}", result.1);
}

/// `callgate <args>` with both outputs read, as a check that a command
/// above writes to the output it finds closed.
fn read_both(project: &Project, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(args)
        .current_dir(project.dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.home.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .output()
        .expect("callgate")
}

#[tokio::test]
async fn dx_001_the_commands_write_to_the_output_the_tests_close() {
    let project = Project::new().await;
    for args in [
        &["check"][..],
        &["check", "--json"][..],
        &["runs", "list"][..],
        &["runs", "list", "--json"][..],
        &["runs", "show", "run_NOSUCH9", "--json"][..],
        &["doctor", "--json"][..],
    ] {
        let output = read_both(&project, args);
        assert!(
            !output.stdout.is_empty(),
            "{}: no stdout: {output:?}",
            args.join(" ")
        );
        if args.contains(&"--json") {
            let _: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|e| panic!("{}: not one JSON document: {e}", args.join(" ")));
        }
    }
    let output = read_both(&project, &["runs", "show", "run_NOSUCH9"]);
    assert!(
        !output.stderr.is_empty(),
        "runs show: no stderr: {output:?}"
    );
    std::fs::write(
        project.dir.path().join("callgate.toml"),
        "version = 1\n\n[[rule]]\nid = \"r\"\nverdict = \"perhaps\"\n",
    )
    .expect("config");
    let output = read_both(&project, &["check"]);
    assert!(
        !output.stderr.is_empty(),
        "check (invalid config): no stderr: {output:?}"
    );
}

/// The pids of processes whose command line holds `pattern`, after they
/// had `within` to go; any left are then killed, so a failure leaves none.
#[cfg(unix)]
fn left_after(pattern: &str, within: Duration) -> Vec<String> {
    let deadline = std::time::Instant::now() + within;
    loop {
        let out = Command::new("pgrep")
            .args(["-f", pattern])
            .output()
            .expect("pgrep");
        let pids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if pids.is_empty() || std::time::Instant::now() > deadline {
            for pid in &pids {
                let _ = Command::new("kill").args(["-9", pid]).status();
            }
            return pids;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dx_001_tools_list_with_a_closed_stdout_exits_quietly_and_stops_its_servers() {
    // `tools list` (#153) starts the configured servers and prints after
    // listing them. With its stdout closed it exits 141 quietly, and stops
    // its servers first (the architect on #155: "stop any running servers
    // first, as on a signal"), so nothing of a server's process group is
    // left. The server is a shell that leaves a `sleep` behind in its group,
    // then becomes the mock.
    let project = Project::new().await;
    let mock = StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc", "tools": [
                {"name": "ping", "description": "Answers.", "inputSchema": {"type": "object"}}
            ]})
            .to_string(),
        )
        .expect("svc"),
    );
    let command: Vec<String> = std::iter::once(mock.program().display().to_string())
        .chain(mock.args())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect();
    let config = project.dir.path().join("callgate.toml");
    let base = std::fs::read_to_string(&config).expect("config");
    for (n, args) in [
        (1, &["tools", "list"][..]),
        (2, &["tools", "list", "--json"][..]),
    ] {
        let mark = format!("{}", 3_300_000 + std::process::id() * 10 + n);
        let server = project.dir.path().join(format!("svc{n}.sh"));
        std::fs::write(
            &server,
            format!(
                "#!/bin/sh\nsleep {mark} < /dev/null > /dev/null 2>&1 &\nexec {}\n",
                command.join(" ")
            ),
        )
        .expect("server");
        std::fs::set_permissions(&server, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod");
        std::fs::write(
            &config,
            format!(
                "{base}\n[server.svc]\ncommand = {:?}\n",
                server.display().to_string()
            ),
        )
        .expect("config");
        let what = args.join(" ");
        // With both outputs read, it lists the tool and leaves nothing.
        let read = read_both(&project, args);
        assert_eq!(read.status.code(), Some(0), "{what}: {read:?}");
        assert!(
            String::from_utf8_lossy(&read.stdout).contains("svc.ping"),
            "{what}: {read:?}"
        );
        let left = left_after(&format!("sleep {mark}"), Duration::from_secs(5));
        assert!(left.is_empty(), "{what}: left after a normal run: {left:?}");
        // With stdout closed.
        let result = project.run(Closed::Stdout, args);
        let left = left_after(&format!("sleep {mark}"), Duration::from_secs(5));
        assert_quiet_exit(&what, &result);
        assert_eq!(result.1, "", "{what}: wrote on stderr: {}", result.1);
        assert!(
            left.is_empty(),
            "{what}: left after a closed stdout: {left:?}"
        );
    }
    drop(mock);
}

#[test]
fn dx_001_cli_md_says_what_a_closed_output_does() {
    let cli = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/cli.md"),
    )
    .expect("cli.md");
    let lower = cli.to_lowercase();
    assert!(
        (lower.contains("closed stdout") || lower.contains("broken pipe"))
            && cli.contains(&CLOSED.to_string()),
        "cli.md does not say what a closed stdout or stderr does, or with which status"
    );
}

/// Another failed write is not a closed output: a full disk under a
/// redirected stdout (`/dev/full` gives ENOSPC) is said on stderr and is
/// exit 1, still with no panic.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn dx_001_a_full_stdout_is_an_error_not_a_crash() {
    let project = Project::new().await;
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("/dev/full");
    let output = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["check"])
        .current_dir(project.dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.home.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(full))
        .stderr(Stdio::piped())
        .output()
        .expect("callgate");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("cannot write to stdout"), "{stderr}");
    assert!(!stderr.to_lowercase().contains("panicked"), "{stderr}");
}

/// `tools list` (#153) with a closed stdout: exit 141, and the server it
/// started is not left running. Its result is printed only after its
/// servers stopped (the architect's review of #161), so the exit at the
/// failed write leaves nothing behind.
#[cfg(unix)]
#[tokio::test]
async fn dx_001_tools_list_with_a_closed_stdout_exits_quietly_and_leaves_no_server() {
    use std::os::unix::fs::PermissionsExt as _;

    use callgate_testkit::stdio::{Scenario, StdioMock};

    let project = Project::new().await;
    let mock = StdioMock::new(
        &Scenario::from_json(
            &serde_json::json!({"name": "svc", "tools": [
                {"name": "ping", "description": "Answers pong.", "inputSchema": {"type": "object"}}
            ]})
            .to_string(),
        )
        .expect("scenario"),
    );
    // A wrapper that leaves a `sleep <marker>` in the server's group, then
    // becomes the server: the sleep is what a leftover group would keep.
    let marker = format!("{}", 3_200_000 + std::process::id());
    let command: Vec<String> = std::iter::once(mock.program().display().to_string())
        .chain(mock.args())
        .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
        .collect();
    let wrapper = project.dir.path().join("wrapper.sh");
    std::fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nsleep {marker} < /dev/null > /dev/null 2>&1 &\nexec {}\n",
            command.join(" ")
        ),
    )
    .expect("wrapper");
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let config = project.dir.path().join("callgate.toml");
    let mut text = std::fs::read_to_string(&config).expect("config");
    text.push_str(&format!(
        "\n[server.svc]\ncommand = {:?}\n",
        wrapper.display().to_string()
    ));
    std::fs::write(&config, text).expect("config");

    for args in [&["tools", "list"][..], &["tools", "list", "--json"][..]] {
        let result = with_closed(
            project.dir.path(),
            project.home.path(),
            Closed::Stdout,
            args,
        );
        assert_quiet_exit(&args.join(" "), &result);
        assert_eq!(
            result.1,
            "",
            "{}: wrote on stderr: {}",
            args.join(" "),
            result.1
        );
        // Nothing of the server's group is left.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let left = loop {
            let found = Command::new("pgrep")
                .args(["-f", &format!("sleep {marker}")])
                .output()
                .expect("pgrep");
            let pids = String::from_utf8_lossy(&found.stdout).trim().to_owned();
            if pids.is_empty() || std::time::Instant::now() > deadline {
                break pids;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        for pid in left.split_whitespace() {
            let _ = Command::new("kill").args(["-9", pid]).status();
        }
        assert!(
            left.is_empty(),
            "{}: the server's group is left: {left}",
            args.join(" ")
        );
    }
}

/// `serve --stdio`: stdout is the MCP transport, so a closed stdout means
/// the client left. The session ends as when its input closes: exit 0, and
/// no error (the architect's review of #161).
#[tokio::test]
async fn dx_001_serve_stdio_with_a_closed_stdout_ends_as_the_client_left() {
    use std::io::Write as _;

    let project = Project::new().await;
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    let mut serve = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(project.dir.path())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", project.home.path())
        .env("NO_COLOR", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::from(writer))
        .stderr(Stdio::piped())
        .spawn()
        .expect("serve");
    let initialize = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                   "clientInfo": {"name": "closed-stdout", "version": "1"}},
    });
    let mut stdin = serve.stdin.take().expect("stdin");
    writeln!(stdin, "{initialize}").expect("write initialize");
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(serve.wait_with_output());
        drop(stdin);
    });
    let output = receive
        .recv_timeout(Duration::from_secs(60))
        .expect("serve exits once it cannot answer")
        .expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(
        !stderr.contains("error") && !stderr.to_lowercase().contains("panicked"),
        "{stderr}"
    );
}
