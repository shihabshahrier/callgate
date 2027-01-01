//! #385 (DX-001): `serve` ends when its main thread panics, instead of
//! hanging with its client waiting on a stream that never closes.
//!
//! A panic on the main thread unwinds it, and the unwinding drops tokio's
//! runtime, which waits for its threads: the blocking thread that reads
//! stdin while the client keeps it open, or, with tokio before 1.55, when
//! tokio could not start a worker thread, workers of a runtime that never
//! finished building. The criteria (the architect's, on #385): a panic on
//! `main` ends `serve` within 2 s with exit 101; its stderr has one line
//! that names the cause and holds no secret; a stdio client sees its stream
//! close; nothing `serve` started outlives it. Since tokio 1.55, a worker
//! thread that cannot start is an error of the runtime's build, not a
//! panic, and `serve` ends with 1 and a line that says so (#835).

#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::stdio::{Scenario, StdioMock};
use serde_json::{Value, json};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

/// A config with its journal in `dir`, in `mode`, with `servers` (the
/// `[server.*]` tables) after it.
fn config(dir: &Path, mode: &str, servers: &str) {
    let text = format!(
        "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n{servers}",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &text);
}

/// A stdio server with one tool, which `serve` starts as its child.
fn server() -> StdioMock {
    let ping = json!({
        "name": "ping",
        "description": "Answers.",
        "inputSchema": {"type": "object", "properties": {}}
    });
    StdioMock::new(
        &Scenario::from_json(
            &json!({"name": "svc", "tools": [ping], "responses": {"ping": "echo"}}).to_string(),
        )
        .expect("a valid scenario"),
    )
}

/// `serve --stdio` in `dir`, with an empty environment but for the paths.
fn serve(command: &mut Command, dir: &Path) {
    command
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"));
}

/// `pid`'s parent and start time, from `/proc/<pid>/stat`, while it runs
/// (not a zombie).
fn stat(pid: u32) -> Option<(u32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    // After the name: state, parent, ..., start time (field 22, 20th here).
    if *after.first()? == "Z" {
        return None;
    }
    Some((after.get(1)?.parse().ok()?, after.get(19)?.parse().ok()?))
}

/// Every running process descended from `pid`, with its start time.
fn descendants(pid: u32) -> BTreeMap<u32, u64> {
    let all: Vec<(u32, u32, u64)> = std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| {
            let child: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let (parent, started) = stat(child)?;
            Some((child, parent, started))
        })
        .collect();
    let mut found = BTreeMap::new();
    let mut parents = vec![pid];
    while let Some(parent) = parents.pop() {
        for (child, _, started) in all.iter().filter(|(_, p, _)| *p == parent) {
            if found.insert(*child, *started).is_none() {
                parents.push(*child);
            }
        }
    }
    found
}

/// What `serve` did: its exit status and when it ended, each stderr line
/// with when it came, whether its stdout closed (the client's stream),
/// every process it started while it ran, and those of them still running
/// 2 s after it ended.
struct Ended {
    status: std::process::ExitStatus,
    at: Instant,
    lines: Vec<(Instant, String)>,
    stdout_closed: bool,
    started: BTreeMap<u32, u64>,
    left: Vec<u32>,
}

impl Ended {
    fn stderr(&self) -> String {
        self.lines
            .iter()
            .map(|(_, line)| format!("{line}\n"))
            .collect()
    }

    /// The one stderr line that holds `marker`, and when it came.
    fn the_line(&self, marker: &str) -> Instant {
        let found: Vec<&(Instant, String)> = self
            .lines
            .iter()
            .filter(|(_, line)| line.contains(marker))
            .collect();
        assert_eq!(found.len(), 1, "{}", self.stderr());
        found[0].0
    }
}

/// `command` run with its stdin held open, as a client's, until it ends or
/// `limit` passes. Its descendants are read every 20 ms while it runs.
async fn run(command: Command, limit: Duration) -> Ended {
    run_with(command, limit, &[]).await
}

/// [`run`], with the client writing `messages` (JSON-RPC, one per line)
/// first.
async fn run_with(command: Command, limit: Duration, messages: &[Value]) -> Ended {
    run_until_seen(command, limit, messages, None).await
}

/// The processes a panic waits for: `serve` goes on to its panic
/// (`CALLGATE_TEST_PANIC_AFTER`) only once the test has seen each running,
/// however late it reads them (#736).
struct Seen {
    /// The files the stand-ins write their pids to.
    pids: Vec<std::path::PathBuf>,
    /// The file the panic waits for.
    go: std::path::PathBuf,
}

impl Seen {
    /// The stand-ins that write `files` in `dir`. `command`'s panic waits.
    fn before_the_panic_of(command: &mut Command, dir: &Path, files: &[&str]) -> Seen {
        let go = dir.join("seen");
        command.env("CALLGATE_TEST_PANIC_AFTER", &go);
        Seen {
            pids: files.iter().map(|file| dir.join(file)).collect(),
            go,
        }
    }

    /// Whether each stand-in is in `started`.
    fn all_in(&self, started: &BTreeMap<u32, u64>) -> bool {
        self.pids.iter().all(|file| {
            std::fs::read_to_string(file)
                .ok()
                .and_then(|pid| pid.trim().parse().ok())
                .is_some_and(|pid: u32| started.contains_key(&pid))
        })
    }
}

/// [`run_with`], letting the panic come once the processes of `seen` were
/// read running.
async fn run_until_seen(
    mut command: Command,
    limit: Duration,
    messages: &[Value],
    mut seen: Option<Seen>,
) -> Ended {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let pid = child.id().expect("serve's pid");
    let mut stdin = child.stdin.take();
    if let Some(stdin) = stdin.as_mut() {
        for message in messages {
            stdin
                .write_all(format!("{message}\n").as_bytes())
                .await
                .expect("write a message");
        }
    }
    // The client's side of the stream stays open: nothing here closes it.
    let _stdin = stdin;
    let mut stdout = child.stdout.take().expect("stdout");
    let stderr = child.stderr.take().expect("stderr");
    let reading = tokio::spawn(async move {
        let mut lines = Vec::new();
        let mut reader = tokio::io::BufReader::new(stderr).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            lines.push((Instant::now(), line));
        }
        lines
    });
    let began = Instant::now();
    let mut started = BTreeMap::new();
    let status = loop {
        // Read before the wait, so the last reading is at most 20 ms old
        // when `serve` ends.
        started.extend(descendants(pid));
        if let Some(all) = seen.take_if(|seen| seen.all_in(&started)) {
            std::fs::write(&all.go, b"").expect("let the panic come");
        }
        match tokio::time::timeout(Duration::from_millis(20), child.wait()).await {
            Ok(status) => break status.expect("wait"),
            Err(_) => assert!(
                began.elapsed() < limit,
                "serve did not end within {limit:?} of its start"
            ),
        }
    };
    let at = Instant::now();
    let mut left: Vec<u32> = started.keys().copied().collect();
    while !left.is_empty() && at.elapsed() < Duration::from_secs(2) {
        left.retain(|pid| stat(*pid).is_some_and(|(_, since)| since == started[pid]));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    left.retain(|pid| stat(*pid).is_some_and(|(_, since)| since == started[pid]));
    let mut out = Vec::new();
    let stdout_closed = tokio::time::timeout(Duration::from_secs(5), stdout.read_to_end(&mut out))
        .await
        .is_ok();
    let lines = tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    Ended {
        status,
        at,
        lines,
        stdout_closed,
        started,
        left,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_serve_ends_within_2_s_of_a_panic_on_its_main_thread() {
    // The panic comes 1 s after `serve` began to serve, while it reads its
    // client's stdin (`CALLGATE_TEST_PANIC=serving`, test-hooks builds), so
    // the unwinding would wait for that read. In code mode with a stdio
    // server, `serve` has children by then: the server, the schema worker
    // and the script workers it warms. With nothing else to wait for, the
    // whole run takes a start and the panic: 30 s is far past it, and the
    // end is held to 2 s from the panic below.
    let dir = tempfile::tempdir().expect("dir");
    let svc = server();
    config(
        dir.path(),
        "code",
        &format!(
            "[server.svc]\ncommand = {:?}\nargs = {:?}\n",
            svc.program().display().to_string(),
            svc.args()
        ),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command.env("CALLGATE_TEST_PANIC", "serving");
    let ended = run(command, Duration::from_secs(30)).await;
    assert_eq!(ended.status.code(), Some(101), "{}", ended.stderr());
    assert!(ended.stdout_closed, "the client's stream did not close");
    // One line names the cause, and the end comes within 2 s of it.
    let panicked = ended.the_line("CALLGATE_TEST_PANIC serving");
    let after = ended.at.saturating_duration_since(panicked);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its panic"
    );
    // Nothing it started outlives it by 2 s.
    assert!(
        ended.started.len() >= 2,
        "serve started too few processes to test: {:?}\n{}",
        ended.started,
        ended.stderr()
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} of {:?}",
        ended.left,
        ended.started
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_serve_ends_when_tokio_cannot_start_its_workers() {
    // The case #385 was found with: tokio cannot start a worker thread while
    // the runtime builds. With tokio 1.54, `main` panicked there ("OS can't
    // spawn worker thread"), and the workers it had started kept the
    // unwinding's drop of the runtime waiting, so `serve` hung. Since tokio
    // 1.55 (its #8752), the build returns the error: it shuts down the
    // runtime it made, whose started workers end, and `serve` says it cannot
    // start its async runtime and ends with 1 (#835). Made the same in any
    // layout: one malloc arena (`MALLOC_ARENA_MAX=1`), stacks of 64 MiB
    // (`RUST_MIN_STACK`) and 64 workers under 400 MB of address space
    // (`ulimit -v 400000`): a few workers start, and the next cannot. (Found
    // with 64 workers' own arenas filling the space; in 1 run of 20 those
    // fit, and `serve` failed later at the journal's thread.) The build comes
    // before anything else of the start, so the whole run is held to 10 s: a
    // `serve` that hung in the build, before its line, would not end in it.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "passthrough", "");
    let mut command = Command::new("/bin/sh");
    command.args([
        "-c",
        "ulimit -v 400000 && exec \"$0\" serve --stdio",
        env!("CARGO_BIN_EXE_callgate"),
    ]);
    serve(&mut command, dir.path());
    command
        .env("MALLOC_ARENA_MAX", "1")
        .env("RUST_MIN_STACK", "67108864")
        .env("TOKIO_WORKER_THREADS", "64");
    let ended = run(command, Duration::from_secs(10)).await;
    assert_eq!(ended.status.code(), Some(1), "{}", ended.stderr());
    assert!(ended.stdout_closed, "the client's stream did not close");
    // One line names the cause, the OS's refusal of the thread, and the end
    // comes within 2 s of it. It is an error, not a panic.
    let said = ended.the_line(
        "callgate serve: error: cannot start the async runtime: \
         Resource temporarily unavailable (os error 11)",
    );
    let after = ended.at.saturating_duration_since(said);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its line"
    );
    assert!(!ended.stderr().contains("panicked"), "{}", ended.stderr());
}

// ---- serve's set (#385, the architect's order 8109693850) -------------------------------

/// The keys a config with an approval channel needs, from the `env` store.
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

/// A code-mode config whose `serve` keeps every task of its set: the
/// approval channels `mcp` and `callback` (whose listener is a member, and
/// with which stored runs are swept), and `[telemetry]`, whose exporter is
/// one. Nothing listens at the telemetry endpoint; the exporter only runs.
fn keyed(dir: &Path) {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
        .port();
    let text = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [secrets]\nbackend = \"env\"\n\n[telemetry]\notlp_endpoint = \"http://127.0.0.1:9\"\n\n\
         [approvals]\nchannels = [\"mcp\", \"callback\"]\n\n[approvals.callback]\n\
         url = \"http://127.0.0.1:9/approvals\"\nlisten = \"127.0.0.1:{port}\"\n\
         secret = \"secret:approvals-callback\"\n",
        journal = format!("sqlite:{}", dir.join("journal.db").display()),
    );
    callgate_testkit::home::write_config(&dir.join("callgate.toml"), &text);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_task_serve_keeps_for_its_life_that_panics_ends_serve() {
    // The sweep's loop panics as it starts (`CALLGATE_TEST_STORE=
    // panic:sweep-loop`, test-hooks builds), so it ends long before any
    // stop: `serve` writes its one line, never the `JoinError`'s text,
    // and ends with exit 1 within 2 s of it (the deadline is 1 s).
    let dir = tempfile::tempdir().expect("dir");
    keyed(dir.path());
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_STORE", "panic:sweep-loop");
    let ended = run(command, Duration::from_secs(30)).await;
    assert_eq!(ended.status.code(), Some(1), "{}", ended.stderr());
    assert!(ended.stdout_closed, "the client's stream did not close");
    let said = "the sweep of the stored runs stopped: the task panicked";
    let stopped = ended.the_line(said);
    let after = ended.at.saturating_duration_since(stopped);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its line"
    );
    // The task's own message is only in the hook's line, redacted there.
    let line = ended
        .lines
        .iter()
        .find(|(_, line)| line.contains(said))
        .map(|(_, line)| line.clone())
        .unwrap_or_default();
    assert!(!line.contains("test hook"), "{line}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_serves_set_holds_every_task_it_keeps_for_its_life() {
    // The architect's order on #385: a member cannot be dropped quietly.
    // Each member that joins says so at `debug`; with every one of them
    // configured, the set is exactly these, in this order. The HTTP
    // listener joins in `serve --http`. The health checks' loop is a member
    // from the start, before and after the first server's lease.
    for (args, http) in [
        (&["serve", "--stdio"][..], false),
        (&["serve", "--http", "127.0.0.1:0"][..], true),
    ] {
        let dir = tempfile::tempdir().expect("dir");
        keyed(dir.path());
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command.args(args);
        serve(&mut command, dir.path());
        command.envs(KEYS).env("CALLGATE_LOG", "callgate=debug");
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .expect("start serve");
        let mut stderr = child.stderr.take().expect("stderr");
        let mut said = String::new();
        let began = Instant::now();
        let mut buffer = [0u8; 4096];
        let done = if http {
            "the HTTP listener"
        } else {
            "callgate serve started"
        };
        while !said.contains(done) {
            assert!(began.elapsed() < Duration::from_secs(60), "{said}");
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(1), stderr.read(&mut buffer)).await
            {
                assert!(n > 0, "serve ended: {said}");
                said.push_str(&String::from_utf8_lossy(&buffer[..n]));
            }
        }
        let _ = child.start_kill();
        let _ = child.wait().await;
        let joined: Vec<&str> = said
            .lines()
            .filter(|line| line.contains("joined its set"))
            .filter_map(|line| line.split("member=").nth(1))
            .map(|rest| {
                rest.trim_start_matches('"')
                    .split('"')
                    .next()
                    .unwrap_or(rest)
            })
            .collect();
        let mut expected = vec![
            "the approval callback's listener",
            "the sweep of the stored runs",
            "the telemetry exporter",
            "the observed types' writer",
            "the servers' health checks",
        ];
        if http {
            expected.push("the HTTP listener");
        }
        assert_eq!(joined, expected, "{args:?}: {said}");
    }
}

// ---- children (#385, criterion 4; the design note 8109879593) --------------------------

/// A stand-in server that outlives its input's end, with its `[server.svc]`
/// table. It writes its pid to `server.pid` in `dir`, ignores SIGTERM,
/// leaves a child of its own (`sleep`, whose pid it writes to `child.pid`),
/// and runs the testkit server `svc` (`"$@"`). When `svc` ends on EOF, it
/// goes on. The table's `args` hold `svc`'s scenario, so the lock pins its
/// tool.
fn lingering(dir: &Path) -> (StdioMock, String) {
    use std::os::unix::fs::PermissionsExt as _;

    let svc = server();
    let script = dir.join("lingering.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ > '{dir}/server.pid'\ntrap '' TERM\n\
             sleep 3600 < /dev/null > /dev/null 2>&1 &\necho $! > '{dir}/child.pid'\n\
             \"$@\"\nwhile :; do sleep 1; done\n",
            dir = dir.display()
        ),
    )
    .expect("write the stand-in");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let args: Vec<String> = std::iter::once(svc.program().display().to_string())
        .chain(svc.args().iter().cloned())
        .collect();
    let table = format!(
        "[server.svc]\ncommand = {:?}\nargs = {args:?}\n",
        script.display().to_string()
    );
    (svc, table)
}

/// The files the stand-in writes its pid and its child's to.
const LINGERING: [&str; 2] = ["server.pid", "child.pid"];

/// The stand-in's pid and its child's, as it wrote them.
fn lingering_pids(dir: &Path) -> Vec<u32> {
    LINGERING
        .iter()
        .map(|name| {
            std::fs::read_to_string(dir.join(name))
                .unwrap_or_else(|error| panic!("the stand-in wrote no {name}: {error}"))
                .trim()
                .parse()
                .expect("a pid")
        })
        .collect()
}

/// [`keyed`], with `servers` (the `[server.*]` tables) after it.
fn keyed_with(dir: &Path, servers: &str) {
    keyed(dir);
    let path = dir.join("callgate.toml");
    let text = std::fs::read_to_string(&path).expect("the config") + "\n" + servers;
    callgate_testkit::home::write_config(&path, &text);
}

/// The most a run whose panic waits for the test may take: a hang bound
/// only, past the 120 s the panic itself waits at most.
const WAITING: Duration = Duration::from_secs(150);

/// The rule that lets `svc.ping` through, for a `[server.svc]` table.
const PING_ALLOWED: &str = "[[rule]]\nid = \"ping\"\ntools = [\"svc.ping\"]\nverdict = \"allow\"\n";

/// A client's first messages: `initialize`, then a call of `tool` with
/// `arguments`, which starts the server it reaches.
fn calling(tool: &str, arguments: Value) -> [Value; 3] {
    [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
               "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                          "clientInfo": {"name": "serve-panics", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
               "params": {"name": tool, "arguments": arguments}}),
    ]
}

/// The stand-in and its child were seen running, and neither is 2 s after
/// `serve` ended. That time tells right from wrong: a stand-in nobody killed
/// runs for good, and one killed before the exit needs none of it. A failure
/// leaves nothing behind: what is left is killed first, the stand-in with
/// its group (it leads one).
fn lingering_ended(ended: &Ended, dir: &Path) {
    let pids = lingering_pids(dir);
    for pid in &ended.left {
        let target = if *pid == pids[0] {
            format!("-{pid}")
        } else {
            pid.to_string()
        };
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &target])
            .status();
    }
    for pid in &pids {
        assert!(
            ended.started.contains_key(pid),
            "the stand-in's {pid} was not seen running: {:?}\n{}",
            ended.started,
            ended.stderr()
        );
    }
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the stand-in and its child: {pids:?})\n{}",
        ended.left,
        ended.stderr()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_server_that_outlives_its_input_ends_with_a_panic_on_main() {
    // Criterion 4 (#385): a panic on `main` exits at once, so no destructor
    // and no stop ends the servers. A server that goes on after its input
    // closes, ignoring SIGTERM, with a child of its own, would be left
    // running. The client's call starts it; the panic waits until it runs
    // (`CALLGATE_TEST_PANIC_AFTER`). The hook kills every registered server
    // group before it exits, the child with it.
    let dir = tempfile::tempdir().expect("dir");
    let (_svc, table) = lingering(dir.path());
    config(
        dir.path(),
        "passthrough",
        &format!("{table}\n{PING_ALLOWED}"),
    );
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command.env("CALLGATE_TEST_PANIC", "serving");
    let seen = Seen::before_the_panic_of(&mut command, dir.path(), &LINGERING);
    let messages = calling("svc__ping", json!({}));
    let ended = run_until_seen(command, WAITING, &messages, Some(seen)).await;
    assert_eq!(ended.status.code(), Some(101), "{}", ended.stderr());
    lingering_ended(&ended, dir.path());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_server_that_outlives_its_input_ends_with_serves_early_end() {
    // Criterion 4 for the early end: the client's call starts the
    // stand-in, then the sweep's loop panics (it waits until the stand-in
    // runs). `serve` begins its stop, and its deadline exits 1 s after the
    // line, while the stop still waits out the stand-in's grace. The
    // deadline kills every registered server group before it exits.
    let dir = tempfile::tempdir().expect("dir");
    let (_svc, table) = lingering(dir.path());
    keyed_with(dir.path(), &format!("{table}\n{PING_ALLOWED}"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_STORE", "panic:sweep-loop");
    let seen = Seen::before_the_panic_of(&mut command, dir.path(), &LINGERING);
    let messages = calling("call_tool", json!({"tool": "svc.ping", "arguments": {}}));
    let ended = run_until_seen(command, WAITING, &messages, Some(seen)).await;
    assert_eq!(ended.status.code(), Some(1), "{}", ended.stderr());
    ended.the_line("the sweep of the stored runs stopped: the task panicked");
    lingering_ended(&ended, dir.path());
}

// ---- each member's own end (#385, the architect's answer on M11) -----------------------

/// The testkit server `svc`'s `[server.svc]` table, and the rule that lets
/// its tool through.
fn svc_allowed(svc: &StdioMock) -> String {
    format!(
        "[server.svc]\ncommand = {:?}\nargs = {:?}\n\n{PING_ALLOWED}",
        svc.program().display().to_string(),
        svc.args()
    )
}

#[rstest::rstest]
#[case::http_listener("http-listener", "the HTTP listener")]
#[case::callback_listener("callback-listener", "the approval callback's listener")]
#[case::telemetry_exporter("telemetry-exporter", "the telemetry exporter")]
#[case::health_checks("health-checks", "the servers' health checks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_each_task_serve_keeps_for_its_life_ends_serve_when_it_panics(
    #[case] hook: &str,
    #[case] member: &str,
) {
    // The architect's answer on #577 (M11): the sweep's test shows the
    // mechanism, and a member whose own end is never sent would be #385
    // again for that member. So each other member panics as it starts
    // (`CALLGATE_TEST_PANIC_MEMBER`, test-hooks builds), and `serve` ends as
    // in the sweep's test: exit 1, within 2 s of the one line that names
    // the member, with no text of the panic in it. The HTTP listener is
    // `serve --http`'s. The health checks' loop starts with the first
    // lease, so the client's call starts `svc`.
    let dir = tempfile::tempdir().expect("dir");
    let svc = server();
    keyed_with(dir.path(), &svc_allowed(&svc));
    let http = hook == "http-listener";
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    if http {
        command.args(["serve", "--http", "127.0.0.1:0"]);
    } else {
        command.args(["serve", "--stdio"]);
    }
    serve(&mut command, dir.path());
    command.envs(KEYS).env("CALLGATE_TEST_PANIC_MEMBER", hook);
    let messages = if http {
        Vec::new()
    } else {
        calling("call_tool", json!({"tool": "svc.ping", "arguments": {}})).to_vec()
    };
    let ended = run_with(command, Duration::from_secs(30), &messages).await;
    assert_eq!(ended.status.code(), Some(1), "{}", ended.stderr());
    assert!(ended.stdout_closed, "the client's stream did not close");
    let said = format!("{member} stopped: the task panicked");
    let stopped = ended.the_line(&said);
    let after = ended.at.saturating_duration_since(stopped);
    assert!(
        after < Duration::from_secs(2),
        "serve ended {after:?} after its line"
    );
    let line = ended
        .lines
        .iter()
        .find(|(_, line)| line.contains(&said))
        .map(|(_, line)| line.clone())
        .unwrap_or_default();
    assert!(!line.contains("test hook"), "{line}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_health_check_that_panics_stops_its_server_and_says_so() {
    // Row 10b of #385 (the architect's 8109693850): a health check that
    // panics is recovered on purpose, but not silently. One line names its
    // server and says only that the task panicked, and the check counts as
    // failed: its server stops, and the next call starts it again. `serve`
    // goes on. The first check panics (`CALLGATE_TEST_PANIC_MEMBER=
    // health-check`), with checks every 1 s (`CALLGATE_TEST_HEALTH_MS`): the
    // first check comes a second after the lease, which leaves the first
    // call time to finish on a loaded runner (the tester's nit on #577).
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    let dir = tempfile::tempdir().expect("dir");
    let svc = server();
    config(dir.path(), "passthrough", &svc_allowed(&svc));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .env("CALLGATE_TEST_PANIC_MEMBER", "health-check")
        .env("CALLGATE_TEST_HEALTH_MS", "1000");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut answers = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let reading = {
        let said = said.clone();
        let mut lines = tokio::io::BufReader::new(child.stderr.take().expect("stderr")).lines();
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                said.lock().expect("lines").push(line);
            }
        })
    };
    let stderr = || said.lock().expect("lines").join("\n");
    for message in calling("svc__ping", json!({})) {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .expect("write a message");
    }
    /// The answer to request `id`, the lines before it skipped.
    async fn answered(
        id: u64,
        answers: &mut tokio::io::Lines<tokio::io::BufReader<tokio::process::ChildStdout>>,
    ) -> Value {
        loop {
            let line = tokio::time::timeout(Duration::from_secs(30), answers.next_line())
                .await
                .expect("an answer within 30 s")
                .expect("read")
                .expect("serve's output ended");
            let answer: Value = serde_json::from_str(&line).expect("JSON-RPC");
            if answer["id"] == id {
                return answer;
            }
        }
    }
    let first = answered(2, &mut answers).await;
    assert_eq!(first["result"]["isError"], false, "{first}");
    let pids = svc.pids();
    assert_eq!(pids.len(), 1, "{pids:?}");
    // The first check panics: one line, its server's name and only that it
    // panicked.
    let began = Instant::now();
    let line = loop {
        if let Some(line) = said
            .lock()
            .expect("lines")
            .iter()
            .find(|line| line.contains("a health check ended"))
        {
            break line.clone();
        }
        assert!(
            began.elapsed() < Duration::from_secs(30),
            "no health check ended within 30 s:\n{}",
            stderr()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(line.contains("svc"), "{line}");
    assert!(line.contains("the task panicked"), "{line}");
    assert!(!line.contains("test hook"), "{line}");
    // It counts as failed: the server stops.
    let began = Instant::now();
    while stat(pids[0]).is_some() {
        assert!(
            began.elapsed() < Duration::from_secs(30),
            "the server still runs 30 s after its check panicked:\n{}",
            stderr()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The next call starts it again, and `serve` goes on.
    let again = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                       "params": {"name": "svc__ping", "arguments": {}}});
    stdin
        .write_all(format!("{again}\n").as_bytes())
        .await
        .expect("write a call");
    let second = answered(3, &mut answers).await;
    assert_eq!(second["result"]["isError"], false, "{second}");
    assert_eq!(svc.pids().len(), 2, "{:?}", svc.pids());
    assert!(
        child.try_wait().expect("serve's status").is_none(),
        "serve ended:\n{}",
        stderr()
    );
    let _ = child.start_kill();
    let _ = child.wait().await;
    reading.abort();
}

// ---- the executor's children (#385, criterion 4; the children PR) ----------------------

/// `pid`'s parent and the CPU time it has used, in clock ticks (user and
/// system), from `/proc/<pid>/stat`.
fn parent_and_cpu(pid: u32) -> Option<(u32, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let after: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
    // After the name: state, parent, ..., utime (field 14, 11th here) and
    // stime (field 15).
    let user: u64 = after.get(11)?.parse().ok()?;
    let system: u64 = after.get(12)?.parse().ok()?;
    Some((after.get(1)?.parse().ok()?, user + system))
}

/// Waits until a `callgate-worker` whose parent runs in `dir` (the `serve`
/// started there) has used 0.3 s of CPU time, at most 60 s, then writes its
/// pid to `file`, which the panic waits for (`CALLGATE_TEST_PANIC_AFTER`).
/// Its pid, or `None` if no worker got that busy.
async fn busy_worker(dir: std::path::PathBuf, file: std::path::PathBuf) -> Option<u32> {
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(60) {
        for entry in std::fs::read_dir("/proc").expect("/proc").flatten() {
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.parse::<u32>().ok())
            else {
                continue;
            };
            let named = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .is_ok_and(|name| name.trim() == "callgate-worker");
            if !named {
                continue;
            }
            let Some((parent, ticks)) = parent_and_cpu(pid) else {
                continue;
            };
            let ours =
                std::fs::read_link(format!("/proc/{parent}/cwd")).is_ok_and(|cwd| cwd == dir);
            if ours && ticks >= 30 {
                std::fs::write(&file, pid.to_string()).expect("write the busy worker's pid");
                return Some(pid);
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_worker_mid_run_ends_with_a_panic_on_main() {
    // Criterion 4 for the executor (#385, the design note 8109879593): a
    // worker in a long computation reads nothing, so it does not see its
    // input close when `serve` exits; it would run on to its run's limits.
    // The client's script loops; once a worker has used 0.3 s of CPU on it,
    // the test lets the panic come (`CALLGATE_TEST_PANIC_AFTER`). The hook
    // kills every registered child before it exits: the busy worker is not
    // running 2 s after `serve` ended.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "code", "");
    let busy = dir.path().join("busy.pid");
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .env("CALLGATE_TEST_PANIC", "serving")
        .env("CALLGATE_TEST_PANIC_AFTER", &busy);
    let watching = tokio::spawn(busy_worker(
        dir.path().canonicalize().expect("the dir's path"),
        busy.clone(),
    ));
    let messages = calling("execute_code", json!({"code": "while True:\n    pass\n"}));
    let ended = run_with(command, Duration::from_secs(90), &messages).await;
    let worker = watching.await.expect("the watcher");
    // A failure leaves nothing behind.
    for pid in &ended.left {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &pid.to_string()])
            .status();
    }
    assert_eq!(ended.status.code(), Some(101), "{}", ended.stderr());
    let worker = worker.unwrap_or_else(|| {
        panic!(
            "no worker ran the script for 0.3 s of CPU within 60 s\n{}",
            ended.stderr()
        )
    });
    assert!(
        ended.started.contains_key(&worker),
        "the busy worker {worker} was not seen running: {:?}",
        ended.started
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the busy worker: {worker})\n{}",
        ended.left,
        ended.stderr()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_worker_that_ignores_sigterm_ends_with_a_panic_on_main() {
    // The exit's kill is SIGKILL, which a child cannot ignore. A stand-in
    // script worker (`CALLGATE_WORKER`) ignores SIGTERM, reads nothing and
    // never becomes ready; the pool starts it with `serve`, and the panic
    // waits until it runs. It is not running 2 s after `serve` ended.
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "code", "[execute]\npool_size = 1\n");
    let worker = dir.path().join("worker.sh");
    let started = dir.path().join("worker.pid");
    std::fs::write(
        &worker,
        format!(
            "#!/bin/sh\ntrap '' TERM\necho $$ > '{}'\nexec sleep 300\n",
            started.display()
        ),
    )
    .expect("write the stand-in worker");
    std::fs::set_permissions(&worker, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .env("CALLGATE_WORKER", &worker)
        .env("CALLGATE_TEST_PANIC", "serving");
    let seen = Seen::before_the_panic_of(&mut command, dir.path(), &["worker.pid"]);
    let ended = run_until_seen(command, WAITING, &[], Some(seen)).await;
    // A failure leaves nothing behind.
    for pid in &ended.left {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &pid.to_string()])
            .status();
    }
    assert_eq!(ended.status.code(), Some(101), "{}", ended.stderr());
    let pid: u32 = std::fs::read_to_string(&started)
        .expect("the stand-in's pid")
        .trim()
        .parse()
        .expect("a pid");
    assert!(
        ended.started.contains_key(&pid),
        "the stand-in worker {pid} was not seen running: {:?}",
        ended.started
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the stand-in worker: {pid})\n{}",
        ended.left,
        ended.stderr()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_a_worker_mid_run_ends_when_serve_exits_on_a_closed_stderr() {
    // Point 2 of the architect's read of #610 (8128678772): a write to a
    // closed stdout or stderr is a third exit that runs no stop
    // (`output::failed`, exit 141). The client's stderr is closed from the
    // start, which `serve`'s logs survive (#161); the client's script loops;
    // once a worker is busy, the sweep's loop panics (it waits for the file
    // `CALLGATE_TEST_PANIC_AFTER` names), and `serve` writes its line on the
    // closed stderr and exits 141. The busy worker is not running 2 s later.
    let dir = tempfile::tempdir().expect("dir");
    keyed_with(dir.path(), "");
    let busy = dir.path().join("busy.pid");
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_STORE", "panic:sweep-loop")
        .env("CALLGATE_TEST_PANIC_AFTER", &busy);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(writer))
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let pid = child.id().expect("serve's pid");
    let mut stdin = child.stdin.take().expect("stdin");
    for message in calling("execute_code", json!({"code": "while True:\n    pass\n"})) {
        tokio::io::AsyncWriteExt::write_all(&mut stdin, format!("{message}\n").as_bytes())
            .await
            .expect("write a message");
    }
    let watching = tokio::spawn(busy_worker(
        dir.path().canonicalize().expect("the dir's path"),
        busy.clone(),
    ));
    let began = Instant::now();
    let mut started = BTreeMap::new();
    let status = loop {
        started.extend(descendants(pid));
        match tokio::time::timeout(Duration::from_millis(20), child.wait()).await {
            Ok(status) => break status.expect("wait"),
            Err(_) => assert!(
                began.elapsed() < Duration::from_secs(90),
                "serve did not end within 90 s"
            ),
        }
    };
    let worker = watching.await.expect("the watcher");
    let at = Instant::now();
    let mut left: Vec<u32> = started.keys().copied().collect();
    while !left.is_empty() && at.elapsed() < Duration::from_secs(2) {
        left.retain(|pid| stat(*pid).is_some_and(|(_, since)| since == started[pid]));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    left.retain(|pid| stat(*pid).is_some_and(|(_, since)| since == started[pid]));
    // A failure leaves nothing behind.
    for pid in &left {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &pid.to_string()])
            .status();
    }
    drop(stdin);
    assert_eq!(
        status.code(),
        Some(141),
        "serve did not exit on its closed stderr"
    );
    let worker = worker.expect("no worker ran the script for 0.3 s of CPU within 60 s");
    assert!(
        started.contains_key(&worker),
        "the busy worker {worker} was not seen running: {started:?}"
    );
    assert!(
        left.is_empty(),
        "still running 2 s after serve ended: {left:?} (the busy worker: {worker})"
    );
}

// ---- a start after an exit's kill (#850, the ruling 8286965335) ------------------------

/// The record the exits with no stop keep in test-hooks builds
/// (`callgate_proto::test_exit`), in `dir`: one line per spawn, per exit
/// and per read of a registry, in the order they happened.
const EXIT_RECORD: &str = "exit.record";

/// The record's lines.
fn exit_record(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join(EXIT_RECORD))
        .unwrap_or_default()
        .lines()
        .map(str::to_owned)
        .collect()
}

/// The record's lines from the first that starts with `read <registry>`
/// on, and the numbers that line read. Panics when there is none.
fn from_the_read<'a>(record: &'a [String], registry: &str) -> (&'a [String], Vec<u32>) {
    let mark = format!("read {registry}");
    let at = record
        .iter()
        .position(|line| line.starts_with(&mark))
        .unwrap_or_else(|| panic!("the exit never read its {registry}: {record:#?}"));
    let read = record[at]
        .split_whitespace()
        .skip(2)
        .filter_map(|id| id.parse().ok())
        .collect();
    (&record[at..], read)
}

/// No line of `after` (the record from an exit's read of `registry` on) is
/// a spawn of `kind`: no start began after the exit closed that registry,
/// by the record and not by time (rules 1 and 2 of 8286965335).
fn no_spawn_after_the_read(record: &[String], registry: &str, kind: &str) {
    let (after, _) = from_the_read(record, registry);
    let spawn = format!("spawn {kind} ");
    let late: Vec<&String> = after
        .iter()
        .filter(|line| line.starts_with(&spawn))
        .collect();
    assert!(
        late.is_empty(),
        "a {kind} was spawned after the exit read its {registry}: {late:?}\n{record:#?}"
    );
}

/// The number the record's `hold <who> <pid>` line gives.
fn held(record: &[String], who: &str) -> u32 {
    let mark = format!("hold {who} ");
    record
        .iter()
        .find_map(|line| line.strip_prefix(&mark))
        .and_then(|pid| pid.trim().parse().ok())
        .unwrap_or_else(|| panic!("no spawn of {who} was held: {record:#?}"))
}

/// A stand-in stdio server that never answers, so its start lasts until
/// something ends it, with its `[server.svc]` table and the rule that lets
/// `svc.ping` through. Each of its starts adds its pid to `svc.pids` and
/// writes `svc.started`; it leads a group of its own, as every server does.
fn never_answering(dir: &Path) -> String {
    use std::os::unix::fs::PermissionsExt as _;

    let script = dir.join("never-answering.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ >> '{dir}/svc.pids'\n: > '{dir}/svc.started'\nexec sleep 3600\n",
            dir = dir.display()
        ),
    )
    .expect("write the stand-in");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    format!(
        "[server.svc]\ncommand = {:?}\n\n{PING_ALLOWED}",
        script.display().to_string()
    )
}

/// Every start of the stand-in, by its pid, in order.
fn starts(dir: &Path) -> Vec<u32> {
    std::fs::read_to_string(dir.join("svc.pids"))
        .unwrap_or_default()
        .lines()
        .filter_map(|pid| pid.trim().parse().ok())
        .collect()
}

/// The running processes (not zombies) whose group is one of `groups`.
fn in_groups(groups: &[u32]) -> Vec<u32> {
    std::fs::read_dir("/proc")
        .expect("/proc")
        .filter_map(|entry| {
            let pid: u32 = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let after: Vec<&str> = stat[stat.rfind(')')? + 1..].split_whitespace().collect();
            // After the name: state, parent, group.
            let group: u32 = after.get(2)?.parse().ok()?;
            (*after.first()? != "Z" && groups.contains(&group)).then_some(pid)
        })
        .collect()
}

/// [`keyed_with`], in passthrough mode: the client's `tools/call` of
/// `svc__ping` waits on the server's start, as a request does.
fn keyed_passthrough(dir: &Path, servers: &str) {
    keyed_with(dir, servers);
    let path = dir.join("callgate.toml");
    let text = std::fs::read_to_string(&path)
        .expect("the config")
        .replacen("mode = \"code\"", "mode = \"passthrough\"", 1);
    callgate_testkit::home::write_config(&path, &text);
}

/// The three exits with no stop (#385, #610).
#[derive(Debug, Clone, Copy)]
enum Exit {
    /// A panic on `main`: exit 101.
    PanicOnMain,
    /// The sweep's loop panics, `serve` begins its stop, and the early-end
    /// deadline exits 1 while the stop waits on the server's start.
    EarlyEnd,
    /// As the early end, with the client's stderr closed from the start:
    /// `serve`'s line on it fails, and it exits 141 (`output::failed`).
    ClosedOutput,
}

/// What `serve` did in [`exit_with_a_start_under_way`]: its status, its
/// stderr (empty when it was closed), and the processes of the stand-in's
/// groups still running 2 s after it ended.
struct ExitEnded {
    status: std::process::ExitStatus,
    stderr: String,
    left: Vec<u32>,
}

/// `serve` in `dir`, set up by the caller, run to `exit` while the
/// stand-in's start is under way and three `tools/call` of `svc__ping` wait
/// on it. The exit comes once the stand-in runs (`svc.started`). What is
/// left is killed before this returns, so a failure leaves nothing.
async fn exit_with_a_start_under_way(mut command: Command, dir: &Path, exit: Exit) -> ExitEnded {
    use tokio::io::AsyncWriteExt as _;

    command.env("CALLGATE_TEST_PANIC_AFTER", dir.join("svc.started"));
    match exit {
        Exit::PanicOnMain => command.env("CALLGATE_TEST_PANIC", "serving"),
        Exit::EarlyEnd | Exit::ClosedOutput => {
            command.env("CALLGATE_TEST_STORE", "panic:sweep-loop")
        }
    };
    let stderr = match exit {
        Exit::ClosedOutput => {
            let (reader, writer) = std::io::pipe().expect("a pipe");
            drop(reader);
            Stdio::from(writer)
        }
        Exit::PanicOnMain | Exit::EarlyEnd => Stdio::piped(),
    };
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(stderr)
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let mut stdin = child.stdin.take().expect("stdin");
    let [initialize, initialized, _] = calling("svc__ping", json!({}));
    let mut messages = vec![initialize, initialized];
    messages.extend((2..5).map(|id| {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "svc__ping", "arguments": {}}})
    }));
    for message in messages {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .expect("write a message");
    }
    let reading = child.stderr.take().map(|mut stderr| {
        tokio::spawn(async move {
            let mut text = String::new();
            let _ = stderr.read_to_string(&mut text).await;
            text
        })
    });
    // The client's side stays open: `serve` ends of its exit alone.
    let Ok(status) = tokio::time::timeout(Duration::from_secs(90), child.wait()).await else {
        let _ = child.start_kill();
        for pid in starts(dir) {
            let _ = std::process::Command::new("kill")
                .args(["-s", "KILL", "--", &format!("-{pid}")])
                .stderr(Stdio::null())
                .status();
        }
        // On the closed-output exit with no `exit` line, this is #853's
        // hang, not #850's.
        panic!(
            "serve did not end within 90 s (a hang bound; #853's on the closed-output exit when the record has no `exit` line): {:#?}",
            exit_record(dir)
        );
    };
    let status = status.expect("wait");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = in_groups(&starts(dir));
    for pid in starts(dir) {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{pid}")])
            .stderr(Stdio::null())
            .status();
    }
    drop(stdin);
    let stderr = match reading {
        Some(reading) => tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
        None => String::new(),
    };
    ExitEnded {
        status,
        stderr,
        left,
    }
}

/// The journal `serve` left in `dir` after its exit (#850, answer 1 of
/// 8287841746): every run's entries, each run's chain checked to verify.
/// A run with no `run_finished` is one whose tail the exit cut, which the
/// journal's rule for a cut tail covers: each entry is written whole or not
/// at all, and the entries before the cut verify as a chain. The row says
/// which case it met, on stderr, and returns the runs that were cut.
async fn journal_after_the_exit(
    dir: &Path,
    exit: &str,
) -> (Vec<callgate_journal::Entry>, Vec<String>) {
    let entries = crate::support::journal_entries(dir).await;
    let mut runs: BTreeMap<&str, Vec<callgate_journal::Entry>> = BTreeMap::new();
    for entry in &entries {
        runs.entry(entry.run_id.as_str())
            .or_default()
            .push(entry.clone());
    }
    let mut cut = Vec::new();
    for (run, chain) in &runs {
        callgate_journal::verify_chain(chain).unwrap_or_else(|error| {
            panic!(
                "{exit}: run {run}'s chain does not verify after the exit: {error:?}\n{chain:#?}"
            )
        });
        if !chain
            .iter()
            .any(|entry| entry.kind == callgate_journal::EntryKind::RunFinished)
        {
            cut.push((*run).to_owned());
        }
    }
    if cut.is_empty() {
        eprintln!(
            "{exit}: the journal verifies, {} runs, each whole",
            runs.len()
        );
    } else {
        eprintln!(
            "{exit}: the journal verifies, {} runs, {} cut by the exit before `run_finished`: {cut:?}",
            runs.len(),
            cut.len()
        );
    }
    (entries, cut)
}

#[rstest::rstest]
#[case::panic_on_main(Exit::PanicOnMain, 101)]
#[case::early_end(Exit::EarlyEnd, 1)]
// The closed-output case can fail on `main` for a second cause, #853's:
// `output::stderr` holds the stderr lock while `failed` waits for the
// servers' stop, and a server started by a request logs its reap at `info`,
// which waits for that lock. That failure is "serve did not end within
// 90 s (a hang bound)" with no `exit` line in the record. A server left
// running, or a spawn after the read, is #850's.
#[case::closed_output(Exit::ClosedOutput, 141)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_850_no_server_starts_after_an_exits_kill(#[case] exit: Exit, #[case] code: i32) {
    // F2 of 8286931587, the order that left servers running (#850): the
    // stand-in's start is under way, and requests wait on it. The exit's
    // kill ends the stand-in, its start fails, and a request that waited
    // starts it again while the exit goes on. The exit is held 300 ms after
    // its kill (test-hooks builds), so such a start shows. By the rule of
    // 8286965335 the exit closes the registry before it reads it: no server
    // is spawned after that read, by `serve`'s own record, and nothing of
    // any start of the stand-in runs 2 s after `serve` ended.
    let dir = tempfile::tempdir().expect("dir");
    keyed_passthrough(dir.path(), &never_answering(dir.path()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_EXIT_HOLD_MS", "300");
    let ended = exit_with_a_start_under_way(command, dir.path(), exit).await;
    let record = exit_record(dir.path());
    assert_eq!(
        ended.status.code(),
        Some(code),
        "{}\n{record:#?}",
        ended.stderr
    );
    assert!(
        record
            .iter()
            .take_while(|line| *line != "exit")
            .any(|line| line == "spawn server svc"),
        "the stand-in was not started before the exit: {record:#?}\n{}",
        ended.stderr
    );
    no_spawn_after_the_read(&record, "servers", "server");
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the stand-in's starts: {:?})\n{record:#?}\n{}",
        ended.left,
        starts(dir.path()),
        ended.stderr
    );
    // The journal verifies after each of the three exits (answer 1 of
    // 8287841746), whole or with a tail the exit cut.
    journal_after_the_exit(dir.path(), &format!("{exit:?}")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_850_a_request_refused_at_an_exit_is_journaled_rejected_and_never_sent() {
    // Answer 1 of 8287841746 (#850): a request whose start the exit refuses
    // may still be journaled and answered before the process ends, and the
    // call was not sent, so the journal says so. F2 on a panic on `main`,
    // as in `dx_001_850_no_server_starts_after_an_exits_kill`: three
    // `tools/call` of `svc__ping` wait on the stand-in's start, the exit's
    // kill ends it, and the exit is held 300 ms after its kill (test-hooks
    // builds), which gives the requests their time. Read after `serve`
    // ended: each of the three calls is journaled once, as `rejected` with
    // `server_unavailable`; nothing was sent (no `decision` that allows a
    // call, no `result`); and the journal verifies.
    let dir = tempfile::tempdir().expect("dir");
    keyed_passthrough(dir.path(), &never_answering(dir.path()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_EXIT_HOLD_MS", "300");
    let ended = exit_with_a_start_under_way(command, dir.path(), Exit::PanicOnMain).await;
    let record = exit_record(dir.path());
    assert_eq!(
        ended.status.code(),
        Some(101),
        "{}\n{record:#?}",
        ended.stderr
    );
    let (entries, _) = journal_after_the_exit(dir.path(), "PanicOnMain").await;
    let calls: Vec<&callgate_journal::Entry> = entries
        .iter()
        .filter(|entry| {
            entry.kind == callgate_journal::EntryKind::Call && entry.data["tool"] == "svc__ping"
        })
        .collect();
    assert_eq!(
        calls.len(),
        3,
        "each of the three calls is journaled once after the exit: {calls:#?}\n{record:#?}\n{}",
        ended.stderr
    );
    for call in &calls {
        assert_eq!(
            (call.data["status"].as_str(), call.data["code"].as_str()),
            (Some("rejected"), Some("server_unavailable")),
            "a call refused at the exit is journaled as rejected: {call:#?}"
        );
    }
    let sent: Vec<&callgate_journal::Entry> = entries
        .iter()
        .filter(|entry| {
            entry.kind == callgate_journal::EntryKind::Result
                || (entry.kind == callgate_journal::EntryKind::Decision
                    && entry.data["verdict"] == "allow")
        })
        .collect();
    assert!(
        sent.is_empty(),
        "nothing was sent, and the journal says nothing was: {sent:#?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_850_a_server_spawned_and_not_yet_registered_is_killed_by_a_panic() {
    // F1 of 8286931587 (#850): the stand-in's spawn is held after its
    // process runs and before its group is registered (test-hooks builds),
    // until the panic's kill has begun, and 20 ms more. By rule 3 of
    // 8286965335 that time is inside the count of spawns in flight, which
    // the exit waits for before it reads: the stand-in is in what the exit
    // read, and it is not running 2 s after `serve` ended.
    let dir = tempfile::tempdir().expect("dir");
    keyed_passthrough(dir.path(), &never_answering(dir.path()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_HOLD_ENTRY", "server:svc");
    let ended = exit_with_a_start_under_way(command, dir.path(), Exit::PanicOnMain).await;
    let record = exit_record(dir.path());
    assert_eq!(
        ended.status.code(),
        Some(101),
        "{}\n{record:#?}",
        ended.stderr
    );
    let pid = held(&record, "server:svc");
    let (_, read) = from_the_read(&record, "servers");
    assert!(
        read.contains(&pid),
        "the held stand-in {pid} was not in what the exit read ({read:?}): {record:#?}\n{}",
        ended.stderr
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the held stand-in: {pid})\n{record:#?}\n{}",
        ended.left,
        ended.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_850_no_worker_starts_after_a_panics_kill() {
    // F2 for the executor (#850): the pool replaces a worker that ended. A
    // worker runs the client's loop; once it is busy the panic comes, and
    // the exit is held 300 ms after its kill (test-hooks builds). The
    // kill ends the busy worker, its run fails, and the pool starts another
    // while the exit goes on. By rules 1 and 2 of 8286965335 no child is
    // spawned after the exit read its registry, by `serve`'s record.
    // Nothing is left either way, and the row holds that too: a new worker
    // is idle, and reads its input, so it ends when `serve` has exited.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "code", "");
    let busy = dir.path().join("busy.pid");
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .env("CALLGATE_TEST_PANIC", "serving")
        .env("CALLGATE_TEST_PANIC_AFTER", &busy)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_EXIT_HOLD_MS", "300");
    let watching = tokio::spawn(busy_worker(
        dir.path().canonicalize().expect("the dir's path"),
        busy.clone(),
    ));
    let messages = calling("execute_code", json!({"code": "while True:\n    pass\n"}));
    let ended = run_with(command, Duration::from_secs(90), &messages).await;
    let worker = watching.await.expect("the watcher");
    for pid in &ended.left {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &pid.to_string()])
            .status();
    }
    let record = exit_record(dir.path());
    assert_eq!(
        ended.status.code(),
        Some(101),
        "{}\n{record:#?}",
        ended.stderr()
    );
    let worker = worker.unwrap_or_else(|| {
        panic!(
            "no worker ran the script for 0.3 s of CPU within 60 s\n{}",
            ended.stderr()
        )
    });
    let (_, read) = from_the_read(&record, "children");
    assert!(
        read.contains(&worker),
        "the busy worker {worker} was not in what the exit read ({read:?}): {record:#?}"
    );
    no_spawn_after_the_read(&record, "children", "child");
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?}\n{record:#?}\n{}",
        ended.left,
        ended.stderr()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_850_a_worker_spawned_and_not_yet_entered_is_read_by_a_panics_kill() {
    // F1 for the executor (#850): the pool's one worker is held after its
    // process runs and before it is entered (test-hooks builds), until the
    // panic's kill has begun, and 20 ms more. By rule 3 of 8286965335 the
    // exit waits for it, so the worker is in what the exit read. A worker
    // held here cannot be left, and the row holds that too: it has not
    // been given a run, so it reads its input, and that ends with `serve`.
    let dir = tempfile::tempdir().expect("dir");
    config(dir.path(), "code", "[execute]\npool_size = 1\n");
    let record_file = dir.path().join(EXIT_RECORD);
    let go = dir.path().join("held");
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .env("CALLGATE_TEST_PANIC", "serving")
        .env("CALLGATE_TEST_PANIC_AFTER", &go)
        .env("CALLGATE_TEST_EXIT_RECORD", &record_file)
        .env("CALLGATE_TEST_HOLD_ENTRY", "child:callgate-worker");
    // The panic comes once the worker's spawn is held.
    let watching = {
        let dir = dir.path().to_owned();
        tokio::spawn(async move {
            let began = Instant::now();
            while began.elapsed() < Duration::from_secs(60) {
                if exit_record(&dir)
                    .iter()
                    .any(|line| line.starts_with("hold child:callgate-worker "))
                {
                    std::fs::write(dir.join("held"), b"").expect("let the panic come");
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
    };
    let ended = run_with(command, WAITING, &[]).await;
    watching.await.expect("the watcher");
    for pid in &ended.left {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &pid.to_string()])
            .status();
    }
    let record = exit_record(dir.path());
    assert_eq!(
        ended.status.code(),
        Some(101),
        "{}\n{record:#?}",
        ended.stderr()
    );
    let pid = held(&record, "child:callgate-worker");
    let (_, read) = from_the_read(&record, "children");
    assert!(
        read.contains(&pid),
        "the held worker {pid} was not in what the exit read ({read:?}): {record:#?}\n{}",
        ended.stderr()
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the held worker: {pid})\n{record:#?}\n{}",
        ended.left,
        ended.stderr()
    );
}

// --- a write that fails while a server is reaped (#853) --------------------

/// The most a failed write's exit may take in #853's rows a to c: from the
/// test's go, which the failed write follows by 100 ms, to `serve`'s end.
/// The fix names its own bound (rule 3 of #853); this row's is that bound
/// with room for a loaded runner, and changes with it in a commit of its
/// own if the named bound is larger.
const CLOSED_OUTPUT_BOUND: Duration = Duration::from_secs(10);

/// The stand-in of #853's rows a to c: a shell that waits for the testkit
/// server `svc` (`"$@"`) rather than becoming it, so the stop's signal ends
/// the shell and its reap is logged at `info`. It writes its pid to
/// `svc.pids`. With `[servers] load = "first_use"` no load starts it: the
/// first request that needs it does, and once that request has its answer
/// the server is idle, so it is the stop's own thread that reaps it (a
/// start that fails is reaped where its connection is dropped).
fn waiting_for_the_mock(dir: &Path) -> (StdioMock, String) {
    use std::os::unix::fs::PermissionsExt as _;

    let svc = server();
    let script = dir.join("waiting.sh");
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\necho $$ >> '{dir}/svc.pids'\n\"$@\"\n",
            dir = dir.display()
        ),
    )
    .expect("write the stand-in");
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let args: Vec<String> = std::iter::once(svc.program().display().to_string())
        .chain(svc.args().iter().cloned())
        .collect();
    let table = format!(
        "[server.svc]\ncommand = {:?}\nargs = {args:?}\n\n{PING_ALLOWED}\n[servers]\nload = \"first_use\"\n",
        script.display().to_string()
    );
    (svc, table)
}

/// Kills every group of the stand-in's starts (they lead their groups).
fn kill_starts(dir: &Path) {
    for pid in starts(dir) {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{pid}")])
            .stderr(Stdio::null())
            .status();
    }
}

/// What `serve` did in #853's rows: its status, how long it took from the
/// test's go (the failed write follows it by 100 ms) to its end, what it
/// wrote to stderr when that was open, and the processes of the stand-in's
/// groups still running 2 s after it ended.
struct WriteFailed {
    status: std::process::ExitStatus,
    took: Duration,
    stderr: String,
    left: Vec<u32>,
}

/// Waits for `child`, `serve`, to end after the test's go, at most 90 s (a
/// hang bound), and collects what is left 2 s after, which it kills.
async fn ended_after_the_go(
    child: &mut tokio::process::Child,
    dir: &Path,
    stderr: Option<tokio::task::JoinHandle<String>>,
) -> WriteFailed {
    std::fs::write(dir.join("go"), b"").expect("the go");
    let began = Instant::now();
    let Ok(status) = tokio::time::timeout(Duration::from_secs(90), child.wait()).await else {
        let _ = child.start_kill();
        kill_starts(dir);
        panic!(
            "serve did not end within 90 s (a hang bound; #853's when the record has no `exit` line): {:#?}",
            exit_record(dir)
        );
    };
    let took = began.elapsed();
    let status = status.expect("wait");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = in_groups(&starts(dir));
    kill_starts(dir);
    let stderr = match stderr {
        Some(reading) => tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default(),
        None => String::new(),
    };
    WriteFailed {
        status,
        took,
        stderr,
        left,
    }
}

#[rstest::rstest]
#[case::default_level(None)]
#[case::debug_level(Some("debug"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_853_a_closed_stderr_ends_serve_while_a_server_a_request_started_is_reaped(
    #[case] level: Option<&str>,
) {
    // Rows a and b of #853: `serve`'s stderr is closed. A request starts
    // the stand-in and has its answer, so the server is idle. Then
    // `serve`'s early end writes its line to stderr, the write fails, and
    // its exit stops the servers: the stop's thread kills and reaps the
    // stand-in and logs the reap at `info`. On `main` the failed write
    // holds the stderr lock while that thread is joined, and the log line
    // waits for the lock, so `serve` never ends. By the rule of #853,
    // `serve` ends within the bound with 141, and no process of the
    // stand-in is left. Row a runs at the default level; row b at `debug`,
    // where more of the stop is logged.
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let dir = tempfile::tempdir().expect("dir");
    let (_svc, table) = waiting_for_the_mock(dir.path());
    keyed_passthrough(dir.path(), &table);
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_PANIC_AFTER", dir.path().join("go"))
        .env("CALLGATE_TEST_STORE", "panic:sweep-loop");
    if let Some(level) = level {
        command.env("CALLGATE_LOG", level);
    }
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(writer))
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let mut stdin = child.stdin.take().expect("stdin");
    for message in calling("svc__ping", json!({})) {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .expect("write a message");
    }
    let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let answer = tokio::time::timeout(Duration::from_secs(30), async {
        while let Ok(Some(line)) = lines.next_line().await {
            if serde_json::from_str::<Value>(&line).is_ok_and(|message| message["id"] == 2) {
                return Some(line);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    let Some(answer) = answer else {
        let _ = child.start_kill();
        kill_starts(dir.path());
        panic!("the call had no answer: {:#?}", exit_record(dir.path()));
    };
    assert!(
        !answer.contains("\"isError\":true"),
        "the call failed: {answer}"
    );
    let ended = ended_after_the_go(&mut child, dir.path(), None).await;
    drop((stdin, lines));
    let record = exit_record(dir.path());
    assert!(
        record.iter().any(|line| line == "failed stderr"),
        "the exit was not the failed write's: {record:#?}"
    );
    assert_eq!(ended.status.code(), Some(141), "{record:#?}");
    assert!(
        ended.took < CLOSED_OUTPUT_BOUND,
        "serve ended {:?} after the go, past {CLOSED_OUTPUT_BOUND:?}: {record:#?}",
        ended.took
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?} (the stand-in's starts: {:?})\n{record:#?}",
        ended.left,
        starts(dir.path())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_853_a_closed_stdout_ends_serve_while_a_server_a_request_started_is_reaped() {
    // Row c of #853: `output::stdout` has the shape of `output::stderr`: a
    // failed write holds the stdout lock while its exit stops the servers.
    // A log line goes to stderr and does not need that lock, so no hang is
    // expected. Only `serve` logs, and in `serve --stdio` stdout is the
    // client's stream, written by rmcp and not through `output`; so this
    // is `serve --http`, whose stdout has its listening line through
    // `output`, and the stdout is closed once that line is read. A request
    // over HTTP starts the stand-in and has its answer; then a write to
    // stdout (the write race of `callgate_proto::test_exit`, one stream)
    // fails, and its exit stops the servers, whose stop logs the stand-in's
    // reap at `info` on stderr, which is read. `serve` ends within the
    // bound with 141, the reap's line on stderr, and nothing of the
    // stand-in left.
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _};

    let dir = tempfile::tempdir().expect("dir");
    let (_svc, table) = waiting_for_the_mock(dir.path());
    keyed_passthrough(dir.path(), &table);
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--http", "127.0.0.1:0"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_PANIC_AFTER", dir.path().join("go"))
        .env("CALLGATE_TEST_WRITE_RACE", "stdout");
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let mut stderr = child.stderr.take().expect("stderr");
    let reading = tokio::spawn(async move {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text).await;
        text
    });
    let mut lines = tokio::io::BufReader::new(child.stdout.take().expect("stdout")).lines();
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .unwrap_or_default();
    let Some(url) = line.strip_prefix("listening ").map(str::to_owned) else {
        let _ = child.start_kill();
        panic!("serve --http printed no listening line: {line:?}");
    };
    // The stdout's reader goes: from now on a write to it fails.
    drop(lines);
    let client = tokio::time::timeout(
        Duration::from_secs(30),
        callgate_testkit::connect_http(&url, callgate_testkit::Revision::V2025_11_25),
    )
    .await
    .expect("connect in time")
    .expect("connect over HTTP");
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        client.call_tool(rmcp::model::CallToolRequestParams::new(
            "svc__ping".to_owned(),
        )),
    )
    .await
    .expect("an answer in time")
    .expect("an answer");
    assert_ne!(answer.is_error, Some(true), "the call failed: {answer:?}");
    let ended = ended_after_the_go(&mut child, dir.path(), Some(reading)).await;
    drop(client);
    let record = exit_record(dir.path());
    assert!(
        record.iter().any(|line| line == "failed stdout"),
        "the exit was not the failed write's: {record:#?}\n{}",
        ended.stderr
    );
    assert_eq!(
        ended.status.code(),
        Some(141),
        "{record:#?}\n{}",
        ended.stderr
    );
    assert!(
        ended.took < CLOSED_OUTPUT_BOUND,
        "serve ended {:?} after the go, past {CLOSED_OUTPUT_BOUND:?}: {record:#?}",
        ended.took
    );
    assert!(
        ended.stderr.contains("the server's process was reaped"),
        "no log line of the stand-in's reap on stderr during the stop: {}",
        ended.stderr
    );
    assert!(
        ended.left.is_empty(),
        "still running 2 s after serve ended: {:?}\n{record:#?}",
        ended.left
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_853_a_session_that_ends_during_the_exit_does_not_change_its_status() {
    // Rule 4 of #853: the exit of a failed write gives the status, also when
    // `main` comes to its own end meanwhile. One write to the closed stderr
    // fails on a thread of its own (the write race, one stream), and its exit
    // waits 2 s for another write, which does not come. In that time the
    // client closes stdin, so the session ends and `main` would return 0. No
    // server is started.
    use tokio::io::AsyncWriteExt as _;

    let dir = tempfile::tempdir().expect("dir");
    let (_svc, table) = waiting_for_the_mock(dir.path());
    keyed_passthrough(dir.path(), &table);
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    let (reader, writer) = std::io::pipe().expect("a pipe");
    drop(reader);
    let mut child = command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_PANIC_AFTER", dir.path().join("go"))
        .env("CALLGATE_TEST_WRITE_RACE", "stderr")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::from(writer))
        .kill_on_drop(true)
        .spawn()
        .expect("start serve");
    let mut stdin = child.stdin.take().expect("stdin");
    for message in calling("svc__ping", json!({})).iter().take(2) {
        stdin
            .write_all(format!("{message}\n").as_bytes())
            .await
            .expect("write a message");
    }
    std::fs::write(dir.path().join("go"), b"").expect("the go");
    let began = Instant::now();
    while !exit_record(dir.path())
        .iter()
        .any(|line| line == "failed stderr")
    {
        assert!(
            began.elapsed() < Duration::from_secs(60),
            "no write failed: {:#?}",
            exit_record(dir.path())
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(stdin);
    let status = tokio::time::timeout(Duration::from_secs(90), child.wait())
        .await
        .expect("serve did not end within 90 s (a hang bound)")
        .expect("wait");
    let record = exit_record(dir.path());
    assert_eq!(status.code(), Some(141), "{record:#?}");
    assert!(record.iter().any(|line| line == "exit"), "{record:#?}");
}

#[rstest::rstest]
#[case::one_stream(&["stderr", "stderr"])]
#[case::both_streams(&["stdout", "stderr"])]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dx_001_853_writes_that_fail_at_the_same_moment_end_serve_once(#[case] streams: &[&str]) {
    // Row d of #853: two threads write at the same moment to closed streams
    // (the write race of `callgate_proto::test_exit`, test-hooks builds),
    // once the load's start of the stand-in runs. The first failed write to
    // enter the exit waits, at most 2 s, until the other write has returned
    // or entered the exit too. By rule 2 of #853 the exit is decided once:
    // the other write returns, writing nothing, with no second exit and no
    // wait for the first; `serve` stops its servers once, kills what is
    // registered once, and ends with 141. On `main`, one stream: the other
    // write waits for good on the lock the exit holds. Both streams: the
    // other write enters an exit of its own, and the servers' stop begins
    // twice.
    let dir = tempfile::tempdir().expect("dir");
    keyed_passthrough(dir.path(), &never_answering(dir.path()));
    let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
    command.args(["serve", "--stdio"]);
    serve(&mut command, dir.path());
    command
        .envs(KEYS)
        .env("CALLGATE_TEST_EXIT_RECORD", dir.path().join(EXIT_RECORD))
        .env("CALLGATE_TEST_WRITE_RACE", streams.join(","))
        .env("CALLGATE_TEST_PANIC_AFTER", dir.path().join("svc.started"));
    let closed = || {
        let (reader, writer) = std::io::pipe().expect("a pipe");
        drop(reader);
        Stdio::from(writer)
    };
    command
        .stdin(Stdio::piped())
        .stdout(if streams.contains(&"stdout") {
            closed()
        } else {
            Stdio::null()
        })
        .stderr(closed())
        .kill_on_drop(true);
    let mut child = command.spawn().expect("start serve");
    // The client sends nothing and keeps its side open, so `serve` writes
    // nothing to stdout but the race's line.
    let stdin = child.stdin.take().expect("stdin");
    let status = tokio::time::timeout(Duration::from_secs(90), child.wait()).await;
    let record = exit_record(dir.path());
    let Ok(status) = status else {
        let _ = child.start_kill();
        for pid in starts(dir.path()) {
            let _ = std::process::Command::new("kill")
                .args(["-s", "KILL", "--", &format!("-{pid}")])
                .stderr(Stdio::null())
                .status();
        }
        panic!("serve did not end within 90 s (a hang bound): {record:#?}");
    };
    drop(stdin);
    let status = status.expect("wait");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let left = in_groups(&starts(dir.path()));
    for pid in starts(dir.path()) {
        let _ = std::process::Command::new("kill")
            .args(["-s", "KILL", "--", &format!("-{pid}")])
            .stderr(Stdio::null())
            .status();
    }
    let count = |prefix: &str| {
        record
            .iter()
            .filter(|line| line.starts_with(prefix))
            .count()
    };
    assert_eq!(status.code(), Some(141), "{record:#?}");
    assert_eq!(
        count("stop servers"),
        1,
        "the servers' stop began more than once, or not at all: {record:#?}"
    );
    assert_eq!(
        count("exit"),
        1,
        "the kill of what is registered began more than once, or not at all: {record:#?}"
    );
    assert_eq!(
        count("write returned "),
        streams.len() - 1,
        "a write after the first failed one waited for the exit, or entered one of its own: {record:#?}"
    );
    assert!(
        left.is_empty(),
        "still running 2 s after serve ended: {left:?}\n{record:#?}"
    );
}
