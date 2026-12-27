//! EXE-003: limits on a script run (runtime.md, "Limits"; acceptance criteria
//! on #28). Each test exceeds one limit through `callgate serve`'s
//! `execute_code` and checks:
//!
//! - the model gets the DX-002 code `limit_exceeded`, with the output the
//!   script printed before the failure;
//! - the journal ends the run with `limit: "<name>"`;
//! - the worker that ran the script is gone and reaped, and the pool is back
//!   to its size within 1 s;
//! - the next script runs normally.
//!
//! Workers are found as `callgate-worker` processes below serve's pid (`ps`,
//! on Linux and macOS). The server `svc` (a testkit stdio process) offers
//! `ping`, `store` and a `slow` tool that answers after 10 s.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::model::Answer;
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::journal_entries;

const LIMIT: Duration = Duration::from_secs(60);
/// How soon the pool must be back to its size after a worker is killed.
const REPLACED_WITHIN: Duration = Duration::from_secs(1);
/// How long past its `wall_ms` a killed run may take to answer: the margin
/// holds at the box's load (#267). The precision of the limit itself is
/// `bench-check`'s, on a quiet box.
const WALL_MARGIN: Duration = Duration::from_secs(5);
/// What a script prints before it hits a limit. Not "before": every
/// failed answer's own text holds that word ("It printed nothing before it
/// failed.").
const PRINTED_FIRST: &str = "printed-first-5d1c";

/// A code-mode config with `[execute] limits = { <limits> }` and
/// `[limits] calls_per_run = <calls>`, and the server `svc`.
struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    fn new(limits: &str, calls_per_run: u32) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario());
        let args: Vec<String> = svc.args().iter().map(|a| format!("{a:?}")).collect();
        let config = format!(
            r#"version = 1

[expose]
mode = "code"

[journal]
store = {journal:?}

[execute]
limits = {{ {limits} }}

[limits]
calls_per_run = {calls_per_run}

[server.svc]
command = {command:?}
args    = [{args}]

[[rule]]
id      = "svc"
tools   = ["svc.ping", "svc.store", "svc.slow"]
verdict = "allow"
"#,
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = args.join(", "),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    async fn serve(&self) -> Session {
        self.serve_with_worker(None).await
    }

    /// [`Setup::serve`] with `CALLGATE_WORKER` set to `worker`.
    async fn serve_with_worker(&self, worker: Option<&Path>) -> Session {
        self.serve_in(worker, None).await
    }

    /// [`Setup::serve_with_worker`], and with `stack_kib`, `serve` starts
    /// with that soft stack limit (`ulimit -s`), which its workers inherit.
    async fn serve_in(&self, worker: Option<&Path>, stack_kib: Option<u32>) -> Session {
        let callgate = env!("CARGO_BIN_EXE_callgate");
        let command = match stack_kib {
            None => {
                let mut command = Command::new(callgate);
                command.args(["serve", "--stdio"]);
                command
            }
            Some(kib) => {
                let mut command = Command::new("/bin/sh");
                command.args([
                    "-c",
                    "ulimit -s \"$1\" && exec \"$0\" serve --stdio",
                    callgate,
                    &kib.to_string(),
                ]);
                command
            }
        };
        self.connect(command, worker).await
    }

    /// `serve`, started by `command` in the test's directory with only
    /// `PATH`, `HOME`, `TMPDIR` and the XDG directories set (and
    /// `CALLGATE_WORKER` set to `worker`), past its handshake.
    async fn connect(&self, mut command: Command, worker: Option<&Path>) -> Session {
        let dir = self.dir.path();
        command
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // After `env_clear`, which also drops variables set before it.
        if let Some(worker) = worker {
            command.env("CALLGATE_WORKER", worker);
        }
        let mut child = command.spawn().expect("start callgate serve");
        let pid = child.id().expect("serve's pid");
        // serve's log, passed on to the test's stderr and kept.
        let log = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let kept = std::sync::Arc::clone(&log);
        let stderr = child.stderr.take().expect("stderr");
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt as _;
            let mut lines = tokio::io::BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                eprintln!("{line}");
                let mut kept = kept.lock().expect("the log");
                kept.push_str(&line);
                kept.push('\n');
            }
        });
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        Session {
            child,
            client,
            pid,
            log,
        }
    }

    /// The `tools/call` requests `svc` received for `tool`.
    fn calls_to(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .into_iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }
}

fn scenario() -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "ping", "description": "Answers pong.",
                 "inputSchema": {"type": "object", "properties": {}}},
                {"name": "store", "description": "Stores a blob.",
                 "inputSchema": {"type": "object", "properties": {"blob": {"type": "string"}},
                                 "required": ["blob"]}},
                {"name": "slow", "description": "Answers after 10 s.",
                 "inputSchema": {"type": "object", "properties": {}}}
            ],
            "responses": {
                "ping": {"text": "pong"},
                "store": {"text": "stored"},
                "slow": {"delayed": {"delay_ms": 10000, "then": {"text": "late"}}}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Session {
    child: Child,
    client: Client,
    pid: u32,
    /// What serve wrote on stderr so far (it is also passed on).
    log: std::sync::Arc<std::sync::Mutex<String>>,
}

/// One `execute_code` answer and how long it took.
struct Ran {
    answer: Answer,
    took: Duration,
}

impl Session {
    async fn execute(&self, code: &str) -> Ran {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        let started = Instant::now();
        let answer = tokio::time::timeout(
            LIMIT,
            self.client
                .call_tool(CallToolRequestParams::new("execute_code").with_arguments(arguments)),
        )
        .await
        .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} to {code:?}"));
        let took = started.elapsed();
        let answer = match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {code:?}: {error}"),
        };
        Ran { answer, took }
    }

    /// Runs a script that must succeed and print `expected`.
    async fn good(&self, code: &str, expected: &str) {
        let ran = self.execute(code).await;
        assert!(
            !ran.answer.failed(),
            "{code:?} failed: {}",
            ran.answer.text()
        );
        assert!(
            ran.answer.text().contains(expected),
            "{code:?} did not print {expected:?}: {}",
            ran.answer.text()
        );
    }

    /// Runs `code`, which must exceed a limit, and checks the answer and the
    /// pool: the worker that ran it is gone and reaped, and the pool is back
    /// to its size within [`REPLACED_WITHIN`].
    async fn violate(&self, code: &str) -> Ran {
        self.ends(code, "limit_exceeded").await
    }

    /// Runs `code`, which must end the worker that runs it, and checks that
    /// the answer's code is `expected`, and the pool as [`Session::violate`]
    /// does.
    async fn ends(&self, code: &str, expected: &str) -> Ran {
        let before = stable_workers(self.pid).await;
        let ran = self.execute(code).await;
        assert_eq!(
            ran.answer.error_code().as_deref(),
            Some(expected),
            "{code:?}: {}",
            ran.answer.text()
        );
        let answered = Instant::now();
        loop {
            let now = workers(self.pid);
            let gone: Vec<u32> = before.difference(&live(&now)).copied().collect();
            let zombies: Vec<u32> = now
                .iter()
                .filter(|(_, state)| state.starts_with('Z'))
                .map(|(pid, _)| *pid)
                .collect();
            if live(&now).len() == before.len() && gone.len() == 1 && zombies.is_empty() {
                assert!(
                    !now.contains_key(&gone[0]),
                    "the killed worker {} was not reaped",
                    gone[0]
                );
                break;
            }
            assert!(
                answered.elapsed() < REPLACED_WITHIN,
                "{code:?}: {REPLACED_WITHIN:?} after the answer, the pool is not back: \
                 before {before:?}, now {now:?}, gone {gone:?}, zombies {zombies:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ran
    }

    /// [`Session::violate`], and the most CPU time a worker used meanwhile
    /// (Linux). A CPU limit is judged on this, not on wall time: on a loaded
    /// box, 1 s of CPU can take several seconds of wall time.
    #[cfg(target_os = "linux")]
    async fn violate_on_cpu(&self, code: &str) -> (Ran, Duration) {
        use std::sync::atomic::{AtomicBool, Ordering};

        let done = AtomicBool::new(false);
        let run = async {
            let ran = self.violate(code).await;
            done.store(true, Ordering::Relaxed);
            ran
        };
        let watch = async {
            // Each worker's CPU time when first seen: the run's is what it
            // adds.
            let mut first: BTreeMap<u32, Duration> = BTreeMap::new();
            let mut most = Duration::ZERO;
            while !done.load(Ordering::Relaxed) {
                for pid in live(&workers(self.pid)) {
                    if let Some(used) = cpu_time(pid) {
                        let start = *first.entry(pid).or_insert(used);
                        most = most.max(used.saturating_sub(start));
                    }
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            most
        };
        tokio::join!(run, watch)
    }

    /// Ends the session and waits for serve to exit.
    /// The lines of serve's log that say a worker stopped during a run
    /// (`a script's worker failed … the worker stopped (signal: …)`).
    fn worker_stops(&self) -> Vec<String> {
        self.log
            .lock()
            .expect("the log")
            .lines()
            .filter(|line| line.contains("the worker stopped"))
            .map(str::to_owned)
            .collect()
    }

    /// Runs shape `name` of #495 at `n` steps, which must end as
    /// `script_error`, never as a dead worker; returns the refusal the
    /// answer names, if it is one of the worker's: the depth it measured
    /// (#495), or the plan's words for a pre-scan bound (#518).
    async fn deep(&self, name: &str, n: usize) -> Option<Refused> {
        let ran = self.execute(&deep_script(name, n)).await;
        let text = ran.answer.text();
        assert_eq!(
            ran.answer.error_code().as_deref(),
            Some("script_error"),
            "{name} at {n} steps: {}",
            text.chars().take(400).collect::<String>()
        );
        let callgate_testkit::model::Answer::Result(result) = &ran.answer else {
            panic!("{name} at {n} steps: not a tool result: {text}");
        };
        let blocks: Vec<String> = result
            .content
            .iter()
            .filter_map(|block| block.as_text().map(|t| t.text.clone()))
            .collect();
        // The first text block is the error; `text` adds the structured
        // content after it.
        let first = blocks.first().map_or("", String::as_str);
        let words = first
            .strip_prefix("script_error: The script was not run: ")?
            .strip_suffix(
                ". Every script's tool calls are read before it runs, and this one cannot be \
                 read. Split the work into smaller, simpler scripts.",
            )?;
        let refused = if words == TOO_DEEP_WORDS {
            Refused::TooDeep
        } else if words == TOO_LONG_WORDS {
            Refused::TooLong
        } else {
            let depth = words
                .strip_prefix("it nests too deep: its syntax tree is ")
                .and_then(|rest| {
                    rest.strip_suffix(&format!(
                        " levels deep, more than {}",
                        callgate_worker::MAX_DEPTH
                    ))
                })
                .and_then(|depth| depth.parse().ok())
                .unwrap_or_else(|| panic!("{name} at {n} steps: not run, but why? {words}"));
            Refused::Depth(depth)
        };
        // The plan's answer, in its words (condition 5 of the ruling on
        // #495, 8072097425; #518, criterion 3): one text block, and
        // `details` with only `run_id`.
        assert_eq!(blocks.len(), 1, "{name} at {n} steps: {blocks:?}");
        let details = ran.answer.value().expect("structured")["details"].clone();
        assert_eq!(
            details
                .as_object()
                .map(|d| d.keys().cloned().collect::<Vec<_>>()),
            Some(vec!["run_id".to_owned()]),
            "{name} at {n} steps: {details}"
        );
        Some(refused)
    }

    async fn stop(mut self) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
    }
}

/// Every `callgate-worker` process below `root`, with its `ps` state.
fn workers(root: u32) -> BTreeMap<u32, String> {
    let out = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,stat=,comm="])
        .output()
        .expect("run ps");
    let mut children: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut info: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(pid), Some(ppid), Some(stat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        let (Ok(pid), Ok(ppid)) = (pid.parse::<u32>(), ppid.parse::<u32>()) else {
            continue;
        };
        let comm = parts.collect::<Vec<_>>().join(" ");
        children.entry(ppid).or_default().push(pid);
        info.insert(pid, (stat.to_owned(), comm));
    }
    let mut found = BTreeMap::new();
    let mut pending = vec![root];
    while let Some(pid) = pending.pop() {
        for &child in children.get(&pid).into_iter().flatten() {
            pending.push(child);
            if let Some((stat, comm)) = info.get(&child)
                && comm.ends_with("callgate-worker")
            {
                found.insert(child, stat.clone());
            }
        }
    }
    found
}

/// The workers that are not zombies.
fn live(workers: &BTreeMap<u32, String>) -> BTreeSet<u32> {
    workers
        .iter()
        .filter(|(_, state)| !state.starts_with('Z'))
        .map(|(pid, _)| *pid)
        .collect()
}

/// The CPU time `pid` has used (Linux: `/proc/<pid>/schedstat`, in ns).
#[cfg(target_os = "linux")]
fn cpu_time(pid: u32) -> Option<Duration> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/schedstat")).ok()?;
    text.split_whitespace()
        .next()?
        .parse()
        .ok()
        .map(Duration::from_nanos)
}

/// With `cpu_ms = 1000`, the host sets the worker's soft `RLIMIT_CPU` to
/// the CPU time it has used plus 1 s, rounded up to whole seconds
/// (runtime.md, "Limits"). So the run uses at least about 1 s and at most
/// 2 s of CPU. This checks it with room for sampling: the last sample can
/// be a few milliseconds before the worker dies.
#[cfg(target_os = "linux")]
fn assert_one_second_of_cpu(used: Duration, what: &str) {
    assert!(
        used >= Duration::from_millis(500) && used <= Duration::from_millis(2500),
        "{what}: the worker used {used:?} of CPU with cpu_ms = 1000 (expected 1 s to 2 s)"
    );
}

/// The pool once it has been the same for 300 ms: at least one worker.
async fn stable_workers(root: u32) -> BTreeSet<u32> {
    let deadline = Instant::now() + LIMIT;
    let mut last = BTreeSet::new();
    let mut since = Instant::now();
    loop {
        let now = live(&workers(root));
        if now != last {
            last = now;
            since = Instant::now();
        } else if !last.is_empty() && since.elapsed() >= Duration::from_millis(300) {
            return last;
        }
        assert!(
            Instant::now() < deadline,
            "the pool never settled: {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The `limit` of every run that ended on one, in the order the runs ended.
async fn limits_recorded(dir: &Path) -> Vec<String> {
    journal_entries(dir)
        .await
        .iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::RunFinished)
        .filter_map(|e| e.data.get("limit")?.as_str().map(str::to_owned))
        .collect()
}

/// Runs each script in `violations` in one session, between good runs, and
/// checks the journal names `limit` for each.
async fn exceed(setup: &Setup, limit: &str, violations: &[&str]) -> Vec<Ran> {
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let mut ran = Vec::new();
    for code in violations {
        ran.push(session.violate(code).await);
        session.good("print('after')", "after").await;
    }
    session.stop().await;
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        vec![limit; violations.len()],
        "the journal does not end each run with limit {limit:?}"
    );
    ran
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_wall_time_kills_a_script_that_runs_too_long() {
    // Time spent waiting on a downstream call counts too. A call still in
    // flight at the deadline is journaled as `abandoned` (decision on #107),
    // and its late answer is never journaled as its result.
    // 3 s: the good scripts around the violations must not trip it on a
    // loaded box (#246). `svc.slow` (10 s) outlasts it with its margin
    // (#267), so the kill always comes before the answer.
    let setup = Setup::new("wall_ms = 3000, cpu_ms = 60000", 100);
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let busy = session
        .violate(&format!(
            "print('{PRINTED_FIRST}')\nwhile True:\n    pass\n"
        ))
        .await;
    session.good("print('after')", "after").await;
    let slow = session.violate("svc.slow()\n").await;
    // `slow` answers 10 s after it is called: keep the session open past
    // that, so a late answer has arrived before the journal is read.
    tokio::time::sleep(Duration::from_millis(10_500)).await;
    session.good("print('after')", "after").await;
    session.stop().await;

    // Killed for wall time, as the journal says below, within the margin.
    for run in [&busy, &slow] {
        assert!(
            run.took < Duration::from_millis(3000) + WALL_MARGIN,
            "the run took {:?} with wall_ms = 3000",
            run.took
        );
    }
    assert!(
        busy.answer.text().contains(PRINTED_FIRST),
        "the partial output is missing: {}",
        busy.answer.text()
    );
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        ["wall_time", "wall_time"],
        "the journal does not end each run with limit wall_time"
    );

    let entries = journal_entries(setup.dir.path()).await;
    let call = entries
        .iter()
        .find(|e| e.kind == callgate_journal::EntryKind::Call && e.data["tool"] == "svc.slow")
        .unwrap_or_else(|| panic!("no call record for svc.slow: {entries:#?}"));
    let results: Vec<&callgate_journal::Entry> = entries
        .iter()
        .filter(|e| e.run_id == call.run_id && e.kind == callgate_journal::EntryKind::Result)
        .collect();
    assert_eq!(
        results.len(),
        1,
        "the abandoned call has one end, and the late answer none: {results:#?}"
    );
    let end = &results[0].data;
    assert_eq!(end["status"], "abandoned", "{end}");
    assert_eq!(end["reason"], "run_wall_time", "{end}");
    for hash in ["result_hash", "result_mac"] {
        assert!(
            end.get(hash).is_none(),
            "no result arrived, so no {hash}: {end}"
        );
    }
    assert_eq!(setup.calls_to("slow"), 1);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_cpu_time_kills_a_busy_loop() {
    // Judged on the CPU the worker used, which load does not stretch; wall
    // time stays at 60 s, so a run that ends sooner ended on CPU time.
    let setup = Setup::new("cpu_ms = 1000, wall_ms = 60000", 100);
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let (_, used) = session.violate_on_cpu("while True:\n    pass\n").await;
    session.good("print('after')", "after").await;
    session.stop().await;
    assert_one_second_of_cpu(used, "a busy loop");
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        ["cpu_time"],
        "the journal does not end the run with limit cpu_time"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_memory_kills_a_script_that_allocates_too_much() {
    let setup = Setup::new("memory_mb = 64", 100);
    let ran = exceed(
        &setup,
        "memory",
        &[
            &format!("print('{PRINTED_FIRST}')\nx = 'a' * (512 * 1024 * 1024)\n"),
            "xs = []\nwhile True:\n    xs.append('x' * 4096)\n",
        ],
    )
    .await;
    assert!(
        ran[0].answer.text().contains(PRINTED_FIRST),
        "the partial output is missing: {}",
        ran[0].answer.text()
    );
    assert!(
        ran[0].answer.text().contains("64"),
        "the message does not name the configured value: {}",
        ran[0].answer.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_tool_calls_stop_at_the_limit() {
    // The gate's `[limits] calls_per_run`: 100 calls reach the server, the
    // 101st never does, and the run ends.
    let setup = Setup::new("wall_ms = 60000", 100);
    let ran = exceed(
        &setup,
        "tool_calls",
        &["for i in range(101):\n    svc.ping()\nprint('all done')\n"],
    )
    .await;
    assert_eq!(setup.calls_to("ping"), 100);
    assert!(!ran[0].answer.text().contains("all done"));
    assert!(
        ran[0].answer.text().contains("100"),
        "the message does not name the configured value: {}",
        ran[0].answer.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_output_past_the_hard_cap_kills_the_run() {
    // Output over `output_kb` is truncated with a handle (EXE-004); past the
    // 16 MiB hard cap the run is killed. What returns stays within
    // `output_kb`.
    let setup = Setup::new("output_kb = 64", 100);
    let ran = exceed(
        &setup,
        "output",
        &["s = 'x' * (1024 * 1024)\nfor i in range(17):\n    print(s)\n"],
    )
    .await;
    let size = ran[0].answer.text().len();
    assert!(
        size <= 64 * 1024 + 4096,
        "{size} bytes returned with output_kb = 64"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_recursion_kills_deep_recursion() {
    let setup = Setup::new("recursion = 100", 100);
    let ran = exceed(
        &setup,
        "recursion",
        &["def f(n):\n    return f(n + 1)\n\nf(0)\n"],
    )
    .await;
    assert!(
        ran[0].answer.text().contains("100"),
        "the message does not name the configured value: {}",
        ran[0].answer.text()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_suspensions_past_the_limit_end_the_run_as_suspensions() {
    // A run may suspend `calls_per_run` + 1000 times: tool calls, reads of
    // truncated output (`callgate.read_output`, EXE-004) and lookups. Past
    // that the run ends as its own limit, `suspensions`, not as `tool_calls`
    // (decision on #109): here the script makes exactly its 3 tool calls,
    // then only reads.
    let setup = Setup::new("wall_ms = 20000", 3);
    let ran = exceed(
        &setup,
        "suspensions",
        &["import callgate\n\
           for i in range(3):\n    svc.ping()\n\
           while True:\n    try:\n        callgate.read_output('out_nope')\n    \
           except Exception:\n        pass\n"],
    )
    .await;
    assert_eq!(setup.calls_to("ping"), 3, "every tool call was made");
    let text = ran[0].answer.text();
    assert!(
        text.contains("1003"),
        "the message does not name the limit (`calls_per_run` + 1000): {text}"
    );
    assert!(
        !text.contains("tool calls (`calls_per_run`)"),
        "the message blames tool calls, and the script made only its 3: {text}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_message_size_refuses_an_oversized_call() {
    // A 10 MiB argument is over the protocol's 8 MiB message bound: the call
    // never reaches the server.
    let setup = Setup::new("memory_mb = 256", 100);
    exceed(
        &setup,
        "message_size",
        &["svc.store(blob='x' * (10 * 1024 * 1024))\n"],
    )
    .await;
    assert_eq!(setup.calls_to("store"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_limits_cannot_be_caught() {
    // A tripped limit is final, whatever the script catches: `Exception` or
    // `BaseException`, around the whole work or around each call.
    // Recursion is left out: Monty makes `RecursionError` catchable, as
    // CPython does, and a caught one stays bounded by time and memory
    // (`exe_003_caught_recursion_stays_bounded`). Restore it here when
    // Monty can make it final (#126).
    let wrap = |body: &str, class: &str| {
        format!("try:\n{body}except {class}:\n    pass\nprint('survived')\n")
    };
    let memory = "    x = 'a' * (512 * 1024 * 1024)\n";
    let each_call = |class: &str| {
        format!(
            "for i in range(101):\n    try:\n        svc.ping()\n    except {class}:\n        pass\nprint('survived')\n"
        )
    };
    for (limits, limit, scripts) in [
        (
            "memory_mb = 64",
            "memory",
            [wrap(memory, "Exception"), wrap(memory, "BaseException")],
        ),
        (
            "wall_ms = 60000",
            "tool_calls",
            [each_call("Exception"), each_call("BaseException")],
        ),
    ] {
        let setup = Setup::new(limits, 100);
        let scripts: Vec<&str> = scripts.iter().map(String::as_str).collect();
        let ran = exceed(&setup, limit, &scripts).await;
        for run in &ran {
            assert!(
                !run.answer.text().contains("survived"),
                "{limit}: the script caught the limit and went on: {}",
                run.answer.text()
            );
        }
        if limit == "tool_calls" {
            assert_eq!(setup.calls_to("ping"), 200, "100 calls per run, 2 runs");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_caught_recursion_stays_bounded() {
    // Monty makes `RecursionError` catchable, as CPython does (#126). A
    // script that catches it in a loop and recurses again still ends, as
    // `limit_exceeded` on wall time or (Linux) CPU time, within the limit.
    // Had the error not been caught, the run would end on `recursion`.
    let caught = |class: &str| {
        format!(
            "def f(n):\n    return f(n + 1)\n\nwhile True:\n    try:\n        f(0)\n    except {class}:\n        pass\n"
        )
    };
    let classes = ["RecursionError", "Exception", "BaseException"];
    let not_caught =
        "`recursion` means the error was not caught (if #126 shipped, update this test)";

    // Wall time, on every platform: CPU time stays at 60 s.
    // 3 s, so the good scripts between the loops do not trip it on a loaded
    // box (#246).
    let setup = Setup::new("recursion = 100, wall_ms = 3000, cpu_ms = 60000", 100);
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    for class in classes {
        let ran = session.violate(&caught(class)).await;
        assert!(
            ran.took < Duration::from_millis(3000) + WALL_MARGIN,
            "wall_ms = 3000, except {class}: the run took {:?}",
            ran.took
        );
        session.good("print('after')", "after").await;
    }
    session.stop().await;
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        ["wall_time"; 3],
        "with wall_ms = 3000, a caught recursion loop must end on wall_time; {not_caught}"
    );

    // CPU time (Linux): wall time stays at 60 s, and the run is judged on
    // the CPU the worker used, which load does not stretch.
    #[cfg(target_os = "linux")]
    {
        let setup = Setup::new("recursion = 100, cpu_ms = 1000, wall_ms = 60000", 100);
        let session = setup.serve().await;
        session.good("print('warm')", "warm").await;
        for class in classes {
            let (_, used) = session.violate_on_cpu(&caught(class)).await;
            assert_one_second_of_cpu(used, &format!("except {class}"));
            session.good("print('after')", "after").await;
        }
        session.stop().await;
        assert_eq!(
            limits_recorded(setup.dir.path()).await,
            ["cpu_time"; 3],
            "with cpu_ms = 1000, a caught recursion loop must end on cpu_time; {not_caught}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_every_limit_answers_with_what_was_printed_before_it() {
    // #28: every exceeded limit answers `limit_exceeded` with the partial
    // printed output up to the failure, within the output limit.
    let mut cases = vec![
        (
            "wall_ms = 3000, cpu_ms = 60000",
            "wall_time",
            "while True:\n    pass\n",
        ),
        (
            "memory_mb = 64",
            "memory",
            "x = 'a' * (512 * 1024 * 1024)\n",
        ),
        (
            "wall_ms = 60000",
            "tool_calls",
            "for i in range(101):\n    svc.ping()\n",
        ),
        (
            "output_kb = 64",
            "output",
            "s = 'x' * (1024 * 1024)\nfor i in range(17):\n    print(s)\n",
        ),
        (
            "memory_mb = 256",
            "message_size",
            "svc.store(blob='x' * (10 * 1024 * 1024))\n",
        ),
        (
            "recursion = 100",
            "recursion",
            "def f(n):\n    return f(n + 1)\n\nf(0)\n",
        ),
    ];
    if cfg!(target_os = "linux") {
        cases.push((
            "cpu_ms = 1000, wall_ms = 60000",
            "cpu_time",
            "while True:\n    pass\n",
        ));
    }
    let mut missing = Vec::new();
    for (limits, limit, body) in cases {
        let setup = Setup::new(limits, 100);
        let code = format!("print('{PRINTED_FIRST}')\n{body}");
        let ran = exceed(&setup, limit, &[&code]).await;
        if !ran[0].answer.text().contains(PRINTED_FIRST) {
            missing.push(format!("{limit}: {}", ran[0].answer.text()));
        }
    }
    assert!(
        missing.is_empty(),
        "these limits lost what the script printed first:\n{}",
        missing.join("\n---\n")
    );
}

/// The largest resident set `pid` has had, in bytes (Linux: `VmHWM`).
#[cfg(target_os = "linux")]
fn peak_resident_bytes(pid: u32) -> u64 {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("serve's status");
    let kib: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok())
        .expect("VmHWM");
    kib * 1024
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_worker_that_dies_on_a_script_gives_one_answer_and_the_pool_a_new_worker() {
    // Step 3 of #495: a worker that dies by a signal on a script, as a deep
    // syntax tree's stack overflow killed one (SIGSEGV) before #495. The
    // caller gets one answer, `internal_error`, which says the worker was
    // replaced; the dead worker is reaped, the pool is back to its size
    // within 1 s, and the next script runs on a new worker. The testkit's
    // fake worker aborts (SIGABRT) on a script that says `ABORT`, and
    // answers any other with its own code.
    let setup = Setup::new("wall_ms = 60000", 100);
    let worker = callgate_testkit::fake_worker::install("abort", setup.dir.path());
    let session = setup.serve_with_worker(Some(&worker)).await;
    session.good("print('before')", "print('before')").await;
    let ran = session.ends("ABORT", "internal_error").await;
    assert!(
        ran.answer.text().contains("it has been replaced"),
        "{}",
        ran.answer.text()
    );
    session.good("print('next')", "print('next')").await;
    session.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_output_log_messages_from_a_worker_are_capped() {
    // A compromised worker (the testkit's fake worker) sends 64 `log`
    // messages of 8 MiB, 512 MiB in all, for one run. The host counts the
    // bytes a run logs against the 16 MiB hard output cap: past it, the run
    // fails as `limit_exceeded` (`output`), the worker is killed, and serve's
    // memory never holds the flood (the architect's verification on #102:
    // 36 MB to 584 MB without a cap).
    let setup = Setup::new("output_kb = 64", 100);
    let worker = callgate_testkit::fake_worker::install("log-flood", setup.dir.path());
    let session = setup.serve_with_worker(Some(&worker)).await;
    session.good("print('warm')", "warm").await;
    #[cfg(target_os = "linux")]
    let peak_before = peak_resident_bytes(session.pid);

    let ran = session.violate("FLOOD").await;
    let size = ran.answer.text().len();
    assert!(
        size <= 64 * 1024 + 4096,
        "{size} bytes returned with output_kb = 64"
    );
    #[cfg(target_os = "linux")]
    {
        let grew = peak_resident_bytes(session.pid).saturating_sub(peak_before);
        assert!(
            grew < 128 * 1024 * 1024,
            "serve's peak memory grew by {} MiB during the flood",
            grew / (1024 * 1024)
        );
    }
    session.good("print('after')", "after").await;
    session.stop().await;
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        ["output"],
        "the journal does not end the run with limit output"
    );
}

/// The descriptors `pid` has open (Linux), counted by what each is open on
/// (#558): a file in the test's directory `dir` by its name there, any
/// other absolute path as one outside it, an anonymous inode by its name,
/// a pipe or a socket by its kind, and anything else as "other". The
/// checks run in that order, so a path is never read past being absolute:
/// a failure can say what was kept, and names no path outside the test's
/// directory, whatever the path holds.
#[cfg(target_os = "linux")]
fn descriptor_targets(pid: u32, dir: &Path) -> BTreeMap<String, usize> {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_owned());
    let mut targets = BTreeMap::new();
    for entry in std::fs::read_dir(format!("/proc/{pid}/fd"))
        .expect("serve's descriptors")
        .flatten()
    {
        // One closed since the directory was read is not counted.
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let text = target.to_string_lossy();
        let named = if let Ok(inside) = target.strip_prefix(&dir) {
            format!("<test dir>/{}", inside.display())
        } else if target.is_absolute() {
            "a file outside the test's directory".to_owned()
        } else if text.starts_with("anon_inode:") {
            text.into_owned()
        } else if let Some((kind, _)) = text.split_once(":[") {
            // `pipe:[<inode>]`, `socket:[<inode>]`: the kind, not the inode.
            kind.to_owned()
        } else {
            "other".to_owned()
        };
        *targets.entry(named).or_insert(0) += 1;
    }
    targets
}

/// `pid`'s descriptors, by [`descriptor_targets`], once they and the pool
/// have stayed the same for 500 ms, within [`LIMIT`] (#558, criterion 5). A
/// worker being replaced moves the count by a few for a moment (65, then 61
/// or 68, in builder 1's samples on #558), so a count taken at any one
/// moment can be off by that much. The pool's own settling time is 300 ms;
/// the descriptors get more.
#[cfg(target_os = "linux")]
async fn settled_descriptors(pid: u32, dir: &Path) -> BTreeMap<String, usize> {
    const SETTLED: Duration = Duration::from_millis(500);
    let deadline = Instant::now() + LIMIT;
    let mut last = (BTreeMap::new(), BTreeSet::new());
    let mut since = Instant::now();
    loop {
        let now = (descriptor_targets(pid, dir), live(&workers(pid)));
        if now != last {
            last = now;
            since = Instant::now();
        } else if !last.1.is_empty() && since.elapsed() >= SETTLED {
            return last.0;
        }
        assert!(
            Instant::now() < deadline,
            "serve's descriptors never settled: {:?} with the pool {:?}",
            last.0,
            last.1
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_pool_survives_1000_violations() {
    // 1,000 runs, a good script between each violation. Afterwards the pool
    // is its old size, with no zombies, and serve holds no more descriptors
    // than before. (CPU time is left out: its limit has one-second
    // granularity and would make this test take minutes.)
    //
    // The good scripts are what this test asserts on, so they get a wall
    // limit no load can reach (#246: `print(472)` passed 200 ms at a box
    // load of 50). Limits are per config, so the violations other than wall
    // time keep their tight limits (memory, tool calls, output, recursion,
    // message size), and wall time itself is exceeded every 100th run,
    // where it costs `wall_ms`.
    let setup = Setup::new("wall_ms = 5000, memory_mb = 64, recursion = 100", 3);
    let violations = [
        "x = 'a' * (512 * 1024 * 1024)\n",
        "for i in range(4):\n    svc.ping()\n",
        "s = 'x' * (1024 * 1024)\nfor i in range(17):\n    print(s)\n",
        "def f(n):\n    return f(n + 1)\n\nf(0)\n",
        "svc.store(blob='x' * (10 * 1024 * 1024))\n",
    ];
    let wall_time = "while True:\n    pass\n";
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let pool = stable_workers(session.pid).await;
    // Both counts are taken once the descriptors have settled (#558).
    #[cfg(target_os = "linux")]
    let descriptors = settled_descriptors(session.pid, setup.dir.path()).await;

    for i in 0..500 {
        session.good(&format!("print({i})"), &i.to_string()).await;
        let code = if i % 100 == 50 {
            wall_time
        } else {
            violations[i % violations.len()]
        };
        let ran = session.execute(code).await;
        assert_eq!(
            ran.answer.error_code().as_deref(),
            Some("limit_exceeded"),
            "run {i}: {}",
            ran.answer.text()
        );
    }

    let after = stable_workers(session.pid).await;
    assert_eq!(after.len(), pool.len(), "before {pool:?}, after {after:?}");
    let zombies: Vec<_> = workers(session.pid)
        .into_iter()
        .filter(|(_, state)| state.starts_with('Z'))
        .collect();
    assert!(zombies.is_empty(), "unreaped workers: {zombies:?}");
    #[cfg(target_os = "linux")]
    {
        let now = settled_descriptors(session.pid, setup.dir.path()).await;
        let total = |targets: &BTreeMap<String, usize>| targets.values().sum::<usize>();
        assert_eq!(
            total(&now),
            total(&descriptors),
            "serve leaked descriptors: before {descriptors:?}, after {now:?}"
        );
    }
    session.stop().await;
}

/// A script that makes its 3 tool calls (`calls_per_run = 3`), then only
/// reads, past the `suspensions` bound.
const PAST_SUSPENSIONS: &str = "import callgate\n\
     for i in range(3):\n    svc.ping()\n\
     while True:\n    try:\n        callgate.read_output('out_nope')\n    \
     except Exception:\n        pass\n";

/// `callgate runs show <run_id>` in `setup`'s project: its `--json`
/// document, then its text view.
fn shown(setup: &Setup, run_id: &str) -> (Value, String) {
    let dir = setup.dir.path();
    let json = crate::support::callgate(dir, &["runs", "show", run_id, "--json"]);
    assert_eq!(json.code, Some(0), "runs show --json: {}", json.stderr);
    let text = crate::support::callgate(dir, &["runs", "show", run_id]);
    assert_eq!(text.code, Some(0), "runs show: {}", text.stderr);
    let document = serde_json::from_str(&json.stdout)
        .unwrap_or_else(|error| panic!("runs show --json is not JSON ({error}): {}", json.stdout));
    (document, text.stdout)
}

/// Runs a good script, then `code`, which must exceed `limit`, and checks
/// that `runs show --json` names the limit as `run.limit`, as the text view
/// does, and has no `limit` for the good run (#409).
async fn shows_the_limit(limits: &str, calls_per_run: u32, code: &str, limit: &str) {
    let setup = Setup::new(limits, calls_per_run);
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let ran = session.execute(code).await;
    assert_eq!(
        ran.answer.error_code().as_deref(),
        Some("limit_exceeded"),
        "{code:?}: {}",
        ran.answer.text()
    );
    session.stop().await;
    let ended: Vec<(String, Option<String>)> = journal_entries(setup.dir.path())
        .await
        .into_iter()
        .filter(|e| e.kind == callgate_journal::EntryKind::RunFinished)
        .map(|e| {
            let recorded = e
                .data
                .get("limit")
                .and_then(Value::as_str)
                .map(str::to_owned);
            (e.run_id, recorded)
        })
        .collect();
    let stopped: Vec<&(String, Option<String>)> = ended
        .iter()
        .filter(|(_, recorded)| recorded.is_some())
        .collect();
    let free: Vec<&(String, Option<String>)> = ended
        .iter()
        .filter(|(_, recorded)| recorded.is_none())
        .collect();
    assert!(
        stopped.len() == 1 && free.len() == 1,
        "one run ended on a limit and one on none: {ended:?}"
    );
    let (stopped, recorded) = stopped[0];
    assert_eq!(recorded.as_deref(), Some(limit), "the journal's limit");

    let (json, text) = shown(&setup, stopped);
    assert_eq!(json["run"]["limit"], limit, "{}", json["run"]);
    assert!(
        text.contains(&format!("(limit: {limit})")),
        "the text view names another limit, or none:\n{text}"
    );

    let (json, text) = shown(&setup, &free[0].0);
    assert!(
        json["run"].get("limit").is_none(),
        "the good run: {}",
        json["run"]
    );
    assert!(!text.contains("(limit:"), "{text}");
}

#[rstest::rstest]
#[case::wall_time(
    "wall_ms = 3000, cpu_ms = 60000",
    100,
    "while True:\n    pass\n",
    "wall_time"
)]
#[case::memory("memory_mb = 64", 100, "x = 'a' * (512 * 1024 * 1024)\n", "memory")]
#[case::tool_calls(
    "wall_ms = 60000",
    100,
    "for i in range(101):\n    svc.ping()\n",
    "tool_calls"
)]
#[case::output(
    "output_kb = 64",
    100,
    "s = 'x' * (1024 * 1024)\nfor i in range(17):\n    print(s)\n",
    "output"
)]
#[case::recursion(
    "recursion = 100",
    100,
    "def f(n):\n    return f(n + 1)\n\nf(0)\n",
    "recursion"
)]
#[case::message_size(
    "memory_mb = 256",
    100,
    "svc.store(blob='x' * (10 * 1024 * 1024))\n",
    "message_size"
)]
#[case::suspensions("wall_ms = 20000", 3, PAST_SUSPENSIONS, "suspensions")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_runs_show_json_names_the_limit_that_stopped_the_run(
    #[case] limits: &str,
    #[case] calls_per_run: u32,
    #[case] code: &str,
    #[case] limit: &str,
) {
    // #409: a program reading `runs show --json` can tell a run stopped at
    // `calls_per_run` (or any other limit) from any other failed run.
    shows_the_limit(limits, calls_per_run, code, limit).await;
}

/// The CPU-time case of
/// [`exe_003_runs_show_json_names_the_limit_that_stopped_the_run`]: CPU
/// time is limited on Linux only.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_runs_show_json_names_the_cpu_time_limit() {
    shows_the_limit(
        "cpu_ms = 1000, wall_ms = 60000",
        100,
        "while True:\n    pass\n",
        "cpu_time",
    )
    .await;
}

// ---- #495: a deep syntax tree in the worker -------------------------------

/// The shapes of #495's step 1 (its table, 8070611016), `n` steps each:
/// #486's four error-recovery shapes, shape 1 with each of its three steps,
/// then six shapes of valid Python. As the worker's own tests build them.
fn deep_script(name: &str, n: usize) -> String {
    match name {
        "1 .. " => format!("x = a{}\n", ".. ".repeat(n)),
        "1 .()" => format!("x = a{}\n", ".()".repeat(n)),
        "1 .[0]" => format!("x = a{}\n", ".[0]".repeat(n)),
        "2 yield" => format!("x = yield 1{}\n", ", yield 1".repeat(n)),
        "3 f(]," => format!("x = {}\n", "f(],".repeat(n)),
        "4 lambda" => format!("x = {}\n", "1 or 1 and 1 < lambda: ".repeat(n)),
        "unary" => format!("x = {}1\n", "-".repeat(n)),
        "calls" => format!("x = {}1{}\n", "f(".repeat(n), ")".repeat(n)),
        "attributes" => format!("x = a{}\n", ".b".repeat(n)),
        "lambdas" => format!("x = {}1\n", "lambda: ".repeat(n)),
        "not" => format!("x = {}x\n", "not ".repeat(n)),
        "conditionals" => format!("x = {}c\n", "a if b else ".repeat(n)),
        _ => unreachable!("{name}"),
    }
}

const DEEP_SHAPES: [&str; 12] = [
    "1 .. ",
    "1 .()",
    "1 .[0]",
    "2 yield",
    "3 f(],",
    "4 lambda",
    "unary",
    "calls",
    "attributes",
    "lambdas",
    "not",
    "conditionals",
];

/// The six shapes of valid Python. Each is run at the most steps the
/// pre-scan passes ([`most_passed`]), which is the most the plan passes to
/// the worker: 10,000 (the chain bound), or 200 calls (the nesting bound),
/// as `MAX_CHAIN` and `MAX_NESTING` were before #251.
const PLANNED: [&str; 6] = [
    "unary",
    "calls",
    "attributes",
    "lambdas",
    "not",
    "conditionals",
];
/// The refusals of a script the worker does not run (#495, #518).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refused {
    /// Its tree, measured after the parse, is this deep: past `MAX_DEPTH`.
    Depth(usize),
    /// The pre-scan refused it before the parse, for nesting or depth: the
    /// plan's `TooDeep`.
    TooDeep,
    /// The pre-scan refused it before the parse, for a chain: the plan's
    /// `TooLong`.
    TooLong,
}

/// The plan's words for `TooDeep` and `TooLong` (`PlanError`'s `Display`).
const TOO_DEEP_WORDS: &str = "it nests too deep: more than 200 levels of brackets and blocks, \
                              or a syntax tree more than 22000 levels deep";
const TOO_LONG_WORDS: &str = "one of its statements chains more than 10000 operators";

/// How the pre-scan, at the plan's bounds, refuses shape `name` at `n`
/// steps, if it does: what the worker answers before it parses (#518).
fn pre_scan(name: &str, n: usize) -> Option<Refused> {
    use callgate_proto::prescan::{Bounds, Exceeded, prescan};
    match prescan(&deep_script(name, n), &Bounds::PLAN) {
        Ok(()) => None,
        Err(Exceeded::Nesting | Exceeded::Depth) => Some(Refused::TooDeep),
        Err(Exceeded::Operators | Exceeded::Postfix) => Some(Refused::TooLong),
        // No script within the byte bound has the tokens to reach the
        // scan's token bound, and the scan never answers the byte bound
        // (the architect's ruling 8110750378 on #580, as amended).
        Err(Exceeded::Tokens | Exceeded::Bytes) => {
            unreachable!("{name} at {n} steps: refused for its tokens or its bytes")
        }
    }
}

/// The most steps of `name`, within the byte bound, that the pre-scan
/// passes: the most the plan, and now the worker, read (#518).
fn most_passed(name: &str) -> usize {
    let (mut low, mut high) = (0, most_steps(name));
    while low < high {
        let mid = (low + high).div_ceil(2);
        if pre_scan(name, mid).is_none() {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

/// Whether shape `name` reaches a bound within the byte bound: the
/// pre-scan refuses its most steps, or their tree, measured, is deeper
/// than `MAX_DEPTH`. Since #580 (64 KiB; 1 MiB before) a shape may not:
/// `yield`s after commas, which the scan undercounts, build about two
/// levels for nine bytes, so their most steps run as a script and fail as
/// one.
fn reaches_a_bound(name: &str) -> bool {
    let most = most_steps(name);
    if pre_scan(name, most).is_some() {
        return true;
    }
    let code = deep_script(name, most);
    let depth = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(callgate_proto::STACK_BYTES)
            .spawn_scoped(scope, || callgate_proto::tree::depth_of(&code))
            .expect("a thread")
            .join()
            .expect("measured")
    });
    depth.expect("within the byte bound") > callgate_worker::MAX_DEPTH
}

/// The most steps of `name` that fit in the byte bound (64 KiB since
/// #580; 1 MiB before).
fn most_steps(name: &str) -> usize {
    let (mut low, mut high) = (1, callgate_proto::MAX_SCRIPT_BYTES);
    while low < high {
        let mid = (low + high).div_ceil(2);
        if deep_script(name, mid).len() <= callgate_proto::MAX_SCRIPT_BYTES {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    low
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_deep_script_ends_as_an_error_and_the_worker_pool_lives_on() {
    // #495: each shape of step 1's table through `execute_code`, with no
    // approval channel, so no plan reads it first and every script within
    // the byte bound reaches the worker:
    // - the most steps that fit in the byte bound: refused. Since #518 the worker
    //   pre-scans first, so a shape the pre-scan refuses is answered in the
    //   plan's words for the bound, and one it passes (the error-recovery
    //   shapes the scan cannot count) names the depth measured after the
    //   parse. A shape that reaches no bound within the byte bound
    //   ([`reaches_a_bound`]) runs, and fails as a script;
    // - the six valid shapes at the most steps the pre-scan passes
    //   ([`most_passed`]): answered without a kill (in debug, five of them
    //   killed the worker on main at the plan's most);
    // - the worker's bound, found by bisection: the least refused steps
    //   are where the pre-scan first refuses (a step fewer it passes), or
    //   where the depth first passes `MAX_DEPTH` (named up to a few levels
    //   past it, as a step adds up to a few levels); a step fewer is run.
    // Every answer is `script_error`, serve's log names no worker that
    // stopped, and the next script runs.
    let setup = Setup::new("wall_ms = 60000", 100);
    let session = setup.serve().await;
    session.good("print('warm')", "warm").await;
    let most_depth = callgate_worker::MAX_DEPTH;
    let past = |refused: Option<Refused>| matches!(refused, Some(Refused::Depth(depth)) if depth > most_depth);
    for name in DEEP_SHAPES {
        let most = most_steps(name);
        let named = session.deep(name, most).await;
        if !reaches_a_bound(name) {
            assert_eq!(named, None, "{name} at the byte bound");
            continue;
        }
        match pre_scan(name, most) {
            Some(refused) => assert_eq!(named, Some(refused), "{name} at the byte bound"),
            None => assert!(past(named), "{name} at the byte bound names {named:?}"),
        }
        // Each step adds a level at least, so the bound is within
        // `MAX_DEPTH` + 1 steps.
        let (mut low, mut high) = (1, (most_depth + 1).min(most));
        while low < high {
            let mid = (low + high) / 2;
            if session.deep(name, mid).await.is_some() {
                high = mid;
            } else {
                low = mid + 1;
            }
        }
        let first = session.deep(name, low).await;
        match pre_scan(name, low) {
            Some(refused) => {
                assert_eq!(first, Some(refused), "{name} at {low} steps");
                assert_eq!(
                    pre_scan(name, low - 1),
                    None,
                    "{name}: the pre-scan refused first at fewer steps"
                );
            }
            None => assert!(
                matches!(first, Some(Refused::Depth(depth)) if depth > most_depth && depth <= most_depth + 25),
                "{name}: the least steps refused, {low}, name {first:?}"
            ),
        }
        assert_eq!(
            session.deep(name, low - 1).await,
            None,
            "{name}: {} steps are refused",
            low - 1
        );
    }
    for name in PLANNED {
        let steps = most_passed(name);
        assert!(steps >= 200, "{name}: the pre-scan passes {steps} steps");
        assert_eq!(
            session.deep(name, steps).await,
            None,
            "{name} at the most the pre-scan passes, {steps} steps"
        );
    }
    session.good("print('next')", "next").await;
    assert_eq!(
        session.worker_stops(),
        Vec::<String>::new(),
        "a worker stopped"
    );
    session.stop().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_deep_script_ends_as_an_error_whatever_stack_serve_was_given() {
    // #495: the worker serves on a stack of its own (`STACK_BYTES`), so its
    // answers do not depend on the `ulimit -s` of whoever started serve,
    // which it inherits. With 1 MiB, the valid shapes near the bound (20,000
    // steps; 10,000 calls) and at the plan's most are answered as
    // `script_error`, as on 8 MiB, and no worker stops. On main, a worker
    // with 8 MiB stopped at 7,934 calls in debug. Since #518 the pre-scan
    // refuses the shapes near the bound before the parse.
    let setup = Setup::new("wall_ms = 60000", 100);
    let session = setup.serve_in(None, Some(1024)).await;
    session.good("print('warm')", "warm").await;
    for name in PLANNED {
        // Within the byte bound: since #580 a longer script is refused by
        // its length, before any worker.
        let near = (if name == "calls" { 10_000 } else { 20_000 }).min(most_steps(name));
        for steps in [most_passed(name), near] {
            // Since #518, past the pre-scan's bounds the worker refuses
            // before the parse, in the plan's words; within them it runs
            // the script.
            assert_eq!(
                session.deep(name, steps).await,
                pre_scan(name, steps),
                "{name} at {steps} steps"
            );
        }
    }
    for name in DEEP_SHAPES {
        assert_eq!(
            session.deep(name, most_steps(name)).await.is_some(),
            reaches_a_bound(name),
            "{name} at the byte bound"
        );
    }
    session.good("print('next')", "next").await;
    assert_eq!(
        session.worker_stops(),
        Vec::<String>::new(),
        "a worker stopped"
    );
    session.stop().await;
}

// --- #584: text a script parses while it runs ---------------------------------------------
//
// Monty 1.7.0 parses text a script builds while it runs in seven places,
// each a test below (criterion 1; the design note on #584, 8115355086).
// The list was read from Monty 1.7.0 and is read again at a Monty bump, as
// is the answer to the issue's repro: on 1.7.0 it dies on a guard page of
// the parser's stack, in debug and in release (8119428915, 8119509950).
// Monty's other parsers (`re`, `json.loads`, `tomllib`, `str.format`) each
// stop at a depth of their own and are not among them.
//
// Each test starts `serve` under [`PARSE_CAP_KIB`], set before it starts
// (#349), so no worker can take more than that.

/// `serve`'s address-space cap, in KiB, for #584's tests, inherited by its
/// workers: the cap of the schema worker's tests. Today's flat 4 GiB does
/// not fit under it, so before the bound no worker starts; a worker at
/// `memory_mb = 64` fits with it.
#[cfg(target_os = "linux")]
const PARSE_CAP_KIB: u64 = 4_000_000;

/// The issue's repro (#584): one line of prefix hides 250,000 brackets from
/// Monty's own nesting check.
#[cfg(target_os = "linux")]
const PARSE_REPRO: &str = "try:\n    exec('x = f\"\"\"{\"\"\"\\ny = ' + '(' * 250000 + 'f(' + \
                           'yield 1, ' * 5000 + 'yield 1 = 1)')\nexcept SyntaxError as e:\n    \
                           print('SyntaxError', str(e)[:80])\n";

/// A million brackets behind the same prefix, as text: deep enough to reach
/// the bound in debug and in release (8119428915).
#[cfg(target_os = "linux")]
const DEEP_TEXT: &str = "D = '(f\"\"\"{\"\"\"\\n' + '(' * 1000000 + '1'\n";

/// An `__annotate__` that fails each format until its second `FORWARDREF`
/// call, which answers with a forward reference to [`DEEP_TEXT`]'s `D`:
/// what sends `get_annotations` and `dataclass` to their `FORWARDREF`
/// fallback, which evaluates it.
#[cfg(target_os = "linux")]
const FAILING_ANNOTATE: &str = "import annotationlib\n\
                                calls = []\n\
                                def annotate(format):\n    \
                                    if format == 1:\n        raise NameError('x')\n    \
                                    if format == 2:\n        \
                                        calls.append(format)\n        \
                                        if len(calls) == 1:\n            raise NameError('x')\n        \
                                        return {'x': annotationlib.ForwardRef(D)}\n    \
                                    raise NotImplementedError\n";

impl Setup {
    /// [`Setup::serve`] under an address-space cap of `kib` (`ulimit -v`),
    /// set before `serve` starts, which its workers inherit (#349).
    #[cfg(target_os = "linux")]
    async fn serve_under(&self, kib: u64) -> Session {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "ulimit -v \"$1\" && exec \"$0\" serve --stdio",
            env!("CARGO_BIN_EXE_callgate"),
            &kib.to_string(),
        ]);
        self.connect(command, None).await
    }
}

impl Session {
    /// [`Session::execute`] with the conversation id `conversation` in the
    /// call's `_meta`.
    #[cfg(target_os = "linux")]
    async fn execute_in(&self, code: &str, conversation: &str) -> Ran {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!()
        };
        let mut meta = serde_json::Map::new();
        meta.insert("io.callgate/conversation".to_owned(), json!(conversation));
        let mut params = CallToolRequestParams::new("execute_code").with_arguments(arguments);
        params.meta = Some(rmcp::model::RequestMetaObject(
            rmcp::model::MetaObject::from(meta),
        ));
        let started = Instant::now();
        let answer = tokio::time::timeout(LIMIT, self.client.call_tool(params))
            .await
            .unwrap_or_else(|_| panic!("no answer in {LIMIT:?} to {code:?}"));
        let took = started.elapsed();
        let answer = match answer {
            Ok(result) => Answer::Result(result),
            Err(rmcp::ServiceError::McpError(error)) => Answer::Rpc(error),
            Err(error) => panic!("callgate serve failed on {code:?}: {error}"),
        };
        Ran { answer, took }
    }
}

/// Linux: `pid`'s soft and hard `RLIMIT_AS`, in bytes (`None` for
/// unlimited), from `/proc/<pid>/limits`.
#[cfg(target_os = "linux")]
fn address_space_limit(pid: u32) -> (Option<u64>, Option<u64>) {
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).expect("limits");
    let line = limits
        .lines()
        .find(|line| line.starts_with("Max address space"))
        .expect("an address-space line");
    let mut values = line["Max address space".len()..].split_whitespace();
    let mut value = || match values.next().expect("a value") {
        "unlimited" => None,
        number => Some(number.parse().expect("bytes")),
    };
    (value(), value())
}

/// Linux: the one address-space bound of every worker of `session`'s pool,
/// soft equal to hard.
#[cfg(target_os = "linux")]
async fn pool_bound(session: &Session) -> u64 {
    let limits: BTreeSet<(Option<u64>, Option<u64>)> = stable_workers(session.pid)
        .await
        .into_iter()
        .map(address_space_limit)
        .collect();
    assert_eq!(limits.len(), 1, "the pool's workers differ: {limits:?}");
    let (soft, hard) = limits.into_iter().next().expect("one");
    assert_eq!(soft, hard, "soft and hard differ");
    soft.expect("an address-space limit")
}

/// The number of runs the journal under `dir` started, and whether each
/// started once and ended once.
#[cfg(target_os = "linux")]
async fn runs_started_once(dir: &Path) -> usize {
    let entries = journal_entries(dir).await;
    let mut runs: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for entry in &entries {
        let counts = runs.entry(entry.run_id.as_str()).or_default();
        match entry.kind {
            callgate_journal::EntryKind::RunStarted => counts.0 += 1,
            callgate_journal::EntryKind::RunFinished => counts.1 += 1,
            _ => {}
        }
    }
    for (run, counts) in &runs {
        assert_eq!(
            *counts,
            (1, 1),
            "run {run} started and ended {counts:?} times"
        );
    }
    runs.len()
}

/// Criteria 1 and 5, and conditions 5 and 6 of 8115414003: text a script
/// parses while it runs, too deep for the bound, ends the run once as the
/// memory limit, in the words for a worker that ran out of memory; the
/// worker is replaced at once and the next script runs.
#[cfg(target_os = "linux")]
#[rstest::rstest]
#[case::eval("eval(D)\n")]
#[case::exec("exec('x = ' + D)\n")]
#[case::typing_get_type_hints(
    "import typing\nann = D\ndef f(x: ann):\n    pass\ntyping.get_type_hints(f)\n"
)]
#[case::get_annotations_eval_str(
    "import annotationlib\nann = D\ndef f(x: ann):\n    pass\n\
     annotationlib.get_annotations(f, eval_str=True)\n"
)]
#[case::forward_ref_evaluate("import annotationlib\nannotationlib.ForwardRef(D).evaluate()\n")]
#[case::forwardref_fallback(
    "class C:\n    __annotate__ = annotate\n\
     annotationlib.get_annotations(C, format=annotationlib.Format.FORWARDREF)\n"
)]
#[case::dataclass(
    "import dataclasses\n@dataclasses.dataclass\nclass C:\n    __annotate__ = annotate\n"
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_text_a_script_parses_while_it_runs_ends_as_the_memory_limit(#[case] entry: &str) {
    let code = format!("{DEEP_TEXT}{FAILING_ANNOTATE}{entry}");
    let setup = Setup::new("memory_mb = 64", 100);
    let session = setup.serve_under(PARSE_CAP_KIB).await;
    session.good("print('warm')", "warm").await;
    let ran = session.violate(&code).await;
    let text = ran.answer.text();
    for words in [
        "ran out of memory",
        "`memory_mb`",
        "64 MiB",
        "parses while it runs",
    ] {
        assert!(text.contains(words), "{words:?} is not in: {text}");
    }
    assert!(
        !text.contains("used more than"),
        "the answer says what is not known on this path: {text}"
    );
    // Its golden: errors.md's second `limit_exceeded` example, to the byte
    // (the first text block, a single line).
    assert_eq!(
        text.lines().next(),
        Some(errors_md_example("limit_exceeded", 2).as_str())
    );
    session.good("print('after')", "after").await;
    session.stop().await;
    assert_eq!(limits_recorded(setup.dir.path()).await, ["memory"]);
    assert_eq!(runs_started_once(setup.dir.path()).await, 3);
}

/// Criteria 4 and 5, as ruled in 8119509950: the issue's repro dies on a
/// guard page of the parser's stack before the bound, at a `memory_mb` of
/// 1024 (at 64 and 128 MiB a debug worker's bound refuses its memory
/// first, and it ends as the memory limit; `worker_memory.rs`). Its run ends once,
/// with the answer a worker stopped by a signal gets (#599 is the
/// classified answer), and is not started again; the next script, in
/// another conversation, gets a worker at once and completes; and the
/// worker's resident memory, sampled while it ran, stayed under its bound.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_a_parse_that_overflows_its_stack_ends_only_its_own_run() {
    let setup = Setup::new("memory_mb = 1024", 100);
    let session = setup.serve_under(PARSE_CAP_KIB).await;
    session.good("print('warm')", "warm").await;
    let bound = pool_bound(&session).await;

    let sampling = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sampler = {
        let sampling = std::sync::Arc::clone(&sampling);
        let root = session.pid;
        tokio::spawn(async move {
            let mut peak = 0_u64;
            while sampling.load(std::sync::atomic::Ordering::Relaxed) {
                for pid in live(&workers(root)) {
                    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
                        continue;
                    };
                    let kib: Option<u64> = status
                        .lines()
                        .find_map(|line| line.strip_prefix("VmHWM:"))
                        .and_then(|rest| rest.trim().trim_end_matches("kB").trim().parse().ok());
                    peak = peak.max(kib.unwrap_or(0) * 1024);
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            peak
        })
    };
    let ran = session.ends(PARSE_REPRO, "internal_error").await;
    sampling.store(false, std::sync::atomic::Ordering::Relaxed);
    let peak = sampler.await.expect("the sampler");
    assert!(
        ran.answer.text().contains(
            "The sandboxed worker running it stopped unexpectedly; it has been replaced."
        ),
        "{}",
        ran.answer.text()
    );
    assert!(
        peak > 0 && peak < bound,
        "the worker's sampled peak resident memory {peak} bytes, its bound {bound} bytes"
    );
    let next = session
        .execute_in("print('next')", "another-conversation")
        .await;
    assert!(
        !next.answer.failed() && next.answer.text().contains("next"),
        "{}",
        next.answer.text()
    );
    assert!(
        next.took < WALL_MARGIN,
        "the next script waited {:?} for a worker",
        next.took
    );
    session.stop().await;
    assert_eq!(
        limits_recorded(setup.dir.path()).await,
        Vec::<String>::new()
    );
    assert_eq!(runs_started_once(setup.dir.path()).await, 3);
}

/// Criterion 2: `serve` starts its workers with the address space of its
/// `[execute.limits] memory_mb`, and no longer a flat 4 GiB.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_serve_starts_its_workers_with_the_address_space_of_memory_mb() {
    let mut bounds = Vec::new();
    // Each cap leaves room for the bound at that `memory_mb`.
    for (memory_mb, cap_kib) in [(64_u64, PARSE_CAP_KIB), (4096, 8_000_000)] {
        let setup = Setup::new(&format!("memory_mb = {memory_mb}"), 100);
        let session = setup.serve_under(cap_kib).await;
        session.good("print('warm')", "warm").await;
        bounds.push(pool_bound(&session).await);
        session.stop().await;
    }
    let stack = callgate_proto::STACK_BYTES as u64;
    assert!(
        bounds[0] < 4 << 30,
        "still 4 GiB or more at 64 MiB: {bounds:?}"
    );
    assert!(
        bounds[0] >= (64 + 4) * 1024 * 1024 + stack,
        "no room for the allocator's ceiling and the stack: {bounds:?}"
    );
    assert!(
        bounds[1] - bounds[0] >= (4096 - 64) * 1024 * 1024,
        "the bound moves by less than memory_mb does: {bounds:?}"
    );
}

/// Condition 6 of 8115414003: a script the interpreter stops with its own
/// memory limit keeps today's words; only a worker out of memory gets the
/// new ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exe_003_the_interpreters_memory_limit_keeps_its_words() {
    let setup = Setup::new("memory_mb = 64", 100);
    let ran = exceed(&setup, "memory", &["x = 'a' * (512 * 1024 * 1024)\n"]).await;
    let text = ran[0].answer.text();
    assert!(
        text.contains(": it used more than 64 MiB of memory (`memory_mb`)."),
        "{text}"
    );
    assert!(!text.contains("parses while it runs"), "{text}");
}

/// Example `n` (from 1) of errors.md's section on `code`, for golden tests
/// (condition 6 of 8115414003: errors.md has both memory answers; the
/// interpreter's is `script.rs`'s, with no line, as errors.md shows it).
fn errors_md_example(code: &str, n: usize) -> String {
    let errors = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/errors.md"),
    )
    .expect("errors.md");
    let section = errors
        .split("\n### ")
        .find(|section| section.starts_with(&format!("{code}\n")))
        .unwrap_or_else(|| panic!("errors.md has a {code} section"));
    section
        .split("```text\n")
        .nth(n)
        .and_then(|example| example.split("\n```").next())
        .unwrap_or_else(|| panic!("errors.md's {code} has example {n}"))
        .to_owned()
}
