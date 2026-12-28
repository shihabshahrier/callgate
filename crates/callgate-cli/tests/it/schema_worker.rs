//! #347 (GAT-002, TYP-003, ADR-019): `serve` never runs the schema library
//! on a server's schema in its own process. A check that grows (time or
//! memory exponential inside every bound, the measurements on #338 and
//! #347) runs in a schema worker `serve` kills at a fixed limit: the call
//! fails closed with `tool_schema_invalid` naming the limit, the server
//! receives nothing, other calls are answered meanwhile, and `serve`'s own
//! memory stays small.
//!
//! These tests build shapes that grow, so each starts `serve` under an
//! address-space limit of its own (`ulimit -v`, 4 GB) and gives it 20 s:
//! before #347 a test fails on its own limit, never on the host's. On
//! macOS there is no shell and no `ulimit` (#601, rule 3: macOS's `sh`
//! refuses `ulimit -v`, and no program is started under an address-space
//! limit there). The schema worker's own count and its address-space
//! limit are the cap, and the 20 s stay (the architect's results 8138249586
//! on #584).

use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::{Child, Command};

type Client = rmcp::service::RunningService<RoleClient, ()>;

/// What a test gives `serve` (#347: "must end within 20 s on a loaded box").
const DEADLINE: Duration = Duration::from_secs(20);

/// `serve`'s address-space limit in these tests, in KiB.
const SERVE_AS_KIB: u64 = 4_000_000;

/// The command that starts `serve --stdio`. Off macOS, under its own
/// address-space limit: `sh` sets it and `exec`s, so the child's pid is
/// `serve`'s. On macOS, `serve` itself, with no shell and no `ulimit`
/// (#601, rule 3; the architect's results 8138249586 on #584): macOS's
/// `sh` refuses `ulimit -v`, and the schema worker's own count and its
/// address-space limit are the cap there.
fn serve_command() -> Command {
    if cfg!(target_os = "macos") {
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command.args(["serve", "--stdio"]);
        command
    } else {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            &format!("ulimit -v {SERVE_AS_KIB} && exec \"$0\" serve --stdio"),
            env!("CARGO_BIN_EXE_callgate"),
        ]);
        command
    }
}

/// `serve`'s own resident memory, at most (criterion 1).
const SERVE_RSS: u64 = 200 * 1024 * 1024;

/// The CPU time, in clock ticks of `/proc` (`CLK_TCK`, 100 a second on
/// Linux) or, elsewhere, the hundredths of a second of `ps`'s `time` (the
/// same 10 ms), `serve`'s schema workers must have used on the check before
/// the other call is sent: then the check is running (#497).
const CHECK_RUNNING_TICKS: u64 = 5;

/// The `anyOf` ring of the measurement on #338: 9 containers, and a value
/// `depth` deep under `c`, whose innermost `{}` fails `required`.
fn ring() -> Value {
    let branch = json!({"$ref": "#/$defs/n"});
    json!({"type": "object",
           "$defs": {"n": {"type": "object",
                           "properties": {"c": {"anyOf": [branch.clone(), branch]}},
                           "required": ["c"]}},
           "$ref": "#/$defs/n"})
}

fn ring_value(depth: usize) -> Value {
    let mut value = json!({});
    for _ in 1..depth {
        value = json!({"c": value});
    }
    value
}

/// The doubling of the measurement on #347: `levels` levels of `keyword`
/// over two references to the next, the last `{"required": ["x"]}`, which
/// `{}` fails.
fn doubling(keyword: &str, levels: usize) -> Value {
    let mut defs = Map::new();
    for i in 0..levels {
        let next = json!({"$ref": format!("#/$defs/n{}", i + 1)});
        defs.insert(format!("n{i}"), json!({keyword: [next.clone(), next]}));
    }
    defs.insert(format!("n{levels}"), json!({"required": ["x"]}));
    json!({"type": "object", "$defs": defs, "$ref": "#/$defs/n0"})
}

/// A server `svc` with `evil` (input schema `input`), `out` (output schema
/// `output`, answering `structuredContent: {}`) and `ping`.
fn scenario(input: &Value, output: &Value) -> Scenario {
    Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "evil", "description": "Grows.", "inputSchema": input},
                {"name": "out", "description": "Answers.", "inputSchema": {"type": "object"},
                 "outputSchema": output},
                {"name": "ping", "description": "Pong.", "inputSchema": {"type": "object"}}
            ],
            "responses": {
                "evil": {"text": "ran"},
                "out": {"result": {"content": [{"type": "text", "text": "plain"}],
                                   "structuredContent": {}}},
                "ping": {"text": "pong"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    svc: StdioMock,
}

impl Setup {
    fn new(mode: &str, input: &Value, output: &Value) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let svc = StdioMock::new(&scenario(input, output));
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
            command = svc.program().display().to_string(),
            args = svc.args(),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, svc }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `serve --stdio` under its own address-space limit ([`serve_command`]).
    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = serve_command()
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            DEADLINE,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        (child, client)
    }

    /// How many times the server was called for `tool`.
    fn called(&self, tool: &str) -> usize {
        self.svc
            .requests()
            .iter()
            .filter(|r| r.method == "tools/call" && r.tool.as_deref() == Some(tool))
            .count()
    }
}

/// Peak resident memory of `serve` (`pid`), in bytes. On Linux it is the
/// kernel's high-water mark (`VmHWM`). Off Linux (macOS) it is a sampled
/// lower bound, not a high-water mark: the largest resident size `ps` gave
/// for `serve` over the looks the row made at the process table, and one
/// look of its own. An error says that it could not read one (#601,
/// criterion 4): a 0 compared with the bound would pass without a look.
fn peak(pid: u32) -> Result<u64, String> {
    if cfg!(target_os = "linux") {
        proc_peak(pid)
    } else {
        ps_peak(pid)
    }
}

fn proc_peak(pid: u32) -> Result<u64, String> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).map_err(|error| {
        format!("could not read the process table: /proc/{pid}/status: {error}")
    })?;
    status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|kib| kib.parse::<u64>().ok())
        .map(|kib| kib * 1024)
        .ok_or_else(|| {
            format!("could not read the process table: no `VmHWM` in /proc/{pid}/status")
        })
}

fn ps_peak(pid: u32) -> Result<u64, String> {
    let now = ps_rss(pid);
    let seen = RSS_SEEN.lock().expect("the sizes seen").get(&pid).copied();
    now.into_iter()
        .chain(seen)
        .max()
        .map(|kib| kib * 1024)
        .ok_or_else(|| {
            format!("could not read the process table: `ps` gave no resident size for {pid}")
        })
}

fn params(tool: &str, arguments: Value) -> CallToolRequestParams {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)
}

/// A call within the deadline: the answer as JSON, or why there was none.
async fn call(client: &Client, tool: &str, arguments: Value) -> Result<Value, String> {
    match tokio::time::timeout(DEADLINE, client.call_tool(params(tool, arguments))).await {
        Ok(Ok(answer)) => Ok(serde_json::to_value(answer).expect("json")),
        Ok(Err(error)) => Err(format!("an error: {error}")),
        Err(_) => Err(format!("no answer within {DEADLINE:?}")),
    }
}

/// What a direct call of `tool` with `arguments` is named in `mode`.
fn direct(mode: &str, tool: &str, arguments: Value) -> (String, Value) {
    match mode {
        "passthrough" => (format!("svc__{tool}"), arguments),
        _ => (
            "call_tool".to_owned(),
            json!({"tool": format!("svc.{tool}"), "arguments": arguments}),
        ),
    }
}

/// The CPU time `serve`'s schema workers (its children named for
/// `callgate-schema-worker`) have used, in clock ticks: `/proc` on Linux,
/// `ps` elsewhere. Panics if it cannot read the process table.
fn workers_cpu(serve: u32) -> u64 {
    if cfg!(target_os = "linux") {
        proc_workers_cpu(serve)
    } else {
        ps_schema_workers(serve)
            .iter()
            .map(|(_, ticks)| ticks)
            .sum()
    }
}

fn proc_workers_cpu(serve: u32) -> u64 {
    proc_entries()
        .filter_map(|entry| {
            let stat = std::fs::read_to_string(entry.ok()?.path().join("stat")).ok()?;
            // `pid (comm) state ppid ...`: the name may hold spaces, so the
            // fields are read after its last `)`.
            let (head, rest) = stat.rsplit_once(')')?;
            let comm = head.split_once('(')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            let ppid: u32 = fields.get(1)?.parse().ok()?;
            if ppid != serve || !comm.starts_with("callgate-schema") {
                return None;
            }
            let utime: u64 = fields.get(11)?.parse().ok()?;
            let stime: u64 = fields.get(12)?.parse().ok()?;
            Some(utime + stime)
        })
        .sum()
}

/// Waits until `serve`'s schema workers have used [`CHECK_RUNNING_TICKS`]
/// of CPU since `baseline`, within [`DEADLINE`]; false if they never did.
async fn check_running(serve: u32, baseline: u64) -> bool {
    let started = Instant::now();
    while started.elapsed() < DEADLINE {
        if workers_cpu(serve).saturating_sub(baseline) >= CHECK_RUNNING_TICKS {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// While the call of `evil` with `arguments` is checked, a `ping` is
/// answered: sent once the check is running (its worker has used CPU on
/// it), its answer comes before the `evil` call's (#497: the order of the
/// answers, not a wall bound that load breaks). The `evil` call fails
/// closed, naming a limit, and is never sent; the next `ping` works;
/// `serve`'s own memory stays under [`SERVE_RSS`] and it is still running.
async fn assert_fails_closed(mode: &str, input: Value, arguments: Value) {
    let setup = Setup::new(mode, &input, &json!({"type": "object"}));
    let (mut child, client) = setup.serve().await;
    let pid = child.id().expect("serve's pid");
    let (evil, evil_arguments) = direct(mode, "evil", arguments);
    let (ping, ping_arguments) = direct(mode, "ping", json!({}));
    let peer = client.peer().clone();
    let baseline = workers_cpu(pid);
    let checked = tokio::spawn(async move {
        let started = Instant::now();
        let answer =
            tokio::time::timeout(DEADLINE, peer.call_tool(params(&evil, evil_arguments))).await;
        let answered = Instant::now();
        (answer, answered - started, answered)
    });
    let check_ran = check_running(pid, baseline).await;
    let started = Instant::now();
    let other = call(&client, &ping, ping_arguments.clone()).await;
    let pinged = Instant::now();
    let other_took = pinged - started;
    let (answer, took, checked_at) = checked.await.expect("the call's task");
    eprintln!(
        "schema_worker {mode}: the check took {took:?}; the ping, sent while it ran, \
         took {other_took:?}; its answer came {:?} before the check's",
        checked_at.saturating_duration_since(pinged)
    );
    let next = call(&client, &ping, ping_arguments).await;
    let grew = peak(pid);
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let _ = child.start_kill();

    assert!(running, "serve ended (its own limit is {SERVE_AS_KIB} KiB)");
    let answer = match answer {
        Ok(Ok(answer)) => serde_json::to_value(answer).expect("json"),
        Ok(Err(error)) => panic!("the call gave an error: {error}"),
        Err(_) => panic!("no answer to the call within {DEADLINE:?}"),
    };
    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        answer["structuredContent"]["code"], "tool_schema_invalid",
        "{answer}"
    );
    let text = answer.to_string();
    // B of the ruling at 06:56: CPU time where the platform gives it, a wall
    // ceiling of ten times that, and memory, each named as hit.
    assert!(
        ["1 s", "5 s", "10 s", "50 s", "512 MiB"]
            .iter()
            .any(|limit| text.contains(limit)),
        "the refusal names no limit: {answer}"
    );
    assert!(took < DEADLINE, "took {took:?}");
    if !text.contains("512 MiB") {
        // A time limit was hit (#497): the check ran at least the smallest,
        // 1 s of CPU, so the ping had a running check to be answered in.
        assert!(
            took >= Duration::from_secs(1),
            "a time limit hit after {took:?}: {answer}"
        );
    }
    assert_eq!(setup.called("evil"), 0, "the server received the call");
    assert!(
        check_ran,
        "the schema workers used no CPU on the check within {DEADLINE:?}"
    );
    let other = other.unwrap_or_else(|why| panic!("a ping while the check grew: {why}"));
    assert!(other.to_string().contains("pong"), "{other}");
    // The property (#497): `serve` answered the ping while the check was
    // still running, so the check is not on the task that answers. The
    // ping was sent once the check ran, and its answer came first.
    assert!(
        pinged < checked_at,
        "the ping, sent while the check ran, was answered {:?} after the check's answer \
         (the check took {took:?}, the ping {other_took:?})",
        pinged - checked_at
    );
    let next = next.unwrap_or_else(|why| panic!("the next ping: {why}"));
    assert!(next.to_string().contains("pong"), "{next}");
    let grew = grew.unwrap_or_else(|why| panic!("{why}"));
    assert!(
        grew < SERVE_RSS,
        "serve's own peak memory was {} MiB",
        grew / (1024 * 1024)
    );
}

// --- criterion 1: the measured `anyOf` ring, a value 24 deep ---------------------------

#[rstest::rstest]
#[case::passthrough("passthrough")]
#[case::call_tool("code")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_the_anyof_ring_against_a_value_24_deep_fails_closed(#[case] mode: &str) {
    assert_fails_closed(mode, ring(), ring_value(24)).await;
}

// --- criterion 2: doubling, against `{}` ------------------------------------------------

#[rstest::rstest]
#[case::all_of_passthrough("allOf", "passthrough")]
#[case::all_of_call_tool("allOf", "code")]
#[case::any_of("anyOf", "passthrough")]
#[case::one_of("oneOf", "passthrough")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_doubling_schema_against_an_empty_value_fails_closed(
    #[case] keyword: &str,
    #[case] mode: &str,
) {
    // The measurement on #347: 24 levels (about 100 containers), whose
    // last level `{}` fails, take over 30 s or 8 GB on the arguments path;
    // the value is one container deep, so neither bound of #338 stops it.
    assert_fails_closed(mode, doubling(keyword, 24), json!({})).await;
}

// --- criterion 3: the result path ---------------------------------------------------------

#[rstest::rstest]
#[case::anyof_ring(ring())]
#[case::all_of_doubling(doubling("allOf", 24))]
#[case::any_of_doubling(doubling("anyOf", 24))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_003_an_output_schema_that_grows_vouches_for_nothing_and_serve_goes_on(
    #[case] output: Value,
) {
    // In code mode `call_tool` checks a result against its output schema
    // (TYP-003). Whatever the check does, the result comes back unvouched,
    // its text standing, and `serve` goes on with its memory small.
    let setup = Setup::new("code", &json!({"type": "object"}), &output);
    let (mut child, client) = setup.serve().await;
    let pid = child.id().expect("serve's pid");
    let started = Instant::now();
    let answer = call(
        &client,
        "call_tool",
        json!({"tool": "svc.out", "arguments": {}}),
    )
    .await;
    let took = started.elapsed();
    let next = call(
        &client,
        "call_tool",
        json!({"tool": "svc.ping", "arguments": {}}),
    )
    .await;
    let grew = peak(pid);
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let _ = child.start_kill();
    assert!(running, "serve ended");
    let answer = answer.unwrap_or_else(|why| panic!("the call: {why}"));
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(
        answer.to_string().contains("plain"),
        "not the text: {answer}"
    );
    assert!(took < DEADLINE, "took {took:?}");
    let next = next.unwrap_or_else(|why| panic!("the next call: {why}"));
    assert!(next.to_string().contains("pong"), "{next}");
    let grew = grew.unwrap_or_else(|why| panic!("{why}"));
    assert!(
        grew < SERVE_RSS,
        "serve's own peak memory was {} MiB",
        grew / (1024 * 1024)
    );
}

// --- criterion 3, with the reason (the review of #372) ---------------------------------------
//
// Through `serve` a result's check does not grow: a schema nests at most 128
// deep and its size is bounded, and the library answers `is_valid` for the
// shapes above in milliseconds. So these tests stop the schema workers
// (SIGSTOP) to make a result's check pass its wall time, or kill them while
// one holds it.

/// `serve --stdio` as [`Setup::serve`] starts it, with its log (stderr)
/// gathered into the string returned.
async fn serve_logging(setup: &Setup) -> (Child, Client, std::sync::Arc<std::sync::Mutex<String>>) {
    let dir = setup.path();
    let mut child = serve_command()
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
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let log = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let stderr = child.stderr.take().expect("stderr");
    let gathered = log.clone();
    tokio::spawn(async move {
        use tokio::io::AsyncBufReadExt;
        let mut lines = tokio::io::BufReader::new(stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let mut log = gathered.lock().expect("log");
            log.push_str(&line);
            log.push('\n');
        }
    });
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        DEADLINE,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");
    (child, client, log)
}

/// A code-mode setup whose `svc.out` has an output schema its result is
/// valid against, and answers `structuredContent: {"n": 1}`: the first
/// time after 1.5 s, so that the test can stop the schema workers once the
/// call's arguments are checked and before its result is.
fn checked_result() -> Setup {
    let result = json!({"result": {"content": [{"type": "text", "text": "plain"}],
                                   "structuredContent": {"n": 1}}});
    let scenario = Scenario::from_json(
        &json!({
            "name": "svc",
            "tools": [
                {"name": "out", "description": "Answers.", "inputSchema": {"type": "object"},
                 "outputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}}},
                {"name": "ping", "description": "Pong.", "inputSchema": {"type": "object"}}
            ],
            "responses": {
                "out": {"sequence": [{"delayed": {"delay_ms": 1500, "then": result}}, result]},
                "ping": {"text": "pong"}
            }
        })
        .to_string(),
    )
    .expect("a valid scenario");
    let dir = tempfile::tempdir().expect("dir");
    let svc = StdioMock::new(&scenario);
    let config = format!(
        "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
         [server.svc]\ncommand = {command:?}\nargs = {args:?}\n\n\
         [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
        journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        command = svc.program().display().to_string(),
        args = svc.args(),
    );
    callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
    Setup { dir, svc }
}

/// The line of `log` that says a result of `tool` was not vouched for,
/// once it is written (within 5 s).
async fn unvouched_line(log: &std::sync::Mutex<String>, tool: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let found = log
            .lock()
            .expect("log")
            .lines()
            .find(|line| line.contains("is not vouched for") && line.contains(tool))
            .map(str::to_owned);
        if let Some(line) = found {
            return line;
        }
        assert!(
            Instant::now() < deadline,
            "no line says why: {}",
            log.lock().expect("log")
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Sends `signal` to every schema worker of `serve`, once there is one.
async fn signal_schema_workers(serve: u32, signal: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while schema_workers(serve).is_empty() {
        assert!(Instant::now() < deadline, "no `callgate-schema-worker`");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for worker in schema_workers(serve) {
        let _ = std::process::Command::new("kill")
            .args([signal, &worker.to_string()])
            .status();
    }
}

/// Once the server has had a call to `out`.
async fn called_out(setup: &Setup) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while setup.called("out") == 0 {
        assert!(Instant::now() < deadline, "the server was not called");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `call_tool` of `svc.out` in code mode.
fn call_out() -> Value {
    json!({"tool": "svc.out", "arguments": {}})
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_003_a_result_check_past_its_wall_time_is_logged_with_the_reason() {
    // Criterion 3 with the reason (F9 of the review of #372): once the
    // server has the call (its arguments checked), every schema worker is
    // stopped, so the result's check passes its 10 s of wall time. The
    // result comes back unvouched, its text standing; `serve` logs at warn
    // the tool and why (on Linux a wall time alone is a busy box, A1), and
    // the next call to the tool is checked by a fresh worker.
    let setup = checked_result();
    let (mut child, client, log) = serve_logging(&setup).await;
    let pid = child.id().expect("serve's pid");
    let peer = client.peer().clone();
    let checked = tokio::spawn(async move {
        tokio::time::timeout(DEADLINE, peer.call_tool(params("call_tool", call_out()))).await
    });
    called_out(&setup).await;
    signal_schema_workers(pid, "-STOP").await;
    let answer = match checked.await.expect("the call's task") {
        Ok(Ok(answer)) => Ok(serde_json::to_value(answer).expect("json")),
        Ok(Err(error)) => Err(format!("an error: {error}")),
        Err(_) => Err(format!("no answer within {DEADLINE:?}")),
    };
    let line = unvouched_line(&log, "svc.out").await;
    let next = call(&client, "call_tool", call_out()).await;
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let _ = child.start_kill();
    assert!(running, "serve ended");
    let answer = answer.unwrap_or_else(|why| panic!("the call: {why}"));
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(answer.to_string().contains("plain"), "{answer}");
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("10 s of wall time"), "{line}");
    let next = next.unwrap_or_else(|why| panic!("the next call: {why}"));
    // Vouched for: the structured content is the value, not the text.
    assert!(!next.to_string().contains("plain"), "not vouched: {next}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_003_a_result_check_whose_worker_is_killed_is_logged_with_the_reason() {
    // Criterion 3 with the reason, the worker killed (F9 of the review of
    // #372): once the server has the call (its arguments checked), every
    // schema worker is stopped; 2 s after the server has answered (the
    // host is then waiting on the result's check, which has 10 s) they are
    // killed. The result comes back unvouched, its text standing; `serve`
    // logs at warn the tool and that the check failed, and the next call
    // is checked by a fresh worker.
    let setup = checked_result();
    let (mut child, client, log) = serve_logging(&setup).await;
    let pid = child.id().expect("serve's pid");
    let peer = client.peer().clone();
    let checked = tokio::spawn(async move {
        tokio::time::timeout(DEADLINE, peer.call_tool(params("call_tool", call_out()))).await
    });
    called_out(&setup).await;
    signal_schema_workers(pid, "-STOP").await;
    tokio::time::sleep(Duration::from_millis(1500 + 2000)).await;
    signal_schema_workers(pid, "-KILL").await;
    let answer = checked.await.expect("the call's task");
    let line = unvouched_line(&log, "svc.out").await;
    let next = call(&client, "call_tool", call_out()).await;
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let _ = child.start_kill();
    assert!(running, "serve ended");
    let answer = match answer {
        Ok(Ok(answer)) => serde_json::to_value(answer).expect("json"),
        Ok(Err(error)) => panic!("the call gave an error: {error}"),
        Err(_) => panic!("no answer within {DEADLINE:?}"),
    };
    assert_ne!(answer["isError"], json!(true), "{answer}");
    assert!(answer.to_string().contains("plain"), "{answer}");
    assert!(line.contains("WARN"), "{line}");
    assert!(line.contains("failed"), "{line}");
    assert!(!line.contains("wall time"), "{line}");
    let next = next.unwrap_or_else(|why| panic!("the next call: {why}"));
    // Vouched for: the structured content is the value, not the text.
    assert!(!next.to_string().contains("plain"), "not vouched: {next}");
}

// --- criterion 5: a schema worker killed from outside -------------------------------------

/// The pids of `serve`'s schema workers: its children named
/// `callgate-schema-worker` (`comm` holds its first 15 bytes, and `ps`'s
/// `ucomm` its first 16 on macOS): `/proc` on Linux, `ps` elsewhere.
/// Panics if it cannot read the process table; an empty list is a table
/// read that holds none.
fn schema_workers(serve: u32) -> Vec<u32> {
    if cfg!(target_os = "linux") {
        proc_schema_workers(serve)
    } else {
        ps_schema_workers(serve)
            .into_iter()
            .map(|(pid, _)| pid)
            .collect()
    }
}

fn proc_schema_workers(serve: u32) -> Vec<u32> {
    proc_entries()
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let field = |name: &str| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix(name))
                    .map(str::trim)
                    .unwrap_or_default()
                    .to_owned()
            };
            field("PPid:") == serve.to_string() && field("Name:").starts_with("callgate-schema")
        })
        .collect()
}

/// CPU time, in clock ticks (10 ms each on Linux; `ps`'s hundredths of a
/// second elsewhere), past which a schema
/// worker is busy in the kill test's check: more than an idle worker, the
/// first `unknown` answer and the compile of a 16-level doubling (a few
/// `$defs`) use together, and far less than the check's 0.4 s.
const BUSY_TICKS: u64 = 5;

/// The CPU time `pid` has used, in clock ticks, or `None` once it is gone:
/// `utime` + `stime` of `/proc/<pid>/stat` on Linux, `ps`'s `time`
/// elsewhere. Panics if it cannot read the process table.
fn cpu_ticks(pid: u32) -> Option<u64> {
    if cfg!(target_os = "linux") {
        proc_cpu_ticks(pid)
    } else {
        ps_cpu_ticks(pid)
    }
}

fn proc_cpu_ticks(pid: u32) -> Option<u64> {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        // Gone, unless there is no table to look in.
        proc_entries();
        return None;
    };
    // The fields after `comm`, which ends at the last `)`: `state` first, so
    // `utime` (field 14) and `stime` (15) are the 12th and 13th.
    let fields: Vec<&str> = stat
        .get(stat.rfind(')')? + 1..)?
        .split_whitespace()
        .collect();
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(utime + stime)
}

/// The entries of `/proc`. Panics if it cannot be read (#601, criterion 4):
/// "no process" and "could not look" are not the same answer.
fn proc_entries() -> std::fs::ReadDir {
    std::fs::read_dir("/proc")
        .unwrap_or_else(|error| panic!("could not read the process table: /proc: {error}"))
}

// Off Linux (macOS) there is no `/proc`: `ps` reads the process table, with
// its columns named (#601). `time` is the CPU time in hundredths of a
// second, the 10 ms ticks the thresholds count; `rss` the resident size in
// KiB; `ucomm` the name, its first 16 bytes on macOS (`callgate-schema-`).
// Each helper panics, saying so, when `ps` cannot read the table.

/// The largest resident size, in KiB, each pid had in any look of this
/// test at the process table through `ps`: what [`ps_peak`] answers from.
static RSS_SEEN: std::sync::Mutex<std::collections::BTreeMap<u32, u64>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

fn rss_seen(pid: u32, kib: u64) {
    let mut seen = RSS_SEEN.lock().expect("the sizes seen");
    let largest = seen.entry(pid).or_insert(kib);
    *largest = (*largest).max(kib);
}

/// `ps` with `args`, in the C locale (a dot before the hundredths): its
/// output. Panics if it cannot run.
fn ps(args: &[&str]) -> std::process::Output {
    std::process::Command::new("ps")
        .args(args)
        .env("LC_ALL", "C")
        .output()
        .unwrap_or_else(|error| panic!("could not read the process table: `ps`: {error}"))
}

/// One process of the table: its pid, its parent's, its CPU time in
/// hundredths of a second, and its name.
type PsProcess = (u32, u32, u64, String);

/// Every process `ps` lists, for a look at `serve`'s children. Panics if
/// it cannot read the table, reads no process from it, or cannot read a
/// line as asked (#601, criterion 4; 8145251601 on #665):
/// - a line that does not start with a pid and a parent pid is not the
///   shape asked for;
/// - a child of `serve` whose `time` or `rss` does not parse would be a
///   worker the row cannot see, and the row would then fail with words
///   about the product.
///
/// Another process's line whose `time` or `rss` does not parse is left
/// out.
fn ps_processes(serve: u32) -> Vec<PsProcess> {
    let out = ps(&["-A", "-o", "pid=,ppid=,time=,rss=,ucomm="]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "could not read the process table: `ps -A` ended with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    let processes: Vec<PsProcess> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (Some(pid), Some(ppid)) = (
                fields.next().and_then(|pid| pid.parse::<u32>().ok()),
                fields.next().and_then(|ppid| ppid.parse::<u32>().ok()),
            ) else {
                panic!(
                    "could not read the process table: `ps -A` gave a line that does not \
                     start with a pid and a parent pid: {line:?}"
                )
            };
            let read = fields.next().and_then(ps_ticks).and_then(|ticks| {
                let rss = fields.next()?.parse::<u64>().ok()?;
                Some((ticks, rss))
            });
            let Some((ticks, rss)) = read else {
                assert!(
                    ppid != serve,
                    "could not read the process table: `ps -A` gave a line of a child of \
                     serve ({serve}) whose time or rss does not parse: {line:?}"
                );
                return None;
            };
            rss_seen(pid, rss);
            Some((pid, ppid, ticks, fields.collect::<Vec<_>>().join(" ")))
        })
        .collect();
    assert!(
        !processes.is_empty(),
        "could not read the process table: `ps -A` gave no line of pid, ppid, \
         time, rss and name: {stdout:?}"
    );
    processes
}

/// `ps`'s `time` (`[hh:]mm:ss.cc`) in hundredths of a second.
fn ps_ticks(time: &str) -> Option<u64> {
    let (whole, hundredths) = time.rsplit_once('.')?;
    let seconds = whole.split(':').try_fold(0u64, |total, part| {
        Some(total * 60 + part.parse::<u64>().ok()?)
    })?;
    Some(seconds * 100 + hundredths.parse::<u64>().ok()?)
}

/// `serve`'s schema workers, from `ps`: its children whose name starts
/// with `callgate-schema`, each with its CPU time.
fn ps_schema_workers(serve: u32) -> Vec<(u32, u64)> {
    ps_processes(serve)
        .into_iter()
        .filter(|(_, ppid, _, name)| *ppid == serve && name.starts_with("callgate-schema"))
        .map(|(pid, _, ticks, _)| (pid, ticks))
        .collect()
}

/// One column of process `pid` from `ps -p`: `None` once it is gone.
/// `ps -p` ends with 1 for a pid that is not there, so its status cannot
/// tell; gone is nothing on standard output and nothing on standard
/// error. Panics if `ps` cannot run, or says anything on standard error
/// (8145251601 on #665): a `ps` that could not read the table says why
/// there, and it is not a process that is gone.
fn ps_column(pid: u32, column: &str) -> Option<String> {
    let out = ps(&["-p", &pid.to_string(), "-o", column]);
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
    assert!(
        stderr.is_empty(),
        "could not read the process table: `ps -p {pid} -o {column}` ended with {}: {stderr}",
        out.status
    );
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

fn ps_cpu_ticks(pid: u32) -> Option<u64> {
    let time = ps_column(pid, "time=")?;
    Some(ps_ticks(&time).unwrap_or_else(|| {
        panic!("could not read the process table: `ps -p {pid} -o time=` gave {time:?}")
    }))
}

/// The resident size of `pid` now, in KiB, from `ps`, kept with the sizes
/// seen; `None` once it is gone.
fn ps_rss(pid: u32) -> Option<u64> {
    let rss = ps_column(pid, "rss=")?;
    let kib = rss.parse().unwrap_or_else(|_| {
        panic!("could not read the process table: `ps -p {pid} -o rss=` gave {rss:?}")
    });
    rss_seen(pid, kib);
    Some(kib)
}

/// `serve`'s schema workers once each is idle, with the CPU time each has
/// used: present, and its CPU time unchanged over 200 ms, so its start is
/// behind it. Fails the test if that does not happen within 10 s.
async fn idle_schema_workers(serve: u32) -> Vec<(u32, u64)> {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut before: Vec<(u32, Option<u64>)> = Vec::new();
    loop {
        let now: Vec<(u32, Option<u64>)> = schema_workers(serve)
            .into_iter()
            .map(|worker| (worker, cpu_ticks(worker)))
            .collect();
        if !now.is_empty() && now == before && now.iter().all(|(_, cpu)| cpu.is_some()) {
            return now
                .into_iter()
                .filter_map(|(worker, cpu)| Some((worker, cpu?)))
                .collect();
        }
        assert!(
            Instant::now() < deadline,
            "serve's schema workers were not idle within 10 s: {now:?}"
        );
        before = now;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_schema_worker_killed_during_a_check_fails_closed_and_the_next_call_works() {
    // While a check runs (a doubling of 16 levels, about 0.4 s of CPU time,
    // under the check's 1 s), the test kills every schema worker of `serve`
    // with SIGKILL. The call fails closed and is never sent; the next call
    // is answered by a fresh child. The kill waits until a worker is busy
    // in the check (its CPU time grows past what an idle worker, the first
    // `unknown` and the compile use), never for a fixed time: on a loaded
    // box a kill after a fixed sleep can land on an idle worker, which the
    // pool replaces, and the call is then answered as if nothing happened
    // (#372, the architect's comment of 16:09 UTC on 22 Dec).
    let setup = Setup::new(
        "passthrough",
        &doubling("anyOf", 16),
        &json!({"type": "object"}),
    );
    let (mut child, client) = setup.serve().await;
    let pid = child.id().expect("serve's pid");
    let idle = idle_schema_workers(pid).await;
    let peer = client.peer().clone();
    let checked = tokio::spawn(async move {
        tokio::time::timeout(DEADLINE, peer.call_tool(params("svc__evil", json!({})))).await
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            !checked.is_finished(),
            "the call was answered before any schema worker was seen busy in its check"
        );
        if idle
            .iter()
            .any(|&(worker, cpu)| cpu_ticks(worker).is_some_and(|now| now >= cpu + BUSY_TICKS))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no schema worker of {pid} was seen busy in the check within 10 s: {idle:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    for worker in schema_workers(pid) {
        let _ = std::process::Command::new("kill")
            .args(["-9", &worker.to_string()])
            .status();
    }
    let answer = checked.await.expect("the call's task");
    let next = call(&client, "svc__ping", json!({})).await;
    let running = child.try_wait().expect("status").is_none();
    drop(client);
    let _ = child.start_kill();
    assert!(running, "serve ended");
    let answer = match answer {
        Ok(Ok(answer)) => serde_json::to_value(answer).expect("json"),
        Ok(Err(error)) => panic!("the call gave an error: {error}"),
        Err(_) => panic!("no answer within {DEADLINE:?}"),
    };
    assert_eq!(answer["isError"], json!(true), "{answer}");
    assert_eq!(
        answer["structuredContent"]["code"], "tool_schema_invalid",
        "{answer}"
    );
    assert_eq!(setup.called("evil"), 0, "the server received the call");
    let next = next.unwrap_or_else(|why| panic!("the next call: {why}"));
    assert!(next.to_string().contains("pong"), "{next}");
}

// --- criterion 11: no schema worker, no `serve` ------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_serve_refuses_to_start_without_a_schema_worker_and_doctor_says_why() {
    // Every mode needs the schema worker. A `callgate` with no
    // `callgate-schema-worker` beside it refuses to `serve`, even in
    // passthrough, with the reason; `doctor` fails a check naming it.
    let setup = Setup::new(
        "passthrough",
        &json!({"type": "object"}),
        &json!({"type": "object"}),
    );
    let bin = setup.path().join("bin");
    std::fs::create_dir_all(&bin).expect("bin");
    let alone = bin.join("callgate");
    std::fs::copy(env!("CARGO_BIN_EXE_callgate"), &alone).expect("copy callgate");
    let worker = Path::new(env!("CARGO_BIN_EXE_callgate")).with_file_name("callgate-worker");
    let run = |args: &[&str]| {
        let dir = setup.path();
        // Its own time limit: macOS has no `timeout` program (#601).
        assert_cmd::Command::new(&alone)
            .timeout(Duration::from_secs(20))
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_WORKER", &worker)
            .output()
            .expect("run callgate")
    };
    let served = run(&["serve", "--stdio"]);
    let said = String::from_utf8_lossy(&served.stderr);
    assert!(
        // No code: the time limit killed it.
        !served.status.success() && served.status.code().is_some(),
        "serve did not refuse to start: {:?}\n{said}",
        served.status
    );
    assert!(said.contains("callgate-schema-worker"), "{said}");
    let doctor = run(&["doctor", "--json", "--timeout", "10s"]);
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap_or(Value::Null);
    let failing: Vec<&Value> = report["checks"]
        .as_array()
        .map(|checks| {
            checks
                .iter()
                .filter(|check| check["status"] == "fail")
                .collect()
        })
        .unwrap_or_default();
    assert!(
        failing
            .iter()
            .any(|check| check.to_string().contains("callgate-schema-worker")),
        "no failing check names the schema worker: {report}"
    );
}

// --- the version check (the packaging ruling on #347), end to end ---------------------------

/// The first `python3` on this test's `PATH`, which the stand-in worker is
/// written for.
#[cfg(target_os = "linux")]
fn python3() -> std::path::PathBuf {
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join("python3"))
        .find(|p| p.is_file())
        .expect("python3 on PATH, for the stand-in schema worker")
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_serve_refuses_a_schema_worker_of_another_version_and_doctor_says_why() {
    // A schema worker that speaks the protocol but is of another release
    // (`ready` with version `0.0.0-other`) can give another verdict or
    // another first-error text, so `serve` refuses to start, naming both
    // versions and the fix, and `doctor` fails a check that says the same.
    use std::os::unix::fs::PermissionsExt as _;
    const OTHER: &str = "0.0.0-other";
    let setup = Setup::new(
        "passthrough",
        &json!({"type": "object"}),
        &json!({"type": "object"}),
    );
    let other = setup.path().join("callgate-schema-worker-other");
    std::fs::write(
        &other,
        format!(
            "#!{}\nimport json, struct, sys\n\
             ready = json.dumps({{\"type\": \"ready\", \"protocol\": {protocol}, \"version\": {OTHER:?}}}).encode()\n\
             sys.stdout.buffer.write(struct.pack(\">I\", len(ready)) + ready)\n\
             sys.stdout.buffer.flush()\n\
             sys.stdin.buffer.read()\n",
            python3().display(),
            protocol = callgate_proto::schema::SCHEMA_PROTOCOL_VERSION,
        ),
    )
    .expect("write the stand-in worker");
    std::fs::set_permissions(&other, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let ours = env!("CARGO_PKG_VERSION");
    let worker = Path::new(env!("CARGO_BIN_EXE_callgate")).with_file_name("callgate-worker");
    let run = |args: &[&str]| {
        let dir = setup.path();
        std::process::Command::new("timeout")
            .arg("20")
            .arg(env!("CARGO_BIN_EXE_callgate"))
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_WORKER", &worker)
            .env("CALLGATE_SCHEMA_WORKER", &other)
            .stdin(Stdio::null())
            .output()
            .expect("run callgate")
    };
    let served = run(&["serve", "--stdio"]);
    let said = String::from_utf8_lossy(&served.stderr);
    assert!(
        !served.status.success() && served.status.code() != Some(124),
        "serve did not refuse to start: {:?}\n{said}",
        served.status
    );
    for words in [
        OTHER.to_owned(),
        ours.to_owned(),
        format!("cargo install callgate-schema --version {ours}"),
    ] {
        assert!(
            said.contains(&words),
            "serve's refusal lacks {words:?}: {said}"
        );
    }
    let doctor = run(&["doctor", "--json", "--timeout", "10s"]);
    let report: Value = serde_json::from_slice(&doctor.stdout).unwrap_or(Value::Null);
    let failing: Vec<String> = report["checks"]
        .as_array()
        .map(|checks| {
            checks
                .iter()
                .filter(|check| check["status"] == "fail")
                .map(Value::to_string)
                .collect()
        })
        .unwrap_or_default();
    assert!(
        failing
            .iter()
            .any(|check| check.contains(OTHER) && check.contains(ours)),
        "no failing check names both versions: {report}"
    );
}

// --- builder 1's test for the architect's re-check of `ac024fd1` on #372 ---------------------

/// `serve --stdio` in `setup`'s directory with `worker` as its schema
/// worker (`CALLGATE_SCHEMA_WORKER`).
#[cfg(target_os = "linux")]
async fn serve_on(setup: &Setup, worker: &Path) -> (Child, Client) {
    let dir = setup.path();
    let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
        .args(["serve", "--stdio"])
        .current_dir(dir)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("XDG_CONFIG_HOME", dir.join(".config"))
        .env("XDG_DATA_HOME", dir.join(".local/share"))
        .env("CALLGATE_SCHEMA_WORKER", worker)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("start callgate serve");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let client = tokio::time::timeout(
        DEADLINE,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("handshake in time")
    .expect("handshake with callgate serve --stdio");
    (child, client)
}

/// Item 6 of the re-check (A1 through the pool): on Linux, where CPU time
/// is the bound, a compile that passes only its wall time was starved, not
/// stopped by its schema. A compile that passed a limit is sent once more
/// to a fresh worker (F3), so the first two schema workers `serve` starts
/// are stand-ins that answer a check `unknown` and never answer a compile;
/// every later one is the real worker. `serve` refuses the call once both
/// have starved, says the next call tries again, and does not remember the
/// schema: the next call sends it to a worker again, and is made. Slow:
/// two compiles of 50 s of wall time each.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_compile_starved_past_its_wall_time_is_not_remembered_and_the_next_call_is_made()
{
    use std::os::unix::fs::PermissionsExt as _;
    let setup = Setup::new(
        "passthrough",
        &json!({"type": "object"}),
        &json!({"type": "object"}),
    );
    let real = Path::new(env!("CARGO_BIN_EXE_callgate")).with_file_name("callgate-schema-worker");
    let stand_in = setup.path().join("callgate-schema-worker-starved");
    std::fs::write(
        &stand_in,
        format!(
            r#"#!{python}
import json, os, struct, sys
REAL, DIR = {real:?}, {dir:?}
for name in ("first", "second"):
    try:
        os.close(os.open(os.path.join(DIR, name), os.O_CREAT | os.O_EXCL | os.O_WRONLY))
        break
    except FileExistsError:
        pass
else:
    os.execv(REAL, [REAL])
out, inp = sys.stdout.buffer, sys.stdin.buffer
def answer(**fields):
    body = json.dumps(fields).encode()
    out.write(struct.pack(">I", len(body)) + body)
    out.flush()
def read():
    head = inp.read(4)
    if len(head) < 4:
        sys.exit(0)
    return json.loads(inp.read(struct.unpack(">I", head)[0]))
answer(type="ready", protocol={protocol}, version={version:?})
while True:
    request = read()
    if request["type"] != "check":
        inp.read()
        sys.exit(0)
    answer(type="unknown", id=request["id"], hash=request["hash"])
"#,
            python = python3().display(),
            real = real.display().to_string(),
            dir = setup.path().display().to_string(),
            protocol = callgate_proto::schema::SCHEMA_PROTOCOL_VERSION,
            version = env!("CARGO_PKG_VERSION"),
        ),
    )
    .expect("write the stand-in worker");
    std::fs::set_permissions(&stand_in, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let (child, client) = serve_on(&setup, &stand_in).await;
    let (ping, arguments) = direct("passthrough", "ping", json!({}));
    let starved = tokio::time::timeout(
        Duration::from_secs(150),
        client.call_tool(params(&ping, arguments.clone())),
    )
    .await
    .expect("an answer within 150 s")
    .expect("a tool result");
    let starved = serde_json::to_value(starved).expect("json");
    let again = call(&client, &ping, arguments).await;
    drop(client);
    drop(child);

    assert_eq!(starved["isError"], json!(true), "{starved}");
    assert_eq!(
        starved["structuredContent"]["code"], "tool_schema_invalid",
        "{starved}"
    );
    let text = starved.to_string();
    assert!(
        text.contains("50 s") && text.contains("the next call tries again"),
        "{starved}"
    );
    let again = again.unwrap_or_else(|why| panic!("the next call: {why}"));
    assert!(
        again.to_string().contains("pong"),
        "the schema was remembered as refused: {again}"
    );
    assert_eq!(setup.called("ping"), 1, "the server's calls");
}
