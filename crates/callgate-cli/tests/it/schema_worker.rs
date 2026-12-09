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
//! before #347 a test fails on its own limit, never on the host's.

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

/// `serve`'s own resident memory, at most (criterion 1).
const SERVE_RSS: u64 = 200 * 1024 * 1024;

/// How long a call to another tool may take while a check grows.
const OTHER_CALL: Duration = Duration::from_millis(500);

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

    /// `serve --stdio` under its own address-space limit: `sh` sets it and
    /// `exec`s, so the child's pid is `serve`'s.
    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                &format!("ulimit -v {SERVE_AS_KIB} && exec \"$0\" serve --stdio"),
                env!("CARGO_BIN_EXE_callgate"),
            ])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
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

/// Peak resident memory of `pid` (`VmHWM`), in bytes; 0 once it is gone.
fn peak(pid: u32) -> u64 {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("VmHWM:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|kib| kib.parse::<u64>().ok())
        })
        .map_or(0, |kib| kib * 1024)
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

/// While the call of `evil` with `arguments` is checked, a `ping` is
/// answered within [`OTHER_CALL`]; the `evil` call fails closed, naming a
/// limit, and is never sent; the next `ping` works; `serve`'s own memory
/// stays under [`SERVE_RSS`] and it is still running.
async fn assert_fails_closed(mode: &str, input: Value, arguments: Value) {
    let setup = Setup::new(mode, &input, &json!({"type": "object"}));
    let (mut child, client) = setup.serve().await;
    let pid = child.id().expect("serve's pid");
    let (evil, evil_arguments) = direct(mode, "evil", arguments);
    let (ping, ping_arguments) = direct(mode, "ping", json!({}));
    let peer = client.peer().clone();
    let checked = tokio::spawn(async move {
        let started = Instant::now();
        let answer =
            tokio::time::timeout(DEADLINE, peer.call_tool(params(&evil, evil_arguments))).await;
        (answer, started.elapsed())
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let started = Instant::now();
    let other = call(&client, &ping, ping_arguments.clone()).await;
    let other_took = started.elapsed();
    let (answer, took) = checked.await.expect("the call's task");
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
    assert_eq!(setup.called("evil"), 0, "the server received the call");
    let other = other.unwrap_or_else(|why| panic!("a ping while the check grew: {why}"));
    assert!(
        other.to_string().contains("pong") && other_took < OTHER_CALL,
        "a ping while the check grew took {other_took:?}: {other}"
    );
    let next = next.unwrap_or_else(|why| panic!("the next ping: {why}"));
    assert!(next.to_string().contains("pong"), "{next}");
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
    assert!(
        grew < SERVE_RSS,
        "serve's own peak memory was {} MiB",
        grew / (1024 * 1024)
    );
}

// --- criterion 5: a schema worker killed from outside -------------------------------------

/// The pids of `serve`'s schema workers: its children named
/// `callgate-schema-worker` (`comm` holds its first 15 bytes).
fn schema_workers(serve: u32) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gat_002_a_schema_worker_killed_during_a_check_fails_closed_and_the_next_call_works() {
    // While a check runs (a doubling of 16 levels, about 0.4 s), the test
    // kills every schema worker of `serve` with SIGKILL. The call fails
    // closed and is never sent; the next call is answered by a fresh child.
    let setup = Setup::new(
        "passthrough",
        &doubling("anyOf", 16),
        &json!({"type": "object"}),
    );
    let (mut child, client) = setup.serve().await;
    let pid = child.id().expect("serve's pid");
    let deadline = Instant::now() + Duration::from_secs(10);
    while schema_workers(pid).is_empty() {
        assert!(
            Instant::now() < deadline,
            "serve started no `callgate-schema-worker`"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let peer = client.peer().clone();
    let checked = tokio::spawn(async move {
        tokio::time::timeout(DEADLINE, peer.call_tool(params("svc__evil", json!({})))).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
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
        std::process::Command::new("timeout")
            .arg("20")
            .arg(&alone)
            .args(args)
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_WORKER", &worker)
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
