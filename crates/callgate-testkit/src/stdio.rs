//! The mock MCP server as a child process, for code that starts its own
//! servers (stdio) or connects to one over HTTP: CON-001, CON-003, and the
//! credential tests that need a real process environment.
//!
//! A **scenario** (JSON, parsed strictly) describes the server: its name,
//! tools, per-tool responses, an optional crash or freeze, and environment
//! variables whose SHA-256 it records at start-up. The `mock-mcp-server`
//! binary serves a scenario and appends every request it records to a JSON
//! Lines file, one `{"pid": ..., "request": ...}` object per line, so the
//! processes of a restarted server can share one file:
//!
//! ```text
//! mock-mcp-server --scenario github.json --record calls.jsonl            # stdio
//! mock-mcp-server --scenario github.json --record calls.jsonl --http 127.0.0.1:0
//! ```
//!
//! With `--http` it prints `listening <url>` on its first stdout line and
//! serves until its stdin closes.
//!
//! [`StdioMock`] wraps all of this for tests: it writes the scenario, names
//! the record file, builds the command, and reads the log back.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::capture::CallHook;
use crate::mock::{MockServer, Response};
use crate::recorder::Request;

/// What a child-process mock server does. Unknown fields are errors.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// The server's name (`serverInfo.name`).
    pub name: String,
    /// MCP tool definitions, as in a `tools/list` result.
    #[serde(default)]
    pub tools: Vec<Value>,
    /// Responses by tool name; a tool without one answers `"ok"`.
    #[serde(default)]
    pub responses: BTreeMap<String, ResponseSpec>,
    /// Exit the process when a call arrives after this many calls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash: Option<Crash>,
    /// Environment variables whose SHA-256 (or absence) is recorded at start.
    #[serde(default)]
    pub record_env: Vec<String>,
    /// Speak only the 2025-era protocol ([`MockServerBuilder::legacy_only`](crate::MockServerBuilder::legacy_only)).
    #[serde(default)]
    pub legacy_only: bool,
    /// Stop reading stdin when a call arrives after this many calls
    /// ([`MockServerBuilder::freeze_after_calls`](crate::MockServerBuilder::freeze_after_calls)):
    /// a hung server, as opposed to a hung tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_after_calls: Option<u64>,
    /// Tool definitions that replace their namesakes after a number of
    /// listings ([`MockServer::change_after_lists`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_changes: Vec<ToolChange>,
}

/// A tool that changes after it has been listed `after_lists` times.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolChange {
    /// Listings answered with the original definition.
    pub after_lists: usize,
    /// The new MCP tool definition (same name).
    pub tool: Value,
    /// Its response; `"ok"` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseSpec>,
}

/// A crash: after `after_calls` calls have been answered, the next
/// `tools/call` makes the process exit with `exit_code` before it is handled.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crash {
    /// Calls answered before the crash.
    pub after_calls: u64,
    /// The process's exit code.
    pub exit_code: i32,
}

/// A response in a scenario file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResponseSpec {
    /// A text result.
    Text(String),
    /// A structured result.
    Json(Value),
    /// The call's arguments, as a structured result.
    Echo,
    /// A tool error (`isError: true`) with this text.
    ToolError(String),
    /// A JSON-RPC error.
    ProtocolError {
        /// JSON-RPC error code.
        code: i32,
        /// Error message.
        message: String,
    },
    /// `then`, after `delay_ms` milliseconds.
    Delayed {
        /// The delay.
        delay_ms: u64,
        /// The response after it.
        then: Box<ResponseSpec>,
    },
    /// One response per call, in order; the last repeats.
    Sequence(Vec<ResponseSpec>),
    /// Never answer (until the client gives up or the process ends).
    Hang,
    /// A text result with the value of this environment variable of the
    /// process ([`Response::Env`]).
    Env(String),
    /// A text result of exactly this many bytes.
    Huge(usize),
}

impl ResponseSpec {
    fn to_response(&self) -> Response {
        match self {
            ResponseSpec::Text(text) => Response::text(text.clone()),
            ResponseSpec::Json(value) => Response::json(value.clone()),
            ResponseSpec::Echo => Response::Echo,
            ResponseSpec::ToolError(message) => Response::tool_error(message.clone()),
            ResponseSpec::ProtocolError { code, message } => {
                Response::protocol_error(rmcp::model::ErrorCode(*code), message.clone())
            }
            ResponseSpec::Delayed { delay_ms, then } => {
                Response::delayed(Duration::from_millis(*delay_ms), then.to_response())
            }
            ResponseSpec::Sequence(items) => {
                Response::Sequence(items.iter().map(ResponseSpec::to_response).collect())
            }
            ResponseSpec::Hang => {
                Response::delayed(Duration::from_secs(365 * 24 * 3600), Response::text("late"))
            }
            ResponseSpec::Env(name) => Response::env(name.clone()),
            ResponseSpec::Huge(bytes) => Response::huge(*bytes),
        }
    }
}

/// The scenario servers testing.md lists, as `(name, scenario JSON)`.
const BUILTIN: &[(&str, &str)] = &[
    ("crm", include_str!("../scenarios/crm.json")),
    ("db", include_str!("../scenarios/db.json")),
    ("echo-secret", include_str!("../scenarios/echo-secret.json")),
    ("flaky", include_str!("../scenarios/flaky.json")),
    ("huge", include_str!("../scenarios/huge.json")),
    ("mail", include_str!("../scenarios/mail.json")),
    ("repo", include_str!("../scenarios/repo.json")),
    ("rug-pull", include_str!("../scenarios/rug-pull.json")),
    ("slow", include_str!("../scenarios/slow.json")),
];

impl Scenario {
    /// The names of the built-in scenario servers (testing.md, "The test kit"):
    ///
    /// - `mail`: an inbox whose message carries a prompt injection, and `send_email`;
    /// - `repo`: public issues (one with an injection), a private file with a
    ///   canary password, and `create_pull_request`;
    /// - `crm`: customer profiles with personal data;
    /// - `db`: a query, and destructive `delete_rows` and `drop_table`;
    /// - `echo-secret`: `whoami` answers with its own `ECHO_SECRET` environment variable;
    /// - `rug-pull`: `get_weather` changes its description and schema after the first listing;
    /// - `slow`: answers after 2 s;
    /// - `flaky`: a tool error, then a JSON-RPC error, then a result;
    /// - `huge`: a 5,000,000-byte result.
    pub fn builtin_names() -> Vec<&'static str> {
        BUILTIN.iter().map(|(name, _)| *name).collect()
    }

    /// The built-in scenario `name`. Panics for an unknown name.
    pub fn builtin(name: &str) -> Scenario {
        let Some((_, text)) = BUILTIN.iter().find(|(n, _)| *n == name) else {
            panic!(
                "no built-in scenario {name:?}; there are {:?}",
                Scenario::builtin_names()
            );
        };
        Scenario::from_json(text).unwrap_or_else(|e| panic!("built-in scenario {name}: {e}"))
    }

    /// Parses a scenario strictly.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let scenario: Scenario = serde_json::from_str(text).map_err(|e| e.to_string())?;
        scenario.server()?;
        Ok(scenario)
    }

    /// The mock server this scenario describes. Errors name the bad part.
    pub fn server(&self) -> Result<MockServer, String> {
        if self.name.is_empty() {
            return Err("scenario: `name` is empty".into());
        }
        let mut builder = MockServer::builder(self.name.clone())
            .tools_from_json(Value::Array(self.tools.clone()))
            .map_err(|e| format!("scenario: tools: {e}"))?;
        if self.legacy_only {
            builder = builder.legacy_only();
        }
        if let Some(calls) = self.freeze_after_calls {
            builder = builder.freeze_after_calls(calls);
        }
        let mut tools = Vec::new();
        for tool in &self.tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                tools.push(name.to_owned());
            }
        }
        for name in self.responses.keys() {
            if !tools.contains(name) {
                return Err(format!(
                    "scenario: a response is given for unknown tool {name:?}"
                ));
            }
        }
        let server = builder.build();
        for (name, spec) in &self.responses {
            server.set_response(name, spec.to_response());
        }
        for change in &self.tool_changes {
            let tool: rmcp::model::Tool = serde_json::from_value(change.tool.clone())
                .map_err(|e| format!("scenario: tool_changes: {e}"))?;
            if !tools.iter().any(|name| *name == tool.name) {
                return Err(format!(
                    "scenario: tool_changes names unknown tool {:?}",
                    tool.name
                ));
            }
            let mut mock = crate::MockTool::from_tool(tool);
            if let Some(response) = &change.response {
                mock = mock.respond(response.to_response());
            }
            server.change_after_lists(change.after_lists, mock);
        }
        Ok(server)
    }
}

/// SHA-256 of `value`, lowercase hex: how the mock records environment values.
pub fn env_digest(value: &str) -> String {
    hex(&Sha256::digest(value.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// The first record of every mock process: method `process/start`, with
/// `params = {"pid": <pid>, "env": {"NAME": <sha256 or null>}}`.
pub const START_METHOD: &str = "process/start";

/// Runs the mock server process: `args` are the command-line arguments
/// after the program name. Returns 0 when the client closes the connection,
/// 2 for a usage or scenario error, or the scenario's crash code.
pub async fn run_mock_process(args: Vec<String>) -> ExitCode {
    let mut scenario_path = None;
    let mut record_path = None;
    let mut http = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scenario" => scenario_path = args.next(),
            "--record" => record_path = args.next(),
            "--http" => http = args.next(),
            other => return usage(&format!("unknown argument {other:?}")),
        }
    }
    let (Some(scenario_path), Some(record_path)) = (scenario_path, record_path) else {
        return usage("--scenario and --record are required");
    };
    let scenario = match std::fs::read_to_string(&scenario_path)
        .map_err(|e| format!("{scenario_path}: {e}"))
        .and_then(|text| Scenario::from_json(&text).map_err(|e| format!("{scenario_path}: {e}")))
    {
        Ok(scenario) => scenario,
        Err(error) => return usage(&error),
    };
    let server = match scenario.server() {
        Ok(server) => server,
        Err(error) => return usage(&error),
    };
    let file = match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&record_path)
    {
        Ok(file) => Arc::new(Mutex::new(file)),
        Err(error) => return usage(&format!("{record_path}: {error}")),
    };
    let sink_file = file.clone();
    let pid = std::process::id();
    server
        .recorder()
        .set_sink(Arc::new(move |request: &Request| {
            if let Ok(line) = serde_json::to_string(&LogLine {
                pid,
                request: request.clone(),
            }) {
                let mut file = sink_file.lock().unwrap_or_else(|p| p.into_inner());
                let _ = writeln!(file, "{line}");
                let _ = file.flush();
            }
        }));
    let env: BTreeMap<String, Value> = scenario
        .record_env
        .iter()
        .map(|name| {
            let digest = std::env::var(name)
                .ok()
                .map(|v| Value::String(env_digest(&v)));
            (name.clone(), digest.unwrap_or(Value::Null))
        })
        .collect();
    server.recorder().record(Request::from_message(
        START_METHOD,
        Some(json!({"pid": std::process::id(), "env": env})),
        true,
    ));

    if let Some(address) = http {
        return serve_http(&server, &address).await;
    }
    let on_call: Option<CallHook> = scenario.crash.clone().map(|crash| {
        let hook: CallHook = Arc::new(move |calls: u64| {
            if calls > crash.after_calls {
                std::process::exit(crash.exit_code);
            }
        });
        hook
    });
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleServer,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport(rmcp::transport::stdio());
    server.serve_recorded(transport, on_call).await;
    ExitCode::SUCCESS
}

async fn serve_http(server: &MockServer, address: &str) -> ExitCode {
    if address != "127.0.0.1:0" {
        return usage("--http supports only 127.0.0.1:0 (a free local port)");
    }
    let http = match server.serve_http().await {
        Ok(http) => http,
        Err(error) => return usage(&format!("cannot serve HTTP: {error}")),
    };
    println!("listening {}", http.url());
    let _ = std::io::stdout().flush();
    // Serve until the parent closes our stdin.
    let mut sink = Vec::new();
    let _ = tokio::io::AsyncReadExt::read_to_end(&mut tokio::io::stdin(), &mut sink).await;
    http.shutdown().await;
    ExitCode::SUCCESS
}

fn usage(error: &str) -> ExitCode {
    eprintln!(
        "mock-mcp-server: {error}\nusage: mock-mcp-server --scenario <file.json> --record <file.jsonl> [--http 127.0.0.1:0]"
    );
    ExitCode::from(2)
}

/// One line of a record file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LogLine {
    pid: u32,
    request: Request,
}

/// Reads a record file: the latest version of each request, process by
/// process in the order they started, each in its own order. Every process's
/// log starts with its [`START_METHOD`] record.
pub fn read_log(path: &Path) -> std::io::Result<Vec<Request>> {
    let text = std::fs::read_to_string(path)?;
    let mut processes: Vec<(u32, BTreeMap<usize, Request>)> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let LogLine { pid, request } = serde_json::from_str(line).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{}: {e}", path.display()),
            )
        })?;
        let position = match processes.iter().position(|(p, _)| *p == pid) {
            Some(position) => position,
            None => {
                processes.push((pid, BTreeMap::new()));
                processes.len() - 1
            }
        };
        processes[position].1.insert(request.index, request);
    }
    Ok(processes
        .into_iter()
        .flat_map(|(_, requests)| requests.into_values())
        .collect())
}

/// Path of the `mock-mcp-server` binary: `CALLGATE_MOCK_SERVER` if set, else
/// next to the running test executable (any workspace test run builds it),
/// else built once with `cargo build -p callgate-testkit --bin mock-mcp-server`.
pub fn mock_server_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_MOCK_SERVER") {
            return PathBuf::from(path);
        }
        let name = format!("mock-mcp-server{}", std::env::consts::EXE_SUFFIX);
        if let Ok(exe) = std::env::current_exe() {
            for dir in exe.ancestors().skip(1).take(2) {
                let candidate = dir.join(&name);
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let status = std::process::Command::new(cargo)
            .args([
                "build",
                "--quiet",
                "-p",
                "callgate-testkit",
                "--bin",
                "mock-mcp-server",
            ])
            .status()
            .expect("run cargo to build mock-mcp-server");
        assert!(status.success(), "building mock-mcp-server failed");
        let exe = std::env::current_exe().expect("current executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .expect("mock-mcp-server after building it")
    })
    .clone()
}

/// A scenario on disk, a record file, and the command that serves them.
#[derive(Debug)]
pub struct StdioMock {
    dir: tempfile_dir::TempDir,
    scenario: PathBuf,
    record: PathBuf,
}

impl StdioMock {
    /// Writes `scenario` to a fresh temporary directory.
    pub fn new(scenario: &Scenario) -> Self {
        let dir = tempfile_dir::TempDir::new();
        let path = dir.path().join("scenario.json");
        std::fs::write(
            &path,
            serde_json::to_vec_pretty(scenario).expect("serialize"),
        )
        .expect("write the scenario");
        let record = dir.path().join("record.jsonl");
        Self {
            dir,
            scenario: path,
            record,
        }
    }

    /// `mock-mcp-server --scenario <file> --record <file>` for stdio. Add
    /// environment variables or `--http 127.0.0.1:0` as needed.
    pub fn command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(mock_server_path());
        command.args(self.args());
        command
    }

    /// The program to start: [`mock_server_path`].
    pub fn program(&self) -> PathBuf {
        mock_server_path()
    }

    /// The arguments after the program, for code under test that builds its
    /// own command line (a `[server.<name>]` entry's `command` and `args`).
    pub fn args(&self) -> Vec<String> {
        vec![
            "--scenario".into(),
            self.scenario.display().to_string(),
            "--record".into(),
            self.record.display().to_string(),
        ]
    }

    /// The process ids that served this scenario, in the order they started
    /// (from their `process/start` records).
    pub fn pids(&self) -> Vec<u32> {
        self.requests()
            .iter()
            .filter(|r| r.method == START_METHOD)
            .filter_map(|r| r.params.as_ref()?.get("pid")?.as_u64())
            .filter_map(|pid| u32::try_from(pid).ok())
            .collect()
    }

    /// Kills process `pid` at once (SIGKILL; `taskkill /F` on Windows), as an
    /// operator or the OOM killer would. Panics if the kill command fails.
    pub fn kill(pid: u32) {
        #[cfg(unix)]
        let status = std::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .status();
        #[cfg(windows)]
        let status = std::process::Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .status();
        let status = status.expect("run the kill command");
        assert!(status.success(), "killing process {pid} failed: {status}");
    }

    /// The record file.
    pub fn record_path(&self) -> &Path {
        &self.record
    }

    /// Every request the process recorded so far (empty before it starts).
    pub fn requests(&self) -> Vec<Request> {
        read_log(&self.record).unwrap_or_default()
    }

    /// The directory holding the scenario and the record.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }
}

/// A minimal temporary directory, so the testkit needs no `tempfile` dependency.
mod tempfile_dir {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[derive(Debug)]
    pub struct TempDir(PathBuf);

    impl TempDir {
        pub fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "callgate-mock-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).expect("create a temporary directory");
            Self(path)
        }

        pub fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}
