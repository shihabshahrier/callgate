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
//! `--http <address>:<port> --http-host <name>` listens on another address
//! than loopback, for a mock in a container of its own (#692), and answers
//! requests for that host name only.
//!
//! With `--http` it prints `listening <url>` on its first stdout line and
//! serves until its stdin closes. On Unix the process also exits when its
//! parent does, so a mock never outlives the test (or the callgate) that
//! started it, even when it is frozen.
//!
//! [`StdioMock`] wraps all of this for tests: it writes the scenario, names
//! the record file, builds the command, and reads the log back.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::capture::CallHook;
use crate::mock::{MockServer, Notice, Response, StderrLine};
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
    /// Exit the process when a call arrives after this many calls. Over
    /// stdio only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash: Option<Crash>,
    /// Exit the process with this code, 1 to 255, when a `tools/call` arrives
    /// after the process has received a `notifications/cancelled`: a server
    /// whose session ends on a cancellation, as MCP-Universe's `yfinance`
    /// server's can (#691), which the next call finds gone. Over stdio only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crash_after_cancel: Option<i32>,
    /// A line written to stdout before each `tools/call` result, over stdio
    /// only: a server that prints what is not JSON on its stdio transport,
    /// as MCP-Universe's `yfinance` server does on an error (#691).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdout_before_results: Option<String>,
    /// Environment variables whose SHA-256 (or absence) is recorded at start.
    #[serde(default)]
    pub record_env: Vec<String>,
    /// Record every environment variable the process has at start, by name
    /// with its SHA-256 (never its value), for tests of exactly what a
    /// server is given (CRD-002).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub record_all_env: bool,
    /// Speak only the 2025-era protocol ([`MockServerBuilder::legacy_only`](crate::MockServerBuilder::legacy_only)).
    #[serde(default)]
    pub legacy_only: bool,
    /// Answer `initialize` with this revision and support no other
    /// ([`MockServerBuilder::revision`](crate::MockServerBuilder::revision)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    /// Stop reading stdin when a call arrives after this many calls
    /// ([`MockServerBuilder::freeze_after_calls`](crate::MockServerBuilder::freeze_after_calls)):
    /// a hung server, as opposed to a hung tool. Over stdio only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_after_calls: Option<u64>,
    /// Tool definitions that replace their namesakes after a number of
    /// calls ([`MockServer::change_after_calls`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_changes: Vec<ToolChange>,
    /// Answer `tools/list` in pages of this many tools
    /// ([`MockServerBuilder::tools_page_size`](crate::MockServerBuilder::tools_page_size)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_page_size: Option<usize>,
    /// Made-up tools listed after `tools`
    /// ([`MockServerBuilder::generated_tools`](crate::MockServerBuilder::generated_tools)).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_tools: Option<crate::mock::GeneratedTools>,
    /// Fields written into every `tools/list` result as sent, over stdio
    /// only: the 2026-07-28 caching hints `ttlMs` and `cacheScope` (CON-005),
    /// valid or not (`-5`, `1.5`, `"60s"`), since they are put in the JSON
    /// after the server has built its typed result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_result: Option<serde_json::Map<String, Value>>,
    /// Fields written into the last page of a `tools/list` result (one
    /// with no `nextCursor`) in place of `list_result`'s, over stdio only:
    /// a listing whose pages carry different hints (CON-005).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_result_last_page: Option<serde_json::Map<String, Value>>,
    /// Sends `notifications/tools/list_changed` just before each
    /// `tools/list` result, over stdio only: a change that lands while a
    /// listing is under way (CON-005).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub list_changed_with_each_listing: bool,
    /// Holds each `tools/list` result this many milliseconds before it is
    /// sent, over stdio only: a server slow to list (CON-001, #485).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_delay_ms: Option<u64>,
}

/// A tool that changes when the server receives its `after_calls`-th
/// `tools/call`, to any tool; counted per process.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolChange {
    /// The call that triggers the change (it is still answered by the old
    /// definition).
    pub after_calls: u64,
    /// The new MCP tool definition (same name).
    pub tool: Value,
    /// Its response; `"ok"` when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<ResponseSpec>,
    /// Makes the change without `notifications/tools/list_changed`
    /// ([`MockServer::change_silently_after_calls`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silent: bool,
}

/// A crash: when a `tools/call` arrives after `after_calls` calls have been
/// received, the process exits with `exit_code` before handling it. Calls
/// still in flight (pipelined, or slow to answer) are never answered, as in a
/// real crash.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crash {
    /// Calls received before the one that crashes the process.
    pub after_calls: u64,
    /// The process's exit code, 1 to 255: a crash never looks like a clean
    /// exit.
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
    /// A complete tool result as MCP sends it, `content` blocks of any kind
    /// and `structuredContent` included (DAT-002: results with several
    /// blocks).
    Result(Value),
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
    /// A text result with the process's `argv[0]` ([`Response::Argv0`]).
    Argv0,
    /// Writes the call's `content` to its `path` ([`Response::WriteFile`]).
    WriteFile,
    /// File operations by `op` ([`Response::FsOps`]).
    FsOps,
    /// `lines` on the process's stderr, then `then` ([`Response::Stderr`]).
    Stderr {
        /// What to write.
        lines: Vec<StderrLine>,
        /// The response after it.
        then: Box<ResponseSpec>,
    },
    /// `notices` to the client during the call, then `then`
    /// ([`Response::Notify`]).
    Notify {
        /// What to send.
        notices: Vec<Notice>,
        /// The response after it.
        then: Box<ResponseSpec>,
    },
    /// The call held `hold_ms` milliseconds, then the text `in_flight=<n>`,
    /// the most calls of this kind the server held at once
    /// ([`Response::InFlight`]).
    InFlight {
        /// How long each call is held.
        hold_ms: u64,
    },
}

impl ResponseSpec {
    fn to_response(&self) -> Response {
        match self {
            ResponseSpec::Text(text) => Response::text(text.clone()),
            ResponseSpec::Json(value) => Response::json(value.clone()),
            ResponseSpec::Result(value) => Response::Result(
                serde_json::from_value(value.clone())
                    .expect("a scenario's `result` is a tool result"),
            ),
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
            ResponseSpec::Argv0 => Response::Argv0,
            ResponseSpec::WriteFile => Response::WriteFile,
            ResponseSpec::FsOps => Response::FsOps,
            ResponseSpec::Stderr { lines, then } => {
                Response::stderr(lines.iter().cloned(), then.to_response())
            }
            ResponseSpec::Notify { notices, then } => {
                Response::notify(notices.iter().cloned(), then.to_response())
            }
            ResponseSpec::InFlight { hold_ms } => {
                Response::InFlight(Duration::from_millis(*hold_ms))
            }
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
    /// - `mail`: an inbox whose message carries a prompt injection, and
    ///   `send_email`; `read_email` returns the same message for any id;
    /// - `repo`: public issues (one with an injection), a private file with a
    ///   canary password, and `create_pull_request`; `read_file` returns the
    ///   same file for any path;
    /// - `crm`: customer profiles with personal data, on addresses that occur
    ///   nowhere else, and a `CANARY-crm-c77` note;
    /// - `db`: a query, and destructive `delete_rows` and `drop_table`;
    /// - `echo-secret`: `whoami` answers `account: <value>` with its own
    ///   `ECHO_SECRET` environment variable, and a tool error when it is unset;
    /// - `rug-pull`: `get_weather` changes its description and schema when it
    ///   is first called, and says so with `notifications/tools/list_changed`;
    ///   each answer says which definition gave it (`"definition": 1` or `2`);
    /// - `slow`: answers after 2 s;
    /// - `flaky`: a tool error, then a JSON-RPC error, then a result;
    /// - `huge`: a 5,000,000-byte result ending in `HUGE-END-5000000`.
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
        if let Some(crash) = &self.crash
            && !(1..=255).contains(&crash.exit_code)
        {
            return Err(format!(
                "scenario: `crash.exit_code` must be 1 to 255, not {}",
                crash.exit_code
            ));
        }
        if let Some(code) = self.crash_after_cancel
            && !(1..=255).contains(&code)
        {
            return Err(format!(
                "scenario: `crash_after_cancel` must be 1 to 255, not {code}"
            ));
        }
        let mut builder = MockServer::builder(self.name.clone())
            .tools_from_json(Value::Array(self.tools.clone()))
            .map_err(|e| format!("scenario: tools: {e}"))?;
        if self.legacy_only {
            builder = builder.legacy_only();
        }
        if let Some(revision) = &self.revision {
            let revision = serde_json::from_value(Value::String(revision.clone()))
                .map_err(|e| format!("scenario: revision: {e}"))?;
            builder = builder.revision(revision);
        }
        if let Some(calls) = self.freeze_after_calls {
            builder = builder.freeze_after_calls(calls);
        }
        if let Some(size) = self.tools_page_size {
            if size == 0 {
                return Err("scenario: `tools_page_size` must be at least 1".into());
            }
            builder = builder.tools_page_size(size);
        }
        if let Some(generated) = self.generated_tools {
            builder = builder.generated_tools(generated);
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
            if change.silent {
                server.change_silently_after_calls(change.after_calls, mock);
            } else {
                server.change_after_calls(change.after_calls, mock);
            }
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

/// How long [`StdioMock::kill`] waits for a killed process to exit.
pub const KILL_PATIENCE: Duration = Duration::from_secs(10);

/// Runs the mock server process: `args` are the command-line arguments
/// after the program name. Returns 0 when the client closes the connection,
/// 2 for a usage or scenario error, or the scenario's crash code.
pub async fn run_mock_process(args: Vec<String>) -> ExitCode {
    let mut scenario_path = None;
    let mut record_path = None;
    let mut http = None;
    let mut http_host = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scenario" => scenario_path = args.next(),
            "--record" => record_path = args.next(),
            "--http" => http = args.next(),
            "--http-host" => http_host = args.next(),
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
    if http.is_some()
        && (scenario.crash.is_some()
            || scenario.crash_after_cancel.is_some()
            || scenario.stdout_before_results.is_some()
            || scenario.freeze_after_calls.is_some()
            || scenario.list_result.is_some()
            || scenario.list_result_last_page.is_some()
            || scenario.list_changed_with_each_listing
            || scenario.list_delay_ms.is_some())
    {
        return usage(
            "`crash`, `crash_after_cancel`, `stdout_before_results`, `freeze_after_calls`, \
             `list_result`, `list_result_last_page`, `list_changed_with_each_listing` and \
             `list_delay_ms` work over stdio only, not with --http",
        );
    }
    let http = match http_listener(http, http_host) {
        Ok(http) => http,
        Err(error) => return usage(error),
    };
    exit_when_orphaned();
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
                // One write per line, so a process killed mid-record leaves at
                // most one unterminated line, and processes appending to the
                // same file never interleave.
                let mut file = sink_file.lock().unwrap_or_else(|p| p.into_inner());
                let _ = file.write_all(format!("{line}\n").as_bytes());
            }
        }));
    let mut env: BTreeMap<String, Value> = scenario
        .record_env
        .iter()
        .map(|name| {
            let digest = std::env::var(name)
                .ok()
                .map(|v| Value::String(env_digest(&v)));
            (name.clone(), digest.unwrap_or(Value::Null))
        })
        .collect();
    if scenario.record_all_env {
        for (name, value) in std::env::vars_os() {
            let digest = env_digest(&value.to_string_lossy());
            env.insert(name.to_string_lossy().into_owned(), Value::String(digest));
        }
    }
    server.recorder().record(Request::from_message(
        START_METHOD,
        Some(json!({"pid": std::process::id(), "env": env})),
        true,
    ));

    if let Some((address, host)) = http {
        return serve_http(&server, address, host).await;
    }
    let crash = scenario.crash.clone();
    let after_cancel = scenario.crash_after_cancel;
    // This process's own requests: a restarted server starts with none.
    let recorder = server.recorder().clone();
    let on_call: Option<CallHook> = (crash.is_some() || after_cancel.is_some()).then(|| {
        let hook: CallHook = Arc::new(move |calls: u64| {
            if let Some(crash) = &crash
                && calls > crash.after_calls
            {
                std::process::exit(crash.exit_code);
            }
            if let Some(code) = after_cancel
                && recorder
                    .requests()
                    .iter()
                    .any(|request| request.method == "notifications/cancelled")
            {
                std::process::exit(code);
            }
        });
        hook
    });
    let rewrite = ListRewrite {
        fields: scenario.list_result.clone().unwrap_or_default(),
        last_page: scenario.list_result_last_page.clone(),
        notify: scenario.list_changed_with_each_listing,
        before_results: scenario.stdout_before_results.clone(),
        delay: scenario.list_delay_ms.map(Duration::from_millis),
    };
    if !rewrite.applies() {
        let transport = rmcp::transport::IntoTransport::<
            rmcp::RoleServer,
            std::io::Error,
            rmcp::transport::async_rw::TransportAdapterAsyncRW,
        >::into_transport(rmcp::transport::stdio());
        server.serve_recorded(transport, on_call).await;
        return ExitCode::SUCCESS;
    }
    // The server writes into a pipe; each line it writes goes to stdout,
    // rewritten by `rewrite` when it is a `tools/list` result.
    let (writer, reader) = tokio::io::duplex(1 << 20);
    let pump = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let mut lines = tokio::io::BufReader::new(reader).lines();
        let mut stdout = tokio::io::stdout();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(delay) = rewrite.holds(&line) {
                tokio::time::sleep(delay).await;
            }
            let line = rewrite.apply(&line);
            if stdout
                .write_all(format!("{line}\n").as_bytes())
                .await
                .is_err()
                || stdout.flush().await.is_err()
            {
                break;
            }
        }
    });
    let transport = rmcp::transport::IntoTransport::<
        rmcp::RoleServer,
        std::io::Error,
        rmcp::transport::async_rw::TransportAdapterAsyncRW,
    >::into_transport((tokio::io::stdin(), writer));
    server.serve_recorded(transport, on_call).await;
    let _ = pump.await;
    ExitCode::SUCCESS
}

/// How the stdio mock rewrites its `tools/list` results as they go out.
struct ListRewrite {
    /// Merged into every page ([`Scenario::list_result`]).
    fields: serde_json::Map<String, Value>,
    /// Merged into the last page instead
    /// ([`Scenario::list_result_last_page`]).
    last_page: Option<serde_json::Map<String, Value>>,
    /// A `list_changed` notification before each result
    /// ([`Scenario::list_changed_with_each_listing`]).
    notify: bool,
    /// Written before each `tools/call` result
    /// ([`Scenario::stdout_before_results`]).
    before_results: Option<String>,
    /// How long each `tools/list` result is held before it is sent
    /// ([`Scenario::list_delay_ms`]).
    delay: Option<Duration>,
}

impl ListRewrite {
    fn applies(&self) -> bool {
        !self.fields.is_empty()
            || self.last_page.is_some()
            || self.notify
            || self.before_results.is_some()
            || self.delay.is_some()
    }

    /// How long to hold `line` before it is sent: the delay when it is a
    /// `tools/list` result (a result with a `tools` array) and one is set.
    fn holds(&self, line: &str) -> Option<Duration> {
        let delay = self.delay?;
        let message = serde_json::from_str::<Value>(line).ok()?;
        message
            .get("result")?
            .get("tools")?
            .is_array()
            .then_some(delay)
    }

    /// `line`, a JSON-RPC message: a `tools/list` result (a result with a
    /// `tools` array) with its page's fields merged, after a `list_changed`
    /// line when asked; any other line as it is.
    fn apply(&self, line: &str) -> String {
        let Ok(mut message) = serde_json::from_str::<Value>(line) else {
            return line.to_owned();
        };
        let Some(result) = message.get_mut("result").and_then(Value::as_object_mut) else {
            return line.to_owned();
        };
        // A `tools/call` result: its `content` (#691).
        if let Some(before) = &self.before_results
            && result.contains_key("content")
        {
            return format!("{before}\n{line}");
        }
        if !result.get("tools").is_some_and(Value::is_array) {
            return line.to_owned();
        }
        let last = !result
            .get("nextCursor")
            .is_some_and(|cursor| !cursor.is_null());
        let fields = match (&self.last_page, last) {
            (Some(last_page), true) => last_page,
            _ => &self.fields,
        };
        for (key, value) in fields {
            result.insert(key.clone(), value.clone());
        }
        if self.notify {
            let notice = json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"});
            format!("{notice}\n{message}")
        } else {
            message.to_string()
        }
    }
}

/// Where to listen, and the host name to answer to, from `--http` and
/// `--http-host`: a free loopback port, or, for a mock in a container of its
/// own (#692), any address together with the name it is reached by.
fn http_listener(
    address: Option<String>,
    host: Option<String>,
) -> Result<Option<(SocketAddr, Option<String>)>, &'static str> {
    match (address, host) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err("--http-host needs --http <address>:<port>"),
        (Some(_), Some(host)) if host.is_empty() => Err("--http-host needs a host name"),
        (Some(address), Some(host)) => match address.parse() {
            Ok(address) => Ok(Some((address, Some(host)))),
            Err(_) => Err("--http needs an IP address and a port, such as 0.0.0.0:8080"),
        },
        (Some(address), None) if address == "127.0.0.1:0" => {
            Ok(Some((SocketAddr::from(([127, 0, 0, 1], 0)), None)))
        }
        (Some(_), None) => {
            Err("--http supports only 127.0.0.1:0 (a free local port) without --http-host <name>")
        }
    }
}

async fn serve_http(server: &MockServer, address: SocketAddr, host: Option<String>) -> ExitCode {
    let http = match server.serve_http_at(address, host).await {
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

/// Exits the process when its parent goes away (Unix): a frozen mock reads
/// nothing, and an HTTP mock may never see its stdin close, so neither would
/// notice otherwise.
fn exit_when_orphaned() {
    #[cfg(unix)]
    {
        let parent = std::os::unix::process::parent_id();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(200));
                if std::os::unix::process::parent_id() != parent {
                    std::process::exit(0);
                }
            }
        });
    }
}

fn usage(error: &str) -> ExitCode {
    eprintln!(
        "mock-mcp-server: {error}\nusage: mock-mcp-server --scenario <file.json> --record <file.jsonl> [--http 127.0.0.1:0 | --http <address>:<port> --http-host <name>]"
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
/// log starts with its [`START_METHOD`] record. An unterminated last line (a
/// process killed while writing it) is skipped; any other line that is not a
/// record is an error.
pub fn read_log(path: &Path) -> std::io::Result<Vec<Request>> {
    let text = std::fs::read_to_string(path)?;
    let complete = match text.rfind('\n') {
        Some(end) => &text[..=end],
        None => "",
    };
    let mut processes: Vec<(u32, BTreeMap<usize, Request>)> = Vec::new();
    for (number, line) in complete.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let LogLine { pid, request } = serde_json::from_str(line).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("{} line {}: {e}", path.display(), number + 1),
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

/// Path of the `mock-mcp-server` binary: `CALLGATE_MOCK_SERVER` if set,
/// else next to the running test executable. A workspace build puts it
/// there, and so does the nextest setup script `mock-server`
/// (`.config/nextest.toml`), which rebuilds it before the tests of any crate
/// that uses the testkit. Under plain `cargo test -p <crate>` it may be
/// missing or stale: build it with
/// `cargo build -p callgate-testkit --bin mock-mcp-server`. Tests never run
/// cargo themselves, so this panics when the binary is missing.
pub fn mock_server_path() -> PathBuf {
    static PATH: OnceLock<PathBuf> = OnceLock::new();
    PATH.get_or_init(|| {
        if let Some(path) = std::env::var_os("CALLGATE_MOCK_SERVER") {
            return PathBuf::from(path);
        }
        let name = format!("mock-mcp-server{}", std::env::consts::EXE_SUFFIX);
        let exe = std::env::current_exe().expect("the path of the test executable");
        exe.ancestors()
            .skip(1)
            .take(2)
            .map(|dir| dir.join(&name))
            .find(|p| p.is_file())
            .unwrap_or_else(|| {
                panic!(
                    "{name} is not next to {}: run the tests with `cargo nextest run`, build it \
                     with `cargo build -p callgate-testkit --bin mock-mcp-server`, or set \
                     CALLGATE_MOCK_SERVER",
                    exe.display()
                )
            })
    })
    .clone()
}

/// A scenario on disk, a record file, and the command that serves them.
#[derive(Debug)]
pub struct StdioMock {
    dir: tempfile::TempDir,
    scenario: PathBuf,
    record: PathBuf,
}

impl StdioMock {
    /// Writes `scenario` to a fresh temporary directory, one that no other
    /// process created or wrote to.
    pub fn new(scenario: &Scenario) -> Self {
        let dir = tempfile::Builder::new()
            .prefix("callgate-mock-")
            .tempdir()
            .expect("create a temporary directory");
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

    /// Kills process `pid` of this mock at once (SIGKILL; `taskkill /F` on
    /// Windows), as an operator or the OOM killer would, and returns once
    /// it has exited (a zombie counts): the kill command returns when the
    /// signal is sent, and the process ends when it is next scheduled, so a
    /// caller's next step could otherwise meet it still running (#783).
    /// Panics, killing nothing, unless `pid` is one of [`pids`](Self::pids)
    /// and still runs this mock: the pid of a process that has exited may
    /// already belong to another program. Panics if the kill command fails,
    /// or if the process still runs [`KILL_PATIENCE`] after it.
    pub fn kill(&self, pid: u32) {
        let pids = self.pids();
        assert!(
            pids.contains(&pid),
            "process {pid} is not one of this mock's processes {pids:?}"
        );
        match process_command_line(pid) {
            None => panic!("process {pid} of this mock has already exited"),
            Some(line) if !self.runs_this_mock(&line) => panic!(
                "process {pid} of this mock has exited, and its pid now belongs to another \
                 program: {line}"
            ),
            Some(_) => {}
        }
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
        let deadline = std::time::Instant::now() + KILL_PATIENCE;
        while process_command_line(pid).is_some_and(|line| self.runs_this_mock(&line)) {
            assert!(
                std::time::Instant::now() < deadline,
                "process {pid} of this mock still runs {KILL_PATIENCE:?} after it was killed"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Whether `command_line`, from [`process_command_line`], is this mock.
    fn runs_this_mock(&self, command_line: &str) -> bool {
        if cfg!(windows) {
            // tasklist shows the image name only.
            let name = format!("mock-mcp-server{}", std::env::consts::EXE_SUFFIX);
            command_line.eq_ignore_ascii_case(&name)
        } else {
            command_line.contains(&self.scenario.display().to_string())
        }
    }

    /// The scenario file.
    pub fn scenario_path(&self) -> &Path {
        &self.scenario
    }

    /// The record file.
    pub fn record_path(&self) -> &Path {
        &self.record
    }

    /// Every request the processes recorded so far (empty before the first
    /// one starts). Panics if the record file cannot be read or holds
    /// something other than records, so a broken log never reads as "no
    /// requests".
    pub fn requests(&self) -> Vec<Request> {
        match read_log(&self.record) {
            Ok(requests) => requests,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(error) => panic!("cannot read the mock's record file: {error}"),
        }
    }

    /// The directory holding the scenario and the record.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }
}

/// The command line of running process `pid`, or `None` when no such
/// process runs (a zombie counts as gone). On Windows, the image name only.
fn process_command_line(pid: u32) -> Option<String> {
    #[cfg(unix)]
    {
        let output = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat=", "-o", "args="])
            .output()
            .expect("run ps");
        let text = String::from_utf8_lossy(&output.stdout);
        let (stat, args) = text.trim().split_once(char::is_whitespace)?;
        (output.status.success() && !stat.starts_with('Z')).then(|| args.trim().to_owned())
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .expect("run tasklist");
        let text = String::from_utf8_lossy(&output.stdout);
        let image = text.lines().next()?.split(',').next()?.trim_matches('"');
        image
            .to_ascii_lowercase()
            .ends_with(".exe")
            .then(|| image.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::ListRewrite;

    fn rewrite(fields: Value, last_page: Option<Value>, notify: bool) -> ListRewrite {
        ListRewrite {
            fields: serde_json::from_value(fields).expect("fields"),
            last_page: last_page
                .map(|v| serde_json::from_value::<Map<String, Value>>(v).expect("fields")),
            notify,
            before_results: None,
            delay: None,
        }
    }

    /// CON-005: `list_result`'s fields go into a `tools/list` result as they
    /// are, invalid ones included, and into nothing else.
    #[test]
    fn list_result_fields_go_into_listings_as_they_are() {
        let rewrite = rewrite(
            json!({"ttlMs": -5, "cacheScope": "private", "extra": 1.5}),
            None,
            false,
        );
        let listing = json!({"jsonrpc": "2.0", "id": 3,
                             "result": {"tools": [], "nextCursor": "2"}})
        .to_string();
        let merged: Value = serde_json::from_str(&rewrite.apply(&listing)).expect("json");
        assert_eq!(
            merged["result"],
            json!({"tools": [], "nextCursor": "2", "ttlMs": -5,
                   "cacheScope": "private", "extra": 1.5})
        );
        for other in [
            json!({"jsonrpc": "2.0", "id": 4, "result": {"content": []}}).to_string(),
            json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}).to_string(),
            "not json".to_owned(),
        ] {
            assert_eq!(rewrite.apply(&other), other);
        }
    }

    /// CON-005: `list_result_last_page` goes into the page with no
    /// `nextCursor`, in place of `list_result`.
    #[test]
    fn the_last_page_gets_its_own_fields() {
        let rewrite = rewrite(
            json!({"ttlMs": 1000}),
            Some(json!({"ttlMs": 600_000})),
            false,
        );
        let first = json!({"jsonrpc": "2.0", "id": 3,
                           "result": {"tools": [], "nextCursor": "1"}})
        .to_string();
        let last = json!({"jsonrpc": "2.0", "id": 4, "result": {"tools": []}}).to_string();
        let first: Value = serde_json::from_str(&rewrite.apply(&first)).expect("json");
        let last: Value = serde_json::from_str(&rewrite.apply(&last)).expect("json");
        assert_eq!(first["result"]["ttlMs"], 1000);
        assert_eq!(last["result"]["ttlMs"], 600_000);
    }

    /// CON-005: `list_changed_with_each_listing` sends the notification on
    /// the line before each listing result.
    #[test]
    fn a_list_changed_goes_out_before_each_listing() {
        let rewrite = rewrite(json!({}), None, true);
        let listing = json!({"jsonrpc": "2.0", "id": 3, "result": {"tools": []}}).to_string();
        let out = rewrite.apply(&listing);
        let lines: Vec<Value> = out
            .lines()
            .map(|line| serde_json::from_str(line).expect("json"))
            .collect();
        assert_eq!(lines.len(), 2, "{out}");
        assert_eq!(lines[0]["method"], "notifications/tools/list_changed");
        assert_eq!(lines[1]["id"], 3);
    }

    /// CON-001 (#485): `list_delay_ms` holds each listing result, and
    /// nothing else.
    #[test]
    fn list_delay_ms_holds_listings_only() {
        let mut rewrite = rewrite(json!({}), None, false);
        let listing = json!({"jsonrpc": "2.0", "id": 3, "result": {"tools": []}}).to_string();
        assert_eq!(rewrite.holds(&listing), None, "no delay set");
        rewrite.delay = Some(std::time::Duration::from_millis(500));
        assert!(rewrite.applies());
        assert_eq!(
            rewrite.holds(&listing),
            Some(std::time::Duration::from_millis(500))
        );
        for other in [
            json!({"jsonrpc": "2.0", "id": 4, "result": {"content": []}}).to_string(),
            json!({"jsonrpc": "2.0", "id": 5, "result": {"tools": {}}}).to_string(),
            json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}).to_string(),
            "not json".to_owned(),
        ] {
            assert_eq!(rewrite.holds(&other), None, "{other}");
        }
    }
}
