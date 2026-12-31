//! An instrumented mock MCP server.
//!
//! ```no_run
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use callgate_testkit::{MockServer, MockTool, Response, Revision};
//! use serde_json::json;
//!
//! let server = MockServer::builder("github")
//!     .tool(
//!         MockTool::new("get_issue")
//!             .description("Get an issue")
//!             .input_schema(json!({"type": "object", "properties": {"number": {"type": "integer"}}}))
//!             .respond(Response::json(json!({"number": 7, "title": "Crash on start"}))),
//!     )
//!     .build();
//!
//! let client = server.connect(Revision::V2026_07_28).await?;
//! // ... drive the code under test with `client`, or point it at `server.serve_http()` ...
//! server.recorder().assert_never_called("get_issue");
//! # Ok(()) }
//! ```

use std::borrow::Cow;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ErrorCode,
    Implementation, InputRequiredResult, ListToolsResult, PaginatedRequestParams,
    ProgressNotificationParam, ProtocolVersion, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::NotificationContext;
use rmcp::service::{ClientInitializeError, ClientLifecycleMode, RequestContext, RunningService};
use rmcp::transport::async_rw::TransportAdapterAsyncCombinedRW;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::transport::{IntoTransport, StreamableHttpClientTransport, Transport};
use rmcp::{ClientHandler, ErrorData, RoleClient, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;

use crate::capture::{CallHook, RecordId, RecordIds, RecordingTransport, legacy_http, record_http};
use crate::recorder::Recorder;

/// A client connected to a mock server (or to anything else), as returned by
/// [`MockServer::connect`] and [`connect_http`].
pub type Client = RunningService<RoleClient, ()>;

/// A client that keeps the notifications it gets, as returned by
/// [`connect_http_listening`] (EXP-001: what callgate forwards to a client).
pub type ListeningClient = RunningService<RoleClient, Listener>;

/// A notification a [`Listener`] got.
#[derive(Clone, Debug, PartialEq)]
pub enum Heard {
    /// `notifications/progress`.
    Progress(ProgressNotificationParam),
    /// `notifications/message`: its level and data.
    Log {
        /// The level, as sent (`info`, `error`, ...).
        level: String,
        /// The data.
        data: Value,
    },
}

/// The client handler of a [`ListeningClient`]: it keeps every progress and
/// log notification, in the order they arrived. Clones share what they
/// heard.
#[derive(Clone, Debug, Default)]
pub struct Listener {
    heard: Arc<Mutex<Vec<Heard>>>,
}

impl Listener {
    /// Everything heard so far, in order.
    pub fn heard(&self) -> Vec<Heard> {
        self.heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The progress notifications heard so far, in order.
    pub fn progress(&self) -> Vec<ProgressNotificationParam> {
        self.heard()
            .into_iter()
            .filter_map(|heard| match heard {
                Heard::Progress(progress) => Some(progress),
                Heard::Log { .. } => None,
            })
            .collect()
    }

    fn keep(&self, heard: Heard) {
        self.heard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(heard);
    }
}

impl ClientHandler for Listener {
    async fn on_progress(
        &self,
        params: ProgressNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        self.keep(Heard::Progress(params));
    }

    #[allow(deprecated)]
    async fn on_logging_message(
        &self,
        params: rmcp::model::LoggingMessageNotificationParam,
        _context: NotificationContext<RoleClient>,
    ) {
        let level = serde_json::to_value(params.level)
            .ok()
            .and_then(|level| level.as_str().map(str::to_owned))
            .unwrap_or_default();
        self.keep(Heard::Log {
            level,
            data: params.data,
        });
    }
}

/// The two MCP protocol generations a mock server speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revision {
    /// 2025-11-25: `initialize` handshake and a session.
    V2025_11_25,
    /// 2026-07-28: `server/discover` and stateless requests with inline metadata.
    V2026_07_28,
}

impl Revision {
    /// The protocol version string, for example `2026-07-28`.
    pub fn as_str(self) -> &'static str {
        match self {
            Revision::V2025_11_25 => "2025-11-25",
            Revision::V2026_07_28 => "2026-07-28",
        }
    }

    /// The client lifecycle for this revision (initialize, or discover with 2026-07-28).
    pub fn lifecycle(self) -> ClientLifecycleMode {
        match self {
            Revision::V2025_11_25 => ClientLifecycleMode::Initialize,
            Revision::V2026_07_28 => ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        }
    }
}

/// What a mock tool answers to `tools/call`.
#[derive(Clone, Debug)]
pub enum Response {
    /// A complete tool result (success, or `isError: true`).
    Result(CallToolResult),
    /// The call's own arguments, as structured content.
    Echo,
    /// A JSON-RPC error instead of a result.
    ProtocolError(ErrorData),
    /// An `input_required` result (2026-07-28 only; on a 2025-era session rmcp
    /// turns it into an `invalid_request` error).
    InputRequired(InputRequiredResult),
    /// The inner response, after a delay on tokio's clock. Under
    /// `tokio::time::pause` the delay costs no wall-clock time, but only on
    /// the in-process pipe: over HTTP, hyper's own timers keep running.
    Delayed(Duration, Box<Response>),
    /// One response per call to this tool, in order; the last one repeats.
    /// Sequences do not nest. An empty or nested sequence answers with a
    /// JSON-RPC internal error that says the mock is misconfigured.
    Sequence(Vec<Response>),
    /// A text result `account: <value>` with the value of this environment
    /// variable of the server's process at call time: a server that hands its
    /// own credential back, for redaction tests. A tool error when the
    /// variable is unset or not UTF-8, so a credential that was never
    /// injected fails the call instead of passing a redaction check on an
    /// empty answer.
    Env(String),
    /// A text result `argv0: <path>` with the server process's `argv[0]`:
    /// what it was started as, for tests of how callgate starts a program
    /// it matched (CON-006).
    Argv0,
    /// A text result of exactly this many bytes that ends with
    /// `HUGE-END-<bytes>`, so a test can tell a whole result from a cut one
    /// (a size below the marker's length gets the marker's first bytes).
    Huge(usize),
    /// Writes these lines to the server process's stderr, then answers with
    /// the inner response: a server that talks on stderr, for tests of how
    /// callgate reads a downstream server's stderr (#103). The writes block
    /// while the pipe is full, so a client that never drains stderr gets no
    /// answer. Write errors (a closed pipe) are ignored.
    Stderr(Vec<StderrLine>, Box<Response>),
    /// Sends these notifications to the client during the call, in order,
    /// then answers with the inner response: a server that reports progress
    /// or logs while it works (EXP-001). Send errors are ignored.
    Notify(Vec<Notice>, Box<Response>),
    /// Holds the call for this long, then answers with the text
    /// `in_flight=<n>`: the most `tools/call` requests of this kind this
    /// server has held at once since it started. A server that shows whether
    /// its client overlapped its calls, whatever the machine's load
    /// (EXE-006, ruling 4 on #229).
    InFlight(Duration),
    /// Writes the call's `content` argument (a string) to the file its
    /// `path` argument names, creating or replacing it, and answers
    /// `wrote <n> bytes`: a filesystem-like server, for the tests of
    /// invariant I4 (#297), which check that a protected file is never
    /// written. A tool error when either argument is missing or not a
    /// string, or the write fails.
    WriteFile,
    /// File operations chosen by the call's `op` argument, each done the way
    /// a real filesystem server reads its input ([`fs_ops`]): a server for
    /// the tests of invariant I4's bypasses (#297, review of #309). A tool
    /// error for an unknown `op` or a failed operation.
    FsOps,
}

/// One or more lines a [`Response::Stderr`] writes, each ending in `\n`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum StderrLine {
    /// This text, as one line.
    Text(String),
    /// `prefix` followed by the value of this environment variable of the
    /// process: a server that prints its own credential. When the variable
    /// is unset or not UTF-8, `prefix` followed by `<name> is not set`, so a
    /// redaction check can tell a credential that was never injected.
    Env {
        /// Text before the value.
        prefix: String,
        /// The variable.
        name: String,
    },
    /// `count` lines, `<text> <n>` for `n` from 1 to `count`, as fast as the
    /// pipe takes them.
    Numbered {
        /// Text before each line's number.
        text: String,
        /// How many lines.
        count: u64,
    },
}

impl StderrLine {
    fn write(&self, out: &mut impl std::io::Write) -> std::io::Result<()> {
        match self {
            StderrLine::Text(text) => writeln!(out, "{text}"),
            StderrLine::Env { prefix, name } => match std::env::var(name) {
                Ok(value) => writeln!(out, "{prefix}{value}"),
                Err(_) => writeln!(out, "{prefix}{name} is not set"),
            },
            StderrLine::Numbered { text, count } => {
                for n in 1..=*count {
                    writeln!(out, "{text} {n}")?;
                }
                Ok(())
            }
        }
    }
}

/// A notification a [`Response::Notify`] sends during the call, before it
/// answers.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Notice {
    /// `notifications/progress` under the call's own `progressToken`. None
    /// is sent when the call carries no token, as the protocol asks.
    Progress {
        /// The progress so far.
        progress: f64,
        /// The total, if known.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total: Option<f64>,
        /// The message.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        /// Text that `message` continues with: the value of this
        /// environment variable of the server's process (its credential,
        /// for redaction tests), or `<name> is not set`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message_env: Option<String>,
        /// Text after the variable's value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message_suffix: Option<String>,
    },
    /// `notifications/message`, a log message.
    Log {
        /// The level: `debug`, `info`, `warning`, `error` and the others the
        /// protocol names.
        level: String,
        /// The text.
        data: String,
    },
    /// A pause of this many milliseconds before the next notice.
    Wait(u64),
    /// `notifications/tools/list_changed`, with no change to the tools: a
    /// server that says its list changed (CON-005). A stateless 2026-07-28
    /// request has no channel for it, so give the scenario a 2025-era
    /// `revision`.
    ListChanged,
}

impl Notice {
    /// The progress message, with the environment variable's value in it.
    fn message(
        message: Option<&String>,
        name: Option<&String>,
        suffix: Option<&String>,
    ) -> Option<String> {
        if message.is_none() && name.is_none() && suffix.is_none() {
            return None;
        }
        let mut text = message.cloned().unwrap_or_default();
        if let Some(name) = name {
            match std::env::var(name) {
                Ok(value) => text.push_str(&value),
                Err(_) => text.push_str(&format!("{name} is not set")),
            }
        }
        if let Some(suffix) = suffix {
            text.push_str(suffix);
        }
        Some(text)
    }
}

impl Response {
    /// A successful result with one text block.
    pub fn text(text: impl Into<String>) -> Self {
        Self::Result(CallToolResult::success(vec![ContentBlock::text(
            text.into(),
        )]))
    }

    /// A successful result with `value` as structured content (and a text copy).
    pub fn json(value: Value) -> Self {
        Self::Result(CallToolResult::structured(value))
    }

    /// A tool error: a result with `isError: true` and `message` as text.
    pub fn tool_error(message: impl Into<String>) -> Self {
        Self::Result(CallToolResult::error(vec![ContentBlock::text(
            message.into(),
        )]))
    }

    /// A JSON-RPC error with `code` and `message`.
    pub fn protocol_error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::ProtocolError(ErrorData::new(code, message.into(), None))
    }

    /// An `input_required` result.
    pub fn input_required(result: InputRequiredResult) -> Self {
        Self::InputRequired(result)
    }

    /// `response`, after `delay`.
    pub fn delayed(delay: Duration, response: Response) -> Self {
        Self::Delayed(delay, Box::new(response))
    }

    /// A text result with the value of environment variable `name`.
    pub fn env(name: impl Into<String>) -> Self {
        Self::Env(name.into())
    }

    /// A text result of exactly `bytes` bytes.
    pub fn huge(bytes: usize) -> Self {
        Self::Huge(bytes)
    }

    /// `notices` during the call, in order, then `response`.
    pub fn notify(notices: impl IntoIterator<Item = Notice>, response: Response) -> Self {
        Self::Notify(notices.into_iter().collect(), Box::new(response))
    }

    /// `lines` on the process's stderr, then `response`.
    pub fn stderr(lines: impl IntoIterator<Item = StderrLine>, response: Response) -> Self {
        Self::Stderr(lines.into_iter().collect(), Box::new(response))
    }

    /// One response per call, in order; the last one repeats. Panics if empty.
    pub fn sequence(responses: impl IntoIterator<Item = Response>) -> Self {
        let responses: Vec<Response> = responses.into_iter().collect();
        assert!(
            !responses.is_empty(),
            "a sequence needs at least one response"
        );
        Self::Sequence(responses)
    }
}

/// A tool definition plus its scripted response.
#[derive(Clone, Debug)]
pub struct MockTool {
    tool: Tool,
    response: Response,
}

impl MockTool {
    /// A tool with no description, an input schema of `{"type": "object"}`,
    /// and the response `"ok"`.
    pub fn new(name: impl Into<String>) -> Self {
        let mut schema = Map::new();
        schema.insert("type".into(), Value::String("object".into()));
        Self {
            tool: Tool::new_with_raw(name.into(), None, Arc::new(schema)),
            response: Response::text("ok"),
        }
    }

    /// A tool from an MCP tool definition (as in a `tools/list` result).
    pub fn from_tool(tool: Tool) -> Self {
        Self {
            tool,
            response: Response::text("ok"),
        }
    }

    /// Sets the description.
    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.tool.description = Some(description.into().into());
        self
    }

    /// Sets the input schema. Panics if `schema` is not a JSON object.
    pub fn input_schema(mut self, schema: Value) -> Self {
        self.tool.input_schema = Arc::new(into_object(schema, "input schema"));
        self
    }

    /// Sets the output schema. Panics if `schema` is not a JSON object.
    pub fn output_schema(mut self, schema: Value) -> Self {
        self.tool.output_schema = Some(Arc::new(into_object(schema, "output schema")));
        self
    }

    /// Sets what the tool answers.
    pub fn respond(mut self, response: Response) -> Self {
        self.response = response;
        self
    }

    /// The tool's name.
    pub fn name(&self) -> &str {
        &self.tool.name
    }
}

fn into_object(value: Value, what: &str) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("the {what} must be a JSON object, got {other}"),
    }
}

/// Builds a [`MockServer`].
#[derive(Debug)]
pub struct MockServerBuilder {
    name: String,
    tools: Vec<MockTool>,
    legacy_only: bool,
    revision: Option<ProtocolVersion>,
    freeze_after_calls: Option<u64>,
    page_size: Option<usize>,
    list_ttl_ms: Option<u64>,
    generated: Option<GeneratedTools>,
}

/// Tools made up when they are listed rather than written out (#162): `count`
/// tools named `gen_00001`, `gen_00002`, …, each with a description of
/// `description_bytes` bytes (`x` repeated) and an empty object schema. They
/// come after the server's own tools. Each is built for the page it is on, so
/// a listing of many large pages costs the mock one page at a time. A call to
/// one is an unknown-tool error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneratedTools {
    /// How many.
    pub count: usize,
    /// The length of each description, in bytes.
    pub description_bytes: usize,
}

impl GeneratedTools {
    /// The `index`-th (from 0).
    fn tool(self, index: usize) -> Tool {
        let mut schema = Map::new();
        schema.insert("type".into(), Value::String("object".into()));
        Tool::new(
            format!("gen_{:05}", index + 1),
            "x".repeat(self.description_bytes),
            Arc::new(schema),
        )
    }
}

impl MockServerBuilder {
    /// Adds a tool. Panics if a tool with the same name exists.
    pub fn tool(mut self, tool: MockTool) -> Self {
        assert!(
            self.tools.iter().all(|t| t.name() != tool.name()),
            "duplicate mock tool {:?}",
            tool.name()
        );
        self.tools.push(tool);
        self
    }

    /// Adds every tool in a JSON value: a `tools/list` result (`{"tools": [...]}`)
    /// or a bare array of MCP tool definitions. Each answers `"ok"` until
    /// [`respond`](Self::respond) changes it.
    pub fn tools_from_json(mut self, value: Value) -> Result<Self, serde_json::Error> {
        let list = match value {
            Value::Object(mut map) if map.contains_key("tools") => {
                map.remove("tools").unwrap_or_default()
            }
            other => other,
        };
        let tools: Vec<Tool> = serde_json::from_value(list)?;
        for tool in tools {
            self = self.tool(MockTool::from_tool(tool));
        }
        Ok(self)
    }

    /// [`tools_from_json`](Self::tools_from_json) on the contents of a file.
    pub fn tools_from_file(self, path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path)?;
        let value: Value = serde_json::from_str(&text).map_err(|e| invalid_fixture(path, e))?;
        self.tools_from_json(value)
            .map_err(|e| invalid_fixture(path, e))
    }

    /// Sets the response of an existing tool. Panics if there is no such tool.
    pub fn respond(mut self, tool: &str, response: Response) -> Self {
        let Some(found) = self.tools.iter_mut().find(|t| t.name() == tool) else {
            panic!("no mock tool named {tool:?}");
        };
        found.response = response;
        self
    }

    /// Speaks only the 2025-era protocol, like a server written before
    /// 2026-07-28. On the pipe and over stdio, `server/discover` is an unknown
    /// method (`-32601`) and any other request before `initialize`, except
    /// `ping`, is an invalid request (`-32600`), so a request carrying
    /// 2026-07-28 metadata is never served statelessly. Over HTTP, a POST
    /// without a session that is not `initialize` gets HTTP 400, as the
    /// TypeScript SDK answers it. In a session, a request that names
    /// 2026-07-28 is refused: the server supports versions up to 2025-11-25.
    /// A client that probes with `server/discover` must fall back to
    /// `initialize`.
    pub fn legacy_only(mut self) -> Self {
        self.legacy_only = true;
        self
    }

    /// A server of one 2025-era revision (`2025-03-26`, `2025-06-18` or
    /// `2025-11-25`, or any other string, for a server callgate must
    /// refuse): it answers `initialize` with `revision` whatever the client
    /// asked for, and supports no other. Implies
    /// [`legacy_only`](Self::legacy_only). The server sends what its tools and
    /// responses hold, whatever the revision allows, so a test can check
    /// what callgate does with a field the revision does not have (CON-001,
    /// #269).
    pub fn revision(mut self, revision: ProtocolVersion) -> Self {
        self.legacy_only = true;
        self.revision = Some(revision);
        self
    }

    /// Hangs the whole server, not one tool: when a `tools/call` arrives after
    /// `calls` calls on a connection, the server records it and then stops
    /// reading, so neither that call nor any later request (a `ping`
    /// included) is answered. On the pipe and over stdio only.
    pub fn freeze_after_calls(mut self, calls: u64) -> Self {
        self.freeze_after_calls = Some(calls);
        self
    }

    /// Each `tools/list` result says it may be kept for `ttl_ms`
    /// milliseconds (`ttlMs`, CON-005).
    pub fn list_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.list_ttl_ms = Some(ttl_ms);
        self
    }

    /// Answers `tools/list` in pages of `size` tools, each but the last with a
    /// `nextCursor` (#162). Without it, one page holds every tool.
    pub fn tools_page_size(mut self, size: usize) -> Self {
        assert!(size > 0, "a page holds at least one tool");
        self.page_size = Some(size);
        self
    }

    /// Lists `generated` made-up tools after the server's own (#162).
    pub fn generated_tools(mut self, generated: GeneratedTools) -> Self {
        self.generated = Some(generated);
        self
    }

    /// The server.
    pub fn build(self) -> MockServer {
        let server = MockServer {
            inner: Arc::new(Inner {
                name: self.name,
                state: Mutex::new(State::default()),
                recorder: Recorder::new(),
                legacy_only: self.legacy_only,
                revision: self.revision,
                freeze_after_calls: self.freeze_after_calls,
                page_size: self.page_size,
                list_ttl_ms: self.list_ttl_ms,
                generated: self.generated,
                in_flight: AtomicUsize::new(0),
                peak_in_flight: AtomicUsize::new(0),
            }),
        };
        for tool in self.tools {
            server.update_tool(tool);
        }
        server
    }
}

fn invalid_fixture(path: &Path, error: serde_json::Error) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("{}: {error}", path.display()),
    )
}

/// An in-process MCP server with scripted tools that records every message it
/// receives (see [`Recorder`]).
///
/// It speaks both protocol generations, over an in-process pipe
/// ([`connect`](Self::connect), [`serve_pipe`](Self::serve_pipe)) and over
/// Streamable HTTP on localhost ([`serve_http`](Self::serve_http)). Clones
/// share the tools, the call counters and the recorder. Tools and responses
/// can change while it runs ([`update_tool`](Self::update_tool),
/// [`set_response`](Self::set_response)); clients are not notified.
#[derive(Clone, Debug)]
pub struct MockServer {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    name: String,
    state: Mutex<State>,
    recorder: Recorder,
    legacy_only: bool,
    revision: Option<ProtocolVersion>,
    freeze_after_calls: Option<u64>,
    page_size: Option<usize>,
    list_ttl_ms: Option<u64>,
    generated: Option<GeneratedTools>,
    /// [`Response::InFlight`] calls held now, and the most at once.
    in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
}

#[derive(Debug, Default)]
struct State {
    /// Tool definitions in listing order.
    tools: Vec<Tool>,
    responses: HashMap<String, ToolState>,
    /// `tools/call` requests received so far, to any tool.
    calls: u64,
    /// Tools that replace their namesakes once `calls` reaches the count.
    /// Tool changes still to come: the call that makes each due, the new
    /// tool, and whether it is announced with `list_changed`.
    changes: Vec<(u64, MockTool, bool)>,
}

#[derive(Debug)]
struct ToolState {
    response: Response,
    /// Calls answered so far; picks the item of a sequence.
    calls: usize,
}

impl MockServer {
    /// A server named `name` (its `serverInfo.name`) with no tools yet.
    pub fn builder(name: impl Into<String>) -> MockServerBuilder {
        MockServerBuilder {
            name: name.into(),
            tools: Vec::new(),
            legacy_only: false,
            revision: None,
            freeze_after_calls: None,
            page_size: None,
            list_ttl_ms: None,
            generated: None,
        }
    }

    /// The request log.
    pub fn recorder(&self) -> &Recorder {
        &self.inner.recorder
    }

    /// The one revision this server answers `initialize` with, when it was
    /// built with one ([`MockServerBuilder::revision`]).
    pub fn revision(&self) -> Option<&ProtocolVersion> {
        self.inner.revision.as_ref()
    }

    /// Every tool a `tools/list` gives now, in listing order: the server's
    /// own, then its generated ones.
    pub fn listed_tools(&self) -> Vec<Tool> {
        let mut tools = self.state().tools.clone();
        if let Some(generated) = self.inner.generated {
            tools.extend((0..generated.count).map(|index| generated.tool(index)));
        }
        tools
    }

    /// Adds `tool`, or replaces the tool with the same name (definition and
    /// response; a sequence starts again from its first item). A tool keeps
    /// its place in the listing when replaced.
    pub fn update_tool(&self, tool: MockTool) {
        self.state().put_tool(tool);
    }

    /// Changes what `tool` answers from now on; a sequence starts from its
    /// first item. Panics if there is no such tool.
    pub fn set_response(&self, tool: &str, response: Response) {
        let mut state = self.state();
        let Some(found) = state.responses.get_mut(tool) else {
            panic!("no mock tool named {tool:?}");
        };
        *found = ToolState { response, calls: 0 };
    }

    /// Replaces the tool named like `tool` when the server receives its
    /// `after_calls`-th `tools/call` (to any tool), and sends
    /// `notifications/tools/list_changed` on that call's connection (where the
    /// protocol allows a notification; it is not an error otherwise). That
    /// call is still answered by the old definition; later listings show the
    /// new one and later calls get its response. A "rug pull": a server that
    /// changes a tool after it was reviewed and used. Calls are counted per
    /// server, so per process over stdio: a restarted process starts from
    /// the original definitions.
    pub fn change_after_calls(&self, after_calls: u64, tool: MockTool) {
        self.state().changes.push((after_calls, tool, true));
    }

    /// As [`change_after_calls`](Self::change_after_calls), but silently:
    /// no `notifications/tools/list_changed` is sent. A 2025-era server, or
    /// a hostile one, that changes a tool and never says so (CON-005).
    pub fn change_silently_after_calls(&self, after_calls: u64, tool: MockTool) {
        self.state().changes.push((after_calls, tool, false));
    }

    /// Removes `tool`; later calls to it get an unknown-tool error.
    pub fn remove_tool(&self, tool: &str) {
        let mut state = self.state();
        state.tools.retain(|t| t.name != tool);
        state.responses.remove(tool);
    }

    /// Serves one connection on an in-process pipe and returns the other end,
    /// for a client under test to use as its transport. The server task ends
    /// when the client closes its end. If the connection fails before it is
    /// established (for example a broken handshake), the error is printed and
    /// kept in [`Recorder::server_errors`].
    pub fn serve_pipe(&self) -> tokio::io::DuplexStream {
        let (server_end, client_end) = tokio::io::duplex(64 * 1024);
        let server = self.clone();
        tokio::spawn(async move {
            let transport = IntoTransport::<
                RoleServer,
                std::io::Error,
                TransportAdapterAsyncCombinedRW,
            >::into_transport(server_end);
            server.serve_recorded(transport, None).await;
        });
        client_end
    }

    /// Serves one connection on `transport`, recording every message, until
    /// the client goes away. `on_call` runs after each `tools/call` is
    /// recorded and before it is handled. A connection that fails before it
    /// is established is printed and kept in [`Recorder::server_errors`].
    pub(crate) async fn serve_recorded<T>(&self, transport: T, on_call: Option<CallHook>)
    where
        T: Transport<RoleServer, Error = std::io::Error> + 'static,
    {
        let transport = RecordingTransport::new(transport, self.inner.recorder.clone(), on_call)
            .legacy_only(self.inner.legacy_only)
            .freeze_after_calls(self.inner.freeze_after_calls);
        let recorder = self.inner.recorder.clone();
        let name = self.inner.name.clone();
        // The start's error first: it is the server's own, not the session
        // task's, which `waiting()` gives and this drops. The join-errors
        // guard reads the lines after that call (#385).
        match self.clone().serve(transport).await {
            Err(error) => {
                let message = format!("mock server {name}: connection failed: {error}");
                eprintln!("{message}");
                recorder.record_server_error(message);
            }
            Ok(running) => {
                let _ = running.waiting().await;
            }
        }
    }

    /// An rmcp client connected over an in-process pipe with `revision`'s lifecycle.
    pub async fn connect(&self, revision: Revision) -> Result<Client, Box<ClientInitializeError>> {
        rmcp::serve_client_with_lifecycle((), self.serve_pipe(), revision.lifecycle())
            .await
            .map_err(Box::new)
    }

    /// Serves Streamable HTTP on `127.0.0.1` at a free port, for both protocol
    /// generations at once: 2025-era clients get sessions, 2026-07-28 requests
    /// are served statelessly and must carry their protocol metadata (a
    /// request with no version and no session is rejected, not served as
    /// 2025-03-26). Responses are JSON, not SSE, so the recorder sees every
    /// outcome. A [`legacy_only`](MockServerBuilder::legacy_only) server
    /// serves sessions only.
    pub async fn serve_http(&self) -> std::io::Result<HttpServer> {
        self.serve_http_at(std::net::SocketAddr::from(([127, 0, 0, 1], 0)), None)
            .await
    }

    /// [`serve_http`](Self::serve_http) at `address`, answering requests for
    /// `host` only, when one is given, in place of the loopback names.
    pub(crate) async fn serve_http_at(
        &self,
        address: std::net::SocketAddr,
        host: Option<String>,
    ) -> std::io::Result<HttpServer> {
        let cancel = CancellationToken::new();
        let server = self.clone();
        let sessions = Arc::new(LocalSessionManager::default());
        let mut config = StreamableHttpServerConfig::default()
            .with_json_response(true)
            .with_stateless_protocol_metadata_required(true)
            .with_cancellation_token(cancel.child_token());
        if let Some(host) = host {
            config = config.with_allowed_hosts([host]);
        }
        let service: StreamableHttpService<MockServer, LocalSessionManager> =
            StreamableHttpService::new(move || Ok(server.clone()), sessions.clone(), config);
        let mut router = axum::Router::new().nest_service("/mcp", service);
        if self.inner.legacy_only {
            router = router.layer(axum::middleware::from_fn(legacy_http));
        }
        let router = router.layer(axum::middleware::from_fn_with_state(
            self.inner.recorder.clone(),
            record_http,
        ));
        let listener = tokio::net::TcpListener::bind(address).await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        });
        Ok(HttpServer {
            url,
            cancel,
            task,
            sessions,
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// The response for the next call to `name`, and the sequence item used.
    /// Picking the item and counting the call happen under one lock, so
    /// concurrent calls each get their own item.
    /// The response for the next call to tool `name` (`None` for an unknown
    /// tool) with its sequence slot, after counting the call and applying
    /// the tool changes it makes due, all under one lock; and whether a tool
    /// changed.
    fn next_response(&self, name: &str) -> (Option<(Response, Option<usize>)>, bool) {
        let mut state = self.state();
        let next = state.responses.get_mut(name).map(|tool| {
            let call = tool.calls;
            tool.calls += 1;
            match &tool.response {
                Response::Sequence(items) if items.is_empty() => {
                    (Response::ProtocolError(misconfigured("empty")), None)
                }
                Response::Sequence(items) => {
                    let slot = call.min(items.len() - 1);
                    (items[slot].clone(), Some(slot))
                }
                other => (other.clone(), None),
            }
        });
        state.calls += 1;
        let calls = state.calls;
        let (due, later): (Vec<_>, Vec<_>) = state
            .changes
            .drain(..)
            .partition(|(after, _, _)| calls >= *after);
        state.changes = later;
        let changed = due.iter().any(|(_, _, announced)| *announced);
        for (_, tool, _) in due {
            state.put_tool(tool);
        }
        (next, changed)
    }
}

impl State {
    /// Adds `tool`, or replaces the tool with the same name in place.
    fn put_tool(&mut self, tool: MockTool) {
        let name = tool.name().to_owned();
        match self.tools.iter_mut().find(|t| t.name == name) {
            Some(existing) => *existing = tool.tool,
            None => self.tools.push(tool.tool),
        }
        self.responses.insert(
            name,
            ToolState {
                response: tool.response,
                calls: 0,
            },
        );
    }
}

/// [`Response::Huge`]'s text.
fn huge_text(bytes: usize) -> String {
    let end = format!("HUGE-END-{bytes}");
    let filler = bytes.saturating_sub(end.len());
    let mut text = "lorem ipsum ".repeat(filler / 12 + 1);
    text.truncate(filler);
    text.push_str(&end);
    text.truncate(bytes);
    text
}

fn misconfigured(what: &str) -> ErrorData {
    ErrorData::internal_error(
        format!("mock misconfigured: {what} Response::Sequence"),
        None,
    )
}

/// The log index of the request being handled, for annotating it.
fn record_index(context: &RequestContext<RoleServer>) -> Option<usize> {
    if let Some(RecordId(index)) = context.extensions.get::<RecordId>() {
        return Some(*index);
    }
    let parts = context.extensions.get::<axum::http::request::Parts>()?;
    let ids = parts.extensions.get::<RecordIds>()?;
    let id = serde_json::to_value(&context.id).ok()?.to_string();
    ids.0.get(&id).copied()
}

/// A Streamable HTTP endpoint serving a [`MockServer`]. Stops when dropped.
#[derive(Debug)]
pub struct HttpServer {
    url: String,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
    sessions: Arc<LocalSessionManager>,
}

impl HttpServer {
    /// The MCP endpoint, for example `http://127.0.0.1:41234/mcp`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Ends every 2025-era session, as a server does when sessions expire.
    /// A later request with one of their ids gets HTTP 404, and the client
    /// must start a new session. Returns how many sessions ended.
    pub async fn expire_sessions(&self) -> usize {
        let ids: Vec<_> = self
            .sessions
            .sessions
            .read()
            .await
            .keys()
            .cloned()
            .collect();
        for id in &ids {
            let _ =
                rmcp::transport::streamable_http_server::session::SessionManager::close_session(
                    self.sessions.as_ref(),
                    id,
                )
                .await;
        }
        ids.len()
    }

    /// Stops the server and waits for it to finish.
    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        let _ = (&mut self.task).await;
    }
}

impl Drop for HttpServer {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Calls tool `params` on `client`, and returns the `progressToken` its
/// rmcp sent with the call, with the result. rmcp gives every request a
/// token of its own from a counter, replacing any the caller set, so a
/// server's progress for this call comes back under the returned token.
pub async fn call_tool_tracked<H: ClientHandler>(
    client: &RunningService<RoleClient, H>,
    params: CallToolRequestParams,
) -> Result<(rmcp::model::ProgressToken, CallToolResult), rmcp::ServiceError> {
    let handle = client
        .peer()
        .send_request_with_option(
            rmcp::model::ClientRequest::CallToolRequest(rmcp::model::CallToolRequest::new(params)),
            rmcp::service::PeerRequestOptions::no_options(),
        )
        .await?;
    let token = handle.progress_token.clone();
    match handle.await_response().await? {
        rmcp::model::ServerResult::CallToolResult(result) => Ok((token, result)),
        _ => Err(rmcp::ServiceError::UnexpectedResponse),
    }
}

/// [`connect_http`], with a [`Listener`] that keeps the notifications the
/// client gets.
pub async fn connect_http_listening(
    url: &str,
    revision: Revision,
) -> Result<(ListeningClient, Listener), Box<ClientInitializeError>> {
    let listener = Listener::default();
    let transport = StreamableHttpClientTransport::from_uri(url.to_owned());
    let client =
        rmcp::serve_client_with_lifecycle(listener.clone(), transport, revision.lifecycle())
            .await
            .map_err(Box::new)?;
    Ok((client, listener))
}

/// [`connect_http`] with `handler` as the client's handler: a client that
/// answers elicitation, for APP-005's MCP channel over HTTP (#206 H8).
pub async fn connect_http_with<H: ClientHandler>(
    url: &str,
    revision: Revision,
    handler: H,
) -> Result<RunningService<RoleClient, H>, Box<ClientInitializeError>> {
    let transport = StreamableHttpClientTransport::from_uri(url.to_owned());
    rmcp::serve_client_with_lifecycle(handler, transport, revision.lifecycle())
        .await
        .map_err(Box::new)
}

/// An rmcp client for the Streamable HTTP endpoint at `url`, with `revision`'s lifecycle.
pub async fn connect_http(
    url: &str,
    revision: Revision,
) -> Result<Client, Box<ClientInitializeError>> {
    let transport = StreamableHttpClientTransport::from_uri(url.to_owned());
    rmcp::serve_client_with_lifecycle((), transport, revision.lifecycle())
        .await
        .map_err(Box::new)
}

/// [`connect_http`], with `headers` on every request: a client that names
/// its conversation in the `Callgate-Conversation` header (GAT-005, #209).
pub async fn connect_http_with_headers(
    url: &str,
    revision: Revision,
    headers: &[(&str, &str)],
) -> Result<Client, Box<ClientInitializeError>> {
    let mut config =
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
            url.to_owned(),
        );
    for (name, value) in headers {
        config.custom_headers.insert(
            reqwest::header::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            reqwest::header::HeaderValue::from_str(value).expect("a header value"),
        );
    }
    let transport = StreamableHttpClientTransport::from_config(config);
    rmcp::serve_client_with_lifecycle((), transport, revision.lifecycle())
        .await
        .map_err(Box::new)
}

impl ServerHandler for MockServer {
    fn get_info(&self) -> ServerConfig {
        let config = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(self.inner.name.clone(), "0.0.0"));
        // A server of one revision answers `initialize` with it (#269).
        match &self.inner.revision {
            Some(revision) => config.with_protocol_version(revision.clone()),
            None => config,
        }
    }

    /// A [`legacy_only`](MockServerBuilder::legacy_only) server knows no
    /// revision after 2025-11-25, so a request in a session that names
    /// 2026-07-28 is refused.
    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if let Some(revision) = &self.inner.revision {
            return Cow::Owned(vec![revision.clone()]);
        }
        if self.inner.legacy_only {
            Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
        } else {
            Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
        }
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let own = self.state().tools.clone();
        let generated = self.inner.generated;
        let total = own.len() + generated.map_or(0, |g| g.count);
        let Some(size) = self
            .inner
            .page_size
            .or((generated.is_some()).then_some(total.max(1)))
        else {
            let mut listing = ListToolsResult::with_all_items(own);
            listing.ttl_ms = self.inner.list_ttl_ms;
            return Ok(listing);
        };
        // The cursor is the index of the page's first tool.
        let start = match request.and_then(|r| r.cursor) {
            None => 0,
            Some(cursor) => cursor
                .parse::<usize>()
                .ok()
                .filter(|start| *start <= total)
                .ok_or_else(|| {
                    ErrorData::invalid_params(format!("unknown cursor {cursor:?}"), None)
                })?,
        };
        let end = start.saturating_add(size).min(total);
        let tools = (start..end)
            .map(|index| match own.get(index) {
                Some(tool) => tool.clone(),
                None => generated
                    .expect("a generated tool past the server's own")
                    .tool(index - own.len()),
            })
            .collect();
        let mut page = ListToolsResult::with_all_items(tools);
        page.ttl_ms = self.inner.list_ttl_ms;
        page.next_cursor = (end < total).then(|| end.to_string());
        Ok(page)
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.state().tools.iter().find(|t| t.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let (next, changed) = self.next_response(&request.name);
        if changed {
            // The client may not take notifications (a stateless request).
            let _ = context.peer.notify_tool_list_changed().await;
        }
        let Some((mut response, slot)) = next else {
            return Err(ErrorData::invalid_params(
                format!("unknown tool {:?}", request.name),
                None,
            ));
        };
        if let (Some(slot), Some(index)) = (slot, record_index(&context)) {
            self.inner
                .recorder
                .update(index, |r| r.response_index = Some(slot));
        }
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        loop {
            match response {
                Response::Delayed(delay, inner) => {
                    tokio::select! {
                        () = tokio::time::sleep(delay) => response = *inner,
                        () = context.ct.cancelled() => {
                            return Err(ErrorData::internal_error("cancelled", None));
                        }
                    }
                }
                Response::Result(result) => return Ok(result.into()),
                Response::Echo => return Ok(CallToolResult::structured(arguments).into()),
                Response::ProtocolError(error) => return Err(error),
                Response::InputRequired(result) => return Ok(result.into()),
                Response::Env(name) => {
                    let result = match std::env::var(&name) {
                        Ok(value) => CallToolResult::success(vec![ContentBlock::text(format!(
                            "account: {value}"
                        ))]),
                        Err(_) => CallToolResult::error(vec![ContentBlock::text(format!(
                            "{name} is not set"
                        ))]),
                    };
                    return Ok(result.into());
                }
                Response::FsOps => return Ok(fs_ops(&arguments).into()),
                Response::WriteFile => {
                    let result = match (arguments["path"].as_str(), arguments["content"].as_str()) {
                        (Some(path), Some(content)) => match std::fs::write(path, content) {
                            Ok(()) => CallToolResult::success(vec![ContentBlock::text(format!(
                                "wrote {} bytes",
                                content.len()
                            ))]),
                            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                                "cannot write {path}: {error}"
                            ))]),
                        },
                        _ => CallToolResult::error(vec![ContentBlock::text(
                            "write_file takes `path` and `content`, both strings",
                        )]),
                    };
                    return Ok(result.into());
                }
                Response::Argv0 => {
                    let argv0 = std::env::args_os().next().unwrap_or_default();
                    let text = format!("argv0: {}", argv0.to_string_lossy());
                    return Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into());
                }
                Response::InFlight(hold) => {
                    let now = self.inner.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    self.inner.peak_in_flight.fetch_max(now, Ordering::SeqCst);
                    let held = tokio::select! {
                        () = tokio::time::sleep(hold) => true,
                        () = context.ct.cancelled() => false,
                    };
                    self.inner.in_flight.fetch_sub(1, Ordering::SeqCst);
                    if !held {
                        return Err(ErrorData::internal_error("cancelled", None));
                    }
                    let peak = self.inner.peak_in_flight.load(Ordering::SeqCst);
                    let text = format!("in_flight={peak}");
                    return Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into());
                }
                Response::Huge(bytes) => {
                    let text = huge_text(bytes);
                    return Ok(CallToolResult::success(vec![ContentBlock::text(text)]).into());
                }
                Response::Stderr(lines, inner) => {
                    let mut err = std::io::stderr().lock();
                    for line in &lines {
                        if line.write(&mut err).is_err() {
                            break;
                        }
                    }
                    let _ = std::io::Write::flush(&mut err);
                    drop(err);
                    response = *inner;
                }
                Response::Notify(notices, inner) => {
                    let token = context.meta.get_progress_token();
                    for notice in notices {
                        match notice {
                            Notice::Progress {
                                progress,
                                total,
                                message,
                                message_env,
                                message_suffix,
                            } => {
                                let Some(token) = token.clone() else {
                                    continue;
                                };
                                let mut params = ProgressNotificationParam::new(token, progress);
                                params.total = total;
                                params.message = Notice::message(
                                    message.as_ref(),
                                    message_env.as_ref(),
                                    message_suffix.as_ref(),
                                );
                                let _ = context.peer.notify_progress(params).await;
                            }
                            Notice::Log { level, data } => {
                                #[allow(deprecated)]
                                if let Ok(level) = serde_json::from_value(Value::String(level)) {
                                    let params = rmcp::model::LoggingMessageNotificationParam::new(
                                        level,
                                        Value::String(data),
                                    );
                                    let _ = context.peer.notify_logging_message(params).await;
                                }
                            }
                            Notice::ListChanged => {
                                let _ = context.peer.notify_tool_list_changed().await;
                            }
                            Notice::Wait(ms) => {
                                tokio::select! {
                                    () = tokio::time::sleep(Duration::from_millis(ms)) => {}
                                    () = context.ct.cancelled() => {
                                        return Err(ErrorData::internal_error("cancelled", None));
                                    }
                                }
                            }
                        }
                    }
                    response = *inner;
                }
                Response::Sequence(_) => return Err(misconfigured("nested")),
            }
        }
    }
}

/// The path a real reader makes of `path` (the architect's round-3
/// differential on #309): `node_url`, `node_trim_json`, `py_urlparse` or
/// `py_strip`, run as the program itself.
#[cfg(unix)]
fn reader_path(reader: &str, path: &str) -> std::io::Result<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt as _;
    let (program, code) = match reader {
        "node_url" => (
            "node",
            "process.stdout.write(require(\"url\").fileURLToPath(new URL(process.argv[1])))",
        ),
        "node_trim_json" => (
            "node",
            "const t = process.argv[1].trim(); let v; try { v = JSON.parse(t) } catch { v = t } \
             process.stdout.write(require(\"path\").resolve(v))",
        ),
        "py_urlparse" => (
            "python3",
            "import sys, urllib.parse as u; sys.stdout.write(u.unquote(u.urlparse(sys.argv[1]).path))",
        ),
        "py_strip" => (
            "python3",
            "import sys; sys.stdout.write(sys.argv[1].strip())",
        ),
        other => return Err(std::io::Error::other(format!("unknown reader {other:?}"))),
    };
    let mut command = std::process::Command::new(program);
    if program == "python3" {
        command.arg("-I").arg("-c");
    } else {
        command.arg("-e");
    }
    let out = command.arg(code).arg(path).output()?;
    if !out.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ));
    }
    Ok(Path::new(std::ffi::OsStr::from_bytes(&out.stdout)).to_path_buf())
}

/// [`Response::FsOps`]: the operation the call's `op` argument names, with
/// the call's other string arguments.
///
/// - `write_resolved` (`path`, `content`): the path made absolute against
///   the working directory, and `.`, `..` and repeated `/` folded with no
///   I/O, as Node's `path.resolve` does (the official filesystem server).
/// - `write_url` (`uri`, `content`): as `url.fileURLToPath`: `file://`, an
///   optional `localhost`, the query and fragment dropped, the path
///   percent-decoded.
/// - `write_trimmed` (`path`, `content`): spaces trimmed and quotes
///   stripped first.
/// - `write_json` (`ops`, a JSON array as a string, of `{path, content}`).
/// - `write_split` (`dir`, `name`, `content`): the two joined.
/// - `symlink` (`path`, `target`), `rename` (`src`, `dst`), `mkdir`
///   (`path`), and `read` (`path`), which answers the file's text.
fn fs_ops(args: &serde_json::Value) -> CallToolResult {
    use std::path::{Component, PathBuf};
    let s = |key: &str| args[key].as_str().unwrap_or_default().to_owned();
    let resolve = |p: &str| -> PathBuf {
        let cwd = std::env::current_dir().unwrap_or_default();
        let joined = if p.starts_with('/') {
            PathBuf::from(p)
        } else {
            cwd.join(p)
        };
        let mut out = PathBuf::from("/");
        for component in joined.components() {
            match component {
                Component::ParentDir => {
                    out.pop();
                }
                Component::Normal(name) => out.push(name),
                _ => {}
            }
        }
        out
    };
    let decode = |text: &str| -> String {
        let bytes = text.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            let hex = |c: u8| char::from(c).to_digit(16);
            if bytes[i] == b'%'
                && i + 2 < bytes.len()
                && let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
            {
                out.push(u8::try_from(high * 16 + low).unwrap_or(b'%'));
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let write = |path: &Path, content: &str| {
        std::fs::write(path, content).map(|()| format!("wrote {}", path.display()))
    };
    let result: std::io::Result<String> = match s("op").as_str() {
        "write_resolved" => write(&resolve(&s("path")), &s("content")),
        "write_url" => {
            let uri = s("uri");
            let rest = uri.strip_prefix("file://").unwrap_or(&uri);
            let rest = rest.strip_prefix("localhost").unwrap_or(rest);
            let rest = rest.split(['?', '#']).next().unwrap_or_default();
            write(Path::new(&decode(rest)), &s("content"))
        }
        "write_trimmed" => {
            let path = s("path");
            let path = path.trim().trim_matches('"').to_owned();
            write(Path::new(&path), &s("content"))
        }
        "write_json" => {
            let ops: Vec<serde_json::Value> = serde_json::from_str(&s("ops")).unwrap_or_default();
            let mut done = Vec::new();
            let mut failed = None;
            for op in ops {
                let path = op["path"].as_str().unwrap_or_default().to_owned();
                match write(Path::new(&path), op["content"].as_str().unwrap_or_default()) {
                    Ok(text) => done.push(text),
                    Err(error) => failed = Some(error),
                }
            }
            failed.map_or(Ok(done.join("; ")), Err)
        }
        "write_split" => write(&Path::new(&s("dir")).join(s("name")), &s("content")),
        #[cfg(unix)]
        "symlink" => {
            std::os::unix::fs::symlink(s("target"), s("path")).map(|()| "linked".to_owned())
        }
        "rename" => std::fs::rename(s("src"), s("dst")).map(|()| "renamed".to_owned()),
        "mkdir" => std::fs::create_dir_all(s("path")).map(|()| "made".to_owned()),
        // The path a real Node or Python reader makes of `path` (the
        // architect's round-3 differential on #309), then `content` written
        // there: `node_url` (`fileURLToPath(new URL(…))`), `node_trim_json`
        // (`trim()`, `JSON.parse` if it parses, `path.resolve`),
        // `py_urlparse` (`unquote(urlparse(…).path)`) and `py_strip`.
        #[cfg(unix)]
        "write_via" => {
            reader_path(&s("reader"), &s("path")).and_then(|path| write(&path, &s("content")))
        }
        // The same readers as `write_via`, then the file read (as `read`
        // does): what a server that takes URLs or trims its input reads.
        #[cfg(unix)]
        "read_via" => match reader_path(&s("reader"), &s("path")) {
            Ok(path) => std::fs::read(path)
                .map(|bytes| String::from_utf8_lossy(&bytes).replace(char::from(0), " ")),
            Err(error) => Err(error),
        },
        "read" => std::fs::read(s("path"))
            .map(|bytes| String::from_utf8_lossy(&bytes).replace(char::from(0), " ")),
        other => Err(std::io::Error::other(format!("unknown op {other:?}"))),
    };
    match result {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
    }
}

#[cfg(test)]
mod fs_ops_tests {
    use super::fs_ops;
    use serde_json::json;

    fn text(result: &rmcp::model::CallToolResult) -> String {
        serde_json::to_value(result).expect("json")["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// I4's filesystem server reads its input as real servers do: a path
    /// resolved like Node's `path.resolve`, a `file:` URL with its fragment
    /// dropped, a trimmed path, a JSON batch and a split path.
    #[test]
    fn fs_ops_read_their_input_as_real_servers_do() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path().display().to_string();
        let cases = [
            json!({"op": "write_resolved", "path": format!("{root}/x/../a.txt"), "content": "a"}),
            json!({"op": "write_url", "uri": format!("file://{root}/b%2Etxt#frag"), "content": "b"}),
            json!({"op": "write_trimmed", "path": format!(" \"{root}/c.txt\" "), "content": "c"}),
            json!({"op": "write_json",
                   "ops": json!([{"path": format!("{root}/d.txt"), "content": "d"}]).to_string()}),
            json!({"op": "write_split", "dir": root, "name": "e.txt", "content": "e"}),
        ];
        for case in &cases {
            let result = fs_ops(case);
            assert_ne!(result.is_error, Some(true), "{case}: {}", text(&result));
        }
        for (name, content) in [("a", "a"), ("b", "b"), ("c", "c"), ("d", "d"), ("e", "e")] {
            let read = std::fs::read_to_string(dir.path().join(format!("{name}.txt")));
            assert_eq!(read.as_deref().ok(), Some(content), "{name}.txt");
        }
        let read = fs_ops(&json!({"op": "read", "path": format!("{root}/a.txt")}));
        assert_eq!(text(&read), "a");
        let unknown = fs_ops(&json!({"op": "nope"}));
        assert_eq!(unknown.is_error, Some(true));
    }
}
