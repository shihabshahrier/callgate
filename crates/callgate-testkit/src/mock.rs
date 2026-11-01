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

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, DiscoverResult,
    ErrorCode, Implementation, InitializeRequestParams, InitializeResult, InputRequiredResult,
    ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, ServerConfig,
    Tool,
};
use rmcp::service::{ClientInitializeError, ClientLifecycleMode, RequestContext, RunningService};
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleClient, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;

use crate::recorder::{Recorder, Request};

/// A client connected to a mock server (or to anything else), as returned by
/// [`MockServer::connect`] and [`connect_http`].
pub type Client = RunningService<RoleClient, ()>;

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

    fn lifecycle(self) -> ClientLifecycleMode {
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
    /// The inner response, after a delay. Under `tokio::time::pause` the delay
    /// costs no wall-clock time.
    Delayed(Duration, Box<Response>),
    /// One response per call to this tool, in order; the last one repeats.
    /// Sequences do not nest.
    Sequence(Vec<Response>),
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

    /// One response per call, in order; the last one repeats.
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

    pub fn description(mut self, description: impl Into<String>) -> Self {
        self.tool.description = Some(description.into().into());
        self
    }

    /// Panics if `schema` is not a JSON object.
    pub fn input_schema(mut self, schema: Value) -> Self {
        self.tool.input_schema = Arc::new(into_object(schema, "input schema"));
        self
    }

    /// Panics if `schema` is not a JSON object.
    pub fn output_schema(mut self, schema: Value) -> Self {
        self.tool.output_schema = Some(Arc::new(into_object(schema, "output schema")));
        self
    }

    pub fn respond(mut self, response: Response) -> Self {
        self.response = response;
        self
    }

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

    pub fn build(self) -> MockServer {
        let responses = self
            .tools
            .iter()
            .map(|t| {
                let state = ToolState {
                    response: t.response.clone(),
                    calls: AtomicUsize::new(0),
                };
                (t.name().to_owned(), state)
            })
            .collect();
        MockServer {
            inner: Arc::new(Inner {
                name: self.name,
                tools: self.tools.into_iter().map(|t| t.tool).collect(),
                responses,
                recorder: Recorder::new(),
            }),
        }
    }
}

fn invalid_fixture(path: &Path, error: serde_json::Error) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("{}: {error}", path.display()),
    )
}

/// An in-process MCP server with scripted tools that records every request it
/// serves (`initialize`, `server/discover`, `ping`, `tools/list`, `tools/call`).
///
/// It speaks both protocol generations, over an in-process pipe
/// ([`connect`](Self::connect), [`serve_pipe`](Self::serve_pipe)) and over
/// Streamable HTTP on localhost ([`serve_http`](Self::serve_http)). Clones
/// share the tools, the call counters and the [`Recorder`].
#[derive(Clone, Debug)]
pub struct MockServer {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    name: String,
    tools: Vec<Tool>,
    responses: HashMap<String, ToolState>,
    recorder: Recorder,
}

#[derive(Debug)]
struct ToolState {
    response: Response,
    calls: AtomicUsize,
}

impl MockServer {
    /// A server named `name` (its `serverInfo.name`) with no tools yet.
    pub fn builder(name: impl Into<String>) -> MockServerBuilder {
        MockServerBuilder {
            name: name.into(),
            tools: Vec::new(),
        }
    }

    /// The request log.
    pub fn recorder(&self) -> &Recorder {
        &self.inner.recorder
    }

    /// Serves one connection on an in-process pipe and returns the other end,
    /// for a client under test to use as its transport. The server task ends
    /// when the client closes its end.
    pub fn serve_pipe(&self) -> tokio::io::DuplexStream {
        let (server_end, client_end) = tokio::io::duplex(64 * 1024);
        let server = self.clone();
        tokio::spawn(async move {
            if let Ok(running) = server.serve(server_end).await {
                let _ = running.waiting().await;
            }
        });
        client_end
    }

    /// An rmcp client connected over an in-process pipe with `revision`'s lifecycle.
    pub async fn connect(&self, revision: Revision) -> Result<Client, Box<ClientInitializeError>> {
        rmcp::serve_client_with_lifecycle((), self.serve_pipe(), revision.lifecycle())
            .await
            .map_err(Box::new)
    }

    /// Serves Streamable HTTP on `127.0.0.1` at a free port, for both protocol
    /// generations at once (sessions only for 2025-era clients).
    pub async fn serve_http(&self) -> std::io::Result<HttpServer> {
        let cancel = CancellationToken::new();
        let server = self.clone();
        let service: StreamableHttpService<MockServer, LocalSessionManager> =
            StreamableHttpService::new(
                move || Ok(server.clone()),
                Arc::default(),
                StreamableHttpServerConfig::default().with_cancellation_token(cancel.child_token()),
            );
        let router = axum::Router::new().nest_service("/mcp", service);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/mcp", listener.local_addr()?);
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        });
        Ok(HttpServer { url, cancel, task })
    }

    fn tool_response(&self, name: &str) -> Option<Response> {
        let state = self.inner.responses.get(name)?;
        let index = state.calls.fetch_add(1, Ordering::SeqCst);
        Some(match &state.response {
            Response::Sequence(items) => items[index.min(items.len() - 1)].clone(),
            other => other.clone(),
        })
    }

    fn record(&self, mut request: Request, context: &RequestContext<RoleServer>) {
        request.protocol = context.protocol_version().map(|v| v.as_str().to_owned());
        self.inner.recorder.record(request);
    }
}

/// A Streamable HTTP endpoint serving a [`MockServer`]. Stops when dropped.
#[derive(Debug)]
pub struct HttpServer {
    url: String,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl HttpServer {
    /// The MCP endpoint, for example `http://127.0.0.1:41234/mcp`.
    pub fn url(&self) -> &str {
        &self.url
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

impl ServerHandler for MockServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(self.inner.name.clone(), "0.0.0"))
    }

    async fn ping(&self, context: RequestContext<RoleServer>) -> Result<(), ErrorData> {
        self.record(Request::new("ping"), &context);
        Ok(())
    }

    async fn initialize(
        &self,
        request: InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<InitializeResult, ErrorData> {
        let mut recorded = Request::new("initialize");
        recorded.protocol = Some(request.protocol_version.as_str().to_owned());
        self.inner.recorder.record(recorded);
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }

    async fn discover(
        &self,
        context: RequestContext<RoleServer>,
    ) -> Result<DiscoverResult, ErrorData> {
        self.record(Request::new("server/discover"), &context);
        Ok(DiscoverResult::from_server_info(
            self.supported_protocol_versions().into_owned(),
            self.get_info(),
        ))
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.record(Request::new("tools/list"), &context);
        Ok(ListToolsResult::with_all_items(self.inner.tools.clone()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.inner.tools.iter().find(|t| t.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let arguments = Value::Object(request.arguments.clone().unwrap_or_default());
        let mut recorded = Request::new("tools/call");
        recorded.tool = Some(request.name.to_string());
        recorded.arguments = Some(arguments.clone());
        recorded.input_responses = request
            .input_responses
            .as_ref()
            .map(|r| serde_json::to_value(r).unwrap_or(Value::Null));
        recorded.request_state = request.request_state.clone();
        self.record(recorded, &context);

        let Some(mut response) = self.tool_response(&request.name) else {
            return Err(ErrorData::invalid_params(
                format!("unknown tool {:?}", request.name),
                None,
            ));
        };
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
                Response::Sequence(_) => {
                    return Err(ErrorData::internal_error(
                        "mock misconfigured: nested Response::Sequence",
                        None,
                    ));
                }
            }
        }
    }
}
