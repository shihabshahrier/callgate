//! The upstream MCP front end (EXP-001): callgate as an MCP server, over
//! stdio and Streamable HTTP. It serves 2026-07-28 clients (`server/discover`,
//! protocol metadata on every request, no session) and falls back for
//! 2025-11-25 clients (`initialize`, a session).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListPromptsRequestMethod, ListPromptsResult, ListResourceTemplatesRequestMethod,
    ListResourceTemplatesResult, ListResourcesRequestMethod, ListResourcesResult, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::progress::{ClientProgress, ProgressSink};

/// The path of the Streamable HTTP endpoint.
pub const HTTP_PATH: &str = "/mcp";

/// Longest client name a [`CallContext`] keeps as it arrived, in
/// characters. Nothing redacts it here: what callgate records of it is
/// redacted first, then cut much shorter (#146).
pub const MAX_CLIENT_NAME_CHARS: usize = 4096;

/// Longest HTTP session id a [`Session`] keeps, in bytes; rmcp's are UUIDs.
const MAX_SESSION_ID_BYTES: usize = 128;

/// The MCP session a call came in, which scopes what callgate keeps for a
/// client between calls, such as stored outputs (EXE-004).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Session {
    /// The stdio connection: a `serve --stdio` process serves one client.
    Stdio,
    /// A 2025-11-25 Streamable HTTP session, by its `Mcp-Session-Id`.
    Http(String),
}

/// How a call's client can be asked for input while the call waits for
/// it (APP-005: an approval through the MCP channel).
#[derive(Clone)]
pub enum ClientAsk {
    /// A 2025-era client that declared `elicitation`: callgate sends it
    /// `elicitation/create` while the call waits.
    Elicit(rmcp::Peer<RoleServer>),
    /// A 2026-07-28 client that declared `elicitation`: the call returns
    /// `input_required`, and the client retries it with its answer and the
    /// same `requestState`.
    InputRequired,
}

impl fmt::Debug for ClientAsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Elicit(_) => "Elicit",
            Self::InputRequired => "InputRequired",
        })
    }
}

/// A call retried after an `input_required` result (2026-07-28): the
/// `requestState` it echoes, and its `inputResponses`. Both are the
/// client's, untrusted.
#[derive(Debug, Clone, PartialEq)]
pub struct Retry {
    /// The `requestState`, as the client sent it.
    pub state: String,
    /// The `inputResponses`, by input request key.
    pub responses: std::collections::BTreeMap<String, serde_json::Value>,
}

/// Where a waiting call hands its input request, which the call then
/// answers with `input_required` while it waits on. It holds the latest
/// request only, so handing one never waits on the client (finding 1 of the
/// architect's review of #273): a newer request replaces one no retry has
/// taken.
pub type InputSender = tokio::sync::watch::Sender<Option<rmcp::model::InputRequiredResult>>;

/// What the front end knows about who sent a call.
#[derive(Clone, Default)]
pub struct CallContext {
    client: Option<String>,
    /// Whether the client's name was cut at [`MAX_CLIENT_NAME_CHARS`].
    client_cut: bool,
    session: Option<Session>,
    progress: Option<Arc<dyn ProgressSink>>,
    ask: Option<ClientAsk>,
    retry: Option<Retry>,
    input: Option<InputSender>,
    /// The client's span (`_meta.traceparent`), parsed strictly (JRN-006).
    trace: Option<callgate_proto::trace::SpanContext>,
}

impl fmt::Debug for CallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallContext")
            .field("client", &self.client)
            .field("client_cut", &self.client_cut)
            .field("session", &self.session)
            .field("progress", &self.progress.is_some())
            .field("ask", &self.ask)
            .field("retry", &self.retry.is_some())
            .finish()
    }
}

/// The stdio transport's stdout, watched: a write or flush that fails with
/// a broken pipe (the client closed its end) cancels `left`. From then on
/// every write is taken and dropped, as nothing can read it, so rmcp sees
/// no send error to log as a fault (#167); `left` ends the session.
struct Watched<W> {
    inner: W,
    left: CancellationToken,
}

impl<W> Watched<W> {
    /// `result` of the inner write, or `done` (what a taken write answers)
    /// once the client has left, whether it left at this write or before.
    fn seen<T>(&self, result: io::Result<T>, done: T) -> io::Result<T> {
        match result {
            Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {
                if !self.left.is_cancelled() {
                    tracing::debug!("the client closed stdout; the session ends");
                    self.left.cancel();
                }
                Ok(done)
            }
            result => result,
        }
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Watched<W> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.left.is_cancelled() {
            return std::task::Poll::Ready(Ok(buf.len()));
        }
        let polled = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        polled.map(|result| self.seen(result, buf.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.left.is_cancelled() {
            return std::task::Poll::Ready(Ok(()));
        }
        let polled = std::pin::Pin::new(&mut self.inner).poll_flush(cx);
        polled.map(|result| self.seen(result, ()))
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if self.left.is_cancelled() {
            return std::task::Poll::Ready(Ok(()));
        }
        let polled = std::pin::Pin::new(&mut self.inner).poll_shutdown(cx);
        polled.map(|result| self.seen(result, ()))
    }
}

impl CallContext {
    /// A call from an unnamed client.
    pub fn new() -> Self {
        Self::default()
    }

    /// The client's name, as it gave it (`clientInfo.name`). The name is the
    /// client's own claim: control characters are dropped, it is cut at
    /// [`MAX_CLIENT_NAME_CHARS`] characters, then trimmed, and an empty name
    /// counts as none.
    pub fn with_client(mut self, name: &str) -> Self {
        let mut kept = name.chars().filter(|c| !c.is_control());
        let name: String = kept.by_ref().take(MAX_CLIENT_NAME_CHARS).collect();
        self.client_cut = kept.next().is_some();
        let name = name.trim();
        self.client = (!name.is_empty()).then(|| name.to_owned());
        self
    }

    /// The client's name, when it gave one.
    pub fn client(&self) -> Option<&str> {
        self.client.as_deref()
    }

    /// Whether the client's name was cut at [`MAX_CLIENT_NAME_CHARS`]
    /// characters, before anything could redact it: a secret may have been
    /// cut there too, so what records the name drops the start of one at its
    /// end (#146). Trimming can leave a cut name shorter.
    pub fn client_was_cut(&self) -> bool {
        self.client_cut
    }

    /// A call that came in `session`.
    pub fn with_session(mut self, session: Session) -> Self {
        self.session = Some(session);
        self
    }

    /// The session the call came in; `None` for a stateless 2026-07-28 HTTP
    /// request, which has no session.
    pub fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// A call whose client asked for its progress (`_meta.progressToken`),
    /// which goes to `sink`.
    pub fn with_progress(mut self, sink: Arc<dyn ProgressSink>) -> Self {
        self.progress = Some(sink);
        self
    }

    /// Where the call's progress goes, when its client asked for it. Only
    /// passthrough forwards a server's progress (decision on #19).
    pub fn progress(&self) -> Option<&dyn ProgressSink> {
        self.progress.as_deref()
    }

    /// A call whose client can be asked for input as `ask` says.
    pub fn with_ask(mut self, ask: ClientAsk) -> Self {
        self.ask = Some(ask);
        self
    }

    /// How the client can be asked for input, if it can.
    pub fn ask(&self) -> Option<&ClientAsk> {
        self.ask.as_ref()
    }

    /// A call that retries one that returned `input_required`.
    pub fn with_retry(mut self, retry: Retry) -> Self {
        self.retry = Some(retry);
        self
    }

    /// The retry's `requestState` and `inputResponses`, for a retried call.
    pub fn retry(&self) -> Option<&Retry> {
        self.retry.as_ref()
    }

    /// A call whose input requests go to `input` (a 2026-07-28 client's).
    pub fn with_input(mut self, input: InputSender) -> Self {
        self.input = Some(input);
        self
    }

    /// Where the call hands an input request, when it can make one.
    pub fn input(&self) -> Option<&InputSender> {
        self.input.as_ref()
    }

    /// A call whose client sent `traceparent` in its `_meta` (JRN-006): kept
    /// only when it is a valid W3C version-00 value
    /// ([`parse_traceparent`](callgate_proto::trace::parse_traceparent)).
    pub fn with_traceparent(mut self, traceparent: &str) -> Self {
        self.trace = callgate_proto::trace::parse_traceparent(traceparent);
        self
    }

    /// The client's span, the parent of the run's span, when it sent a
    /// valid one.
    pub fn trace(&self) -> Option<callgate_proto::trace::SpanContext> {
        self.trace
    }
}

/// The session of a request that came in with `extensions`: the stdio
/// connection when it did not come over HTTP, or the HTTP session it names.
fn session_of(extensions: &rmcp::model::Extensions) -> Option<Session> {
    let Some(parts) = extensions.get::<http::request::Parts>() else {
        return Some(Session::Stdio);
    };
    let id = parts.headers.get("mcp-session-id")?.to_str().ok()?;
    (!id.is_empty() && id.len() <= MAX_SESSION_ID_BYTES).then(|| Session::Http(id.to_owned()))
}

/// `error` as the model sees it: a tool result with `isError: true`, the
/// error's text as its only content, and its structured form as
/// `structuredContent` (DX-002).
pub fn error_result(error: &ModelError) -> CallToolResult {
    let mut result = CallToolResult::error(vec![ContentBlock::text(error.text())]);
    result.structured_content = Some(error.structured());
    result
}

/// What a front end serves: the tools a client sees, and the answer to each
/// call. Passthrough (EXP-003) and code mode (EXP-002) each implement it.
#[async_trait]
pub trait Surface: Send + Sync + fmt::Debug + 'static {
    /// The tools a client sees now.
    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData>;

    /// The answer to one `tools/call` from `from`. A refusal the model
    /// should read (a denial, an unknown tool) is a result with `isError:
    /// true` ([`error_result`]), not an `Err`, which is a protocol error.
    /// A call waiting for its client's input answers `input_required`
    /// (APP-005).
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        from: &CallContext,
    ) -> Result<CallToolResponse, ErrorData>;

    /// The definition of `name` when the surface knows it without asking
    /// anyone, so its arguments can be checked against its schema before
    /// the call. `None` (the default) leaves the arguments to the tool.
    fn tool(&self, _name: &str) -> Option<Tool> {
        None
    }
}

/// A fixed list of tools whose calls all fail: what a front end serves until
/// a surface is given.
#[derive(Debug)]
struct Fixed(Vec<Tool>);

#[async_trait]
impl Surface for Fixed {
    async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
        Ok(self.0.clone())
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _from: &CallContext,
    ) -> Result<CallToolResponse, ErrorData> {
        Ok(error_result(&ModelError::new(
            ErrorCode::UnknownTool,
            format!("There is no tool `{}` here.", request.name),
            "This server answers no tool calls.",
            "Use a tool from tools/list.",
        ))
        .into())
    }

    fn tool(&self, name: &str) -> Option<Tool> {
        self.0.iter().find(|tool| tool.name == name).cloned()
    }
}

/// What callgate shows an MCP client: its tools, and how it answers calls.
#[derive(Debug, Clone)]
pub struct FrontEnd {
    surface: Arc<dyn Surface>,
}

impl Default for FrontEnd {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl FrontEnd {
    /// A front end that lists `tools` and answers no call.
    pub fn new(tools: Vec<Tool>) -> Self {
        Self::with_surface(Arc::new(Fixed(tools)))
    }

    /// A front end that serves `surface`.
    pub fn with_surface(surface: Arc<dyn Surface>) -> Self {
        Self { surface }
    }

    /// Serves one MCP client on this process's stdin and stdout until the
    /// client closes stdin. Nothing else may write to stdout meanwhile. A
    /// client that closes stdin without starting a session is not an error.
    pub async fn serve_stdio(self) -> Result<(), FrontEndError> {
        self.serve_stdio_until(std::future::pending::<()>()).await
    }

    /// [`serve_stdio`](Self::serve_stdio), or until `stop` resolves (a
    /// signal, #140). Then the session is cancelled rather than dropped:
    /// calls already in flight get their answers if they finish within
    /// rmcp's drain (2 s), and the session closes after them.
    pub async fn serve_stdio_until(
        self,
        stop: impl Future<Output = ()>,
    ) -> Result<(), FrontEndError> {
        // A write to a stdout whose reader went away means the client left
        // (#155): the session then ends as when its input closes, at the
        // handshake or later. rmcp only logs a failed send and keeps going.
        let left = CancellationToken::new();
        let stdout = Watched {
            inner: tokio::io::stdout(),
            left: left.clone(),
        };
        // A client's message that repeats a key is refused before rmcp reads
        // it (#336).
        let stdin = crate::keys::RefusingLines::new(tokio::io::stdin());
        let session = self.serve((stdin, stdout));
        tokio::pin!(session, stop);
        let running = tokio::select! {
            started = &mut session => match started {
                Ok(running) => running,
                Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
                Err(_) if left.is_cancelled() => return Ok(()),
                Err(error) => return Err(FrontEndError(format!("stdio session: {error}"))),
            },
            // Stopped before the client finished its handshake.
            () = &mut stop => return Ok(()),
        };
        let cancel = running.cancellation_token();
        let waiting = running.waiting();
        tokio::pin!(waiting);
        let ended = tokio::select! {
            ended = &mut waiting => ended,
            () = &mut stop => {
                cancel.cancel();
                waiting.await
            }
            () = left.cancelled() => {
                cancel.cancel();
                waiting.await
            }
        };
        ended.map_err(|error| FrontEndError(format!("stdio session: {error}")))?;
        Ok(())
    }

    /// Serves Streamable HTTP at `address`, which must be a loopback address
    /// (`127.0.0.1`, `::1`), until [`HttpFrontEnd::shutdown`]. Requests must
    /// name a loopback host, and a request with an `Origin` header must come
    /// from callgate's own loopback origin on the port it bound
    /// ([`own_origins`]), so neither a DNS-rebinding page nor any other web
    /// page can reach it (decision on #19).
    pub async fn serve_http(self, address: SocketAddr) -> Result<HttpFrontEnd, FrontEndError> {
        if !address.ip().is_loopback() {
            return Err(FrontEndError(format!(
                "{address} is not a loopback address: callgate serves HTTP on 127.0.0.1 or ::1 \
                 only, until it authenticates its clients"
            )));
        }
        let listener = tokio::net::TcpListener::bind(address)
            .await
            .map_err(|error| FrontEndError(format!("cannot listen on {address}: {error}")))?;
        let bound = listener
            .local_addr()
            .map_err(|error| FrontEndError(format!("cannot read the bound address: {error}")))?;
        let cancel = CancellationToken::new();
        let front = self;
        let service: StreamableHttpService<FrontEnd, LocalSessionManager> =
            StreamableHttpService::new(
                move || Ok(front.clone()),
                Arc::new(LocalSessionManager::default()),
                StreamableHttpServerConfig::default()
                    .with_json_response(true)
                    // A request with neither protocol metadata nor a session
                    // is refused, not served as an old revision.
                    .with_stateless_protocol_metadata_required(true)
                    // The Host allowlist stays rmcp's loopback default. An
                    // `Origin` must match one of these by scheme, host and
                    // port (RFC 6454); a request without one is no
                    // browser's and passes.
                    .with_allowed_origins(own_origins(bound.port()))
                    .enforce_origin_validation()
                    .with_cancellation_token(cancel.child_token()),
            );
        let router = axum::Router::new().nest_service(HTTP_PATH, service).layer(
            axum::middleware::from_fn_with_state(bound.port(), refuse_repeated_keys),
        );
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await
        });
        Ok(HttpFrontEnd {
            url: format!("http://{bound}{HTTP_PATH}"),
            cancel,
            task,
        })
    }
}

/// The front end answers what it declares (EXP-001; the MCP conformance
/// suite, #19): tools. It forwards no prompts or resources in Phase 1
/// (#16), so their methods are not found, as for any capability a server
/// does not declare.
impl ServerHandler for FrontEnd {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("callgate", env!("CARGO_PKG_VERSION")))
    }

    /// A client's message that repeated a key, replaced on its way in
    /// ([`crate::keys::RefusingLines`]), is refused as an invalid request
    /// (#336). Any other method this front end does not declare is not
    /// found, as before.
    async fn on_custom_request(
        &self,
        request: rmcp::model::CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::CustomResult, ErrorData> {
        if request.method == crate::keys::REFUSED_METHOD {
            // The reason `RefusingLines` wrote, named and bounded there.
            let reason = request
                .params
                .as_ref()
                .and_then(|params| params.get("reason"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("it reads two ways")
                .to_owned();
            return Err(ErrorData::invalid_request(
                format!("callgate refused the message: {reason}"),
                None,
            ));
        }
        Err(ErrorData::new(
            rmcp::model::ErrorCode::METHOD_NOT_FOUND,
            request.method,
            None,
        ))
    }

    /// `logging/setLevel` (2025-11-25) is accepted and changes nothing:
    /// callgate sends a client no log messages, and forwards no downstream
    /// server's in Phase 1, so no level has anything to filter. It does not
    /// declare `logging`, which only a server that sends log messages must,
    /// and which SEP-2577 deprecates (2026-07-28 removes it). Its own logs go
    /// to its stderr (#103).
    #[allow(deprecated)]
    async fn set_level(
        &self,
        _request: rmcp::model::SetLevelRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        Ok(())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        Err(ErrorData::method_not_found::<ListPromptsRequestMethod>())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Err(ErrorData::method_not_found::<ListResourcesRequestMethod>())
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, ErrorData> {
        Err(ErrorData::method_not_found::<
            ListResourceTemplatesRequestMethod,
        >())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(
            self.surface.list_tools().await?,
        ))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.surface.tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let mut from = CallContext::new();
        // Who the client is, and whether it can be asked for an approval
        // (APP-005), by one rule for every transport and revision (#301).
        let peer_info = context.peer.peer_info();
        let client = resolve_client(peer_info.as_deref(), &context.meta);
        if let Some(name) = &client.name {
            from = from.with_client(name);
        }
        match client.ask {
            Asking::Elicit => from = from.with_ask(ClientAsk::Elicit(context.peer.clone())),
            Asking::InputRequired => from = from.with_ask(ClientAsk::InputRequired),
            Asking::No => {}
        }
        if let Some(state) = &request.request_state {
            from = from.with_retry(Retry {
                state: state.clone(),
                responses: request.input_responses.clone().unwrap_or_default(),
            });
        }
        if let Some(session) = session_of(&context.extensions) {
            from = from.with_session(session);
        }
        if let Some(token) = context.meta.get_progress_token() {
            from = from.with_progress(Arc::new(ClientProgress::new(context.peer.clone(), token)));
        }
        // `tracestate` is not read (ruling OQ2 on #223).
        if let Some(traceparent) = context.meta.0.get("traceparent").and_then(|v| v.as_str()) {
            from = from.with_traceparent(traceparent);
        }
        self.surface.call_tool(request, &from).await
    }
}

/// A request's client as [`resolve_client`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Client {
    /// The name it gave itself, if any.
    name: Option<String>,
    /// How it can be asked for input while a call waits.
    ask: Asking,
}

/// How a request's client can be asked, before the handle to ask it with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asking {
    /// A 2025-era session's client that declared `elicitation` in
    /// `initialize`: sent `elicitation/create`.
    Elicit,
    /// A 2026-07-28 client that declared `elicitation` in the request's
    /// `_meta`: answered `input_required`.
    InputRequired,
    /// It declared no `elicitation`: never asked in the protocol.
    No,
}

/// A request's client (#301; interface.md, "Client capabilities"), by one
/// rule for every transport and revision:
/// - **Whether it can be asked:** the `elicitation` capability, from the
///   request's `_meta` when it carries capabilities (a 2026-07-28 client
///   declares them per request, statelessly, #36), else from a 2025-era
///   session's `initialize`.
/// - **How it is asked** follows the protocol revision in force for the
///   request (`_meta`'s `protocolVersion`, else `initialize`'s), not where
///   the capability came from (the architect's design point on #303):
///   `input_required` from 2026-07-28 on, which only those revisions can
///   answer, and `elicitation/create` before it. A request with no
///   revision anywhere and no session is taken as 2026-07-28, the only
///   revision without one.
///
/// rmcp gives a stateless Streamable HTTP request an `initialize` it made
/// up, with no capabilities and a default name, so `_meta` is read first,
/// and a made-up name is not taken for the client's.
fn resolve_client(
    peer: Option<&rmcp::model::InitializeRequestParams>,
    meta: &rmcp::model::RequestMetaObject,
) -> Client {
    let made_up = peer.is_some_and(|peer| peer.client_info == Implementation::default());
    let name = meta
        .client_info()
        .map(|info| info.name.clone())
        .or_else(|| {
            peer.filter(|_| !made_up)
                .map(|peer| peer.client_info.name.clone())
        });
    let elicits = match meta.client_capabilities() {
        Some(capabilities) => capabilities.elicitation.is_some(),
        None => peer.is_some_and(|peer| peer.capabilities.elicitation.is_some()),
    };
    let input_required = match meta
        .protocol_version()
        .or_else(|| peer.map(|peer| peer.protocol_version.clone()))
    {
        Some(revision) => revision.to_string().as_str() >= INPUT_REQUIRED_SINCE,
        None => true,
    };
    let ask = match (elicits, input_required) {
        (false, _) => Asking::No,
        (true, true) => Asking::InputRequired,
        (true, false) => Asking::Elicit,
    };
    Client { name, ask }
}

/// The first protocol revision whose clients answer `input_required`.
const INPUT_REQUIRED_SINCE: &str = "2026-07-28";

/// A running Streamable HTTP front end.
#[derive(Debug)]
pub struct HttpFrontEnd {
    url: String,
    cancel: CancellationToken,
    task: JoinHandle<io::Result<()>>,
}

impl HttpFrontEnd {
    /// The endpoint's URL, for example `http://127.0.0.1:41234/mcp`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Stops accepting requests, ends every session and waits for the
    /// server to finish.
    pub async fn shutdown(self) -> Result<(), FrontEndError> {
        self.cancel.cancel();
        http_ended(self.task.await)
    }
}

/// rmcp's bound on a request body ([`StreamableHttpService`]'s default).
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

/// The hosts rmcp's `Host` allowlist names by default, any port.
const ALLOWED_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

/// Whether `headers` pass the checks rmcp makes before it reads a body
/// (decision on #19), against the same allowlists: a `Host` naming a
/// loopback host, and no `Origin`, or callgate's own loopback origin on
/// `port` ([`own_origins`]). `Err` holds rmcp's status for one that does not.
fn dns_rebinding_checked(
    uri: &axum::http::Uri,
    headers: &axum::http::HeaderMap,
    port: u16,
) -> Result<(), axum::http::StatusCode> {
    use axum::http::StatusCode;
    let normal = |host: &str| {
        host.trim_matches('[')
            .trim_matches(']')
            .to_ascii_lowercase()
    };
    let host = match headers.get(axum::http::header::HOST) {
        Some(value) => {
            let text = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            let authority =
                axum::http::uri::Authority::try_from(text).map_err(|_| StatusCode::BAD_REQUEST)?;
            normal(authority.host())
        }
        None => normal(uri.authority().ok_or(StatusCode::BAD_REQUEST)?.host()),
    };
    if !ALLOWED_HOSTS.contains(&host.as_str()) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Some(origin) = headers.get(axum::http::header::ORIGIN) else {
        return Ok(());
    };
    let origin = origin.to_str().map_err(|_| StatusCode::FORBIDDEN)?;
    let uri = axum::http::Uri::try_from(origin.trim()).map_err(|_| StatusCode::FORBIDDEN)?;
    let scheme = uri.scheme_str().map(str::to_ascii_lowercase);
    let authority = uri.authority().ok_or(StatusCode::FORBIDDEN)?;
    let origin_port = authority
        .port_u16()
        .or_else(|| (scheme.as_deref() == Some("http")).then_some(80));
    let own = scheme.as_deref() == Some("http")
        && ["127.0.0.1", "localhost", "::1"].contains(&normal(authority.host()).as_str())
        && origin_port == Some(port);
    if own {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

/// A client's POST whose JSON repeats a key in one of its objects, or nests
/// too deep, is refused as an invalid request (`-32600`, HTTP 400) before
/// rmcp reads it, and nothing of it reaches a server (TRU-003, the ruling on
/// #336). The `Host` and `Origin` are checked first, as rmcp checks them, so
/// no web page the Origin check stops reaches the scan, and the body is read
/// only up to rmcp's 4 MiB bound (F5 of the architect's review of #339);
/// one over it is refused as a parse error (`-32700`, HTTP 413). The
/// refusal's id is the message's top-level id as the scan read it: none when
/// there is more than one, or the message is an answer (F6, F7). The first
/// refusal is logged at `warn`.
async fn refuse_repeated_keys(
    axum::extract::State(port): axum::extract::State<u16>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    static LOGGED: AtomicBool = AtomicBool::new(false);
    if request.method() != axum::http::Method::POST {
        return next.run(request).await;
    }
    if let Err(status) = dns_rebinding_checked(request.uri(), request.headers(), port) {
        return (
            status,
            "Forbidden: the Host or Origin header is not allowed",
        )
            .into_response();
    }
    let (parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await else {
        return refusal(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            serde_json::Value::Null,
            -32700,
            "callgate refused the message: it is over the 4 MiB bound on one request".to_owned(),
        );
    };
    let mut scan = crate::keys::KeyScan::new();
    for &byte in bytes.iter() {
        scan.byte(byte);
    }
    if let Some(refused) = scan.refused().cloned() {
        if LOGGED.swap(true, Ordering::Relaxed) {
            tracing::debug!("another client message was refused");
        } else {
            tracing::warn!(
                refused = %refused.named(None),
                "a client message was refused: {}; later ones are logged at debug",
                refused.reason(None)
            );
        }
        let id = if scan.has_method() {
            scan.top_level_id().unwrap_or(serde_json::Value::Null)
        } else {
            serde_json::Value::Null
        };
        return refusal(
            axum::http::StatusCode::BAD_REQUEST,
            id,
            -32600,
            format!("callgate refused the message: {}", refused.reason(None)),
        );
    }
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

/// A JSON-RPC error for request `id`, with `status`.
fn refusal(
    status: axum::http::StatusCode,
    id: serde_json::Value,
    code: i64,
    message: String,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message},
    });
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// How the HTTP server's task ended.
fn http_ended(ended: Result<io::Result<()>, tokio::task::JoinError>) -> Result<(), FrontEndError> {
    match ended {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(FrontEndError(format!("HTTP server: {error}"))),
        Err(error) => Err(FrontEndError(format!(
            "HTTP server task: {}",
            callgate_proto::text::join_error_text(error.is_panic())
        ))),
    }
}

/// The origins of a page served from callgate's own loopback address on
/// `port`: the only origins `serve --http` accepts (decision on #19, the MCP
/// transport's guidance against DNS rebinding). Each names its port, so a
/// page on another local port is refused too.
fn own_origins(port: u16) -> [String; 3] {
    [
        format!("http://127.0.0.1:{port}"),
        format!("http://localhost:{port}"),
        format!("http://[::1]:{port}"),
    ]
}

/// The front end could not start or stopped with an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontEndError(String);

impl std::fmt::Display for FrontEndError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FrontEndError {}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

    /// TRU-003 (#336): the HTTP front end refuses a client's POST whose JSON
    /// repeats a key, as an invalid request with its id, before the service
    /// behind it sees it; a clean POST passes, body intact.
    #[tokio::test]
    async fn tru_003_the_http_front_end_refuses_a_repeated_key() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("address");
        let router = axum::Router::new()
            .route(
                "/mcp",
                axum::routing::post(|body: String| async move { format!("passed {body}") }),
            )
            .layer(axum::middleware::from_fn_with_state(
                address.port(),
                refuse_repeated_keys,
            ));
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let client = reqwest::Client::new();
        let post = |body: &'static str| {
            client
                .post(format!("http://{address}/mcp"))
                .header("content-type", "application/json")
                .body(body)
                .send()
        };
        let refused = post(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"a","arguments":{"to":"x","to":"y"}}}"#,
        )
        .await
        .expect("post");
        assert_eq!(refused.status(), 400);
        let answer: serde_json::Value = refused.json().await.expect("json");
        assert_eq!(answer["id"], 7, "{answer}");
        assert_eq!(answer["error"]["code"], -32600, "{answer}");
        assert!(
            answer["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("`to`")),
            "{answer}"
        );
        let clean = r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"a","arguments":{"to":"x"}}}"#;
        let passed = post(clean).await.expect("post");
        assert_eq!(passed.status(), 200);
        assert_eq!(
            passed.text().await.expect("text"),
            format!("passed {clean}")
        );
        // F6: an id that repeats at the top level, after another repeated
        // key too, is never guessed.
        let answer: serde_json::Value =
            post(r#"{"jsonrpc":"2.0","id":31,"method":"x","params":{"a":1,"a":2},"id":32}"#)
                .await
                .expect("post")
                .json()
                .await
                .expect("json");
        assert_eq!(answer["id"], serde_json::Value::Null, "{answer}");
        // F5: a web page's POST is refused on its Origin before any scan,
        // repeated key or not, as rmcp refuses it.
        for body in [
            clean,
            r#"{"jsonrpc":"2.0","id":7,"method":"x","params":{"a":1,"a":2}}"#,
        ] {
            let from_page = client
                .post(format!("http://{address}/mcp"))
                .header("content-type", "application/json")
                .header("origin", "https://attacker.example")
                .body(body)
                .send()
                .await
                .expect("post");
            assert_eq!(from_page.status(), 403, "{body}");
        }
        // Its own origin passes.
        let own = client
            .post(format!("http://{address}/mcp"))
            .header("content-type", "application/json")
            .header("origin", format!("http://127.0.0.1:{}", address.port()))
            .body(clean)
            .send()
            .await
            .expect("post");
        assert_eq!(own.status(), 200);
        server.abort();
    }

    /// A 2025-era client's `initialize`, with `capabilities`, named `name`.
    fn initialize(
        name: &str,
        capabilities: serde_json::Value,
    ) -> rmcp::model::InitializeRequestParams {
        serde_json::from_value(serde_json::json!({
            "protocolVersion": "2025-11-25",
            "capabilities": capabilities,
            "clientInfo": {"name": name, "version": "1"},
        }))
        .expect("initialize params")
    }

    /// The `initialize` rmcp makes up for a stateless Streamable HTTP
    /// request, at the revision its `MCP-Protocol-Version` header names.
    fn made_up(revision: &str) -> rmcp::model::InitializeRequestParams {
        let mut made_up = initialize("", serde_json::json!({}));
        made_up.client_info = Implementation::default();
        made_up.protocol_version =
            serde_json::from_value(serde_json::json!(revision)).expect("revision");
        made_up
    }

    /// A request's `_meta`: its client named `name`, with `capabilities`,
    /// at `revision` (2026-07-28 sends all three); no client when
    /// `capabilities` is `None`.
    fn meta(
        name: &str,
        capabilities: Option<serde_json::Value>,
        revision: Option<&str>,
    ) -> rmcp::model::RequestMetaObject {
        let mut meta = rmcp::model::RequestMetaObject::default();
        if let Some(capabilities) = capabilities {
            meta.set_client_info(
                serde_json::from_value(serde_json::json!({"name": name, "version": "1"}))
                    .expect("client info"),
            );
            meta.set_client_capabilities(
                serde_json::from_value(capabilities).expect("capabilities"),
            );
        }
        if let Some(revision) = revision {
            meta.set_protocol_version(
                serde_json::from_value(serde_json::json!(revision)).expect("revision"),
            );
        }
        meta
    }

    /// #301, criteria 2 to 4, with the design point on #303: whether a
    /// request's client can be asked comes from its `_meta` capabilities
    /// first, else a 2025-era session's `initialize`; how it is asked
    /// follows the request's revision. Over stdio (no `initialize` for
    /// 2026-07-28) and Streamable HTTP (where rmcp makes one up with no
    /// capabilities) alike; a client that declares no `elicitation` is never
    /// asked in the protocol.
    #[test]
    fn app_005_a_requests_client_resolves_by_one_rule_for_every_transport() {
        const V2026: Option<&str> = Some("2026-07-28");
        let elicits = || Some(serde_json::json!({"elicitation": {}}));
        let plain = || Some(serde_json::json!({}));
        let session = initialize("claude", serde_json::json!({"elicitation": {}}));
        let plain_session = initialize("claude", serde_json::json!({}));
        let http_2026 = made_up("2026-07-28");
        let http_2025 = made_up("2025-03-26");
        for (case, peer, meta, name, ask) in [
            // 2025-era, stdio or an HTTP session: `initialize`.
            (
                "2025 session, elicits",
                Some(&session),
                meta("", None, None),
                Some("claude"),
                Asking::Elicit,
            ),
            (
                "2025 session, plain",
                Some(&plain_session),
                meta("", None, None),
                Some("claude"),
                Asking::No,
            ),
            // 2026-07-28 over stdio: no `initialize`, `_meta` only.
            (
                "2026 stdio, elicits",
                None,
                meta("cursor", elicits(), V2026),
                Some("cursor"),
                Asking::InputRequired,
            ),
            (
                "2026 stdio, plain",
                None,
                meta("cursor", plain(), V2026),
                Some("cursor"),
                Asking::No,
            ),
            // 2026-07-28 over Streamable HTTP: rmcp's made-up `initialize`.
            (
                "2026 http, elicits",
                Some(&http_2026),
                meta("cursor", elicits(), V2026),
                Some("cursor"),
                Asking::InputRequired,
            ),
            (
                "2026 http, plain",
                Some(&http_2026),
                meta("cursor", plain(), V2026),
                Some("cursor"),
                Asking::No,
            ),
            // A stateless request with no `_meta`: nobody to ask, no name.
            (
                "http, no _meta",
                Some(&http_2025),
                meta("", None, None),
                None,
                Asking::No,
            ),
            // `_meta` capabilities win over a session's `initialize`; the
            // mechanism stays the session's revision's.
            (
                "2025 session, plain _meta",
                Some(&session),
                meta("cursor", plain(), None),
                Some("cursor"),
                Asking::No,
            ),
            (
                "2025 plain session, eliciting _meta",
                Some(&plain_session),
                meta("cursor", elicits(), None),
                Some("cursor"),
                Asking::Elicit,
            ),
            // A request with no revision anywhere and no session.
            (
                "no revision, elicits",
                None,
                meta("cursor", elicits(), None),
                Some("cursor"),
                Asking::InputRequired,
            ),
        ] {
            let client = resolve_client(peer, &meta);
            assert_eq!((client.name.as_deref(), client.ask), (name, ask), "{case}");
        }
    }

    /// #43 (the tester's point on #174): the HTTP server's task panicking
    /// shows only fixed text, never the panic's payload.
    #[tokio::test]
    async fn crd_003_an_http_server_task_panic_shows_only_fixed_text() {
        let task = tokio::spawn(async {
            if std::hint::black_box(true) {
                panic!("tok-JOIN-canary-secret");
            }
            Ok::<(), io::Error>(())
        });
        let Err(error) = http_ended(task.await) else {
            panic!("a task that panicked ended well");
        };
        let shown = error.to_string();
        assert!(!shown.contains("canary"), "{shown}");
        assert_eq!(shown, "HTTP server task: the task panicked");
    }

    /// The status code of one raw POST of `INITIALIZE` to `server`, with
    /// `extra` header lines.
    async fn post_status(server: &HttpFrontEnd, extra: &str) -> u16 {
        let authority = server
            .url()
            .strip_prefix("http://")
            .and_then(|rest| rest.strip_suffix(HTTP_PATH))
            .expect("an http URL ending in the endpoint path");
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .expect("connect");
        let request = format!(
            "POST {HTTP_PATH} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n{extra}Content-Length: {}\r\n\
             Connection: close\r\n\r\n{INITIALIZE}",
            INITIALIZE.len()
        );
        stream.write_all(request.as_bytes()).await.expect("send");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("an HTTP status line")
    }

    /// #19: a 2025-11-25 client's `logging/setLevel` is accepted, and the
    /// capabilities callgate does not declare (prompts, resources) answer
    /// -32601, as the conformance suite requires.
    #[tokio::test]
    async fn exp_001_undeclared_capabilities_are_not_found_and_set_level_is_accepted() {
        use tokio::io::AsyncBufReadExt;

        let (server_end, client_end) = tokio::io::duplex(64 * 1024);
        let (read, write) = tokio::io::split(server_end);
        let server = tokio::spawn(async move {
            if let Ok(running) = FrontEnd::default().serve((read, write)).await {
                let _ = running.waiting().await;
            }
        });
        let (read, mut write) = tokio::io::split(client_end);
        let mut lines = tokio::io::BufReader::new(read).lines();
        let mut send = async |line: &str| {
            write
                .write_all(format!("{line}\n").as_bytes())
                .await
                .expect("send");
        };
        send(INITIALIZE).await;
        let initialized = lines.next_line().await.expect("read").expect("a line");
        let initialized: serde_json::Value = serde_json::from_str(&initialized).expect("JSON");
        assert!(
            initialized["result"]["capabilities"]["tools"].is_object(),
            "{initialized}"
        );
        for undeclared in ["logging", "prompts", "resources"] {
            assert!(
                initialized["result"]["capabilities"][undeclared].is_null(),
                "{undeclared} declared: {initialized}"
            );
        }
        send(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).await;
        send(r#"{"jsonrpc":"2.0","id":2,"method":"logging/setLevel","params":{"level":"info"}}"#)
            .await;
        for (id, method) in [
            (3, "prompts/list"),
            (4, "resources/list"),
            (5, "resources/templates/list"),
        ] {
            send(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"{method}"}}"#
            ))
            .await;
        }
        let mut answers = std::collections::BTreeMap::new();
        while answers.len() < 4 {
            let line = lines.next_line().await.expect("read").expect("a line");
            let answer: serde_json::Value = serde_json::from_str(&line).expect("JSON");
            if let Some(id) = answer["id"].as_u64() {
                answers.insert(id, answer);
            }
        }
        assert_eq!(
            answers[&2]["result"],
            serde_json::json!({}),
            "{:?}",
            answers[&2]
        );
        for id in [3, 4, 5] {
            assert_eq!(answers[&id]["error"]["code"], -32601, "{:?}", answers[&id]);
        }
        drop(send);
        drop(lines);
        server.abort();
    }

    #[tokio::test]
    async fn exp_001_http_binds_loopback_addresses_only() {
        for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0"] {
            let error = FrontEnd::default()
                .serve_http(address.parse().expect("an address"))
                .await
                .expect_err(address);
            assert!(error.to_string().contains("loopback"), "{address}: {error}");
        }
        let server = FrontEnd::default()
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("loopback");
        server.shutdown().await.expect("shutdown");
    }

    #[tokio::test]
    async fn exp_001_http_refuses_requests_that_carry_an_origin() {
        // A web page must not reach the front end: any Origin but serve's
        // own loopback origins on the port it bound is refused, a loopback
        // one without that port included (decision on #19). MCP clients
        // outside a browser send no Origin.
        let server = FrontEnd::default()
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");

        let plain = post_status(&server, "").await;
        let from_page = post_status(&server, "Origin: https://attacker.example\r\n").await;
        let from_local_page = post_status(&server, "Origin: http://127.0.0.1\r\n").await;

        assert_eq!(plain, 200);
        assert_eq!(from_page, 403);
        assert_eq!(from_local_page, 403);
        server.shutdown().await.expect("shutdown");
    }

    /// The status code of one raw POST of `INITIALIZE` to `server`, naming
    /// `host` in its `Host` header and `origin` in its `Origin` header.
    async fn status_from(server: &HttpFrontEnd, host: &str, origin: &str) -> u16 {
        let authority = server
            .url()
            .strip_prefix("http://")
            .and_then(|rest| rest.strip_suffix(HTTP_PATH))
            .expect("an http URL ending in the endpoint path");
        let mut stream = tokio::net::TcpStream::connect(authority)
            .await
            .expect("connect");
        let request = format!(
            "POST {HTTP_PATH} HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
             Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{INITIALIZE}",
            INITIALIZE.len()
        );
        stream.write_all(request.as_bytes()).await.expect("send");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("an HTTP status line")
    }

    /// Decision on #19 (the conformance suite's `dns-rebinding-protection`):
    /// a page served from callgate's own loopback origin, on the port
    /// `serve` bound, may reach it, in each of its three forms. Every other
    /// `Origin` is refused: look-alike hosts, another port, another scheme,
    /// another loopback address. The `Host` must still be loopback.
    #[tokio::test]
    async fn exp_001_http_accepts_only_its_own_loopback_origins() {
        let server = FrontEnd::default()
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");
        let port: u16 = server
            .url()
            .strip_prefix("http://127.0.0.1:")
            .and_then(|rest| rest.strip_suffix(HTTP_PATH))
            .and_then(|port| port.parse().ok())
            .expect("a loopback URL with a port");
        let other = if port == u16::MAX { port - 1 } else { port + 1 };
        let host = format!("127.0.0.1:{port}");

        let mut wrong = Vec::new();
        for origin in [
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
            format!("http://[::1]:{port}"),
        ] {
            let status = status_from(&server, &host, &origin).await;
            if status != 200 {
                wrong.push(format!("{origin}: {status}, not accepted"));
            }
            // Its own origin from a page whose Host is not loopback: a
            // rebinding page.
            let status = status_from(&server, &format!("attacker.example:{port}"), &origin).await;
            if status != 403 {
                wrong.push(format!(
                    "{origin} with a foreign Host: {status}, not refused"
                ));
            }
        }
        for origin in [
            format!("http://127.0.0.1.evil.example:{port}"),
            format!("http://localhost.evil.example:{port}"),
            format!("http://evil.example:{port}"),
            format!("http://127.0.0.1:{other}"),
            format!("http://localhost:{other}"),
            format!("http://[::1]:{other}"),
            "http://127.0.0.1".to_owned(),
            "http://localhost".to_owned(),
            format!("https://127.0.0.1:{port}"),
            format!("https://localhost:{port}"),
            format!("http://127.0.0.2:{port}"),
            format!("http://0.0.0.0:{port}"),
            "null".to_owned(),
        ] {
            let status = status_from(&server, &host, &origin).await;
            if status != 403 {
                wrong.push(format!("{origin}: {status}, not refused"));
            }
        }
        server.shutdown().await.expect("shutdown");
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn exp_001_the_front_end_is_callgate_and_exposes_only_its_tools() {
        let front = FrontEnd::default();
        assert_eq!(front.get_info().server_info.name, "callgate");
        assert!(front.get_tool("github.get_issue").is_none());
    }

    #[test]
    fn exe_004_a_call_knows_its_session() {
        let mut extensions = rmcp::model::Extensions::new();
        assert_eq!(session_of(&extensions), Some(Session::Stdio));
        let request = |id: Option<&str>| {
            let mut builder = http::Request::builder().uri("/mcp");
            if let Some(id) = id {
                builder = builder.header("Mcp-Session-Id", id);
            }
            builder.body(()).expect("request").into_parts().0
        };
        extensions.insert(request(Some("3f1c")));
        assert_eq!(session_of(&extensions), Some(Session::Http("3f1c".into())));
        for stateless in [None, Some(""), Some(&*"s".repeat(129))] {
            extensions.insert(request(stateless));
            assert_eq!(session_of(&extensions), None, "{stateless:?}");
        }
        assert_eq!(CallContext::new().session(), None);
        assert_eq!(
            CallContext::new().with_session(Session::Stdio).session(),
            Some(&Session::Stdio)
        );
    }

    /// A client's name is its own claim: it is bounded and loses control
    /// characters before anything records it.
    #[test]
    fn exp_003_client_names_are_bounded_and_printable() {
        assert_eq!(
            CallContext::new().with_client("claude-code").client(),
            Some("claude-code")
        );
        assert_eq!(
            CallContext::new().with_client("a\nb\u{1b}[31m").client(),
            Some("ab[31m")
        );
        assert_eq!(CallContext::new().with_client(" \t ").client(), None);
        let long = "x".repeat(10_000);
        let kept = CallContext::new().with_client(&long);
        assert_eq!(kept.client().map(str::len), Some(MAX_CLIENT_NAME_CHARS));
    }

    /// #147 review: whether the name was cut is known, also when trimming
    /// leaves it shorter than the cut.
    #[test]
    fn crd_003_a_cut_client_name_says_so() {
        let exact = "x".repeat(MAX_CLIENT_NAME_CHARS);
        assert!(!CallContext::new().with_client(&exact).client_was_cut());
        let spaced = format!(" {exact}");
        let cut = CallContext::new().with_client(&spaced);
        assert!(cut.client_was_cut());
        assert_eq!(cut.client().map(str::len), Some(MAX_CLIENT_NAME_CHARS - 1));
        // Control characters are dropped before the cut, not counted.
        let controls = format!("{exact}\u{7}\u{7}");
        assert!(!CallContext::new().with_client(&controls).client_was_cut());
    }
}
