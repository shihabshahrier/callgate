//! The upstream MCP front end (EXP-001): callgate as an MCP server, over
//! stdio and Streamable HTTP. It serves 2026-07-28 clients (`server/discover`,
//! protocol metadata on every request, no session) and falls back for
//! 2025-11-25 clients (`initialize`, a session).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use axum::response::IntoResponse;
use callgate_proto::errors::{ErrorCode, ModelError};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, CompleteRequestMethod,
    CompleteRequestParams, CompleteResult, ContentBlock, Implementation, ListPromptsRequestMethod,
    ListPromptsResult, ListResourceTemplatesRequestMethod, ListResourceTemplatesResult,
    ListResourcesRequestMethod, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{NotificationContext, RequestContext, ServerInitializeError};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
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

/// The `_meta` key that names a request's conversation (GAT-005; gate.md,
/// "Taint tracking"). The client application sets it; the model cannot.
pub const CONVERSATION_META_KEY: &str = "io.callgate/conversation";

/// The HTTP header that names a request's conversation, when `_meta` does
/// not (GAT-005).
pub const CONVERSATION_HEADER: &str = "callgate-conversation";

/// Longest conversation id a client may give, in characters (ruling 3 on
/// the testability review of #209). A longer one is refused, never cut.
pub const MAX_CONVERSATION_ID_CHARS: usize = 256;

/// What a conversation id a client gives must be: 1 to 256 characters of
/// `A–Z a–z 0–9 . _ : -` (ruling 3 on the testability review of #209).
const CONVERSATION_ID_FORM: &str = "1 to 256 characters of `A-Z a-z 0-9 . _ : -`";

/// Whether `id` is a conversation id a client may give.
pub fn is_conversation_id(id: &str) -> bool {
    (1..=MAX_CONVERSATION_ID_CHARS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// The conversation a request belongs to (GAT-005, criterion 9), from the
/// first of: `_meta["io.callgate/conversation"]`, the
/// `Callgate-Conversation` header, the transport session, and an id minted
/// for the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    id: String,
    source: ConversationSource,
}

/// Where a request's conversation id came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversationSource {
    /// The client named it, in `_meta` or the header. It is the client's
    /// own text, in the form [`is_conversation_id`] checks.
    Client,
    /// The transport session's: the stdio process, or a 2025-era HTTP
    /// session. Minted once for the session.
    Session,
    /// Minted for a stateless request that named none. The request's
    /// answer returns it in `_meta["io.callgate/conversation"]`, so later
    /// requests can join the conversation by sending it back.
    Request,
}

impl Conversation {
    /// A conversation the client named, `id`, which must be in the form
    /// [`is_conversation_id`] checks.
    pub fn named(id: &str) -> Option<Self> {
        is_conversation_id(id).then(|| Self {
            id: id.to_owned(),
            source: ConversationSource::Client,
        })
    }

    /// A conversation minted for one stateless request that named none
    /// ([`ConversationSource::Request`]); `None` when the operating system
    /// gives no randomness.
    pub fn for_request() -> Option<Self> {
        Some(Self {
            id: random_id(MINTED_PREFIX)?,
            source: ConversationSource::Request,
        })
    }

    /// The conversation's id: the client's, or a minted `conv_…`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Where the id came from.
    pub fn source(&self) -> ConversationSource {
        self.source
    }
}

/// `prefix` and 128 bits from the operating system's random source, in 26
/// Crockford base32 digits: an output handle, an approval id, a minted
/// conversation id. `None` when the operating system gives no randomness.
pub fn random_id(prefix: &str) -> Option<String> {
    const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    let value = u128::from_be_bytes(bytes);
    let mut id = String::with_capacity(prefix.len() + 26);
    id.push_str(prefix);
    for digit in (0..26).rev() {
        let index = ((value >> (digit * 5)) & 0x1f) as usize;
        id.push(char::from(CROCKFORD[index]));
    }
    Some(id)
}

/// What a minted conversation id starts with.
const MINTED_PREFIX: &str = "conv_";

/// The conversation a request's `_meta` names: `Ok(None)` when it names
/// none (no key, or `null`), an error naming the key when its value is not
/// an id in the form (ruling 3 on the testability review of #209).
fn meta_conversation(value: Option<&serde_json::Value>) -> Result<Option<Conversation>, ErrorData> {
    match value {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(id)) if is_conversation_id(id) => {
            Ok(Conversation::named(id))
        }
        Some(_) => Err(ErrorData::invalid_params(
            format!(
                "`_meta[\"{CONVERSATION_META_KEY}\"]` must be a conversation id: \
                 {CONVERSATION_ID_FORM}"
            ),
            None,
        )),
    }
}

/// The conversation the `Callgate-Conversation` header of a request that
/// came over HTTP names; the HTTP layer refused any other value already
/// ([`conversation_header`]).
fn header_conversation(extensions: &rmcp::model::Extensions) -> Option<Conversation> {
    let parts = extensions.get::<http::request::Parts>()?;
    let value = parts.headers.get(CONVERSATION_HEADER)?.to_str().ok()?;
    Conversation::named(value)
}

/// Refuses, with HTTP 400 and before anything else reads it, a request
/// whose `Callgate-Conversation` header is not one conversation id in the
/// form (ruling 3 on the testability review of #209).
async fn conversation_header(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut values = request.headers().get_all(CONVERSATION_HEADER).iter();
    let refused = match (values.next(), values.next()) {
        (None, _) => false,
        (Some(value), None) => !value.to_str().is_ok_and(is_conversation_id),
        (Some(_), Some(_)) => true,
    };
    if refused {
        return (
            http::StatusCode::BAD_REQUEST,
            format!(
                "the Callgate-Conversation header must be one conversation id: \
                 {CONVERSATION_ID_FORM}\n"
            ),
        )
            .into_response();
    }
    next.run(request).await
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

/// Where a waiting call says that it gave up waiting for an approval
/// request, its run stored waiting on it: the requests' ids (#431). A note
/// means the call's answer is `approval_pending` for that request, its run
/// stored and not ended. The call notes them; the `requestState` retry that
/// finds the call kept reads them once the call has ended, and goes on with
/// the stored run rather than with the call's own answer. A call that went
/// on with its run, or that answers with its run's end, keeps its answer.
///
/// It also says when the call is suspending (#429): it gave up a wait for
/// good, so it has nothing left to wait for a person on, and it stores its
/// run and ends. A retry that drives the call waits for that end for a
/// bounded time from then on ([`StoredWaits::until_suspending`]): the bound
/// runs from the mark, not from the retry (item 2 of the review of #469).
///
/// And it says which requests the call hands with no live wait (#405): its
/// run is stored waiting on them at once, as with a short wait of 0 s, so
/// the call's `input_required` tells its client the run waits, and goes out
/// only once the call has ended, its row free to resume.
#[derive(Clone, Debug, Default)]
pub struct StoredWaits(Arc<Waits>);

/// [`StoredWaits`]'s notes and its suspending mark.
#[derive(Debug, Default)]
struct Waits {
    /// The requests the call noted.
    noted: std::sync::Mutex<Vec<String>>,
    /// The requests the call hands with no live wait (#405).
    at_once: std::sync::Mutex<Vec<String>>,
    /// When the call became suspending, on tokio's clock: set once, by the
    /// first mark, and never cleared.
    suspending: std::sync::OnceLock<tokio::time::Instant>,
    /// Wakes [`StoredWaits::until_suspending`] once the mark is set.
    marked: tokio::sync::Notify,
    /// Whether the call has its run ([`StoredWaits::has_run`]).
    has_run: std::sync::atomic::AtomicBool,
}

impl StoredWaits {
    /// The call's run was stored waiting on request `approval_id`. The call
    /// is suspending too.
    pub fn note(&self, approval_id: &str) {
        self.noted().push(approval_id.to_owned());
        self.suspending();
    }

    /// The call answers with its run's end, after all: it takes back every
    /// note, so its answer stands for the retry that finds it (A of the
    /// rulings on the tester's list for #431). It is still suspending: it
    /// ends now.
    pub fn ended(&self) {
        self.noted().clear();
    }

    /// Whether the call noted that its run was stored waiting on request
    /// `approval_id`.
    pub fn on(&self, approval_id: &str) -> bool {
        self.noted().iter().any(|noted| noted == approval_id)
    }

    /// Says whether the call has its run: it is the run's first call, or it
    /// claimed the run and goes on with it. A call that found the run in
    /// another's hands, or left it to another, has not (#429).
    pub fn set_has_run(&self, has_run: bool) {
        self.0
            .has_run
            .store(has_run, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the call has its run ([`StoredWaits::set_has_run`]): of the
    /// calls that retries of one request started, its answer is the run's.
    pub fn has_run(&self) -> bool {
        self.0.has_run.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The call gave up a wait for good: it stores its run and ends, with
    /// nothing left to wait for a person on (#429). The first mark's time
    /// is kept; a later mark changes nothing.
    pub fn suspending(&self) {
        let _ = self.0.suspending.set(tokio::time::Instant::now());
        self.0.marked.notify_waiters();
    }

    /// When the call became suspending ([`StoredWaits::suspending`]), if it
    /// has.
    pub fn suspending_since(&self) -> Option<tokio::time::Instant> {
        self.0.suspending.get().copied()
    }

    /// Resolves once the call is suspending ([`StoredWaits::suspending`]),
    /// at once if it is already, with when it became so.
    pub async fn until_suspending(&self) -> tokio::time::Instant {
        loop {
            let marked = self.0.marked.notified();
            tokio::pin!(marked);
            // Registered before the mark is read, so a mark set in between
            // still wakes it.
            marked.as_mut().enable();
            if let Some(since) = self.suspending_since() {
                return since;
            }
            marked.await;
        }
    }

    /// The call hands request `approval_id` with no live wait: its run is
    /// stored waiting on it at once (#405). Noted before the request is
    /// handed.
    pub fn at_once(&self, approval_id: &str) {
        self.0
            .at_once
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(approval_id.to_owned());
    }

    /// Whether the call hands request `approval_id` with no live wait.
    pub fn stores_at_once(&self, approval_id: &str) -> bool {
        self.0
            .at_once
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .any(|noted| noted == approval_id)
    }

    fn noted(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.0
            .noted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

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
    /// Where the call says its run was stored waiting (#431).
    stored_waits: Option<StoredWaits>,
    /// The client's span (`_meta.traceparent`), parsed strictly (JRN-006).
    trace: Option<callgate_proto::trace::SpanContext>,
    /// The conversation the request belongs to (GAT-005).
    conversation: Option<Conversation>,
    /// Cancelled when the call has ended for its client: the client
    /// cancelled it, its session ended, or callgate is stopping (#350).
    ended: Option<CancellationToken>,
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
            .field("conversation", &self.conversation)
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

    /// A request in `conversation` (GAT-005).
    pub fn with_conversation(mut self, conversation: Conversation) -> Self {
        self.conversation = Some(conversation);
        self
    }

    /// The conversation the request belongs to. The front end gives every
    /// request one; `None` only for a context built outside it.
    pub fn conversation(&self) -> Option<&Conversation> {
        self.conversation.as_ref()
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

    /// A call whose end for its client `ended` says: rmcp cancels it when
    /// the client cancels the call (`notifications/cancelled`), when the
    /// session ends, and when the server stops, and also once the call
    /// has answered. It never ends the call itself (#350).
    pub fn with_ended(mut self, ended: CancellationToken) -> Self {
        self.ended = Some(ended);
        self
    }

    /// Resolves once the call has ended for its client (see
    /// [`with_ended`](Self::with_ended)); `None` when nothing says.
    pub fn ended(&self) -> Option<std::pin::Pin<Box<dyn Future<Output = ()> + Send>>> {
        self.ended
            .clone()
            .map(|ended| Box::pin(ended.cancelled_owned()) as _)
    }

    /// Whether the call has ended for its client by now (see
    /// [`with_ended`](Self::with_ended)).
    pub fn has_ended(&self) -> bool {
        self.ended
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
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

    /// A call that says in `waits` when it gives up waiting with its run
    /// stored (#431).
    pub fn with_stored_waits(mut self, waits: StoredWaits) -> Self {
        self.stored_waits = Some(waits);
        self
    }

    /// Where the call says its run was stored waiting, when someone reads
    /// it.
    pub fn stored_waits(&self) -> Option<&StoredWaits> {
        self.stored_waits.as_ref()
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

/// The session a request that came in with `extensions` names: the stdio
/// connection when it did not come over HTTP, or the one its header gives.
/// Whether an HTTP request has the session it names is
/// [`FrontEnd::session`]'s to say.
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

    /// The `instructions` a client gets when it connects (DX-004). The
    /// default gives none.
    fn instructions(&self) -> Option<&str> {
        None
    }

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

    /// Activity in `from`'s conversation (GAT-005, the decision on #134):
    /// the front end reports every request and notification it takes,
    /// before it answers a request. The default does nothing.
    async fn activity(&self, _from: &CallContext) {}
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
    /// The transport session's conversation id, minted when first needed
    /// (GAT-005): the stdio process's, or one 2025-era HTTP session's,
    /// since rmcp makes a front end for each session
    /// ([`FrontEnd::for_session`]).
    session_conversation: Arc<OnceLock<String>>,
    /// Whether this front end was initialized: see [`FrontEnd::session`].
    initialized: Arc<AtomicBool>,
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
        Self {
            surface,
            session_conversation: Arc::default(),
            initialized: Arc::default(),
        }
    }

    /// The front end of one new HTTP session, or of one stateless request:
    /// the same surface, a conversation of its own.
    fn for_session(&self) -> Self {
        Self::with_surface(self.surface.clone())
    }

    /// The session of a request that came in with `extensions`. An HTTP
    /// request has one only when rmcp routed it to one, whatever
    /// `Mcp-Session-Id` it carries: a 2026-07-28 request has none (#815).
    /// rmcp's routing reads the request's `_meta`, its method and its
    /// headers, and is not made again here. Each of its sessions, a restored
    /// one too, starts with an `initialize` on the front end made for it,
    /// and a request served without one gets a new front end that never
    /// sees any ([`FrontEnd::for_session`]).
    fn session(&self, extensions: &rmcp::model::Extensions) -> Option<Session> {
        session_of(extensions).filter(|session| {
            *session == Session::Stdio || self.initialized.load(Ordering::Acquire)
        })
    }

    /// The conversation of a request with `meta` (its `_meta`'s
    /// conversation value) that came in with `extensions` (GAT-005,
    /// criterion 9): `_meta`, then the header, then the transport session,
    /// then an id minted for this request.
    fn conversation(
        &self,
        meta: Option<&serde_json::Value>,
        extensions: &rmcp::model::Extensions,
    ) -> Result<Conversation, ErrorData> {
        if let Some(named) = meta_conversation(meta)? {
            return Ok(named);
        }
        if let Some(named) = header_conversation(extensions) {
            return Ok(named);
        }
        let no_randomness = || {
            ErrorData::internal_error("no operating-system randomness for a conversation id", None)
        };
        if self.session(extensions).is_some() {
            let id = match self.session_conversation.get() {
                Some(id) => id.clone(),
                None => {
                    let minted = random_id(MINTED_PREFIX).ok_or_else(no_randomness)?;
                    self.session_conversation.get_or_init(|| minted).clone()
                }
            };
            return Ok(Conversation {
                id,
                source: ConversationSource::Session,
            });
        }
        Conversation::for_request().ok_or_else(no_randomness)
    }

    /// What the front end knows of a request with `meta` and `extensions`
    /// before its method's own parameters: its session and conversation.
    /// The request is activity in its conversation, reported before it is
    /// answered. A conversation id outside its form refuses the request
    /// (`-32602`) before any work.
    async fn request(
        &self,
        meta: &serde_json::Map<String, serde_json::Value>,
        extensions: &rmcp::model::Extensions,
    ) -> Result<CallContext, ErrorData> {
        let mut from = CallContext::new()
            .with_conversation(self.conversation(meta.get(CONVERSATION_META_KEY), extensions)?);
        if let Some(session) = self.session(extensions) {
            from = from.with_session(session);
        }
        self.surface.activity(&from).await;
        Ok(from)
    }

    /// A notification is activity in its conversation too. It has no answer
    /// to refuse it with, so an id outside its form, or none in a request
    /// with no session, reports nothing.
    async fn notified(&self, context: &NotificationContext<RoleServer>) {
        let meta = meta_conversation(context.meta.0.get(CONVERSATION_META_KEY))
            .ok()
            .flatten()
            .or_else(|| header_conversation(&context.extensions));
        let conversation = match meta {
            Some(named) => Some(named),
            None if self.session(&context.extensions).is_some() => {
                self.conversation(None, &context.extensions).ok()
            }
            None => None,
        };
        if let Some(conversation) = conversation {
            let mut from = CallContext::new().with_conversation(conversation);
            if let Some(session) = self.session(&context.extensions) {
                from = from.with_session(session);
            }
            self.surface.activity(&from).await;
        }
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
        // A client's message that repeats a key, or has one serde_json keeps
        // for itself, is refused and answered before rmcp reads it (#336,
        // #588).
        let session = self.serve(crate::keys::stdio(tokio::io::stdin(), stdout));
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
        // A `JoinError`'s own text carries a panicked task's payload, which
        // the panic hook never redacts (#43, #385): only whether it panicked.
        ended.map_err(|error| {
            FrontEndError(format!(
                "stdio session: {}",
                callgate_proto::text::join_error_text(error.is_panic())
            ))
        })?;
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
                // One front end, so one conversation, per session (GAT-005).
                move || Ok(front.for_session()),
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
        // The repeated-key scan is the outer layer: it runs first, before
        // anything reads the body or its headers (TRU-003, #336).
        let router = axum::Router::new()
            .nest_service(HTTP_PATH, service)
            .layer(axum::middleware::from_fn(conversation_header))
            .layer(axum::middleware::from_fn_with_state(
                bound.port(),
                refuse_repeated_keys,
            ));
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            crate::test_hooks::panic_member_if_asked("http-listener");
            axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await
        });
        // Its end is watched, never awaited on the handle, so `serve`'s set
        // learns it (#385, row 3) and `shutdown` still reports it.
        let (sender, ended) = tokio::sync::watch::channel(None);
        tokio::spawn(async move {
            let joined = task.await;
            let panicked = joined.as_ref().is_err_and(tokio::task::JoinError::is_panic);
            sender.send_replace(Some((panicked, http_ended(joined))));
        });
        Ok(HttpFrontEnd {
            url: format!("http://{bound}{HTTP_PATH}"),
            cancel,
            ended,
        })
    }
}

/// The front end answers what it declares (EXP-001; the MCP conformance
/// suite, #19): tools. It forwards no prompts or resources in Phase 1
/// (#16), so their methods are not found, as for any capability a server
/// does not declare.
impl ServerHandler for FrontEnd {
    fn get_info(&self) -> ServerConfig {
        let info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("callgate", env!("CARGO_PKG_VERSION")));
        match self.surface.instructions() {
            Some(instructions) => info.with_instructions(instructions),
            None => info,
        }
    }

    /// rmcp's own answer to the handshake, which starts a session: every
    /// request after it on this front end is that session's.
    async fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<rmcp::model::InitializeResult, ErrorData> {
        self.initialized.store(true, Ordering::Release);
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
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
        context: RequestContext<RoleServer>,
    ) -> Result<(), ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Ok(())
    }

    /// Any request is activity in its conversation (GAT-005, the decision
    /// on #134), a ping included.
    async fn ping(&self, context: RequestContext<RoleServer>) -> Result<(), ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Ok(())
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Err(ErrorData::method_not_found::<ListPromptsRequestMethod>())
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Err(ErrorData::method_not_found::<ListResourcesRequestMethod>())
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Err(ErrorData::method_not_found::<
            ListResourceTemplatesRequestMethod,
        >())
    }

    /// `completion/complete` is not a method `serve` has: it declares no
    /// `completions` and passes on no server's, as with resources and
    /// prompts (#381, the architect's ruling 8110163100). rmcp's default
    /// answers an empty result, which would tell a client that a completion
    /// was looked for.
    async fn complete(
        &self,
        _request: CompleteRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CompleteResult, ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Err(ErrorData::method_not_found::<CompleteRequestMethod>())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        self.request(&context.meta.0, &context.extensions).await?;
        Ok(ListToolsResult::with_all_items(
            self.surface.list_tools().await?,
        ))
    }

    async fn on_cancelled(
        &self,
        _notification: rmcp::model::CancelledNotificationParam,
        context: NotificationContext<RoleServer>,
    ) {
        self.notified(&context).await;
    }

    async fn on_progress(
        &self,
        _notification: rmcp::model::ProgressNotificationParam,
        context: NotificationContext<RoleServer>,
    ) {
        self.notified(&context).await;
    }

    async fn on_initialized(&self, context: NotificationContext<RoleServer>) {
        tracing::info!("client initialized");
        self.notified(&context).await;
    }

    async fn on_roots_list_changed(&self, context: NotificationContext<RoleServer>) {
        self.notified(&context).await;
    }

    async fn on_custom_notification(
        &self,
        _notification: rmcp::model::CustomNotification,
        context: NotificationContext<RoleServer>,
    ) {
        self.notified(&context).await;
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.surface.tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        // Its session and conversation; a conversation id outside its form
        // refuses the call before any work (GAT-005).
        let mut from = self.request(&context.meta.0, &context.extensions).await?;
        // Who the client is, and whether it can be asked for an approval
        // (APP-005), by one rule for every transport and revision (#301).
        let peer_info = context.peer.peer_info();
        let client = resolve_client(peer_info.as_deref(), &context.meta);
        from = from.with_ended(context.ct.clone());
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
    /// The server task's end, once it has: whether it panicked, and how
    /// `shutdown` reports it.
    ended: tokio::sync::watch::Receiver<Option<(bool, Result<(), FrontEndError>)>>,
}

impl HttpFrontEnd {
    /// The endpoint's URL, for example `http://127.0.0.1:41234/mcp`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Stops accepting requests, ends every session and waits for the
    /// server to finish.
    pub async fn shutdown(mut self) -> Result<(), FrontEndError> {
        self.cancel.cancel();
        match self.ended.wait_for(Option::is_some).await {
            Ok(ended) => ended.as_ref().map_or(Ok(()), |(_, said)| said.clone()),
            Err(_) => Err(FrontEndError("HTTP server task: it ended early".to_owned())),
        }
    }

    /// The server task's end: `true` when it panicked. A member of
    /// `serve`'s set (#385, row 3): its end before the stop ends `serve`.
    pub fn ended(&self) -> impl Future<Output = bool> + Send + 'static {
        let mut ended = self.ended.clone();
        async move {
            match ended.wait_for(Option::is_some).await {
                Ok(ended) => ended.as_ref().is_some_and(|(panicked, _)| *panicked),
                Err(_) => false,
            }
        }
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

/// A client's POST whose JSON repeats a key in one of its objects, has a key
/// serde_json keeps for itself (#588), nests too deep, or, as rmcp parses
/// it, holds a number its field cannot hold (#742), is refused as an
/// invalid request (`-32600`, HTTP 400) before rmcp reads it, and nothing of
/// it reaches a server (TRU-003, the ruling on #336). The `Host` and `Origin`
/// are checked first, as rmcp checks them, so no web page the Origin check
/// stops reaches the scan, and the body is read only up to rmcp's 4 MiB bound
/// (F5 of the architect's review of #339); one over it is refused as a parse
/// error (`-32700`, HTTP 413). The refusal's id is the message's top-level id
/// as the scan read it: none when there is more than one, or the message is
/// an answer (F6, F7). The first refusal is logged at `warn`.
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
            None,
            -32700,
            "callgate refused the message: it is over the 4 MiB bound on one request".to_owned(),
        );
    };
    let mut scan = crate::keys::KeyScan::new();
    for &byte in bytes.iter() {
        scan.byte(byte);
    }
    // TRU-003 (#742): what the scan passes is parsed as rmcp's service
    // parses it, and a float that is not finite there refuses it as the scan
    // would. The service parses the same bytes again; this parse is only
    // looked at.
    let refused = scan.refused().cloned().or_else(|| {
        serde_json::from_slice::<rmcp::model::ClientJsonRpcMessage>(&bytes)
            .ok()
            .and_then(|message| crate::parsed_refusal(&message))
    });
    if let Some(refused) = refused {
        if LOGGED.swap(true, Ordering::Relaxed) {
            tracing::debug!("another client message was refused");
        } else {
            tracing::warn!(
                refused = %refused.named(None),
                "a client message was refused: {}; later ones are logged at debug",
                refused.reason(None)
            );
        }
        let id = scan.has_method().then(|| scan.top_level_id()).flatten();
        return refusal(
            axum::http::StatusCode::BAD_REQUEST,
            id,
            -32600,
            refused.told(),
        );
    }
    next.run(axum::extract::Request::from_parts(
        parts,
        axum::body::Body::from(bytes),
    ))
    .await
}

/// A JSON-RPC error for request `id`, with `status`. An id that cannot be
/// told is left out: MCP's schema has `id?: string | number`, so `null` is
/// no id there.
fn refusal(
    status: axum::http::StatusCode,
    id: Option<rmcp::model::RequestId>,
    code: i64,
    message: String,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let mut body = serde_json::json!({
        "jsonrpc": "2.0",
        "error": {"code": code, "message": message},
    });
    if let Some(id) = id {
        body["id"] = serde_json::json!(id);
    }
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

    use super::StoredWaits;

    /// #429: a retry's bound starts once the call is suspending. The wait
    /// for it resolves on the mark, at once when it is set already, with the
    /// first mark's time, which a later mark keeps; on a note too, and a
    /// note taken back leaves the call suspending.
    #[tokio::test]
    async fn app_002_until_suspending_resolves_once_the_call_is_suspending() {
        let short = std::time::Duration::from_millis(50);
        let waits = StoredWaits::default();
        let waiting = tokio::spawn({
            let waits = waits.clone();
            async move { waits.until_suspending().await }
        });
        tokio::time::sleep(short).await;
        assert!(!waiting.is_finished(), "resolved before the mark");
        waits.suspending();
        tokio::time::timeout(std::time::Duration::from_secs(5), waiting)
            .await
            .expect("the mark wakes the wait")
            .expect("the wait's task");
        let since = tokio::time::timeout(short, waits.until_suspending())
            .await
            .expect("at once once marked");
        // The bound runs from the first mark (item 2 of the review of
        // #469): a later mark, as a note makes, keeps its time.
        tokio::time::sleep(short).await;
        waits.note("ap_0");
        assert_eq!(
            waits.suspending_since(),
            Some(since),
            "a later mark moved it"
        );

        let noted = StoredWaits::default();
        assert!(
            tokio::time::timeout(short, noted.until_suspending())
                .await
                .is_err(),
            "a call with no mark is not suspending"
        );
        noted.note("ap_1");
        assert!(noted.on("ap_1"));
        noted.ended();
        assert!(!noted.on("ap_1"));
        tokio::time::timeout(short, noted.until_suspending())
            .await
            .expect("a note marks the call, and taking it back keeps the mark");
    }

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
        // callgate's own text, without the client's key (#588).
        assert_eq!(
            answer["error"]["message"],
            "callgate refused the message: it repeats a key in one of its objects, so it reads two ways",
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
        assert_eq!(answer.get("id"), None, "{answer}");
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

    /// TRU-003 (#742): the HTTP front end refuses a client's POST with a
    /// number its 32-bit float field cannot hold (`1e39`, which would read
    /// as infinity and be written back as `null`), as it refuses a repeated
    /// key: an invalid request, with callgate's own text, before the service
    /// behind it sees it. A number that narrows to a finite one passes.
    #[tokio::test]
    async fn tru_003_the_http_front_end_refuses_a_number_its_float_cannot_hold() {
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
        let post = |body: String| {
            client
                .post(format!("http://{address}/mcp"))
                .header("content-type", "application/json")
                .body(body)
                .send()
        };
        let answer = |priority: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"model":"m","role":"assistant","content":{{"type":"text","text":"t","annotations":{{"priority":{priority}}}}}}}}}"#
            )
        };
        let refused = post(answer("1e39")).await.expect("post");
        assert_eq!(refused.status(), 400);
        let refusal: serde_json::Value = refused.json().await.expect("json");
        assert_eq!(refusal["error"]["code"], -32600, "{refusal}");
        assert_eq!(
            refusal["error"]["message"],
            "callgate refused the message: it holds a number its field cannot hold, which would \
             read as infinity",
            "{refusal}"
        );
        // An answer: its id is not guessed (F7 of the review of #339).
        assert_eq!(refusal.get("id"), None, "{refusal}");
        let finite = answer("1e38");
        let passed = post(finite.clone()).await.expect("post");
        assert_eq!(passed.status(), 200);
        assert_eq!(
            passed.text().await.expect("text"),
            format!("passed {finite}")
        );
        server.abort();
    }

    /// GAT-005, ruling 3 on the testability review of #209: a client's
    /// conversation id is 1 to 256 characters of `A–Z a–z 0–9 . _ : -`;
    /// `_meta` without one, or with `null`, names none, and anything else is
    /// refused naming the key.
    #[test]
    fn gat_005_a_clients_conversation_id_is_read_strictly() {
        for id in [
            "a",
            "Az09._:-",
            &"x".repeat(256),
            "conv_7Q3M0V9K2T8H5X1D4B6N2P0RJA",
        ] {
            let named = meta_conversation(Some(&serde_json::json!(id)))
                .expect("valid")
                .expect("named");
            assert_eq!(
                (named.id(), named.source()),
                (id, ConversationSource::Client)
            );
        }
        assert_eq!(meta_conversation(None), Ok(None));
        assert_eq!(meta_conversation(Some(&serde_json::Value::Null)), Ok(None));
        for wrong in [
            serde_json::json!(""),
            serde_json::json!("x".repeat(257)),
            serde_json::json!("a b"),
            serde_json::json!("a/b"),
            serde_json::json!("caf\u{e9}"),
            serde_json::json!("\u{212a}"),
            serde_json::json!(7),
            serde_json::json!(["a"]),
            serde_json::json!({"id": "a"}),
            serde_json::json!(true),
        ] {
            let error = meta_conversation(Some(&wrong)).expect_err("refused");
            assert_eq!(error.code.0, -32602, "{wrong}");
            assert!(error.message.contains(CONVERSATION_META_KEY), "{wrong}");
        }
    }

    proptest::proptest! {
        /// Whatever string a client sends, it is taken exactly when it is in
        /// the form, and taken as it is: never cut, folded or trimmed.
        #[test]
        fn gat_005_any_string_is_taken_exactly_when_it_is_in_the_form(id in "\\PC{0,300}") {
            let in_form = !id.is_empty()
                && id.chars().count() <= MAX_CONVERSATION_ID_CHARS
                && id.chars().all(|c| c.is_ascii_alphanumeric() || ".-_:".contains(c));
            match meta_conversation(Some(&serde_json::json!(id))) {
                Ok(Some(named)) => {
                    proptest::prop_assert!(in_form);
                    proptest::prop_assert_eq!(named.id(), id.as_str());
                }
                Ok(None) => proptest::prop_assert!(false, "a string always names or fails"),
                Err(_) => proptest::prop_assert!(!in_form),
            }
        }
    }

    /// Minted ids are `conv_` and 26 Crockford base32 characters, and
    /// differ.
    #[test]
    fn gat_005_minted_conversation_ids_are_random_crockford() {
        let one = random_id(MINTED_PREFIX).expect("randomness");
        let two = random_id(MINTED_PREFIX).expect("randomness");
        assert_ne!(one, two);
        for id in [&one, &two] {
            let rest = id.strip_prefix("conv_").expect("prefix");
            assert_eq!(rest.len(), 26, "{id}");
            assert!(
                rest.chars()
                    .all(|c| c.is_ascii_digit() || (c.is_ascii_uppercase() && !"ILOU".contains(c))),
                "{id}"
            );
        }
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

    /// What each request and notification said of its session, and where its
    /// conversation came from.
    #[derive(Debug, Default)]
    struct Seen(std::sync::Mutex<Vec<(Option<Session>, Option<ConversationSource>)>>);

    #[async_trait]
    impl Surface for Seen {
        async fn list_tools(&self) -> Result<Vec<Tool>, ErrorData> {
            Ok(Vec::new())
        }

        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            _from: &CallContext,
        ) -> Result<CallToolResponse, ErrorData> {
            Err(ErrorData::invalid_request("no tools", None))
        }

        async fn activity(&self, from: &CallContext) {
            self.0.lock().expect("seen").push((
                from.session().cloned(),
                from.conversation().map(Conversation::source),
            ));
        }
    }

    /// #815 (8275719919), rows 4 and 5: a request has an HTTP session only
    /// when rmcp routed it to one. A 2026-07-28 request is served with no
    /// session, so an `Mcp-Session-Id` it carries is ignored, also one that
    /// names a live session: the same answer, no session, and a
    /// conversation minted for the request. A 2025-11-25 session's requests
    /// and notifications keep their session.
    #[tokio::test]
    async fn exe_004_815_only_a_request_routed_to_a_session_has_one() {
        let seen = Arc::new(Seen::default());
        let front = FrontEnd::with_surface(seen.clone())
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");
        let client = reqwest::Client::new();
        let post = async |revision: &str, id: Option<&str>, body: serde_json::Value| {
            let mut request = client
                .post(front.url())
                .header("content-type", "application/json")
                .header("accept", "application/json, text/event-stream")
                .header("mcp-protocol-version", revision)
                .header("mcp-method", body["method"].as_str().expect("a method"))
                .body(body.to_string());
            if let Some(id) = id {
                request = request.header("mcp-session-id", id);
            }
            let answer = request.send().await.expect("post");
            let session = answer.headers().get("mcp-session-id").cloned();
            let status = answer.status().as_u16();
            (status, session, answer.text().await.expect("an answer"))
        };
        let take = || std::mem::take(&mut *seen.0.lock().expect("seen"));

        let (status, session, answer) = post(
            "2025-11-25",
            None,
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "raw", "version": "1"}}}),
        )
        .await;
        assert_eq!(status, 200, "{answer}");
        let id = session.expect("a session id");
        let id = id.to_str().expect("text");
        let started = serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let (status, _, answer) = post("2025-11-25", Some(id), started).await;
        assert_eq!(status, 202, "{answer}");
        let list = serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
        for _ in 0..2 {
            let (status, _, answer) = post("2025-11-25", Some(id), list.clone()).await;
            assert_eq!(status, 200, "{answer}");
        }
        let of_session = (
            Some(Session::Http(id.to_owned())),
            Some(ConversationSource::Session),
        );
        let came = take();
        assert!(came.len() >= 2, "{came:?}");
        assert!(came.iter().all(|one| *one == of_session), "{came:?}");

        let stateless = serde_json::json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list",
            "params": {"_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientInfo": {"name": "raw", "version": "1"},
                "io.modelcontextprotocol/clientCapabilities": {}}}});
        // The id minted for the request is its own each time.
        let but_the_minted = |answer: &str| {
            let (before, rest) = answer.split_once("conv_").unwrap_or((answer, ""));
            let rest = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
            format!("{before}{rest}")
        };
        let (status, _, plain) = post("2026-07-28", None, stateless.clone()).await;
        assert_eq!(status, 200, "{plain}");
        for named in [id, "3f1c"] {
            let (status, session, answer) =
                post("2026-07-28", Some(named), stateless.clone()).await;
            assert_eq!(status, 200, "{named}: {answer}");
            assert_eq!(session, None, "{named}");
            assert_eq!(but_the_minted(&answer), but_the_minted(&plain), "{named}");
        }
        assert_eq!(take(), vec![(None, Some(ConversationSource::Request)); 3]);
        front.shutdown().await.expect("shut down");
    }

    /// #453, criterion 5 of the architect's 8013890575, as it is: a client's
    /// POST whose body is not JSON (text, a byte that is not UTF-8 after a
    /// readable `id`, JSON cut short) is refused at once by rmcp's service
    /// behind the front end, with HTTP 415 and rmcp's own text, and reaches
    /// no server. It is not dropped and does not wait. (On stdio such a line
    /// gets `-32700` with `id: null`: `keys::tests`.)
    #[tokio::test]
    async fn tru_002_a_client_post_that_is_not_json_is_refused_at_once() {
        let front = FrontEnd::new(Vec::new())
            .serve_http("127.0.0.1:0".parse().expect("an address"))
            .await
            .expect("serve");
        let client = reqwest::Client::new();
        for body in [
            &b"hello, callgate"[..],
            b"{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"ping\",\"x\":\"\xff\"}",
            b"{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/li",
        ] {
            let answer = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client
                    .post(front.url())
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(body.to_vec())
                    .send(),
            )
            .await
            .expect("at once")
            .expect("post");
            assert_eq!(answer.status(), 415, "{:?}", String::from_utf8_lossy(body));
        }
        front.shutdown().await.expect("shut down");
    }
}
