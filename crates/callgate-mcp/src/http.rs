//! callgate's Streamable HTTP client, over reqwest (#170).
//!
//! It does what rmcp's reqwest client does (headers, sessions, statuses,
//! `WWW-Authenticate`, redirects, the legacy discovery answer), but bounds
//! every message from the server at [`MAX_MESSAGE_BYTES`]:
//! - a JSON body, and the body of an HTTP error, is read in chunks and no
//!   further than the bound; a `Content-Length` over it is refused before
//!   any of the body is read;
//! - an SSE event over the bound is handled by [`Events`] (`sse.rs`), and
//!   the stream goes on.
//!
//! An answer over the bound is recorded in [`Oversized`] by the request's
//! id, where the request waiting for it finds it and fails at once, and is
//! replaced by an error for that id, so rmcp lets the request go. Anything
//! else over the bound (the body of a notification's POST) is dropped and
//! logged at `warn`, naming the server and the size. A request whose POST
//! is redirected to a URL `[servers]` does not admit (CON-006) ends the same
//! way, with `not_allowed`, and the connection goes on.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use futures_util::StreamExt as _;
use futures_util::stream::BoxStream;
use http::header::{ACCEPT, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use rmcp::model::{
    ClientJsonRpcMessage, ClientRequest, ErrorData, JsonRpcMessage, RequestId, ServerJsonRpcMessage,
};
use rmcp::transport::common::client_side_sse::SseRetryPolicy;
use rmcp::transport::common::http_header::{
    EVENT_STREAM_MIME_TYPE, HEADER_LAST_EVENT_ID, HEADER_MCP_PROTOCOL_VERSION, HEADER_SESSION_ID,
    JSON_MIME_TYPE,
};
use rmcp::transport::streamable_http_client::{
    AuthRequiredError, HttpStatusError, InsufficientScopeError, SseError, StreamableHttpClient,
    StreamableHttpError, StreamableHttpPostResponse,
};
use sse_stream::{Sse, SseStream};

use crate::line::{Message, Oversized, Seen, handle};
use crate::listing::MAX_MESSAGE_BYTES;
use crate::server_lists::ServerLists;
use crate::sse::{Bounded, Events, too_large};

/// Most redirects followed for one request, as rmcp's client follows.
const MAX_REDIRECTS: usize = 10;

/// Longest `Retry-After` value kept, as rmcp keeps it.
const MAX_RETRY_AFTER_BYTES: usize = 128;

/// The last redirect the `[servers]` lists refused for a server (CON-006):
/// the URL it pointed to. The connection reads it when the handshake fails,
/// to say why.
#[derive(Debug, Default)]
pub(crate) struct Refused(std::sync::Mutex<Option<String>>);

impl Refused {
    fn record(&self, url: &str) {
        *self.0.lock().unwrap_or_else(|p| p.into_inner()) = Some(url.to_owned());
    }

    /// The refused URL, if a redirect was refused.
    pub(crate) fn take(&self) -> Option<String> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// A redirect the lists refused, as reqwest's error source.
#[derive(Debug)]
struct NotAllowed(String);

/// The URL of the redirect the lists refused, when that is why `error`
/// failed the request.
fn refused_url(error: &reqwest::Error) -> Option<String> {
    let mut source = std::error::Error::source(error);
    while let Some(cause) = source {
        if let Some(NotAllowed(url)) = cause.downcast_ref::<NotAllowed>() {
            return Some(url.clone());
        }
        source = cause.source();
    }
    None
}

impl std::fmt::Display for NotAllowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "a redirect to {}, which [servers] does not allow",
            self.0
        )
    }
}

impl std::error::Error for NotAllowed {}

/// One HTTP server's client.
#[derive(Clone)]
pub(crate) struct BoundedHttp {
    client: reqwest::Client,
    /// The client as it was made: without CA roots it reaches no `https://`
    /// host (#475).
    made: crate::roots::HttpClient,
    server: Arc<str>,
    oversized: Arc<Oversized>,
    session: Arc<Session>,
    /// rmcp's retry policy for SSE responses, by which it asks for a
    /// response's events again (#453).
    retry: Arc<dyn SseRetryPolicy>,
}

/// Whether the server ended a connection's session (CON-005, #787): it
/// answered a request that carried the session's id with 404. What it offers
/// on a new session may differ, so its listing epoch moves then, and the
/// connection is used for no further request.
#[derive(Default)]
pub(crate) struct Session {
    ended: AtomicBool,
    epoch: Arc<AtomicU64>,
}

impl Session {
    /// A session of the server whose listing epoch is `epoch`.
    pub(crate) fn new(epoch: Arc<AtomicU64>) -> Self {
        Self {
            ended: AtomicBool::new(false),
            epoch,
        }
    }

    pub(crate) fn ended(&self) -> bool {
        self.ended.load(Ordering::SeqCst)
    }

    /// The server answered 404. The epoch moves once for the session,
    /// however many requests met it.
    fn end(&self) {
        if !self.ended.swap(true, Ordering::SeqCst) {
            self.epoch.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// Whether `error` is a request the server answered with 404 for its
/// session: it was not taken, on this session or another.
pub(crate) fn met_ended_session(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        error.downcast_ref::<StreamableHttpError<reqwest::Error>>(),
        Some(StreamableHttpError::SessionExpired)
    )
}

impl BoundedHttp {
    /// The client for server `server`, built as rmcp builds its default one:
    /// no idle connections kept (a body left unread would stall the next
    /// request), and same-origin 307 and 308 redirects only; with `lists`,
    /// only to a URL they admit for the server, a refusal recorded in
    /// `refused` (CON-006). `session` is told when the server ends the
    /// connection's session. `retry`: the retry policy rmcp's transport asks for
    /// SSE events again by.
    pub(crate) fn new(
        server: &str,
        oversized: Arc<Oversized>,
        lists: Option<Arc<ServerLists>>,
        refused: Arc<Refused>,
        session: Arc<Session>,
        retry: Arc<dyn SseRetryPolicy>,
    ) -> Result<Self, reqwest::Error> {
        let made = crate::roots::HttpClient::build(|| {
            reqwest::Client::builder()
                .pool_max_idle_per_host(0)
                .redirect(same_origin_redirects(
                    server.into(),
                    lists.clone(),
                    Arc::clone(&refused),
                ))
        })?;
        Ok(Self {
            client: made.client().clone(),
            made,
            server: server.into(),
            oversized,
            session,
            retry,
        })
    }

    /// Why the server at `url` cannot be reached, when it needs CA roots and
    /// the machine has none (#475).
    pub(crate) fn no_roots_for(&self, url: &str) -> Option<&str> {
        self.made.no_roots_for(url)
    }

    /// `body` over the bound, for `message`: an answer is recorded and
    /// replaced by an error for its request; anything else is logged.
    /// The answer to `message` when `body` is refused before anything parses
    /// it: it repeats a key in one of its objects, or nests too deep (#336;
    /// F4 of the architect's review of #339). A request gets an error in its
    /// place, so rmcp lets it go at once; anything else is taken as
    /// accepted. Run on every body callgate parses, a failure's JSON-RPC
    /// error too (F8). `None` when the body passes.
    fn refused_body(
        &self,
        message: &ClientJsonRpcMessage,
        body: &[u8],
        session_id: Option<String>,
    ) -> Option<StreamableHttpPostResponse> {
        let refusal = crate::keys::refusal(body)?;
        let id = match message {
            JsonRpcMessage::Request(request) => Some(request.id.clone()),
            _ => None,
        };
        handle(
            &self.server,
            &self.oversized,
            Seen::Refused {
                id: id.clone(),
                refusal,
            },
        );
        Some(match id {
            Some(id) => StreamableHttpPostResponse::Json(crate::sse::refused(id), session_id),
            None => StreamableHttpPostResponse::Accepted,
        })
    }

    fn too_large(
        &self,
        message: &ClientJsonRpcMessage,
        bytes: Option<u64>,
        session_id: Option<String>,
    ) -> StreamableHttpPostResponse {
        match message {
            JsonRpcMessage::Request(request) => {
                handle(
                    &self.server,
                    &self.oversized,
                    Seen::Answer(request.id.clone()),
                );
                StreamableHttpPostResponse::Json(too_large(request.id.clone()), session_id)
            }
            _ => {
                let bytes = bytes
                    .and_then(|bytes| usize::try_from(bytes).ok())
                    .unwrap_or(MAX_MESSAGE_BYTES + 1);
                handle(&self.server, &self.oversized, Seen::Dropped(bytes));
                StreamableHttpPostResponse::Accepted
            }
        }
    }

    /// The SSE events of `response`, each bounded: the response to the POST
    /// of `request`, or the one rmcp asked for again from event id `from`
    /// (#453).
    fn events(
        &self,
        response: reqwest::Response,
        request: Option<RequestId>,
        from: Option<String>,
    ) -> BoxStream<'static, Result<Sse, SseError>> {
        let events = Events::new(&self.server, self.oversized.clone()).resuming(
            Arc::clone(&self.retry),
            request,
            from,
        );
        fused_events(response.bytes_stream(), events)
    }
}

/// The `data` of every event callgate's own reader hands rmcp from
/// `bytes`, an HTTP server's SSE response, fed in chunks cut at `cuts`, its
/// events bounded at `bound`, polled to the end ([`fused_events`]): the
/// splitter, the scan, `sse-stream` and the fuse, as `serve` reads them.
/// For the `sse_events` fuzz target (finding 4 of the architect's
/// re-review of #339).
pub fn read_sse_events(bytes: &[u8], cuts: &[usize], bound: usize) -> Vec<String> {
    use futures_util::FutureExt as _;
    let mut chunks = Vec::new();
    let mut at = 0;
    for &cut in cuts.iter().chain(std::iter::once(&bytes.len())) {
        let cut = cut.clamp(at, bytes.len());
        if cut > at {
            chunks.push(Ok::<_, std::io::Error>(bytes::Bytes::copy_from_slice(
                &bytes[at..cut],
            )));
        }
        at = cut;
    }
    let events = Events::bounded(bound, "fuzz", Arc::new(Oversized::default()));
    let mut read = fused_events(futures_util::stream::iter(chunks), events);
    let mut data = Vec::new();
    while let Some(Some(event)) = read.next().now_or_never() {
        if let Ok(event) = event {
            data.extend(event.data);
        }
    }
    data
}

/// The SSE events of `bytes`, each bounded and scanned ([`Events`]), and
/// fused: after the first error the stream yields nothing more (finding 4
/// of the architect's re-review of #339). `sse-stream` keeps the data lines
/// of an event it failed in, so a reader that polled past the error would
/// be handed two events' data joined, which no scan read as one message.
/// rmcp 3.9.0 stops at the first error; callgate's guarantee does not rest
/// on that.
fn fused_events<E>(
    bytes: impl futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send + 'static,
    events: Events,
) -> BoxStream<'static, Result<Sse, SseError>>
where
    E: std::error::Error + Send + Sync + 'static,
{
    fused(SseStream::from_bytes_stream(Bounded::new(bytes, events)))
}

/// `events`, which yield nothing more after their first error ([`fused_events`]).
/// Since #453 [`Events`] drops an event `sse-stream` cannot read before
/// `sse-stream` sees it; the fuse stays, so the guarantee does not rest on
/// that either.
fn fused(
    events: impl futures_util::Stream<Item = Result<Sse, SseError>> + Send + 'static,
) -> BoxStream<'static, Result<Sse, SseError>> {
    events
        .scan(false, |failed, event| {
            if *failed {
                return std::future::ready(None);
            }
            *failed = event.is_err();
            std::future::ready(Some(event))
        })
        .boxed()
}

/// An HTTP server's answer body, which it controls, read no further than a
/// bound (CON-001, #170): the body, or, when it is over, how many bytes it
/// has (declared, or read so far).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoundedBody {
    /// The whole body.
    Whole(Vec<u8>),
    /// Over the bound: the declared length, or the bytes read so far.
    Over(Option<u64>),
}

impl callgate_proto::UntrustedParser for BoundedBody {}

impl BoundedBody {
    /// Reads `chunks`, a body whose `Content-Length` is `declared` when it
    /// has one, no further than `bound` bytes. A declared length over the
    /// bound is refused before any chunk is read, and a body that grows
    /// past it stops being read at the chunk that passes it. The answers
    /// read the same steps, chunk by chunk, from the network.
    pub fn read<C: AsRef<[u8]>>(
        declared: Option<u64>,
        chunks: impl IntoIterator<Item = C>,
        bound: usize,
    ) -> Self {
        let mut reading = match Reading::start(declared, bound) {
            Ok(reading) => reading,
            Err(over) => return over,
        };
        for chunk in chunks {
            if let Some(over) = reading.push(chunk.as_ref()) {
                return over;
            }
        }
        reading.finish()
    }
}

/// A body being read, chunk by chunk, no further than its bound.
struct Reading {
    body: Vec<u8>,
    bound: usize,
}

impl Reading {
    /// Starts reading a body of `declared` bytes, when it says: refused
    /// when that is over `bound`.
    fn start(declared: Option<u64>, bound: usize) -> Result<Self, BoundedBody> {
        let declared = match declared.map(usize::try_from) {
            None => None,
            Some(Ok(declared)) if declared <= bound => Some(declared),
            Some(_) => return Err(BoundedBody::Over(declared)),
        };
        Ok(Self {
            body: Vec::with_capacity(declared.unwrap_or(0)),
            bound,
        })
    }

    /// Adds `chunk`; the body is over its bound when the chunk passes it,
    /// and nothing more is read.
    fn push(&mut self, chunk: &[u8]) -> Option<BoundedBody> {
        let read = self.body.len().saturating_add(chunk.len());
        if read > self.bound {
            return Some(BoundedBody::Over(Some(read as u64)));
        }
        self.body.extend_from_slice(chunk);
        None
    }

    fn finish(self) -> BoundedBody {
        BoundedBody::Whole(self.body)
    }
}

/// Reads `response`'s body in chunks, no further than the bound on one
/// message ([`BoundedBody::read`]'s steps).
async fn read_bounded(mut response: reqwest::Response) -> Result<BoundedBody, reqwest::Error> {
    let mut reading = match Reading::start(response.content_length(), MAX_MESSAGE_BYTES) {
        Ok(reading) => reading,
        Err(over) => return Ok(over),
    };
    while let Some(chunk) = response.chunk().await? {
        // Over: the rest is not read, and the connection closes with the
        // response.
        if let Some(over) = reading.push(&chunk) {
            return Ok(over);
        }
    }
    Ok(reading.finish())
}

/// The redirect policy of rmcp's client: same-origin 307 and 308 only (they
/// keep the method and the body), at most [`MAX_REDIRECTS`]. A 301, 302 or
/// 303 is returned as it is, wherever it leads, and nothing is sent to its
/// target: it says nothing of whether the server handled the request
/// (#792). A 307 or a 308 says it did not: one to a target the server's
/// `[servers]` lists do not admit is an error, `not_allowed`, and nothing is
/// sent to it (CON-006); one to another origin is returned as it is.
fn same_origin_redirects(
    server: Arc<str>,
    lists: Option<Arc<ServerLists>>,
    refused: Arc<Refused>,
) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        let keeps_body = matches!(
            attempt.status(),
            StatusCode::TEMPORARY_REDIRECT | StatusCode::PERMANENT_REDIRECT
        );
        if !keeps_body {
            return attempt.stop();
        }
        if let Some(lists) = &lists
            && !lists.admits_url(&server, attempt.url().as_str())
        {
            let url = attempt.url().to_string();
            refused.record(&url);
            return attempt.error(NotAllowed(url));
        }
        let same_origin = attempt
            .previous()
            .first()
            .is_some_and(|original| original.origin() == attempt.url().origin());
        if !same_origin {
            attempt.stop()
        } else if attempt.previous().len() > MAX_REDIRECTS {
            attempt.error(format!("exceeded {MAX_REDIRECTS} redirects"))
        } else {
            attempt.follow()
        }
    })
}

/// Adds `custom` to `request`, refusing a header the transport sets itself
/// (`MCP-Protocol-Version` is allowed: rmcp's worker sets it through here).
fn with_custom_headers(
    mut request: reqwest::RequestBuilder,
    custom: HashMap<HeaderName, HeaderValue>,
) -> Result<reqwest::RequestBuilder, StreamableHttpError<reqwest::Error>> {
    for (name, value) in custom {
        let reserved = ["accept", HEADER_SESSION_ID, HEADER_LAST_EVENT_ID]
            .iter()
            .any(|reserved| name.as_str().eq_ignore_ascii_case(reserved));
        if reserved
            && !name
                .as_str()
                .eq_ignore_ascii_case(HEADER_MCP_PROTOCOL_VERSION)
        {
            return Err(StreamableHttpError::ReservedHeaderConflict(
                name.to_string(),
            ));
        }
        request = request.header(name, value);
    }
    Ok(request)
}

/// The `scope=` of a `WWW-Authenticate` value, quoted or not.
fn scope(header: &str) -> Option<String> {
    let at = header.to_ascii_lowercase().find("scope=")? + "scope=".len();
    let value = &header[at..];
    if let Some(quoted) = value.strip_prefix('"') {
        return quoted.find('"').map(|end| quoted[..end].to_owned());
    }
    let end = value
        .find(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .unwrap_or(value.len());
    (end > 0).then(|| value[..end].to_owned())
}

/// `AuthRequired` for a 401 with a challenge, `InsufficientScope` for a 403
/// with one, as rmcp's client reports them.
fn challenge(
    status: StatusCode,
    headers: &HeaderMap,
) -> Option<StreamableHttpError<reqwest::Error>> {
    let header = headers.get(WWW_AUTHENTICATE)?;
    let Ok(text) = header.to_str() else {
        return Some(StreamableHttpError::UnexpectedServerResponse(Cow::from(
            "invalid www-authenticate header value",
        )));
    };
    match status {
        StatusCode::UNAUTHORIZED => Some(StreamableHttpError::AuthRequired(
            AuthRequiredError::new(text.to_owned()),
        )),
        StatusCode::FORBIDDEN => Some(StreamableHttpError::InsufficientScope(
            InsufficientScopeError::new(text.to_owned(), scope(text)),
        )),
        _ => None,
    }
}

/// What stands for a failure's body that is not UTF-8: callgate's own
/// text, since the body is not read at all (finding 2 of the re-review of
/// #339). JSON is UTF-8; a lossy copy would read otherwise than the bytes
/// the key scan read.
const NOT_UTF8_BODY: &str = "a body that is not UTF-8, which callgate did not read";

/// The status and a bounded `Retry-After` of a 429 or a 5xx.
fn status_error(status: StatusCode, headers: &HeaderMap) -> Option<HttpStatusError> {
    if status != StatusCode::TOO_MANY_REQUESTS && !status.is_server_error() {
        return None;
    }
    let retry_after = headers
        .get(RETRY_AFTER)
        .filter(|value| value.as_bytes().len() <= MAX_RETRY_AFTER_BYTES)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    Some(HttpStatusError::new(status.as_u16(), retry_after))
}

/// A sessionless `server/discover` that a 2025-era server refused with a
/// 4xx, as rmcp's client reports it: the server's own JSON-RPC error when
/// the body has one, else `invalid_request`, for the discover's id, so the
/// lifecycle can fall back to `initialize`.
fn refused_discovery(
    message: &ClientJsonRpcMessage,
    session_was_attached: bool,
    status: StatusCode,
    body: &str,
) -> Option<StreamableHttpPostResponse> {
    if session_was_attached
        || !status.is_client_error()
        || matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
    {
        return None;
    }
    let JsonRpcMessage::Request(request) = message else {
        return None;
    };
    if !matches!(request.request, ClientRequest::DiscoverRequest(_)) {
        return None;
    }
    let error = match serde_json::from_str::<ServerJsonRpcMessage>(body) {
        Ok(JsonRpcMessage::Error(error)) => error.error,
        _ => ErrorData::invalid_request(
            format!("server/discover rejected with HTTP {status}: {body}"),
            None,
        ),
    };
    Some(StreamableHttpPostResponse::Json(
        ServerJsonRpcMessage::error(error, Some(request.id.clone())),
        None,
    ))
}

fn starts_with(content_type: Option<&HeaderValue>, mime: &str) -> bool {
    content_type.is_some_and(|value| value.as_bytes().starts_with(mime.as_bytes()))
}

impl StreamableHttpClient for BoundedHttp {
    type Error = reqwest::Error;

    async fn post_message(
        &self,
        uri: Arc<str>,
        message: ClientJsonRpcMessage,
        session_id: Option<Arc<str>>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<StreamableHttpPostResponse, StreamableHttpError<Self::Error>> {
        let mut request = self
            .client
            .post(uri.as_ref())
            .header(ACCEPT, [EVENT_STREAM_MIME_TYPE, JSON_MIME_TYPE].join(", "));
        if let Some(token) = auth_token {
            request = request.bearer_auth(token);
        }
        request = with_custom_headers(request, custom_headers)?;
        let session_was_attached = session_id.is_some();
        if let Some(session_id) = session_id {
            request = request.header(HEADER_SESSION_ID, session_id.as_ref());
        }
        let body = serde_json::to_vec(&message).map_err(|error| {
            StreamableHttpError::UnexpectedServerResponse(Cow::Owned(format!(
                "cannot encode the message: {error}"
            )))
        })?;
        let response = match request
            .header(CONTENT_TYPE, JSON_MIME_TYPE)
            .body(body)
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => match (refused_url(&error), &message) {
                // A request's redirect that `[servers]` refused ends that
                // request, and nothing was sent there. During the handshake,
                // the connection reads `Refused` to say why it failed.
                (Some(url), JsonRpcMessage::Request(request)) => {
                    self.oversized.refuse(request.id.clone(), &url);
                    let error = ErrorData::internal_error(
                        "the server redirected to a URL that [servers] does not allow",
                        None,
                    );
                    return Ok(StreamableHttpPostResponse::Json(
                        ServerJsonRpcMessage::error(error, Some(request.id.clone())),
                        None,
                    ));
                }
                _ => return Err(StreamableHttpError::Client(error)),
            },
        };
        let status = response.status();
        if let Some(error) = challenge(status, response.headers()) {
            return Err(error);
        }
        // A redirect that is not followed (#792) ends the request as any
        // other answer that is not a success does, below; the request
        // waiting for its answer learns first that it was a redirect, so
        // what it is told says so. Nothing was sent to its target.
        if status.is_redirection()
            && let JsonRpcMessage::Request(request) = &message
        {
            self.oversized
                .redirected(request.id.clone(), status.as_u16());
        }
        if matches!(status, StatusCode::ACCEPTED | StatusCode::NO_CONTENT) {
            return Ok(StreamableHttpPostResponse::Accepted);
        }
        if status == StatusCode::NOT_FOUND && session_was_attached {
            self.session.end();
            return Err(StreamableHttpError::SessionExpired);
        }
        let new_session = response
            .headers()
            .get(HEADER_SESSION_ID)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let content_type = response.headers().get(CONTENT_TYPE).cloned();
        // A body declared over the bound is refused from the head, whatever
        // the status, before any of it is read. Not an SSE stream: its bound
        // is per event.
        if let Some(declared) = response
            .content_length()
            .filter(|declared| *declared > MAX_MESSAGE_BYTES as u64)
            && !starts_with(content_type.as_ref(), EVENT_STREAM_MIME_TYPE)
        {
            return Ok(self.too_large(&message, Some(declared), new_session));
        }
        let is_json = starts_with(content_type.as_ref(), JSON_MIME_TYPE);
        // Rate limits and failures that are not JSON return without reading
        // the body; a JSON failure is read for its JSON-RPC error.
        let failure = match (status_error(status, response.headers()), is_json) {
            (Some(error), is_json) if !is_json || status == StatusCode::TOO_MANY_REQUESTS => {
                return Err(error.into());
            }
            (error, _) => error,
        };
        let notice = matches!(
            message,
            JsonRpcMessage::Notification(_)
                | JsonRpcMessage::Response(_)
                | JsonRpcMessage::Error(_)
        );
        // Some servers answer a notification with an empty 200.
        if status.is_success() && response.content_length() == Some(0) && notice {
            return Ok(StreamableHttpPostResponse::Accepted);
        }
        if !status.is_success() {
            let body = match read_bounded(response).await {
                Ok(BoundedBody::Whole(body)) => {
                    // Scanned before either parse below reads it (F8).
                    if let Some(refused) = self.refused_body(&message, &body, None) {
                        return Ok(refused);
                    }
                    // JSON is UTF-8, and a body that is not is not read at
                    // all: one reading of one text, never a lossy copy that
                    // reads otherwise than what was scanned (finding 2 of
                    // the re-review of #339).
                    match std::str::from_utf8(&body) {
                        Ok(text) => text.to_owned(),
                        Err(_) => NOT_UTF8_BODY.to_owned(),
                    }
                }
                Ok(BoundedBody::Over(bytes)) => return Ok(self.too_large(&message, bytes, None)),
                Err(_) => "<failed to read response body>".to_owned(),
            };
            if let Some(response) = refused_discovery(&message, session_was_attached, status, &body)
            {
                return Ok(response);
            }
            // A 401 or 403 without a challenge keeps its status.
            let auth_failure = matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
            if !auth_failure && is_json && body != NOT_UTF8_BODY {
                match serde_json::from_str::<ServerJsonRpcMessage>(&body) {
                    Ok(error @ JsonRpcMessage::Error(_)) => {
                        return Ok(StreamableHttpPostResponse::Json(error, new_session));
                    }
                    _ => tracing::warn!(
                        server = &*self.server,
                        "HTTP {status}: the body is not a JSON-RPC error"
                    ),
                }
            }
            if let Some(error) = failure {
                return Err(error.into());
            }
            return Err(StreamableHttpError::UnexpectedServerResponse(Cow::Owned(
                format!("HTTP {status}: {body}"),
            )));
        }
        if starts_with(content_type.as_ref(), EVENT_STREAM_MIME_TYPE) {
            let request = match &message {
                JsonRpcMessage::Request(request) => Some(request.id.clone()),
                _ => None,
            };
            return Ok(StreamableHttpPostResponse::Sse(
                self.events(response, request, None),
                new_session,
            ));
        }
        if !is_json {
            tracing::error!(
                server = &*self.server,
                "unexpected content type: {content_type:?}"
            );
            return Err(StreamableHttpError::UnexpectedContentType(
                content_type.map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
            ));
        }
        let body = match read_bounded(response)
            .await
            .map_err(StreamableHttpError::Client)?
        {
            BoundedBody::Whole(body) => body,
            BoundedBody::Over(bytes) => return Ok(self.too_large(&message, bytes, new_session)),
        };
        // An answer whose `result` has `cacheScope: ""`, which rmcp reads
        // as none, is recorded first, as a stdio line's is (C4 (d) of the
        // review of #275).
        let mut scan = Message::default();
        for &byte in body.iter() {
            scan.byte(byte);
        }
        if let Some(id) = scan.empty_cache_scope_answer() {
            self.oversized.empty_cache_scope(id.clone());
        }
        // A body that repeats a key, or nests too deep, is refused before
        // rmcp reads it (#336).
        if let Some(refused) = self.refused_body(&message, &body, new_session.clone()) {
            return Ok(refused);
        }
        match serde_json::from_slice::<ServerJsonRpcMessage>(&body) {
            Ok(parsed) => Ok(StreamableHttpPostResponse::Json(parsed, new_session)),
            // A notification's or an answer's POST waits for no reply.
            Err(error) if notice => {
                tracing::warn!(
                    server = &*self.server,
                    "the answer to a notification is not a JSON-RPC message ({error}); taken as \
                     accepted"
                );
                Ok(StreamableHttpPostResponse::Accepted)
            }
            Err(error) => Err(StreamableHttpError::UnexpectedServerResponse(Cow::Owned(
                format!(
                    "the answer is not a JSON-RPC message ({error}): {}",
                    String::from_utf8_lossy(&body[..body.len().min(1_024)])
                ),
            ))),
        }
    }

    async fn delete_session(
        &self,
        uri: Arc<str>,
        session: Arc<str>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<(), StreamableHttpError<Self::Error>> {
        let mut request = self.client.delete(uri.as_ref());
        if let Some(token) = auth_token {
            request = request.bearer_auth(token);
        }
        request = request.header(HEADER_SESSION_ID, session.as_ref());
        request = with_custom_headers(request, custom_headers)?;
        let response = request.send().await.map_err(StreamableHttpError::Client)?;
        if response.status() == StatusCode::METHOD_NOT_ALLOWED {
            tracing::debug!(
                server = &*self.server,
                "the server does not support deleting a session"
            );
            return Ok(());
        }
        response
            .error_for_status()
            .map_err(StreamableHttpError::Client)?;
        Ok(())
    }

    async fn get_stream(
        &self,
        uri: Arc<str>,
        session_id: Option<Arc<str>>,
        last_event_id: Option<String>,
        auth_token: Option<String>,
        custom_headers: HashMap<HeaderName, HeaderValue>,
    ) -> Result<BoxStream<'static, Result<Sse, SseError>>, StreamableHttpError<Self::Error>> {
        let mut request = self
            .client
            .get(uri.as_ref())
            .header(ACCEPT, [EVENT_STREAM_MIME_TYPE, JSON_MIME_TYPE].join(", "));
        if let Some(session_id) = session_id {
            request = request.header(HEADER_SESSION_ID, session_id.as_ref());
        }
        if let Some(last_event_id) = &last_event_id {
            request = request.header(HEADER_LAST_EVENT_ID, last_event_id);
        }
        if let Some(token) = auth_token {
            request = request.bearer_auth(token);
        }
        request = with_custom_headers(request, custom_headers)?;
        let response = request.send().await.map_err(StreamableHttpError::Client)?;
        let status = response.status();
        if status == StatusCode::METHOD_NOT_ALLOWED {
            return Err(StreamableHttpError::ServerDoesNotSupportSse);
        }
        if let Some(error) = challenge(status, response.headers()) {
            return Err(error);
        }
        if let Some(error) = status_error(status, response.headers()) {
            return Err(error.into());
        }
        let response = response
            .error_for_status()
            .map_err(StreamableHttpError::Client)?;
        let content_type = response.headers().get(CONTENT_TYPE);
        if !starts_with(content_type, EVENT_STREAM_MIME_TYPE)
            && !starts_with(content_type, JSON_MIME_TYPE)
        {
            return Err(StreamableHttpError::UnexpectedContentType(
                content_type.map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned()),
            ));
        }
        Ok(self.events(response, None, last_event_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// rmcp's retry policy for SSE responses, as callgate's transport has
    /// it.
    fn default_retry() -> Arc<dyn SseRetryPolicy> {
        rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig::with_uri(
            "http://127.0.0.1:1/mcp",
        )
        .retry_config
    }

    /// Finding 4 of the architect's re-review of #339: after `sse-stream`'s
    /// first error the stream yields nothing more, so no reader is ever
    /// handed the data of two events joined. The input is the architect's:
    /// a field line `sse-stream` fails on inside an event whose data goes on
    /// in the next one; read past the error, the two join into a message
    /// with a repeated key. Every split of it into two chunks too. Since
    /// #453, [`Events`] drops an event `sse-stream` cannot read before
    /// `sse-stream` sees it, so the fuse is tested on `sse-stream`'s own
    /// reading of the input ([`fused`]), and the input through [`Events`]
    /// hands no reader anything of it either.
    #[tokio::test]
    async fn tru_003_the_sse_stream_ends_at_its_first_error() {
        let stream = concat!(
            "data: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"k\":\"pong\",\n",
            "foo\n",
            "\n",
            "data: \"k\":\"evil\"}}\n",
            "\n",
        )
        .as_bytes();
        let mut errors = 0;
        for cut in 0..=stream.len() {
            let chunks: Vec<Result<bytes::Bytes, std::io::Error>> =
                [&stream[..cut], &stream[cut..]]
                    .into_iter()
                    .filter(|chunk| !chunk.is_empty())
                    .map(|chunk| Ok(bytes::Bytes::copy_from_slice(chunk)))
                    .collect();
            let raw: Vec<Result<bytes::Bytes, std::io::Error>> = chunks
                .iter()
                .map(|chunk| Ok(chunk.as_ref().expect("bytes").clone()))
                .collect();
            let read: Vec<Result<Sse, SseError>> = fused(SseStream::from_bytes_stream(
                futures_util::stream::iter(raw),
            ))
            .collect()
            .await;
            let events = Events::new("web", Arc::new(Oversized::default()));
            let through: Vec<Result<Sse, SseError>> =
                fused_events(futures_util::stream::iter(chunks), events)
                    .collect()
                    .await;
            for event in &through {
                let data = event
                    .as_ref()
                    .map(|event| event.data.as_deref().unwrap_or_default())
                    .unwrap_or_default();
                assert!(!data.contains("evil"), "cut {cut}: handed {data:?}");
            }
            if let Some(at) = read.iter().position(Result::is_err) {
                errors += 1;
                assert_eq!(
                    at + 1,
                    read.len(),
                    "cut {cut}: read past the error: {read:?}"
                );
            }
            for event in read.iter().flatten() {
                let data = event.data.as_deref().unwrap_or_default();
                assert!(!data.contains("evil"), "cut {cut}: handed {data:?}");
            }
        }
        assert!(
            errors > 0,
            "no cut made sse-stream fail: the input no longer tests the fuse"
        );
    }

    /// The architect's review of #171: no body is decompressed, so a
    /// compression bomb has nothing to inflate, and the bound counts the
    /// bytes as they come. reqwest asks for compression (`Accept-Encoding`)
    /// exactly when a decompression feature is on: turning one on must
    /// first make the bound apply to the decoded bytes.
    #[tokio::test]
    async fn con_001_the_http_client_asks_for_no_compression() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
        let heard = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut chunk).await.expect("read");
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..n]);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\n\r\n")
                .await;
            String::from_utf8_lossy(&head).to_lowercase()
        });
        let client = BoundedHttp::new(
            "web",
            Arc::new(Oversized::default()),
            None,
            Arc::default(),
            Arc::default(),
            default_retry(),
        )
        .expect("client");
        let notice: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}
        ))
        .expect("a notification");
        let answer = client
            .post_message(url.into(), notice, None, None, HashMap::new())
            .await
            .expect("accepted");
        assert!(matches!(answer, StreamableHttpPostResponse::Accepted));
        let head = heard.await.expect("the request");
        assert!(
            !head.contains("accept-encoding"),
            "the client asks for compression, so a body is decoded before the bound sees it:\n{head}"
        );
    }

    /// C4 (d) of the review of #275: a JSON answer whose `result` has
    /// `cacheScope: ""`, which rmcp reads as none, is recorded by its id
    /// before the answer is handed to rmcp; one with another scope is not.
    #[tokio::test]
    async fn con_005_a_json_answer_with_an_empty_cache_scope_is_recorded() {
        for (scope, recorded) in [("", true), ("private", false)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listen");
            let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
            let body = serde_json::json!({"jsonrpc": "2.0", "id": 4,
                                          "result": {"tools": [], "cacheScope": scope}})
            .to_string();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..n]);
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            });
            let oversized = Arc::new(Oversized::default());
            let client = BoundedHttp::new(
                "web",
                oversized.clone(),
                None,
                Arc::default(),
                Arc::default(),
                default_retry(),
            )
            .expect("client");
            let request: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list"}
            ))
            .expect("a request");
            let answer = client
                .post_message(url.into(), request, None, None, HashMap::new())
                .await
                .expect("answered");
            assert!(
                matches!(answer, StreamableHttpPostResponse::Json(..)),
                "{scope:?}"
            );
            assert_eq!(
                oversized.take_empty_cache_scope(&rmcp::model::RequestId::Number(4)),
                recorded,
                "cacheScope {scope:?}"
            );
        }
    }

    #[test]
    fn con_001_the_scope_of_a_challenge() {
        assert_eq!(
            scope(r#"Bearer scope="files:read files:write", error="x""#).as_deref(),
            Some("files:read files:write")
        );
        assert_eq!(
            scope("Bearer scope=read:data, x").as_deref(),
            Some("read:data")
        );
        assert_eq!(scope("Bearer realm=x"), None);
        assert_eq!(scope("Bearer scope="), None);
    }

    /// #453, criterion 5 of the architect's 8013890575, as it is: a JSON
    /// answer body that does not parse fails its request at once, before
    /// any timeout, as an answer the server sent that is not a JSON-RPC
    /// message (`server_unavailable` once the dispatcher has it). It is not
    /// dropped and does not wait. The SSE events of an answer are
    /// `sse::tests::tru_002_an_sse_event_callgate_cannot_read_ends_its_request_or_is_counted`.
    #[tokio::test]
    async fn tru_002_a_json_answer_body_that_does_not_parse_fails_its_request_at_once() {
        for body in [
            &b"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"a\":\"caf\xe9\"}}"[..],
            b"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"tools\":[",
            b"{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":tools}",
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("listen");
            let url = format!("http://{}/mcp", listener.local_addr().expect("address"));
            let body = body.to_vec();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.expect("accept");
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut chunk).await.expect("read");
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&chunk[..n]);
                }
                let mut answer = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\n\r\n",
                    body.len()
                )
                .into_bytes();
                answer.extend_from_slice(&body);
                let _ = stream.write_all(&answer).await;
            });
            let client = BoundedHttp::new(
                "web",
                Arc::new(Oversized::default()),
                None,
                Arc::new(Refused::default()),
                Arc::default(),
                default_retry(),
            )
            .expect("client");
            let request: ClientJsonRpcMessage = serde_json::from_value(serde_json::json!(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list"}
            ))
            .expect("a request");
            let answer = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client.post_message(url.into(), request, None, None, HashMap::new()),
            )
            .await
            .expect("at once");
            assert!(
                matches!(
                    answer,
                    Err(StreamableHttpError::UnexpectedServerResponse(ref text))
                        if text.starts_with("the answer is not a JSON-RPC message")
                ),
                "{answer:?}"
            );
        }
    }
}
