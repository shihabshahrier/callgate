//! Recording where requests enter a mock server, before rmcp validates them:
//! a wrapper around the pipe transport, and an axum middleware in front of the
//! Streamable HTTP endpoint. Both set each request's outcome from the response
//! the server sends back.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;

use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use rmcp::RoleServer;
use rmcp::model::{ErrorCode, GetExtensions, JsonRpcMessage, ServerJsonRpcMessage};
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use serde_json::Value;

use crate::recorder::{Channel, Outcome, Recorder, Request};

/// Largest HTTP body the recorder buffers (requests and JSON responses).
const MAX_BODY: usize = 16 * 1024 * 1024;

/// The log index of a request received on the pipe, put into the request's
/// extensions so the handler can annotate the log entry.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RecordId(pub(crate) usize);

/// For one HTTP POST: JSON-RPC id (as compact JSON text) to log index, put
/// into the HTTP request's extensions (which rmcp hands to the handler).
#[derive(Clone, Debug, Default)]
pub(crate) struct RecordIds(pub(crate) HashMap<String, usize>);

/// A request whose response has not been seen yet.
struct Pending {
    index: usize,
    initialize: bool,
}

/// Called with the number of `tools/call` requests received so far, right
/// after each one is recorded and before the server handles it.
pub(crate) type CallHook = std::sync::Arc<dyn Fn(u64) + Send + Sync>;

/// A send started by the transport itself, kept until it completes.
type PendingSend<E> = Pin<Box<dyn Future<Output = Result<(), E>> + Send>>;

/// Wraps the server end of a transport and records every message.
pub(crate) struct RecordingTransport<T: Transport<RoleServer>> {
    inner: T,
    recorder: Recorder,
    pending: HashMap<String, Pending>,
    /// The version `initialize` negotiated on this connection, for requests
    /// that carry no version of their own.
    session_protocol: Option<String>,
    calls: u64,
    on_call: Option<CallHook>,
    /// Answer as a 2025-era server does: `server/discover` is an unknown
    /// method, and no other request is served before `initialize`.
    legacy_only: bool,
    /// Stop reading when a call arrives after this many calls.
    freeze_after_calls: Option<u64>,
    /// Set once frozen. rmcp may drop a pending `receive` and call it again,
    /// so the freeze has to outlive the future that started it.
    frozen: bool,
    /// A refusal being sent. Kept here, not in the `receive` future, for the
    /// same reason: a dropped `receive` must not lose it.
    refusal: Option<PendingSend<T::Error>>,
}

impl<T: Transport<RoleServer>> RecordingTransport<T> {
    pub(crate) fn new(inner: T, recorder: Recorder, on_call: Option<CallHook>) -> Self {
        Self {
            inner,
            recorder,
            pending: HashMap::new(),
            session_protocol: None,
            calls: 0,
            on_call,
            legacy_only: false,
            freeze_after_calls: None,
            frozen: false,
            refusal: None,
        }
    }

    /// Makes the transport stop reading for good when a `tools/call` arrives
    /// after `calls` calls: the server hangs, answering nothing more.
    pub(crate) fn freeze_after_calls(mut self, calls: Option<u64>) -> Self {
        self.freeze_after_calls = calls;
        self
    }

    /// Makes the transport answer as a server written before 2026-07-28:
    /// `server/discover` gets "method not found" (`-32601`), and any other
    /// request before `initialize` has been answered, except `ping`, gets
    /// "invalid request" (`-32600`). Without this, rmcp would serve a request
    /// that carries 2026-07-28 metadata statelessly.
    pub(crate) fn legacy_only(mut self, legacy_only: bool) -> Self {
        self.legacy_only = legacy_only;
        self
    }

    fn observe_incoming(&mut self, message: &mut RxJsonRpcMessage<RoleServer>) {
        let Ok(value) = serde_json::to_value(&*message) else {
            return;
        };
        let Some(method) = value.get("method").and_then(Value::as_str) else {
            return; // a response to a server-initiated request
        };
        let params = value.get("params").cloned();
        match message {
            JsonRpcMessage::Request(request) => {
                let mut recorded = Request::from_message(method, params, false);
                recorded.protocol = requested_protocol(&recorded).or(recorded.protocol);
                if recorded.protocol.is_none() {
                    recorded.protocol = self.session_protocol.clone();
                }
                let index = self.recorder.record(recorded);
                let id = value.get("id").map(Value::to_string).unwrap_or_default();
                self.pending.insert(
                    id,
                    Pending {
                        index,
                        initialize: method == "initialize",
                    },
                );
                request.request.extensions_mut().insert(RecordId(index));
                if method == "tools/call" {
                    self.calls += 1;
                    if let Some(hook) = &self.on_call {
                        hook(self.calls);
                    }
                }
            }
            JsonRpcMessage::Notification(_) => {
                let mut recorded = Request::from_message(method, params, true);
                if recorded.protocol.is_none() {
                    recorded.protocol = self.session_protocol.clone();
                }
                self.recorder.record(recorded);
            }
            JsonRpcMessage::Response(_) | JsonRpcMessage::Error(_) => {}
        }
    }

    fn observe_outgoing(&mut self, message: &TxJsonRpcMessage<RoleServer>) {
        let Ok(value) = serde_json::to_value(message) else {
            return;
        };
        let Some(id) = value.get("id").map(Value::to_string) else {
            return;
        };
        let Some(pending) = self.pending.remove(&id) else {
            return;
        };
        let negotiated = set_outcome(&self.recorder, pending.index, pending.initialize, &value);
        if negotiated.is_some() {
            self.session_protocol = negotiated;
        }
    }
}

impl<T> Transport<RoleServer> for RecordingTransport<T>
where
    T: Transport<RoleServer>,
{
    type Error = T::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.observe_outgoing(&item);
        self.inner.send(item)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        loop {
            if self.frozen {
                std::future::pending::<()>().await;
            }
            if let Some(refusal) = self.refusal.as_mut() {
                let sent = refusal.await;
                self.refusal = None;
                if sent.is_err() {
                    return None;
                }
            }
            let mut message = self.inner.receive().await?;
            self.observe_incoming(&mut message);
            let JsonRpcMessage::Request(request) = &message else {
                return Some(message);
            };
            let method = request.request.method();
            if method == "tools/call"
                && self
                    .freeze_after_calls
                    .is_some_and(|limit| self.calls > limit)
            {
                self.frozen = true;
                continue;
            }
            let refusal = match method {
                _ if !self.legacy_only => None,
                "server/discover" => Some((ErrorCode::METHOD_NOT_FOUND, "Method not found")),
                "initialize" | "ping" => None,
                _ if self.session_protocol.is_none() => Some((
                    ErrorCode::INVALID_REQUEST,
                    "Invalid request: the server is not initialized",
                )),
                _ => None,
            };
            let Some((code, text)) = refusal else {
                return Some(message);
            };
            let refusal = ServerJsonRpcMessage::error(
                rmcp::ErrorData::new(code, text, None),
                Some(request.id.clone()),
            );
            self.observe_outgoing(&refusal);
            self.refusal = Some(Box::pin(self.inner.send(refusal)));
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.inner.close()
    }
}

/// For `initialize`, the version the client asked for.
fn requested_protocol(request: &Request) -> Option<String> {
    if request.method != "initialize" {
        return None;
    }
    request
        .params
        .as_ref()?
        .get("protocolVersion")?
        .as_str()
        .map(str::to_owned)
}

/// Sets the outcome of log entry `index` from a JSON-RPC response; for an
/// `initialize` result, also records and returns the negotiated version.
fn set_outcome(
    recorder: &Recorder,
    index: usize,
    initialize: bool,
    response: &Value,
) -> Option<String> {
    let negotiated = if initialize {
        response
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            .map(str::to_owned)
    } else {
        None
    };
    let outcome = match response.get("error") {
        Some(error) => Outcome::Error {
            code: error
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or_default(),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
        },
        None => Outcome::Result,
    };
    let protocol = negotiated.clone();
    recorder.update(index, move |r| {
        r.outcome = Some(outcome);
        if protocol.is_some() {
            r.protocol = protocol;
        }
    });
    negotiated
}

/// axum middleware: records every HTTP request to the MCP endpoint, every
/// JSON-RPC message in a POST body, and the outcome from a JSON response or
/// an error status.
pub(crate) async fn record_http(
    State(recorder): State<Recorder>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let (mut parts, body) = request.into_parts();
    let headers: BTreeMap<String, String> = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            Some((name.as_str().to_owned(), value.to_str().ok()?.to_owned()))
        })
        .collect();
    let header_protocol = headers.get("mcp-protocol-version").cloned();
    let new_request = |method: &str, params: Option<Value>, notification: bool| {
        let mut recorded = Request::from_message(method, params, notification);
        recorded.protocol = requested_protocol(&recorded)
            .or(recorded.protocol)
            .or_else(|| header_protocol.clone());
        recorded.channel = Channel::Http;
        recorded.headers = headers.clone();
        recorded
    };

    if parts.method != Method::POST {
        let index = recorder.record(new_request(&format!("HTTP {}", parts.method), None, false));
        let response = next
            .run(axum::extract::Request::from_parts(parts, body))
            .await;
        if response.status().is_success() {
            recorder.update(index, |r| r.outcome = Some(Outcome::Result));
        }
        set_status_outcome(&recorder, &[index], response.status(), "");
        return response;
    }

    let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
        let index = recorder.record(new_request("HTTP POST", None, false));
        set_status_outcome(
            &recorder,
            &[index],
            StatusCode::PAYLOAD_TOO_LARGE,
            "body too large",
        );
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let messages = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Array(items)) => items,
        Ok(item) => vec![item],
        Err(_) => Vec::new(),
    };
    let mut ids = RecordIds::default();
    let mut answered = Vec::new();
    let mut initialize = None;
    for message in &messages {
        let Some(method) = message.get("method").and_then(Value::as_str) else {
            continue; // a response to a server-initiated request
        };
        let id = message.get("id");
        let index = recorder.record(new_request(
            method,
            message.get("params").cloned(),
            id.is_none(),
        ));
        if let Some(id) = id {
            ids.0.insert(id.to_string(), index);
            answered.push(index);
            if method == "initialize" {
                initialize = Some(index);
            }
        }
    }
    if messages.is_empty() {
        // Not JSON-RPC at all; record it so the log still shows the attempt.
        answered.push(recorder.record(new_request("HTTP POST", None, false)));
    }
    parts.extensions.insert(ids.clone());

    let response = next
        .run(axum::extract::Request::from_parts(parts, Body::from(bytes)))
        .await;
    let status = response.status();
    let is_json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let is_sse = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/event-stream"));
    if is_sse {
        // Session responses come as SSE. Read the events as they pass instead
        // of buffering, because the stream may stay open.
        set_status_outcome(&recorder, &answered, status, "");
        let mut tap = SseTap {
            recorder,
            ids: ids.0,
            initialize,
            buffer: Vec::new(),
        };
        let (response_parts, response_body) = response.into_parts();
        let stream = response_body.into_data_stream().map(move |chunk| {
            if let Ok(bytes) = &chunk {
                tap.feed(bytes);
            }
            chunk
        });
        return Response::from_parts(response_parts, Body::from_stream(stream));
    }
    if !is_json {
        set_status_outcome(&recorder, &answered, status, "");
        return response;
    }
    let (response_parts, response_body) = response.into_parts();
    let response_bytes = to_bytes(response_body, MAX_BODY).await.unwrap_or_default();
    match serde_json::from_slice::<Value>(&response_bytes) {
        Ok(value) => {
            let items = match value {
                Value::Array(items) => items,
                item => vec![item],
            };
            for item in &items {
                let Some(id) = item.get("id").map(Value::to_string) else {
                    continue;
                };
                if let Some(&index) = ids.0.get(&id) {
                    set_outcome(&recorder, index, Some(index) == initialize, item);
                }
            }
            let text = String::from_utf8_lossy(&response_bytes);
            set_status_outcome(&recorder, &answered, status, &text);
        }
        Err(_) => {
            let text = String::from_utf8_lossy(&response_bytes);
            set_status_outcome(&recorder, &answered, status, &text);
        }
    }
    Response::from_parts(response_parts, Body::from(response_bytes))
}

/// axum middleware for a 2025-era-only server: a POST without a session that
/// is not `initialize` (so also `server/discover` and stateless 2026-07-28
/// requests) gets HTTP 400, worded as the TypeScript SDK words it.
pub(crate) async fn legacy_http(request: axum::extract::Request, next: Next) -> Response {
    if request.method() != Method::POST || request.headers().contains_key("mcp-session-id") {
        return next.run(request).await;
    }
    let (parts, body) = request.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_BODY).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let messages = match serde_json::from_slice::<Value>(&bytes) {
        Ok(Value::Array(items)) => items,
        Ok(item) => vec![item],
        Err(_) => Vec::new(),
    };
    let initialize = messages
        .iter()
        .any(|m| m.get("method").and_then(Value::as_str) == Some("initialize"));
    if initialize || messages.is_empty() {
        return next
            .run(axum::extract::Request::from_parts(parts, Body::from(bytes)))
            .await;
    }
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "error": {"code": -32000, "message": "Bad Request: No valid session ID provided"},
        "id": null
    });
    (
        StatusCode::BAD_REQUEST,
        [(header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

/// For requests that still have no outcome: an error from an error status.
fn set_status_outcome(recorder: &Recorder, indexes: &[usize], status: StatusCode, body: &str) {
    if status.is_success() {
        return;
    }
    for &index in indexes {
        let message: String = body.chars().take(500).collect();
        recorder.update(index, |r| {
            if r.outcome.is_none() {
                r.outcome = Some(Outcome::Error {
                    code: i64::from(status.as_u16()),
                    message,
                });
            }
        });
    }
}

/// Sets outcomes from the JSON-RPC responses in an SSE body as it streams.
struct SseTap {
    recorder: Recorder,
    ids: HashMap<String, usize>,
    initialize: Option<usize>,
    buffer: Vec<u8>,
}

impl SseTap {
    fn feed(&mut self, chunk: &[u8]) {
        self.buffer.extend_from_slice(chunk);
        while let Some((end, separator)) = event_end(&self.buffer) {
            let event: Vec<u8> = self.buffer.drain(..end + separator).collect();
            let text = String::from_utf8_lossy(&event[..end]);
            let data: Vec<&str> = text
                .lines()
                .filter_map(|line| line.strip_prefix("data:"))
                .map(|data| data.strip_prefix(' ').unwrap_or(data))
                .collect();
            let Ok(message) = serde_json::from_str::<Value>(&data.join("\n")) else {
                continue;
            };
            let Some(id) = message.get("id").map(Value::to_string) else {
                continue;
            };
            if let Some(&index) = self.ids.get(&id) {
                set_outcome(
                    &self.recorder,
                    index,
                    Some(index) == self.initialize,
                    &message,
                );
            }
        }
    }
}

/// Where the first SSE event in `buffer` ends, and the separator's length.
fn event_end(buffer: &[u8]) -> Option<(usize, usize)> {
    let lf = buffer.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    let crlf = buffer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    match (lf, crlf) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{SseTap, event_end};
    use crate::recorder::{Outcome, Recorder, Request};

    fn tap(recorder: &Recorder) -> SseTap {
        let index = recorder.record(Request::new("tools/list"));
        SseTap {
            recorder: recorder.clone(),
            ids: HashMap::from([("3".to_owned(), index)]),
            initialize: None,
            buffer: Vec::new(),
        }
    }

    #[test]
    fn event_end_finds_lf_and_crlf_separators() {
        assert_eq!(event_end(b"data: x\n\nrest"), Some((7, 2)));
        assert_eq!(event_end(b"data: x\r\n\r\nrest"), Some((7, 4)));
        assert_eq!(event_end(b"data: x\n"), None);
    }

    #[test]
    fn an_event_split_across_chunks_sets_the_outcome_once_complete() {
        let recorder = Recorder::new();
        let mut tap = tap(&recorder);

        tap.feed(b"event: message\ndata: {\"jsonrpc\":\"2.0\",");
        assert_eq!(recorder.requests()[0].outcome, None);
        tap.feed(b"\"id\":3,\"error\":{\"code\":-32601,\"message\":\"nope\"}}\n\n");

        assert_eq!(
            recorder.requests()[0].outcome,
            Some(Outcome::Error {
                code: -32601,
                message: "nope".into()
            })
        );
    }

    #[test]
    fn data_on_several_lines_and_other_events_are_handled() {
        let recorder = Recorder::new();
        let mut tap = tap(&recorder);

        tap.feed(b": keep-alive\r\n\r\ndata: {\"jsonrpc\":\"2.0\",\r\ndata: \"id\":3,\"result\":{}}\r\n\r\n");

        assert_eq!(recorder.requests()[0].outcome, Some(Outcome::Result));
    }
}
