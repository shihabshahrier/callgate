//! A test OpenTelemetry collector (JRN-006, #223): OTLP/HTTP with protobuf,
//! `POST /v1/traces`, as callgate exports spans (ruling 1 on #223). It keeps
//! every request's raw body and headers, and the spans decoded from it, so a
//! test can check the span tree, the attributes, and that nothing it must
//! not export is anywhere in what was sent.
//!
//! [`Collector::hanging`] accepts each request and never answers: a
//! collector that is up but stuck, for tests that export must never block a
//! call. [`Collector::discarding`] answers every export and keeps nothing
//! but a count, for a long run such as a benchmark (criterion 6).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Bytes, to_bytes};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use opentelemetry_proto::tonic::collector::trace::v1::{
    ExportTraceServiceRequest, ExportTraceServiceResponse,
};
use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
use prost::Message as _;
use serde_json::{Map, Value};
use tokio_util::sync::CancellationToken;

/// One span as the collector received it.
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    /// The span's name, such as `callgate.run`.
    pub name: String,
    /// Lowercase hex, 32 characters.
    pub trace_id: String,
    /// Lowercase hex, 16 characters.
    pub span_id: String,
    /// Lowercase hex, 16 characters; empty for a root span.
    pub parent_span_id: String,
    /// When the span started, in nanoseconds since the Unix epoch.
    pub start_unix_nano: u64,
    /// When the span ended, in nanoseconds since the Unix epoch.
    pub end_unix_nano: u64,
    /// The span's attributes, as JSON.
    pub attributes: BTreeMap<String, Value>,
}

/// One export request: its headers (lower-case names) and raw body.
#[derive(Debug, Clone)]
pub struct Export {
    /// Each header, in the order received.
    pub headers: Vec<(String, String)>,
    /// The protobuf body, as sent.
    pub body: Vec<u8>,
}

#[derive(Default)]
struct Received {
    exports: Vec<Export>,
    spans: Vec<Span>,
    /// Exports answered and not kept ([`Collector::discarding`]).
    discarded: usize,
}

struct Shared {
    hang: bool,
    /// Whether exports are kept; otherwise only counted.
    keep: bool,
    received: Mutex<Received>,
}

/// A running collector. Dropping it stops it.
pub struct Collector {
    endpoint: String,
    shared: Arc<Shared>,
    cancel: CancellationToken,
}

impl Collector {
    /// A collector that answers every export with success.
    pub async fn start() -> Collector {
        Collector::serve(false, true).await
    }

    /// A collector that reads each export and never answers.
    pub async fn hanging() -> Collector {
        Collector::serve(true, true).await
    }

    /// A collector that answers every export with success, and keeps only
    /// how many it received ([`Collector::export_count`]).
    pub async fn discarding() -> Collector {
        Collector::serve(false, false).await
    }

    async fn serve(hang: bool, keep: bool) -> Collector {
        let shared = Arc::new(Shared {
            hang,
            keep,
            received: Mutex::new(Received::default()),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the collector");
        let endpoint = format!("http://{}", listener.local_addr().expect("address"));
        let cancel = CancellationToken::new();
        let router = axum::Router::new()
            .fallback(receive)
            .with_state(shared.clone());
        let stop = cancel.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(stop.cancelled_owned())
                .await;
        });
        Collector {
            endpoint,
            shared,
            cancel,
        }
    }

    /// The endpoint to configure (`[telemetry] otlp_endpoint`): the base
    /// URL, to which callgate adds `/v1/traces`.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Every span received so far, in the order received.
    pub fn spans(&self) -> Vec<Span> {
        self.lock().spans.clone()
    }

    /// Every export request received so far.
    pub fn exports(&self) -> Vec<Export> {
        self.lock().exports.clone()
    }

    /// How many export requests were received so far, kept or not.
    pub fn export_count(&self) -> usize {
        let received = self.lock();
        received.exports.len() + received.discarded
    }

    /// Waits until `done` holds for the spans received, up to `limit`, and
    /// returns them; panics, showing them, if it never does.
    pub async fn wait_for(&self, limit: Duration, done: impl Fn(&[Span]) -> bool) -> Vec<Span> {
        let deadline = tokio::time::Instant::now() + limit;
        loop {
            let spans = self.spans();
            if done(&spans) {
                return spans;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the collector never got the spans wanted; it has: {spans:#?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Received> {
        self.shared
            .received
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

async fn receive(State(shared): State<Arc<Shared>>, request: Request) -> Response {
    let headers = request
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();
    let path = request.uri().path().to_owned();
    let Ok(body) = to_bytes(request.into_body(), 64 * 1024 * 1024).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    if !shared.keep {
        shared
            .received
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .discarded += 1;
        return answer();
    }
    let spans = if path == "/v1/traces" {
        decode(&body)
    } else {
        Vec::new()
    };
    {
        let mut received = shared.received.lock().unwrap_or_else(|p| p.into_inner());
        received.exports.push(Export {
            headers,
            body: body.to_vec(),
        });
        received.spans.extend(spans);
    }
    if shared.hang {
        std::future::pending::<()>().await;
    }
    answer()
}

/// A successful export's answer.
fn answer() -> Response {
    let answer = ExportTraceServiceResponse::default().encode_to_vec();
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-protobuf")],
        Bytes::from(answer),
    )
        .into_response()
}

/// The spans in an export body; none when it does not decode.
fn decode(body: &[u8]) -> Vec<Span> {
    let Ok(request) = ExportTraceServiceRequest::decode(body) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    for resource in request.resource_spans {
        for scope in resource.scope_spans {
            for span in scope.spans {
                spans.push(Span {
                    name: span.name,
                    trace_id: hex(&span.trace_id),
                    span_id: hex(&span.span_id),
                    parent_span_id: hex(&span.parent_span_id),
                    start_unix_nano: span.start_time_unix_nano,
                    end_unix_nano: span.end_time_unix_nano,
                    attributes: attributes(&span.attributes),
                });
            }
        }
    }
    spans
}

fn attributes(list: &[KeyValue]) -> BTreeMap<String, Value> {
    list.iter()
        .map(|kv| (kv.key.clone(), any(kv.value.as_ref())))
        .collect()
}

fn any(value: Option<&AnyValue>) -> Value {
    match value.and_then(|v| v.value.as_ref()) {
        None => Value::Null,
        Some(Any::StringValue(s)) => Value::from(s.clone()),
        Some(Any::BoolValue(b)) => Value::from(*b),
        Some(Any::IntValue(i)) => Value::from(*i),
        Some(Any::DoubleValue(d)) => Value::from(*d),
        Some(Any::ArrayValue(array)) => {
            Value::Array(array.values.iter().map(|v| any(Some(v))).collect())
        }
        Some(Any::KvlistValue(list)) => Value::Object(
            list.values
                .iter()
                .map(|kv| (kv.key.clone(), any(kv.value.as_ref())))
                .collect::<Map<String, Value>>(),
        ),
        Some(Any::BytesValue(bytes)) => Value::from(hex(bytes)),
        // A string by index into a dictionary callgate does not send.
        Some(other) => Value::from(format!("{other:?}")),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
