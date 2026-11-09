//! The exporter, built with the `telemetry` feature.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use callgate_proto::trace::SpanContext;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, ArrayValue, InstrumentationScope, KeyValue,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::span::SpanKind;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message as _;

use crate::redaction::LoadedSecrets;

/// The most finished spans waiting to be sent (ruling 3 on #223).
pub(crate) const QUEUE_SPANS: usize = 2_048;
/// The most spans one export sends.
const BATCH_SPANS: usize = 512;
/// How long one export may take before it counts as failed.
pub(crate) const EXPORT_TIMEOUT: Duration = Duration::from_secs(5);
/// How often queued spans are sent, when fewer than a batch wait.
const FLUSH_EVERY: Duration = Duration::from_secs(1);
/// How often a `warn` may report dropped spans.
const DROP_WARNING_EVERY: Duration = Duration::from_secs(60);
/// How long `serve`'s stop waits to send what is queued.
pub(crate) const STOP_FLUSH: Duration = Duration::from_secs(5);

/// What a call span records, besides its tool and sequence.
#[derive(Debug, Default)]
pub(crate) struct CallEnd {
    /// The gate's verdict, when it decided.
    pub(crate) verdict: Option<&'static str>,
    /// The rules that matched, when it decided.
    pub(crate) rules: Vec<String>,
    /// The size of the result as the journal records it, when there is one.
    pub(crate) result_bytes: Option<usize>,
    /// The model-facing code of an error, when the call did not succeed.
    pub(crate) error_code: Option<&'static str>,
}

/// A call's span, between its start and its end.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CallSpan {
    context: SpanContext,
    parent: [u8; 8],
    start: u64,
}

impl CallSpan {
    /// The `traceparent` the downstream call carries.
    pub(crate) fn traceparent(&self) -> String {
        self.context.traceparent()
    }
}

/// A run's span, between its start and its end.
struct RunSpan {
    context: SpanContext,
    parent: Option<[u8; 8]>,
    start: u64,
    attributes: Vec<KeyValue>,
}

/// The telemetry of one `serve`: off, or an exporter.
#[derive(Clone, Default)]
pub(crate) struct Telemetry {
    exporter: Option<Arc<Exporter>>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("on", &self.exporter.is_some())
            .finish()
    }
}

struct Exporter {
    url: String,
    client: reqwest::Client,
    headers: reqwest::header::HeaderMap,
    secrets: Arc<LoadedSecrets>,
    runs: Mutex<HashMap<String, RunSpan>>,
    queue: Mutex<VecDeque<Span>>,
    /// Spans dropped since the last warning.
    dropped: AtomicU64,
    wake: tokio::sync::Notify,
    stopping: AtomicBool,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Now, in nanoseconds since the Unix epoch.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// `N` random bytes, not all zero.
fn random_id<const N: usize>() -> [u8; N] {
    let mut id = [0u8; N];
    while id == [0u8; N] {
        // getrandom fails only without an OS source; the id is still unique
        // enough to tell spans apart within one export.
        if getrandom::fill(&mut id).is_err() {
            let nanos = now().to_le_bytes();
            for (byte, from) in id.iter_mut().zip(nanos.iter().cycle()) {
                *byte = *from | 1;
            }
        }
    }
    id
}

fn string(key: &str, value: impl Into<String>) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(Any::StringValue(value.into())),
        }),
        ..KeyValue::default()
    }
}

fn integer(key: &str, value: u64) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(Any::IntValue(i64::try_from(value).unwrap_or(i64::MAX))),
        }),
        ..KeyValue::default()
    }
}

fn strings(key: &str, values: &[String]) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(Any::ArrayValue(ArrayValue {
                values: values
                    .iter()
                    .map(|value| AnyValue {
                        value: Some(Any::StringValue(value.clone())),
                    })
                    .collect(),
            })),
        }),
        ..KeyValue::default()
    }
}

/// `text` with every control and invisible character written as `\u{…}`:
/// a tool name is untrusted text (criterion 7).
fn escaped(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() || callgate_proto::text::is_invisible(c) {
                format!("\\u{{{:04x}}}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

impl Telemetry {
    /// Telemetry off: nothing is exported and no `traceparent` is sent.
    pub(crate) fn off() -> Self {
        Self::default()
    }

    /// Exports to `endpoint` (`http(s)://host[:port][/path]`) with
    /// `headers`, names redacted with `secrets`. Starts the export task:
    /// call it inside a tokio runtime.
    pub(crate) fn start(
        endpoint: &str,
        headers: reqwest::header::HeaderMap,
        secrets: Arc<LoadedSecrets>,
    ) -> Result<Self, String> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| format!("cannot set up the telemetry exporter: {error}"))?;
        let exporter = Arc::new(Exporter {
            url: format!("{}/v1/traces", endpoint.trim_end_matches('/')),
            client,
            headers,
            secrets,
            runs: Mutex::new(HashMap::new()),
            queue: Mutex::new(VecDeque::new()),
            dropped: AtomicU64::new(0),
            wake: tokio::sync::Notify::new(),
            stopping: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        let task = tokio::spawn(export_loop(exporter.clone()));
        *lock(&exporter.task) = Some(task);
        Ok(Self {
            exporter: Some(exporter),
        })
    }

    /// Starts run `run_id`'s span: `mode` (`code`, `direct` or
    /// `passthrough`), its tier for a script, and the client's span as its
    /// parent when it sent a valid one.
    pub(crate) fn run_started(
        &self,
        run_id: &str,
        mode: &str,
        tier: Option<u8>,
        parent: Option<SpanContext>,
    ) {
        let Some(exporter) = &self.exporter else {
            return;
        };
        let context = SpanContext {
            trace_id: parent.map_or_else(random_id::<16>, |p| p.trace_id),
            span_id: random_id::<8>(),
        };
        let mut attributes = vec![
            string("callgate.run.id", run_id),
            string("callgate.run.mode", mode),
        ];
        if let Some(tier) = tier {
            attributes.push(integer("callgate.tier", u64::from(tier)));
        }
        lock(&exporter.runs).insert(
            run_id.to_owned(),
            RunSpan {
                context,
                parent: parent.map(|p| p.span_id),
                start: now(),
                attributes,
            },
        );
    }

    /// Starts a call span under run `run_id`'s span; `None` with telemetry
    /// off, or for a run whose span did not start.
    pub(crate) fn call_started(&self, run_id: &str) -> Option<CallSpan> {
        let exporter = self.exporter.as_ref()?;
        let runs = lock(&exporter.runs);
        let run = runs.get(run_id)?;
        Some(CallSpan {
            context: SpanContext {
                trace_id: run.context.trace_id,
                span_id: random_id::<8>(),
            },
            parent: run.context.span_id,
            start: now(),
        })
    }

    /// Ends `span`, call `seq` of `tool` (`server.tool`, or the model's
    /// name for a call refused before the gate), and queues it.
    pub(crate) fn call_ended(&self, span: Option<CallSpan>, seq: u64, tool: &str, end: CallEnd) {
        let (Some(exporter), Some(span)) = (&self.exporter, span) else {
            return;
        };
        let mut attributes = vec![
            integer("callgate.call.seq", seq),
            string("gen_ai.tool.name", escaped(&exporter.secrets.text(tool))),
        ];
        if let Some(verdict) = end.verdict {
            attributes.push(string("callgate.decision.verdict", verdict));
            attributes.push(strings("callgate.decision.rules", &end.rules));
        }
        if let Some(bytes) = end.result_bytes {
            attributes.push(integer(
                "callgate.result.bytes",
                u64::try_from(bytes).unwrap_or(u64::MAX),
            ));
        }
        if let Some(code) = end.error_code {
            attributes.push(string("callgate.error.code", code));
        }
        exporter.queue(Span {
            trace_id: span.context.trace_id.to_vec(),
            span_id: span.context.span_id.to_vec(),
            parent_span_id: span.parent.to_vec(),
            name: "callgate.call".to_owned(),
            kind: SpanKind::Internal as i32,
            start_time_unix_nano: span.start,
            end_time_unix_nano: now().max(span.start),
            attributes,
            ..Span::default()
        });
    }

    /// Ends run `run_id`'s span, and queues it.
    pub(crate) fn run_finished(&self, run_id: &str) {
        let Some(exporter) = &self.exporter else {
            return;
        };
        let Some(run) = lock(&exporter.runs).remove(run_id) else {
            return;
        };
        exporter.queue(Span {
            trace_id: run.context.trace_id.to_vec(),
            span_id: run.context.span_id.to_vec(),
            parent_span_id: run.parent.map(|p| p.to_vec()).unwrap_or_default(),
            name: "callgate.run".to_owned(),
            kind: SpanKind::Server as i32,
            start_time_unix_nano: run.start,
            end_time_unix_nano: now().max(run.start),
            attributes: run.attributes,
            ..Span::default()
        });
    }

    /// Sends what is queued, within [`STOP_FLUSH`], and stops the task.
    pub(crate) async fn stop(&self) {
        let Some(exporter) = &self.exporter else {
            return;
        };
        exporter.stopping.store(true, Ordering::SeqCst);
        exporter.wake.notify_one();
        let task = lock(&exporter.task).take();
        if let Some(mut task) = task
            && tokio::time::timeout(STOP_FLUSH, &mut task).await.is_err()
        {
            task.abort();
        }
    }
}

impl Exporter {
    /// Queues `span`, or drops and counts it when the queue is full.
    fn queue(&self, span: Span) {
        let mut queue = lock(&self.queue);
        if queue.len() >= QUEUE_SPANS {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        queue.push_back(span);
        if queue.len() >= BATCH_SPANS {
            self.wake.notify_one();
        }
    }

    /// Up to [`BATCH_SPANS`] queued spans.
    fn batch(&self) -> Vec<Span> {
        let mut queue = lock(&self.queue);
        let take = queue.len().min(BATCH_SPANS);
        queue.drain(..take).collect()
    }

    /// Sends `spans` in one export; whether the collector took them.
    async fn export(&self, spans: Vec<Span>) -> bool {
        let request = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![
                        string("service.name", "callgate"),
                        string("service.version", env!("CARGO_PKG_VERSION")),
                    ],
                    ..Resource::default()
                }),
                scope_spans: vec![ScopeSpans {
                    scope: Some(InstrumentationScope {
                        name: "callgate".to_owned(),
                        version: env!("CARGO_PKG_VERSION").to_owned(),
                        ..InstrumentationScope::default()
                    }),
                    spans,
                    ..ScopeSpans::default()
                }],
                ..ResourceSpans::default()
            }],
        };
        let sent = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header(reqwest::header::CONTENT_TYPE, "application/x-protobuf")
            .timeout(EXPORT_TIMEOUT)
            .body(request.encode_to_vec())
            .send()
            .await;
        match sent {
            Ok(response) if response.status().is_success() => true,
            Ok(response) => {
                tracing::debug!(status = %response.status(), "telemetry: the collector refused spans");
                false
            }
            Err(error) => {
                tracing::debug!(error = %error, "telemetry: spans could not be sent");
                false
            }
        }
    }
}

/// Sends batches as they fill, and every [`FLUSH_EVERY`]; warns of drops at
/// most once every [`DROP_WARNING_EVERY`]. Ends after a last flush once
/// stopping.
async fn export_loop(exporter: Arc<Exporter>) {
    let mut warned: Option<Instant> = None;
    loop {
        tokio::select! {
            () = exporter.wake.notified() => {}
            () = tokio::time::sleep(FLUSH_EVERY) => {}
        }
        loop {
            let batch = exporter.batch();
            if batch.is_empty() {
                break;
            }
            exporter.export(batch).await;
            let stopping = exporter.stopping.load(Ordering::SeqCst);
            if !stopping && lock(&exporter.queue).len() < BATCH_SPANS {
                break;
            }
        }
        if warned.is_none_or(|at| at.elapsed() >= DROP_WARNING_EVERY) {
            let dropped = exporter.dropped.swap(0, Ordering::Relaxed);
            if dropped > 0 {
                tracing::warn!(
                    "telemetry: dropped {dropped} spans: the collector did not keep up, and \
                     at most {QUEUE_SPANS} wait to be sent",
                );
                warned = Some(Instant::now());
            }
        }
        if exporter.stopping.load(Ordering::SeqCst) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jrn_006_names_are_escaped() {
        assert_eq!(
            escaped("svc.a\u{1b}[2J\u{200b}x"),
            "svc.a\\u{001b}[2J\\u{200b}x"
        );
        assert_eq!(escaped("svc.echo"), "svc.echo");
    }

    #[test]
    fn jrn_006_ids_are_never_all_zero() {
        for _ in 0..100 {
            assert_ne!(random_id::<16>(), [0; 16]);
            assert_ne!(random_id::<8>(), [0; 8]);
        }
    }

    #[test]
    fn jrn_006_off_records_nothing() {
        let off = Telemetry::off();
        off.run_started("run_1", "code", Some(0), None);
        assert!(off.call_started("run_1").is_none());
        off.run_finished("run_1");
    }
}
