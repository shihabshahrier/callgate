//! The exporter, built with the `telemetry` feature.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use callgate_journal::MAX_REJECTED_TOOL_CHARS;
use callgate_mcp::HttpClient;
use callgate_proto::text::redact_and_cut_chars;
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

use crate::clock::Clock;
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
/// Longest tool name a span keeps, in characters, before escaping: as the
/// journal keeps a name the model made up (#146).
const MAX_NAME_CHARS: usize = MAX_REJECTED_TOOL_CHARS;
/// The code of a call whose span outlived its run's: never expected.
const OUTLIVED_RUN: &str = "internal_error";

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
struct CallSpan {
    context: SpanContext,
    parent: [u8; 8],
    start: u64,
    seq: u64,
    /// `server.tool`, or the model's name; shown only when the span ends.
    tool: String,
    /// The gate's verdict and rules, once it allowed the call.
    decided: Option<(&'static str, Vec<String>)>,
}

/// A call's span, from its start ([`Telemetry::call_started`]) until
/// [`end`](Self::end) queues it. Dropped before its end, it is a call cut
/// off when its run ended (its future dropped, in the journal
/// `abandoned`): the span stays with its run's, and ends with it, with the
/// run's code ([`Telemetry::run_finished`]). Nothing with telemetry off.
#[must_use = "a call span ends with `end`"]
pub(crate) struct OpenCall {
    open: Option<(Arc<Exporter>, String, CallSpan)>,
}

impl OpenCall {
    /// The `traceparent` the downstream call carries; `None` with
    /// telemetry off.
    pub(crate) fn traceparent(&self) -> Option<String> {
        self.open
            .as_ref()
            .map(|(_, _, span)| span.context.traceparent())
    }

    /// Whether the span records anything: telemetry is on and its run's
    /// span started. What only a span needs is computed only then.
    pub(crate) fn recording(&self) -> bool {
        self.open.is_some()
    }

    /// The gate allowed the call under `rules`: what the span says if the
    /// call is cut off before it ends.
    pub(crate) fn allowed(&mut self, rules: &[String]) {
        if let Some((_, _, span)) = &mut self.open {
            span.decided = Some(("allow", rules.to_vec()));
        }
    }

    /// Ends the span with `end`, and queues it.
    pub(crate) fn end(mut self, end: CallEnd) {
        if let Some((exporter, _, span)) = self.open.take() {
            let ended = exporter.call_span(span, end, exporter.now());
            exporter.queue(ended);
        }
    }
}

impl Drop for OpenCall {
    fn drop(&mut self) {
        if let Some((exporter, run_id, span)) = self.open.take() {
            exporter.cut_off(&run_id, span);
        }
    }
}

/// A run's span, between its start and its end.
struct RunSpan {
    context: SpanContext,
    parent: Option<[u8; 8]>,
    start: u64,
    attributes: Vec<KeyValue>,
    /// The spans of its calls cut off before they ended.
    cut_off: Vec<CallSpan>,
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
    client: HttpClient,
    headers: reqwest::header::HeaderMap,
    secrets: Arc<LoadedSecrets>,
    runs: Mutex<HashMap<String, RunSpan>>,
    queue: Mutex<VecDeque<Span>>,
    /// Spans dropped since the last warning because the queue was full.
    dropped_full: AtomicU64,
    /// Spans lost since the last warning because their export failed
    /// (ruling 1 of the review of #252).
    dropped_failed: AtomicU64,
    /// The time of day, for the warnings' minute: the host's clock, which
    /// a test sets (#206, ruling 1).
    clock: Arc<dyn Clock>,
    /// How long one export may take: [`EXPORT_TIMEOUT`].
    timeout: Duration,
    /// Where a warning goes: `tracing`'s `warn`.
    warn: Box<dyn Fn(&str) + Send + Sync>,
    wake: tokio::sync::Notify,
    stopping: AtomicBool,
    /// The export loop, stopped at the end of `stop`'s flush.
    abort: Mutex<Option<tokio::task::AbortHandle>>,
    /// The export loop's end (#385, row 8): a member of `serve`'s set.
    ended: Mutex<Option<crate::lifetime::Ended>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `N` random bytes, not all zero.
fn random_id<const N: usize>() -> [u8; N] {
    static DRAWN: AtomicU64 = AtomicU64::new(1);
    let mut id = [0u8; N];
    while id == [0u8; N] {
        // getrandom fails only without an OS source; the process and a count
        // still tell spans apart within one export.
        if getrandom::fill(&mut id).is_err() {
            let drawn = DRAWN.fetch_add(1, Ordering::Relaxed);
            let seed = (u64::from(std::process::id()) << 32 ^ drawn).to_le_bytes();
            for (byte, from) in id.iter_mut().zip(seed.iter().cycle()) {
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

/// `text` on one line, with every control and invisible character written
/// as the CLI writes it (`\n`, `\u{1b}`): a tool name is untrusted text
/// (criterion 7; ruling 2 on #252).
fn escaped(text: &str) -> String {
    callgate_proto::text::escape_untrusted(text, false)
}

/// The exporter's HTTP client. It takes no proxy from the environment
/// (`HTTP_PROXY`, `ALL_PROXY`, …): a proxy would get the spans and the
/// headers, secrets among them, in the clear, where `check` allowed only
/// loopback (finding 1 of the review of #252).
pub(crate) fn http_client() -> Result<HttpClient, String> {
    HttpClient::build(|| {
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
    })
    .map_err(|error| format!("cannot set up the telemetry exporter: {error}"))
}

impl Telemetry {
    /// Telemetry off: nothing is exported and no `traceparent` is sent.
    pub(crate) fn off() -> Self {
        Self::default()
    }

    /// Exports to `endpoint` (`http(s)://host[:port][/path]`) with
    /// `headers`, names redacted with `secrets`, warning of drops at most
    /// once a minute of `clock`. Starts the export task: call it inside a
    /// tokio runtime.
    pub(crate) fn start(
        endpoint: &str,
        headers: reqwest::header::HeaderMap,
        secrets: Arc<LoadedSecrets>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        Self::start_with(
            endpoint,
            headers,
            secrets,
            clock,
            EXPORT_TIMEOUT,
            Box::new(|message: &str| tracing::warn!("{message}")),
        )
    }

    /// [`start`](Self::start), with each export's `timeout` and where
    /// warnings go.
    fn start_with(
        endpoint: &str,
        mut headers: reqwest::header::HeaderMap,
        secrets: Arc<LoadedSecrets>,
        clock: Arc<dyn Clock>,
        timeout: Duration,
        warn: Box<dyn Fn(&str) + Send + Sync>,
    ) -> Result<Self, String> {
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/x-protobuf"),
        );
        let client = http_client()?;
        if let Some(why) = client.no_roots_for(endpoint) {
            warn(&format!(
                "telemetry: no span can be sent to the collector: {why}"
            ));
        }
        let exporter = Arc::new(Exporter {
            url: format!("{}/v1/traces", endpoint.trim_end_matches('/')),
            client,
            headers,
            secrets,
            runs: Mutex::new(HashMap::new()),
            queue: Mutex::new(VecDeque::new()),
            dropped_full: AtomicU64::new(0),
            dropped_failed: AtomicU64::new(0),
            clock,
            timeout,
            warn,
            wake: tokio::sync::Notify::new(),
            stopping: AtomicBool::new(false),
            abort: Mutex::new(None),
            ended: Mutex::new(None),
        });
        let (abort, ended) =
            crate::lifetime::Ended::watch(tokio::spawn(export_loop(exporter.clone())));
        *lock(&exporter.abort) = Some(abort);
        *lock(&exporter.ended) = Some(ended);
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
                start: exporter.now(),
                attributes,
                cut_off: Vec::new(),
            },
        );
    }

    /// Starts the span of call `seq` of run `run_id`, to `tool`
    /// (`server.tool`, or the model's name for a call refused before the
    /// gate), under the run's span. Nothing with telemetry off, or for a run
    /// whose span did not start.
    pub(crate) fn call_started(&self, run_id: &str, seq: u64, tool: &str) -> OpenCall {
        let open = self.exporter.as_ref().and_then(|exporter| {
            let runs = lock(&exporter.runs);
            let run = runs.get(run_id)?;
            let span = CallSpan {
                context: SpanContext {
                    trace_id: run.context.trace_id,
                    span_id: random_id::<8>(),
                },
                parent: run.context.span_id,
                start: exporter.now(),
                seq,
                tool: tool.to_owned(),
                decided: None,
            };
            Some((exporter.clone(), run_id.to_owned(), span))
        });
        OpenCall { open }
    }

    /// The runs whose span is open, for the test hook `held.json`
    /// (test-hooks builds only; C of the architect's review of #396 at
    /// `d3c445c1`).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn open_runs(&self) -> Vec<String> {
        self.exporter
            .as_ref()
            .map(|exporter| lock(&exporter.runs).keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Ends run `run_id`'s span, and queues it. `code` is the model-facing
    /// code of the run's answer, when it failed: the spans of calls cut off
    /// when it ended end now with that code.
    pub(crate) fn run_finished(&self, run_id: &str, code: Option<&str>) {
        let Some(exporter) = &self.exporter else {
            return;
        };
        let Some(run) = lock(&exporter.runs).remove(run_id) else {
            return;
        };
        let at = exporter.now();
        for span in run.cut_off {
            // A run that answers without an error has no call in flight.
            let code = code.unwrap_or(OUTLIVED_RUN);
            let ended = exporter.call_span(span, CallEnd::default(), at);
            exporter.queue(with_code(ended, code));
        }
        exporter.queue(Span {
            trace_id: run.context.trace_id.to_vec(),
            span_id: run.context.span_id.to_vec(),
            parent_span_id: run.parent.map(|p| p.to_vec()).unwrap_or_default(),
            name: "callgate.run".to_owned(),
            kind: SpanKind::Server as i32,
            start_time_unix_nano: run.start,
            end_time_unix_nano: at.max(run.start),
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
        let ended = lock(&exporter.ended).take();
        let abort = lock(&exporter.abort).take();
        if let Some(ended) = ended
            && tokio::time::timeout(STOP_FLUSH, ended.wait())
                .await
                .is_err()
            && let Some(abort) = abort
        {
            abort.abort();
        }
    }

    /// The export loop's end, when there is an exporter: a member of
    /// `serve`'s set (#385, row 8).
    pub(crate) fn ended(&self) -> Option<crate::lifetime::Ended> {
        self.exporter
            .as_ref()
            .and_then(|exporter| lock(&exporter.ended).clone())
    }
}

impl Exporter {
    /// The finished span of `span`, ended `at` with `end`. The tool's name
    /// is redacted, then cut, then escaped: a model's name may hold a
    /// secret, and be megabytes long (#146).
    fn call_span(&self, span: CallSpan, end: CallEnd, at: u64) -> Span {
        let shown =
            redact_and_cut_chars(&span.tool, MAX_NAME_CHARS, "…", Some(self.secrets.as_ref()));
        let mut attributes = vec![
            integer("callgate.call.seq", span.seq),
            string("gen_ai.tool.name", escaped(&shown)),
        ];
        let decided = match end.verdict {
            Some(verdict) => Some((verdict, end.rules)),
            None => span.decided,
        };
        if let Some((verdict, rules)) = decided {
            attributes.push(string("callgate.decision.verdict", verdict));
            attributes.push(strings("callgate.decision.rules", &rules));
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
        Span {
            trace_id: span.context.trace_id.to_vec(),
            span_id: span.context.span_id.to_vec(),
            parent_span_id: span.parent.to_vec(),
            name: "callgate.call".to_owned(),
            kind: SpanKind::Internal as i32,
            start_time_unix_nano: span.start,
            end_time_unix_nano: at.max(span.start),
            attributes,
            ..Span::default()
        }
    }

    /// `span`'s call was cut off: kept with its run's span until the run
    /// ends, or, should the run have ended already, ended now.
    fn cut_off(&self, run_id: &str, span: CallSpan) {
        let mut runs = lock(&self.runs);
        if let Some(run) = runs.get_mut(run_id) {
            run.cut_off.push(span);
            return;
        }
        drop(runs);
        let ended = self.call_span(span, CallEnd::default(), self.now());
        self.queue(with_code(ended, OUTLIVED_RUN));
    }

    /// Queues `span`, or drops and counts it when the queue is full.
    fn queue(&self, span: Span) {
        let mut queue = lock(&self.queue);
        if queue.len() >= QUEUE_SPANS {
            self.dropped_full.fetch_add(1, Ordering::Relaxed);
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

    /// Sends `spans` in one export. Spans the collector did not take, for
    /// any reason, are lost, and count as dropped (ruling 1 of the review
    /// of #252).
    async fn export(&self, spans: Vec<Span>) {
        let count = u64::try_from(spans.len()).unwrap_or(u64::MAX);
        if !self.send(spans).await {
            self.dropped_failed.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Sends `spans` in one export; whether the collector took them.
    async fn send(&self, spans: Vec<Span>) -> bool {
        // Without CA roots no `https://` collector is reached (#475).
        if self.client.no_roots_for(&self.url).is_some() {
            return false;
        }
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
        // `headers` holds the content type, and no operator header may
        // set it (`check`).
        let sent = self
            .client
            .client()
            .post(&self.url)
            .headers(self.headers.clone())
            .timeout(self.timeout)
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

/// `span` with `callgate.error.code` `code`.
fn with_code(mut span: Span, code: &str) -> Span {
    span.attributes.push(string("callgate.error.code", code));
    span
}

impl Exporter {
    /// Now on the host's clock, in nanoseconds since the Unix epoch: every
    /// span's times (#266); 0 when it cannot be read.
    fn now(&self) -> u64 {
        self.clock
            .now()
            .ok()
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |since| {
                u64::try_from(since.as_nanos()).unwrap_or(u64::MAX)
            })
    }

    /// Warns of the spans dropped since the last warning, when there are
    /// any and a minute of the clock has passed since it (`warned`): once
    /// a minute at most, naming each cause with its count (ruling 1 of the
    /// review of #252).
    fn warn_of_drops(&self, warned: &mut Option<SystemTime>) {
        // A clock that cannot be read warns of nothing until it can.
        let Ok(now) = self.clock.now() else {
            return;
        };
        let due = warned.is_none_or(|at| {
            now.duration_since(at)
                .is_ok_and(|since| since >= DROP_WARNING_EVERY)
        });
        if !due {
            return;
        }
        let full = self.dropped_full.swap(0, Ordering::Relaxed);
        let failed = self.dropped_failed.swap(0, Ordering::Relaxed);
        if full == 0 && failed == 0 {
            return;
        }
        let why = self
            .client
            .no_roots_for(&self.url)
            .map(|why| format!("; {why}"))
            .unwrap_or_default();
        (self.warn)(&format!(
            "telemetry: dropped {} spans ({failed} export failed, {full} queue full): the \
             collector did not take them, and at most {QUEUE_SPANS} wait to be sent{why}",
            full.saturating_add(failed),
        ));
        *warned = Some(now);
    }
}

/// Sends batches as they fill, and every [`FLUSH_EVERY`]; warns of drops at
/// most once every [`DROP_WARNING_EVERY`], checked after every export, so a
/// collector that falls behind under steady load is warned of while it
/// does (finding 2 of the review of #252). Ends after a last flush once
/// stopping.
async fn export_loop(exporter: Arc<Exporter>) {
    callgate_mcp::test_hooks::panic_member_if_asked("telemetry-exporter");
    let mut warned: Option<SystemTime> = None;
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
            exporter.warn_of_drops(&mut warned);
            let stopping = exporter.stopping.load(Ordering::SeqCst);
            if !stopping && lock(&exporter.queue).len() < BATCH_SPANS {
                break;
            }
        }
        exporter.warn_of_drops(&mut warned);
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
            "svc.a\\u{1b}[2J\\u{200b}x"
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

    /// Telemetry on, to a port nothing listens on; the spans stay queued
    /// for the test to read (the first export waits [`FLUSH_EVERY`]).
    fn on(secrets: LoadedSecrets) -> (Telemetry, Arc<Exporter>) {
        let telemetry = Telemetry::start(
            "http://127.0.0.1:9",
            reqwest::header::HeaderMap::new(),
            Arc::new(secrets),
            Arc::new(crate::clock::SystemClock),
        )
        .expect("start");
        let exporter = telemetry.exporter.clone().expect("on");
        (telemetry, exporter)
    }

    fn attribute(span: &Span, key: &str) -> Option<Any> {
        span.attributes
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| kv.value.clone()?.value)
    }

    /// A call span dropped before its end (its run ended first) is kept
    /// with the run's span, and ends with it: with the run's code and the
    /// gate's decision, after the call's start.
    #[tokio::test]
    async fn jrn_006_a_dropped_call_span_ends_with_its_run() {
        let (telemetry, exporter) = on(LoadedSecrets::default());
        telemetry.run_started("run_1", "code", Some(0), None);
        let mut cut_off = telemetry.call_started("run_1", 1, "svc.stall");
        cut_off.allowed(&["svc".to_owned()]);
        drop(cut_off);
        assert!(
            lock(&exporter.queue).is_empty(),
            "queued before its run ended"
        );

        telemetry.run_finished("run_1", Some("limit_exceeded"));
        let queue: Vec<Span> = lock(&exporter.queue).drain(..).collect();
        let names: Vec<&str> = queue.iter().map(|span| span.name.as_str()).collect();
        assert_eq!(names, ["callgate.call", "callgate.run"]);
        let call = &queue[0];
        assert_eq!(call.parent_span_id, queue[1].span_id);
        assert!(call.end_time_unix_nano >= call.start_time_unix_nano);
        assert_eq!(
            attribute(call, "callgate.error.code"),
            Some(Any::StringValue("limit_exceeded".into()))
        );
        assert_eq!(
            attribute(call, "callgate.decision.verdict"),
            Some(Any::StringValue("allow".into()))
        );
        assert_eq!(
            attribute(call, "gen_ai.tool.name"),
            Some(Any::StringValue("svc.stall".into()))
        );
        telemetry.stop().await;
    }

    /// A span ended with `end` is queued at once, and its run's end adds
    /// no second one.
    #[tokio::test]
    async fn jrn_006_an_ended_call_span_is_queued_once() {
        let (telemetry, exporter) = on(LoadedSecrets::default());
        telemetry.run_started("run_1", "direct", None, None);
        telemetry
            .call_started("run_1", 1, "svc.echo")
            .end(CallEnd::default());
        assert_eq!(lock(&exporter.queue).len(), 1);
        telemetry.run_finished("run_1", None);
        assert_eq!(lock(&exporter.queue).len(), 2);
        telemetry.stop().await;
    }

    /// A model's name is redacted, then cut at [`MAX_NAME_CHARS`] with the
    /// start of a secret at the cut dropped, then escaped (#146).
    #[tokio::test]
    async fn jrn_006_a_name_is_redacted_then_cut_then_escaped() {
        const SECRET: &str = "tok-CANARY-0123456789abcdef";
        let secrets = LoadedSecrets::default();
        secrets.add(
            &callgate_secrets::SecretName::parse("tok").expect("name"),
            &callgate_secrets::SecretString::from(SECRET),
        );
        let (telemetry, exporter) = on(secrets);
        telemetry.run_started("run_1", "direct", None, None);
        for n in 240..260 {
            let name = format!("\u{1b}{}{SECRET}{}", "x".repeat(n), "y".repeat(10_000));
            telemetry
                .call_started("run_1", 1, &name)
                .end(CallEnd::default());
            let span = lock(&exporter.queue).pop_back().expect("span");
            let Some(Any::StringValue(shown)) = attribute(&span, "gen_ai.tool.name") else {
                panic!("no name");
            };
            assert!(shown.starts_with("\\u{1b}xxx"), "{n}: {shown}");
            assert!(!shown.contains("tok-"), "{n}: {shown}");
            assert!(!shown.contains(&"y".repeat(10)), "{n}: {shown}");
            // 255 characters and the marker, one of them escaped.
            assert!(shown.chars().count() <= MAX_NAME_CHARS + 7, "{n}: {shown}");
        }
        telemetry.stop().await;
    }

    /// A clock the test sets.
    #[derive(Debug)]
    struct SetClock(Mutex<SystemTime>);

    impl Clock for SetClock {
        fn now(&self) -> Result<SystemTime, String> {
            Ok(*lock(&self.0))
        }
    }

    /// A collector that takes each export's connection and never answers.
    async fn hung_collector() -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        (url, task)
    }

    /// Findings 2 and 5 of the architect's review of #252, and ruling 1:
    /// against a hung collector under steady load the queue never drains
    /// below a batch, yet drops are warned of within the minute, once,
    /// naming both causes with their counts, and again once the clock has
    /// moved a minute on. Spans are queued directly and each export times
    /// out after 50 ms, so the overload does not depend on the box's speed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jrn_006_drops_are_warned_while_a_collector_falls_behind() {
        let (url, _collector) = hung_collector().await;
        let clock = Arc::new(SetClock(Mutex::new(
            UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )));
        let warnings: Arc<Mutex<Vec<String>>> = Arc::default();
        let into = warnings.clone();
        let telemetry = Telemetry::start_with(
            &url,
            reqwest::header::HeaderMap::new(),
            Arc::new(LoadedSecrets::default()),
            clock.clone(),
            Duration::from_millis(50),
            Box::new(move |message: &str| lock(&into).push(message.to_owned())),
        )
        .expect("start");
        let exporter = telemetry.exporter.clone().expect("on");
        let fill = || {
            for _ in 0..QUEUE_SPANS {
                exporter.queue(Span::default());
            }
        };

        // Two seconds of steady load: the queue is full whenever an export
        // ends, so the export loop never leaves its inner loop.
        let until = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < until {
            fill();
            assert!(lock(&exporter.queue).len() >= BATCH_SPANS);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let during = lock(&warnings).clone();
        assert_eq!(during.len(), 1, "{during:#?}");
        for cause in ["export failed", "queue full"] {
            assert!(during[0].contains(cause), "{}", during[0]);
        }
        let counted: Vec<u64> = during[0]
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|n| n.parse().ok())
            .collect();
        assert!(counted.iter().any(|n| *n > 0), "{}", during[0]);

        // A minute later, the next loss is warned of again.
        *lock(&clock.0) += DROP_WARNING_EVERY;
        fill();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while lock(&warnings).len() < 2 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(lock(&warnings).len(), 2, "{:#?}", lock(&warnings));
        lock(&exporter.queue).clear();
        telemetry.stop().await;
    }

    #[test]
    fn jrn_006_off_records_nothing() {
        let off = Telemetry::off();
        off.run_started("run_1", "code", Some(0), None);
        assert!(
            off.call_started("run_1", 1, "svc.echo")
                .traceparent()
                .is_none()
        );
        off.run_finished("run_1", None);
    }
}
