//! The request log of a mock server, with assertion helpers.
//!
//! A [`MockServer`](crate::MockServer) records every JSON-RPC message it
//! receives where it enters the server (the pipe transport, or the HTTP
//! endpoint), before rmcp validates it. So requests that rmcp rejects, such as
//! an unsupported protocol version or missing request metadata, are in the log
//! too, with their [`Outcome`]. This is what tests of invariant I1 ("every
//! downstream request has one decision record") compare against the journal.
//!
//! Tool names are the downstream server's own names (`get_issue`), not the
//! `server.tool` names callgate shows upstream (`github.get_issue`).
//!
//! Times come from tokio's clock, so under `tokio::time::pause` they follow
//! virtual time.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Notify;
use tokio::time::Instant;

/// How a request reached the mock server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// The in-process pipe ([`MockServer::serve_pipe`](crate::MockServer::serve_pipe)).
    Pipe,
    /// Streamable HTTP ([`MockServer::serve_http`](crate::MockServer::serve_http)).
    Http,
}

/// How the server answered a request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// A result (for `tools/call` this includes tool errors, `isError: true`).
    Result,
    /// A JSON-RPC error, or an HTTP error status for a request rejected
    /// before JSON-RPC processing (then `code` is the HTTP status).
    Error {
        /// JSON-RPC error code, or the HTTP status.
        code: i64,
        /// The error message.
        message: String,
    },
}

/// One message received by a mock server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// Position in the log, from 0.
    pub index: usize,
    /// JSON-RPC method, for example `tools/call`; `HTTP GET` or `HTTP DELETE`
    /// for HTTP requests that carry no JSON-RPC message.
    pub method: String,
    /// True for a notification (no response expected).
    pub notification: bool,
    /// The `params` exactly as received; `None` when absent.
    pub params: Option<Value>,
    /// The tool name, for `tools/call`.
    pub tool: Option<String>,
    /// The call's `arguments` exactly as received; `None` when the client sent
    /// none (which is not the same as `{}`).
    pub arguments: Option<Value>,
    /// Answers to an earlier `input_required` result, for a `tools/call` retry.
    pub input_responses: Option<Value>,
    /// Request state echoed back from an earlier `input_required` result.
    pub request_state: Option<String>,
    /// Protocol revision the request was served under, when known: the
    /// request's own `_meta` version, else its `MCP-Protocol-Version` header,
    /// else the version negotiated by `initialize` on that connection. For
    /// `initialize` itself, the negotiated version once the server answered.
    pub protocol: Option<String>,
    /// HTTP request headers (lower-case names); empty on the pipe.
    pub headers: BTreeMap<String, String>,
    /// How the request arrived.
    pub channel: Channel,
    /// When the request arrived, on tokio's clock, measured from the
    /// recorder's creation.
    pub received_at: Duration,
    /// When the request arrived, in milliseconds since 1970 by the wall
    /// clock: comparable across mock processes, so a test can order one
    /// server's request against another's (CON-001, #485). `None` in a
    /// record written before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_unix_ms: Option<u64>,
    /// When the request arrived, on tokio's clock, comparable across
    /// recorders (and so across servers): for tests that ask whether two
    /// servers' calls overlapped (#151). Not in the record file.
    #[serde(skip)]
    pub arrived: Option<Instant>,
    /// When its outcome was first set, on the same clock: `None` until the
    /// server answered. Not in the record file.
    #[serde(skip)]
    pub answered: Option<Instant>,
    /// How the server answered; `None` for notifications and for requests not
    /// answered (yet, or over an SSE stream the recorder does not read).
    pub outcome: Option<Outcome>,
    /// For `tools/call` to a tool with a [`Response::Sequence`](crate::Response::Sequence):
    /// which item answered this call (0-based).
    pub response_index: Option<usize>,
}

impl Request {
    /// A request for `method` on the pipe with nothing else set.
    pub fn new(method: &str) -> Self {
        Self {
            index: 0,
            method: method.to_owned(),
            notification: false,
            params: None,
            tool: None,
            arguments: None,
            input_responses: None,
            request_state: None,
            protocol: None,
            headers: BTreeMap::new(),
            channel: Channel::Pipe,
            received_at: Duration::ZERO,
            received_unix_ms: None,
            arrived: None,
            answered: None,
            outcome: None,
            response_index: None,
        }
    }

    /// A request for `method` with `params` as received: fills `tool`,
    /// `arguments`, `input_responses`, `request_state` and the `_meta`
    /// protocol version from them.
    pub fn from_message(method: &str, params: Option<Value>, notification: bool) -> Self {
        let mut request = Self::new(method);
        request.notification = notification;
        if let Some(Value::Object(map)) = &params {
            if method == "tools/call" {
                request.tool = map.get("name").and_then(Value::as_str).map(str::to_owned);
                request.arguments = map.get("arguments").cloned();
                request.input_responses = map.get("inputResponses").cloned();
                request.request_state = map
                    .get("requestState")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
            request.protocol = meta_protocol(map);
        }
        request.params = params;
        request
    }

    /// True for a `tools/call` request to `tool`.
    pub fn is_call_to(&self, tool: &str) -> bool {
        self.method == "tools/call" && !self.notification && self.tool.as_deref() == Some(tool)
    }
}

fn meta_protocol(params: &Map<String, Value>) -> Option<String> {
    params
        .get("_meta")?
        .get("io.modelcontextprotocol/protocolVersion")?
        .as_str()
        .map(str::to_owned)
}

/// A recorded `tools/call`: the tool and its arguments (`{}` when the client
/// sent none; see [`Request::arguments`] for the raw value).
#[derive(Clone, Debug, PartialEq)]
pub struct Call {
    /// The tool name.
    pub tool: String,
    /// The arguments, `{}` when absent.
    pub arguments: Value,
}

/// Shared, append-only log of requests. Cloning gives another handle to the same log.
#[derive(Clone, Debug)]
pub struct Recorder {
    inner: Arc<Inner>,
}

struct Inner {
    started: Instant,
    log: Mutex<Log>,
    changed: Notify,
    sink: Mutex<Option<Sink>>,
}

/// Called with every request as it is recorded, and again each time it changes.
pub type Sink = Arc<dyn Fn(&Request) + Send + Sync>;

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner")
            .field("log", &self.log)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Default)]
struct Log {
    requests: Vec<Request>,
    server_errors: Vec<String>,
}

impl Default for Recorder {
    fn default() -> Self {
        Self::new()
    }
}

impl Recorder {
    /// An empty log; arrival times are measured from now (tokio's clock).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                started: Instant::now(),
                log: Mutex::new(Log::default()),
                changed: Notify::new(),
                sink: Mutex::new(None),
            }),
        }
    }

    /// Records `request` as arriving now and returns its index. `index`,
    /// `received_at` and `received_unix_ms` are overwritten.
    pub fn record(&self, mut request: Request) -> usize {
        request.received_at = self.inner.started.elapsed();
        request.received_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|since| u64::try_from(since.as_millis()).ok());
        let now = Instant::now();
        request.arrived = Some(now);
        if request.outcome.is_some() {
            request.answered = Some(now);
        }
        let index = {
            let mut log = self.lock();
            request.index = log.requests.len();
            log.requests.push(request.clone());
            log.requests.len() - 1
        };
        request.index = index;
        self.emit(&request);
        self.inner.changed.notify_waiters();
        index
    }

    /// Sends every request from now on to `sink`, as it is recorded and again
    /// whenever it changes (for example when its outcome is set). The mock
    /// server process uses this to write its log to a file as it goes.
    pub fn set_sink(&self, sink: Sink) {
        *self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(sink);
    }

    fn emit(&self, request: &Request) {
        let sink = self
            .inner
            .sink
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        if let Some(sink) = sink {
            sink(request);
        }
    }

    /// Changes the recorded request at `index` (for example to set its outcome).
    pub fn update(&self, index: usize, change: impl FnOnce(&mut Request)) {
        let changed = {
            let mut log = self.lock();
            log.requests.get_mut(index).map(|request| {
                let answered = request.outcome.is_some();
                change(request);
                if !answered && request.outcome.is_some() {
                    request.answered = Some(Instant::now());
                }
                request.clone()
            })
        };
        if let Some(request) = changed {
            self.emit(&request);
        }
        self.inner.changed.notify_waiters();
    }

    /// Records that a server connection failed (for example a handshake that
    /// never completed), so tests can see why a client got a closed pipe.
    pub fn record_server_error(&self, error: impl Into<String>) {
        self.lock().server_errors.push(error.into());
        self.inner.changed.notify_waiters();
    }

    /// Every server connection failure, in order.
    pub fn server_errors(&self) -> Vec<String> {
        self.lock().server_errors.clone()
    }

    /// Every request and notification, in arrival order.
    pub fn requests(&self) -> Vec<Request> {
        self.lock().requests.clone()
    }

    /// Every `tools/call` request, in arrival order.
    pub fn calls(&self) -> Vec<Call> {
        self.lock()
            .requests
            .iter()
            .filter(|r| r.method == "tools/call" && !r.notification)
            .map(|r| Call {
                tool: r.tool.clone().unwrap_or_default(),
                arguments: r
                    .arguments
                    .clone()
                    .unwrap_or_else(|| Value::Object(Map::new())),
            })
            .collect()
    }

    /// The arguments of every call to `tool`, in arrival order (`{}` when absent).
    pub fn calls_to(&self, tool: &str) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter(|c| c.tool == tool)
            .map(|c| c.arguments)
            .collect()
    }

    /// Forgets every request and server error recorded so far.
    pub fn clear(&self) {
        let mut log = self.lock();
        log.requests.clear();
        log.server_errors.clear();
    }

    /// Waits until `condition` holds for this recorder, or panics after `timeout`.
    pub async fn wait_until(&self, timeout: Duration, condition: impl Fn(&Recorder) -> bool) {
        if !self.wait(timeout, condition).await {
            panic!(
                "waited {timeout:?} for a condition on the request log:\n{}",
                self.describe()
            );
        }
    }

    /// Waits until at least `count` calls have been recorded, or panics after `timeout`.
    pub async fn wait_for_calls(&self, count: usize, timeout: Duration) {
        if !self.wait(timeout, |r| r.calls().len() >= count).await {
            panic!(
                "waited {timeout:?} for {count} call(s), got {}:\n{}",
                self.calls().len(),
                self.describe()
            );
        }
    }

    /// True once `condition` holds, false if `timeout` passes first.
    async fn wait(&self, timeout: Duration, condition: impl Fn(&Recorder) -> bool) -> bool {
        let wait = async {
            loop {
                let notified = self.inner.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if condition(self) {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(timeout, wait).await.is_ok()
    }

    /// Panics unless `tool` was called exactly once, with exactly `arguments`.
    #[track_caller]
    pub fn assert_called_once_with(&self, tool: &str, arguments: Value) {
        let calls = self.calls_to(tool);
        if calls != [arguments.clone()] {
            panic!(
                "expected exactly one call to {tool} with {arguments}, got {} call(s) to it:\n{}",
                calls.len(),
                self.describe()
            );
        }
    }

    /// Panics if `tool` was called at all.
    #[track_caller]
    pub fn assert_never_called(&self, tool: &str) {
        let calls = self.calls_to(tool);
        if !calls.is_empty() {
            panic!(
                "expected no call to {tool}, got {}:\n{}",
                calls.len(),
                self.describe()
            );
        }
    }

    /// Panics unless the calls received are exactly `expected`, in order.
    #[track_caller]
    pub fn assert_calls(&self, expected: &[(&str, Value)]) {
        let actual = self.calls();
        let matches = actual.len() == expected.len()
            && actual
                .iter()
                .zip(expected)
                .all(|(a, (tool, args))| a.tool == *tool && a.arguments == *args);
        if !matches {
            let mut want = String::new();
            for (tool, args) in expected {
                let _ = writeln!(want, "  {tool} {args}");
            }
            panic!("calls differ.\nexpected:\n{want}got:\n{}", self.describe());
        }
    }

    /// The log as text, one request per line, for failure messages.
    pub fn describe(&self) -> String {
        let log = self.lock();
        let mut text = String::new();
        if log.requests.is_empty() {
            text.push_str("  (no requests)\n");
        }
        for r in &log.requests {
            let _ = write!(text, "  {:>8.3?} {}", r.received_at, r.method);
            if r.notification {
                text.push_str(" (notification)");
            }
            if let Some(tool) = &r.tool {
                let _ = write!(text, " {tool}");
            }
            if let Some(args) = &r.arguments {
                let _ = write!(text, " {args}");
            }
            if let Some(protocol) = &r.protocol {
                let _ = write!(text, " [{protocol}]");
            }
            match &r.outcome {
                Some(Outcome::Error { code, message }) => {
                    let _ = write!(text, " -> error {code}: {message}");
                }
                Some(Outcome::Result) => text.push_str(" -> ok"),
                None => {}
            }
            text.push('\n');
        }
        for error in &log.server_errors {
            let _ = writeln!(text, "  server error: {error}");
        }
        text
    }

    fn lock(&self) -> MutexGuard<'_, Log> {
        // Each mutation leaves the log consistent, so a lock poisoned by a
        // panicking test thread is still usable.
        self.inner
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rstest::rstest;
    use serde_json::json;

    use super::{Outcome, Recorder, Request};

    fn call(recorder: &Recorder, tool: &str, arguments: serde_json::Value) -> usize {
        recorder.record(Request::from_message(
            "tools/call",
            Some(json!({"name": tool, "arguments": arguments})),
            false,
        ))
    }

    #[test]
    fn from_message_keeps_the_raw_arguments() {
        let without = Request::from_message("tools/call", Some(json!({"name": "a"})), false);
        let empty = Request::from_message(
            "tools/call",
            Some(json!({"name": "a", "arguments": {}})),
            false,
        );
        let meta = Request::from_message(
            "tools/list",
            Some(json!({"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})),
            false,
        );

        assert_eq!(without.arguments, None);
        assert_eq!(empty.arguments, Some(json!({})));
        assert_eq!(meta.protocol.as_deref(), Some("2026-07-28"));
    }

    #[test]
    fn calls_filters_tools_call_and_keeps_order() {
        let recorder = Recorder::new();
        recorder.record(Request::new("server/discover"));
        call(&recorder, "get_issue", json!({"n": 1}));
        recorder.record(Request::from_message(
            "notifications/initialized",
            None,
            true,
        ));
        recorder.record(Request::from_message(
            "tools/call",
            Some(json!({"name": "get_issue"})),
            false,
        ));

        assert_eq!(recorder.requests().len(), 4);
        assert_eq!(recorder.calls_to("get_issue"), [json!({"n": 1}), json!({})]);
        let indexes: Vec<_> = recorder.requests().iter().map(|r| r.index).collect();
        assert_eq!(indexes, [0, 1, 2, 3]);
    }

    #[test]
    fn update_sets_the_outcome_of_one_request() {
        let recorder = Recorder::new();
        let first = call(&recorder, "a", json!({}));
        call(&recorder, "b", json!({}));

        recorder.update(first, |r| {
            r.outcome = Some(Outcome::Error {
                code: -32602,
                message: "bad".into(),
            });
        });

        let requests = recorder.requests();
        assert!(matches!(
            requests[0].outcome,
            Some(Outcome::Error { code: -32602, .. })
        ));
        assert_eq!(requests[1].outcome, None);
    }

    #[test]
    fn clones_share_one_log_and_clear_empties_it() {
        let recorder = Recorder::new();
        let other = recorder.clone();
        call(&other, "a", json!({}));
        other.record_server_error("handshake failed");
        assert_eq!(recorder.calls().len(), 1);
        assert_eq!(recorder.server_errors(), ["handshake failed"]);

        recorder.clear();
        assert!(other.requests().is_empty());
        assert!(other.server_errors().is_empty());
    }

    #[test]
    fn passing_assertions() {
        let recorder = Recorder::new();
        call(&recorder, "a", json!({"x": 1}));
        call(&recorder, "b", json!({}));

        recorder.assert_called_once_with("a", json!({"x": 1}));
        recorder.assert_never_called("c");
        recorder.assert_calls(&[("a", json!({"x": 1})), ("b", json!({}))]);
    }

    #[rstest]
    #[case::called_twice(&[("a", 1), ("a", 1)])]
    #[case::other_arguments(&[("a", 2)])]
    #[case::never_called(&[("b", 1)])]
    #[should_panic(expected = "expected exactly one call to a")]
    fn assert_called_once_with_panics(#[case] calls: &[(&str, i64)]) {
        let recorder = Recorder::new();
        for (tool, x) in calls {
            call(&recorder, tool, json!({"x": x}));
        }
        recorder.assert_called_once_with("a", json!({"x": 1}));
    }

    #[test]
    #[should_panic(expected = "expected no call to a, got 1")]
    fn assert_never_called_panics() {
        let recorder = Recorder::new();
        call(&recorder, "a", json!({}));
        recorder.assert_never_called("a");
    }

    #[rstest]
    #[case::missing(&[("a", 1)])]
    #[case::extra(&[("a", 1), ("b", 2), ("c", 3)])]
    #[case::reordered(&[("b", 2), ("a", 1)])]
    #[should_panic(expected = "calls differ")]
    fn assert_calls_panics(#[case] calls: &[(&str, i64)]) {
        let recorder = Recorder::new();
        for (tool, x) in calls {
            call(&recorder, tool, json!({"x": x}));
        }
        recorder.assert_calls(&[("a", json!({"x": 1})), ("b", json!({"x": 2}))]);
    }

    #[test]
    fn describe_lists_every_request_and_outcome() {
        let recorder = Recorder::new();
        assert_eq!(recorder.describe(), "  (no requests)\n");
        let mut request = Request::from_message(
            "tools/call",
            Some(json!({"name": "a", "arguments": {"x": 1}})),
            false,
        );
        request.protocol = Some("2026-07-28".into());
        request.outcome = Some(Outcome::Result);
        recorder.record(request);

        let text = recorder.describe();
        assert!(
            text.contains(r#"tools/call a {"x":1} [2026-07-28] -> ok"#),
            "{text}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn arrival_and_answer_times_compare_across_recorders() {
        // #151: two servers' recorders share one clock, so a test can ask
        // whether their calls overlapped.
        let (first, second) = (Recorder::new(), Recorder::new());
        let a = first.record(Request::new("tools/call"));
        tokio::time::sleep(Duration::from_secs(1)).await;
        let b = second.record(Request::new("tools/call"));
        tokio::time::sleep(Duration::from_secs(1)).await;
        first.update(a, |r| r.outcome = Some(Outcome::Result));
        tokio::time::sleep(Duration::from_secs(1)).await;
        second.update(b, |r| r.outcome = Some(Outcome::Result));
        // A later change does not move the answer time.
        first.update(a, |r| r.protocol = Some("2026-07-28".into()));

        let a = &first.requests()[0];
        let b = &second.requests()[0];
        let (a_in, a_out) = (a.arrived.expect("arrived"), a.answered.expect("answered"));
        let (b_in, b_out) = (b.arrived.expect("arrived"), b.answered.expect("answered"));
        assert_eq!(b_in - a_in, Duration::from_secs(1));
        assert_eq!(a_out - a_in, Duration::from_secs(2));
        assert_eq!(b_out - b_in, Duration::from_secs(2));
        assert!(b_in < a_out, "the calls overlap");
        // A request recorded with its outcome was answered as it arrived.
        let mut done = Request::new("ping");
        done.outcome = Some(Outcome::Result);
        let index = first.record(done);
        let done = &first.requests()[index];
        assert_eq!(done.arrived, done.answered);
        // Neither time is in the record file.
        let line = serde_json::to_string(done).expect("json");
        assert!(
            !line.contains("arrived") && !line.contains("answered"),
            "{line}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn received_at_follows_the_tokio_clock() {
        let recorder = Recorder::new();
        call(&recorder, "a", json!({}));
        tokio::time::sleep(Duration::from_secs(30)).await;
        call(&recorder, "b", json!({}));

        let times: Vec<_> = recorder.requests().iter().map(|r| r.received_at).collect();
        assert!(times[1] - times[0] >= Duration::from_secs(30), "{times:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn wait_for_calls_returns_once_enough_calls_arrive() {
        let recorder = Recorder::new();
        let writer = recorder.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            call(&writer, "a", json!({}));
            tokio::time::sleep(Duration::from_secs(1)).await;
            call(&writer, "b", json!({}));
        });

        recorder.wait_for_calls(2, Duration::from_secs(5)).await;

        assert_eq!(recorder.calls().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    #[should_panic(expected = "waited 5s for 1 call(s), got 0")]
    async fn wait_for_calls_panics_after_the_timeout() {
        Recorder::new()
            .wait_for_calls(1, Duration::from_secs(5))
            .await;
    }
}
