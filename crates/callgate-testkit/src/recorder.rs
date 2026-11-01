//! The request log of a mock server, with assertion helpers.
//!
//! Every request a [`MockServer`](crate::MockServer) receives is recorded before
//! it is answered, so a test can assert exactly what reached the downstream
//! server: the basis of invariant I1 ("every downstream request has one decision
//! record").

use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Notify;

/// One request received by a mock server.
#[derive(Clone, Debug, PartialEq)]
pub struct Request {
    /// JSON-RPC method, for example `tools/call`, `tools/list`, `initialize`.
    pub method: String,
    /// The tool name, for `tools/call`.
    pub tool: Option<String>,
    /// The call's arguments, for `tools/call` (`{}` when the client sent none).
    pub arguments: Option<Value>,
    /// Answers to an earlier `input_required` result, for a `tools/call` retry.
    pub input_responses: Option<Value>,
    /// Request state echoed back from an earlier `input_required` result.
    pub request_state: Option<String>,
    /// Protocol revision the request arrived on, for example `2025-11-25`, when known.
    pub protocol: Option<String>,
    /// When the request arrived, measured from the recorder's creation.
    pub received_at: Duration,
}

impl Request {
    /// A request for `method` with no other details; [`Recorder::record`] sets `received_at`.
    pub fn new(method: &str) -> Self {
        Self {
            method: method.to_owned(),
            tool: None,
            arguments: None,
            input_responses: None,
            request_state: None,
            protocol: None,
            received_at: Duration::ZERO,
        }
    }

    /// True for a `tools/call` request to `tool`.
    pub fn is_call_to(&self, tool: &str) -> bool {
        self.method == "tools/call" && self.tool.as_deref() == Some(tool)
    }
}

/// A recorded `tools/call`: the tool and its arguments.
#[derive(Clone, Debug, PartialEq)]
pub struct Call {
    pub tool: String,
    pub arguments: Value,
}

/// Shared, append-only log of requests. Cloning gives another handle to the same log.
#[derive(Clone, Debug)]
pub struct Recorder {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    started: Instant,
    requests: Mutex<Vec<Request>>,
    changed: Notify,
}

impl Default for Recorder {
    fn default() -> Self {
        Self::new()
    }
}

impl Recorder {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                started: Instant::now(),
                requests: Mutex::new(Vec::new()),
                changed: Notify::new(),
            }),
        }
    }

    /// Records `request` as arriving now (its `received_at` is overwritten).
    pub fn record(&self, mut request: Request) {
        request.received_at = self.inner.started.elapsed();
        self.lock().push(request);
        self.inner.changed.notify_waiters();
    }

    /// Every request, in arrival order.
    pub fn requests(&self) -> Vec<Request> {
        self.lock().clone()
    }

    /// Every `tools/call`, in arrival order.
    pub fn calls(&self) -> Vec<Call> {
        self.lock()
            .iter()
            .filter(|r| r.method == "tools/call")
            .map(|r| Call {
                tool: r.tool.clone().unwrap_or_default(),
                arguments: r.arguments.clone().unwrap_or(Value::Null),
            })
            .collect()
    }

    /// The arguments of every call to `tool`, in arrival order.
    pub fn calls_to(&self, tool: &str) -> Vec<Value> {
        self.calls()
            .into_iter()
            .filter(|c| c.tool == tool)
            .map(|c| c.arguments)
            .collect()
    }

    /// Forgets every request recorded so far.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Waits until at least `count` calls have been recorded, or panics after `timeout`.
    pub async fn wait_for_calls(&self, count: usize, timeout: Duration) {
        let wait = async {
            loop {
                let notified = self.inner.changed.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.calls().len() >= count {
                    return;
                }
                notified.await;
            }
        };
        if tokio::time::timeout(timeout, wait).await.is_err() {
            panic!(
                "waited {timeout:?} for {count} call(s), got {}:\n{}",
                self.calls().len(),
                self.describe()
            );
        }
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
        let requests = self.lock();
        if requests.is_empty() {
            return "  (no requests)\n".to_owned();
        }
        let mut text = String::new();
        for r in requests.iter() {
            let _ = write!(text, "  {:>8.3?} {}", r.received_at, r.method);
            if let Some(tool) = &r.tool {
                let _ = write!(text, " {tool}");
            }
            if let Some(args) = &r.arguments {
                let _ = write!(text, " {args}");
            }
            if let Some(protocol) = &r.protocol {
                let _ = write!(text, " [{protocol}]");
            }
            text.push('\n');
        }
        text
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Request>> {
        // A panic while holding the lock cannot leave the log half-written
        // (push and clear are the only mutations), so a poisoned lock is still usable.
        self.inner
            .requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use rstest::rstest;
    use serde_json::json;

    use super::{Recorder, Request};

    fn call(recorder: &Recorder, tool: &str, arguments: serde_json::Value) {
        let mut request = Request::new("tools/call");
        request.tool = Some(tool.to_owned());
        request.arguments = Some(arguments);
        recorder.record(request);
    }

    #[test]
    fn calls_filters_tools_call_and_keeps_order() {
        let recorder = Recorder::new();
        recorder.record(Request::new("server/discover"));
        call(&recorder, "github.get_issue", json!({"n": 1}));
        recorder.record(Request::new("tools/list"));
        call(&recorder, "github.get_issue", json!({"n": 2}));

        assert_eq!(recorder.requests().len(), 4);
        assert_eq!(
            recorder.calls_to("github.get_issue"),
            [json!({"n": 1}), json!({"n": 2})]
        );
        let times: Vec<_> = recorder.requests().iter().map(|r| r.received_at).collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]), "{times:?}");
    }

    #[test]
    fn clones_share_one_log_and_clear_empties_it() {
        let recorder = Recorder::new();
        let other = recorder.clone();
        call(&other, "a", json!({}));
        assert_eq!(recorder.calls().len(), 1);

        recorder.clear();
        assert!(other.requests().is_empty());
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
    fn describe_lists_every_request() {
        let recorder = Recorder::new();
        assert_eq!(recorder.describe(), "  (no requests)\n");
        let mut request = Request::new("tools/call");
        request.tool = Some("a".into());
        request.arguments = Some(json!({"x": 1}));
        request.protocol = Some("2026-07-28".into());
        recorder.record(request);

        let text = recorder.describe();
        assert!(
            text.contains(r#"tools/call a {"x":1} [2026-07-28]"#),
            "{text}"
        );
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
