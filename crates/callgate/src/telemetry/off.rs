//! A build without the `telemetry` feature: `check` refuses an endpoint,
//! so nothing ever starts, and every span is nothing.

use callgate_proto::trace::SpanContext;

/// What a call span records; nothing is kept.
#[derive(Debug, Default)]
#[allow(
    dead_code,
    reason = "callers set the fields; a build without telemetry reads none"
)]
pub(crate) struct CallEnd {
    pub(crate) verdict: Option<&'static str>,
    pub(crate) rules: Vec<String>,
    pub(crate) result_bytes: Option<usize>,
    pub(crate) error_code: Option<&'static str>,
}

/// A call's span: none without the feature.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CallSpan {}

impl CallSpan {
    pub(crate) fn traceparent(&self) -> String {
        match *self {}
    }
}

/// Telemetry, always off.
#[derive(Debug, Clone, Default)]
pub(crate) struct Telemetry;

impl Telemetry {
    pub(crate) fn off() -> Self {
        Self
    }

    pub(crate) fn run_started(
        &self,
        _run_id: &str,
        _mode: &str,
        _tier: Option<u8>,
        _parent: Option<SpanContext>,
    ) {
    }

    pub(crate) fn call_started(&self, _run_id: &str) -> Option<CallSpan> {
        None
    }

    pub(crate) fn call_ended(
        &self,
        _span: Option<CallSpan>,
        _seq: u64,
        _tool: &str,
        _end: CallEnd,
    ) {
    }

    pub(crate) fn run_finished(&self, _run_id: &str) {}

    pub(crate) async fn stop(&self) {}
}
