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

/// A call's span: nothing without the feature.
#[must_use = "a call span ends with `end`"]
pub(crate) struct OpenCall;

impl OpenCall {
    pub(crate) fn traceparent(&self) -> Option<String> {
        None
    }

    pub(crate) fn recording(&self) -> bool {
        false
    }

    pub(crate) fn allowed(&mut self, _rules: &[String]) {}

    pub(crate) fn end(self, _end: CallEnd) {}
}

/// Telemetry, always off.
#[derive(Debug, Clone, Default)]
pub(crate) struct Telemetry;

impl Telemetry {
    pub(crate) fn off() -> Self {
        Self
    }

    /// No exporter, so no member of `serve`'s set (#385).
    pub(crate) fn ended(&self) -> Option<crate::lifetime::Ended> {
        None
    }

    pub(crate) fn run_started(
        &self,
        _run_id: &str,
        _mode: &str,
        _tier: Option<u8>,
        _parent: Option<SpanContext>,
    ) {
    }

    pub(crate) fn call_started(&self, _run_id: &str, _seq: u64, _tool: &str) -> OpenCall {
        OpenCall
    }

    pub(crate) fn run_finished(&self, _run_id: &str, _code: Option<&str>) {}

    /// No span is ever open.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn open_runs(&self) -> Vec<String> {
        Vec::new()
    }

    pub(crate) async fn stop(&self) {}
}
