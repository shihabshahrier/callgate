//! OpenTelemetry (JRN-006; data.md, "Telemetry"; rulings on #223). With
//! `[telemetry] otlp_endpoint` set, `serve` exports one span per run
//! (`callgate.run`) and one per call (`callgate.call`, a child of its run's
//! span) to the collector there, as OTLP/HTTP with protobuf, `POST
//! <endpoint>/v1/traces`. Each downstream call carries its call span as
//! `_meta.traceparent`; a client's valid `traceparent` becomes the run
//! span's parent. Without an endpoint nothing starts, and no `traceparent`
//! goes downstream.
//!
//! What a span holds is fixed: ids, names, sequence numbers, verdicts, rule
//! ids, the tier, sizes and error codes, and the tool's name, redacted and
//! escaped. Never an argument, a result, a script or its output, or a
//! secret.
//!
//! Exporting never holds a call up. Finished spans go into a queue of
//! [`QUEUE_SPANS`]; a span that does not fit is dropped and counted, and so
//! are the spans of a failed export, with one `warn` a minute of the host's
//! clock giving each cause's count. One task sends batches, each with
//! [`EXPORT_TIMEOUT`], so a hung collector can only fill the queue, and
//! checks for drops after every export. When `serve` stops, what is queued
//! is sent within [`STOP_FLUSH`].

#[cfg(feature = "telemetry")]
mod export;
#[cfg(feature = "telemetry")]
pub(crate) use export::*;

#[cfg(not(feature = "telemetry"))]
mod off;
#[cfg(not(feature = "telemetry"))]
pub(crate) use off::*;
