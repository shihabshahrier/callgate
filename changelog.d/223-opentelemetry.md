### Added

- OpenTelemetry (JRN-006): with `[telemetry] otlp_endpoint` set, `callgate serve` exports a
  `callgate.run` span per run and a `callgate.call` span per call, as OTLP/HTTP protobuf, with
  verdicts, rule ids, the tier and sizes, never arguments, results, scripts or secrets. Each
  downstream call carries its span as `_meta.traceparent`, and a client's valid `traceparent`
  becomes the run's parent. A call cut off when its run ends still exports its span.
  `[telemetry] headers` go with each export, literal or `secret:<name>`. A slow or down
  collector never holds up a call: spans past a queue of 2,048 are dropped and counted.
- `cargo xtask bench-check` reports `gate_overhead_telemetry`, the gate's overhead with
  telemetry on, against the gate's budget.
- Test kit (`callgate-testkit`, not published): `otlp::Collector`, a test OpenTelemetry
  collector. It takes OTLP/HTTP protobuf exports at `/v1/traces`, keeps each request's
  headers and raw body, and decodes its spans (names, ids, times, attributes) for a test to
  check. `Collector::hanging` reads each export and never answers, and
  `Collector::discarding` answers each and keeps only a count (JRN-006, #223).

### Changed

- **From Phase 1:** `[telemetry] otlp_endpoint` is in effect. `check` refuses an `http://`
  endpoint that is not a loopback address, and `[telemetry] headers` that the exporter sets
  itself.
