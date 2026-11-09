### Added

- OpenTelemetry (JRN-006): with `[telemetry] otlp_endpoint` set, `callgate serve` exports a
  `callgate.run` span per run and a `callgate.call` span per call, as OTLP/HTTP protobuf, with
  verdicts, rule ids, the tier and sizes, never arguments, results, scripts or secrets. Each
  downstream call carries its span as `_meta.traceparent`, and a client's valid `traceparent`
  becomes the run's parent. `[telemetry] headers` go with each export, literal or
  `secret:<name>`. A slow or down collector never holds up a call: spans past a queue of
  2,048 are dropped and counted.

### Changed

- **From Phase 1:** `[telemetry] otlp_endpoint` is in effect. `check` refuses an `http://`
  endpoint that is not a loopback address.
