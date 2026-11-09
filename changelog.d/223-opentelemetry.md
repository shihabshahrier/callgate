### Added

- Test kit (`callgate-testkit`, not published): `otlp::Collector`, a test OpenTelemetry
  collector. It takes OTLP/HTTP protobuf exports at `/v1/traces`, keeps each request's
  headers and raw body, and decodes its spans (names, ids, times, attributes) for a test to
  check. `Collector::hanging` reads each export and never answers (JRN-006, #223).
