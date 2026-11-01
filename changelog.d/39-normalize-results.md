### Added

- Result normalization (TYP-003, `callgate-catalog::normalize`): `isError` becomes a tool
  error (message capped at 2,000 characters); `structuredContent` is used when it is valid
  against the tool's output schema (validated without fetching any `$ref`, and with
  linear-time patterns); one text block holding a JSON object or array is parsed; other
  text stays text; images, audio and blobs are described by type, size and SHA-256, never
  passed on.
