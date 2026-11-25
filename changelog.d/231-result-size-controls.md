### Added

- Size controls on tool results (DAT-002): `[limits] result_kb` (64 by default) bounds
  one `call_tool` or passthrough result the client gets, and `run_results_mb` (64 by
  default) bounds what all of a script's tool results add up to.
- A `call_tool` result past `result_kb` is cut at a character boundary with EXE-004's
  notice line and `_meta["io.callgate/truncated"]`; the whole result is kept behind a
  handle that a later script of the session reads with `callgate.read_output`.
- A passthrough result past `result_kb` is cut block by block, with a notice for each
  block left out and a final notice; in `hybrid` the whole result is kept, as JSON.
- A passthrough result of a tool with an `outputSchema` keeps its `structuredContent`
  whole when it fits, cutting the content blocks in the room left; when it alone is
  over `result_kb`, the cut answer is `isError: true`.
- A script whose results pass `run_results_mb` ends with `limit_exceeded`; the result
  that passed it never reaches the script, and the journal records `limit: "results"`.
- The journal's result record, and `callgate runs show`, say how a result was cut:
  its size, the size shown and the handle, never the cut content.

### Security

- A `call_tool` answer of JSON is redacted as text too before it is cut, so a numeric
  secret is never shown in part across the cut.

### Changed

- A downstream server can no longer set `_meta["io.callgate/truncated"]` on a
  passthrough result: callgate removes the key, so only callgate marks a cut.
