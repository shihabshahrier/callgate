### Added

- Conversation taint (#209, GAT-005): every source label that reaches the model in a
  conversation is kept in the journal's store, so it survives a restart and replicas on the
  same store share it. `conv.seen(label)` tests it in every form (`conv.seen("x")`,
  `"x" in conv.seen`, `conv.seen.size()`). A run's taint joins its conversation when the run
  returns its answer, a script's or a direct call's, errors with server text included; a call
  refused by callgate adds nothing.
- The conversation is, in order: `_meta["io.callgate/conversation"]`, the
  `Callgate-Conversation` HTTP header, the transport session (the stdio process, or a
  2025-era HTTP session), or an id minted for a stateless request, which its answer returns
  under the same `_meta` key so later requests can send it back. Until a stateless client
  sends it back, its requests also share their principal's conversation, and `serve` logs that
  once. An id is 1 to 256 characters of `A–Z a–z 0–9 . _ : -`; any other is refused before any
  work, with JSON-RPC `-32602` or, for the header, HTTP 400. An id that holds a loaded secret is
  stored as its MAC. A transport session's conversation lives in memory: a restart of `serve`
  starts it clean.
- `[taint] conversation_ttl` (default `24h`) is in effect: a conversation's taint expires
  after that long with no MCP request, notification or gate check in it. A run is decided with
  at least the taint its conversation had when it started, and a run that waits for a person
  keeps that floor through a suspension. A resumed run's answer adds its taint and its floor to
  both the conversation it started in and the one that resumed it. A later `resume_run` that
  gets the kept answer adds the same taint to its own conversation first, and gets the answer even
  if it was withheld at the run's end because the store failed then. A `requestState` retry
  from another conversation adds the run's taint to its own conversation before it gets the
  waiting call's result.
- Each decision records the conversation taint it read (`conversation_taint`, also in
  `runs show --json`), and each run its conversation (`conversation_id`).
- A new error code, `taint_unavailable`: a call whose conversation's taint the store cannot
  return is denied before it is sent, and a run whose taint the store cannot record has its
  answer withheld.

### Changed

- `conv.seen` is no longer evaluated fail-closed, and `callgate check` no longer warns about
  it. Only `seen()` on anything but `run` and `conv` still is.
- `execute_code` no longer takes `conversation_id`: the model never picks its conversation.
  A call that passes it is refused with `invalid_arguments`.
- A downstream result's `_meta["io.callgate/conversation"]` no longer reaches the client.
