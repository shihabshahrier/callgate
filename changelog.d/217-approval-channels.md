### Added

- Approvals reach a person (APP-005). With `[approvals] channels` listing `terminal`, `mcp`
  or `callback` and a rule that asks, the asking call waits live for an answer or
  `[approvals] timeout`, its run's wall time paused, and the first answer from any channel
  decides. An approval makes the call once; a denial gives the model `approval_denied`,
  and the timeout `approval_expired`.
- `callgate approvals list | approve <id> | deny <id> | watch [--json]` answers from a
  terminal of your own, through the store, while a client owns `serve`'s.
- The MCP channel: a 2026-07-28 client that declared elicitation gets `input_required`
  with the request and a signed `requestState`, and retries with its answer; a 2025-era
  client is sent an elicitation.
- The local signed callback: `[approvals.callback]` `url`, `listen` and `secret`. Requests
  are POSTed signed to a loopback URL and retried, each failure journaled; answers come
  signed to a loopback listener.
- `check` holds the channels and the callback's addresses to the rules, and warns when a
  rule asks and no channel is listed; `callgate init` writes `channels = ["mcp",
  "terminal"]`.
- The model-facing codes `approval_denied`, `invalid_answer` and `approval_decided`.

### Security

- Every approval answer, from any channel, is parsed strictly and bounded (fuzz target
  `approval_answer`) and held to its request; the callback listener takes loopback only,
  with no `Origin`, and signed answers no older than 5 minutes.
