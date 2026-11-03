### Added

- `callgate serve` (EXP-001): the MCP front end, over stdio (the default) or Streamable
  HTTP (`--http <addr>`, which prints `listening <url>`). It serves 2026-07-28 clients
  statelessly and falls back to a session for 2025-11-25 clients. Stdout carries only
  protocol messages. It finds its config through `--config`, `CALLGATE_CONFIG`,
  `./callgate.toml` or the user config directory, and refuses an invalid one. Code mode's
  meta-tools come with EXP-002.
- In passthrough, a server's `notifications/progress` for a call reach the client under the
  client's own `progressToken`, when it sent one: at most 10 a second per call, the excess
  dropped, each message redacted, its control characters escaped and cut at 200 characters.
  Code mode forwards no server's progress, and no server's log messages are forwarded.

### Security

- `callgate serve --http` binds loopback addresses only, refuses requests for any host but
  a loopback one (DNS rebinding), and refuses requests whose `Origin` is not its own loopback
  origin on the port it bound (`http://127.0.0.1:<port>`, `http://localhost:<port>` or
  `http://[::1]:<port>`), so no other web page can reach it.

### Fixed

- Two progress-forwarding tests no longer depend on the order in which rmcp's client hands
  notifications to a test's handler; the order on the wire is still checked over raw stdio.
- `callgate serve` answers `prompts/list`, `resources/list` and `resources/templates/list`
  with -32601 (method not found), as it declares neither capability, and accepts
  `logging/setLevel` from 2025-11-25 clients (MCP conformance).
