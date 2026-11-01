### Added

- `callgate serve` (EXP-001): the MCP front end, over stdio (the default) or Streamable
  HTTP (`--http <addr>`, which prints `listening <url>`). It serves 2026-07-28 clients
  statelessly and falls back to a session for 2025-11-25 clients. Stdout carries only
  protocol messages. It finds its config through `--config`, `CALLGATE_CONFIG`,
  `./callgate.toml` or the user config directory, and refuses an invalid one. No tools are
  exposed yet (EXP-002 and EXP-003 add them).

### Security

- `callgate serve --http` binds loopback addresses only, refuses requests for any host but
  a loopback one (DNS rebinding), and refuses requests that carry an `Origin` header, so no
  web page can reach it.
