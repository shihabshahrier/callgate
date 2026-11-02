### Added

- `[server.<name>] headers = { "<Name>" = "secret:<name>" }` for HTTP servers that take an
  API key in a header of their own (`ServerConfig::header` in `callgate-mcp`). Each secret
  is resolved when the connection opens and sent on every request. `callgate check` and the
  dispatcher both validate the names (HTTP tokens, compared without case, none that callgate
  or the MCP transport sets, no `Authorization` next to `auth`) and require each value to be
  a `secret:` reference.

### Security

- `callgate check` and the dispatcher refuse `auth` or `headers` on an `http://` URL to a
  host that is not loopback, so a credential never crosses the network unencrypted; `check`
  also refuses `auth` on a stdio server, as the dispatcher does.
- Header values are marked sensitive, so they never appear in logs or `Debug`.
