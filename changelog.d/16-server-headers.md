### Added

- `[server.<name>] headers = { "<Name>" = "secret:<name>" }` for HTTP servers that take an
  API key in a header of their own. `callgate check` validates the names (HTTP tokens,
  compared without case, none that callgate or the MCP transport sets, no `Authorization`
  next to `auth`) and requires each value to be a `secret:` reference.

### Security

- `callgate check` refuses `auth` or `headers` on an `http://` URL to a host that is not
  loopback, so a credential never crosses the network unencrypted.
