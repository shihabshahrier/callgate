### Added

- Downstream connections (CON-001, `callgate-mcp`): the `Dispatcher` lists tools and calls
  them on stdio and Streamable HTTP servers of both protocol generations, probing with
  `server/discover` and falling back to a 2025-era `initialize` session, which is reused
  and recreated after it expires. A call goes out only with the gate's `Permit` for its
  exact tool and arguments (`tool_mismatch`, `args_mismatch` otherwise); a `Permit` now
  names its tool (`Permit::tool`). Servers start on first use.

### Security

- A downstream server whose `initialize` answers with a `protocolVersion` callgate does not
  support fails its connection with a DX-002 error that names the supported revisions and
  quotes the value escaped and cut to 64 characters (#139).
- `secret:<name>` references in a server's `env`, and in an HTTP server's `auth` (a bearer
  token), are resolved from the secret store when the server starts, in callgate's process
  only; a missing secret fails the start, naming the secret and its backend.

- stdio servers inherit only a short list of environment variables (`PATH`, `HOME` and a
  few others) plus their own `env`, so no server sees callgate's or another server's
  credentials.

- An HTTP server with `auth` must use `https://`, or `http://` only to a loopback address,
  so a bearer token never crosses the network unencrypted.
