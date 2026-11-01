### Added

- Downstream connections (CON-001, `callgate-mcp`): the `Dispatcher` lists tools and calls
  them on stdio and Streamable HTTP servers of both protocol generations, probing with
  `server/discover` and falling back to a 2025-era `initialize` session, which is reused
  and recreated after it expires. A call goes out only with the gate's `Permit` for its
  exact tool and arguments (`tool_mismatch`, `args_mismatch` otherwise); a `Permit` now
  names its tool (`Permit::tool`). Servers start on first use.

### Security

- stdio servers inherit only a short list of environment variables (`PATH`, `HOME` and a
  few others) plus their own `env`, so no server sees callgate's or another server's
  credentials.
