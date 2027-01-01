### Fixed

- A 2026-07-28 HTTP request has no session, whatever `Mcp-Session-Id` header it carries (#815).
  callgate took the header for the request's session, so such a request had that session's
  kept outputs and not its own.
