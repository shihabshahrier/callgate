### Added

- Test kit (`callgate-testkit`, not published): the mock MCP server as a child process,
  `mock-mcp-server`, serving a JSON scenario over stdio or Streamable HTTP and appending
  every request to a record file, tagged per process; a 2025-era-only mode, expiring HTTP
  sessions, a crash after N calls, a frozen server, and environment digests that never
  record a value.
