### Added

- Test kit (`callgate-testkit`, not published): the mock MCP server as a child process,
  `mock-mcp-server`, serving a JSON scenario over stdio or Streamable HTTP and appending
  every request to a record file, tagged per process; a 2025-era-only mode, expiring HTTP
  sessions, a crash after N calls, a frozen server, and environment digests that never
  record a value.
- Test kit: each recorded request also has `arrived` and `answered`, on one clock for every
  mock server, so a test can check that two servers' calls overlapped without timing the
  whole exchange (#151). They are not written to the record file.
- Test kit: the scenario servers from testing.md (`mail`, `repo`, `crm`, `db`, `echo-secret`,
  `rug-pull`, `slow`, `flaky`, `huge`) and the scripted fake model, which plays the
  model's side of an MCP session from a script file.
- Test kit: a mock scenario can answer `tools/list` in pages (`tools_page_size`) and list
  made-up tools of a given description size (`generated_tools`), built page by page, so a
  test can serve a listing of many large pages without writing it out (#162).
