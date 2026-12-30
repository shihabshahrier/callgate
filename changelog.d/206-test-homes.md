### Added

- Test kit (`callgate-testkit`, not published): `home::write_config` writes a test's config and
  `callgate.lock` beside it. The lock pins every tool of each test-kit mock the config serves,
  as the mock lists it, in the format proposed for tool pinning (CON-004, #224). Every Phase 1
  test that serves a mock writes its config through it, so pinning can land without touching
  each test (#206, ruling 4). Phase 1 callgate ignores the file. `home::key` and
  `home::write_secrets_file` give keys and the `file` backend's `secrets.toml`, and
  `MockServer::listed_tools` gives what a mock's `tools/list` returns.
- Test kit: `connect_http_with` connects to `serve --http` with a given client handler, so a
  test's client can answer elicitation. The Phase 2 matrix uses it for APP-005's MCP channel
  over HTTP (#206 H8).

### Changed

- The config's check of server names is one public function,
  `callgate::config::server_name_refusals`, which the `stub_sections` fuzz target uses
  to leave out the names the config refuses. `check` reports the same problems as before.
- `callgate_mcp::scan_stdio_lines` gives each refused line (a repeated key, or nesting
  too deep), with its id when it is an answer, as well as each answer over the bound
  (`ScannedStdioLines`), for the `stdio_line_scan` fuzz target. The target leaves out
  an id longer than the scan keeps by the scan's own limit, `stdio_scan_keeps_id`.
