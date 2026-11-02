### Added

- Python stubs from tool schemas (TYP-001, TYP-002, `callgate-catalog`): `python_stub`
  writes a server's tools as one module of keyword-only functions with `TypedDict`
  classes, and `python_tool_stub` writes one tool for `get_tool`. Return types come from
  each tool's `outputSchema`. The mapping is documented in interface.md, "Script stubs".
- Stubs are checked against the published tool schemas of GitHub, Slack, Google Maps,
  Brave Search, Linear and the reference filesystem server, and against BikroyBuddy's.

### Security

- Tool and parameter descriptions and titles, which a server controls, appear in stubs
  only inside docstrings, without control, bidi or zero-width characters and with quotes
  and backslashes escaped; names are generated identifiers, and only local `$ref`s are
  followed.
