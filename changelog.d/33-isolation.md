### Security

- On macOS, `callgate serve` re-execs itself once without its `CALLGATE_SECRET_*` variables
  and takes their values over a pipe, so another process of the user cannot read them from
  its exec-time environment (#111). If the re-exec fails, `serve` refuses to start.

### Changed

- A stdio server's process gets `LANG` and `TMPDIR` too, when they are set, on top of the
  MCP SDKs' `HOME`, `LOGNAME`, `PATH`, `SHELL`, `TERM` and `USER` (#114).

### Added

- `[server.<name>] env_inherit` names more of `serve`'s environment variables a stdio
  server gets, for example `HTTPS_PROXY`: names only, never values. `callgate check` refuses
  `CALLGATE_*` names and anything that is not `[A-Z_][A-Z0-9_]*`.
