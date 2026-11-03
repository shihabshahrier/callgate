### Added

- Connection manager (CON-003, `callgate-mcp`): per-server request timeouts (default 60 s)
  and concurrency limits (default 8; calls above the limit queue). A stdio server that exits
  is restarted on the next call, without resending the call it died in. A crash loop holds
  restarts back for 1 s to 60 s. Running stdio servers are health-checked every 30 s
  (`ping`, or `server/discover` on 2026-07-28) and replaced when they stop answering.
  `Dispatcher::health` reports a server's state without starting it. `callgate check`
  validates the `[server.<name>] timeout` (`1s` to `30m`) and `concurrency` (1 to 256) keys.

### Fixed

- A stdio server's processes end with callgate: each server runs in its own process group,
  which `serve` and `doctor` end on shutdown, timeout and Ctrl-C, so a wrapper's children
  (`sh`, `npx`, `uvx`) are not left running (#138). A server's input is closed first; one
  that has not exited 2 s later gets SIGTERM, and SIGKILL 2 s after that.
  `callgate::stop_all_servers` ends every group at once. Shutdown returns once each server's
  stderr has been read to its end, so its last lines are logged. Before each signal callgate
  checks the group is still the server's (still registered, still with members, and while its
  leader exists, a leader in callgate's session), so a reused process id is not signalled
  (#140; #152 tracks the rest). On Windows only the server's own process is ended, until the
  Phase 3 platform work.
- `callgate doctor` stops on Ctrl-C (exit 130) and SIGTERM (exit 143) with the new
  `interrupted` error, and `callgate serve --stdio` stops on SIGINT and SIGTERM: calls in
  flight get their answers if they finish within 2 s, then both end their servers (#138, #140).
- The connection manager's health-check tests wait for the hung server to exit instead of
  betting on timings, so they no longer fail on a loaded machine (#96).
