### Added

- Test kit (`callgate-testkit`, not published): two switches of the mock server's stdio
  scenario. `crash_after_cancel` ends the process with the given status when a call arrives
  after it was sent a `notifications/cancelled`, and `stdout_before_results` writes a line
  to stdout before each call's result (#691).

### Changed

- The docs say what happens to a stdio server that ends when a call to it is cancelled, at
  a run's wall time or past the server's `timeout`: the calls that were out to it fail with
  `server_unavailable` and may or may not have taken effect, and the next call starts the
  server again. `errors.md` says so under `server_unavailable`, with what to try, and
  data.md says that a line on a server's stdout that is not a JSON-RPC message is dropped
  (#691).
