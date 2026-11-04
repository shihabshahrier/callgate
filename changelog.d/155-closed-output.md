### Fixed

- A closed stdout or stderr, as `| head` leaves it, no longer crashes a command with a panic
  (exit 101): the command stops writing and exits 141 with no message. Any other failed
  write, such as a full disk, is reported on stderr and exits 1 (#155).
- `serve --stdio` ends its session (exit 0) when its stdout closes, at the handshake or later,
  as when its input closes: stdout is its MCP transport, so the client left. A closed stderr
  drops `serve`'s logs and it keeps serving (#155).
