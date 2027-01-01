### Fixed

- A command whose stdout or stderr closed ends within 6 s, whatever the stop of its servers does.
  Before, `serve` could stay alive for good when a write to its stderr failed while a server was
  being stopped: the stop's own log line waited for the lock the failed write held (DX-001, #853).
