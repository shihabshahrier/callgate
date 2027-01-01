### Fixed

- When `serve` ends on a panic on its main thread, at its early end's deadline, or on a write to
  a closed output, it starts no server, worker, schema worker or type checker once it began to
  kill those it has. Before, a request that waited behind a server's start could start that
  server again while `serve` ended, and the new process was left running (DX-001, #850).
