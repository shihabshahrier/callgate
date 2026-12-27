### Fixed

- `serve` ends within 2 s of a panic on its main thread, and ends when a
  task it keeps for its whole life ends early: the callback listener,
  the sweeper of stored runs, telemetry, the journal's observed writer,
  the health checks, or the HTTP listener. It names the task that ended,
  and exits 1 within a deadline of its own (DX-001, #385).
- A task's `JoinError` is shown only as whether it panicked, never as its
  text, which can carry a panic's payload: in the stdio session's end and
  the two plan sites (CRD-003, #43).
