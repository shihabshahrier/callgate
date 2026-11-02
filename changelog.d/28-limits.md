### Added

- `[execute.limits]` takes `wall_ms`, `cpu_ms`, `memory_mb`, `output_kb` and `recursion`
  (EXE-003), each an integer from 1 to its hard maximum (600,000 ms for wall and CPU time,
  4,096 MiB, 1,024 KB, a depth of 10,000); `callgate check` reports each value out of range
  on its own line.
- Scripts run under their limits (EXE-003): wall time, CPU time (`RLIMIT_CPU`, set at checkout
  on Linux), memory, tool calls per run (`[limits] calls_per_run`), a fixed 16 MiB cap on what a
  run prints, the 8 MiB protocol message size, recursion depth, and suspensions
  (`calls_per_run` + 1000 tool calls, reads of outputs and lookups together). A run that hits one fails
  with `limit_exceeded`, naming the limit and its configured value, and catching the error in
  the script does not save the run.
- The journal's `run_finished` record names the limit that ended a run in `limit`, and a call
  still waiting for its answer when its run ends gets a result with `status: abandoned`.
- `serve` starts the worker pool in the background at start-up, so the first script finds it
  warm; a pool that cannot start is retried at most once per backoff (1 s, doubling to 60 s).
