### Added

- `[execute.limits]` takes `wall_ms`, `cpu_ms`, `memory_mb`, `output_kb` and `recursion`
  (EXE-003), each an integer from 1 to its hard maximum (600,000 ms for wall and CPU time,
  4,096 MiB, 1,024 KB, a depth of 10,000); `callgate check` reports each value out of range
  on its own line.
