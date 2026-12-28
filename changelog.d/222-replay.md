### Added

- `callgate replay <run>` (JRN-005): re-runs a recorded script in a fresh sandboxed worker with
  the run's recorded seed, clock, limits and stubs, answers every call from the run's recorded
  results (a recorded denial included), and compares the output as shown, the number of bytes
  printed, how the run ended and whether every recorded call was made, with the recording. It
  starts no server, sends nothing, reads the journal read-only, resolves `callgate.result-key`
  and no other secret, and writes nothing. Exit 0 when all of them match; exit 1 naming each
  difference, with an escaped diff of the output. A run it cannot replay is refused before any
  worker starts, with `not_a_script_run`, `script_truncated`, `script_redacted`,
  `run_not_finished`, `output_missing`, `output_redacted`, `results_missing` or
  `results_unreadable` (which also covers a start whose limits no config could give).
- A script's `run_started` records its `seed`, `clock_ms`, `stubs_hash` and every limit in
  effect (`cpu_ms`, `memory_mb`, `output_kb`, `recursion`, `calls_per_run`, beside `wall_ms`),
  and `script_redacted` when redaction changed the script. Its `run_finished` records
  `printed_bytes`, the bytes it printed in all, `output_redacted` when redaction changed its
  output, and `failure`, how a script that failed in its worker failed. A run that records results also records the stubs
  it started with, sealed beside its results.
- `callgate_testkit::replay::Recorded::from_store` reads a recorded run back (its script, stubs,
  one outcome per call and its output), so a regression test can be built from a real run.
