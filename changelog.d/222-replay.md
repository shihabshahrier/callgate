### Added

- `callgate replay <run>` (JRN-005): re-runs a recorded script in a fresh sandboxed worker with
  the run's recorded seed, clock, limits and stubs, answers every call from the run's recorded
  results (a recorded denial included), and compares the output as shown, and the number of
  bytes printed, with the recording. It starts no server, sends nothing, reads the journal
  read-only, resolves `callgate.result-key` and no other secret, and writes nothing. Exit 0 when
  the output matches; exit 1 with an escaped diff when it does not, or naming the call when the
  script makes one the record lacks. A run it cannot replay is refused with `not_a_script_run`,
  `script_truncated`, `script_redacted`, `results_missing` or `results_unreadable`.
- A script's `run_started` records its `seed`, `clock_ms`, `stubs_hash` and every limit in
  effect (`cpu_ms`, `memory_mb`, `output_kb`, `recursion`, `calls_per_run`, beside `wall_ms`),
  and `script_redacted` when redaction changed the script. Its `run_finished` records
  `printed_bytes`, the bytes it printed in all. A run that records results also records the stubs
  it started with, sealed beside its results.
- `callgate_testkit::replay::Recorded::from_store` reads a recorded run back (its script, stubs,
  one outcome per call and its output), so a regression test can be built from a real run.
