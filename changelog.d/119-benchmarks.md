### Added

- `cargo xtask bench-check` runs the G7 criterion benchmarks (gate overhead and Tier 0
  `execute_code` latency) in release mode against overview.md's budgets, writes
  `target/bench/phase1.json`, and fails on any miss. The box nightly runs it (#119).
