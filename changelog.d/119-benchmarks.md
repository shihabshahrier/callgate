### Added

- `cargo xtask bench-check` runs the G7 criterion benchmarks (gate overhead and Tier 0
  `execute_code` latency) in release mode against overview.md's budgets, writes
  `target/bench/phase1.json`, and fails on any miss. The box nightly runs it (#119).

### Changed

- `[journal] durability` sets what a stored decision survives: `process` (the default, SQLite
  WAL with `synchronous = NORMAL`) survives any crash of callgate itself; `fsync`
  (`synchronous = FULL`, and `fullfsync` on macOS) also survives a power loss, at a disk sync
  per decision. The journal synced every write before; `callgate check` accepts only these
  two values.
