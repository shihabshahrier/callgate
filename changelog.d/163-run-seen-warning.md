### Fixed

- `callgate check` warns about every condition the gate evaluates fail-closed in Phase 1:
  a read of `run.seen` as a field (`"pii" in run.seen`, `has(run.seen)`) was evaluated
  fail-closed without a warning (#163).
