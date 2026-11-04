### Fixed

- `callgate check` warns about every condition the gate evaluates fail-closed in Phase 1:
  a read of `run.seen` as a field (`"pii" in run.seen`, `has(run.seen)`) was evaluated
  fail-closed without a warning (#163).
- An index by a string literal reads as its field when the gate decides whether a condition
  needs taint or labels: `tool["name"]` and `tool["server"]` are no longer evaluated
  fail-closed as label reads, and `run["calls"]` stays a read of `run.calls` (#163).
