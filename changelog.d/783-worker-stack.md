### Changed

- `serve` sets the stack of its runtime's threads itself, 2 MiB, so `RUST_MIN_STACK` no
  longer changes it (#783).

### Fixed

- A debug build of `serve` no longer aborts with a stack overflow when a run resumed
  inside a request starts its stdio server again from the run's first call. The large
  futures on that path are boxed, and its deepest known path now uses at most half of the
  stack; rows run it on half the stack (#783).
