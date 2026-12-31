### Changed

- `serve` sets the stack of its runtime's threads itself, 2 MiB, or `RUST_MIN_STACK` when
  that is larger: `RUST_MIN_STACK` can raise the stack, and no longer lowers it (#783).

### Fixed

- A debug build of `serve` no longer aborts with a stack overflow when a run resumed
  inside a request starts its stdio server again from the run's first call. The large
  futures on that path, and on passthrough's and `call_tool`'s, are boxed, and each such
  path, its input nested to its caps, now uses at most half of the stack; rows run them on
  half the stack (#783).
