### Changed

- `callgate-journal`'s `test-hooks` feature, which only tests build, reads
  `CALLGATE_TEST_WAL_BOUND=<bytes>`: the WAL's bound in `serve`, with its other two sizes in the
  same proportion. Four JRN-001 tests pass the bound in a few writes instead of 64 MiB of them, so
  a loaded machine no longer brings them near their waits. Builds without `test-hooks` are
  unchanged (#488).
