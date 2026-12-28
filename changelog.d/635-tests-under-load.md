### Fixed

- Four groups of tests that could fail on a loaded machine no longer do so for its slowness:
  the compile-fail tests run one at a time with time for a cold build, and the tests of
  `serve`'s start, of a stopped `serve`'s store and of the type checker's backoff wait for
  what they expect. Nothing callgate does has changed (#632, #634, #635, #641).
