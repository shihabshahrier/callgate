### Fixed

- `callgate check` no longer warns for `trust_annotations = false`, the default, which can
  change nothing; only `true` warns that it has no effect on decisions yet (#191).
