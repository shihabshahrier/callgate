### Fixed

- `cargo xtask oracle-diff`'s output no longer names its temporary directory: a load error
  names files relative to the case, so the same cases always give the same output (#164).
