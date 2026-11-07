### Fixed

- `callgate check`'s hints for `[expose] mode = "hybrid"` and for an unknown `[journal]
  durability` name the choices with "or" ("use `code` or `passthrough` for now", "`durability`
  is `process` or `fsync`"), where they listed them with a comma (#177).
