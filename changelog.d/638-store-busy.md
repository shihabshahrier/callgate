### Fixed

- A command that finds the store locked by another process, and still locked after
  the 5 s it may wait, fails with `store_busy`: the store was busy, nothing in it
  was changed, and the same command can be run again. It was `io_error`, or
  `config_invalid` from `tools`, with "database is locked" (APP-006).
