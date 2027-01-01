### Fixed

- A command that another process's lock keeps from the store fails with
  `store_busy`: the store was busy, nothing in it was changed, and the same
  command can be run again. The command waits up to 5 s for the lock where SQLite
  lets it, and fails at once where it does not. It was `io_error`, or
  `config_invalid` from `tools`, with "database is locked" (APP-006).
