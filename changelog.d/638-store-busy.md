### Fixed

- A command that writes the store while another process holds its write lock for
  longer than 5 s fails with `store_busy`: the store was busy, nothing was changed,
  and the same command can be run again. It was `io_error`, with "database is
  locked" (APP-006).
