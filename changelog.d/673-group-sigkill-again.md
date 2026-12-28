### Fixed

- On macOS, a stdio server that was starting a child process while callgate ended it could
  leave that child running (CON-003, #673). callgate now sends SIGKILL to the server's
  process group again while anything in it is alive, for up to 2 s, and logs a warning with
  the group's id if something still is.
