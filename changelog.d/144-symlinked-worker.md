### Fixed

- On macOS, a worker reached through a symlinked path starts under Seatbelt: `$TMPDIR` under
  `/var/folders`, a Homebrew-style `bin/` of links, a `CALLGATE_WORKER` under a linked
  directory. A worker or scratch path that cannot be resolved fails with an error naming it
  (#144).
