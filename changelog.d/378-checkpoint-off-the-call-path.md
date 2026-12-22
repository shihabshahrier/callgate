### Added

- `callgate doctor` reports the journal's WAL in its config check: the size of `-wal`, and
  the store's totals of WAL restarts, closes at 16 MiB, bound checkpoints and reader
  warnings, also in `details.wal`. It warns when `-wal` is past 64 MiB now, or when a
  bound checkpoint or a reader warning is less than 24 hours old, naming the cause (#378).

### Changed

- `serve` checkpoints the journal's WAL on a task of its own, on its own connection, so no
  call's commit copies the WAL into `journal.db` or waits for its syncs (JRN-001, #378).
  The task checkpoints after 1,000 frames not yet copied or 1 s after the first commit,
  makes the small write that restarts the WAL, and past 16 MiB of WAL closes the cycle
  under the write turn. Past 64 MiB a writer checkpoints the WAL itself, or warns once
  that a reader holds it. The `-wal` file returns to at most 32 MiB after a restart. Other
  commands keep SQLite's own checkpoints.

### Fixed

- `serve` closes its pending tools before the journal when it stops, so its exit removes
  `journal.db-wal` and `journal.db-shm`. A client that went away right after a call could
  leave both files behind (#378; shown by
  `jrn_001_a_client_that_goes_away_right_after_a_call_leaves_no_wal_or_shm` and
  `jrn_001_shutdown_lets_a_checkpoint_in_flight_finish_and_leaves_no_wal`).
