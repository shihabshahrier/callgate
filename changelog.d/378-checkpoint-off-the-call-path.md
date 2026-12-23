### Added

- `callgate doctor` reports the journal's WAL in its config check: the size of `-wal`, and
  the store's totals of restart writes, closes at 16 MiB tried and those that fell short,
  bound checkpoints and reader warnings, also in `details.wal`. It warns when `-wal` is
  past 64 MiB now, or when a bound checkpoint or a reader warning is less than 24 hours
  old or dated in the future, naming the cause (#378).

### Changed

- `serve` checkpoints the journal's WAL on a task of its own, on its own connection, so a
  call's commit no longer copies the WAL into `journal.db` or waits for its syncs
  (JRN-001, #378). The task checkpoints after the commit that takes the WAL to 1,000
  frames not yet copied (or the next one), and 1 s after a commit or after a checkpoint a
  reader kept short; it makes the small write that restarts the WAL, and past 16 MiB of
  WAL closes the cycle under the write turn. A supervisor starts the task again if it
  ends. Past 64 MiB, if the task has ended or falls behind for 2 s, a writer checkpoints
  the WAL itself under the next write turn. `serve` warns once when readers kept two
  checkpoints a second apart from copying the WAL past 64 MiB, and once a minute when
  `-wal` has stayed past 64 MiB for 10 s, whatever the cause. After a restart that
  `serve` makes, `-wal` returns to at most 32 MiB. Other commands keep SQLite's own
  checkpoints.

### Fixed

- `serve` closes its pending tools before the journal when it stops, so its exit removes
  `journal.db-wal` and `journal.db-shm`. A client that went away right after a call could
  leave both files behind (#378; shown by
  `jrn_001_a_client_that_goes_away_right_after_a_call_leaves_no_wal_or_shm` and
  `jrn_001_shutdown_lets_a_checkpoint_in_flight_finish_and_leaves_no_wal`).
