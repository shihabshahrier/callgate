### Fixed

- `serve`'s WAL counts (`wal_restart`, shown by `callgate doctor`): `restarts` now counts WAL
  restarts that happened, each seen after the journal's restart write, at all three places that
  make one (after a complete checkpoint, a close at R, and a Case 2 checkpoint). It used to
  count the write itself, so a reader holding the latest snapshot, which keeps SQLite from
  restarting the WAL, made it count a restart that did not happen. A restart seen is written with
  the next count write or as the store closes, so the stored total can be behind, never ahead.
  A new total, `restart_writes`, counts the restart writes made, in the write itself, so the
  write always changes the row and restarts the WAL when no reader holds it. A store from before
  the column gets it with 0. `callgate doctor` shows both ("N WAL restart writes, M WAL
  restarts", and `restart_writes` in `details.wal`): restart writes running ahead of restarts
  mean a reader kept the WAL from restarting. Each restart write and each restart seen is logged
  at `debug` with its site and the WAL's frames before and after (#472).
