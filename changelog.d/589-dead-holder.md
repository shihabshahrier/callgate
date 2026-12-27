### Fixed

- A stored run held by a `serve` that has ended (killed, crashed, or
  stopped without releasing it) is resumed at once, not after its time
  bound (APP-006, #589). Each `serve` holds a lock on a file of its own
  in `held/` beside the journal, and another process takes a hold over
  only when that lock shows its process gone, on a local file system.
  With no such proof the time bounds stand as before. `runs list` and
  `doctor` show a run whose claimer is gone as `interrupted`.
- A `resume_run` whose claim took nothing answers `run_resuming` for a
  run that is still stored, never `unknown_run`.
