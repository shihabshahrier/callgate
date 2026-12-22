### Fixed

- A run that waits for a person within `[approvals] short_wait` is no longer held until its
  deadline when `serve` stops in order (SIGTERM, Ctrl-C or the end of stdin). The run stops
  waiting, as at the end of its short wait, once the dispatcher has shut down, and it is
  released once its records are stored. The next `serve` resumes it at once on a `resume_run`
  or `requestState` retry. After a kill or a crash the run is still resumed at its deadline. A
  stored run is now released only after every record of it is stored (#383).
