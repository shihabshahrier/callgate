### Fixed

- A run that waits for a person within `[approvals] short_wait` is no longer held until its
  deadline when `serve` stops in order (SIGTERM, Ctrl-C or the end of stdin). The run stops
  waiting, as at the end of its short wait, once the dispatcher has shut down, and it is
  released once its records are stored. The next `serve` resumes it at once on a `resume_run`
  or `requestState` retry. After a kill or a crash the run is still resumed at its deadline. A
  stored run is now released only after every record of it is stored (#383).
- A `serve` that stops in order now waits for every run of the process to finish before it
  closes the journal: a run still executing, one concluding as the stop comes, and a resume. Each
  has its end or suspension journaled and its row released, so the next `serve` resumes a stored
  one at once. The wait is bounded at 5 s for the whole stop; a run that has not finished by
  then is named in one warning and is free at its deadline, as after a kill. A script, a
  `resume_run` or a `requestState` retry that comes once the stop has begun is answered
  `executor_unavailable` ("callgate is stopping") and runs nothing (#383).
