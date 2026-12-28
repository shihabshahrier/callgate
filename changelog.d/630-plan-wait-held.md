### Fixed

- A script's plan that is denied, or that expires, while its call still waits is told to that call as
  `approval_denied` or `approval_expired`. `serve`'s own sweep of refused runs could end the run
  first, and the call was then told `approval_decided`, as if its run had gone on in another call.
  The stored run is now held while its call waits, so no sweep, `resume_run` or other `serve` takes
  it (#630).
- A `requestState` retry that declines is told `approval_denied` also when another `serve` has just
  claimed the run to end it. It was told `run_resuming`, to come back in up to two minutes (#630).
