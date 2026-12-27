### Fixed

- A client is told that a run waits only once the run can be resumed (#405, APP-006). On the
  MCP channel, the `input_required` of a run stored with no live wait (`short_wait = "0s"`)
  went out before the run's teardown: a retry sent at once could be told `run_resuming`, and a
  `serve` killed then left the row to its lease. It now goes out once the run is stored, its
  worker is back and its row is free, as `approval_pending` already did. A teardown that takes
  more than 10 s is not waited for: the client is answered, and `serve` logs a warning that
  names the run and counts such answers.
