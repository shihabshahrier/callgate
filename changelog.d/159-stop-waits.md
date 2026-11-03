### Fixed

- Stopping the servers (`Dispatcher::shutdown`, and `callgate doctor` or `callgate serve` on a
  signal) waits for every process group it signalled until it is gone or the grace has
  passed, also when a dropped server's own thread sent the SIGKILL first; before, it could
  return with that group still running (#159).
