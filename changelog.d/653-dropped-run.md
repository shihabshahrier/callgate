### Security

- A run whose future is dropped before it concludes, as a panic in the task that drives it
  does, no longer gives its worker back to the pool with its script still running there. The
  worker is killed and replaced, so the next run, possibly another session's, can no longer be
  sent the earlier script's output as its own (#653).
