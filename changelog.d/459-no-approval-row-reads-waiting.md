### Fixed

- `callgate runs list` and `runs show` read a stored run's request that has no row in the
  approvals store as open, as `callgate doctor` already counted it (#459): the run lists as
  `waiting`, no longer `denied` or `expired` from its other requests.
