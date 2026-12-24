### Added

- `callgate runs show --json` gives each call's result its time, `at`: when the journal recorded it,
  RFC 3339 in UTC to the millisecond, as approvals and grants already show theirs. With
  `duration_ms` it places the call on the wall, which callgate-bench uses to tell the time
  callgate itself took from the servers' when a script's calls run together (#445).
