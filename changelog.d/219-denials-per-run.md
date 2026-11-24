### Added

- `[limits] denials_per_run` is in effect (APP-008, #219): a script's run ends at its Nth
  denied call, which returns `too_many_denials`. The worker is stopped, so the script cannot
  catch it, and no further call is made. A denial is a deny by rule or by no matching rule,
  `budget_exceeded`, `approval_denied` or `approval_expired`; a refusal before the gate and a
  pending ask do not count. The answer names each refused tool once, never its arguments,
  and the run ends `denied` (`run_finished` has the code and no `limit`). Without the key,
  runs have no denial limit, as before.
