### Fixed

- A script whose plan (APP-001) waited past `[approvals] short_wait`, and was stored (#397),
  now counts toward `[limits] denials_per_conversation` as a plan answered within the wait
  does (APP-008, #219). A person's deny of the plan, or its expiry, counts one denial in the
  conversation the script was sent in, and an approval sets the count back to 0, whichever of
  `resume_run`, a `requestState` retry, the same script sent again or `serve`'s sweep goes on
  with the run. Each answer counts once, when its `approval` record is journaled, by whichever
  continuation writes that record. A plan whose request was changed in the store counts
  nothing.
