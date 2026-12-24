### Fixed

- A script whose plan (APP-001) waited past `[approvals] short_wait`, and was stored (#397),
  now counts toward `[limits] denials_per_conversation` as a plan answered within the wait
  does (APP-008, #219). A person's deny of the plan, or its expiry, counts one denial in the
  conversation the script was sent in, and an approval sets the count back to 0, whichever of
  `resume_run`, a `requestState` retry, the same script sent again or `serve`'s sweep goes on
  with the run, and an approval that is never used resets too. Each answer counts once, once
  its `approval` record is stored, by the continuation that marks the request counted, in the
  same store transaction as the count: a record the store did not take counts nothing until a
  later continuation stores it, a second record of the same answer counts nothing, and a run
  that ended counts nothing more. A plan still pending
  past its expiry whose continuation stopped ends as an expiry when it is claimed again. A plan
  whose request was changed in the store, or whose journal chain does not verify, counts
  nothing.
