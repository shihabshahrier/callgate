### Changed

- A script waiting for its plan's approval is stored like a run that asks (APP-001, APP-006,
  #397). With the store of suspended runs (code mode with an approval channel), past
  `short_wait` the client gets `approval_pending` naming the plan's request, the run and its
  expiry, and keeps no call open. `resume_run`, a `requestState` retry or the same script sent
  again in the same conversation starts the run under the plan once it is approved, on any
  `serve` of the store, and gives a denial or expiry once. `runs list` shows such a run as
  `waiting`, `denied` or `expired`, never `abandoned`.
- A plan that no longer holds when its stored run continues ends the run, unrun. A broken
  seal answers `approval_unavailable`. A plan that differs when analyzed again, because the
  policy or the tools changed, answers `invalid_answer`, saying the plan changed since it was
  approved. The answer is kept and given once, and the same script sent again asks for a new
  plan, even when the change is reverted.
- A plan's `requestState` retried with a script other than the plan's, or with another run's
  state, gets `invalid_answer` before its answer is taken, and changes nothing.
- `serve`'s start-up sweep of stored runs refused by their request also ends a run whose
  claimer stopped mid-way, once its claim's lease has passed, as a `resume_run` would. Before,
  only runs never claimed were swept, so such a run had no end until someone resumed it. This
  changes #368's sweep for every stored run, not only plan waits (APP-006).
