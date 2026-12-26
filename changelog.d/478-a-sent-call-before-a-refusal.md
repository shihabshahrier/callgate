### Fixed

- A stored run that sent a call whose outcome is not known, because `serve` stopped
  while the call was out, now ends `unknown_outcome`, naming the call, when its approval
  has expired since, or when another request it waits on is denied or expires (#478).
  Before, it ended `approval_expired` or `approval_denied`, which says the call was not
  made, so a caller could make it a second time. The denial is still recorded and counted,
  and every later `resume_run` gets the same answer. So does a `requestState` retry
  with an old state, which was answered `approval_decided`.
