### Fixed

- A stored run whose approval request has no row in the approvals store (an outside edit,
  or a store partly restored) now ends with `journal_error`, cause `request_missing`, on
  every path, as the same script sent again already ended it (#462): `resume_run`, a
  `requestState` retry (on the `serve` whose call asked too), the identical call of a
  one-call run and `serve`'s sweep. Nothing is replayed, and none of its remaining calls
  is sent; its other pending requests are closed (a state of their own, `closed`, which
  `runs list` and `runs show` print until the run's end is stored), and one a person already decided keeps
  its `approval` record (and its denial count). A run with any call out, one
  that was let out and has no known result, ends `unknown_outcome` at it instead, as a
  sent call with no recorded result does everywhere else. A run that already
  ended keeps that end, and nothing more is journaled for it; when its answer was not kept
  and it had sent a call, it answers `unknown_outcome`, not `unknown_run`. A
  run some process may still run is not ended, and a request or journal that cannot be
  read ends nothing. Before, `resume_run`
  replayed it, and the sweep never ended it.
- Every claimer of a stored run now reads its journal chain in one place, before it opens
  the stored state (#462): a run whose state does not open, or whose request was refused,
  no longer gets a second end when its chain holds one, and a refusal no longer ends a run
  whose chain could not be read.
