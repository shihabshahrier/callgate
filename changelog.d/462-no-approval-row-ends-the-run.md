### Fixed

- A stored run whose approval request has no row in the approvals store (an outside edit,
  or a store partly restored) now ends with `journal_error`, cause `request_missing`, on
  every path, as the same script sent again already ended it (#462): `resume_run`, a
  `requestState` retry, the identical call of a one-call run and `serve`'s sweep. Nothing
  is replayed or sent. Before, `resume_run` replayed it, and the sweep never ended it.
