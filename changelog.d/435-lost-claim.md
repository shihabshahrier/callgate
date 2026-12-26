### Fixed

- **A resume that lost its run to a newer one writes nothing for it, and sends nothing**
  (APP-006, #435). A process that stalled past its claim on a stored run could go on: it
  could store the run again over the newer resume's row or answer, add calls, results or a
  second `run_finished` after the run's end, and make calls of its own. Each record of a
  claimed run is now stored only while its claim holds the run's row, checked in the same
  transaction, and a call is sent only once its decision is stored. Such a resume answers
  `run_resuming`, or with the run's end once it has one.
- **A resume that was taken over no longer marks the newer one's stored run as run by no
  process** (APP-006, #435), which let a sweep end a run while it ran.
- **A stored run whose resume stopped after its approved call was answered ends**
  (APP-006, #435). Past the request's expiry it was ended as if the call had not been made,
  the store refused that second result, and the run could stay `run_resuming`. It now ends
  with `unknown_outcome` and names the call, and every caller gets that answer.
- **A plan's retry on a run that has ended neither runs the script nor ends the run again**
  (APP-001, APP-006, #435), and gets what the run's end says instead of `approval_decided`.
- **A retry on a run that has ended is no longer told that its call went on when it did
  not** (APP-006, #435). It gets what the run's end says, also when the run's row is gone,
  when another of its requests ended it, and when its plan had changed since it was
  approved.
- **`approval_pending` no longer names a request that was never stored** (APP-006, #435),
  when a newer resume took the run over as it was to be stored again.
