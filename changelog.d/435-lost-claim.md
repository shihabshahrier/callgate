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
