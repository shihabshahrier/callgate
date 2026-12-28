### Fixed

- A stored run whose journal holds an entry that does not decode (a kind a later build wrote, or
  a damaged file) now ends once with `journal_error`, as a run whose journal does not verify does
  (#498). Before, it read as a journal that could not be read: every resume answered
  `store_unavailable`, the sweep claimed it again on every pass, and the run, its request and its
  run grants never ended.
