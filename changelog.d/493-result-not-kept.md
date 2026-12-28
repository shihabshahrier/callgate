### Fixed

- A stored script run that reaches a call whose result is in the journal, and whose payload
  was not kept, stops with `journal_error`, cause `result_not_kept`, naming the call (JRN-004).
  It used to stop with `unknown_outcome` and add a second, contradicting `unknown` result to
  the journal, or end with `request_missing` when its approval request was gone.
