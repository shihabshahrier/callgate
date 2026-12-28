### Added

- `Journal::tasks` in `callgate-journal`: the tasks a journal keeps for its whole life, each with a
  future that ends when the task has and says whether it panicked (#385).

### Fixed

- A journal whose writer has ended after a panic no longer leaves calls, `flush` and `close` waiting
  for ever (#385). Each gets `journal_error` at once, and no call is permitted.
