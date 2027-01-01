### Changed

- The state a call is decided with is read after the check of its arguments for protected
  paths, not before: the run's taint, the conversation's taint and denials, and the live
  grants (#823). In a run with an approved plan, a call's arguments are checked once, not
  twice.
