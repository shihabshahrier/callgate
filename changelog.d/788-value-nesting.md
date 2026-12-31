### Changed

- One limit now holds for every value a script and its worker exchange: 60 levels of lists and
  objects, the sandbox protocol's 64 per message less the 4 a batch's argument is wrapped in
  (EXE-001, #788). Each list, tuple or dict inside another counts one level, so
  `{"a": [[1], []]}` nests 3. A tool argument or a tool's result nested 61 or 62 levels, which
  a lone call passed before, is now refused: the argument raises `TypeError` in the script and
  the call is not sent, and the result is an error of its call.
- A script's final value has its parts past 60 levels written as their `repr()` text, where
  that began past 64 (#788).

### Fixed

- The worker let some tool arguments through whose message the host then refused, and the run
  ended with `internal_error`: in a lone call nested 63 or 64 levels, in an `asyncio.gather` 61
  to 64. They now raise `TypeError` in the script (#788).
- A tool's result nested 63 levels or more stopped the run's worker with `internal_error`. Any
  result nested past 60 is now an error of that call alone: the script catches
  `unsupported_response` as a `RuntimeError` and goes on. The journal has the call as made,
  `ok`, with `too_deep` (`{"depth", "limit"}`), and `runs show` shows it (#788).
- A final value nested 64 levels or more ended the run with `internal_error`; its parts past 60
  are now written as their `repr()` text (#788).
