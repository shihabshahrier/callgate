### Added

- Policy conditions can call `matches()` (`s.matches("p")` or `matches(s, "p")`). The
  pattern is a string literal, compiled once when the policy loads, with the `regex`
  crate (linear time, no ReDoS), at most 1 MiB compiled and nested at most 64 deep.

### Changed

- `callgate check` validates every `[[rule]]` with the gate's own compiler: CEL syntax,
  variables, functions, `matches()` patterns and tool patterns. A config it accepts is one
  the gate loads. Conditions that use `now()`, comprehensions or `run.seen()` (which waits
  for taint tracking) are now errors in `check` too.
