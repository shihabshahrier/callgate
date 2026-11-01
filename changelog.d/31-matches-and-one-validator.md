### Added

- Policy conditions can call `matches()` (`s.matches("p")` or `matches(s, "p")`). The
  pattern is a string literal, compiled once when the policy loads, with the `regex`
  crate (linear time, no ReDoS), at most 1 MiB compiled and nested at most 64 deep.

### Changed

- `callgate check` validates every `[[rule]]` with the gate's own compiler: CEL syntax,
  variables, functions, `matches()` patterns and tool patterns. A config it accepts is one
  the gate loads. Conditions that use `now()` or comprehensions are now errors in `check`
  too.

### Security

- Until taint and labels are tracked (Phase 2), conditions that read them (`run.seen`,
  `conv.seen`, `tool.sources`, `tool.sinks`) evaluate fail-closed: an allow rule never
  matches, an ask or deny rule applies. Before this, a gate with no labels saw
  `tool.sinks` as empty, so an allow rule on `tool.sinks.size() == 0` allowed every call.
  `callgate check` warns for each such rule.
