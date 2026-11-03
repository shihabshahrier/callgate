### Changed

- `matches()` refuses `\b \B \d \D \w \W \s \S`, whose Unicode meanings let non-ASCII input
  past an ASCII-minded pattern; the error names the explicit class to write instead
  (`[0-9]`, `\p{Nd}`, `[A-Za-z0-9_]`, …). `callgate check` refuses an unknown preset name
  and warns that named presets have no effect before Phase 2. A condition on `user.*` is
  refused until team mode (Phase 4), and the error says so (#149).
