### Changed

- `matches()` refuses `\b \B \d \D \w \W \s \S`, and the other word boundaries (`\b{start}`,
  `\<` and the rest), whose Unicode meanings let non-ASCII input past an ASCII-minded
  pattern; the error names the explicit class to write instead (`[0-9]`, `\p{Nd}`,
  `[A-Za-z0-9_]`, …).
- An unknown preset name is a config error, so `callgate check` refuses it and `doctor`'s
  config check fails on it. `check` warns that named presets have no effect before
  Phase 2.
- A condition on `user.*` is refused until team mode (Phase 4), and a rule's `unless` key is
  refused with a pointer to `when`; both errors say so (#149).
- `callgate check` warns about an allow rule whose `matches()` pattern sets the `i` flag:
  `(?i)` folds case by Unicode's rules (`k` also matches U+212A), so it admits a few
  look-alike values (#150).
