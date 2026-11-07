### Fixed

- A secret is also redacted in its Debug-escaped form, as Rust's `{:?}` shows it in a panic's
  message or a quoted key, where that differs from its JSON-escaped form (a control character, or
  a character Debug writes as `\u{…}`). This closes a residual data.md listed (#43).
