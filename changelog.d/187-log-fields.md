### Security

- `serve`'s logs redact each message and field before they are escaped or serialized (#187,
  CRD-003). The line-level pass ran after escaping, so a secret holding a character the log
  escapes (a control character, DEL, C1, an invisible character, or a quote inside a Debug
  form in JSON) passed it. The line-level pass stays as a backstop.
