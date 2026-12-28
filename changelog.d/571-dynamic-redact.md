### Security

- A `[journal] redact` path now reaches into a plan site's dynamic argument: a keyword, a
  position the tool's stub names, or a `**` mapping that the path starts at is shown as
  `[redacted]` in the plan request (its text, the callback, the MCP form, the stored request
  and the journal's `approval` record) unless its expression is one name. Before, a literal
  inside such an argument, such as `user={'id': n, 'password': '…'}`, was shown and recorded.
  A keyword hidden this way binds its arguments by MAC, so it needs the journal MAC key
  (#571).
