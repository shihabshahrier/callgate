### Security

- A tool schema is checked against fixed structural bounds before callgate compiles it: a `$ref`
  chain of at most 64, at most 4,096 `$ref`s and 4,096 `$defs` entries, and no `$ref`-only loops.
  A long chain used to overflow the stack and abort `serve`. Schemas now compile once each, on
  a thread with an 8 MiB stack; `callgate tools list`, `diff` and `accept` show a refused
  schema (#334).
