### Security

- A loaded secret that is all digits is now redacted where a tool returns it as a
  JSON number, in `structuredContent`, `call_tool`'s answer, a script's results and
  the journal (#290): a number that holds a secret, in any notation
  (`4.111111111111111e15` as well as `4111111111111111`), becomes the secret's
  `[REDACTED:<name>]` string. A secret with leading zeros is matched by its significant
  digits; one with fewer than 4 of them only by value. A string that is wholly a number
  literal is matched as a number, and in passthrough a text block that is wholly JSON
  is redacted as JSON. A progress notification whose numbers hold a secret is dropped.
  Other numbers are unchanged in value.
- `callgate doctor` warns, by name, for each all-digit secret shorter than 8 digits:
  every number that holds it is redacted.
