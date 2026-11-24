### Security

- A loaded secret that is all digits is now redacted where a tool returns it as a
  JSON number, in `structuredContent`, `call_tool`'s answer, a script's results and
  the journal (#290): a number whose decimal text holds a secret, whole or as part of
  its digits, in any notation (`4.111111111111111e15` as well as
  `4111111111111111`), becomes the secret's `[REDACTED:<name>]` string. Other numbers
  are unchanged, byte for byte.
