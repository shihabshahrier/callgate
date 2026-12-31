### Fixed

- A `serve --json` log line with a number field that holds an all-digit secret is still one
  JSON object: the number is written as the string `[REDACTED:<name>]`. The marker stood
  there without quotes, so the line did not parse; and for a secret with leading zeros the
  number was written as it was, with the secret's other digits (#774).
