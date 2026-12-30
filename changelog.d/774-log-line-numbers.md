### Fixed

- A `serve --json` log line with a number that holds an all-digit secret is still one JSON
  object: the number is written as the string `[REDACTED:<name>]`. The marker stood there
  without quotes, so the line did not parse; the secret itself was never written (#774).
