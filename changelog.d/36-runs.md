### Added

- `callgate runs list` (newest first, filtered by `--since`, `--status` and `--limit`) and
  `callgate runs show <id>` (any unique prefix of 6 or more characters) read the journal
  while `callgate serve` writes it (JRN-002). They show each run's script, calls,
  decisions and output, redacted, and with `--json` print the documented records.
