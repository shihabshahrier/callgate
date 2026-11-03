### Added

- `callgate runs list` (newest first, filtered by `--since`, `--status` and `--limit`) and
  `callgate runs show <id>` (any unique prefix of 6 or more characters) read the journal
  while `callgate serve` writes it (JRN-002). They show each run's script, calls,
  decisions and output, redacted, and with `--json` print the documented records.

### Changed

- The journal also records what `runs show` needs (JRN-002): a script, redacted and at most
  its first 1 MiB, with the hash of the whole redacted script, and its tier; each call's
  caller; the call a decision is about; a failed call's error code; the output a script's
  client was shown, redacted; and each run's wall-time limit, so a run with no end shows as
  `abandoned` once that limit and a minute have passed.
- A 2026-07-28 client's runs name their client too: its name comes from each request's
  `_meta`, since such a client sends no `initialize`.
