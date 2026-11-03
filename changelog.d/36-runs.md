### Added

- `callgate runs list` (newest first, filtered by `--since`, `--status` and `--limit`) and
  `callgate runs show <id>` (any unique prefix of 6 or more characters) read the journal
  while `callgate serve` writes it (JRN-002). They show each run's script, calls,
  decisions and output, redacted, and with `--json` print the documented records.
  `runs show` reads a run's summary and entries in one read transaction, and every value
  either view prints within one line escapes newlines too, so journal text cannot forge a
  row or field.
- `Journal::close` stores what is queued and closes the store, so a SQLite journal's `-wal`
  and `-shm` files are gone when it returns; `serve` closes its journal at shutdown.

### Changed

- The journal also records what `runs show` needs (JRN-002): a script, redacted and at most
  its first 1 MiB, with the hash of the whole redacted script, and its tier; each call's
  caller; the call a decision is about; a failed call's error code; the output a script's
  client was shown, redacted; and each run's wall-time limit, so a run with no end shows as
  `abandoned` once that limit and a minute have passed.
- A 2026-07-28 client's runs name their client too: its name comes from each request's
  `_meta`, since such a client sends no `initialize`.
