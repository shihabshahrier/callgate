### Fixed

- A stdio server slow to start, as on a loaded machine, is no longer lost to
  rmcp's 10 s `server/discover` probe ("conflict initialized response id",
  or a 2026-07-28 server refusing the fallback `initialize`): callgate first
  waits for the server to answer the same probe, for at most half its
  `timeout`, and drops the answer to any probe given up.
- `callgate runs list` and `runs show` on a journal store that only
  `callgate tools` has opened (pending tools, no journal yet) find no runs,
  rather than failing with "no such table: journal_entries".
