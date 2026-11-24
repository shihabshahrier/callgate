### Fixed

- A stdio server slow to start, as on a loaded machine, is no longer lost to
  rmcp's 10 s `server/discover` probe ("conflict initialized response id",
  or a 2026-07-28 server refusing the fallback `initialize`): callgate first
  waits for the server to answer the same probe, for at most half its
  `timeout` (less where rmcp's 10 s probe would not fit after it, and not
  at all for a `timeout` of 12 s or less), and drops the answer to any
  probe given up, whatever form its id takes. A server that ignores
  `server/discover` now starts after that wait plus 10 s (up to 40 s at the
  default `timeout`), where it took 10 s.
- `callgate runs list` and `runs show` on a journal store that only
  `callgate tools` has opened (pending tools, no journal yet) find no runs,
  rather than failing with "no such table: journal_entries". A store that
  has any of the journal's tables but lost `journal_entries` still fails.
