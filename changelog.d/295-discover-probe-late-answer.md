### Fixed

- A stdio or HTTP server that answers the `server/discover` probe after
  callgate fell back to `initialize` (no answer within rmcp's 10 s, as on a
  loaded machine) no longer fails its session with "conflict initialized
  response id": the late answer to the given-up probe is dropped.
- `callgate runs list` and `runs show` on a journal store that only
  `callgate tools` has opened (pending tools, no journal yet) find no runs,
  rather than failing with "no such table: journal_entries".
