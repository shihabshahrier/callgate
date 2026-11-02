### Added

- Tool search (DIS-001, `callgate-catalog`): `Catalog` indexes every server's tools and
  ranks them for a query with BM25 over tool names, parameter names, server names and
  descriptions, exact names first; under 5 ms p99 over 5,000 tools. The ranking is
  documented in interface.md, "Search". A plural acronym is one token (`APIs` finds
  `apis`), not two halves.
