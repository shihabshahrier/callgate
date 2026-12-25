### Added

- `[server.<name>] listing_ttl_min` keeps a server's tool listing at least that long, whatever
  its `ttlMs` says (`1s` to `7d`, at most `[limits] listing_ttl_max`; unset by default). A server
  that sends `ttlMs: 0`, as the Python MCP SDK does unless told otherwise, is listed again on
  every request; `callgate doctor` now notes such servers, and `--json` has
  `listed_on_every_request` on each listed server's entry (CON-005, #490).
