### Changed

- `serve` begins loading its servers once its start is done (CON-001, #485): every server the config
  allows is started and listed at once, in the background, so the first call that needs the catalog waits
  only for what is still loading, and nothing when the load finished before it. `initialize` and
  code mode's `tools/list` do not wait for it; passthrough's `tools/list` waits for what is still
  loading. A server that fails at the load is logged at `debug` and
  reported at the first call that needs it, as before. The first request that needs a server uses
  the load's listing of it once, whatever its `ttlMs`, while it is current.
- `[servers] load = "start"` (the default) or `"first_use"`, which keeps the old behaviour: a server
  starts at the first call that needs it.

### Fixed

- Search no longer offers a tool from an older listing than the one kept (CON-005, #795).
