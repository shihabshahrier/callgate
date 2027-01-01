### Fixed

- With `[servers] load = "start"`, a server that a first request lists before `serve`'s load
  reaches it is no longer listed a second time by the load (CON-001, #848). The load takes that
  request's listing while the server's listing is not out of date, whatever its `ttlMs`, and
  lists nothing; no later request is served that listing out of its time.
