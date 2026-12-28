### Fixed

- A 2026-07-28 stdio server that starts more slowly than the warm-up and
  rmcp's 10 s probe is no longer lost to the `initialize` fallback. When
  it refuses `initialize` and names 2026-07-28 in its refusal, callgate
  starts it once more with `server/discover`, within the same `timeout`
  (CON-001, #477).

### Changed

- A server that does not finish starting within its `timeout` is now
  `server_unavailable` ("it did not answer within <n> s (`timeout`)"), not
  `timeout`, which is kept for a call's limit (CON-001, #477). The model
  is told why, for a stdio server and an HTTP one alike: the server did
  not answer within the limit, in seconds, when callgate started or
  connected to it, and the setting's name, `timeout`; nothing the server
  wrote.
