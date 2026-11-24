### Changed

- A server's tool listing is kept until it expires (CON-005): at the listing's `ttlMs`, cut to
  the new `[limits] listing_ttl_max` (`1m` to `7d`, default `24h`), or at that cap when the
  server sends none. A `notifications/tools/list_changed`, a reconnection, or a request for a
  tool the listing lacks lists the server again. Passthrough's `tools/list` is answered from
  the kept listings too. Every listing again passes the listing limits and the pin check.
