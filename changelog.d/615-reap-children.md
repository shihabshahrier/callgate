### Fixed

- A worker the pool discards, and a schema worker or type checker whose check is cancelled, is now
  waited for by `serve` itself once it is killed, within 5 s, so it no longer stays a zombie until
  another child exits (#615).
