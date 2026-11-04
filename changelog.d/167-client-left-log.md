### Fixed

- `serve --stdio` no longer logs `ERROR rmcp::service: fail to response message
  error=Broken pipe` when the client closes its stdout mid-session: a client that left is not
  a fault. At `debug`, serve logs once that the client closed stdout (#167).
