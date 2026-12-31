### Fixed

- `callgate serve` works on a machine with no CA roots, such as a minimal container, when
  its servers are stdio or `http://` ones. An `https://` server, approval callback or
  telemetry collector fails there as an unreachable one does, and the warning and
  `callgate doctor` say that no CA roots were found and name `SSL_CERT_FILE`. Before, every
  HTTP server failed with `builder error`, and a callback or a collector stopped `serve`
  (CON-001).
