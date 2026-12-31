### Changed

- A Streamable HTTP server that ends its session (HTTP 404) is a new connection to callgate: its
  tools are listed and checked against their pins again before anything is called. The request
  that met the 404 fails with `server_unavailable` (cause `listing_changed`) and is not sent
  again; before, it went out on the new session without that check (#787).
