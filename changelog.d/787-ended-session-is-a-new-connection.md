### Changed

- A Streamable HTTP server that ends its session (HTTP 404) is a new connection to callgate: its
  tools are listed and checked against their pins again before the call that met the 404 is made,
  once, on the new session. Before, it went out there without that check (#787).
- A call whose server restarted, ended its session or said its tools changed while a person
  decided on it is made on that approval when its tool is unchanged. Before, it failed and the
  approval was lost (#787).

### Fixed

- A script's report no longer says "outcome unknown" for a call that callgate knows was not made:
  a `failed` call whose cause is `listing_changed` or `not_sent_in_time` (#787).
