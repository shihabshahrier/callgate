### Added

- `callgate::config::effective(&Loaded)` (library API) gives the value in effect for every
  config key that has a default, keyed by its path in `docs/reference/config.md`, as TOML text
  (#197, DX-001). `callgate-mcp`'s `ServerConfig::configured` shows what a server was built
  with, and `callgate-journal` exports `DEFAULT_QUEUE_CAPACITY` and `DEFAULT_WRITE_TIMEOUT`.

### Changed

- `serve` applies each config default in one place, the one `effective` shows, and a test holds
  config.md's `Default` column to it. Nothing `serve` does changes.
