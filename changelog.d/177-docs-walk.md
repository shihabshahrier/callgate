### Added

- A README quickstart, from a source install to a first call through the gate, and a config
  reference, `docs/reference/config.md`, with every key's type, default and bounds, and which
  keys have no effect yet. Tests hold both to the code: every key the checker accepts has a row,
  every flag a command takes is in its cli.md heading, and every TOML example passes
  `callgate check` (#177).

### Fixed

- The docs where the Phase 1 docs walk found them wrong: cli.md's usage lines (`--config`,
  `--log-level`), `init --config` and `--client`, and `--json` on `serve`; interface.md's
  identifier collisions, `auth = "oauth"`, and its command list; data.md's stdio environment;
  gate.md's included files; runtime.md's limits (#177).
