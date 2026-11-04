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
- `callgate check` refuses `auth = "oauth"` until CRD-004 and `[expose] mode = "hybrid"` until
  EXP-004 (#181, DX-001). It accepted both, and every start then failed: the dispatcher
  refuses `oauth`, and `serve` refuses `hybrid`.
- `callgate check` refuses a `[execute] tier` other than `auto`, `0`, `1` or `2`, and a
  `language` other than `python`, naming the values there are (#182, DX-001). It checked only
  that each was a string.
