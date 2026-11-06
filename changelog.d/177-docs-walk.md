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

### Changed

- `callgate check` warns once for each key, or value, that it accepts but that has no effect
  yet, naming the requirement and phase that give it its effect: `[expose] direct`, `tier`
  `1` and `2`, `conversation_ttl`, the denial limits, `[approvals]` and `otlp_endpoint` (the
  ruling on #177). One table drives both these warnings and config.md's "Not in effect yet"
  rows. `[approvals] timeout` is now a duration of `1s` to `30d`, checked like every other.
- `callgate check` also warns that `[[label]]`, `[label_kinds]` and `[server]
  trust_annotations` have no effect on decisions until GAT-003 (Phase 2): today they shape only
  what `callgate tools` shows. Each file that sets them gets the warning, included files too.
