### Added

- `callgate serve` logs on stderr (#103, DX-001): `--log-level` (default `info`; `--quiet`
  means `error`), `CALLGATE_LOG` with `EnvFilter` directives, `--json` for one JSON object
  per line, and `--color` for text lines. At `info` it logs the start, each server's start
  and stop, and one line per call (`run_id`, `tool`, `verdict`, `rule_ids`, `duration_ms`);
  at `debug`, argument and result sizes and each line a stdio server writes on its stderr.

### Security

- Every log line is redacted with the secrets `serve` has loaded (CRD-003), and no level
  logs argument values, results or tool descriptions; other crates log at most `warn`.
- A stdio server's stderr is no longer inherited, where a credential it printed reached
  callgate's stderr unredacted. callgate reads it, redacts each line before cutting it at
  4 KiB, and logs at most 100 lines a second per server.
