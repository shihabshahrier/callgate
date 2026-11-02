# CLI reference

The `callgate` commands that exist today, with their flags, exit status and `--json` output. Each feature adds its command here. DX-001 (#40) sets the conventions they all share.

## Shared conventions

- **Exit status:** `0` done; `1` the command ran and failed (a store refused, the config is not valid, a file could not be changed); `2` usage error (an unknown flag, a missing argument, an argument that breaks a rule).
- **`--json`** prints exactly one JSON document on stdout, on success and on failure. The message for people still goes to stderr.
- **`--quiet`** (`-q`) prints nothing on stdout on success. With `--json`, the document is still printed: it is what was asked for. Problems still go to stderr.
- **`--color auto|always|never`** colors the `error`, `warning` and `hint` labels on stderr. `auto` (the default) colors only on a terminal and only when `NO_COLOR` is unset or empty. An explicit `always` colors even when `NO_COLOR` is set. Another value is a usage error.
- **Config discovery**, for every command that reads the config except `check`: `--config <file>`, then `$CALLGATE_CONFIG`, then `./callgate.toml`, then `callgate/callgate.toml` in the user config directory (`$XDG_CONFIG_HOME` or `~/.config` on Linux, `~/Library/Application Support` on macOS, `%APPDATA%` on Windows). The first one found is read.
- **Secret values are never printed**, in any mode and in no error message.
- **No surprises:** `check`, `--version` and every `--help` start no server, open no connection and resolve no secret.

## `callgate check [FILE] [--json]`

Validates a config without starting servers or resolving secrets. `FILE` defaults to `./callgate.toml`. `check` never uses the discovery order: an explicit file, or `./callgate.toml`.

Without `--json`, a valid config prints `<file>: ok (<n> servers, <m> rules)` on stdout, and each problem goes to stderr as `<file>:<line>:<column>: error: <message>` with a `hint:` line. At most 50 problems are shown, then a count of the rest.

With `--json`:

```json
{"file": "callgate.toml", "valid": true, "servers": 2, "rules": 3, "errors": [], "warnings": []}
{"file": "callgate.toml", "valid": false, "servers": null, "rules": null,
 "errors": [{"file": "callgate.toml", "line": 6, "column": 1, "message": "unknown key `arg` in [server.github]", "hint": "did you mean `args`? ..."}],
 "warnings": []}
```

- `errors` and `warnings` list every problem, not only the first 50.
- `file` in a problem is the included file it is in, or the main file.
- `line` and `column` are `null` for a problem about the whole file, for example a file that cannot be read.
