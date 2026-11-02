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

## `callgate serve [--stdio | --http <ADDR>]`

Runs the MCP front end (EXP-001, [interface.md](../architecture/interface.md#mcp-surface)). The config is found in the discovery order above, and `serve` refuses to start if `callgate check` would refuse it.

- `--stdio` (the default) serves one client on stdin and stdout until the client closes stdin.
- `--http <ADDR>` serves Streamable HTTP at `/mcp` on a loopback address (`127.0.0.1` or `::1`; port 0 picks a free one) until SIGINT or SIGTERM. The first stdout line is `listening <url>`. Any other address is a usage error.
- **Output.** Stdout carries only the protocol (`--stdio`) or the `listening` line (`--http`), so `--json` and `--quiet` change nothing. `--color` applies to the messages on stderr.
- **Exit status:** `0` when the client closed stdin or the server was stopped; `1` when the config is not valid, or the server could not start or failed; `2` for a usage error.

## `callgate secrets`

Manages secrets in the store that `[secrets] backend` names (CRD-001): `keychain` (the default), `env` or `file`. The config is found in the discovery order above. Without a config, the store is the keychain. `env` and `file` are read-only, so `set` and `rm` fail on them with `read_only`.

### `callgate secrets set <NAME> [--json]`

Stores a secret. The value is read from stdin without its final newline. When stdin is a terminal, callgate asks for the value without echoing it. A value is never taken from the command line: an extra argument is refused with exit 2 and is not echoed. Everything after `NAME` counts as that refused value, flags included, so put `--json` and the other flags before `NAME`: `callgate secrets set --json github-readonly`.

```json
{"backend": "keychain", "name": "github-readonly", "action": "stored"}
```

### `callgate secrets rm <NAME> [--json]`

Removes a secret.

```json
{"backend": "keychain", "name": "github-readonly", "action": "removed"}
```

### `callgate secrets list [--json]`

Lists the secrets in the store by name, never by value. For the `env` backend it lists the `CALLGATE_SECRET_*` variable names instead. Without `--json` it prints one line per secret: the name, a tab, and the backend.

```json
{"backend": "keychain", "secrets": [{"name": "github-readonly"}]}
{"backend": "env", "secrets": [{"variable": "CALLGATE_SECRET_GITHUB_READONLY"}]}
```

### Failures

With `--json`, each of the three prints this document and exits with the status in the table below:

```json
{"backend": "keychain", "name": "github-readonly", "error": {"code": "value_too_short", "message": "secret `github-readonly` in the `keychain` backend is shorter than 4 characters; use a longer value"}}
```

- `backend` is `null` when the failure came before the store was opened, for example an invalid name or config.
- `name` appears for `set` and `rm` only.
- `message` names the secret and the backend, never a value.

| Code | Exit | Meaning |
|---|---|---|
| `invalid_name` | 2 | The name does not match `^[a-z0-9][a-z0-9_.-]{0,63}$` |
| `value_on_command_line` | 2 | `set` was given a value as an argument |
| `invalid_config` | 1 | The config is not valid (its problems are printed first, as `callgate check` prints them) |
| `empty_value` | 1 | `set` read an empty value |
| `unreadable_value` | 1 | `set` could not read the value: stdin failed, it is larger than 64 KiB, or it is not UTF-8 |
| `value_too_short` | 1 | The value has fewer than 4 characters |
| `secret_missing` | 1 | `rm` (or a later `get`) found no such secret |
| `read_only` | 1 | The `env` and `file` backends cannot store or remove |
| `invalid_entry` | 1 | The keychain refused the entry, or its stored value is not UTF-8 |
| `unreadable_file`, `invalid_file`, `insecure_file` | 1 | The `file` backend's file, or the keychain's names index, cannot be used |
| `backend_unavailable` | 1 | The store cannot be reached, for example a Linux machine without a Secret Service |
