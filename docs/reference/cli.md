# CLI reference

The `callgate` commands that exist today, with their flags, exit status and `--json` output. Each feature adds its command here. DX-001 (#40) sets the conventions they all share.

## Shared conventions

- **Exit status:** `0` done; `1` the command ran and failed (a store refused, the config is not valid, a file could not be changed); `2` usage error (an unknown flag, a missing argument, an argument that breaks a rule).
- **`--json`** prints exactly one JSON document on stdout, on success and on failure. The message for people still goes to stderr.
- **Secret values are never printed**, in any mode and in no error message.

## `callgate secrets`

Manages secrets in the store that `[secrets] backend` names (CRD-001): `keychain` (the default), `env` or `file`. The config is found as `callgate check` finds it (`--config FILE`, `$CALLGATE_CONFIG`, `./callgate.toml`, then `callgate/callgate.toml` in the user config directory). Without a config, the store is the keychain. `env` and `file` are read-only, so `set` and `rm` fail on them with `read_only`.

### `callgate secrets set <NAME> [--json]`

Stores a secret. The value is read from stdin without its final newline. When stdin is a terminal, callgate asks for the value without echoing it. A value is never taken from the command line: an extra argument is refused with exit 2 and is not echoed.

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
