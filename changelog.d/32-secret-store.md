### Added

- Secret stores (CRD-001, `callgate-secrets`): secret names (`^[a-z0-9][a-z0-9_.-]{0,63}$`),
  the `env` backend (`CALLGATE_SECRET_<NAME>`) and the `file` backend (a TOML file only its
  owner can read), both read-only. Values are held zeroized-on-drop, never shown by `Debug`
  or errors, and refused below 4 characters.
- `callgate secrets set|list|rm`, on the `[secrets] backend` of the config. `set` reads the
  value from stdin and refuses one on the command line without echoing it; `list` prints
  names only.
- `callgate check` validates `[secrets]` (`backend`, `file`) and applies the secret-name rule
  to every `secret:` reference.
