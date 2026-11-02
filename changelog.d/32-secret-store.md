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
- The `keychain` backend, the default: the macOS login keychain, the Windows Credential
  Manager, or the Secret Service on Linux and other Unix systems, through keyring-core. It
  stores and removes secrets, refuses values below 4 characters before storing them, and keeps
  the names it holds in `callgate/keychain-names` in the user data directory for `secrets list`.
- `callgate secrets set` asks for the value without echoing it when stdin is a terminal, and
  refuses an empty value.
- `callgate secrets set` and `rm` take `--json`, and with `--json` all three print one JSON
  document even on failure, with an error code (docs/reference/cli.md).

### Security

- `callgate secrets set` zeroes the buffer it reads a piped value into, also when it refuses
  the value (larger than 64 KiB, or not UTF-8), and stores the value without leaving an
  unzeroed copy behind.
