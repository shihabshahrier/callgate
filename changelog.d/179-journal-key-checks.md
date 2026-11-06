### Fixed

- `callgate doctor` checks the journal MAC key, `callgate.journal-mac`, wherever `serve`
  needs it (#179, DX-005): with the `env` or `file` backend a missing key, or one that is
  not 32 bytes of base64, fails the `secrets` check with how to create it, where before
  every check was `ok` and `serve` then did not start.
- `callgate init --secrets env|file` lists the journal MAC key, with how to create it,
  whenever the config it writes refers to a secret (#179, CON-002). Its "run `callgate init`
  again" hint repeats the `--client`, `--secrets` and `--config` given, where it dropped
  `--config` and so wrote `./callgate.toml` instead.
- The `file` store's hint for a missing secret, `init --secrets file`'s lines to add, and
  `doctor`'s fix quote the secret's name (#180, CRD-001). Unquoted, a name with a `.`, such
  as `callgate.journal-mac`, is a TOML dotted key, and following the hint made the whole
  file invalid.
