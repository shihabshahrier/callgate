### Added

- `callgate init` imports from goose (`--client goose`): the `extensions` of its
  `config.yaml`, under `GOOSE_PATH_ROOT`, the XDG config directory or `%APPDATA%` (CON-002,
  #17). Each entry is read as goose reads it: goose's own extensions are left as they are, a
  disabled one is listed under `skipped`, an `sse` one is warned about, one whose `type`
  goose v1.64.0 does not have (or none) is left as it is with a warning, and any other one
  goose would skip as malformed stops the import, naming the field. The file is edited by
  its lines and read again before it is written, like the other clients' files. goose's
  system file and `GOOSE_ADDITIONAL_CONFIG_FILES` are warned about, with their count, and
  not changed.

### Security

- A goose `env_keys` entry that a stdio server's environment or a header takes becomes a
  secret the store must hold before `init` goes on; one nothing names is dropped with a
  warning, and one in a `uri` stops that server's import, as does an `envs` value of four
  characters or more, so no credential is written into `callgate.toml`. `init` never reads
  goose's secrets file. Text filled from `envs` has its field's 64 KiB bound, and all of it
  in one file a client file's 64 MiB. `init` refuses a goose file that holds a YAML alias
  anywhere, and never expands one, and one that holds U+0085, U+2028 or U+2029, which
  goose's reader and `init`'s split into lines differently; one of goose's other layers that
  holds one is warned about as unreadable. The environment names goose never passes to a
  server are dropped, with a warning.
