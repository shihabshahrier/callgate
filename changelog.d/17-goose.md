### Added

- `callgate init` imports from goose (`--client goose`): the `extensions` of its
  `config.yaml`, under `GOOSE_PATH_ROOT`, the XDG config directory or `%APPDATA%` (CON-002,
  #17). Each entry is read as goose reads it: goose's own extensions are left as they are, a
  disabled one is listed under `skipped`, an `sse` one is warned about, and one goose would
  skip as malformed stops the import, naming the field. The file is edited by its lines and
  read again before it is written, like the other clients' files. goose's system file and
  `GOOSE_ADDITIONAL_CONFIG_FILES` are warned about, with their count, and not changed.

### Security

- A goose `env_keys` entry becomes a secret the store must hold before `init` goes on;
  `init` never reads goose's secrets file. `init` refuses a goose file that holds a YAML
  alias anywhere, and never expands one. The environment names goose never passes to a
  server are dropped, with a warning.
