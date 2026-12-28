### Added

- `callgate init` imports from Claude Desktop (`--client claude-desktop`), Codex
  (`--client codex`: `$CODEX_HOME/config.toml` and `.codex/config.toml`) and VS Code
  (`--client vscode`: `.vscode/mcp.json`, the profile's `mcp.json`, the Copilot harness's
  `mcp-config.json` and `.mcp.json`), beside Claude Code and Cursor (CON-002, #17). A file
  that several programs read is read, imported and rewired once, and the output names every
  program that reads it (`clients` in `--json`). A disabled Codex server stays where it is
  and is listed under `skipped`.
- A field that confined a server or changed how it starts, and that callgate cannot keep,
  stops the import, naming it; a field that limits the model's tools is not imported and is
  named in a warning. Servers left where no client of `init` reads them (VS Code's
  `settings.json`, `.github/mcp.json`, Codex's profile files) are warned about, with their
  count.

### Changed

- `init` now takes only the imported entries out of a client file and puts one callgate
  entry in their place, keeping every other byte, comments and trailing commas included; the
  edited file is read again before it is written. `--undo` gives the backup back byte for
  byte when nothing else changed, and otherwise puts the entries back at the callgate entry's
  place. Records from an earlier `init` still undo.
- A client file whose servers key holds something other than an object is refused
  (`invalid_client_file`); `null` holds no servers.

### Fixed

- `init` loads the config it would write, and works out and checks the edit of every client
  file, before it writes anything: a secret, the config, the lock, a backup or a client file.
  A server the config does not accept, such as a URL without `http://`, now stops the import
  (`invalid_server`, naming the server and its file) where `init` used to rewire the clients
  to a callgate that could not start (#679). `--dry-run` makes every check `init` makes
  before its first write, a config already there and a secret the store lacks included, and
  stops with the same code and message.
- When nothing can be imported, the skipped servers are listed with their reasons. A Codex
  file that holds a disabled server named `callgate`, or callgate's own entry disabled, is
  refused with a message that names it. A client file that starts with a byte order mark,
  JSON, JSONC or TOML, is refused with a message that says so.

### Security

- Codex's `bearer_token_env_var` and `env_http_headers`, and VS Code's `${env:…}`, are read
  when `init` runs and their values go to the secret store like other literal tokens. A VS
  Code `${input:…}` becomes a secret the store must hold before `init` goes on; `init` never
  reads another program's secrets.
