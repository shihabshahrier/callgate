### Added

- `callgate init` (CON-002) imports the MCP servers of Claude Code (`~/.claude.json`, with
  its user and local scopes, and `.mcp.json`) and Cursor (`~/.cursor/mcp.json` and
  `.cursor/mcp.json`) into a new `callgate.toml`, and points each client at callgate with
  one `serve --stdio` entry. `--dry-run` shows the servers, secrets and files first;
  `--client` limits it to one client; `--undo` restores the client files byte for byte.
  Server names keep letters, digits, `_` and `-`, with no `__` (a run of `_` becomes one).

### Security

- `init` moves each literal `env` value and each bearer token into the secret store chosen
  with `--secrets keychain|env|file`, and references them as `secret:<server>-<key>`;
  values are never printed. Each client file is first copied to a backup only its owner
  can read, because it still holds the original tokens, and `--undo` deletes it.
