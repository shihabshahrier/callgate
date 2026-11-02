### Added

- `callgate init` (CON-002) imports the MCP servers of Claude Code (`~/.claude.json`, with
  its user and local scopes, and `.mcp.json`) and Cursor (`~/.cursor/mcp.json` and
  `.cursor/mcp.json`) into a new `callgate.toml`, and points each client at callgate with
  one `serve --stdio` entry. `--dry-run` shows the servers, secrets and files first;
  `--client` limits it to one client. Only the `mcpServers` sections change, by
  compare-and-swap, so what a client writes elsewhere in its file meanwhile is kept.
  `--undo` puts the original servers back and leaves the rest of the file as it is now; it
  refuses, changing nothing, when the servers changed since `init`.
  Server names keep letters, digits, `_` and `-`, with no `__` (a run of `_` becomes one).

### Security

- `init` moves each literal `env` value and every header value into the secret store
  chosen with `--secrets keychain|env|file`, and references them as
  `secret:<server>-<key>`; values are never printed. `env` values shorter than 4
  characters stay literal and are listed by name. Each client file is first copied to a backup only its owner
  can read, because it still holds the original tokens, and `--undo` deletes it.
