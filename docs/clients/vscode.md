# VS Code

`callgate init --client vscode` puts callgate between VS Code and its MCP servers. It imports each server into a new `callgate.toml`, moves each token into callgate's secret store, and leaves VS Code one server: callgate. The [quickstart](../../README.md#quickstart) does the same for every client at once.

## What it reads and changes

| File | What it holds |
|---|---|
| `./.vscode/mcp.json` | The workspace's servers (`servers`, JSON with comments), in the directory you run `init` in |
| `mcp.json` of the default profile | Your servers: in `~/.config/Code/User/` on Linux, `~/Library/Application Support/Code/User/` on macOS |
| `$COPILOT_HOME/mcp-config.json` (`~/.copilot/mcp-config.json` by default) | The Copilot harness's servers. GitHub Copilot CLI reads this file too, so it is rewired for both |
| `./.mcp.json` | The project's servers. Claude Code reads this file too, so it is rewired for both |

callgate does not run on Windows yet ([#617](https://github.com/shihabshahrier/callgate/issues/617)). Not read: other profiles, VS Code Insiders and forks, servers left in `settings.json`, and `./.github/mcp.json`. When one of them holds servers, `init` warns, naming the file.

`init` changes only the entries it imports: they go, and one `callgate` entry (`"type": "stdio"`) takes the place of the first of them. Everything else in the file keeps its bytes, comments and trailing commas included. Before it changes a file, it copies it to `<file>.callgate-<time>.bak`, readable only by you, since the backup holds the tokens the file held. If it cannot import everything, it changes nothing. [cli.md](../reference/cli.md#callgate-init---dry-run---client-client---secrets-store---config-file---undo) has every field it keeps, warns about or refuses.

## Move the servers

A workspace server whose token VS Code asks you for, in `.vscode/mcp.json`:

<!-- recipe: file .vscode/mcp.json -->
```jsonc
{
  // GitHub's server, with the token VS Code asks for.
  "servers": {
    "github": {
      "type": "stdio",
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "${input:github-token}"
      }
    }
  },
  "inputs": [
    {"type": "promptString", "id": "github-token", "description": "GitHub token", "password": true}
  ]
}
```

VS Code keeps what you type for `${input:github-token}` to itself, so `init` has no value to move. It turns the input into the secret `github-github-personal-access-token` (`<server>-<variable>`), which you store first. `callgate secrets set` asks for the value without showing it:

```sh
callgate secrets set github-github-personal-access-token
```

`init` names every such secret, and stops until the store holds each one. `${env:VAR}`, `${userHome}` and `${workspaceFolder}` are filled in when `init` runs; any other variable stops it, naming the variable.

See what `init` would do. It changes nothing:

```sh
callgate init --client vscode --dry-run
```

<!-- recipe: output -->
```text
VS Code (workspace), …/.vscode/mcp.json:
  github (stdio); secrets: GITHUB_PERSONAL_ACCESS_TOKEN as github-github-personal-access-token (a VS Code input, to set yourself)
would write: …/callgate.toml
would write: …/callgate.lock
needs 1 secret(s) the store must already hold (VS Code inputs or goose's `env_keys`): github-github-personal-access-token
would change: …/.vscode/mcp.json (after a backup)
```

Then do it:

```sh
callgate init --client vscode
```

`init` writes `callgate.toml` and `callgate.lock` in this directory. The config refers to the token as `secret:github-github-personal-access-token`. It pins the tools each server lists in `callgate.lock`. A server it cannot start, as here, where `github-mcp-server` is not installed, is named in a warning, and its tools wait until you accept them ([Tool pins](../recipes/tool-pins.md)).

- To keep the config where every `callgate` command finds it, add `--config ~/.config/callgate/callgate.toml` on Linux, or `--config "$HOME/Library/Application Support/callgate/callgate.toml"` on macOS.
- Where no keychain answers, add `--secrets file`, as the quickstart says.
- The new config has no rules, so the gate denies every call until you add some: [Allow reads, ask before writes](../recipes/allow-reads-ask-before-writes.md) is a start.

## Restart the servers

Reload the window (**Developer: Reload Window**). The MCP servers view then lists one server, `callgate`.

## Undo

```sh
callgate init --undo
```

It puts the servers back in each file `init` changed, from the backups, and deletes the backups. `callgate.toml` stays, and so do the secrets: `callgate secrets list` shows them, and `callgate secrets rm <NAME>` removes one.
