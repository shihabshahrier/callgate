# Claude Desktop

`callgate init --client claude-desktop` puts callgate between Claude Desktop and its MCP servers. It imports each server into a new `callgate.toml`, moves each token into callgate's secret store, and leaves Claude Desktop one server: callgate. The [quickstart](../../README.md#quickstart) does the same for every client at once.

## What it reads and changes

| System | File |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Linux | `$XDG_CONFIG_HOME/Claude/claude_desktop_config.json`, or `~/.config/Claude/claude_desktop_config.json` |

The fields and variables are Claude Code's. callgate does not run on Windows yet ([#617](https://github.com/shihabshahrier/callgate/issues/617)).

`init` changes only the entries it imports: they go, and one `callgate` entry takes the place of the first of them. Everything else in the file keeps its bytes. Before it changes a file, it copies it to `<file>.callgate-<time>.bak`, readable only by you, since the backup holds the tokens the file held. If it cannot import everything, it changes nothing. [cli.md](../reference/cli.md#callgate-init---dry-run---client-client---secrets-store---config-file---undo) has every field it keeps, warns about or refuses.

## Move the servers

A server with a token, as Claude Desktop keeps it in `claude_desktop_config.json`:

<!-- recipe: file ~/.config/Claude/claude_desktop_config.json -->
```json
{
  "mcpServers": {
    "github": {
      "command": "github-mcp-server",
      "args": ["stdio"],
      "env": {
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_EXAMPLE0000000000000000000000000000"
      }
    }
  }
}
```

See what `init` would do. It changes nothing:

```sh
callgate init --client claude-desktop --dry-run
```

<!-- recipe: output -->
```text
Claude Desktop (app), …/claude_desktop_config.json:
  github (stdio); secrets: GITHUB_PERSONAL_ACCESS_TOKEN as github-github-personal-access-token…
would write: …/callgate.toml
would write: …/callgate.lock
would change: …claude_desktop_config.json (after a backup)
```

Then do it:

```sh
callgate init --client claude-desktop
```

`init` writes `callgate.toml` and `callgate.lock` in this directory, and stores the token in your keychain as `github-github-personal-access-token`; the config refers to it as `secret:github-github-personal-access-token`. It pins the tools each server lists in `callgate.lock`. A server it cannot start, as here, where `github-mcp-server` is not installed, is named in a warning, and its tools wait until you accept them ([Tool pins](../recipes/tool-pins.md)).

- To keep the config where every `callgate` command finds it, add `--config ~/.config/callgate/callgate.toml` on Linux, or `--config "$HOME/Library/Application Support/callgate/callgate.toml"` on macOS.
- Where no keychain answers, add `--secrets file`, as the quickstart says.
- The new config has no rules, so the gate denies every call until you add some: [Allow reads, ask before writes](../recipes/allow-reads-ask-before-writes.md) is a start.

## Restart Claude Desktop

Quit Claude Desktop, not just its window, and open it again: it reads its servers when it starts.

## Undo

```sh
callgate init --undo
```

It puts the servers back in each file `init` changed, from the backups, and deletes the backups. `callgate.toml` stays, and so do the secrets `init` stored: `callgate secrets list` shows them, and `callgate secrets rm <NAME>` removes one.
