# Codex

`callgate init --client codex` puts callgate between Codex and its MCP servers. It imports each server into a new `callgate.toml`, moves each token into callgate's secret store, and leaves Codex one server: callgate. The [quickstart](../../README.md#quickstart) does the same for every client at once.

## What it reads and changes

| File | What it holds |
|---|---|
| `$CODEX_HOME/config.toml` (`~/.codex/config.toml` by default) | Your `[mcp_servers.<name>]` tables |
| `./.codex/config.toml` | The project's, in the directory you run `init` in |

The callgate entry goes in as `[mcp_servers.callgate]`. Not read: profile files (`<name>.config.toml`) and plugins' servers. A field that confines a server or changes how it starts, and that callgate cannot keep (`cwd`, `auth`, `oauth`, …), stops the import, naming the server and the field. `enabled_tools`, `disabled_tools` and the other tool filters are not imported, since callgate's policy decides which calls are made, and `init` warns about each.

`init` changes only the entries it imports: they go, and one `callgate` entry takes the place of the first of them. Everything else in the file keeps its bytes. Before it changes a file, it copies it to `<file>.callgate-<time>.bak`, readable only by you, since the backup holds the tokens the file held. If it cannot import everything, it changes nothing. [cli.md](../reference/cli.md#callgate-init---dry-run---client-client---secrets-store---config-file---undo) has every field it keeps, warns about or refuses.

## Move the servers

A server with a token, as Codex keeps it in `~/.codex/config.toml`:

<!-- recipe: file ~/.codex/config.toml -->
```toml
[mcp_servers.github]
command = "github-mcp-server"
args = ["stdio"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = "ghp_EXAMPLE0000000000000000000000000000" }
```

See what `init` would do. It changes nothing:

```sh
callgate init --client codex --dry-run
```

<!-- recipe: output -->
```text
Codex (user), …/.codex/config.toml:
  github (stdio); secrets: GITHUB_PERSONAL_ACCESS_TOKEN as github-github-personal-access-token…
would write: …/callgate.toml
would write: …/callgate.lock
would change: …config.toml (after a backup)
```

Then do it:

```sh
callgate init --client codex
```

`init` writes `callgate.toml` and `callgate.lock` in this directory, and stores the token in your keychain as `github-github-personal-access-token`; the config refers to it as `secret:github-github-personal-access-token`. It pins the tools each server lists in `callgate.lock`. A server it cannot start, as here, where `github-mcp-server` is not installed, is named in a warning, and its tools wait until you accept them ([Tool pins](../recipes/tool-pins.md)).

- To keep the config where every `callgate` command finds it, add `--config ~/.config/callgate/callgate.toml` on Linux, or `--config "$HOME/Library/Application Support/callgate/callgate.toml"` on macOS.
- Where no keychain answers, add `--secrets file`, as the quickstart says.
- The new config has no rules, so the gate denies every call until you add some: [Allow reads, ask before writes](../recipes/allow-reads-ask-before-writes.md) is a start.

## Restart Codex

Start a new Codex session: Codex reads its servers when it starts.

## Undo

```sh
callgate init --undo
```

It puts the servers back in each file `init` changed, from the backups, and deletes the backups. `callgate.toml` stays, and so do the secrets `init` stored: `callgate secrets list` shows them, and `callgate secrets rm <NAME>` removes one.
