# Moving a token out of a client's file

The job: take the tokens out of your MCP client's config, where any program you run can read them, and keep them in your keychain.

A client starts each MCP server itself, so its config usually holds each server's token in plain text. `callgate init` moves each one into callgate's secret store, and the client is left with one entry, callgate, which holds no token. callgate then gives each server its token when it starts it.

## Before

Claude Code's `~/.claude.json`, with a token in a server's `env`:

<!-- recipe: file ~/.claude.json -->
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

## Move it

`--dry-run` says what `init` would store, never printing a value:

```sh
callgate init --client claude-code --dry-run
```

<!-- recipe: output -->
```text
  github (stdio); secrets: GITHUB_PERSONAL_ACCESS_TOKEN as github-github-personal-access-token
would store 1 secret(s) in the `keychain` store: github-github-personal-access-token
```

Each literal `env` value and each header value becomes a secret named `<server>-<setting>`. An `env` value shorter than 4 characters is too short to be a token: it stays in the config as it is, and `init` names it. Then:

```sh
callgate init --client claude-code
callgate secrets list
```

`init` stored the token, wrote `callgate.toml`, where the server's `env` now reads `secret:github-github-personal-access-token`, and replaced the client's entry with callgate's. The client's file holds no token now:

```sh
grep -c ghp_ ~/.claude.json || echo "no token left"
```

<!-- recipe: output -->
```text
no token left
```

Restart Claude Code ([Claude Code](../clients/claude-code.md)). Where no keychain answers, `init --secrets file` lists the lines to add to a file store instead ([Secrets](secrets.md)).

## The backup

Before changing the file, `init` copied it to `~/.claude.json.callgate-<time>.bak`, readable only by you. The backup still holds the token, since `callgate init --undo` restores from it. Once you are sure you will not undo, delete it:

```sh
rm ~/.claude.json.callgate-*.bak
```

## A new token

When you rotate the token, store the new one under the same name. Nothing else changes, and `serve` reads it the next time it starts the server:

```sh
callgate secrets set github-github-personal-access-token
```
