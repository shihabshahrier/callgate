# goose

`callgate init --client goose` puts callgate between goose and its MCP servers. It imports each server into a new `callgate.toml`, and leaves goose one extension in their place: callgate. The [quickstart](../../README.md#quickstart) does the same for every client at once.

## What it reads and changes

| File | What it holds |
|---|---|
| `config.yaml` in `~/.config/goose/` (Linux and macOS) | Your extensions, under `extensions` |

When `GOOSE_PATH_ROOT` is set to an absolute path, goose and `init` use `$GOOSE_PATH_ROOT/config/` instead; otherwise, when `XDG_CONFIG_HOME` is, `$XDG_CONFIG_HOME/goose/`. callgate does not run on Windows yet ([#617](https://github.com/shihabshahrier/callgate/issues/617)). Not read: goose's system file (`/etc/goose/config.yaml`) and the files of `GOOSE_ADDITIONAL_CONFIG_FILES`. goose still runs a server from one of them, outside callgate, and `init` warns about each such file that holds extensions.

What `init` does with each extension:

- **goose's own extensions** (`type: builtin` and `type: platform`) are left as they are, and not listed.
- **An extension that is off** (`enabled: false`) is neither imported nor removed, and is listed as skipped.
- **An `sse` extension**, which goose no longer runs, is left as it is, with a warning.
- **`envs`** become the server's environment. Each literal value of 4 characters or more goes into callgate's secret store; a shorter one stays in `callgate.toml` as it is, and `init` lists it by name.
- **`env_keys`** name values goose keeps itself, so `init` has none to move: each one the server gets becomes a secret `<server>-<key>` that you store first. A name that is also in `envs`, one goose never passes to a server, and one a `streamable_http` extension does not use are not; [cli.md](../reference/cli.md#callgate-init---dry-run---client-client---secrets-store---config-file---undo) has each case.
- **An extension of a type `init` does not know** is left as it is, with a warning.

`init` changes only the extensions it imports: they go, and one `callgate` extension takes the place of the first of them. Everything else in the file keeps its bytes, comments included. Before it changes the file, it copies it to `config.yaml.callgate-<time>.bak`, readable only by you. If it cannot import everything, it changes nothing. [cli.md](../reference/cli.md#callgate-init---dry-run---client-client---secrets-store---config-file---undo) has every field it keeps, warns about or refuses, and the forms of `config.yaml` it does not edit.

## Move the servers

goose's own developer extension, GitHub's server with the token goose keeps, and a server that is off, as goose keeps them in `~/.config/goose/config.yaml`:

<!-- recipe: file ~/.config/goose/config.yaml -->
```yaml
GOOSE_PROVIDER: anthropic
extensions:
  developer:
    bundled: true
    display_name: Developer
    enabled: true
    name: developer
    timeout: 300
    type: builtin
  github:
    args:
    - stdio
    cmd: github-mcp-server
    enabled: true
    env_keys:
    - GITHUB_PERSONAL_ACCESS_TOKEN
    name: github
    timeout: 300
    type: stdio
  fetch:
    args:
    - mcp-server-fetch
    cmd: uvx
    enabled: false
    name: fetch
    timeout: 300
    type: stdio
```

goose keeps the value of `GITHUB_PERSONAL_ACCESS_TOKEN` to itself, so `init` turns it into the secret `github-github-personal-access-token` (`<server>-<key>`), which you store first, with the value you gave goose. `callgate secrets set` asks for it without showing it:

```sh
callgate secrets set github-github-personal-access-token
```

See what `init` would do. It changes nothing:

```sh
callgate init --client goose --dry-run
```

<!-- recipe: output -->
```text
goose (user), …/.config/goose/config.yaml:
  github (stdio); secrets: GITHUB_PERSONAL_ACCESS_TOKEN as github-github-personal-access-token (from goose's `env_keys`, to set yourself)
  fetch: skipped, disabled in goose (`enabled: false`), so it is neither imported nor removed (…/.config/goose/config.yaml)
would write: …/callgate.toml
would write: …/callgate.lock
needs 1 secret(s) the store must already hold (VS Code inputs or goose's `env_keys`): github-github-personal-access-token
would change: …/.config/goose/config.yaml (after a backup)
```

Then do it:

```sh
callgate init --client goose
```

`init` writes `callgate.toml` and `callgate.lock` in this directory. The config refers to the token as `secret:github-github-personal-access-token`. It pins the tools each server lists in `callgate.lock`. A server it cannot start, as here, where `github-mcp-server` is not installed, is named in a warning, and its tools wait until you accept them ([Tool pins](../recipes/tool-pins.md)).

In goose's file, `github` is gone, and `callgate` stands where it stood. `developer` and `fetch` are as they were:

```sh
grep -A 6 '^  callgate:' ~/.config/goose/config.yaml
```

<!-- recipe: output -->
```text
  callgate:
    name: callgate
    type: stdio
    enabled: true
    cmd: "…/callgate"
    args: ["serve", "--stdio", "--config", "…/callgate.toml"]
  fetch:
```

- To keep the config where every `callgate` command finds it, add `--config ~/.config/callgate/callgate.toml` on Linux, or `--config "$HOME/Library/Application Support/callgate/callgate.toml"` on macOS.
- Where no keychain answers, add `--secrets file`, as the quickstart says.
- The new config has no rules, so the gate denies every call until you add some: [Allow reads, ask before writes](../recipes/allow-reads-ask-before-writes.md) is a start.

## Restart the servers

Start a new goose session, or restart goose Desktop. Its extensions then list `callgate` where `github` was.

goose writes its whole `config.yaml` again when it saves a setting. After that, `--undo` may refuse to edit the file and names the backup, which is then the way back.

## Undo

```sh
callgate init --undo
```

It puts the servers back in each file `init` changed, from the backups, and deletes the backups. `callgate.toml` stays, and so do the secrets: `callgate secrets list` shows them, and `callgate secrets rm <NAME>` removes one.
