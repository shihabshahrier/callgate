# Secrets

The job: keep your servers' tokens out of the config, and out of everything the agent sees.

A config never holds a secret's value. It names one: `secret:github-token`. callgate reads the value when it starts the server that needs it, gives it to that server, and redacts it from every result, log and journal entry. A script's worker never has it. `[secrets] backend` says where the values are kept:

| Backend | Where | Can callgate write it? |
|---|---|---|
| `keychain`, the default | The macOS keychain, or the Secret Service on Linux | Yes |
| `env` | `CALLGATE_SECRET_<NAME>` variables | No |
| `file` | A TOML file that only you can read | No |

callgate keeps four keys of its own in the same backend: `callgate.journal-mac`, and the approval, resume and result keys. The journal key stands in for a plain hash of a call's arguments where something in them was redacted, so a short secret cannot be guessed from the journal. With the keychain, `serve` makes the keys. With `env` and `file` it cannot, so you add them, once, and keep them: under another journal key, a redacted call's recorded result is not served when its run resumes. The journal's chain does not use the key.

## The keychain

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }
```

```sh
callgate secrets set github-token
callgate secrets list
```

`secrets set` asks for the value and does not show it. It never takes a value from the command line, so the token is in no shell history and no process list. `secrets list` prints names, never values, and `callgate secrets rm github-token` removes one. On macOS the keychain may ask you, the first time, to let callgate read an item.

## Environment variables

<!-- recipe: config callgate.toml -->
```toml
version = 1

[secrets]
backend = "env"

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }
```

The variable for a secret is `CALLGATE_SECRET_` and its name in upper case, with `-` and `.` as `_`: `CALLGATE_SECRET_GITHUB_TOKEN`, and `CALLGATE_SECRET_CALLGATE_JOURNAL_MAC` for the journal's key. They must be in the environment `serve` starts in. In bash, `read -s` takes the value without showing it:

```sh
read -rs CALLGATE_SECRET_GITHUB_TOKEN
export CALLGATE_SECRET_GITHUB_TOKEN
callgate secrets list
```

`secrets list` names the variables it found. `env` suits a service manager or a container, which keep the values in a store of their own ([Docker](../reference/docker.md#secrets)). For a client on your own machine, prefer the keychain: the variables would sit in the client's config.

## A file

<!-- recipe: config callgate.toml -->
```toml
version = 1

[secrets]
backend = "file"
file    = "~/.config/callgate/secrets.toml"

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }
```

Without `file`, the file is `secrets.toml` in callgate's config directory (`~/.config/callgate/` on Linux, `~/Library/Application Support/callgate/` on macOS). Each line is `"<name>" = "<value>"`. Write the token's line with your editor:

<!-- recipe: file ~/.config/callgate/secrets.toml -->
```toml
"github-token" = "ghp_EXAMPLE0000000000000000000000000000"
```

Then add callgate's four keys, 32 random bytes each, and make the file yours alone. callgate refuses a secrets file that others can read:

```sh
for key in journal-mac approval-key resume-key result-key; do
  printf '"callgate.%s" = "%s"\n' "$key" "$(head -c 32 /dev/urandom | base64)" >> ~/.config/callgate/secrets.toml
done
chmod 600 ~/.config/callgate/secrets.toml
callgate secrets list
```

Back the file up as you would any key: without the journal key it holds, a redacted call's recorded result is not served on resume.
