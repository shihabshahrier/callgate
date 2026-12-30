# Tool pins

The job: offer the agent only the tools you have looked at, and notice when a server changes one.

A server's tool descriptions are text the model reads and follows. A server that changes a description after you started using it (a "rug pull") can slip in instructions. So callgate pins each tool: `callgate.lock`, next to the config, holds a hash of each tool's name, description, schemas and annotations as you accepted it. A tool that is new, or that changed since it was pinned, is quarantined: the model does not see it, and every call to it is refused (`tool_quarantined`) until you accept it.

`callgate init` writes the first lock for the servers it imports. A server you add to the config yourself starts with every tool quarantined.

## The config

A server added by hand, and one rule:

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }

[[rule]]
id      = "read-issues"
tools   = ["github.get_issue", "github.list_issues"]
verdict = "allow"
```

## Accept the tools

Store the token, which `callgate secrets set` asks for, and list the tools:

```sh
callgate secrets set github-token
callgate tools list
```

<!-- recipe: output -->
```text
no tools
```

`tools list` started the server, and every tool it listed is new, so none is offered yet. What it listed is recorded. `tools diff` shows each pending tool, key by key; read the descriptions, since the model will:

```sh
callgate tools diff
```

<!-- recipe: output -->
```text
github.get_issue  new
  pending pin: …
```

Accept them all, or one at a time with `callgate tools accept <TOOL>`:

```sh
callgate tools accept --all
```

<!-- recipe: output -->
```text
pinned github.get_issue at …
pinned github.list_issues at …
```

```sh
callgate tools list
```

Now every tool is listed, with its labels and how it may be called. Keep `callgate.lock` with the config, in version control if the config is: it is what the tools you reviewed look like.

## When a server changes a tool

`serve` checks every listing against the lock. A changed tool is quarantined at once, and the call is refused with a message naming what changed ("its description changed"), never the new text. `callgate doctor` names quarantined tools too. Review and accept the change:

<!-- recipe: not run: it needs a server whose tool changed since it was pinned -->
```sh
callgate tools diff github.create_issue
callgate tools accept github.create_issue --hash <PIN>
```

`--hash` takes the pending pin `tools diff` showed, and refuses (`stale_pin`) if the server listed something else since: you accept what you read, not what came after. A tool whose definition holds one of your secrets' values is never pinned, since the lock may be shared. `serve` never writes the lock, and no call through callgate may name it: the gate refuses such a call before its policy.
