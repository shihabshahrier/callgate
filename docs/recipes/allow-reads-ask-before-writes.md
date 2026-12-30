# Allow reads, ask before writes

The job: the agent reads from GitHub freely, and a person says yes or no before it writes anything.

The `ask-on-write` preset does this from the tools' labels. It allows a call whose tool has no sink label (`write`, `egress`, `public` or `destructive`), and asks about one that has ([How it works](../how-it-works.md#labels-and-taint)). So the work is to label the tools.

## The config

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }

[policy]
presets = ["ask-on-write"]

# Reads. What they return was written by people outside: untrusted.
[[label]]
tools = ["github.get_*", "github.list_*", "github.search_*"]
add   = ["untrusted"]

# Writes.
[[label]]
tools = ["github.create_*", "github.update_*", "github.merge_*", "github.push_*"]
add   = ["write", "public"]

[approvals]
channels = ["terminal"]
```

- An entry without `when` sets the labels of the tools it matches. The reads get `untrusted` and no sink, so the preset allows them.
- A tool no entry matches, such as `github.delete_file`, gets all six labels, the worst case, so it is asked about too. Label it to change that.
- `[approvals] channels` says where the question goes: here, `callgate approvals` in a terminal of your own ([Approvals in the terminal](approvals-in-the-terminal.md)). With no channel, a call that asks is refused at once, with `approval_unavailable`.

## Check it without a client

`callgate policy test` decides calls from a file, with the gate itself and no server ([Testing a policy](testing-a-policy.md)). Each fixture is one call and the verdict it must get:

<!-- recipe: file fixtures.toml -->
```toml
[[fixture]]
name      = "reading an issue is allowed"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "website", issue_number = 7 }
[fixture.expect]
verdict = "allow"
rules   = ["ask-on-write/reads"]

[[fixture]]
name      = "opening a pull request is asked"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "website", title = "Fix the install link", head = "fix-install-link", base = "main" }
[fixture.expect]
verdict = "ask"
rule    = "ask-on-write/sinks"

[[fixture]]
name      = "deleting a file is asked"
tool      = "github.delete_file"
arguments = { owner = "acme", repo = "website", path = "README.md" }
[fixture.expect]
verdict = "ask"
```

```sh
callgate policy test fixtures.toml
```

<!-- recipe: output -->
```text
ok    reading an issue is allowed: allow
ok    opening a pull request is asked: ask
ok    deleting a file is asked: ask
```

## Use it

Store the token (`callgate secrets set github-token` asks for it), accept the server's tools ([Tool pins](tool-pins.md)), and restart your client. From then on a read goes through at once, and a write waits for your answer.
