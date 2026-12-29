# Approvals in the terminal

The job: say yes or no to the agent's writes from a shell of your own, while your client runs `serve`.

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

[[label]]
tools = ["github.get_*", "github.list_*", "github.search_*"]
add   = ["untrusted"]

[[label]]
tools = ["github.create_*", "github.update_*", "github.merge_*", "github.push_*"]
add   = ["write", "public"]

[approvals]
channels = ["terminal"]
timeout  = "10m"
```

The config is [Allow reads, ask before writes](allow-reads-ask-before-writes.md)'s. Store the token, then accept the server's tools ([Tool pins](tool-pins.md): read `callgate tools diff` before you accept):

```sh
callgate secrets set github-token
callgate tools list
callgate tools accept --all
```

Then restart your client.

## A call that waits

The agent opens a pull request. The rule asks, so the call waits, and the request goes into callgate's store. In another terminal, list what waits and approve it by its id:

<!-- recipe: client call_tool github.create_pull_request {"owner": "acme", "repo": "website", "title": "Fix the install link", "head": "fix-install-link", "base": "main"} answers ok -->
```sh
callgate approvals list
callgate approvals approve <ID>
```

<!-- recipe: output -->
```text
apr_…  call  run run_…  expires …  github.create_pull_request
```

`approvals list` shows each request's id, its kind (`call`, or `plan` for a script), its run, when it expires and its tools; `--json` gives every field. Once approved, the call is made, once, with the arguments you were shown, and the agent gets its result. The approval covers that call only: the same tool with other arguments asks again.

## Saying no

<!-- recipe: client call_tool github.create_issue {"owner": "acme", "repo": "website", "title": "Release notes"} answers approval_denied -->
```sh
callgate approvals deny <ID>
```

The call is never made, and the model is told `approval_denied`: a person said no, so it should not try another way.

## Watching

`callgate approvals watch` shows each request as it comes, with every argument, why it asks (the rule, its reason, what the run read), and asks you: approve, deny, grant, or skip.

<!-- recipe: not run: it waits at a terminal for your answers -->
```sh
callgate approvals watch
```

A **grant** approves the call and later ones like it, for the rest of the run, or of the conversation where the run offers none, with the argument values it shows (the same repository, for one). `callgate grants list` shows the grants in force, and `callgate grants revoke <ID>` ends one.

For a program, `callgate approvals watch --json` prints each request as one line of JSON and reads answers from its stdin, one per line ([cli.md](../reference/cli.md#callgate-approvals-watch---config-file---json)).

## How long a call waits

A request nobody answers expires after `[approvals] timeout`, 10 minutes by default, and the call is denied with `approval_expired`. A run that waits is stored first, so it survives a restart of `serve`: the model continues it with `resume_run` after your answer. The first answer from any channel decides; a second is refused.
