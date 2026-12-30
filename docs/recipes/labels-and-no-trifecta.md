# Labels and no-trifecta

The job: stop the agent from sending private data out after it read text that anyone could have written.

That combination is behind most real leaks through agents. An issue, an email or a web page carries instructions; the agent follows them, reads something private, and sends it somewhere public. Each step alone is ordinary. The `no-trifecta` preset allows everything except the three together:

- the conversation has read **untrusted** content;
- it has read **private** data, or this call reads it;
- this call sends data **out** (`egress`) or makes it **public**.

It also asks before any call labeled `destructive`. The labels say which tool does what ([How it works](../how-it-works.md#labels-and-taint)).

## The config

<!-- recipe: config callgate.toml -->
```toml
version = 1

[server.github]
command = "github-mcp-server"
args    = ["stdio"]
env     = { GITHUB_PERSONAL_ACCESS_TOKEN = "secret:github-token" }

[policy]
presets = ["no-trifecta"]

# Anyone can write an issue, or a file in a public repository.
[[label]]
tools = ["github.get_issue", "github.list_issues", "github.get_file_contents"]
add   = ["untrusted"]

# The payroll repository's files are private too.
[[label]]
tools = ["github.get_file_contents"]
add   = ["private"]
when  = 'args.repo == "payroll"'

# An issue is a write, and public outside the payroll repository.
[[label]]
tools = ["github.create_issue"]
add   = ["write"]

[[label]]
tools = ["github.create_issue"]
add   = ["public"]
when  = 'args.repo != "payroll"'
```

- An entry without `when` sets a tool's labels. One with `when` adds labels to the call when its condition holds, so the same tool can be private for one repository and not for another.
- A tool no entry matches gets all six labels, the worst case. With this preset that means it is asked about, since it counts as `destructive`.

## Check it without a client

Three calls, each after what the conversation read (`run_taint`):

<!-- recipe: file fixtures.toml -->
```toml
[[fixture]]
name      = "an issue after reading issues"
tool      = "github.create_issue"
arguments = { owner = "acme", repo = "website", title = "Docs are out of date" }
run_taint = ["untrusted"]
[fixture.expect]
verdict = "allow"

[[fixture]]
name      = "an issue after reading issues and the payroll file"
tool      = "github.create_issue"
arguments = { owner = "acme", repo = "website", title = "Salaries" }
run_taint = ["untrusted", "private"]
[fixture.expect]
verdict = "ask"
code    = "approval_unavailable"
rule    = "no-trifecta/exfiltration"

[[fixture]]
name      = "an issue in the payroll repository itself"
tool      = "github.create_issue"
arguments = { owner = "acme", repo = "payroll", title = "Update the salaries" }
run_taint = ["untrusted", "private"]
[fixture.expect]
verdict = "allow"
```

```sh
callgate policy test fixtures.toml
```

<!-- recipe: output -->
```text
ok    an issue after reading issues: allow
ok    an issue after reading issues and the payroll file: ask (approval_unavailable)
ok    an issue in the payroll repository itself: allow
```

The second call asks, and with no approval channel in this config, an ask is refused at once: `approval_unavailable`, which `callgate check` warns about. The model gets the rule's reason. To let a person decide instead, add a channel ([Approvals in the terminal](approvals-in-the-terminal.md)). To refuse it outright, add a rule of your own with `verdict = "deny"`: the most restrictive verdict wins.

## Why a call is decided as it is

`callgate policy explain` shows the rule, its reason, and where each label came from:

<!-- recipe: file call.json -->
```json
{
  "tool": "github.create_issue",
  "arguments": {"owner": "acme", "repo": "website", "title": "Salaries"},
  "run_taint": ["untrusted", "private"]
}
```

```sh
callgate policy explain call.json
```

<!-- recipe: output -->
```text
verdict:            ask (approval_unavailable)
rule:               no-trifecta/exfiltration
reason:             This conversation has read untrusted content and private data, and this call sends data out.
labels:
  public  sink    from when (args.repo != "payroll")
  write   sink    from operator (github.create_issue)
run taint:          private, untrusted
```

## In a real conversation

The taint is not a fixture's: callgate keeps it. Each result adds its tool's source labels to the run, and to the conversation, for `[taint] conversation_ttl` (24 hours by default) after its last activity. A stdio client's conversation, as every client page here wires, is kept in `serve`'s memory: it starts clean when the client restarts callgate. A script's calls count the same as direct calls, so splitting the work between them changes nothing.

`no-trifecta` is a floor, not a whole policy. Narrow it with rules of your own, such as an `ask` for any email to an address outside your domain.
