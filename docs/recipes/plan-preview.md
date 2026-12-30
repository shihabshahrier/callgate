# Approving a script's plan

The job: approve what a script will do once, before it runs, instead of call by call while it runs.

When the agent sends a script (`execute_code`), callgate reads it first and finds each tool call in it: the tool, its arguments as written, and whether it runs once, in a loop, or under a condition. It decides each call as if everything the script reads came before everything it writes, so the preview may ask where the run would not, and never the other way. Then:

- if any call would certainly be denied, the script is refused before it starts, with the rule and its reason, and the model can rewrite it;
- if any call would be asked about, one request lists every call and its verdict: the plan;
- otherwise the script runs.

This needs an approval channel: with none, there is nobody to show a plan to, and each call is decided when it runs.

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

## A script that asks

The agent sends this script. It reads an issue, which the rules allow, and opens a pull request, which they ask about:

<!-- recipe: file fix-link.py -->
```python
issue = github.get_issue(owner="acme", repo="website", issue_number=7)
print(issue)
pull = github.create_pull_request(
    owner="acme",
    repo="website",
    title="Fix the install link",
    head="fix-install-link",
    base="main",
)
print(pull)
```

Nothing of it runs yet. One request waits, of kind `plan`, naming both calls. Approve it as any request ([Approvals in the terminal](approvals-in-the-terminal.md)):

<!-- recipe: client execute_code fix-link.py answers ok -->
```sh
callgate approvals list
callgate approvals approve <ID>
```

<!-- recipe: output -->
```text
apr_…  plan  run run_…  expires …  github.get_issue, github.create_pull_request
```

Approved within the short wait (`[approvals] short_wait`, 30 seconds), the script then runs at once. Approved later, it runs when the agent resumes it: past the short wait, its `execute_code` call ends with `approval_pending` and the run waits, stored, for `resume_run` ([When you answer late](approvals-in-the-terminal.md#when-you-answer-late)). The pull request's arguments were all written out in the script, so the approval binds that call, with those arguments: it is made without asking again. A call whose arguments are known only when it runs (a title built from the issue, say) is not covered by the plan: it is decided when it runs, and asks then if the rules ask.

`callgate approvals deny <ID>` refuses the plan: the script never runs, no call is made, and the model gets `approval_denied`.
