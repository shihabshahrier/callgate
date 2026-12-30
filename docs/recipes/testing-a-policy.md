# Testing a policy

The job: know what your rules decide before an agent meets them, and keep knowing it as they change.

`callgate policy test` decides calls from a file with the gate itself: the same rule compiler and evaluator as `serve`, with no server, no client and no clock. `callgate policy explain` shows why one call is decided as it is.

## The rules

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

[[rule]]
id      = "pull-requests"
tools   = ["github.create_pull_request"]
verdict = "allow"

[[rule]]
id      = "no-release-pulls"
tools   = ["github.create_pull_request"]
when    = 'args.base == "release"'
verdict = "deny"
reason  = "Pull requests to the release branch are opened by people."
```

## The fixtures

Each fixture is one call and what the gate must decide: the verdict, and when you give them, its code, the deciding `rule` and every matching rule (`rules`). A fixture can also give the call's labels, the run's taint and calls, the conversation's taint, spent budgets, an approval and grants ([cli.md](../reference/cli.md#fixtures)).

<!-- recipe: file fixtures.toml -->
```toml
[[fixture]]
name      = "reading an issue"
tool      = "github.get_issue"
arguments = { owner = "acme", repo = "website", issue_number = 7 }
[fixture.expect]
verdict = "allow"
rules   = ["read-issues"]

[[fixture]]
name      = "a pull request to main"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "website", title = "Fix the install link", head = "fix-install-link", base = "main" }
[fixture.expect]
verdict = "allow"

[[fixture]]
name      = "a pull request to release"
tool      = "github.create_pull_request"
arguments = { owner = "acme", repo = "website", title = "Ship it", head = "main", base = "release" }
[fixture.expect]
verdict = "deny"
code    = "denied_by_rule"
rule    = "no-release-pulls"

[[fixture]]
name      = "an issue, which no rule allows"
tool      = "github.create_issue"
arguments = { owner = "acme", repo = "website", title = "Docs are out of date" }
[fixture.expect]
verdict = "deny"
code    = "no_matching_rule"
```

```sh
callgate policy test fixtures.toml
```

<!-- recipe: output -->
```text
ok    reading an issue: allow
ok    a pull request to main: allow
ok    a pull request to release: deny (denied_by_rule)
ok    an issue, which no rule allows: deny (no_matching_rule)
```

It exits 0 when every fixture passes and 1 when one does not, printing what it expected and what the gate decided. So it can run in CI with your config, and `--json` gives one document a program can read.

## Why one call is decided as it is

A call for `explain` is a JSON file with a fixture's keys:

<!-- recipe: file call.json -->
```json
{
  "tool": "github.create_pull_request",
  "arguments": {"owner": "acme", "repo": "website", "title": "Ship it", "head": "main", "base": "release"}
}
```

```sh
callgate policy explain call.json
```

<!-- recipe: output -->
```text
verdict:            deny (denied_by_rule)
rule:               no-release-pulls
reason:             Pull requests to the release branch are opened by people.
matching rules:     no-release-pulls, pull-requests
```

Both rules match the call. `deny` wins over `allow`, so `no-release-pulls` decides it, and its reason is what the model is told.
