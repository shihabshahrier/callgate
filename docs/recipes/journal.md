# The journal

The job: see what an agent did, check that its record still chains, and run a script again against what it got the first time.

callgate journals every run: a script (`code`) or one direct call (`direct`), each call in it, the gate's decision, any approval, and the result. It journals before and after each call, so a run that crashed still shows how far it went. Secrets are redacted before anything is written. The journal is a SQLite file in your data directory unless `[journal] store` says otherwise, readable only by you.

## The config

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

[journal]
# Keep each script's results, so that its run can be replayed.
record_results = true
```

Store the token, then accept the server's tools ([Tool pins](tool-pins.md)):

```sh
callgate secrets set github-token
callgate tools list
callgate tools accept --all
```

## A run

The agent sends a script:

<!-- recipe: file triage.py -->
```python
issues = github.list_issues(owner="acme", repo="website")
print(issues)
```

List the runs, newest first:

<!-- recipe: client execute_code triage.py answers ok -->
```sh
callgate runs list
```

Each line is a run: its id, when it started, the client, the mode, its status, its calls and how long it took. `--status`, `--since` and `--limit` narrow the list, and `--json` gives every field.

## One run, checked

```sh
callgate runs show <RUN>
```

`runs show` prints the run in full: its script, each call with its arguments, the gate's decision and the rules behind it, the result, the output and the status. A prefix of the id of 6 characters or more is enough.

The run's entries are chained: each holds the hash of the one before. `runs show` checks the chain of the run it shows. If an entry was changed, or one is missing from the middle, it still prints the run, says where the chain breaks and why, and exits 1. The chain is not keyed, so it shows an entry edited, reordered, inserted or removed from the middle by someone who did not chain the run again. It does not show a run cut at its end, whose entries left are an intact, shorter chain, nor a run that whoever can write the store rewrote and chained anew ([threat model](../security/threat-model.md#b5-store)).

## Replay

```sh
callgate replay <RUN>
```

`replay` runs the recorded script again in a fresh sandbox, with the run's own seed, clock and limits, and answers each call with the result recorded for it. No server starts and nothing is sent. It exits 0 when the output and the end match the recording, and 1 naming what differs: a call the recording lacks, a different output. It is for debugging a run, and for regression tests made from real runs.

A run can be replayed when its results were recorded: with `record_results = true`, as here, or when approvals are in use.
