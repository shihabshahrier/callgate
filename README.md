<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/callgate-logo-dark.svg">
    <img src="docs/assets/logo/callgate-logo.svg" alt="callgate" width="340">
  </picture>
</p>

# callgate

**Code mode you can ship.** callgate lets an AI agent write one script that calls many MCP tools, and it checks, approves, credentials and records every one of those calls.

> Status: pre-alpha. The proxy, code mode and the gate run on Linux and macOS, and the gate is still being hardened (Phase 2 of the [roadmap](docs/roadmap.md)). There is no release yet: build it from source, and expect breaking changes.

## Why

Code mode (the model writes a script that calls tools, and only the result returns to the model) cuts tokens and round trips on multi-step work. Many runtimes offer it. But in today's harnesses, tool calls made from inside a script skip the approval, policy and audit controls that direct tool calls get. Teams end up choosing between efficient and controlled.

callgate is a model-neutral MCP proxy and library that removes that choice:

- **One gate for every call**, direct or from code: default-deny rules on tools and arguments, data-flow labels (untrusted, private, egress, public, destructive), and run-level taint so injected content cannot quietly turn into a public write or an outgoing email.
- **Approvals people read**: prompts only on policy violations, approvals bound to the exact arguments, durable waits that survive restarts, and one plan preview per script.
- **Credentials stay out of the sandbox** and out of the model's context.
- **A journal of every call**, with idempotency keys, recorded results, resume of a run that waited for approval, partial-failure reports, and replay of a recorded run.
- **Sandboxed execution** in OS-isolated worker processes; heavier tiers are planned (Phase 5).

## How it works

```
 MCP client (Claude Code, Cursor, any other)
      │   search_tools · get_tool · call_tool · execute_code
      ▼
 ┌─────────────────────── callgate ───────────────────────┐
 │  worker: runs the model's script in a sandbox,          │
 │          with no credentials and no network             │
 │      │  every tool call, direct or from the script      │
 │      ▼                                                  │
 │  gate: policy · labels · taint  ──►  approvals (you)    │
 │      │  permit                  ──►  journal            │
 │      ▼                                                  │
 │  dispatcher: adds the credential, calls the server      │
 └──────┬──────────────────────────────────────────────────┘
        ▼
 your MCP servers
```

The client talks to callgate as one MCP server. A script the model writes runs in a worker process that holds no credentials. Each call it makes goes back to the gate, which decides it by the same rules as a direct call. Only a call the gate permits reaches the dispatcher, the one place that holds credentials and talks to your servers. The journal records every decision and result. The design is in [overview.md](docs/architecture/overview.md), and what it does and does not protect against is in the [threat model](docs/security/threat-model.md).

## Status

| Phase | What | State |
|---|---|---|
| 0 | Foundations and proof | Done |
| 1 | Proxy and code mode | Done |
| 2 | The gate: policy, labels and taint, approvals, credentials, journal | In progress |
| 3 | v0.1: signed binaries, installers, a benchmark report others can reproduce | Next |
| 4 | Embedding (Python and Node bindings), team mode | Planned |
| 5 | Depth and 1.0 | Planned |

Until v0.1, the config format, the journal's storage and the CLI can change without notice. The [roadmap](docs/roadmap.md) has each phase's features and the conditions it must pass.

<!-- ANCHOR: quickstart -->
## Quickstart

> **Not released yet.** Until v0.1, none of the packages below is published: build callgate from a clone instead, with `cargo install --locked --path crates/callgate-cli` and `cargo install --locked --path crates/callgate-schema`.

callgate runs on Linux and macOS. Windows comes after v0.1 ([#617](https://github.com/shihabshahrier/callgate/issues/617)). Each step below is one block of commands, the same on both systems; a test runs them in this order on a clean Linux and a clean macOS machine, and they take under a minute.

**1. Install it,** from PyPI with [pipx](https://pipx.pypa.io):

```sh
pipx install callgate-mcp
```

This installs `callgate`, `callgate-worker`, `callgate-schema-worker` and `callgate-typecheck` side by side, with `callgate` on your `PATH`: `callgate-worker` runs scripts, `callgate-schema-worker` compiles tool schemas, and `callgate-typecheck` checks a script before it runs. If your shell then says `callgate: command not found`, run `pipx ensurepath` and open a new shell. Once published, `cargo install --locked callgate-cli callgate-schema` installs the same four from crates.io, and so do the npm package, the Homebrew formula and the shell installer; none of them is published yet.

**2. Choose where the config lives:** your user config directory, so that `check`, `doctor` and every client find it from any directory.

```sh
case "$(uname)" in
  Darwin) dir="$HOME/Library/Application Support/callgate" ;;
  *) dir="$HOME/.config/callgate" ;;
esac
mkdir -p -m 700 "$dir"
```

Only you can open it (`-m 700`): callgate refuses a directory of its own that others can read, and on macOS this one also holds the journal.

**3. Import your servers.** `callgate init` reads your MCP clients' configs (Claude Code, Cursor, Claude Desktop, Codex, VS Code and goose), moves each literal token into a secret store, writes the config, pins every tool it finds in `callgate.lock` beside it, and points each client at callgate, keeping a backup of every file it changes. `--dry-run` shows what it would do and changes nothing:

```sh
callgate init --dry-run --config "$dir/callgate.toml"
```

Where your system has a keychain (macOS) or a Secret Service (most Linux desktops), it keeps the tokens there:

<!-- quickstart: secrets=keychain -->
```sh
callgate init --config "$dir/callgate.toml"
```

Where it has neither, as on a server, in a container or on a CI runner, keep them in a file only you can read: `secrets.toml`, beside the config. callgate needs four keys of its own there, each 32 random bytes. This adds them and imports:

<!-- quickstart: secrets=file -->
```sh
for key in journal-mac approval-key resume-key result-key; do
  printf '"callgate.%s" = "%s"\n' "$key" "$(head -c 32 /dev/urandom | base64)" >> "$dir/secrets.toml"
done
chmod 600 "$dir/secrets.toml"
callgate init --secrets file --config "$dir/callgate.toml"
```

If a server in your clients' configs holds a token, `init --secrets file` lists the line to add for it and stops; add it to `secrets.toml` and run the same command again. `callgate init --undo` puts the clients' servers back.

**4. Check it.** `check` validates the file; `doctor` also starts the servers, the sandbox and the secret store:

<!-- quickstart: doctor macos=warn:sandbox -->
```sh
callgate check "$dir/callgate.toml"
callgate doctor
```

On Linux, `doctor` prints `ok` for each of its six checks. On macOS it prints `warn` for `sandbox`, because the macOS sandbox cannot stop a script that escapes the interpreter from reading the arguments and environment of your other processes; the other five are `ok`.

**5. Allow what agents may do.** A new config has no rules, so the gate denies every tool call. Add a rule (every key is in [config.md](docs/reference/config.md)), here one that lets agents read issues:

```sh
cat >> "$dir/callgate.toml" <<'EOF'

[[rule]]
id = "read-issues"
tools = ["github.list_issues", "github.get_issue"]
verdict = "allow"
EOF
```

`callgate tools list` shows the tools by `server.tool` name, with the labels the gate sees. A tool that changes later, or a server you add, is quarantined until you review it (`callgate tools diff`) and accept it (`callgate tools accept`); keep `callgate.lock` in version control with the config.

**6. Use it.** Restart your client. It now sees callgate's tools (`search_tools`, `get_tool`, `call_tool`, `execute_code` and `resume_run`). Every call, direct or from a script, passes the gate and is journaled. After the first call:

<!-- quickstart: client -->
```sh
callgate runs list
```

`callgate runs show <ID>` shows one run, call by call. The CLI is in [cli.md](docs/reference/cli.md), and what each error means is in [errors.md](docs/reference/errors.md).
<!-- ANCHOR_END: quickstart -->

## Documentation

| | |
|---|---|
| [Vision](docs/product/vision.md) | Problem, users, principles, success metrics |
| [Requirements](docs/product/requirements.md) | Every feature with an ID and acceptance criteria |
| [Roadmap](docs/roadmap.md) | Phases, gates and decisions |
| [Phase 0 plan](docs/plan/phase-0.md) | Tasks for the first three weeks |
| [Architecture](docs/architecture/overview.md) | Components, lifecycle, scaling, performance budgets |
| [Security](docs/security/overview.md) | What callgate protects, what it does not, and how to report a vulnerability |
| [Threat model](docs/security/threat-model.md) | What callgate protects, and what it does not |
| [Benchmark plan](docs/benchmark/plan.md) | callgate-bench and the harness conformance suite |
| [Benchmark report](docs/benchmark/report.md) | What the published rounds measured, what they do not show, and how to rebuild every table |
| [How it works](docs/how-it-works.md) | The gate, code mode, labels and taint, approvals and the journal, for users |
| Clients | Moving [Claude Code](docs/clients/claude-code.md), [Cursor](docs/clients/cursor.md), [Claude Desktop](docs/clients/claude-desktop.md), [Codex](docs/clients/codex.md), [VS Code](docs/clients/vscode.md) or [goose](docs/clients/goose.md) behind callgate, and back |
| Recipes | One job each: [allow reads, ask before writes](docs/recipes/allow-reads-ask-before-writes.md), [labels and no-trifecta](docs/recipes/labels-and-no-trifecta.md), [approvals in the terminal](docs/recipes/approvals-in-the-terminal.md), [a script's plan](docs/recipes/plan-preview.md), [approvals by callback](docs/recipes/approval-callback.md), [secrets](docs/recipes/secrets.md), [moving a token](docs/recipes/move-a-token.md), [the journal](docs/recipes/journal.md), [a remote server](docs/recipes/remote-server.md), [the benchmark](docs/recipes/benchmark.md), [tool pins](docs/recipes/tool-pins.md), [testing a policy](docs/recipes/testing-a-policy.md) |
| [CLI reference](docs/reference/cli.md) | Every command, flag, exit status and `--json` document |
| [Config reference](docs/reference/config.md) | Every key of `callgate.toml` |
| [Prompt variants](docs/reference/prompts.md) | The texts that describe callgate's tools to a model, and how to choose them |
| [Docker](docs/reference/docker.md) | The container image: how to run it, its files, and what it cannot run |
| [Errors](docs/reference/errors.md) | What the model is told when a call does not succeed |
| [Planned](docs/planned.md) | What callgate does not do yet, and when it is planned |
| [Engineering](docs/engineering/workflow.md) | How we work, test-first rules, releases |
| [Launch](docs/launch.md) | Distribution and launch plan |

## Contributing

Bug reports and questions are welcome as issues. Before a pull request, read [CONTRIBUTING.md](CONTRIBUTING.md): tests come first, every commit is signed off, and a larger change starts with an issue. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Security

Do not report a vulnerability in a public issue. [SECURITY.md](SECURITY.md) says how to report one privately and what to expect.

## License

Apache-2.0: see [LICENSE](LICENSE). Third-party notices are in [NOTICE](NOTICE). Copyright Shahriar Labs.
