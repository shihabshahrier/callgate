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

## Quickstart

Pre-alpha: build it from source, on Linux or macOS. Windows is next, right after v0.1 ([#617](https://github.com/shihabshahrier/callgate/issues/617)); until then `pip` finds no matching wheel there, and the npm launcher ends with one line that says Windows is not supported yet. You need [Rust](https://rustup.rs); the toolchain the repository names is installed on the first build.

```sh
git clone https://github.com/shihabshahrier/callgate && cd callgate
cargo install --locked --path crates/callgate-cli
cargo install --locked --path crates/callgate-schema
```

This installs `callgate`, `callgate-worker`, `callgate-schema-worker` and `callgate-typecheck` side by side: `serve` runs scripts in `callgate-worker`, compiles and checks every tool schema in `callgate-schema-worker` (ADR-019), and type-checks each script with `callgate-typecheck` before it runs (EXE-005), each found next to it. `serve` does not start without the schema worker, nor with one of another version; without the type checker it runs scripts unchecked.

**1. Import your servers.** `callgate init` reads Claude Code's and Cursor's MCP configs, moves each literal token into your secret store, writes a config, and points each client at callgate, keeping a backup of every file it changes. Write the config to your user config directory (`~/.config/callgate/` on Linux, `~/Library/Application Support/callgate/` on macOS). `init` creates the directory if it is missing. The client entry it writes names the config by its path, so the client finds it from every project it opens, and `check` and `doctor` find it there without `--config`. The commands below use the Linux directory; on macOS, write `"$HOME/Library/Application Support/callgate"` (quoted, for the space) where they say `~/.config/callgate`:

```sh
callgate init --dry-run --config ~/.config/callgate/callgate.toml   # what it would do
callgate init --config ~/.config/callgate/callgate.toml
```

The tokens go to the OS keychain (on Linux, the Secret Service). Where there is none, use `--secrets file`. `init` then lists the lines to add to `secrets.toml` in the same directory (`~/.config/callgate/secrets.toml` on Linux, `~/Library/Application Support/callgate/secrets.toml` on macOS; mode 600), callgate's own keys among them, and stops; add them and run it again. Those keys are the journal's, and, since the config `init` writes sends approval requests to your client and terminal, the approval, resume and result keys. Each is 32 random bytes; this adds them:

```sh
printf '"callgate.journal-mac" = "%s"\n' "$(head -c 32 /dev/urandom | base64)" >> ~/.config/callgate/secrets.toml
printf '"callgate.approval-key" = "%s"\n' "$(head -c 32 /dev/urandom | base64)" >> ~/.config/callgate/secrets.toml
printf '"callgate.resume-key" = "%s"\n' "$(head -c 32 /dev/urandom | base64)" >> ~/.config/callgate/secrets.toml
printf '"callgate.result-key" = "%s"\n' "$(head -c 32 /dev/urandom | base64)" >> ~/.config/callgate/secrets.toml
chmod 600 ~/.config/callgate/secrets.toml
callgate init --secrets file --config ~/.config/callgate/callgate.toml
```

`callgate init --undo` puts the clients' servers back.

**2. Check it.** `callgate check` validates the file; `callgate doctor` also starts the servers, the sandbox and the secret store:

```sh
callgate check ~/.config/callgate/callgate.toml
callgate doctor
```

**3. Allow what agents may do.** A new config has no rules, so the gate denies every tool call. Add rules to it ([gate.md](docs/architecture/gate.md#policy-file); every key is in [config.md](docs/reference/config.md)), for example to let agents read issues:

```toml
[[rule]]
id = "read-issues"
tools = ["github.list_issues", "github.get_issue"]
verdict = "allow"
```

`callgate tools list` shows the tools by `server.tool` name, with the labels the gate sees.

`init` also pins every tool it found in `callgate.lock`, beside the config. A tool that changes later, or the tools of a server you add, are quarantined: hidden from agents and refused, until you list them (`callgate tools list`), review the change (`callgate tools diff`) and accept it (`callgate tools accept <tool>`, or `--all`). Keep the lock in version control with the config.

**4. Use it.** Restart the client. It now sees callgate's four tools (`search_tools`, `get_tool`, `call_tool`, `execute_code`), and `resume_run`, which continues a script that waited for your approval. Every call, direct or from a script, passes the gate and is journaled:

```sh
callgate runs list
callgate runs show <ID>
```

The CLI is in [cli.md](docs/reference/cli.md), and what each error means is in [errors.md](docs/reference/errors.md).

## Documentation

| | |
|---|---|
| [Vision](docs/product/vision.md) | Problem, users, principles, success metrics |
| [Requirements](docs/product/requirements.md) | Every feature with an ID and acceptance criteria |
| [Roadmap](docs/roadmap.md) | Phases, gates and decisions |
| [Phase 0 plan](docs/plan/phase-0.md) | Tasks for the first three weeks |
| [Architecture](docs/architecture/overview.md) | Components, lifecycle, scaling, performance budgets |
| [Threat model](docs/security/threat-model.md) | What callgate protects, and what it does not |
| [Benchmark plan](docs/benchmark/plan.md) | callgate-bench and the harness conformance suite |
| [Benchmark report](docs/benchmark/report.md) | What the published rounds measured, what they do not show, and how to rebuild every table |
| [CLI reference](docs/reference/cli.md) | Every command, flag, exit status and `--json` document |
| [Config reference](docs/reference/config.md) | Every key of `callgate.toml` |
| [Prompt variants](docs/reference/prompts.md) | The texts that describe callgate's tools to a model, and how to choose them |
| [Docker](docs/reference/docker.md) | The container image: how to run it, its files, and what it cannot run |
| [Errors](docs/reference/errors.md) | What the model is told when a call does not succeed |
| [Engineering](docs/engineering/workflow.md) | How we work, test-first rules, releases |
| [Launch](docs/launch.md) | Distribution and launch plan |

## Contributing

Bug reports and questions are welcome as issues. Before a pull request, read [CONTRIBUTING.md](CONTRIBUTING.md): tests come first, every commit is signed off, and a larger change starts with an issue. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Security

Do not report a vulnerability in a public issue. [SECURITY.md](SECURITY.md) says how to report one privately and what to expect.

## License

Apache-2.0: see [LICENSE](LICENSE). Third-party notices are in [NOTICE](NOTICE). Copyright Shahriar Labs.
