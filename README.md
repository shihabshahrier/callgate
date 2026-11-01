# callgate

**Code mode you can ship.** callgate lets an AI agent write one script that calls many MCP tools, and it checks, approves, credentials and records every one of those calls.

> Status: pre-alpha. Design and planning stage; no usable release yet.

## Why

Code mode (the model writes a script that calls tools, and only the result returns to the model) cuts tokens and round trips on multi-step work. Many runtimes offer it. But in today's harnesses, tool calls made from inside a script skip the approval, policy and audit controls that direct tool calls get. Teams end up choosing between efficient and controlled.

callgate is a model-neutral MCP proxy and library that removes that choice:

- **One gate for every call**, direct or from code: default-deny rules on tools and arguments, data-flow labels (untrusted, private, egress, public, destructive), and run-level taint so injected content cannot quietly turn into a public write or an outgoing email.
- **Approvals people read**: one plan preview per script, prompts only on policy violations, approvals bound to the exact arguments, durable waits that survive restarts.
- **Credentials stay out of the sandbox** and out of the model's context.
- **A journal of every call**, with idempotent resume, partial-failure reports and replay.
- **Sandboxed execution** in OS-isolated worker processes, with heavier tiers available.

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
| [Engineering](docs/engineering/workflow.md) | How we work, test-first rules, releases |
| [Launch](docs/launch.md) | Distribution and launch plan |

## License

Apache-2.0 (planned). Copyright Shahriar Labs.
