# callgate-worker

> **Pre-alpha.** An internal crate of [callgate](https://github.com/shihabshahrier/callgate), published because `callgate-cli` depends on it. Its API changes without notice.

It is the sandboxed worker process's code: Tier 0 Python (Monty) behind the sandbox protocol, confined before it reads any input (EXE-002). The `callgate-worker` binary that runs it ships with `callgate-cli`, beside `callgate`, and `callgate serve` finds it there. Its dependencies stay on a fixed allowlist (ADR-006): no network, TLS, HTTP, database or secret-store crates.
