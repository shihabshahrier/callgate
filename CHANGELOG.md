# Changelog

All notable changes to callgate are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## Unreleased

### Added

- Cargo workspace skeleton: every crate from the architecture overview as an empty library (`callgate-cli` and `callgate-worker` as binaries), pinned toolchain, workspace lints, dev build profile, `deny.toml`, nextest profiles, and `cargo xtask disk`.
- CI workflow (`ci.yml`): fmt, clippy, tests with doctests and snapshot checks, cargo-deny, the benchmark harness tests and lint, zizmor and a DCO check on pull requests; macOS and Windows tests on `main` and nightly; JUnit reports as artifacts; Dependabot for Cargo, GitHub Actions and `bench/` (grouped, 7-day cooldown).
- `callgate --version`, and `callgate check [FILE]` (default `./callgate.toml`), which validates a `callgate.toml` strictly (unknown keys are errors, 1 MiB limit) and reports each problem as `<file>:<line>:<column>` with a hint. It follows `include = [...]` to files holding `[[label]]`, `[label_kinds]` and `[[rule]]` (at most 32, each at most 1 MiB), and reports errors in them with their own path and position. It starts no servers and resolves no secrets. Exit status: 0 valid, 1 invalid, 2 usage error.
- 0.0.1 packaging, not yet published: `callgate` and `callgate-cli` on crates.io, a maturin `bin` wheel on PyPI (`uvx callgate`), and an npm launcher with per-platform binary packages (`npx callgate`). `cargo xtask package --check` validates them, and the manual `prerelease-build` workflow builds and smoke-tests every artifact on its own runner.
- Sandbox protocol v1 (EXE-001, `callgate-proto`): length-prefixed JSON messages between the host and a worker, with a strict, bounded host-side decoder (8 MiB frames, nesting of at most 64, no duplicate or unknown fields), a JSON Schema generated from the types, property tests, and two fuzz targets that run nightly. `callgate-exec::WorkerChannel` is the host's end over a worker's pipes.
- Policy evaluator (GAT-002, `callgate-policy`): default deny; allow, ask and deny rules on tool patterns and CEL conditions over `args`, `caller`, `tool` and `run`; the most restrictive matching rule wins, rule order does not matter, and a condition that cannot be evaluated never loosens a verdict. Unknown variables and functions (`now()` included) are load errors.
- The gate (GAT-001, `callgate-gate`): `Gate::check` evaluates the policy, writes one decision record before it returns, and issues a `Permit` (not constructible, cloneable or defaultable outside the crate) only for an allow whose record was written; a failed record denies. Until approvals exist, ask is denied with `approval_unavailable`. `args_hash` is the SHA-256 of the canonical arguments (RFC 8785 with exact integers of any size); `policy_hash` ignores rule order.
