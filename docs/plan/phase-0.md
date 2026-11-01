# Phase 0 plan: foundations and proof

Status: ready to start · 2026-11-01 · roadmap: [Phase 0](../roadmap.md#phase-0-foundations-and-proof-weeks-13)

Concrete tasks for the first three weeks, who does each, and in what order. Roles are defined in [workflow.md](../engineering/workflow.md).

## Owner (Shihab)

| # | Task | Blocks |
|---|---|---|
| O1 | Confirm ADR-002 (engine with two front doors, not a framework) and ADR-010 (Apache-2.0 + DCO) | LICENSE file, README |
| O2 | Create registry accounts with 2FA: crates.io (GitHub login), PyPI, npm; create the npm organization `@shahriar-labs` | Name reservation (B5) |
| O3 | Provide benchmark API keys (Anthropic, OpenAI, OpenRouter) on the box in `~/.config/callgate/bench.env` (mode 600) and set a budget for Phase 0 runs | Baseline (T5) |
| O4 | Free or add disk on the box: at least 40 GB free for Rust builds, containers and benchmarks (resize the EBS volume through `second-pc` Terraform, or clean up) | Heavy builds |
| O5 | Decide when to move the repository to `Shahriar-Labs` (now or at launch) | Rulesets, trusted publishing |
| O6 | Talk to at least 3 teams outside Shahriar Labs about how they control agent tool calls | Decision D1 |

## Architect (Claude on the Mac)

| # | Task |
|---|---|
| A1 | Create GitHub labels and issues for every Phase 0 and Phase 1 requirement |
| A2 | Export the real tool schemas of LetX, offSchool and admax into `crates/callgate-testkit/fixtures/schemas/` |
| A3 | Write the dogfood scenarios (including the admax inbox-to-email trifecta) as scenario files for the fake model |
| A4 | Detail the 25 conformance checks into a test specification (`conformance/SPEC.md`) |
| A5 | Review every Phase 0 pull request for design and docs; write the weekly progress note |

## Builder (`claude` on the box)

| # | Task | Depends on |
|---|---|---|
| B1 | Workspace skeleton: all crates from [overview.md](../architecture/overview.md#code-layout-cargo-workspace) as empty libraries, `rust-toolchain.toml` (1.99.1), `[workspace.dependencies]`, `[workspace.lints]`, dev profile from [testing.md](../engineering/testing.md#build-hygiene-on-the-box), `deny.toml`, `.config/nextest.toml`, `xtask` with `disk` | — |
| B2 | CI: `ci.yml` (fmt, clippy, nextest, doctests, insta check, cargo-deny, zizmor), actions pinned by SHA, `permissions: {}` | B1 |
| B3 | Set up sccache and the shared `build.build-dir` on the box for both worktrees | B1 |
| B4 | `callgate --version` and `callgate check <file>` (validates `callgate.toml` against the draft schema) to pass T3 | T3 |
| B5 | Prepare 0.0.1 packages for crates.io, PyPI and npm (owner publishes) | B4, O2 |

## Tester (`claude2` on the box)

| # | Task | Depends on |
|---|---|---|
| T1 | `callgate-testkit` skeleton: an instrumented in-process mock MCP server on rmcp that records requests, both protocol generations | B1 |
| T2 | One placeholder test per test layer (unit, property, snapshot, integration, e2e, red-team group) so CI exercises every layer | B1 |
| T3 | Failing tests for `callgate check`: valid and invalid config fixtures, error messages as snapshots | B1 |
| T4 | Benchmark harness skeleton in `bench/` (Python, uv): config format, results format, dry-run cost estimate (BEN-001) | — |
| T5 | Baseline round: direct tool calls vs one existing code-mode runtime on small MCPMark and MCP-Universe subsets, 2 frontier and 2 open models | T4, O3 |

## Order

```
week 1   B1 → (T1, T2, B2, B3 in parallel) → T3 → B4          A1, A2, O1, O2, O4
week 2   B5 (owner publishes 0.0.1)   T4                       A3, A4, O3, O5
week 3   T5 baseline                                           O6, threat-model review
end      Phase 0 gate and decision D1
```

## Phase 0 gate (from the roadmap)

- CI green on the workspace with every test layer wired.
- Threat model reviewed by the owner.
- Baseline numbers in `bench/results/`.
- Decision D1 recorded.
