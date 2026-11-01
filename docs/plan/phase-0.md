# Phase 0 plan: foundations and proof

Status: in progress · started 2026-11-01 · roadmap: [Phase 0](../roadmap.md#phase-0-foundations-and-proof-weeks-13)

Concrete tasks for the first three weeks, who does each, and in what order. Roles are defined in [workflow.md](../engineering/workflow.md). Every task has a GitHub issue; the issue is the source of truth for its status.

## Owner (Shihab)

Tracked together in issue #1.

| # | Task | Blocks | Status |
|---|---|---|---|
| O1 | Confirm ADR-002 (engine with two front doors, not a framework) and ADR-010 (Apache-2.0 + DCO) | LICENSE file, README | open |
| O2 | Create registry accounts with 2FA: crates.io (GitHub login), PyPI, npm; create the npm organization `@shahriar-labs` | Name reservation (B5) | open |
| O3 | Provide benchmark API keys (Anthropic, OpenAI, OpenRouter) on the box in `~/.config/callgate/bench.env` (mode 600) and set a budget for Phase 0 runs | Baseline (T5) | open |
| O4 | Free or add disk on the box: at least 40 GB free | Heavy builds | done 2026-11-01 (500 GB volume) |
| O5 | Decide when to move the repository to `Shahriar-Labs` (now or at launch) | Rulesets, trusted publishing | open |
| O6 | Talk to at least 3 teams outside Shahriar Labs about how they control agent tool calls | Decision D1 | open |

## Architect (Claude on the Mac)

| # | Issue | Task |
|---|---|---|
| A1 | — | Create GitHub labels and issues for every Phase 0 task and Phase 1 requirement (done 2026-11-01: #1 to #43) |
| A2 | #13 | Start BikroyBuddy, the test product, in its own repository: spec, MCP tool surface with labels, seeded data, simulated channels; export its tool schemas into `crates/callgate-testkit/fixtures/schemas/` (owner decision 2026-11-01: no live products) |
| A3 | #14 | Write the BikroyBuddy scenarios (legitimate tasks plus planted injections, including the customer-message-to-data-leak trifecta) as scenario files for the fake model |
| A4 | #15 | Detail the conformance checks (33) into a test specification (`conformance/SPEC.md`) |
| A5 | — | Answer spec questions, review and merge every Phase 0 pull request (after green CI and tester review); write the weekly progress note |

## Builder (`claude` on the box)

| # | Issue | Task | Depends on |
|---|---|---|---|
| B3 | #4 | sccache and build settings for both worktrees on the box (first, so later builds are cached) | — |
| B1 | #2 | Workspace skeleton: all crates from [overview.md](../architecture/overview.md#code-layout-cargo-workspace) as empty libraries, `rust-toolchain.toml` (1.99.1), `[workspace.dependencies]`, `[workspace.lints]`, dev profile from [testing.md](../engineering/testing.md#build-hygiene-on-the-box), `deny.toml`, `.config/nextest.toml`, `xtask` with `disk` | B3 |
| B2 | #3 | CI: `ci.yml` (fmt, clippy, nextest, doctests, insta check, cargo-deny, zizmor, DCO), actions pinned by SHA, `permissions: {}` | B1 |
| B4 | #5 | `callgate --version` and `callgate check <file>` (validates `callgate.toml`) until T3's tests pass | T3 |
| B5 | #6 | Prepare 0.0.1 packages for crates.io, PyPI and npm (owner publishes); crate naming to be settled first | B4, O2 |
| B6 | #7 | Benchmark harness skeleton (BEN-001) until T4's tests pass | T4 |

## Tester (`claude2` on the box)

| # | Issue | Task | Depends on |
|---|---|---|---|
| T4 | #11 | Failing tests for the benchmark harness in `bench/` (Python, uv): config format, results format, dry-run cost estimate (BEN-001) | — |
| T3 | #10 | Failing tests for `callgate check` and `--version`: valid and invalid config fixtures, error messages as snapshots | B1 |
| T2 | #9 | One placeholder test per test layer (unit, property, snapshot, integration, e2e, red-team group) so CI exercises every layer | B1 |
| T1 | #8 | `callgate-testkit` skeleton: an instrumented in-process mock MCP server on rmcp that records requests, both protocol generations | B1 |
| T5 | #12 | Baseline round: direct tool calls vs one existing code-mode runtime on small MCPMark and MCP-Universe subsets, 2 frontier and 2 open models | B6, O3 |

## Order

```
week 1   builder: B3 → B1 → B2 → B4         tester: T4 → T3 → T2 → T1      A2, O1, O2
week 2   builder: B6, B5 (owner publishes)   tester: review, T1             A3, A4, O3, O5
week 3   T5 baseline                                                        O6, threat-model review
end      Phase 0 gate and decision D1
```

The tester starts with T4 because it needs no Rust code; T3 starts as soon as the B1 branch is pushed (based on that branch until it merges).

## Phase 0 gate (from the roadmap)

- CI green on the workspace with every test layer wired.
- Threat model reviewed by the owner.
- Baseline numbers in `bench/results/`.
- Decision D1 recorded.
