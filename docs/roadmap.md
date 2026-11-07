# callgate roadmap

Status: draft v0.1 · 2026-11-01

Six phases take callgate from an empty repository to 1.0. Each phase ends at a gate with measurable pass conditions; we start the next phase only when the gate passes or we write down why we are moving on anyway. Feature IDs refer to [requirements.md](product/requirements.md).

Standing rules (owner, 2026-11-01): every feature in a phase is implemented end to end, with no stubs; every gate includes an end-to-end test of the whole system as it stands, run against BikroyBuddy (our test product, in its own repository) as well as the test kit; when a gate passes, the next phase starts immediately. Owner-only actions (publishing, releases, making the repository public, money) are queued for the owner without stopping other work.

Week numbers are estimates for one human owner plus Claude agents doing most of the implementation (see [workflow.md](engineering/workflow.md)). They will move; the order matters more than the dates.

```
Phase 0  Foundations and proof        weeks 1–3
Phase 1  Core: proxy and code mode    weeks 4–8
Phase 2  The gate                     weeks 9–13
Phase 3  Launch v0.1                  weeks 14–17
Phase 4  Embed and team mode          weeks 18–24
Phase 5  Depth and 1.0                week 25 onward
```

## Phase 0: foundations and proof (weeks 1–3)

**Goal:** a repository where test-first work is the easy path, a threat model, a benchmark baseline, and evidence for the lead-message decision.

**Work**

- Repository: Cargo workspace skeleton, CI (format, lint, test, deny), test tooling, `CLAUDE.md`, CODEOWNERS, branch rules ([testing.md](engineering/testing.md), [workflow.md](engineering/workflow.md)).
- Reserve the `callgate` name on crates.io, PyPI and npm with minimal real packages ([release.md](engineering/release.md)).
- Threat model v1 (TRU-001): [threat-model.md](security/threat-model.md).
- Benchmark harness skeleton (BEN-001) and a baseline: direct tool calls vs an existing code-mode runtime on a small MCPMark and MCP-Universe subset, 2 frontier and 2 open models.
- Conformance suite specification (BEN-005): 33 checks with setup, steps and machine-decidable pass conditions ([conformance/SPEC.md](../conformance/SPEC.md)).
- Test product: start the BikroyBuddy rebuild in its own repository (spec, MCP tool surface with labels, seeded data, simulated channels) and write the scenarios we will run against it (including the customer-message-to-data-leak trifecta).
- Outside evidence: at least 3 conversations with teams outside Shahriar Labs (platform teams or products with customer-facing agents). Optional but strongly recommended.

**Gate**

- CI green on an empty workspace with every test layer wired (one placeholder test per layer).
- Threat model reviewed by the owner.
- Baseline numbers recorded in `bench/results/`.
- **Decision D1, the lead message:** "safe code mode" (governance first) or "fast code mode" (runtime first). Rule: if the BikroyBuddy scenarios and the outside conversations show that control is what blocks code mode in production, lead with governance. Phases 1 and 2 are written for governance first; if D1 goes the other way, Phase 2 shrinks to GAT-001/002 and Phase 5 runtime work moves forward.

## Phase 1: core proxy and code mode (weeks 4–8)

**Goal:** a working proxy that gives any MCP client code mode over real servers, with every call passing one dispatch point and a journal of everything.

**Features:** CON-001, CON-002 (Claude Code, Cursor), CON-003, EXP-001, EXP-002, EXP-003, EXP-008, DIS-001, DIS-002, DIS-003, EXE-001, EXE-002 (Linux, macOS), EXE-003, EXE-004, GAT-001, GAT-002, CRD-001 (keychain, env), CRD-002, CRD-003, JRN-001, JRN-002, TYP-001, TYP-002, TYP-003, DX-001 (`init`, `serve`, `doctor`, `tools`, `runs`), DX-002, DX-005, TRU-002 (sandbox and leak cases).

**Gate**

- `callgate init` wires Claude Code and Cursor to callgate in front of the BikroyBuddy servers; 10 scripted BikroyBuddy tasks pass end to end with a fake model, and 5 pass with a real model.
- End-to-end test of the whole phase: BikroyBuddy's agent runs its seeded workload through callgate (code mode and passthrough), every call appears in the journal, and nothing reaches a server without a decision record.
- GAT-001 invariant test green: no path reaches a downstream server without a decision record.
- Sandbox red-team cases green on Linux and macOS.
- Performance: gate overhead p50 < 1 ms; Tier 0 `execute_code` added latency p50 < 50 ms, measured on the dev box.
- Official MCP conformance suite passes for callgate as a server.
- **Decision D2, Tier 0 adequacy:** if more than 15% of benchmark scripts fail because Monty does not support a feature, move EXE-007 and EXE-008 (Tier 1 escalation) into Phase 2.

## Phase 2: the gate (weeks 9–13)

**Goal:** the governance layer that nobody else offers: labels, run taint, plan preview, durable approvals, idempotent replay.

**Features:** CON-004, CON-005, CON-006, EXP-002 (`resume_run`), EXP-004, EXE-005, EXE-006, GAT-003, GAT-004, GAT-005, GAT-006, GAT-007, GAT-008, APP-001, APP-002, APP-003, APP-004, APP-005 (terminal, MCP, and a local signed HTTP callback: the narrow channel BikroyBuddy's approval screen needs, decision on #217), APP-006, APP-008, JRN-003, JRN-004, JRN-005, JRN-006, TYP-004, DAT-002, TRU-003, BEN-002, BEN-003, BEN-004, BEN-005 (runs against callgate).

**Gate**

- Zero bypasses in the red-team suite and in the conformance suite run against callgate itself (BEN-005 is built in this phase; third-party runs and publication follow in Phase 3).
- AgentDojo wrapped as MCP: attack success ≤ 2% with the `no-trifecta` preset; task success no more than 5 points below the same setup without policy.
- The crash-during-approval test (APP-006) passes: kill, restart, approve, identical result, no duplicate side effects.
- BikroyBuddy: the customer-message-to-data-leak scenario is blocked or asks for approval (terminal, MCP elicitation in a real client, and BikroyBuddy's own approval screen through the callback channel), and the legitimate version of the same task still completes.
- Approvals per task measured on the utility suites and published internally.
- **Decision D3:** confirm the policy language after writing the four presets and BikroyBuddy's policies in it.

## Phase 3: launch v0.1 (weeks 14–17)

**Goal:** a public, signed, documented release with a benchmark report people can reproduce.

**Features:** CON-002 (remaining clients), DIS-005, GAT-009, APP-009, OPS-004, DX-001 (`policy`, `replay`, `bench`), DX-003, DX-004, TRU-004, TRU-006, BEN-005 (third-party harnesses, publication), BEN-006.

**Work**

- **Decision D4:** transfer the repository to the `Shahriar-Labs` organization and make it public.
- Release pipeline: signed binaries for macOS arm64 and x86_64, Linux x86_64 and arm64 (glibc and musl), Windows x86_64; Homebrew tap, shell and PowerShell installers, `uvx` and `npx` launchers, Docker image ([release.md](engineering/release.md)).
- Windows at launch: proxy, passthrough and direct calls with full gating; `execute_code` disabled until EXE-014, with a clear message.
- Private alpha for two weeks: BikroyBuddy and any outside teams from Phase 0.
- Conformance results across goose, Codex, deepagents, Pydantic AI and Microsoft Agent Framework; each maintainer notified at least two weeks before publication.
- Launch kit ([launch.md](launch.md)).

**Gate**

- Quickstart measured under 60 seconds on a clean macOS and Linux machine.
- Benchmark report reproducible from the published configs by someone other than us (one of the box's Claude accounts on a clean checkout counts for v0.1).
- Public launch of v0.1.

## Phase 4: embed and team mode (weeks 18–24)

**Goal:** callgate inside other people's agent loops and in shared deployments.

**Features:** EXP-005, EXP-006, EXP-007 (Anthropic and OpenAI programmatic tool calling first), APP-005 (library callback, public webhooks), APP-007, CRD-001 (Vault, AWS), CRD-004, CRD-005, JRN-007, OPS-001, OPS-002, OPS-003.

**Gate**

- The same end-to-end scenario passes through the Rust, Python and TypeScript APIs with identical journals.
- Team-mode load test: 3 replicas, 1,000 concurrent runs, 10,000 suspended runs, a replica killed mid-test, zero lost runs.
- At least one framework integration merged upstream or published as a maintained package.
- At least one organization outside Shahriar Labs running callgate.

## Phase 5: depth and 1.0 (week 25 onward)

**Goal:** wider runtime coverage, deeper data-flow protection, an external audit, and a neutral home.

**Features:** DIS-004, EXE-007, EXE-008, EXE-009, EXE-010, EXE-011, EXE-012, EXE-013, EXE-014, GAT-010, GAT-011 (research), DAT-001, OPS-005, OPS-006, OPS-007, OPS-008, EXP-007 (remaining adapters), TYP-005, CRD-006, TRU-005.

**Gate for 1.0** (the targets in [vision.md](product/vision.md#how-we-measure-success)):

- External audit done and findings fixed; sandbox-escape bounty run.
- At least 2 unaffiliated organizations in production.
- Stable configuration format and library API with a written compatibility policy.
- **Decision D5:** apply to the Agentic AI Foundation Sandbox stage (needs a working implementation, a named maintainer and outside interest).

## Decisions log

| ID | Decision | When | Status |
|---|---|---|---|
| D0 | Rust core; no prototype, build from scratch | 2026-11-01 | Decided |
| D1 | Lead message: governance first or runtime first | End of Phase 0 | Open |
| D2 | Pull Tier 1 forward if Tier 0 fallback rate > 15% | End of Phase 1 | Open |
| D3 | Policy language confirmed | End of Phase 2 | Open (proposal in [gate.md](architecture/gate.md)) |
| D4 | Move to `Shahriar-Labs`, go public | Start of Phase 3 | Open |
| D5 | Agentic AI Foundation application | Phase 5 | Open |

Architecture decisions are recorded separately in [decisions.md](architecture/decisions.md).
