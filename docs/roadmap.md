# callgate roadmap

Status: draft v0.1 · 2026-11-01

Six phases take callgate from an empty repository to 1.0. Each phase ends at a gate with measurable pass conditions; we start the next phase only when the gate passes or we write down why we are moving on anyway. Feature IDs refer to [requirements.md](product/requirements.md).

Standing rules (owner, 2026-11-01): every feature in a phase is implemented end to end, with no stubs; every gate includes an end-to-end test of the whole system as it stands; when a gate passes, the next phase starts immediately. Owner-only actions (publishing, releases, making the repository public, money) are queued for the owner without stopping other work.

Launch after Phase 3, then build in public (owner, 2026-12-08, D8; replaces D7): the repository goes public at the end of Phase 3, as v0.1, once Phase 2's gate and the rest of Phase 3's gate have passed. Phases 4 and 5 are built in public after that. Phases 2 and 3 are not cut short: every feature in them is implemented end to end, and both gates pass first. The reason is a competitor review on 2026-12-08: per-call checks on script calls now ship elsewhere, callgate's lead is on the combined design, and the things that make that lead last (a public conformance record, outside users, a paper) can only be earned in public. D7 (2026-11-24) had moved the launch to after Phase 5's features.

Public before the launch (owner, 2026-12-26, D9; amends D8): the repository is made public while Phase 2 is still being finished, with no announcement, so that CI runs in parallel on GitHub's hosted runners instead of on one self-hosted runner. v0.1 at the end of Phase 3 is still the launch: nothing is announced before it, and neither gate is cut short. What must be true before the switch is the checklist on #533.

What holds v0.1 (owner, 2026-12-27, D10; amends D8): v0.1 is held only by a crash, a security hole, a wrong result or record, a way round the gate, or something the launch needs in order to exist (packages, licenses, docs that are true, CI). Open issues that are none of these moved to the "After v0.1" milestone and ship as known issues, listed in the release notes. Both gates still run and pass first. The reason: the list of open work had stopped shrinking, because every review finding was held to the same bar as a hole in the gate.

BikroyBuddy after callgate (owner, 2026-11-10, D6): we finish callgate first and then test it inside BikroyBuddy (our test product, in its own repository). From Phase 2 on, each gate's end-to-end test runs against callgate's test kit only. BikroyBuddy work is paused, and every BikroyBuddy item a gate used to carry moves to the [BikroyBuddy integration gate](#bikroybuddy-integration-after-callgate-is-complete) at the end. Phases 0 and 1 passed with BikroyBuddy runs; their text below is kept as it was.

Week numbers are estimates for one human owner plus Claude agents doing most of the implementation (see [workflow.md](engineering/workflow.md)). They will move; the order matters more than the dates.

```
Phase 0  Foundations and proof        weeks 1–3
Phase 1  Core: proxy and code mode    weeks 4–8
Phase 2  The gate                     weeks 9–13
Phase 3  Launch v0.1                  weeks 14–17
Phase 4  Embed and team mode          weeks 18–24
Phase 5  Depth and 1.0                week 25 onward
Then     BikroyBuddy integration      after callgate is complete (D6)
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
- The customer-message-to-data-leak scenario, built from the test kit's servers, is blocked or asks for approval (terminal, MCP elicitation in a real client, and the local signed HTTP callback), and the legitimate version of the same task still completes. The BikroyBuddy run of this scenario moves to the integration gate (D6).
- Approvals per task measured on the utility suites and published internally.
- **Decision D3:** confirm the policy language after writing the four presets and their policy fixtures in it (confirmed on 2026-12-28: decisions log). Writing BikroyBuddy's policies in it is checked again at the integration gate.

## Phase 3: launch v0.1 (weeks 14–17)

**Goal:** a public, signed, documented release with a benchmark report people can reproduce.

Under D8, this phase ends with the public launch of v0.1. The repository itself is public earlier (D9). Phases 4 and 5 are then built in public.

**Features:** CON-002 (remaining clients), DIS-005, GAT-009, APP-009, OPS-004, DX-001 (`policy`, `replay`, `bench`), DX-003, DX-004, TRU-004, TRU-006, BEN-005 (third-party harnesses, publication), BEN-006.

**Work**

- **Decision D4:** the repository stays under the owner's account, under the Shahriar Labs name (owner, 2026-12-26). It is not transferred to the `Shahriar-Labs` organization at the switch (D9) or at v0.1; a transfer may follow later, and is the owner's to call. Until then trusted publishing and attestations name `shihabshahrier/callgate` (release.md is brought in line by #538).
- **Before the repository is made public** (both were due after Phase 5 under D7; under D9 they are due before the switch, with the rest of the checklist on #533):
  - the self-hosted CI runner is removed or restricted to non-fork events, so a fork's pull request cannot run code on the dev box ([testing.md](engineering/testing.md); owner checklist #1);
  - crash issues move to private security advisories, because they carry reproducers for the parsers of untrusted input ([testing.md](engineering/testing.md)).
- Release pipeline: signed binaries for macOS arm64 and x86_64, Linux x86_64 and arm64 (glibc and musl); Homebrew tap, shell installer, `uvx` and `npx` launchers, Docker image ([release.md](engineering/release.md)).
- Linux and macOS at launch, Windows right after v0.1 (owner, 2026-12-28; #617): `callgate` does not compile for Windows yet, and a release takes artifacts only from a run in which every job succeeded. Windows then gets the proxy, passthrough and direct calls with full gating, signed binaries and the PowerShell installer; `execute_code` stays disabled there until EXE-014, with a clear message.
- Private alpha for two weeks with any outside teams from Phase 0. BikroyBuddy joins at the integration gate (D6).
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

## BikroyBuddy integration (after callgate is complete)

**When:** after every phase's features are implemented and their gates have passed, apart from gate items that wait on people outside the project (outside organizations, the external audit, the foundation application).

**Work**

- BikroyBuddy resumes from where it paused on 2026-11-10: its milestone M2 (CG-03, APR-01, AGT-06, SCN-03) and its parked pull requests, then the work each later phase would have asked of it.
- BikroyBuddy pins callgate's main at the start of this gate and moves to callgate's current configuration, lock file and approval channels.

**Gate**

- Every BikroyBuddy item the phase gates used to carry passes against the pinned callgate:
  - Phase 2: the customer-message-to-data-leak scenario through `bbscenario`, code mode and passthrough, with I1 reconciliation. It is blocked or asks for approval in the terminal, through MCP elicitation in a real client, and on BikroyBuddy's own approval screen through the callback channel. The legitimate version completes.
  - Phase 2: BikroyBuddy's policies written in the policy language, with any gap found reported against D3.
  - Phase 2: every script `bbscenario render-code` produces passes EXE-005's type check unchanged (#228 criterion 5, moved here by D6).
  - Phase 4: the same scenario through the Rust, Python and TypeScript APIs, with identical journals.
- End-to-end test of the whole system: BikroyBuddy's agent runs its seeded workload through callgate in code mode and passthrough. Every call appears in the journal, and nothing reaches a server without a decision record.
- A real-model run judged as the Phase 1 G3 run was, with spend approved by the owner.

## Decisions log

| ID | Decision | When | Status |
|---|---|---|---|
| D0 | Rust core; no prototype, build from scratch | 2026-11-01 | Decided |
| D1 | Lead message: governance first or runtime first | End of Phase 0 | Open |
| D2 | Pull Tier 1 forward if Tier 0 fallback rate > 15% | End of Phase 1 | Open |
| D3 | Policy language confirmed: TOML rules with CEL conditions, as ADR-004 has them; four additions wait until after v0.1 (#654) | 2026-12-28 | Decided (owner) |
| D4 | Move to `Shahriar-Labs` | 2026-12-26 | Not now (owner): the repository stays under the owner's account, under the Shahriar Labs name; a transfer may follow later |
| D5 | Agentic AI Foundation application | Phase 5 | Open |
| D6 | Finish callgate first, then test it inside BikroyBuddy; gates from Phase 2 on run against the test kit | 2026-11-10 | Decided (owner) |
| D7 | Build everything to 1.0 before going public; outside-party gate items follow the launch | 2026-11-24 | Replaced by D8 |
| D8 | Launch v0.1 publicly after Phase 3; build Phases 4 and 5 in public | 2026-12-08 | Decided (owner) |
| D9 | Make the repository public before v0.1, with no announcement, so CI runs on GitHub's hosted runners; v0.1 stays the launch | 2026-12-26 | Decided (owner) |
| D10 | v0.1 is held only by a crash, a security hole, a wrong result or record, a way round the gate, or something the launch needs in order to exist; every other open issue ships as a known issue (the "After v0.1" milestone). A fifth session, the reviewer, gives every pull request its second read ([workflow.md](engineering/workflow.md#review-depth-and-what-holds-a-pull-request)). This amends D8's "not cut short" for open issues; both gates still run | 2026-12-27 | Decided (owner) |

Architecture decisions are recorded separately in [decisions.md](architecture/decisions.md).
