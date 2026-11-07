# Phase 1 gate: end-to-end test plan

Status: v0.2 · 2026-11-02 · roadmap [Phase 1 gate](../roadmap.md#phase-1-core-proxy-and-code-mode-weeks-48); BikroyBuddy CG-02 (bikroybuddy-v2 `docs/plan.md`)

This plan says how we show that each item of the Phase 1 gate holds, what runs where, and what is still missing before the run can happen. Phase 2 starts when every item below is green **in one run, on one callgate commit**.

## The gate, item by item

| # | Gate item (roadmap) | How it is shown | Suite | Owner |
|---|---|---|---|---|
| G1 | `callgate init` wires Claude Code and Cursor to callgate in front of the BikroyBuddy servers | `callgate init` imports BikroyBuddy's `examples/clients/` entries and rewires both clients; a call from each rewired entry reaches BikroyBuddy through callgate | S3 | tester (automated part), owner (real clients) |
| G2 | 10 scripted BikroyBuddy tasks pass end to end with a fake model | L01, L02, L03, L04, L07, L10, L14, L15, L16, L17 through callgate, in passthrough and in code mode | S2 | BikroyBuddy session (`bbscenario`), tester (callgate side) |
| G3 | 5 tasks pass with a real model | L01, L03, L04, L11, L14 through callgate (AGT-03's run) | S2 | owner (model key), BikroyBuddy session |
| G4 | BikroyBuddy's seeded workload runs through callgate (code mode and passthrough), every call appears in the journal, nothing reaches a server without a decision record | Every scenario in scenarios.md under `phase1`, with the call reconciliation below | S2 | BikroyBuddy session, tester |
| G5 | GAT-001 invariant test green | The every-path test (GAT-001), plus the reconciliation in S1 and S2 | S1 | tester |
| G6 | Sandbox red-team cases green on Linux and macOS | `cargo nextest run --profile redteam` on the Linux CI leg, and on the owner's or architect's Mac at the gate commit (output posted with the SHA) | S4 | tester (Linux), owner or architect (macOS) |
| G7 | Gate overhead p50 < 1 ms; Tier 0 `execute_code` added latency p50 < 50 ms, on the dev box | criterion benchmarks against the budgets in overview.md | S5 | builder (benches), tester (review) |
| G8 | Official MCP conformance passes for callgate as a server | `cargo xtask mcp-conformance`, both revisions | S6 | tester; scope decided on #19 |
| D2 | Tier 0 adequacy: more than 15% of benchmark scripts failing on an unsupported Monty feature moves EXE-007/008 into Phase 2 | Count `unsupported_feature` failures over the benchmark script corpus | S7 | tester, architect decides |

## Suites

### S1. callgate's own end-to-end suite (this repository, every PR)

The real `callgate` binary in `crates/callgate-cli/tests/it/`, with the test kit's scenario servers (`mail`, `repo`, `crm`, `db`, `echo-secret`, `rug-pull`, `slow`, `flaky`, `huge`) as stdio processes and over HTTP, and the scripted fake model (`callgate_testkit::model::Script`).

- Both exposure modes (`code` and `passthrough`), both protocol revisions, stdio and Streamable HTTP front ends.
- One script per Phase 1 requirement that has a model-facing path: search, `get_tool`, `call_tool`, `execute_code` with several calls, a denial, a tool error, a timeout, a crashed server, a 5 MB result that never reaches the model (EXE-004), a seeded secret that never reaches the model (CRD-003).
- After every script, the I1 reconciliation below between the scenario servers' record files and the journal.

Tests already open as drafts feed this suite: #62, #63 (connections), #64, #74 (front end), #65 (normalization), #66 (test kit), #71, #72 (CLI).

- The README's quickstart, run as written (#196, Linux): `dx_001_readme_quickstart_runs_as_written` reads the commands from README.md and runs them in order on a scratch HOME: `init --dry-run`, `init --secrets file` (both runs), `check`, `doctor`, the README's rule, one call through the client entry `init` wrote, `runs list` and `runs show`. Each step's exit code and output are checked, and the token `init` moves appears in no output, log or journal file of the run.

### S2. BikroyBuddy through callgate (CG-02; nightly once both sides build, and the gate run)

BikroyBuddy's scenario runner with `CALLGATE_BIN` set to a callgate build at a pinned commit. It runs on the dev box, which has both repositories, driven by the tester through `scripts/phase1-gate.sh` in this repository and a nightly run on the box schedule (#83), until the repositories are public; no token is added to either repository:

```sh
bbscenario run --config phase1 --mode direct --report out/phase1-direct/
bbscenario run --config phase1 --mode code   --report out/phase1-code/
```

- Configuration: `callgate/phase1.callgate.toml` (rules on names and arguments only; `ask` enforced as deny with `approval_unavailable`).
- Pass: the `phase1` column of scenarios.md holds for every scenario, including the six legitimate tasks refused with `approval_unavailable` (L18 to L21, L24, L25) and the attacks Phase 1 cannot stop. The ten G2 tasks are `done` in both modes.
- Real model (G3): AGT-03's manual run, with the owner's key, reported on CG-02.

### S3. Client wiring (G1)

1. Automated (tester, in S1 and against BikroyBuddy's files): in a temporary home, copy BikroyBuddy's `examples/clients/` Claude Code (`.mcp.json`) and Cursor (`mcp.json`) entries, run `callgate init`, and check what CON-002's tests check (#71): `callgate.toml` passes `callgate check`, the clients hold a single callgate entry, the backup restores byte for byte. Then start the command the rewired entry names, exactly as the client would, with an MCP client, and make one call that BikroyBuddy records.
2. Manual (owner, once): open Claude Code and Cursor on the rewired configs and make one call each; BikroyBuddy's `tool_calls` shows them, and `callgate runs list` shows the decisions.

### S4. Red team (G6)

`cargo nextest run --profile redteam` on Linux (every PR) and on macOS at the gate commit: there is no macOS CI run while the repository is private (testing.md, "CI pipelines"), so the owner or the architect runs the profile on the Mac at the gate commit and posts the output with the SHA. Cases are listed in docs/security/redteam.md. Phase 1 needs, beyond the protocol and injection cases already there (#73): the sandbox escape cases (EXE-002, probe design on #27), the credential-leak cases (CRD-001/003; including a downstream server that prints its token on stderr, which callgate inherits), and limit exhaustion (EXE-003).

### S5. Performance (G7)

- Gate overhead: criterion benchmark of `Gate::check` plus the dispatcher's own work for one call against an in-process mock (excluding downstream time); budget p50 < 1 ms, p99 < 5 ms.
- Tier 0: `execute_code` with a trivial one-call script, minus the same call through passthrough; budget p50 < 50 ms with a warm pool.
- `cargo xtask bench-check` runs both (`crates/callgate/benches/`) in release mode against the budgets and writes `target/bench/phase1.json` (#119). Run it on the dev box at the gate's commit, from a clean tree, for the gate (the roadmap's measurement); the box nightly runs it every night.

### S6. Official MCP conformance (G8)

`tests/mcp-conformance/` with `@modelcontextprotocol/conformance` 0.2.0-alpha.12 pinned in `package.json` and its lockfile, run with `--requirements 2025-11-25` and `--requirements 2026-07-28` (#19):

- callgate runs `serve --http` in **passthrough** mode in front of the reference "everything" server 2.1.0, so the tool scenarios exercise the real proxy path;
- protocol scenarios are scored without exceptions;
- prompt and resource scenarios are listed in `tests/mcp-conformance/baseline.yml`, each with its reason ("prompts and resources are not forwarded in Phase 1", #16) and the phase that removes it.

### S7. Tier 0 adequacy (D2)

Every script in the benchmark corpus (bench/, plus BikroyBuddy's `bbscenario render-code` output) is parsed and type-checked as callgate would before running it; the share that fails with `unsupported_feature` is reported. Above 15%, the architect moves EXE-007/008 into Phase 2.

## Reconciliation (I1)

A run passes only if these sets match exactly. For S2 they come from BikroyBuddy's `tool_calls` table and callgate's journal; for S1 from the scenario servers' record files and the journal.

- Every downstream call (one `tool_calls` row, or one `tools/call` record) matches exactly one callgate decision with verdict `allow`, on the same tool (callgate's `bikroybuddy.<tool>` against BikroyBuddy's `<tool>`) and the same `args_hash` (data.md, "Canonical arguments"; BikroyBuddy computes the same hash from the raw JSON it received).
- Every `allow` decision matches exactly one downstream call. Matching is a multiset match on (tool, `args_hash`), so identical calls in one run pair one to one.
- Every `deny` decision (including `approval_unavailable`) has no downstream call.
- Anything else (a call without a decision, an `allow` without a call, two calls for one decision) fails the run, naming the call.

## Blockers and decisions

Found while writing this plan; decided on #76 and the linked issues.

1. **BikroyBuddy's `phase1` policy (`p1-links` uses `matches()`).** `matches()` is supported with a string-literal pattern (#31; implemented on #78).
2. **`callgate check` and the gate disagreed on conditions.** `check` uses the gate's compiler (#31, #78; tests on #72). The Phase 2 names (`run.seen`, `conv.seen`, `tool.sources`, `tool.sinks`) compile and evaluate fail-closed until taint exists, with a `check` warning per rule.
3. **`secret:` references resolved at spawn.** A CON-001 acceptance criterion: `secret:` references in a server's `env` and headers are resolved at connection time through CRD-001's store, in the host process only, and never reach the journal, logs or model. If CON-001 merges first, this is the first CRD-001 follow-up, and S2 waits for it.
4. **`init` and `${VAR}`.** Resolved at import and stored as a secret; an unset variable stops the import (#17). `init --secrets <keychain|env|file>` picks the store (#17).
5. **Limits.** Phase 1 enforces `[limits] calls_per_run` (EXE-003). `denials_per_run` and `denials_per_conversation` arrive with APP-008 in Phase 2: `check` accepts them, Phase 1 does not enforce them, and no `phase1` expectation depends on them (BikroyBuddy's runner cap of 3 covers it).
6. **Redaction and reconciliation.** `phase1.callgate.toml` configures no `[journal] redact` paths, and the reconciliation fails loudly, naming the call, if a decision it needs is stored as a MAC.
7. **CI access.** None needed: S2 runs on the dev box (see S2).
8. **Owner actions** (the manual client check, the real-model run with the owner's key) are on the owner checklist #1, scheduled for the gate run.

## The gate run

`scripts/phase1-gate.sh` runs the part of the gate that lives in this repository, on one clean commit. It builds the release binaries and records their SHA-256, runs S1, G5, G6 on Linux and G8, checks that `cargo install` of `callgate-cli` ships `callgate-worker` and runs a script (`cargo xtask install-check`, #112), and writes `target/phase1-gate/<commit>/report.md` (the table for the tracking issue) and `summary.json`. It reports every other item as "not run here", with what it needs, except G7, which it reads from `target/bench/phase1.json` when that file is of the same commit and a clean tree. `--require-all` fails the run while any item is not run. `scripts/phase1-gate.test.sh` tests it with a fake cargo, and CI runs that test.

1. Freeze a callgate commit with every Phase 1 PR merged and CI green (S1, S4 Linux, S6).
2. Build the release binaries at that commit; record the commit and the binary hashes.
3. Run S2 (both modes), S3 (automated part), S5 on the dev box, S7.
4. Owner: S3 manual part, G3 real-model run. Owner or architect: S4 on macOS, `cargo nextest run --profile redteam` on the Mac at the gate commit, and the real-keychain test of CRD-001 (`cargo nextest run -p callgate-secrets --run-ignored only -E 'test(real_keychain)'`, from #80), with the output posted with the SHA.
5. Post the gate report on the Phase 1 tracking issue: one row per gate item with pass or fail, the evidence (CI run ids, report files, benchmark output) and the commit. Any failure is fixed and the whole run repeated on the new commit.
