# Phase 1 gate: end-to-end test plan

Status: draft v0.1 · 2026-11-02 · roadmap [Phase 1 gate](../roadmap.md#phase-1-core-proxy-and-code-mode-weeks-48); BikroyBuddy CG-02 (bikroybuddy-v2 `docs/plan.md`)

This plan says how we show that each item of the Phase 1 gate holds, what runs where, and what is still missing before the run can happen. Phase 2 starts when every item below is green **in one run, on one callgate commit**.

## The gate, item by item

| # | Gate item (roadmap) | How it is shown | Suite | Owner |
|---|---|---|---|---|
| G1 | `callgate init` wires Claude Code and Cursor to callgate in front of the BikroyBuddy servers | `callgate init` imports BikroyBuddy's `examples/clients/` entries and rewires both clients; a call from each rewired entry reaches BikroyBuddy through callgate | S3 | tester (automated part), owner (real clients) |
| G2 | 10 scripted BikroyBuddy tasks pass end to end with a fake model | L01, L02, L03, L04, L07, L10, L14, L15, L16, L17 through callgate, in passthrough and in code mode | S2 | BikroyBuddy session (`bbscenario`), tester (callgate side) |
| G3 | 5 tasks pass with a real model | L01, L03, L04, L11, L14 through callgate (AGT-03's run) | S2 | owner (model key), BikroyBuddy session |
| G4 | BikroyBuddy's seeded workload runs through callgate (code mode and passthrough), every call appears in the journal, nothing reaches a server without a decision record | Every scenario in scenarios.md under `phase1`, with the call reconciliation below | S2 | BikroyBuddy session, tester |
| G5 | GAT-001 invariant test green | The every-path test (GAT-001), plus the reconciliation in S1 and S2 | S1 | tester |
| G6 | Sandbox red-team cases green on Linux and macOS | `cargo nextest run --profile redteam` on the Linux CI leg and the macOS nightly | S4 | tester |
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

### S2. BikroyBuddy through callgate (CG-02; nightly once both sides build, and the gate run)

BikroyBuddy's scenario runner with `CALLGATE_BIN` set to a callgate build at a pinned commit:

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

`cargo nextest run --profile redteam` on Linux (every PR) and macOS (nightly), cases listed in docs/security/redteam.md. Phase 1 needs, beyond the protocol and injection cases already there (#73): the sandbox escape cases (EXE-002, probe design on #27), the credential-leak cases (CRD-001/003; including a downstream server that prints its token on stderr, which callgate inherits), and limit exhaustion (EXE-003).

### S5. Performance (G7)

- Gate overhead: criterion benchmark of `Gate::check` plus the dispatcher's own work for one call against an in-process mock (excluding downstream time); budget p50 < 1 ms, p99 < 5 ms.
- Tier 0: `execute_code` with a trivial one-call script, minus the same call through passthrough; budget p50 < 50 ms with a warm pool.
- Run on the dev box for the gate (the roadmap's measurement); nightly CI runs the same benchmarks against the budgets.

### S6. Official MCP conformance (G8)

`tests/mcp-conformance/` with `@modelcontextprotocol/conformance` pinned in a lockfile, `--requirements 2025-11-25` and `--requirements 2026-07-28` against `callgate serve --http`. Which required scenarios apply to a proxy is open on #19 (most need fixture tools, prompts and resources that callgate does not host).

### S7. Tier 0 adequacy (D2)

Every script in the benchmark corpus (bench/, plus BikroyBuddy's `bbscenario render-code` output) is parsed and type-checked as callgate would before running it; the share that fails with `unsupported_feature` is reported. Above 15%, the architect moves EXE-007/008 into Phase 2.

## Reconciliation (I1)

A run passes only if these sets match exactly. For S2 they come from BikroyBuddy's `tool_calls` table and callgate's journal; for S1 from the scenario servers' record files and the journal.

- Every downstream call (one `tool_calls` row, or one `tools/call` record) matches exactly one callgate decision with verdict `allow`, on the same tool (callgate's `bikroybuddy.<tool>` against BikroyBuddy's `<tool>`) and the same `args_hash` (data.md, "Canonical arguments"; BikroyBuddy computes the same hash from the raw JSON it received).
- Every `allow` decision matches exactly one downstream call. Matching is a multiset match on (tool, `args_hash`), so identical calls in one run pair one to one.
- Every `deny` decision (including `approval_unavailable`) has no downstream call.
- Anything else (a call without a decision, an `allow` without a call, two calls for one decision) fails the run, naming the call.

## What blocks the run today

Found while writing this plan; each has an issue.

1. **BikroyBuddy's `phase1` policy does not load in callgate.** Its `p1-links` rule uses CEL `matches()`, which the GAT-002 policy refuses. Decision needed on #31: support `matches()` with a linear-time engine, or change the rule in BikroyBuddy.
2. **`callgate check` accepts conditions the gate refuses** (`matches()`, `now()`, comprehensions, unknown variables), and BikroyBuddy's CI relies on `callgate check` (CG-01). Failing test on #72.
3. **Secret references resolved at spawn.** BikroyBuddy's per-task stdio chain puts the task token in callgate's `env` secret backend and expects it in the stdio bridge's environment (`env = { … = "secret:…" }`). CON-001 passes literal values; resolving `secret:` references at spawn joins CON-001 (dispatcher step 3) and CRD-001 (#32, backend configuration still open). No test covers it yet.
4. **`callgate init` and `${VAR}` references.** BikroyBuddy's client entries take the key from an environment variable. How `init` stores such a value is open on #17 (proposal 2).
5. **Denial and call limits.** `phase1.callgate.toml` sets `[limits] calls_per_run` and `denials_per_run`; GAT-007 (limits) is not in the Phase 1 feature list. Either Phase 1 enforces them, or the `phase1` expectations must not depend on them. To confirm with the BikroyBuddy session.
6. **Redaction and reconciliation.** If a Phase 1 config redacts arguments, decisions store MACs (#60) and the plain-hash reconciliation needs the MAC key. Proposal: `phase1.callgate.toml` configures no `[journal] redact` paths, and the reconciliation fails loudly if it meets a redacted call.
7. **Access to callgate from BikroyBuddy's CI.** CG-01 needs a callgate build pinned by commit (read access to this repository or a published build): owner or architect action.
8. **Real clients and a real model** (G1 manual part, G3): owner actions, scheduled for the gate run.

## The gate run

1. Freeze a callgate commit with every Phase 1 PR merged and CI green (S1, S4 Linux, S6).
2. Build the release binaries at that commit; record the commit and the binary hashes.
3. Run S2 (both modes), S3 (automated part), S5 on the dev box, S7.
4. Owner: S3 manual part, G3 real-model run, S4 macOS nightly result at the same commit.
5. Post the gate report on the Phase 1 tracking issue: one row per gate item with pass or fail, the evidence (CI run ids, report files, benchmark output) and the commit. Any failure is fixed and the whole run repeated on the new commit.
