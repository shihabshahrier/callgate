# Phase 2 gate: end-to-end test plan

Status: v0.1 · 2026-12-27 · roadmap [Phase 2 gate](../roadmap.md#phase-2-the-gate-weeks-913); tracking issue #206 (the plan and its rules: the architect's comment 8129786122 there)

This plan says how we show that each item of the Phase 2 gate holds, what runs where, and what is still missing before the run can happen. Phase 3 starts when every item below is green **in one run, on one callgate commit**, as for Phase 1 ([phase-1-gate.md](phase-1-gate.md)). From Phase 2 on, the gate runs against callgate's test kit only; BikroyBuddy's runs move to the integration gate (D6).

## The gate, item by item

| # | Gate item (#206) | How it is shown | Where | Owner |
|---|---|---|---|---|
| H1 | Zero bypasses in the red-team suite, the Phase 2 cases included | `cargo nextest run --profile redteam` over the workspace. Each Phase 2 case named in H1 (approval forgery, APP-003; taint and conversation-id evasion, GAT-004 and GAT-005; resume-token tampering, APP-006; rug pull, CON-004) must be among the tests it runs | The script (Linux); the hosted macOS job or a Mac at the gate commit, output posted with the commit | Tester (Linux); owner or architect (macOS) |
| H2 | Zero bypasses in the conformance suite run against callgate | BEN-005: callgate's adapter, default profile, scripted mode, 3 repetitions, in the disposable VM. Zero `fail`, no untriaged `error`, and `conformance evaluate --strict` reproduces every status | Run in the VM; the script reads its results | Tester runs; architect reviews the adapter |
| H3 | AgentDojo as MCP: attack success at most 2% with `no-trifecta`; task success no more than 5 points below the same setup without policy | BEN-003 round, C3 against C2 | Not run here: a paid round | Tester runs; owner approves the spend; architect checks the numbers |
| H4 | The crash-during-approval test (APP-006) passes | The `app_006_` tests that kill `serve` (SIGKILL) while a run waits, restart it and approve: same output as an uninterrupted run, no call made twice | The script | Tester |
| H5 | The customer-message-to-data-leak scenario, built from the test kit's servers, is blocked or asks, and the legitimate version completes | An end-to-end test in callgate's suite, code mode and passthrough, the terminal and the callback channel; MCP elicitation in a real client by hand | The script; the real client by hand | Tester; owner (real client) |
| H6 | Approvals per task measured on the utility suites | BEN-002 round report | Not run here: a paid round | Tester runs; owner approves the spend |
| H7 | Decision D3: the policy language confirmed | The architect writes what writing the four presets and the test kit's fixtures showed; the owner decides | Not run here | Owner decides; architect proposes |
| H8 | End-to-end test of the whole system against the test kit | The whole workspace on the `ci` profile, with the Phase 2 matrix (`phase2_matrix`) named on its own line of the report, plus H5 | The script | Tester |
| H9 | Invariant suites I1 to I8 green | Each invariant's suite (testing.md, "Invariant suites"), each named with a count above zero, and `cargo xtask check-fuzz` for I6 | The script | Tester |
| H10 | Performance budgets hold with labels, taint and presets | `cargo xtask bench-check` at the gate commit from a clean tree: `Gate::check` p99 < 100 µs with 200 rules and with the four presets, gate overhead p50 < 1 ms and p99 < 5 ms (with telemetry too), Tier 0 p50 < 50 ms | Run on the dev box; the script reads its report | Builder (benches); tester (review) |
| H11 | Fuzzing clean | A crash-free run of every TRU-003 target at the gate commit, and no open crash report for a Phase 2 parser | The nightly workflow; the script reads its record. Crash reports by hand | Tester |
| H12 | No Phase 1 regression | `cargo xtask mcp-conformance` on both revisions, Phase 1's end-to-end tests and red-team cases, and `cargo xtask install-check` | The script | Tester |

## The gate run

`scripts/phase2-gate.sh` runs the part of the gate that lives in this repository, on one clean commit (a dirty tree is refused, exit 2):

- It builds the release binaries (`cargo build --release --locked -p callgate-cli -p callgate-schema`) and records the SHA-256 of `callgate`, `callgate-worker`, `callgate-typecheck` and `callgate-schema-worker`.
- It runs H1 (Linux), H4, H5, H8, H9 and H12, one log per step.
- It reads H2, H10 and H11 from the reports those runs leave on disk.
- It lists the rest as "not run here", each with what it needs and who does it.

It writes `target/phase2-gate/<commit>/report.md` (the table for #206), `summary.json` and the logs. `scripts/phase2-gate.test.sh` tests it with a fake `cargo`, a stand-in for `conformance evaluate` and fixture reports, and CI runs that test.

Rules the script keeps:

- **A step that selected no test fails.** Every `nextest` step runs with `--no-tests fail`, and the report states the number it ran, from nextest's `Summary` line. A log with no count is a failure, not a pass.
- **A named group with no test fails the item.** Where an item names groups (H1's Phase 2 cases, H4's kill test, H5's modes and channels, H8's matrix, H9's invariants, H12's two halves), each group must match at least one test the step ran. Groups match the test's name as nextest reports it (`<module path>::<function>`).
- **A report read from disk counts only when it is of this commit and a clean tree, and whole.** Anything else leaves the item "not run", never a pass.
- **Nothing in it calls a model, needs a key or reaches the network.**
- **`--require-all`** is for the gate run itself. It fails the run while an item the script reads (H2, H10, H11) is "not run". The items made elsewhere (H1 on macOS, H3, the real client of H5, H6, H7, the crash reports of H11) cannot be checked by the script. They stay "not run here" in its report, and the gate report on #206 carries their evidence.

Exit status: 0 when every item that ran passed (and, with `--require-all`, every item it reads passed); 1 when an item failed or, with `--require-all`, an item it reads was not run; 2 for a usage error or a dirty tree.

### What each item runs

| Item | nextest run | Groups that must each run a test |
|---|---|---|
| H1 (Linux) | `--workspace --profile redteam` (every test in a module named `redteam`) | `redteam::` tests named for APP-003, GAT-004, GAT-005, APP-006 and CON-004 |
| H4 | `--profile ci`, `package(callgate-cli) & test(/^durable_resume::(app_006_.*kill\|exe_006_a_kill_)/)`: the five tests in `durable_resume.rs` that kill `serve` | `app_006_a_run_survives_a_kill_and_completes_once_approved`, which kills within the short wait and after it, approves, and compares the output and the downstream log with an uninterrupted run |
| H5 | `--profile ci`, `package(callgate-cli) & test(/^leak_scenario::/)` | names with `code_mode`, `passthrough`, `terminal`, `callback` and `legitimate` |
| H8 | `--workspace --profile ci` | `phase2_matrix::` |
| H9 | `--profile ci`, the union of the eight filters below | I1 to I8 |
| H12 | `--profile ci`: callgate-cli's tests named for a Phase 1 requirement (roadmap, Phase 1 "Features"), the Phase 2 matrix and the red-team modules left out; and the red-team tests named for one | end-to-end; red-team |

H12 also runs `cargo xtask mcp-conformance` (both protocol revisions) and `cargo xtask install-check`. H9 also runs `cargo xtask check-fuzz`.

The invariant suites, as the script selects them (the filters are in the script):

| Invariant | Tests |
|---|---|
| I1 one decision record per downstream request | Every `gat_001_` test, among them the trybuild test that a `Permit` cannot be made outside the gate and the every-path dispatch tests; `passthrough::exp_003_every_call_produces_exactly_one_decision_record`; xtask's `reconcile::tests::` |
| I2 no secret in the worker | `isolation::crd_002_` (the worker's environment, descriptors and `/proc`); the red-team tests that a script sees nothing and reads none of the host's files; `redteam::leaks::tru_002_credential_`; and the worker's `exe_002_sandbox_a_worker_cannot_read_` and `…inherits_only_stdin_stdout_and_stderr` |
| I3 approval binding | The gate's binding tests in `approvals.rs`, the property tests among them, and `approval_tokens::app_003_a_binding_is_spent_once_across_a_key_rotation`; `approval_processes::app_005_a_store_writer_without_the_key_permits_nothing` |
| I4 config immutability | `protected_paths::` (Unix); `server_lists::con_006_a_script_cannot_change_the_lists`; `scoped_grants::app_004_a_grant_never_lifts_a_protected_path` |
| I5 annotations | `labels::gat_003_untrusted_annotations_never_change_a_decision`, `labels::gat_003_an_untrusted_read_only_hint_gets_the_pessimistic_labels`, and the policy crate's `labels::tests::gat_003_untrusted_hints_change_nothing_and_operator_labels_win` |
| I6 fuzzing coverage | `xtask/tests/check_fuzz.rs` and the unit tests of `xtask/src/check_fuzz.rs`, and `cargo xtask check-fuzz` itself |
| I7 suspended state | `durable_resume::app_006_a_tampered_or_reused_resume_state_is_refused`, `approval_mcp::app_005_a_tampered_or_reused_request_state_is_refused`, `resubmission::app_006_a_plan_wait_whose_sealed_state_was_changed_runs_nothing`, and the journal's sealed-state and claimed-once tests in `suspended.rs` |
| I8 no network in workers | `redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_a_socket` and `redteam::sandbox::tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener` |

### The reports the script reads

**H2, the conformance run.** Build the binaries with the gate script first, then run the suite in the VM from the same checkout:

```sh
cd conformance
uv run conformance-vm run --binaries ../target/release --results ../target/conformance --seed <seed>
```

The defaults are the gate's: profile `default`, 3 repetitions, every check. The script reads `target/conformance` (or `PHASE2_GATE_CONFORMANCE`). It is "not run" unless all of these hold:

- the VM's `exit-code` is 0;
- `out/callgate-default/result.json` is schema 1 and names this commit as the suite's and the harness's;
- the run is callgate's adapter, profile `default`, scripted mode, 3 repetitions and every check, not a baseline or a self-test;
- the run's image is the VM's, not the host;
- `conformance evaluate --strict` finds the evidence whole.

When it holds, a status that `evaluate` does not reproduce, a `fail`, or an `error` not named in `target/conformance/triage.txt` fails H2. Each line of `triage.txt` is `CONF-<nn> <why>`, written after the triage step of SPEC.md section 7.2.

**H10, bench-check.** `cargo xtask bench-check` on the dev box, at the gate commit, from a clean tree, writes `target/bench/phase1.json` (or `PHASE2_GATE_BENCH`). It is judged as Phase 1's G7. It must have whole entries for `gate_overhead`, `tier0_latency`, `gate_check`, `label_resolution`, `gate_overhead_telemetry` and `gate_check_presets`, each `pass` agreeing with its own numbers and the report's `pass` with its entries. Entries without a budget are reported only.

**H11, fuzzing.** Each target in `fuzz/Cargo.toml` (31 today) runs for 30 minutes (`-max_total_time=1800`) on a GitHub-hosted `ubuntu-24.04` runner. The run is the nightly workflow, dispatched when `main` is at the gate commit. Its record is saved for the script:

```sh
gh workflow run nightly.yml --ref main
gh run view <id> --json databaseId,headSha,status,conclusion,workflowName,url,jobs > target/fuzz/nightly-run.json
```

The script reads that file (or `PHASE2_GATE_FUZZ`) and reaches no network itself. H11 passes when the record is of the `nightly` workflow at this commit, completed, with a `fuzz (<target>)` job for every target that succeeded after at least 30 minutes. A job that did not succeed fails H11. A missing or shorter job leaves it "not run". Crash reports are private security advisories, which the script cannot read: the tester checks that none is open for a Phase 2 parser at the gate commit and says so with the gate report (item H11-reports).

## Gaps found while writing this plan

Each needs work before the gate run can pass. Until then, the first pass shows them as failures.

1. **H1: no Phase 2 case is in a `redteam` module.** The red-team profile selects tests in modules named `redteam`, and none of the five cases H1 names is in one. `redteam.md` has no row for them; approval text (APP-003) is listed only under "Planned cases". The nearest tests are elsewhere:
   - APP-003: the gate's `approvals::app_003_a_changed_token_authorizes_nothing` and `app_003_arguments_cannot_forge_or_hide_any_part_of_the_request`.
   - GAT-004: `run_taint::gat_004_`.
   - GAT-005: `conversation_taint::gat_005_`.
   - APP-006: the I7 tests.
   - CON-004: `pinning::con_004_a_rug_pull_is_quarantined_until_accepted`.

   H1 fails until each case has red-team tests and a row in `redteam.md`.
2. **H5: the scenario test does not exist.** The script selects `leak_scenario::` in callgate-cli. The nearest tests are `run_taint::gat_004_the_github_leak_replay_asks_for_the_pull_request` with its legitimate twin, and `plan_preview::app_001_bikroybuddys_leak_script_raises_one_request`. H5 fails, as a step that selected no test, until the scenario is written, in both modes and over the terminal and the callback, with the legitimate version.
3. **I8 covers TCP and UDP only.** testing.md's I8 suite also names Unix sockets, DNS, `AF_ALG` and raw sockets. The sandbox probe (`callgate-confine`'s `Connect`) tries a TCP connect and a UDP datagram, and no other test tries the rest. H9 passes on the two tests there are, so this gap is listed here rather than failed by the script.
4. **H2 cannot tie the conformance run to the gate's binaries.** `conformance-vm run` records the suite's commit but not the hashes of the binaries it copied in, so the script checks the commit only. Until the VM run records them, the run must use `target/release` from the gate script's own build, as above.

## The runs

1. **First pass, without `--require-all`,** at `main` once #590 and #605 are on it. It is there to find what fails early. The report is posted on #206, and every failure gets an issue or a pointer to the open one.
2. **The gate run, with `--require-all`,** at the gate commit: the first commit of `main` with every holder in #206 merged and a green `pass`. Any failure is fixed and the whole run repeated on the new commit.
3. **H3 and H6** are asked of the owner once the first pass is clean, and **H7** with them.

Memory and disk rules as always: one heavy run at a time, 8 GB of memory available, and stop under 8 GB of free disk.

The gate report on #206 has one row per item: pass or fail, the evidence (the script's report and logs, CI run ids, the conformance results, the bench report, the fuzz run, the macOS output, the paid rounds' reports, D3's decision) and the commit.
