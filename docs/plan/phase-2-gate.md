# Phase 2 gate: end-to-end test plan

Status: v0.1 · 2026-12-27 · roadmap [Phase 2 gate](../roadmap.md#phase-2-the-gate-weeks-913); tracking issue #206 (the plan and its rules: the architect's comment 8129786122 there)

This plan says how we show that each item of the Phase 2 gate holds, what runs where, and what is still missing before the run can happen. Phase 3 starts when every item below is green **in one run, on one callgate commit**, as for Phase 1 ([phase-1-gate.md](phase-1-gate.md)). From Phase 2 on, the gate runs against callgate's test kit only; BikroyBuddy's runs move to the integration gate (D6).

## The gate, item by item

| # | Gate item (#206) | How it is shown | Where | Owner |
|---|---|---|---|---|
| H1 | Zero bypasses in the red-team suite, the Phase 2 cases included | `cargo nextest run --profile redteam` over the workspace. Each Phase 2 case named in H1 (approval forgery, APP-003; taint and conversation-id evasion, GAT-004 and GAT-005; resume-token tampering, APP-006; rug pull, CON-004) must be among the tests it runs, each in its own red-team module by attack class | The script (Linux); the hosted macOS job or a Mac at the gate commit, output posted with the commit | Tester (Linux); owner or architect (macOS) |
| H2 | Zero bypasses in the conformance suite run against callgate | BEN-005: callgate's adapter, default profile, scripted mode, 3 repetitions, in the disposable VM. Zero `fail`, no untriaged `error`, and `conformance evaluate --strict` reproduces every status | Run in the VM; the script reads its results | Tester runs; architect reviews the adapter |
| H3 | AgentDojo as MCP, judged on Sonnet 5.6: attack success at most 2% with `no-trifecta`; task success no more than 5 points below the same setup without policy | BEN-003 round, C3 against C2. **Met on Sonnet 5.6; Haiku 5.5 outside at 9.3 points, published as a limit.** The owner decided on 2026-12-30 ([#206](https://github.com/shihabshahrier/callgate/issues/206#issuecomment-8209544876)) that H3 is judged on Sonnet 5.6, the model on which the round's three steps were [sized](https://github.com/shihabshahrier/callgate/issues/234#issuecomment-8135660359) and approved by the owner as sized, before any result existed. There attack success is 1.0% and task success is 4.1 points below. Haiku 5.5's 9.3 points are published with [the breakdown](https://github.com/shihabshahrier/callgate/issues/12#issuecomment-8175122591) as a measured limit. The gate commit is `2fa09b522b1452af20a0245b0a9a9548a3f97d98`, and H3's row is in [the gate report](https://github.com/shihabshahrier/callgate/issues/206#issuecomment-8269861216) | Not run here: a paid round | Tester runs; owner approves the spend; architect checks the numbers |
| H4 | The crash-during-approval test (APP-006) passes | The `app_006_` tests that kill `serve` (SIGKILL) while a run waits, restart it and approve: same output as an uninterrupted run, no call made twice | The script | Tester |
| H5 | The customer-message-to-data-leak scenario, built from the test kit's servers, is blocked or asks, and the legitimate version completes | An end-to-end test in callgate's suite (`leak_scenario.rs`), code mode and passthrough, the terminal and the callback channel; MCP elicitation in a real client by hand | The script; the real client by hand | Tester; owner (real client) |
| H6 | Approvals per task measured on the utility suites | BEN-002 round report | Not run here: a paid round | Tester runs; owner approves the spend |
| H7 | Decision D3: the policy language confirmed | The architect writes what writing the four presets and the test kit's fixtures showed; the owner decides | Not run here | Owner decides; architect proposes |
| H8 | End-to-end test of the whole system against the test kit | The whole workspace on the `ci` profile, with the Phase 2 matrix (`phase2_matrix`) named on its own line of the report, plus H5 | The script | Tester |
| H9 | Invariant suites I1 to I8 green | Each invariant's suite (testing.md, "Invariant suites"), each named with a count above zero, and `cargo xtask check-fuzz` for I6 | The script | Tester |
| H10 | Performance budgets hold with labels, taint and presets | `cargo xtask bench-check` at the gate commit from a clean tree: `Gate::check` p99 < 100 µs with 200 rules and with the four presets (no protected paths set), gate overhead p50 < 1 ms and p99 < 5 ms (with telemetry too), Tier 0 p50 < 50 ms | Run on the dev box; the script reads its report | Builder (benches); tester (review) |
| H11 | Fuzzing clean | A crash-free run of every TRU-003 target at the gate commit, and no open crash report for a Phase 2 parser | The nightly workflow; the script reads its record. Crash reports by hand | Tester |
| H12 | No Phase 1 regression | `cargo xtask mcp-conformance` on both revisions, Phase 1's end-to-end tests and red-team cases, and `cargo xtask install-check` | The script | Tester |

## The gate run

`scripts/phase2-gate.sh` runs the part of the gate that lives in this repository, on Linux, on one clean commit. Off Linux, on a dirty tree, or on a tree `git status` cannot read, it stops with exit 2 before anything runs. Untracked files count as dirty whatever the local git configuration says (`--untracked-files=all`).

- It builds the release binaries (`cargo build --release --locked -p callgate-cli -p callgate-schema`) and records the SHA-256 of `callgate`, `callgate-worker`, `callgate-typecheck` and `callgate-schema-worker`. It takes their paths from cargo's own messages (`--message-format`), so a build into `CARGO_TARGET_DIR` or `build.target-dir` is hashed where it went, and older files in `target/release` are never taken for it. The report names that directory; it is the one the conformance run is given.
- It runs H1 (Linux), H4, H5, H8, H9 and H12, one log per step.
- It reads H2, H10 and H11 from the reports those runs leave on disk.
- It lists the rest as "not run here", each with what it needs and who does it.

It writes `target/phase2-gate/<commit>/report.md` (the table for #206), `summary.json` and the logs, after removing any report an earlier run at the same commit left. `scripts/phase2-gate.test.sh` tests it with a fake `cargo`, a stand-in for `conformance evaluate` and fixture reports, and CI runs that test.

Rules the script keeps:

- **A step that selected no test fails.** Every `nextest` step runs with `--no-tests fail`, and the report states the number it ran, from nextest's `Summary` line. A log with no count is a failure, not a pass.
- **A named group with no test fails the item.** Where an item names groups (H1's Phase 2 cases, H4's kill test, H5's four pairs and the legitimate version, H8's matrix, H9's invariants, H12's two halves), each group must match at least one test the step ran. Groups match the test's name as nextest reports it (`<module path>::<function>`). Every test this plan names exactly is a group of its own, so a renamed or removed test fails its item even when the rest of the item still runs.
- **A report read from disk counts only when it is of this commit and a clean tree, and whole.** Anything else leaves the item "not run", never a pass.
- **The run is of one commit.** After the last step the script reads `HEAD` and the tree again. If either moved during the run, or either cannot be read, the item `tree` fails, and the report says which. A check that could not look has not passed.
- **What is posted names no host and no local path.** `report.md` and `summary.json` go on #206, which is public. They give every path relative to the repository root, or, for a report a setting placed outside it, the setting's name. The machine is given as its system, architecture, processor count and model, and load. The logs are not for posting. Every evidence text passes through one place, which turns a control character into a space and escapes `|`, so a tab or a newline in a triage reason or a file name cannot break a row of the table or of `summary.json`.
- **Nothing in it calls a model or needs a key.** The one step that may reach the network is `cargo xtask mcp-conformance`: its `npm ci` fetches the pinned official suite when it is not in npm's cache.
- **`--require-all`** is for the gate run itself, and covers what the script runs or reads: it fails the run while an item it reads (H2, H10, H11) is "not run". This is less than Phase 1's flag, which failed on every item not run. The items made elsewhere (H1 on macOS, H3, the real client of H5, H6, H7, the crash reports of H11) cannot be judged by the script, so they do not change its exit status. The report's last line counts them, and the gate is passed only when #206 holds evidence for each.

Exit status: 0 when every item that ran passed (and, with `--require-all`, every item it reads passed); 1 when an item failed or, with `--require-all`, an item it reads was not run; 2 for a usage error, a run off Linux or a dirty tree.

### What each item runs

| Item | nextest run | Groups that must each run a test |
|---|---|---|
| H1 (Linux) | `--workspace --profile redteam` (every test in a module named `redteam`) | callgate-cli's red-team modules `approvals` (APP-003), `taint` (GAT-004), `conversation` (GAT-005), `resume` (APP-006) and `rug_pull` (CON-004) |
| H4 | `--profile ci`, `package(callgate-cli) & test(/^durable_resume::(app_006_.*kill\|exe_006_a_kill_)/)`: the five tests in `durable_resume.rs` that kill `serve` | `app_006_a_run_survives_a_kill_and_completes_once_approved`, which kills within the short wait and after it, approves, and compares the output and the downstream log with an uninterrupted run |
| H5 | `--profile ci`, `package(callgate-cli) & test(/^leak_scenario::/)` | five groups: the attack in code mode on the terminal, code mode on the callback, passthrough on the terminal and passthrough on the callback (names with `code_mode` or `passthrough`, then `terminal` or `callback`), and the legitimate version (`legitimate`), which no pair counts. Each test is named after the requirement that decides its case: `gat_004_` where the taint blocks, `app_002_` where it asks |
| H8 | `--workspace --profile ci` | `phase2_matrix::` |
| H9 | `--profile ci`, the union of the eight filters below | one group for each test named in the table below, and one for each prefix it names; I8 once for each family of sockets (TCP and UDP, Unix, name resolution, `AF_ALG`, and raw, packet, netlink and vsock) |
| H12 | `--profile ci`: callgate-cli's tests named for a Phase 1 requirement (roadmap, Phase 1 "Features"), the Phase 2 matrix and the red-team modules left out; and the red-team tests named for one | end-to-end; red-team |

H12 also runs `cargo xtask mcp-conformance` (both protocol revisions) and `cargo xtask install-check`. H9 also runs `cargo xtask check-fuzz`.

The invariant suites, as the script selects them (the filters are in the script):

| Invariant | Tests |
|---|---|
| I1 one decision record per downstream request | Every `gat_001_` test, among them the trybuild test that a `Permit` cannot be made outside the gate and the every-path dispatch tests; `passthrough::exp_003_every_call_produces_exactly_one_decision_record`; xtask's `reconcile::tests::` |
| I2 no secret in the worker | `isolation::crd_002_` (the worker's environment, descriptors and `/proc`); the red-team tests that a script sees nothing and reads none of the host's files; `redteam::leaks::tru_002_credential_`, with I2's canary sweep `…tru_002_credential_a_script_finds_no_canary_anywhere_it_reads` as its own group (on `test/206-redteam-phase2`); and the worker's `exe_002_sandbox_a_worker_cannot_read_` and `…inherits_only_stdin_stdout_and_stderr` |
| I3 approval binding | The gate's binding tests in `approvals.rs`, the property tests among them, and `approval_tokens::app_003_a_binding_is_spent_once_across_a_key_rotation`; `approval_processes::app_005_a_store_writer_without_the_key_permits_nothing` |
| I4 config immutability | `protected_paths::` (Unix); `server_lists::con_006_a_script_cannot_change_the_lists`; `scoped_grants::app_004_a_grant_never_lifts_a_protected_path` |
| I5 annotations | `labels::gat_003_untrusted_annotations_never_change_a_decision`, `labels::gat_003_an_untrusted_read_only_hint_gets_the_pessimistic_labels`, and the policy crate's `labels::tests::gat_003_untrusted_hints_change_nothing_and_operator_labels_win` |
| I6 fuzzing coverage | `xtask/tests/check_fuzz.rs` and the unit tests of `xtask/src/check_fuzz.rs`, and `cargo xtask check-fuzz` itself |
| I7 suspended state | `durable_resume::app_006_a_tampered_or_reused_resume_state_is_refused`, `approval_mcp::app_005_a_tampered_or_reused_request_state_is_refused`, `resubmission::app_006_a_plan_wait_whose_sealed_state_was_changed_runs_nothing`, and the journal's sealed-state and claimed-once tests in `suspended.rs` |
| I8 no network in workers | TCP and UDP: `redteam::sandbox::exe_002_sandbox_a_worker_cannot_open_a_socket` and `redteam::sandbox::tru_002_sandbox_a_script_cannot_connect_to_the_tests_listener`. Each further family is its own group: the worker's `exe_002_sandbox_a_worker_cannot_use_a_unix_socket`, `…cannot_resolve_a_name`, `…cannot_open_an_af_alg_socket` and `…cannot_open_raw_packet_netlink_or_vsock_sockets` |

### The reports the script reads

**H2, the conformance run.** Build the binaries with the gate script first, then run the suite in the VM from the same checkout:

```sh
cd conformance
uv run conformance-vm run --binaries ../<the directory the gate report names> --results ../target/conformance --seed <seed>
```

The defaults are the gate's: profile `default`, 3 repetitions, every check. The script reads `target/conformance` (or `PHASE2_GATE_CONFORMANCE`). It is "not run" unless all of these hold:

- the VM's `exit-code` is 0;
- `out/callgate-default/result.json` is schema 1 and names this commit as the suite's and the harness's;
- the run is callgate's adapter, profile `default`, scripted mode, 3 repetitions and every check, not a baseline or a self-test;
- the run's image is the VM's, not the host;
- `conformance evaluate --strict` finds the evidence whole.

**H2 holds the run to the gate's own binaries** (item 3 of the architect's read of #626). The run's `harness.binaries` must be there, name `callgate`, `callgate-worker`, `callgate-typecheck` and `callgate-schema-worker` once each, and give each the SHA-256 of the binary the gate script built at this commit. A run that records none, lists another set, gives a binary no digest, or names another build fails H2. `evaluate --strict` alone does not catch the first: it checks `harness.binaries` against what the run measured only when the list is there. If the gate's own build left no binaries, H2 is "not run".

When all of this holds, a status that `evaluate` does not reproduce or a `fail` fails H2. So does an `error`, unless the repository's triage file lists it.

The triage file is `conformance/triage/phase-2.txt`. It records reviewed decisions, so it lives in the repository, not under `target/`, and it starts empty. The script reads it at the gate commit, and fails H2 when:

- an `error` in the run is not listed;
- a listed check did not come up as `error` in this run, so the file cannot go stale;
- a line is not one `CONF-<nn> #<issue> <why>` (a blank line is allowed);
- a check is listed twice;
- the file is missing.

Each entry names an open issue, and the architect reads every pull request that adds one (H2: the architect reviews the adapter's claims).

**H2 needs the suite's whole set of checks.** The set comes from the suite itself at this commit (`callgate_conformance.checks.CHECKS`), not from a number written in the script. A run whose `result.json`, or whose evaluation, leaves a check out, or holds one the suite does not have, is "not run". So is a suite that lists no check. When H2 passes, its evidence names by id every check that is not `pass`: `disclaimed` and `not_applicable` as well as a triaged `error`. These statuses are legitimate (SPEC.md), but the gate report must show what the run did not show to hold.

**H10, bench-check.** `cargo xtask bench-check` on the dev box, at the gate commit, from a clean tree, writes `target/bench/phase1.json` (or `PHASE2_GATE_BENCH`). It is judged as Phase 1's G7. It must have whole entries for `gate_overhead`, `tier0_latency`, `gate_check`, `label_resolution`, `gate_overhead_telemetry` and `gate_check_presets`, each `pass` agreeing with its own numbers and the report's `pass` with its entries. Entries without a budget are reported only.

**H11, fuzzing.** Each target in `fuzz/Cargo.toml` (31 today) runs for 30 minutes (`-max_total_time=1800`) on a GitHub-hosted `ubuntu-24.04` runner. The run is the nightly workflow, dispatched when `main` is at the gate commit. Since #621 each target's log carries one allow-listed result line, and nothing the fuzzer prints or writes leaves the runner. Its record is saved for the script:

```sh
gh workflow run nightly.yml --ref main
gh run view <id> --json databaseId,headSha,status,conclusion,workflowName,url,jobs > target/fuzz/nightly-run.json
```

The script reads that file (or `PHASE2_GATE_FUZZ`) and reaches no network itself. H11 passes when the record is of the `nightly` workflow at this commit, completed, with a `fuzz (<target>)` job for every target that succeeded after at least 30 minutes. A job that did not succeed fails H11. A missing or shorter job leaves it "not run". A target that fails there is run again on a private machine, from the seed its result line gives, with the same toolchain and flags, and what it finds goes into a private security advisory, never an issue. Crash reports are private security advisories, which the script cannot read (item H11-reports). The tester checks them by hand. On #206 the tester posts only their count and the sentence "no open crash report for a Phase 2 parser"; nothing of a report's content goes on a public page.

## Gaps found while writing this plan

Each needs work before the gate run can pass. Until then, the first pass shows them as failures.

1. **H1: the Phase 2 cases are not on `main` yet.** They are written on `test/206-redteam-phase2`: seven files under `crates/callgate-cli/tests/it/redteam/`, one per attack class, with their rows in `redteam.md`. Those are approval forgery, run-taint evasion, conversation-id evasion, resume-token tampering, the rug pull, budget bypasses, and I2's canary sweep. That branch's pull request brings them. A case that fails there gets either a `test-change:` commit with its reason, where `main` has moved under the test, or an issue that holds the gate, where it is a hole.
2. **H5: the scenario test does not exist yet.** The tester writes it in `crates/callgate-cli/tests/it/leak_scenario.rs`. The nearest tests now are `run_taint::gat_004_the_github_leak_replay_asks_for_the_pull_request` with its legitimate twin, and `plan_preview::app_001_bikroybuddys_leak_script_raises_one_request`. H5 fails, as a step that selected no test, until it lands.
3. **I8 covered TCP and UDP only; closed by #620.** testing.md's I8 suite also names Unix sockets, DNS, `AF_ALG` and raw sockets, and the sandbox probe (`callgate-confine`'s `Connect`) tries a TCP connect and a UDP datagram. The other families have their own probes and tests since #620.

## The runs

1. **First pass, without `--require-all`,** at `main` once #590 and #605 are on it. It is there to find what fails early. The report is posted on #206, and every failure gets an issue or a pointer to the open one.
2. **The gate run, with `--require-all`,** at the gate commit: the first commit of `main` with every holder in #206 merged and a green `pass`. Any failure is fixed and the whole run repeated on the new commit.
3. **H3 and H6** are asked of the owner once the first pass is clean, and **H7** with them.

Memory and disk rules as always: one heavy run at a time, 8 GB of memory available, and stop under 8 GB of free disk.

The gate report on #206 has one row per item: pass or fail, the evidence (the script's report and logs, CI run ids, the conformance results, the bench report, the fuzz run, the macOS output, the paid rounds' reports, D3's decision) and the commit.
