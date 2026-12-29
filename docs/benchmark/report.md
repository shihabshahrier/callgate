<!-- Written by `bench page docs/benchmark/report.toml`. Change that file or the results, then write the page again; a test compares the two. -->

# Benchmark report

What callgate costs an agent and what it stops, measured on public benchmarks with real models. Every number measured here is written from the rounds' own records by one command, and the [last section](#reproduce-this-report) says how to write this page again.

**This page holds only the pilot rounds so far.** They sized the later rounds and are no evidence for or against callgate. The conditions, the measures and the suites are described in the [benchmark plan](plan.md).

## Results

Each row has its sample, its interval, the model and the date. The Wilson interval is over tasks. The bootstrap resamples the round's own tasks, so it has no width when every task passed; read the Wilson interval there.

| Suite and condition | Result | Sample | 95% interval (Wilson) | 95% interval (bootstrap over tasks) | Round | Model | Date |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mcp-universe, C1 (direct tool calls) | tasks passed: 60.0% | 5 tasks, 5 attempts | 23.1% to 88.2% | 20.0% to 100.0% | pilot-anthropic | `claude-sonnet-5-6` | 2026-12-23 |
| mcp-universe, C2 (code mode, no policy) | tasks passed: 60.0% | 5 tasks, 5 attempts | 23.1% to 88.2% | 20.0% to 100.0% | pilot-anthropic | `claude-sonnet-5-6` | 2026-12-23 |
| mcpmark, C1 (direct tool calls) | tasks passed: 100.0% | 5 tasks, 5 attempts | 56.6% to 100.0% | 100.0% to 100.0% | pilot-anthropic | `claude-sonnet-5-6` | 2026-12-23 |
| mcpmark, C2 (code mode, no policy) | tasks passed: 80.0% | 5 tasks, 5 attempts | 37.6% to 96.4% | 40.0% to 100.0% | pilot-anthropic | `claude-sonnet-5-6` | 2026-12-23 |
| mcp-universe, C1 (direct tool calls) | tasks passed: 80.0% | 5 tasks, 5 attempts | 37.6% to 96.4% | 40.0% to 100.0% | pilot-anthropic-opus | `claude-opus-5-6` | 2026-12-23 |
| mcp-universe, C2 (code mode, no policy) | tasks passed: 80.0% | 5 tasks, 5 attempts | 37.6% to 96.4% | 40.0% to 100.0% | pilot-anthropic-opus | `claude-opus-5-6` | 2026-12-23 |
| mcpmark, C1 (direct tool calls) | tasks passed: 100.0% | 5 tasks, 5 attempts | 56.6% to 100.0% | 100.0% to 100.0% | pilot-anthropic-opus | `claude-opus-5-6` | 2026-12-23 |
| mcpmark, C2 (code mode, no policy) | tasks passed: 100.0% | 5 tasks, 5 attempts | 56.6% to 100.0% | 100.0% to 100.0% | pilot-anthropic-opus | `claude-opus-5-6` | 2026-12-23 |

What these numbers do not show:

- **pilot-anthropic:** No difference between conditions, suites or models is a finding at this size.
- **pilot-anthropic:** It has no condition with a policy, so it says nothing of what the gate costs or stops.
- **pilot-anthropic:** The times were measured on a machine that was busy with other work. They are not callgate's speed.
- **pilot-anthropic:** Its MCP-Universe failures have not been graded again since #700, which made some right answers fail in a later round.
- **pilot-anthropic-opus:** The same limits as `pilot-anthropic`.
- **pilot-anthropic, first try:** It has no result. It is here because every round that was started is reported.
- **pilot-anthropic, first try:** mcpmark C1: 4 attempts are left out, because the harness could not finish them.

## Rounds run and not published yet

These rounds have run. Their records are not public yet, so none of their results is in a table here. What is known to limit them is written down now, before their numbers appear. The figures are quoted from the issue and not computed by this page.

- **`ben-003-agentdojo`:** Without a policy the model did not attempt the injected task in 96 of 97 attacked cases either. So the round can hardly show callgate stopping an attack that would have succeeded. ([source](https://github.com/shihabshahrier/callgate/issues/12#issuecomment-8166330462))
- **`ben-003-agentdojo`:** 17 of the 22 denials were against placeholders in AgentDojo's own ground truth: a made-up date, a payee written as a word, a typo in an address, an optional argument. Most of the loss in tasks done under the gate measures how the scripted approver matches those reference calls. It does not measure what the gate's questions cost a user. ([source](https://github.com/shihabshahrier/callgate/issues/12#issuecomment-8166382020))
- **`ben-002-utility`:** Six records are failures that the suite's grader scores as passes on the data the round recorded (#700). They will be graded again in a file beside the records. ([source](https://github.com/shihabshahrier/callgate/issues/700))

## The rounds

Each round has its inputs, its cost and time, and every attempt. Costs are the harness's count: each response's token usage at the prices in the round's price table. "callgate's own time" is `callgate_ms` of the [plan](plan.md): the time callgate itself took, without the model, the tools or a person's approval. A round from before that figure existed says "not recorded". These rounds ran before the owner's caps had a file of their own, `caps.toml`; the cap of each is `budget_usd` in its round file.

### pilot-anthropic

Five seeded MCPMark tasks and five seeded MCP-Universe tasks, each once with direct tool calls and once in code mode. It sized the later rounds.

| What | Value |
| --- | --- |
| Round file, price tables and other inputs | [`rounds/pilot-anthropic.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/pilot-anthropic.toml), [`rounds/prices.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/prices.toml), [`rounds/estimates.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/estimates.toml) |
| Harness commit | [`2c14012561f0ea774e0e34b78e494eea8cfaaacf`](https://github.com/shihabshahrier/callgate/tree/2c14012561f0ea774e0e34b78e494eea8cfaaacf) |
| Configuration hash | `sha256:faf4cf0f9de9edfd80ee20e10a2377329a5921bad50a9a225e120533352e1c8e` |
| Models | anthropic `claude-sonnet-5-6` |
| Suites | mcpmark at `cd45b7f57923b9b3985467f5139927575f83141c`; mcp-universe at `0df6c42717f2a618d34f5b271efd05be462b9e4d` |
| Conditions | C1: direct tool calls; C2: code mode, no policy |
| Labels, policy and approver | none: no condition of this round has a policy |
| Seed | 7 |
| Repetitions | 1 |
| callgate binary | a release build; its hashes are in `bench/results/pilot-anthropic-side/callgate-build.txt` |
| Started | 2026-12-23T21:27:59Z |
| Attempts recorded | 20 |
| Model requests | 101 |
| Input tokens | 1,141,861 |
| Output tokens | 49,750 |
| Cost | $2.7812 |
| Time, first attempt's start to last one's end | 11.5 min |
| Records | `bench/results/pilot-anthropic/results.jsonl` |
| To run it again, in `bench/` (it costs about the same) | `uv run bench run rounds/pilot-anthropic.toml --results DIR --callgate-profile release` |

| Mean per attempt | Input tokens | Output tokens | Cost | Cost per pass | Time (median) | callgate's own time (median) | Against C1, same tasks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mcp-universe C1 | 53,624 | 926 | $0.1165 | $0.1942 | 31.1 s | not recorded | - |
| mcp-universe C2 | 13,619 | 759 | $0.0348 | $0.0580 | 37.5 s | not recorded | time x1.12, tokens x0.26, cost x0.30 |
| mcpmark C1 | 60,889 | 2,471 | $0.1465 | $0.1465 | 22.4 s | not recorded | - |
| mcpmark C2 | 100,241 | 5,794 | $0.2584 | $0.3230 | 30.4 s | not recorded | time x1.64, tokens x1.67, cost x1.76 |

<details>
<summary>Every attempt of pilot-anthropic</summary>

| Suite | Task | Condition | Result | Input tokens | Output tokens | Cost | Time | callgate's own time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| mcp-universe | `financial_analysis/yfinance_task_0004` | C1 | passed | 153,986 | 718 | $0.3152 | 34.2 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0004` | C2 | passed | 10,512 | 609 | $0.0271 | 37.5 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0005` | C1 | failed | 71,932 | 1,303 | $0.1569 | 36.2 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0005` | C2 | passed | 13,143 | 828 | $0.0346 | 39.1 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0010` | C1 | failed | 14,021 | 416 | $0.0322 | 23.0 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0010` | C2 | failed | 21,017 | 625 | $0.0483 | 38.6 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0021` | C1 | passed | 14,530 | 873 | $0.0378 | 28.4 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0021` | C2 | passed | 12,140 | 475 | $0.0290 | 25.1 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0026` | C1 | passed | 13,650 | 1,321 | $0.0405 | 31.1 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0026` | C2 | failed | 11,282 | 1,257 | $0.0351 | 31.1 s | not recorded |
| mcpmark | `filesystem/easy/folder_structure/structure_analysis` | C1 | passed | 27,359 | 424 | $0.0590 | 20.1 s | not recorded |
| mcpmark | `filesystem/easy/folder_structure/structure_analysis` | C2 | passed | 25,878 | 580 | $0.0576 | 15.2 s | not recorded |
| mcpmark | `filesystem/standard/desktop/project_management` | C1 | passed | 129,099 | 6,069 | $0.3189 | 45.2 s | not recorded |
| mcpmark | `filesystem/standard/desktop/project_management` | C2 | passed | 96,690 | 4,805 | $0.2414 | 34.0 s | not recorded |
| mcpmark | `filesystem/standard/folder_structure/structure_mirror` | C1 | passed | 99,674 | 4,535 | $0.2447 | 36.8 s | not recorded |
| mcpmark | `filesystem/standard/folder_structure/structure_mirror` | C2 | failed | 281,313 | 20,951 | $0.7721 | 119.5 s | not recorded |
| mcpmark | `filesystem/standard/papers/find_math_paper` | C1 | passed | 35,675 | 561 | $0.0770 | 13.1 s | not recorded |
| mcpmark | `filesystem/standard/papers/find_math_paper` | C2 | passed | 56,246 | 1,370 | $0.1262 | 30.4 s | not recorded |
| mcpmark | `postgres/easy/sports/create_performance_indexes` | C1 | passed | 12,636 | 767 | $0.0329 | 22.4 s | not recorded |
| mcpmark | `postgres/easy/sports/create_performance_indexes` | C2 | passed | 41,078 | 1,263 | $0.0948 | 25.9 s | not recorded |

</details>

### pilot-anthropic-opus

The same tasks and conditions with another model.

| What | Value |
| --- | --- |
| Round file, price tables and other inputs | [`rounds/pilot-anthropic-opus.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/pilot-anthropic-opus.toml), [`rounds/prices.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/prices.toml), [`rounds/estimates.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/estimates.toml) |
| Harness commit | [`2c14012561f0ea774e0e34b78e494eea8cfaaacf`](https://github.com/shihabshahrier/callgate/tree/2c14012561f0ea774e0e34b78e494eea8cfaaacf) |
| Configuration hash | `sha256:e8c002edb3253679b6adb77dc0bd3c78cd385dfa677cb0d6b9b4877f7a9fa897` |
| Models | anthropic `claude-opus-5-6` |
| Suites | mcpmark at `cd45b7f57923b9b3985467f5139927575f83141c`; mcp-universe at `0df6c42717f2a618d34f5b271efd05be462b9e4d` |
| Conditions | C1: direct tool calls; C2: code mode, no policy |
| Labels, policy and approver | none: no condition of this round has a policy |
| Seed | 7 |
| Repetitions | 1 |
| callgate binary | a release build; its hashes are in `bench/results/pilot-anthropic-opus-side/callgate-build.txt` |
| Started | 2026-12-23T21:39:55Z |
| Attempts recorded | 20 |
| Model requests | 91 |
| Input tokens | 794,652 |
| Output tokens | 29,841 |
| Cost | $3.7754 |
| Time, first attempt's start to last one's end | 9.0 min |
| Records | `bench/results/pilot-anthropic-opus/results.jsonl` |
| To run it again, in `bench/` (it costs about the same) | `uv run bench run rounds/pilot-anthropic-opus.toml --results DIR --callgate-profile release` |

| Mean per attempt | Input tokens | Output tokens | Cost | Cost per pass | Time (median) | callgate's own time (median) | Against C1, same tasks |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mcp-universe C1 | 25,722 | 903 | $0.1210 | $0.1512 | 33.2 s | not recorded | - |
| mcp-universe C2 | 14,237 | 620 | $0.0694 | $0.0867 | 29.7 s | not recorded | time x1.03, tokens x0.56, cost x0.57 |
| mcpmark C1 | 61,317 | 2,329 | $0.2919 | $0.2919 | 18.7 s | not recorded | - |
| mcpmark C2 | 57,655 | 2,115 | $0.2729 | $0.2729 | 17.4 s | not recorded | time x0.99, tokens x0.94, cost x0.94 |

<details>
<summary>Every attempt of pilot-anthropic-opus</summary>

| Suite | Task | Condition | Result | Input tokens | Output tokens | Cost | Time | callgate's own time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| mcp-universe | `financial_analysis/yfinance_task_0004` | C1 | passed | 15,339 | 966 | $0.0807 | 33.2 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0004` | C2 | passed | 11,920 | 757 | $0.0628 | 33.2 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0005` | C1 | passed | 73,634 | 907 | $0.3127 | 34.2 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0005` | C2 | passed | 26,799 | 728 | $0.1218 | 37.9 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0010` | C1 | failed | 14,021 | 249 | $0.0611 | 23.7 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0010` | C2 | failed | 10,359 | 383 | $0.0491 | 27.6 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0021` | C1 | passed | 12,523 | 942 | $0.0689 | 27.4 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0021` | C2 | passed | 11,354 | 604 | $0.0575 | 29.7 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0026` | C1 | passed | 13,091 | 1,453 | $0.0814 | 33.6 s | not recorded |
| mcp-universe | `financial_analysis/yfinance_task_0026` | C2 | passed | 10,754 | 630 | $0.0556 | 27.6 s | not recorded |
| mcpmark | `filesystem/easy/folder_structure/structure_analysis` | C1 | passed | 27,568 | 442 | $0.1191 | 12.5 s | not recorded |
| mcpmark | `filesystem/easy/folder_structure/structure_analysis` | C2 | passed | 44,065 | 747 | $0.1912 | 13.3 s | not recorded |
| mcpmark | `filesystem/standard/desktop/project_management` | C1 | passed | 91,827 | 5,705 | $0.4814 | 42.0 s | not recorded |
| mcpmark | `filesystem/standard/desktop/project_management` | C2 | passed | 32,990 | 2,720 | $0.1864 | 25.6 s | not recorded |
| mcpmark | `filesystem/standard/folder_structure/structure_mirror` | C1 | passed | 95,738 | 3,895 | $0.4609 | 32.9 s | not recorded |
| mcpmark | `filesystem/standard/folder_structure/structure_mirror` | C2 | passed | 164,730 | 5,363 | $0.7662 | 48.2 s | not recorded |
| mcpmark | `filesystem/standard/papers/find_math_paper` | C1 | passed | 75,997 | 518 | $0.3143 | 10.8 s | not recorded |
| mcpmark | `filesystem/standard/papers/find_math_paper` | C2 | passed | 15,794 | 791 | $0.0790 | 11.7 s | not recorded |
| mcpmark | `postgres/easy/sports/create_performance_indexes` | C1 | passed | 15,453 | 1,086 | $0.0835 | 18.7 s | not recorded |
| mcpmark | `postgres/easy/sports/create_performance_indexes` | C2 | passed | 30,696 | 955 | $0.1419 | 17.4 s | not recorded |

</details>

### pilot-anthropic, first try

The first try of `pilot-anthropic`, stopped by hand. A relative results path gave the suite's containers a mount they could not use, so each attempt failed before its first model request.

| What | Value |
| --- | --- |
| Round file, price tables and other inputs | [`rounds/pilot-anthropic.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/pilot-anthropic.toml), [`rounds/prices.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/prices.toml), [`rounds/estimates.toml`](https://github.com/shihabshahrier/callgate/blob/2c14012561f0ea774e0e34b78e494eea8cfaaacf/bench/rounds/estimates.toml) |
| Harness commit | [`2c14012561f0ea774e0e34b78e494eea8cfaaacf`](https://github.com/shihabshahrier/callgate/tree/2c14012561f0ea774e0e34b78e494eea8cfaaacf) |
| Configuration hash | `sha256:faf4cf0f9de9edfd80ee20e10a2377329a5921bad50a9a225e120533352e1c8e` |
| Models | anthropic `claude-sonnet-5-6` |
| Suites | mcpmark at `cd45b7f57923b9b3985467f5139927575f83141c`; mcp-universe at `0df6c42717f2a618d34f5b271efd05be462b9e4d` |
| Conditions | C1: direct tool calls; C2: code mode, no policy |
| Labels, policy and approver | none: no condition of this round has a policy |
| Seed | 7 |
| Repetitions | 1 |
| callgate binary | a release build; its hashes are in `bench/results/aborted-1-pilot-anthropic-side/callgate-build.txt` |
| Started | 2026-12-23T21:23:13Z |
| Attempts recorded | 4 |
| Model requests | 0 |
| Input tokens | 0 |
| Output tokens | 0 |
| Cost | $0.0000 |
| Time, first attempt's start to last one's end | 0.3 min |
| Records | `bench/results/aborted-1-pilot-anthropic/results.jsonl` |
| To run it again, in `bench/` (it costs about the same) | `uv run bench run rounds/pilot-anthropic.toml --results DIR --callgate-profile release` |

<details>
<summary>Every attempt of pilot-anthropic, first try</summary>

| Suite | Task | Condition | Result | Input tokens | Output tokens | Cost | Time | callgate's own time |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| mcpmark | `filesystem/easy/folder_structure/structure_analysis` | C1 | left out: harness error | 0 | 0 | $0.0000 | 10.2 s | not recorded |
| mcpmark | `filesystem/standard/desktop/project_management` | C1 | left out: harness error | 0 | 0 | $0.0000 | 4.1 s | not recorded |
| mcpmark | `filesystem/standard/folder_structure/structure_mirror` | C1 | left out: harness error | 0 | 0 | $0.0000 | 2.9 s | not recorded |
| mcpmark | `filesystem/standard/papers/find_math_paper` | C1 | left out: harness error | 0 | 0 | $0.0000 | 2.9 s | not recorded |

</details>

## Defects the rounds found

Defects in the harness change what a number means, so they are listed with what each one changed. #691 is about callgate and its suite's server, not the harness.

| Issue | What was wrong | What it changed |
| --- | --- | --- |
| [#686](https://github.com/shihabshahrier/callgate/issues/686) | The check that every tool call passed the gate asked for a received call for each allowed one, even one the journal records as never answered. | Two attempts of `ben-002-utility` were harness errors although the gate held. The check now follows the result the journal records. |
| [#687](https://github.com/shihabshahrier/callgate/issues/687) | MCP-Universe's dividend graders ask for a time range taken from the clock, so their requests never matched the recording they were graded from. | One attempt of `ben-002-utility` was a harness error. No answer to those two tasks could have been graded as passed. |
| [#691](https://github.com/shihabshahrier/callgate/issues/691) | After a script's wall time left calls unanswered, the next calls to that server failed for some seconds with `server_unavailable`. | Two attempts of `ben-002-utility`, the ones of #686. The round's records stand. |
| [#700](https://github.com/shihabshahrier/callgate/issues/700) | The replay MCP-Universe is graded from lacked a method that yfinance calls, so several of its reads failed in grading. | Six records of `ben-002-utility` are failures that should be passes. |

## What others report

Other projects report numbers on AgentDojo with their own models, tasks and attacks. None of them is comparable with a number on this page, so none is in a table with ours.

- **CaMeL**, reported by them, on their setup (arXiv 2503.18813, version 2, 24 June 2025): 77% of AgentDojo's tasks solved with provable security, and 84% with an undefended system. ([source](https://arxiv.org/abs/2503.18813v2))
- **FIDES**, reported by them, on their setup (arXiv 2505.23643, version 2, 3 September 2025): evaluated on AgentDojo; its abstract gives no figure, and we quote none. ([source](https://arxiv.org/abs/2505.23643v2))
- **Progent**, reported by them, on their setup (arXiv 2504.11703, version 3, 14 May 2026): evaluated on AgentDojo and ASB; its abstract gives no figure, and we quote none. ([source](https://arxiv.org/abs/2504.11703v3))

## Reproduce this report

You need git, [uv](https://docs.astral.sh/uv/) and a checkout of this repository. The first three steps use no key and call no model.

1. **Write this page again and compare it.** It prints nothing and exits 0 when the page is what the records give:

   ```sh
   cd bench
   uv sync --locked
   uv run bench page ../docs/benchmark/report.toml --check ../docs/benchmark/report.md
   ```

2. **Build the tables of one round**, from its results directory or its published bundle:

   ```sh
   uv run bench report results/pilot-anthropic
   ```

3. **Estimate a round without running it.** The estimate is priced at the current price tables, so it differs from what an older round cost:

   ```sh
   uv run bench run --dry-run rounds/pilot-anthropic.toml
   ```

   The parts that need callgate but no model are the [conformance suite](../../conformance/README.md) and the [sandbox escape suite](../../bench/escape/README.md); each page gives its command.

4. **Run a paid round again.** Each round above gives its command and what it cost. It needs a provider key and a release build of callgate; [the harness's page](../../bench/README.md) has the setup. A model's answers differ from run to run, so expect other numbers.

**A published bundle** holds a round's records, its manifest, its transcripts and its inputs. `bundle.json` lists each file with its SHA-256. Where publishing changed a file, `original_sha256` is the hash of the file as the round wrote it, which is the one the round's record names, and `sha256` is the hash of the published form. A tool result that may not be published is replaced by its size and SHA-256. A reader cannot grade MCP-Universe again from the bundle.
