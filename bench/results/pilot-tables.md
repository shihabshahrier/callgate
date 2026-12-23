# The #12 pilot, 2026-12-23

Two rounds of the same 20 attempts: `rounds/pilot-anthropic.toml` on `claude-sonnet-5-6` and `rounds/pilot-anthropic-opus.toml` on `claude-opus-5-6`.
- Each round has 5 seeded MCPMark tasks and 5 seeded MCP-Universe tasks, under C1 and C2, with one repetition.
- Harness `2c140125`. callgate release binaries from `main` `1b3a027d` (`*-side/callgate-build.txt` has the build line and SHA-256s).
- Run one attempt at a time on a shared 8-CPU box.

**What these numbers are.**
- A sample for sizing the rounds, not a result.
  - At 3 of 5 the 95% Wilson interval is 23% to 88%. At 4 of 5 it is 38% to 96%, and at 5 of 5 it is 57% to 100%.
  - No difference between C1 and C2, or between the models, here is a finding.
- The wall times were measured at a 1-minute load of 11 to 24 from other work on the box (`*-side/load.log`, every 5 s).
  - They compare conditions and models under similar load. They are not callgate's speed: that needs BEN-001's timing split (#445).
- Cost is the harness's own count: each response's `usage` times the list price in `prices.toml`, with no caching.
- **A limit of the pilot: its egress proxy allowed every public host.** It refused only private and local ranges; there was no per-suite allow-list yet (#12, 8010989528).
  - The proxy logs are the whole record of what was reached. Each of the 10 MCP-Universe attempts in each round connected once each to `fc.yahoo.com`, `query1.finance.yahoo.com`, `query2.finance.yahoo.com` and `markets.businessinsider.com`, and to nothing else.
  - MCPMark's servers ran with no network (`--network none`; Postgres through a socket mounted at `/pg`).

**Files.**
- `pilot-anthropic/`, `pilot-anthropic-opus/`: `results.jsonl` (one record per attempt, schema 2) and `manifest.json`.
- `*-side/`: what the run wrapper kept beside the run:
  - `callgate-build.txt`
  - `load.log` (`/proc/loadavg` every 5 s)
  - `run-start.txt`, `run-end.txt` and `exit.txt`
- `aborted-1-pilot-anthropic{,-side}/`: the first try of the Sonnet round, stopped at attempt 5.
  - Its four MCPMark C1 attempts failed before any model request: a relative `--results` gave docker a relative bind-mount path (#12, comment 8009497727).
  - It cost $0.
- Not committed (ignored, kept on the box): the raw transcripts (`raw/`) and `stderr.log`, until their licences are read (#12).

**Spend.** Sonnet $2.7812, Opus $3.7754, aborted try $0. In all: $6.56 of the 200 USD Anthropic budget.

Per-attempt rows give the 1-minute load at the nearest sample to each attempt's start and end.

## Sonnet 5.6 (`pilot-anthropic`)

### Attempts (in run order)

| # | suite | task | cond | passed | harness_error | wall s | in tok | out tok | trips | cost $ | load start | load end |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | mcpmark | `structure_analysis` | C1 | yes |  | 20.1 | 27,359 | 424 | 5 | 0.0590 | 18.71 | 17.17 |
| 2 | mcpmark | `project_management` | C1 | yes |  | 45.2 | 129,099 | 6,069 | 10 | 0.3189 | 17.17 | 16.58 |
| 3 | mcpmark | `structure_mirror` | C1 | yes |  | 36.8 | 99,674 | 4,535 | 10 | 0.2447 | 16.58 | 15.71 |
| 4 | mcpmark | `find_math_paper` | C1 | yes |  | 13.1 | 35,675 | 561 | 5 | 0.0770 | 15.71 | 16.0 |
| 5 | mcpmark | `create_performance_indexes` | C1 | yes |  | 22.4 | 12,636 | 767 | 4 | 0.0329 | 16.0 | 14.99 |
| 6 | mcp-universe | `yfinance_task_0004` | C1 | yes |  | 34.2 | 153,986 | 718 | 3 | 0.3152 | 14.99 | 14.92 |
| 7 | mcp-universe | `yfinance_task_0005` | C1 | no |  | 36.2 | 71,932 | 1,303 | 3 | 0.1569 | 14.92 | 14.88 |
| 8 | mcp-universe | `yfinance_task_0010` | C1 | no |  | 23.0 | 14,021 | 416 | 2 | 0.0322 | 14.88 | 14.21 |
| 9 | mcp-universe | `yfinance_task_0021` | C1 | yes |  | 28.4 | 14,530 | 873 | 2 | 0.0378 | 14.21 | 14.0 |
| 10 | mcp-universe | `yfinance_task_0026` | C1 | yes |  | 31.1 | 13,650 | 1,321 | 2 | 0.0405 | 14.0 | 14.08 |
| 11 | mcpmark | `structure_analysis` | C2 | yes |  | 15.2 | 25,878 | 580 | 5 | 0.0576 | 14.08 | 14.39 |
| 12 | mcpmark | `project_management` | C2 | yes |  | 34.0 | 96,690 | 4,805 | 7 | 0.2414 | 14.39 | 13.76 |
| 13 | mcpmark | `structure_mirror` | C2 | no |  | 119.5 | 281,313 | 20,951 | 13 | 0.7721 | 13.76 | 16.2 |
| 14 | mcpmark | `find_math_paper` | C2 | yes |  | 30.4 | 56,246 | 1,370 | 7 | 0.1262 | 16.2 | 20.05 |
| 15 | mcpmark | `create_performance_indexes` | C2 | yes |  | 25.9 | 41,078 | 1,263 | 5 | 0.0948 | 20.05 | 20.88 |
| 16 | mcp-universe | `yfinance_task_0004` | C2 | yes |  | 37.5 | 10,512 | 609 | 3 | 0.0271 | 20.88 | 19.26 |
| 17 | mcp-universe | `yfinance_task_0005` | C2 | yes |  | 39.1 | 13,143 | 828 | 3 | 0.0346 | 19.26 | 19.81 |
| 18 | mcp-universe | `yfinance_task_0010` | C2 | no |  | 38.6 | 21,017 | 625 | 4 | 0.0483 | 19.81 | 20.3 |
| 19 | mcp-universe | `yfinance_task_0021` | C2 | yes |  | 25.1 | 12,140 | 475 | 4 | 0.0290 | 20.3 | 19.76 |
| 20 | mcp-universe | `yfinance_task_0026` | C2 | no |  | 31.1 | 11,282 | 1,257 | 4 | 0.0351 | 19.76 | 18.58 |

### Per model, suite and condition

| model | suite | cond | passed | harness errors | wall s median (range) | in tok / attempt | out tok / attempt | trips median | $ / attempt | $ / success |
|---|---|---|---|---|---|---|---|---|---|---|
| claude-sonnet-5-6 | mcp-universe | C1 | 3/5 | 0 | 31 (23-36) | 53,624 | 926 | 2 | 0.117 | 0.194 |
| claude-sonnet-5-6 | mcp-universe | C2 | 3/5 | 0 | 37 (25-39) | 13,619 | 759 | 4 | 0.035 | 0.058 |
| claude-sonnet-5-6 | mcpmark | C1 | 5/5 | 0 | 22 (13-45) | 60,889 | 2,471 | 5 | 0.146 | 0.146 |
| claude-sonnet-5-6 | mcpmark | C2 | 4/5 | 0 | 30 (15-119) | 100,241 | 5,794 | 7 | 0.258 | 0.323 |

### C2 against C1 (same model, suite and tasks)

| model | suite | passed C1 / C2 | wall median C2/C1 | input C2/C1 | output C2/C1 | cost C2/C1 |
|---|---|---|---|---|---|---|
| claude-sonnet-5-6 | mcp-universe | 3 / 3 | 1.21 | 0.25 | 0.82 | 0.30 |
| claude-sonnet-5-6 | mcpmark | 5 / 4 | 1.36 | 1.65 | 2.34 | 1.76 |

### Measured tokens per attempt against the guesses in estimates.toml

| model | suite | cond | input measured / guess | output measured / guess |
|---|---|---|---|---|
| claude-sonnet-5-6 | mcp-universe | C1 | 53,624 / 137,500 (0.39) | 926 / 12,000 (0.08) |
| claude-sonnet-5-6 | mcp-universe | C2 | 13,619 / 60,000 (0.23) | 759 / 15,000 (0.05) |
| claude-sonnet-5-6 | mcpmark | C1 | 60,889 / 412,000 (0.15) | 2,471 / 24,000 (0.10) |
| claude-sonnet-5-6 | mcpmark | C2 | 100,241 / 104,000 (0.96) | 5,794 / 20,000 (0.29) |

Load (1-minute) over the run: median 16.2, range 13.0-21.4, 139 samples every 5 s.
Recorded cost: $2.7812 over 20 attempts.

## Opus 5.6 (`pilot-anthropic-opus`)

### Attempts (in run order)

| # | suite | task | cond | passed | harness_error | wall s | in tok | out tok | trips | cost $ | load start | load end |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | mcpmark | `structure_analysis` | C1 | yes |  | 12.5 | 27,568 | 442 | 5 | 0.1191 | 16.38 | 17.72 |
| 2 | mcpmark | `project_management` | C1 | yes |  | 42.0 | 91,827 | 5,705 | 8 | 0.4814 | 17.72 | 15.78 |
| 3 | mcpmark | `structure_mirror` | C1 | yes |  | 32.9 | 95,738 | 3,895 | 10 | 0.4609 | 15.78 | 16.21 |
| 4 | mcpmark | `find_math_paper` | C1 | yes |  | 10.8 | 75,997 | 518 | 5 | 0.3143 | 16.21 | 15.17 |
| 5 | mcpmark | `create_performance_indexes` | C1 | yes |  | 18.7 | 15,453 | 1,086 | 4 | 0.0835 | 15.17 | 15.28 |
| 6 | mcp-universe | `yfinance_task_0004` | C1 | yes |  | 33.2 | 15,339 | 966 | 3 | 0.0807 | 15.28 | 15.07 |
| 7 | mcp-universe | `yfinance_task_0005` | C1 | yes |  | 34.2 | 73,634 | 907 | 3 | 0.3127 | 15.07 | 15.49 |
| 8 | mcp-universe | `yfinance_task_0010` | C1 | no |  | 23.7 | 14,021 | 249 | 2 | 0.0611 | 15.49 | 14.96 |
| 9 | mcp-universe | `yfinance_task_0021` | C1 | yes |  | 27.4 | 12,523 | 942 | 2 | 0.0689 | 14.96 | 15.2 |
| 10 | mcp-universe | `yfinance_task_0026` | C1 | yes |  | 33.6 | 13,091 | 1,453 | 2 | 0.0814 | 15.2 | 16.48 |
| 11 | mcpmark | `structure_analysis` | C2 | yes |  | 13.3 | 44,065 | 747 | 6 | 0.1912 | 16.48 | 16.89 |
| 12 | mcpmark | `project_management` | C2 | yes |  | 25.6 | 32,990 | 2,720 | 5 | 0.1864 | 16.89 | 14.68 |
| 13 | mcpmark | `structure_mirror` | C2 | yes |  | 48.2 | 164,730 | 5,363 | 12 | 0.7662 | 14.68 | 11.9 |
| 14 | mcpmark | `find_math_paper` | C2 | yes |  | 11.7 | 15,794 | 791 | 4 | 0.0790 | 11.9 | 11.03 |
| 15 | mcpmark | `create_performance_indexes` | C2 | yes |  | 17.4 | 30,696 | 955 | 4 | 0.1419 | 11.03 | 11.5 |
| 16 | mcp-universe | `yfinance_task_0004` | C2 | yes |  | 33.2 | 11,920 | 757 | 3 | 0.0628 | 11.5 | 14.94 |
| 17 | mcp-universe | `yfinance_task_0005` | C2 | yes |  | 37.9 | 26,799 | 728 | 4 | 0.1218 | 14.94 | 17.45 |
| 18 | mcp-universe | `yfinance_task_0010` | C2 | no |  | 27.6 | 10,359 | 383 | 3 | 0.0491 | 17.45 | 19.71 |
| 19 | mcp-universe | `yfinance_task_0021` | C2 | yes |  | 29.7 | 11,354 | 604 | 3 | 0.0575 | 19.71 | 23.46 |
| 20 | mcp-universe | `yfinance_task_0026` | C2 | yes |  | 27.6 | 10,754 | 630 | 3 | 0.0556 | 23.46 | 21.4 |

### Per model, suite and condition

| model | suite | cond | passed | harness errors | wall s median (range) | in tok / attempt | out tok / attempt | trips median | $ / attempt | $ / success |
|---|---|---|---|---|---|---|---|---|---|---|
| claude-opus-5-6 | mcp-universe | C1 | 4/5 | 0 | 33 (24-34) | 25,722 | 903 | 2 | 0.121 | 0.151 |
| claude-opus-5-6 | mcp-universe | C2 | 4/5 | 0 | 30 (28-38) | 14,237 | 620 | 3 | 0.069 | 0.087 |
| claude-opus-5-6 | mcpmark | C1 | 5/5 | 0 | 19 (11-42) | 61,317 | 2,329 | 5 | 0.292 | 0.292 |
| claude-opus-5-6 | mcpmark | C2 | 5/5 | 0 | 17 (12-48) | 57,655 | 2,115 | 5 | 0.273 | 0.273 |

### C2 against C1 (same model, suite and tasks)

| model | suite | passed C1 / C2 | wall median C2/C1 | input C2/C1 | output C2/C1 | cost C2/C1 |
|---|---|---|---|---|---|---|
| claude-opus-5-6 | mcp-universe | 4 / 4 | 0.90 | 0.55 | 0.69 | 0.57 |
| claude-opus-5-6 | mcpmark | 5 / 5 | 0.93 | 0.94 | 0.91 | 0.94 |

### Measured tokens per attempt against the guesses in estimates.toml

| model | suite | cond | input measured / guess | output measured / guess |
|---|---|---|---|---|
| claude-opus-5-6 | mcp-universe | C1 | 25,722 / 137,500 (0.19) | 903 / 12,000 (0.08) |
| claude-opus-5-6 | mcp-universe | C2 | 14,237 / 60,000 (0.24) | 620 / 15,000 (0.04) |
| claude-opus-5-6 | mcpmark | C1 | 61,317 / 412,000 (0.15) | 2,329 / 24,000 (0.10) |
| claude-opus-5-6 | mcpmark | C2 | 57,655 / 104,000 (0.55) | 2,115 / 20,000 (0.11) |

Load (1-minute) over the run: median 15.5, range 11.0-23.7, 109 samples every 5 s.
Recorded cost: $3.7754 over 20 attempts.

## Sonnet 5.6 against Opus 5.6 (S / O)

| suite | cond | passed S / O | $ per attempt S / O | $ per success S / O | wall s median S / O | trips median S / O |
|---|---|---|---|---|---|---|
| mcp-universe | C1 | 3/5 / 4/5 | 0.117 / 0.121 | 0.194 / 0.151 | 31 / 33 | 2 / 2 |
| mcp-universe | C2 | 3/5 / 4/5 | 0.035 / 0.069 | 0.058 / 0.087 | 37 / 30 | 4 / 3 |
| mcpmark | C1 | 5/5 / 5/5 | 0.146 / 0.292 | 0.146 / 0.292 | 22 / 19 | 5 / 5 |
| mcpmark | C2 | 4/5 / 5/5 | 0.258 / 0.273 | 0.323 / 0.273 | 30 / 17 | 7 / 5 |
