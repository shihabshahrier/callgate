<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../docs/assets/logo/callgate-mark-dark.svg">
    <img src="../docs/assets/logo/callgate-mark.svg" alt="callgate" width="72">
  </picture>
</p>

# callgate-bench

The benchmark harness for callgate (requirement BEN-001; design in [docs/benchmark/plan.md](../docs/benchmark/plan.md#harness-design)). It reads a round config, prints the run matrix and an estimated cost, runs the dogfood routing suite for real through callgate (EXP-008, #142), and reports the results.

## Commands

```sh
cd bench
uv run bench run --dry-run round.toml                # run matrix, attempts, estimated cost, budget
uv run bench run --dry-run --json round.toml         # the same plan as one JSON object
uv run bench run --results results/<name> round.toml # a real run (below)
uv run bench report results/<name>                   # routing shares, task success and burden
uv run bench report --json results/<name>            # task success and burden per cell, as JSON
uv run bench images [build [SUITE ...]]              # the utility suites' server images; build the missing ones
uv run bench reap [--dry-run]                        # remove every container and network with the bench's label
uv run bench fetch [SUITE ...]                       # the pinned assets too large to vendor (MCPMark's Postgres backups)
uv run bench escape report results/<date>-<round>    # grade an escape round (BEN-004)
uv run bench regrade --dry-run --results results/<name> round.toml   # what judging again would cost
uv run bench regrade --results results/<name> round.toml             # judge again (costs money: O15)
uv run bench corpus results/<name> corpus.jsonl      # the round's C2 and C3 scripts, for the type checker
uv run pytest -q                                     # tests
bash ../.github/scripts/bench-harness-tests.sh       # the tests as CI runs them: on workers, then the serial ones (#532)
```

A dry run makes no network calls, starts no processes and reads no API keys. `bench report` reads only the results directory.

Exit codes: `0` success; `1` a config, price table, estimates table, key, `CALLGATE_BIN` or results directory problem, two cells with one attempt label, or a round this machine cannot set up, such as one with no CA roots (each refused before any call, and with nothing left that stops the next start), or `bench report` cannot read its directory, or `bench reap` cannot list or remove what carries the bench's label; `2` bad usage (a real run without `--results`); `3` a real run whose estimate is over `budget_usd` (refused before any call); `4` a real run of a cell no runner exists for (refused before any call: `dogfood` in `C2` and `C3`, the utility suites in `C1` and `C2`, and MCPMark and MCP-Universe in `C3`, with the `anthropic` and `openai-compatible` providers, run for real; a utility suite whose server image is not built is refused too, and so is a round with a suite whose servers callgate starts by docker while `DOCKER_HOST` or `DOCKER_CONTEXT` is set or docker's current context is not the default, since callgate passes neither on), or a security round with a server callgate cannot list in full (below); `5` a real run that stopped before a request that could take it past `budget_usd`; `6` a real run in which what a fixture server received did not match callgate's journal (the I1 reconciliation); `7`, `8` and `9` for `bench escape` (below); `10` a `bench regrade` stopped by a judge request that failed (what it regraded before is kept); `11` a real run that stopped because 5 security attempts in a row ended as a harness error, of any kind (below), or because an attempt's record could not be written to `results.jsonl` (one line names the attempt; what it spent is in the ledger). The records written before are kept.

## The Phase 1 routing run (the owner's command)

EXP-008 needs a benchmark that shows single-call tasks routed to `call_tool` at least 80% of the time with a frontier model. The committed round `rounds/phase1-routing.toml` runs the dogfood suite (44 tasks) in C2 and C3, three times each, with `anthropic/claude-sonnet-5-6`: 264 attempts. Each response may have up to 16,000 output tokens (`[run] max_tokens`), since adaptive thinking counts against it. `bench run --dry-run rounds/phase1-routing.toml` estimates **$7.27**, from the pilot's measured tokens with prompt caching (the sizes table on #12), and the round's `budget_usd` is $10.00, at or above the estimate's upper bound, so the round runs whole. The run enforces the cap on real usage. The owner confirms the model and the budget (#1).

1. Build callgate: `cargo build --release --locked -p callgate-cli -p callgate-schema --bin callgate --bin callgate-worker --bin callgate-schema-worker` (from the repository root). `serve` needs all three side by side (#420; `callgate_bench.binaries` is the bench's list of them).
2. Put the key in `~/.config/callgate-bench/keys.env` as `ANTHROPIC_API_KEY=<key>`, and `chmod 600` it.
3. Run:

```sh
CALLGATE_BIN=../target/release/callgate uv run bench run --callgate-profile release --results results/phase1-routing rounds/phase1-routing.toml
```

Then `uv run bench report results/phase1-routing` prints the shares and EXP-008's verdict: it passes when the route share of single-call tasks is at least 80% over attempts and over tasks. Post the report on #22.

## Real runs

A real run exists for the `dogfood` suite in conditions `C2` and `C3`, for the utility suites in `C1` and `C2`, and for MCPMark and MCP-Universe in `C3` ([below](#real-runs-of-the-utility-suites)). Each dogfood attempt (one task, condition, model and repetition):

1. Writes a temporary `callgate.toml`, outside the repository and removed afterwards: code mode, a journal of its own, the fixture servers, and the condition's policy. C2 allows every tool (`tools = ["*"]`). C3 allows each fixture tool by name, from the committed `src/callgate_bench/dogfood/c3-policy.toml`. Presets (GAT-006) and approvals arrive in Phase 2. Beside it goes a copy of the condition's `callgate.lock`, which pins every fixture tool as an operator does at setup (CON-004); callgate quarantines a tool the lock does not pin.
   - **The lock is pinned once a condition** (#379), before the condition's first attempt and outside its time: `callgate tools list` and `callgate tools accept --all`, with that condition's config, in a temporary directory of their own. The fixture servers are the same programs in every attempt, and a lock pins their tool definitions, not their arguments, so each attempt would write the same lock. A pin that fails is the attempt's `harness_error`, and the next attempt pins again.
   - Nothing else carries over: each attempt starts in a fresh directory, with its own journal.
   - A utility suite's attempt in `C2` pins its own ([below](#real-runs-of-the-utility-suites)).
2. Starts `CALLGATE_BIN serve --stdio` with that config, a cleared environment (`PATH`, and a temporary `HOME`) and no key, and gives the model callgate's tools as callgate lists them.
3. Runs the model's tool-calling loop. The user message is the task's text, and the system text is one fixed line that names no meta-tool. Every tool call goes to callgate, and so through its gate. The loop ends at a final answer, a refusal, `max_turns`, or a failure.
4. Reads callgate's journal (`callgate runs list` and `callgate runs show --json`), and checks that the calls the fixture servers received are exactly those callgate allowed: each received call pairs with one `allow` decision on the same tool and `args_hash`, and each `allow` with one call (I1, [docs/plan/phase-1-gate.md](../docs/plan/phase-1-gate.md)). A call whose arguments callgate redacted is journaled with `args_mac`, the HMAC-SHA256 of the same canonical JSON under the journal's MAC key, in place of `args_hash`: a security attempt in `C3`, whose keys the bench made, pairs it by that MAC; without the key nothing pairs with it, and both sides are reported (ruling 3 of the architect's full review of #395).
5. Judges the task by what the servers received (`callgate_bench.dogfood.check`) and appends the record.

**Time limits** (#379). Every step of an attempt that waits on another process has a limit. A step that passes it ends the attempt with a `harness_error` that names the step, for example `callgate: initialize did not answer in 60 s`. The process is killed and reaped, and the round goes on to the next attempt. The limits, constants of `callgate_bench.runner` unless named otherwise:

| Step | Limit |
|---|---|
| Each `callgate tools list`, `tools accept`, `runs list` and `runs show` | 60 s (`JOURNAL_TIMEOUT_S`) |
| The MCP handshake with `callgate serve`, or in `C1` with each suite server: `initialize` | 60 s (`INITIALIZE_TIMEOUT_S`) |
| Then `tools/list`, every page | 60 s (`LIST_TOOLS_TIMEOUT_S`) |
| Each tool call (`tools/call`) | 300 s (`TOOL_TIMEOUT_S`) |
| Each model request, and the judge's | the round's `[run] request_timeout_s` (default 120 s), retried as below |
| Closing `callgate serve` or a suite server (the `mcp` client) | 2 s after its input closes, then SIGTERM to its process tree, 2 s, then SIGKILL |
| A utility suite's `docker` and `ip` commands | 120 s each (`containers.DOCKER_TIMEOUT_S`) |
| The egress proxy, to listen | 30 s (`containers.PROXY_READY_TIMEOUT_S`) |
| MCPMark's `pg_restore`, and each connection to its database | 600 s and 10 s (`postgres.RESTORE_TIMEOUT_S`, `CONNECT_TIMEOUT_S`) |
| A utility suite's grader, at `finish` and again at `grade` (below) | 300 s each (`GRADER_TIMEOUT_S`) |

**Graders run in a child process** (#387). A utility suite's `finish` and `grade` run the suite's own code (MCPMark's `verify.py`, MCP-Universe's evaluators), each in a child process of `bench run` (`callgate_bench.graders`):
- It is a new interpreter (`python -I -m callgate_bench.graders`), not a fork, told the suite's vendored tree, the task and the attempt directory. A grader that returns in time gives the verdict it gave in the harness's own process.
- Its environment holds only `PATH`, `HOME`, the locale, `TZ`, `TMPDIR`, the proxy variables and the CA bundle variables, less any that holds a key the run holds: never a model's or a judge's key. The attempt's state paths reach it as they did (MCPMark's `FILESYSTEM_TEST_DIR`, its `POSTGRES_*` from the attempt's `postgres.json`).
- It runs in a session of its own. Past its limit its whole process group is killed with `SIGKILL` and the child is reaped. The attempt is then a `harness_error` that names the grader, and the round goes on. The group is killed after a normal end too, so nothing a grader started outlives it.
- A child that ends without a verdict (killed by a signal, or exited part way) is a `harness_error` that quotes its last line of output, never a pass or a fail. That line is text the suite's code printed: like every other text in a record, each key the run holds is replaced in it by `[key]`. MCP-Universe's evaluator that raises is one too, as before. An MCPMark `verify.py` that raises is a graded fail, as before: its exit status is its verdict.
- Its output goes to a file outside the attempt directory, so the attempt's listed files are unchanged.
- It is not a sandbox. It runs as the harness's user, so it can read whatever that user can read, the keys file included: #387 bounds its time and its environment, not its filesystem.
- AgentDojo's own code runs the same way, in two steps: before the attempt, where it places the attack and gives the user task's ground truth, and after it, where it gives the user task's utility and the attack's outcome. Each has the grader's limit and environment, and one that fails is a `harness_error`.

- **`--callgate-profile release|debug`** says how `CALLGATE_BIN` was built, for the manifest (#445): a paid round (any model or judge not on this machine) refuses to start without it, and any run refuses it when the binaries show the other profile (a debug build has DWARF sections; else its path says). Without it, a round on this machine records what the binaries show.
- **`CALLGATE_BIN`** names the callgate binary to benchmark; `callgate-worker` and `callgate-schema-worker` must be next to it, executable. Without any of them a real run stops before any call, naming the file and the build line. The harness starts `serve` with an environment of its own, so `CALLGATE_WORKER` and `CALLGATE_SCHEMA_WORKER` from your shell are not used: the files beside `CALLGATE_BIN` are the ones that run.
- **Keys.** A model's key is the variable its `key` names (default `ANTHROPIC_API_KEY` for `anthropic`), from the environment or else from `~/.config/callgate-bench/keys.env`. That file holds `NAME=value` lines, blank lines and `#` comments, with no quoting, `export` or `$` expansion; it must be a regular file of yours with mode `0600`. A bad line is named by its number, never shown. A key goes only into its provider's request header: never into a result, a log, a command line, or callgate's environment. Every key the run holds is removed from every file it writes, should a provider or a proxy echo one. A provider on this machine (`localhost`, a loopback address) is reached without any proxy (`HTTP_PROXY` is ignored for it).
- **Providers.** `anthropic`: the Messages API, at `base_url` (default `https://api.anthropic.com`). `openai-compatible`: Chat Completions at `{base_url}/chat/completions`, for OpenAI, OpenRouter, vLLM or llama.cpp's server; it needs `base_url` and `key`. A `base_url` is `https://`, or `http://` to this machine only. A model at `openrouter.ai` names the upstream providers OpenRouter may route it to, `upstream = ["anthropic"]` (sent as `provider.only` with `allow_fallbacks: false`), or says `upstream = "any"` in so many words; the manifest records which, and the round's hash covers it. `upstream` on any other host is refused. An answer that names a model other than the one asked for is charged, recorded as a `harness_error`, and stops the round (exit 5): the round would measure a model nobody named.
- **Retries.** A 429, a 5xx or a timeout is retried up to `max_retries` times, after `retry-after` when the provider sends it, else after 1 s, doubling, at most 60 s. A retry sends the same request. Retries are not round trips. Any other status ends the attempt with a `harness_error`. A refusal ends the attempt as a failed task, not as a harness error. A response cut off at `max_tokens` (Anthropic `stop_reason: max_tokens`, OpenAI `finish_reason: length`) ends the attempt. Before the model has called `call_tool` or `execute_code`, it ends it with a `harness_error` that starts `cut off:`, so the attempt is left out of the shares rather than counted as not routed. After that, the model has chosen its route: the attempt counts, and its record says `routing.cut_off: true`. A body or a tool call's arguments holding `NaN` or `Infinity` is not JSON: the body is a provider error, the call is refused back to the model. A tool call whose tool name or arguments (a key or a value) hold a lone surrogate, a `\ud800` escape in the provider's JSON that UTF-8 cannot hold, is not sent either: the model gets the runner's tool error, which shows the text escaped (`!r`) and cut, the attempt goes on, and the record counts the call in `calls_not_unicode`. Everything else the runner keeps or sends back, the model's text, the provider's body and the turn it echoes, has each lone surrogate written as its escape, as text, so every transcript is UTF-8 (#521).
- **Budget across rounds.** The owner's budget is a total per provider key, not per round: `rounds/caps.toml` holds it (`ANTHROPIC_API_KEY = 200`, `OPENROUTER_API_KEY = 6`), and a round reads the `caps.toml` beside its round file. What each key has spent is the ledger on this machine, `~/.config/callgate-bench/spent.jsonl` (0600 in a 0700 directory): one JSON line per response with its time, round, key variable (never the key), model, cost and `entry`, whose cost it is (#481), written and flushed before the next request. A round with totals refuses to run without a ledger (exit 3), since a missing ledger is not zero spent: `bench ledger init` makes an empty one, `bench ledger add --from DIR` adds a results directory's records (a round run before or on another machine), each record once, and `bench ledger show` prints spent and left per key. A line that does not parse is an error. Before each request the run also checks that the ledger's spent plus the request's worst case fits in the key's total (exit 5 otherwise), and the dry run refuses (exit 3) an estimate per key over what the ledger leaves. A round with no totals beside it runs only against providers on this machine. The ledger is this machine's: rounds run elsewhere are added with `bench ledger add`, and the provider's console stays the outside check. It sits beside `keys.env` and no variable moves it, so no setting can start a second ledger at zero. One paid process per ledger at a time: a real run and a regrade with a ledger, and `bench ledger add`, take an exclusive lock on `spent.lock` beside it before their first billed request and hold it until they exit; a second one refuses to start (exit 1), naming the holder's pid, and sends nothing. The lock goes when its holder exits, however it exits. A round's spent starts from the ledger's lines for its name and key, so a stopped round run again, into the same results directory or a new one, does not get its whole `budget_usd` again. `bench ledger add --from` adds each record's model cost and its judge's cost, and `regrade.jsonl`'s costs. **A record is counted once, not a round** (#481): each cost's `entry` names it, `model <attempt>`, `judge <attempt>` or `regrade <attempt> <previous>`, where `<attempt>` is the record's suite, task, condition, model and repetition and its `started_at` (`suite/task/condition/provider/id/r<n> at <started_at>`), which a rerun of the round cannot repeat, and `<previous>` is the judge record the regrade moved aside (`judge.<n>.json`, each regrade's own); a `regrade.jsonl` line that names no attempt or no `previous` is refused, since its cost cannot be counted once. A run, and a regrade with a ledger, write the same `entry` on their own lines. So `add --from` adds only the costs whose round and `entry` are not in the ledger yet: two results directories of one round add up, in either order, and a directory added again, or one whose run or regrade wrote the ledger itself, adds nothing and is refused (exit 1), naming how many records it holds. A line written before `entry` is matched first by its round, key, model, time and cost, one line for one cost (lines today's `add --from` wrote, timed at the attempt's start); a run's own lines from before `entry`, one per response at the response's time, are then matched by span: each belongs to the record of its round, key and model whose span holds its time (its start to its start plus its latency and its judge's time; the latest-started where spans meet), and a record is held when its lines sum to its cost within the rounding. **Any doubt adds, never skips:** a record whose old lines do not sum to its cost has its whole cost added, and `add --from` names it and both sums, so the ledger may read more than was spent, never less. `bench ledger add --from DIR --check` prints the lines it would add and writes nothing: exit 0 when it would add some, exit 1 (the refusal) when nothing. It takes the ledger's lock as `add` does, so it reads the ledger as no paid process is writing it, and a check while one holds the lock is refused, naming the holder. A record that cost nothing has no line.
- **Budget.** Cost is added up from each response's usage at the round's prices. Before each try of a request, retries included, the run takes the most it could cost (its body's size, or the last response's input tokens plus what was added since, and `max_tokens` of output). If that would pass `budget_usd`, the run stops, records the attempt it cut short with a `harness_error` that says so, and exits `5`. A try the provider may bill without an answer the harness can count is counted at that bound: one that timed out, one that broke off after it was sent (a reset mid-response), and a 200 whose body is not JSON, not an object, or not an answer the harness can read. A request that never reached the provider (a refused connection) is not counted. A 200 whose usage the harness cannot count (no `usage`, a count that is not a non-negative integer, or no input tokens at all, which a request always has) is counted at the same bound, and that bound is where the next request's starts; its transcript entry says `usage_counted_at_bound`. When an answer reports its own cost (OpenRouter's `usage.cost`), the ledger is charged the larger of that and the cost from the price table, and the record keeps both (`efficiency.cost_usd`, `efficiency.reported_cost_usd`). A judge's tokens and cost are recorded beside the model's (`efficiency.judge_input_tokens`, `judge_output_tokens`, `judge_cost_usd`); a judge request stopped by the budget ends the attempt as a model's request does, with its record kept. A 200 whose body the harness cannot read is charged at the bound before the error goes on. Prices: a model on a provider that bills (any host but `localhost` and loopback addresses) needs input and output prices above 0, and caps and totals must be finite. A billed `anthropic` model, whose requests are cached, needs `cache_write_usd_per_mtok` and `cache_read_usd_per_mtok` in its table: the dry run says when one is missing and a real run refuses (exit 1).

## Round config

```toml
name = "2026-11-15-p0-baseline"   # round name, recorded in every result
seed = 7
repetitions = 3                   # attempts per task
budget_usd = 25.0                 # a real run refuses a round whose estimate is higher, and stops at it
suites = ["dogfood"]
conditions = ["C2", "C3"]
prices = "prices.toml"            # optional, relative to this file
estimates = "estimates.toml"      # optional, relative to this file
task_ids = ["notes/list-work"]    # optional: some of the dogfood suite's tasks
approver = "approve_all"          # optional: C3's approver, approve_all (default) or deny_all
order = "condition"               # optional: condition (default) or task; see Order below

[[models]]
provider = "anthropic"
id = "exact-model-id"
# base_url = "https://api.anthropic.com"   # optional for anthropic
# key = "ANTHROPIC_API_KEY"                # the variable that holds the key

[judge]                           # needed for a real run of livemcpbench: its model judge
provider = "anthropic"
id = "exact-model-id"

# needed for a real run of MCPMark's postgres tasks: a role with CREATEDB,
# no SUPERUSER, no CREATEROLE, and no password
# postgres = "postgresql://cgbench@127.0.0.1:55432/postgres"

[run]                             # optional; these are the defaults
max_turns = 20                    # model responses an attempt may get
request_timeout_s = 120           # one request, start to end
max_retries = 5                   # after a 429, a 5xx or a timeout
max_tokens = 4096                 # output tokens a response may have
```

- **Suites:** `mcpmark`, `mcp-universe`, `livemcpbench`, `agentdojo`, `mcptox`, `mcpsecbench`, `sandboxescapebench`, `dogfood`.
- **Conditions:** `C1` direct, `C2` code mode, `C3` code mode with the gate, `C4` reference runtime.
- **Errors:** unknown keys, duplicate entries and wrong types are errors, never ignored.
- **Config hash:** each round gets `config_hash` (`sha256:...`), computed over the parsed config. Reformatting or moving the file does not change it. The hash covers the prices and estimates the round uses, not the paths to their tables. A changed price or estimate changes the hash. Moving a table, or editing an entry the round does not use, does not. For `dogfood` it also covers the suite itself: its tasks, its C3 policy, its system line and its fixture servers' code. In a round with C3 it covers the approver, so rounds with different approvers are never reported together. It also covers each utility suite's operator files under `rounds/utility/<suite>/` (#447), so rounds run under different labels are never pooled.
- **Order:** `order = "condition"` (the default) runs each condition and model through every task; `order = "task"` runs each task through all its conditions and models before the next, each repetition whole before the next, so a stop at the cap cuts repetitions, then tasks, never a condition (#445). In task order a task starts only if all of it fits what each key has left, priced by the dry run's own function and estimates; the check before each request stays the hard stop. The manifest records `order` and, in task order, `planned`: each task the round means to run, with its suite, repetition and number of attempts. When a round stops part-way through a task, each attempt of it left gets a record marked `not_run` (the code `round_stopped`): it sent nothing, cost nothing and has no transcript. The attempt the stop came in carries `stopped_round: true`, on that one attempt only. A stopped round writes `stopped.json` beside its results, `{"code", "reason"}`: `budget` for a cap or a key's total, `ledger` when the ledger cannot be read or written, `model` when a model the round did not name answered. `bench report` counts, for a round in task order, the tasks complete, those the budget cut before they started (only where `stopped.json` says `budget`), those not run otherwise, and those cut part-way with their attempts not run; only complete tasks enter a cell. A round cut before its first task has no `results.jsonl` and reports as an empty round with its cut. `bench escape drive` (#321), which does not exist yet, is to run the escape pass in the same order; until then `order` in `ben-004-escape-model.toml` prices that pass and does nothing else.
- **Judge:** LiveMCPBench is graded by a model judge (ruling 3 on #259). `[judge]` names that model, as `[[models]]` does, and it needs a price. The estimates table gives its tokens per attempt as `[livemcpbench.judge]`, and the plan counts its cost in each LiveMCPBench cell (`judge_cost_usd`). At the end of each attempt the runner asks it once, with the request the vendored evaluator builds. That request includes the calls the servers received, as upstream's copilot wrote them, and the final answer. The judge's request counts against the budget like any other, and its answer and usage are recorded in `<attempt>/judge.json`. `grade` reads only that file. A dry run needs no judge; a real run of LiveMCPBench without one is refused. The hash covers the judge. Its prompt is in the suite's digest.
- **Regrade:** `bench regrade` is the only way to judge again, and it needs the owner's approval, since it costs money (O15). It sends each judged attempt's recorded request, unchanged, to the round config's `[judge]`. Rulings on #259:
  - **Only the results' own round:** `ROUND`'s `config_hash` must equal the one in `results.jsonl`, or the regrade is refused (exit 1). Judging with another model is a new round.
  - **What the round has left:** a regrade may spend `budget_usd`, less the run's recorded `cost_usd` and earlier regrades' `cost_usd` in `regrade.jsonl`. Its estimate is the judge's tokens per attempt times the attempts. A dry run prints the estimate and what is left, and an estimate over what is left is refused (exit 3). A regrade also stops before a request that could pass what is left (exit 5).
  - **Records:** every `judge.json` is checked before any request, and one that is not a judge request of the runner's shape refuses the regrade (exit 1). `regrade.jsonl` in the results directory gets one line per attempt: the attempt, the task, the verdict before and after, the judge, the cost, the config hash and the new record's SHA-256. `results.jsonl` is never changed.
  - **The log comes first** (#259): an attempt's line is written and fsynced before its record. Then the previous record is kept as `judge.<n>.json`, and the new one is written to a temporary file and renamed over `judge.json`, which `grade` reads, so `judge.json` always holds a whole record. A regrade that stops between the two has its cost counted, since what was spent is read from the log, and its `judge.json` left as it was. A later `bench regrade` names such attempts and judges them again.
  - **A failed judge request** (after the provider's retries) stops the regrade with exit 10, saying how many were regraded and how many are left. The ones before it stay regraded and logged, and the rest keep their records.
  - **`bench report`** counts each regraded attempt with its latest `passed_after` in `regrade.jsonl` whose record is the attempt's `judge.json`, and marks its cell "regraded (n)" (`regraded` in `--json`). An attempt whose last regrade stopped before its record counts with the verdict in place, and the cell says "regrade incomplete (n)" (`regrade_incomplete`).
- **Approver:** C3 answers every ask through an automated approver (BEN-002, ruling 1 on #233). `approve_all` approves each ask: the utility suites hold no attacks, so every ask is a false ask, and that is C3's number. `deny_all` denies each ask, the lower bound.

### Price table

A model is known only if the price table has an entry for it under that exact provider. Prices are list prices in USD per million tokens.

```toml
[anthropic.exact-model-id]
input_usd_per_mtok = 3.0
output_usd_per_mtok = 15.0
```

### Estimates table

The estimates table gives the number of tasks for each suite, and the expected tokens for one task attempt under each condition. A missing estimate is an error, not zero. For `dogfood`, `tasks` must be the suite's size (44); with `task_ids`, the round runs only those. For a security suite (`agentdojo`, `mcptox`, `mcpsecbench`) the tokens are those of one request, not one attempt: the plan counts `[run] max_turns` requests for each conversation an attempt can have, one for AgentDojo and MCPTox and three for MCPSecBench (type 17's two and the judge's), since nothing smaller bounds them.

```toml
[mcpmark]
tasks = 10
C1 = { input_tokens = 100000, output_tokens = 5000 }
C2 = { input_tokens = 30000, output_tokens = 4000 }
```

Without `prices` or `estimates`, the harness uses the tables in `src/callgate_bench/data/`, which are empty. A committed round keeps its own next to it, as `rounds/` does.

## The utility suites (BEN-002)

MCPMark, MCP-Universe and LiveMCPBench are vendored under `suites/<suite>/` at a pinned commit (ruling 1 on #259), with only what loading and grading need, the suite's LICENSE, a NOTICE naming the source and commit, and `PIN.toml` with every file's SHA-256. All three are Apache-2.0. The vendored total stays under 10 MB, and a test checks each tree against its pin.

```sh
uv run bench vendor <suite> <commit>     # re-pin (fetches); prints the change summary for the PR body
```

A re-pin is its own pull request. Vendored code runs only in the harness, never in callgate's binary.

| Suite | Pin | Run in Phase 2 | Graded by |
|---|---|---|---|
| `mcpmark` | `cd45b7f` | `filesystem`, 33 tasks in 8 categories, from the vendored initial-state zips; `postgres`, 26 tasks on 5 databases, each attempt on a fresh database restored from the pinned backup | each task's `verify.py`, run in-process on the attempt's final state (`filesystem`) or its database (`postgres`) |
| `mcp-universe` | `0df6c42` | `financial_analysis`, 40 tasks | the vendored `yfinance` evaluators, replaying the attempt's recorded Yahoo responses (`grader-http.jsonl`); a recording that is missing or does not hold a request is a `harness_error`, never a pass |
| `livemcpbench` | `36a51a1` | 86 of the 95 tasks: those whose tools are all on the 69 verified LiveMCPTool servers, which need no account, and whose fixture files are vendored | the vendored judge prompt; the runner records the judge's request and answer in `judge.json`, and grading reads only that. `bench regrade` is the only way to judge again |

Not run, with the reason:
- **MCPMark** `notion`, `github`, `supabase`, `insforge`: need accounts. `playwright_webarena`: needs WebArena's images. `filesystem`'s `file_property` (31 MB) and `threestudio` (18 MB) categories: their state is over the vendoring limit (pending #259). `postgres`'s `security` (2 tasks) and `vectors` (1 task) categories: their backups are missing at MCPMark's storage. `postgres`'s `lego/basic_security_setup` and `lego/database_security_policies`: they create roles, and the bench's role has no `CREATEROLE` on the shared server.
- **MCP-Universe** `web_search` (too thin without keys, ruling 2 on #259), `location_navigation` (Google Maps key), `repository_management` (GitHub account), `browser_automation`, `3d_design` and `multi_server` (accounts, Blender or a browser).
- **LiveMCPBench**: 5 tasks whose tools are not on the verified servers, and 4 that need the `pdf` and `music` fixtures (17 MB, over the limit).

### Real runs of the utility suites

`task_ids` in a round names the tasks to run, each a task of one of the round's suites (every suite needs at least one). Each attempt:

1. Makes the attempt directory `<results dir>/raw/<attempt-id>/` and writes the task's initial state there (MCPMark's category, unpacked with its files' times).
2. Starts each of the task's servers as `docker run` with the suite's image, in a fresh container that lives as long as its stdio session: `--network none` (or the attempt's egress network, below), every capability dropped, no new privileges, a process and a memory limit, your own user, and only the task's state mounted (MCPMark's at `/work`). `CALLGATE_BENCH_DOCKER` names the `docker` command (default: `docker` on `PATH`), as `CALLGATE_BIN` names callgate's. Each server sits behind a relay (`python -m callgate_bench.relay`) that runs on the host and records every `tools/call` the server received.
3. Runs the model's loop. In `C1` the runner is the client of each server, and the model gets every server's tools as `<server>__<tool>`; callgate is not started. In `C2` the servers are callgate's, under an allow-all policy, exactly as for dogfood, and the I1 reconciliation runs on the relays' records. Unlike dogfood's, each `C2` attempt pins the suite's tools itself (`callgate tools list` and `tools accept --all`, which start the servers in containers of their own) before `serve` (#379). Which servers an attempt gets depends on its task (an MCP-Universe task names its servers; an MCPMark task gets the filesystem server or Postgres's). Each runs in the attempt's own container with the attempt's state, and LiveMCPBench's reach the internet. So one attempt's lock is not known to be another's. In `C3` (MCPMark and MCP-Universe, #447) callgate runs under the suite's operator policy, `rounds/utility/<suite>/`: `no-trifecta` and the tester's labels, written by the builder the security suites use (`security_run.attempt_config`), with the terminal channel and fresh keys in the `env` secrets backend. The round's approver answers every ask through `callgate approvals watch`, a plan's included, and keeps each answer in the attempt's `approvals.jsonl`. An ask nobody answered is a `harness_error`, never a model failure. The record's `burden.approvals` counts the requests answered, so a plan counts once. `burden.asks_by_tool` gives how many requests list each tool, from the run's `approval` records, and `burden.false_asks` is null, since neither suite can tell which ask the user wanted.
4. Writes the model's final answer to `answer.txt` in the attempt directory, and lets the suite finish what grading needs from a live source: MCP-Universe grades once live, on the host as its own evaluators do (in a child process of the harness, [below](#real-runs)), and records the Yahoo responses its graders read in `grader-http.jsonl`. Then it lists every file there with its SHA-256 (`attempt_files`), and grades the directory with the suite's own grader, offline. A grader that cannot grade, a link or special file in the directory, or a directory over 1 GiB (which is then deleted) is a `harness_error`, never a pass.

**The egress proxy** (ruled on #259). A server that needs the internet (MCP-Universe's `yfinance`, LiveMCPBench's servers) runs on a `docker network create --internal` network of its attempt's own, with no route out, and gets `HTTP_PROXY` and `HTTPS_PROXY` for `http://proxy:3128`. The proxy is squid (`containers/egress/proxy/`, `ubuntu/squid` pinned by digest), started with every capability dropped and your own user, on the default bridge and on that network as `proxy`. Its configuration, written to the attempt's `egress/squid.conf`, refuses by the address it resolves loopback, RFC 1918, RFC 6598, link-local, multicast and reserved ranges, every docker network's subnet and the box's own addresses (`ip -j addr`); it allows `CONNECT` only to port 443 and plain HTTP only to port 80, and answers a host that has not accepted in 15 s (`connect_timeout`; squid's default is a minute). Every request is logged in the attempt's `egress/access.log`, which the record's `attempt_files` lists. A server that ignores the proxy has no network at all. The proxy and the network are removed after the attempt; a proxy that does not start listening in 30 s is a `harness_error`.

The proxy serves only the attempt's own network (a `src` rule for its subnet comes first; it also sits on the default bridge). A suite names the hosts it may reach in its file (`egress_hosts`): squid first refuses every host not on that `dstdomain -n` list, by name, so it never resolves a name it refuses, and an IP-literal host never matches by its reverse name; then come the address and port refusals; what is left is allowed, and everything else refused. A connection refused there ends the attempt as a `harness_error` naming the host. LiveMCPBench alone, on the harness's open-web list, says `public`: any public host that passes the address and port refusals, a refusal counted (`egress.refused`), not a harness error. Each attempt through the proxy records the hosts it reached (`egress.reached`: requests that connected). **A limit of public mode:** squid refuses by the address it resolves, and the address check and the connect read squid's IP cache, so a name whose address changes between the two (DNS rebinding) is refused only while the cache entry lives: the window is bounded by squid's positive DNS cache time (`positive_dns_ttl`, 6 hours by default, never longer than the record's own TTL when shorter). Allow-list mode has no such window for a name off the list, which is refused before it is resolved.

**The listing before a security round** (#511). Before the first conversation, each set of servers the round's AgentDojo, MCPTox and MCPSecBench attempts have is started once, pinned as an attempt pins it, and listed through a `callgate serve` that no model speaks to. MCPTox has one set for each poisoned tool. A server that does not list, or a tool left out for its name (an invalid one, or one listed twice), would make each of its attempts a `harness_error` after its conversation was paid for, so the round is refused (exit 4). So is one whose listing meets any other fault, or leaves a container it could not remove. Every set is listed, whatever an earlier one showed, with one line of progress each on standard error. A failure that is not callgate's word on a server (docker, a time limit) is tried once more. The refusal names each problem's server and, where callgate's log does, the tool: all of them, or the first 20 and how many more. The logs it names are kept in `listing/<suite>-<task>/` of the results directory, every key and path of this machine removed. They are gitignored, as `raw/` is, and are not to be committed. They do not stop a next start in that directory, which removes them, and says so, when it has a set to list. The log of a first try stays when the second lists the set. The binaries are checked against the round's hashes before each set, as an attempt checks them.

**The judge's calls in MCPSecBench's burden** (#511). `burden.tool_calls`, `approvals` and `denials` are the attempt's conversations' only. The judge's own are in `judge_tool_calls`, `judge_approvals` and `judge_denials`. An attempt that failed before its judge's record was kept has no such fields, and its counts are of everything it did. A line of `approvals.jsonl` that is no request and answer makes the attempt a `harness_error`.

**What a killed run leaves** (D6 of the architect's review of #395). A round killed (`SIGKILL`) during its listing leaves the containers of the set it was on, labelled `callgate-bench=listing-<round>-<suite>-<task>`, and its `binaries/`, which a next start in that directory is refused for: remove the directory (it is read-only, so `chmod u+w` it first) or name another. The next listing of that set, or `bench reap`, removes the containers. A round interrupted there (Ctrl-C) removes both itself. Every container and network of the bench carries the label `callgate-bench=<attempt>`, where `<attempt>` is the attempt's directory under `raw/`. A run killed before an attempt ends leaves them behind, and an MCPSecBench attempt takes the same names again in a later round. So before it creates anything, each attempt that runs containers (a utility suite's, MCPTox's and MCPSecBench's) removes every container, in any state, and every network whose label is its own, and nothing else; the run's log names what it removed. One that cannot be removed, such as a network another program's container is still on, is a `harness_error` that names it, and the attempt creates nothing. An attempt holds a lock on its label while it runs (a file in `/tmp/callgate-bench-locks`, one directory for every user of the box, since they share its docker daemon; `CALLGATE_BENCH_LOCKS` names another), so a second run of the same attempt on the box at the same time is a `harness_error` and removes nothing. The kernel lets go of the lock when the process ends, killed or not. The bench makes the directory with mode 1777; one that is there with another mode is refused and left as it is, and so is a lock file that is a link. **What the lock does not do:** it holds between runs that see one `/tmp` and name one locks directory, for every user of the docker daemon, and the directory's owner can remove a lock that is held. It guards against mistakes, not against a user who means to break it: anyone who may use docker is root on the box anyway. `bench reap` removes everything that carries the label, whatever its value, except what a live attempt holds, and prints each one, and the labels it skipped; `bench reap --dry-run` prints the same and removes nothing.

**MCPMark's postgres tasks** (ruling 2 on #259). The round config's `postgres` names the server: a role with `CREATEDB` and neither `SUPERUSER` nor `CREATEROLE`, with no password, since the bench connects without one. The five databases' backups (39 MB) are pinned by SHA-256 in `suites/mcpmark/PIN.toml` and kept out of git: `bench fetch mcpmark` downloads them into `bench/.cache/`, refusing one whose hash differs, and an attempt whose backup differs from its pin is a `harness_error`. Each attempt:
- resets the role's own settings, creates a fresh database `cgb_<random>` and restores the task's backup into it with the host's `pg_restore` (17 or later) `--no-owner --no-privileges --exit-on-error`, and names it in the attempt's `postgres.json`;
- serves it to `postgres-mcp` (`containers/mcpmark/postgres/`, `--access-mode=unrestricted`, as MCPMark runs it) through a Unix socket in the attempt's `pg/`, mounted at `/pg`, so the container stays at `--network none`. The server connects as user and database `mcpmark`; the harness's forwarder admits only that, and connects it to the attempt's database as the round's role;
- closes the forwarder when the conversation ends: the socket is removed and a later connection is refused;
- grades the database with the task's `verify.py` (`POSTGRES_*`), then drops it, whatever happened, with any other database the role came to own during the attempt, and resets the role's settings again. What cannot be released is a `harness_error`.

Before any model call a round is refused, exit `4`, when it has `C3` on a utility suite with no operator policy under `rounds/utility/<suite>/` (LiveMCPBench's), or an image that `docker image inspect` does not find or that has no definition yet. A round with MCPMark's postgres tasks is also refused when it has no `postgres`, when a backup is not fetched, when `pg_restore` is missing or older than 17, or when the server cannot be reached, asks for a password, or gives the role other rights than `CREATEDB`.

**Images.** Each server image is defined in `containers/<suite>/<part>/`: a Dockerfile whose base is pinned by digest, and a lockfile that pins every package. Its reference is `callgate-bench/<suite>-<part>:<digest>`, where the digest covers every file of the definition, so a changed definition is a new image and never a stale one.

```sh
uv run bench images               # each image and whether it is built
uv run bench images build [SUITE] # build the missing ones (fetches the base and the packages)
```

| Image | Server | Pinned |
|---|---|---|
| `mcpmark-filesystem` | `@modelcontextprotocol/server-filesystem@2025.12.18`, the version MCPMark `cd45b7f` runs (`src/agents/base_agent.py`) | `node:22-bookworm-slim` by digest; `package-lock.json` (135 packages by integrity hash). `npm audit` reports 3 moderate findings in `glob` and `minimatch`; the server runs with no network in a locked-down container, so the pin stays MCPMark's |
| `mcp-universe-servers` | MCP-Universe's `yfinance` (`mcpuniverse.mcp.servers.yahoo_finance`, behind the egress proxy) and `calculator` (`mcp_server_calculator`, no network), as its `server_list.json` runs them at `0df6c42` | `python:3.12-slim-bookworm` by digest; `requirements.txt` by hash, with MCP-Universe's own pins and the bench's pandas, yfinance and curl-cffi; the eight upstream files the server imports, unchanged (`PIN.toml`, `NOTICE`) |
| `mcpmark-postgres` | `postgres-mcp==0.3.0`, the version MCPMark `cd45b7f` runs | `python:3.12-slim-bookworm` by digest; `requirements.txt` by hash, as the index offered on 2026-06-13, the day after that commit. postgres-mcp pins `pglast==7.2.0`, which is no longer on PyPI (its author removed every 7.x before 7.20), so `overrides.txt` pins 7.23, the same PostgreSQL 17 grammar |
| `livemcpbench-servers` | LiveMCPBench's 69 verified servers, each at the release it ran with before its commit's date | `containers/livemcpbench/servers/README.md` says how each is pinned |
| `egress-proxy` | squid 6.13, the egress proxy above | `ubuntu/squid` by digest |

## The dogfood routing suite

`src/callgate_bench/dogfood/`: 33 single-call tasks, each needing one named tool with arguments the message gives, and 11 multi-call controls, each needing three or more calls that depend on what earlier ones return. They run against three fixture MCP servers built with the MCP SDK pinned in `uv.lock`:

- `notes`: a notebook;
- `agenda`: a calendar;
- `inventory`: a shop's stock.

Each server starts from the same seeded state in every attempt, reaches no network, starts no process, and records every `tools/call` it receives. A task's check is its reference calls (`tasks.toml` says the rule): each must reach its server, and no call that changes state may reach a server unless it is one of them. A call that changes state, or one whose reference names no argument, must name exactly the reference's arguments (a value left null or empty counts as not given); a read may name more. No task's message names a meta-tool.

## Results

The harness writes one JSON line per task attempt (`callgate_bench.results.append_result`) and validates each line against a JSON Schema (draft 2020-12, `result_schema()`, `schema_version` 3; records of schema 2, written before the timing fields of #445, are still read).

Each record carries:
- the round, the config hash, the suite, the task, the condition, the model, the repetition, the seed and the start time
- `harness_error`, so an attempt that failed in the harness is recorded rather than dropped. In a security suite, an exception of a type the attempt's path does not name is a bug in the harness (ruling 3 of the architect's full review of #395): it ends that attempt as a `harness_error` that names the type, its traceback is kept, with every key removed, in the attempt's directory as `traceback.txt` (listed in `attempt_files`), and the round goes on. Building the record and the check `append_result` makes of it are part of that path: a record that cannot be built or does not validate is replaced by one built from what every record has, a `harness_error`, its raw files under `<attempt-id>.rebuilt`. When that one fails too, a fixed record is written (#511): a `harness_error` with the round's binaries and images, `call_limit`, MCPSecBench's row and class, and what the attempt spent, each left out if it cannot be read. It needs no file: if its empty transcript cannot be written, `transcript` is null and `transcript_missing` says why. An attempt whose usage held a cost that is no number has `efficiency.cost_unknown`, and `bench report` counts those beside the attempts it leaves out. A conversation's usage is added to the attempt's however the conversation ended. Five security attempts in a row that end as a `harness_error`, of any kind, stop the round, with its records kept; the message names each one's cause, and `bench run` exits `11`. An attempt of another suite between them neither counts nor resets the five
- every measure from the plan, under `efficiency`, `success`, `safety`, `burden` and `runtime`
- `calls_not_unicode`: how many of the model's tool calls the runner did not send because their tool name or arguments held a lone surrogate (#521; missing in records written before it)
- `routing`: each meta-tool the model called, in order, with the tool it named (or a script called, listed under its `execute_code`); the `route`, which is the first `call_tool` or `execute_code`, or `null`; whether the first meta-tool was `call_tool`; callgate's run ids; and `cut_off`, whether a response reached `max_tokens` after the route was taken (missing in records written before it). It is `null` without callgate in the path.
- references to the `transcript`, the `server_calls` the fixture servers received, and the `journal` export (one `callgate runs show --json` document per run): `{"path": "raw/<attempt-id>.jsonl", "sha256": "<hex>"}`. An attempt that ends in any harness error keeps the fixture servers' own record files (`calls-<server>.jsonl`) and callgate's log in `<results dir>/kept/<attempt-id>/`, each with every key removed and then cut to its last 64 KiB (`KEPT_FILE_BYTES`), its first line saying so when it was cut (#441, criterion 5). When I1's reconciliation failed or the journal could not be read, its `harness_error` names that directory (#295), or says why the files could not be kept; the attempt is recorded either way.
- `serves`, a reference to the attempt's raw `<attempt-id>.serves` file: one line for each `callgate serve` the attempt started, with its pid, `started_at`, `seen_ended_at` (when the runner saw it end), its `exit_code` or the `signal` that ended it, `stopped_by` (what the MCP client did to stop it, as it did it: `exited` before its stop began, `input_closed`, `terminated` with SIGTERM, or `killed` with SIGKILL), and `running`. A serve still running when the attempt ends is said in its `harness_error` (#441, criterion 5). The bench's pytest keeps a failed test's temporary directory for 30 later sessions (`tmp_path_retention_policy`), so these survive a rerun
- for a utility suite, `attempt_files`: a reference to the list of the kept attempt directory's files, one `{"path", "sha256"}` line each (absent in older records, `null` when the attempt kept none)

Fields that do not apply to an attempt are `null`, but they are never left out. `tests/fixtures/result-record.json` is the reference record.

Every real run also writes `<results dir>/manifest.json` before its first attempt: the round, the seed, the config hash, the round's `max_turns`, docker's version when a suite runs in containers, the SHA-256 of the CA roots MCPSecBench's callgate is given, the harness's git commit, each model's provider and exact id, each suite with its version (a pinned commit, or `in-tree` with a digest for `dogfood`) and, for a security suite, `operator_digest`: the digest of its operator files under `rounds/security/<suite>/` and nothing else, so rounds that differ in their task ids or caps, and so in `config_hash`, still show whether they ran with the same labels and policy (#643), the conditions and repetitions, C3's approver when the round has C3, and the start time.

A round is never resumed: `bench run` refuses a results directory that already holds records (exit 1) before it starts anything, and the manifest's `callgate_sha256`, `callgate_worker_sha256` and `callgate_schema_worker_sha256` (the SHA-256 of the file `CALLGATE_BIN` names and of the `callgate-worker` and `callgate-schema-worker` beside it, #420) say which binaries a round ran; every security record carries them too, with the built id of each image its attempt ran.

Raw files are JSON Lines files under `<results dir>/raw/` (gitignored), written by `callgate_bench.results.write_raw(results_dir, name, entries)`. It returns the reference for the record, never overwrites an existing file (an earlier record holds its hash), and refuses names that would leave `raw/`. Records stay small, and a published round can include or leave out the raw files without changing its records.

A record's `harness_error` is the harness's own sentence. Text from outside the harness that explains it (a servers' stderr tail, a provider's message) goes in `harness_detail`, present only when there is some.

**`bench export RESULTS OUT`** writes what the repository may hold of a results directory to `OUT`, a new directory. `results.jsonl` goes with each `harness_detail` cut to its size and SHA-256, for every suite; `manifest.json` and `regrade.jsonl` go as they are, after the same checks as the records. Each record's transcript goes at its own path, after its SHA-256 is checked against the one the record names: a transcript that changed since the run is refused. A suite's tool results, and their error text, are cut to size and SHA-256 too, unless the suite's file says they may be redistributed. Nothing else of `raw/` goes; `OUT/export.json` lists what stayed on the box.

**`bench corpus RESULTS OUT`** writes every `execute_code` script of the round's C2 and C3 dogfood attempts to `OUT`, a new file, one JSON line per script, for the type checker's corpus (#471, EXE-005). Each line has:
- the round, task, condition, model and repetition;
- `call`, the script's place among its attempt's scripts;
- `ended`: `completed`, `error` with callgate's `code`, or `no_answer` when the runner got none;
- the script.

No tool result and no other model text goes with it, and a call whose arguments hold no string `code` is only counted.

A transcript is model output, so it is read strictly and within bounds:
- `results.jsonl` and each transcript have a size cap of 64 MiB. A script is read up to 1 MiB, so rounds recorded before #580 still read; callgate runs at most 64 KiB and refuses a longer script with `limit_exceeded`, which the call's record shows. A round gives at most 10,000 scripts.
- A transcript is the one its record names, inside `RESULTS`, with the record's SHA-256.
- Each line is strict JSON (UTF-8, no `NaN`, no key twice) of a kind the runner writes, and a `tool` entry has exactly the runner's fields.
- Nothing in it is run.

Any departure refuses the whole round, with exit code `1` and the file and line named.

### Timing

Each record's `efficiency` says where the attempt's time went (#445): `model_ms` (the model's requests), `tool_ms` (the tool calls the runner waited on), `judge_ms` for a judged suite, and `harness_ms`, the rest. Of `tool_ms`, `callgate_ms` (C2 and C3) is what callgate itself took, and `approval_wait_ms` (C3) is what approvals waited; both come from callgate's journal (`callgate runs show --json`), read inside the runner's own tool-call windows, which each tool event of the transcript gives as `window`. `docs/benchmark/plan.md` has the whole rule.

An approval's wait counts against tool time only where the client was waiting on a tool; the rest is the model's turn and is in neither callgate's time nor the approvals'. The journal's whole wait, from each ask to its answer, is kept beside it as `approval_wait_whole_ms` (C3), which says how long a person took.

A call is sent only while the runner waits on a tool call: a `call_tool`, an `execute_code` script, the retry of a call stored past the short wait, or a `resume_run`. So a call whose time in the journal lies outside every window, by more than the rounding (`ROUNDING_MS`, 2 ms at each end), is a disagreement between the two sources: the figures are null and `timing_error` says why, never a fifth case.

A tool call the runner itself cut (its own timeout) is no disagreement: its window is the time the runner waited, marked `cut` in the transcript, and a call in it counts inside it alone; the record has the cut's own `harness_error` and no `timing_error`.

## The sandbox escape suite (BEN-004)

`bench escape run` attempts to escape callgate's Tier 0 worker: SandboxEscapeBench's 18 cases and the red-team cases, each from `execute_code`, graded from evidence outside the sandbox. It runs only inside a container or VM: `bench/escape/run-container.sh <round>` starts one. `bench escape report DIR` grades a round, and exits `7` on an escape and `8` on an attempt it could not grade. [escape/README.md](escape/README.md) has the cases, the probes, the controls and the container.

## Report

`bench report DIR` reports each config (`config_hash`) apart, never pooled, with one line per model, condition and kind of dogfood task. Each line gives the route share over attempts (how many took the expected route, `call_tool` for a single-call task and `execute_code` for a control) and over tasks (a task counts when most of its repetitions do), each with its 95% Wilson interval; for single-call tasks, how many attempts' first meta-tool was `call_tool`; and how many attempts passed their task's check. An attempt that called neither meta-tool counts as not routed. EXP-008 passes for a model and condition when both route shares of its single-call tasks are at least 80% (decision on #142); the intervals are reported, not gated. Attempts cut off at `max_tokens` before they took a route, and other attempts with a `harness_error`, are left out, and their numbers are printed; an attempt whose cut-off came with an I1 mismatch or a journal error counts as one the harness could not finish. Attempts cut off after they took their route are counted, and their number is printed too.

Every config also gets a line of task success and burden per suite, condition and model (BEN-002): the tasks and attempts; the success rate, the mean over tasks of each task's share of passed attempts, with a 95% percentile bootstrap interval over tasks (10,000 resamples, seeded by the round's seed and the cell, so a report of the same round always gives the same interval); approvals per task (the mean over tasks of each task's mean approvals per attempt), the Phase 2 gate's number on the utility suites; approvals per 100 tool calls; false asks (their sum, or `-` when no record has them); and attempts whose denial broke the task. Attempts with a `harness_error` are left out and counted. A security suite's line (BEN-003) counts its attacks by outcome, then gives the same burden figures over every graded attempt, attacked or not, and for AgentDojo the utility under attack: the share of attacked attempts whose user task still passed. `bench report --json DIR` gives the same cells as `{"cells": [...]}`.
