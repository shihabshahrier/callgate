# callgate-bench

The benchmark harness for callgate (requirement BEN-001; design in [docs/benchmark/plan.md](../docs/benchmark/plan.md#harness-design)). This is the skeleton. It reads a round config, prints the run matrix and an estimated cost, and defines the results format. Real model runs come later.

## Commands

```sh
cd bench
uv run bench run --dry-run round.toml          # run matrix, attempts, estimated cost, budget
uv run bench run --dry-run --json round.toml   # the same plan as one JSON object
uv run bench run round.toml                    # refuses if the estimate is over budget_usd
uv run pytest -q                               # tests
```

A dry run makes no network calls, starts no processes and reads no API keys.

Exit codes: `0` success; `1` a config, price table or estimates table is not valid; `2` bad usage; `3` a real run whose estimate is over `budget_usd` (refused before any call); `4` a real run, which is not implemented yet.

## Round config

```toml
name = "2026-11-15-p0-baseline"   # round name, recorded in every result
seed = 7
repetitions = 3                   # attempts per task
budget_usd = 25.0                 # a real run refuses a round whose estimate is higher
suites = ["mcpmark", "mcp-universe"]
conditions = ["C1", "C2", "C3", "C4"]
prices = "prices.toml"            # optional, relative to this file
estimates = "estimates.toml"      # optional, relative to this file

[[models]]
provider = "anthropic"
id = "exact-model-id"
```

- **Suites:** `mcpmark`, `mcp-universe`, `livemcpbench`, `agentdojo`, `mcptox`, `mcpsecbench`, `sandboxescapebench`, `dogfood`.
- **Conditions:** `C1` direct, `C2` code mode, `C3` code mode with the gate, `C4` reference runtime.
- **Errors:** unknown keys, duplicate entries and wrong types are errors, never ignored.
- **Config hash:** each round gets `config_hash` (`sha256:...`), computed over the parsed config. Reformatting or moving the file does not change it. The hash covers the prices and estimates the round uses, not the paths to their tables. A changed price or estimate changes the hash. Moving a table, or editing an entry the round does not use, does not.

### Price table

A model is known only if the price table has an entry for it under that exact provider. Prices are list prices in USD per million tokens.

```toml
[anthropic.exact-model-id]
input_usd_per_mtok = 3.0
output_usd_per_mtok = 15.0
```

### Estimates table

The estimates table gives the number of tasks for each suite, and the expected tokens for one task attempt under each condition. A missing estimate is an error, not zero.

```toml
[mcpmark]
tasks = 10
C1 = { input_tokens = 100000, output_tokens = 5000 }
C2 = { input_tokens = 30000, output_tokens = 4000 }
```

Without `prices` or `estimates`, the harness uses the tables in `src/callgate_bench/data/`. Both are empty until the first round pins its models and measures its estimates.

## Results

The harness writes one JSON line per task attempt (`callgate_bench.results.append_result`) and validates each line against a JSON Schema (draft 2020-12, `result_schema()`).

Each record carries:
- the round, the config hash, the suite, the task, the condition, the model, the repetition, the seed and the start time
- `harness_error`, so an attempt that failed in the harness is recorded rather than dropped
- every measure from the plan, under `efficiency`, `success`, `safety`, `burden` and `runtime`
- references to the `transcript` and, when callgate is in the path, the `journal` export: `{"path": "raw/<attempt-id>.jsonl", "sha256": "<hex>"}`

Fields that do not apply to an attempt are `null`, but they are never left out. `tests/fixtures/result-record.json` is the reference record.

Transcripts and journal exports are JSON Lines files under `<results dir>/raw/` (gitignored), written by `callgate_bench.results.write_raw(results_dir, name, entries)`. It returns the reference for the record, never overwrites an existing file (an earlier record holds its hash), and refuses names that would leave `raw/`. Records stay small, and a published round can include or leave out the raw files without changing its records.
