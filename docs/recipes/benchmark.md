# Running the benchmark

The job: measure for yourself what code mode and the gate cost and save, on the tasks and models you care about.

callgate-bench, the harness in the repository's `bench/` directory, runs task suites under several conditions (direct tool calls, code mode, code mode with callgate) and models, and reports how often each task succeeded and what it took. `callgate bench` starts it against the callgate you run. The published rounds, and how to rebuild every table, are in the [benchmark report](../benchmark/report.md).

## Plan a round

The harness is not in the installed package. It needs a clone of the repository, and [uv](https://docs.astral.sh/uv/), which makes the harness's environment from its lock file:

<!-- recipe: not run: it needs a clone of the repository and uv; the harness's own tests run it -->
```sh
git clone https://github.com/shihabshahrier/callgate.git
cd callgate
callgate bench run --dry-run bench/rounds/phase1-routing.toml
```

A dry run prints the run matrix (each task, condition, model and repetition), the attempts, the estimated cost and the budget. It calls no model, starts no process and reads no key. `--json` gives the same plan as one document. `bench/rounds/` holds the committed rounds.

## Run it

A real round calls models, and that costs money: read the dry run's estimate first. Put each provider's key in `~/.config/callgate-bench/keys.env`, such as `ANTHROPIC_API_KEY=<key>`, readable only by you (`chmod 600`). callgate never reads it; the harness gives keys to the model client only, never to callgate.

<!-- recipe: not run: it calls models, which needs a key and costs money -->
```sh
callgate bench run --results results/routing bench/rounds/phase1-routing.toml
callgate bench report results/routing
```

`report` reads only the results directory. The harness's own [README](../../bench/README.md) has every command, the suites, the exit codes and what a round may cost.
