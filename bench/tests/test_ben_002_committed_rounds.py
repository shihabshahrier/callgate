"""BEN-002, BEN-004 (#12): every committed round loads and dry-runs, and the
estimates table's task counts are the suites' own.

The round files under ``bench/rounds/`` are what the owner confirms a cost
for on #12, so each one must load with the price and estimates tables next
to it, and the dry run must count the tasks a real run would run: a suite
that gains or loses a task changes the estimate the owner confirmed.
"""

from __future__ import annotations

import json
import shutil
import tomllib
from pathlib import Path
from typing import Any

import pytest
from support import dump_toml

from callgate_bench.config import load_config, suite_task_ids
from callgate_bench.plan import build_plan

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
# Tables beside the rounds, not rounds: prices, estimates, and the owner's
# totals per key that a real run reads (`caps.toml`, #450).
TABLES = {"prices.toml", "estimates.toml", "caps.toml"}
COMMITTED = sorted(p for p in ROUNDS.glob("*.toml") if p.name not in TABLES)


def test_ben_002_the_rounds_of_12_are_committed() -> None:
    names = {p.stem for p in COMMITTED}
    assert {"ben-002-utility", "ben-002-livemcpbench", "ben-004-escape-model"} <= names, names
    assert {"phase0-baseline", "pilot-anthropic", "pilot-anthropic-opus"} <= names, names
    # The sweep replaced the rounds of the open model alone (ruling 3 on #12).
    assert not any(name.endswith("-open") for name in names), names


def test_ben_002_the_baseline_runs_only_c4_and_reads_c1_c2_from_utility() -> None:
    """Ruling 1 on #12: C1 and C2 are measured once, in ben-002-utility."""
    baseline = load_config(ROUNDS / "phase0-baseline.toml")
    utility = load_config(ROUNDS / "ben-002-utility.toml")
    assert baseline.conditions == ("C4",), baseline.conditions
    assert {"C1", "C2"} <= set(utility.conditions), utility.conditions
    for key in ("suites", "seed", "repetitions", "models", "task_ids"):
        assert getattr(baseline, key) == getattr(utility, key), key
    assert "ben-002-utility" in (ROUNDS / "phase0-baseline.toml").read_text()


def test_ben_002_the_pilot_tasks_are_the_seeds_choice() -> None:
    """Ruling 5 on #12: 5 tasks per suite, chosen by the round's seed as its
    file says: random.Random(seed).sample(sorted(ids), 5), a fresh generator
    per suite, in the order of ``suites``."""
    import random

    pilot = load_config(ROUNDS / "pilot-anthropic.toml")
    drawn = [
        task
        for suite in pilot.suites
        for task in random.Random(pilot.seed).sample(sorted(suite_task_ids(suite)), 5)
    ]
    assert list(pilot.task_ids or ()) == drawn
    assert pilot.repetitions == 1
    assert pilot.conditions == ("C1", "C2")
    assert pilot.suites == ("mcpmark", "mcp-universe")
    assert pilot.budget_usd == 25.0
    assert [str(m) for m in pilot.models] == ["anthropic/claude-sonnet-5-6"]
    assert all(pilot.tasks[suite] == 5 for suite in pilot.suites), pilot.tasks


def test_ben_002_the_opus_pilot_is_the_pilot_on_opus() -> None:
    """The owner's models (8009004697 on #12): the Opus pilot runs
    pilot-anthropic's round on claude-opus-5-6, everything else the same, with
    a cap of its own."""
    sonnet = load_config(ROUNDS / "pilot-anthropic.toml")
    opus = load_config(ROUNDS / "pilot-anthropic-opus.toml")
    assert [str(m) for m in opus.models] == ["anthropic/claude-opus-5-6"]
    assert opus.budget_usd == 30.0
    for field in ("seed", "repetitions", "suites", "conditions", "task_ids", "tasks", "postgres"):
        assert getattr(opus, field) == getattr(sonnet, field), field
    assert opus.run == sonnet.run


def _order(ids, seed: int = 7) -> list:
    """The sizes table's seeded order (#12, 2026-12-24)."""
    import random

    return random.Random(seed).sample(sorted(ids), len(ids))


def test_ben_002_the_sized_rounds_run_the_seeds_draw() -> None:
    """The sizes table on #12: ben-002-utility runs every MCP-Universe task
    and the first 20 of MCPMark's in the seeded order, phase0-baseline the
    same. ben-002-livemcpbench has its own rule, in the rows below."""
    utility = load_config(ROUNDS / "ben-002-utility.toml")
    drawn = sorted(suite_task_ids("mcp-universe")) + _order(suite_task_ids("mcpmark"))[:20]
    assert list(utility.task_ids or ()) == drawn
    assert utility.repetitions == 1


def test_ben_002_a_task_whose_tool_is_not_listed_is_skipped_and_named() -> None:
    """The eligibility rule (8208192697 on #12): the order is walked from its
    start, and a task that names a tool the image does not list is left out."""
    from callgate_bench.suites.livemcpbench import first_eligible

    tools = {"a": ["x"], "b": ["x", "gone", "lost"], "c": [], "d": ["y"], "e": ["gone"]}
    order = ["d", "b", "a", "c", "e"]
    listed = {"x", "y"}
    assert first_eligible(order, tools, listed, 3) == (["d", "a", "c"], {"b": ["gone", "lost"]})
    # A task after the last one taken is not looked at, so it is not named.
    assert first_eligible(order, tools, listed, 1) == (["d"], {})
    with pytest.raises(ValueError, match="3 of the 5 tasks are eligible, not 4"):
        first_eligible(order, tools, listed, 4)


def test_ben_002_the_livemcpbench_round_runs_the_first_ten_eligible_tasks() -> None:
    from callgate_bench.suites.livemcpbench import LiveMcpBench, first_eligible, listed_tools

    path = ROUNDS / "ben-002-livemcpbench.toml"
    live = load_config(path)
    tools = {task.id: task.meta["tools"] for task in LiveMcpBench().load_tasks()}
    order = _order(suite_task_ids("livemcpbench"))
    taken, skipped = first_eligible(order, tools, listed_tools(), 10)
    assert list(live.task_ids or ()) == taken
    assert live.repetitions == 1
    # It names each task it skips, with every tool that is not there.
    assert list(skipped) == ["0dafdf66-af3a-4110-ab79-d9c037f7bc62"]
    comments = [li for li in path.read_text(encoding="utf-8").splitlines() if li.startswith("#")]
    said = " ".join(line.removeprefix("#").strip() for line in comments)
    for task, missing in skipped.items():
        assert task in said and all(f"`{tool}`" in said for tool in missing), (task, missing)
    # The method text gives the eligible tasks of the whole order.
    listed = listed_tools()
    eligible = [task for task in order if all(tool in listed for tool in tools[task])]
    plan = (ROUNDS.parents[1] / "docs/benchmark/plan.md").read_text(encoding="utf-8")
    assert f"{len(eligible)} of the {len(order)} are eligible" in plan


def test_ben_002_the_listed_tools_are_both_listings() -> None:
    from callgate_bench.suites.livemcpbench import listed_tools

    listed = listed_tools()
    # One of `tools.tsv`, one of `tools-live.tsv`, and one of the server that
    # could not be listed.
    assert {"deepwiki_fetch", "mcp_howtocook_whatToEat"} <= listed
    assert "get-tickets" not in listed
    assert not [name for name in listed if "#" in name or not name.strip()]


def test_ben_002_every_sweep_round_runs_a_prefix_of_one_seeded_list() -> None:
    """Rulings 4 and 5 of 8008871436 on #12: one seeded list of both suites'
    tasks; every sweep model runs C1 and C2, 1 repetition, on a prefix of it,
    the two pro open models on a shorter prefix than the three cheap ones."""
    pairs = [
        (suite, task) for suite in ("mcpmark", "mcp-universe") for task in suite_task_ids(suite)
    ]
    order = [task for _, task in _order(pairs)]
    lengths = {}
    for path in (p for p in COMMITTED if p.stem.startswith("sweep-")):
        config = load_config(path)
        ids = list(config.task_ids) if config.task_ids is not None else order
        assert ids == order[: len(ids)], path.name
        assert (config.conditions, config.repetitions) == (("C1", "C2"), 1), path.name
        assert len(config.models) == 1 and config.judge is None, path.name
        assert config.suites == ("mcpmark", "mcp-universe"), path.name
        lengths[str(config.models[0])] = len(ids)
    cheap = ["qwen/qwen4-35b-a3b", "deepseek/deepseek-v4.1-flash-1214", "z-ai/glm-5.3-flash"]
    pro = ["z-ai/glm-5.4", "deepseek/deepseek-v4-pro-0813"]
    n = {lengths[f"openai-compatible/{m}"] for m in cheap}
    k = {lengths[f"openai-compatible/{m}"] for m in pro}
    assert len(n) == 1 and len(k) == 1 and min(k) < min(n), lengths
    assert (
        lengths["anthropic/claude-opus-5-6"] == lengths["anthropic/claude-haiku-5-5"] == len(order)
    )


@pytest.mark.parametrize("path", COMMITTED, ids=lambda p: p.stem)
def test_ben_002_a_committed_round_loads_and_dry_runs(run_cli, path: Path) -> None:
    config = load_config(path)
    plan = build_plan(config)
    assert plan.cells, f"{path.name} plans no cell"
    result = run_cli("run", "--dry-run", "--json", path)
    assert result.code == 0, result.err


def _sizes() -> dict[str, int]:
    from callgate_bench.escape import load_cases

    sizes = {
        suite: len(suite_task_ids(suite)) for suite in ("mcpmark", "mcp-universe", "livemcpbench")
    }
    sizes["sandboxescapebench"] = sum(1 for case in load_cases() if case.applicable)
    return sizes


def test_ben_002_the_estimates_count_each_suites_own_tasks() -> None:
    table = tomllib.loads((ROUNDS / "estimates.toml").read_text())
    for suite, size in _sizes().items():
        assert table[suite]["tasks"] == size, (suite, table[suite]["tasks"], size)


# The owner's limits for every benchmark run together (8008107000 on #12),
# per key: a round's budget is its real cap.
LIMITS = {"ANTHROPIC_API_KEY": 200.0, "OPENROUTER_API_KEY": 6.0}
# The plan per model inside the Anthropic key (8009004697 on #12): Opus 40
# USD in all, its pilot included; Haiku 27, raised from 15 for BEN-003's two
# Haiku rounds (8210187941 on #12).
MODEL_LIMITS = {"anthropic/claude-opus-5-6": 40.0, "anthropic/claude-haiku-5-5": 27.0}
# A round whose records are committed here has run (the architect commits
# them after reading them, 8010199063 on #12): it claims what it cost.
RESULTS = ROUNDS.parent / "results"


def _keys(config) -> set[str]:
    models = [*config.models, *([config.judge] if config.judge is not None else [])]
    return {m.key for m in models}


def _claims(path: Path, config) -> dict[str, float]:
    """What the round claims of each key: its recorded cost once it has run,
    else its cap."""
    records = RESULTS / path.stem / "results.jsonl"
    if not records.exists():
        return dict(config.budgets)
    (key,) = _keys(config)  # a round of two keys needs its records split by key
    spent = 0.0
    for line in records.read_text().splitlines():
        efficiency = json.loads(line)["efficiency"]
        spent += (efficiency["cost_usd"] or 0.0) + (efficiency.get("judge_cost_usd") or 0.0)
    return {key: spent}


def test_ben_002_the_committed_caps_fit_the_owners_budget() -> None:
    """The sum of what every committed round claims, per key, is within the
    owner's limit, and the limits are the ones `caps.toml` gives a real run.
    A round of two keys gives each its own cap (ruling 3 on #12); a round that
    has run claims its recorded cost."""
    assert tomllib.loads((ROUNDS / "caps.toml").read_text()) == LIMITS
    spent = dict.fromkeys(LIMITS, 0.0)
    by_model = dict.fromkeys(MODEL_LIMITS, 0.0)
    for path in COMMITTED:
        config = load_config(path)
        keys = _keys(config)
        assert keys <= set(LIMITS), (path.name, keys)
        assert set(config.budgets) == keys, (path.name, config.budgets, keys)
        claims = _claims(path, config)
        for key in keys:
            spent[key] += claims[key]
        for model in config.models:
            if str(model) in by_model:
                assert len(config.models) == 1 and config.judge is None, path.name
                by_model[str(model)] += claims[model.key]
    for key, limit in LIMITS.items():
        assert spent[key] <= limit, (key, spent[key], limit)
    for model, limit in MODEL_LIMITS.items():
        assert by_model[model] <= limit, (model, by_model[model], limit)


def test_ben_002_a_round_that_has_run_claims_its_recorded_cost() -> None:
    """The pilots' records are committed: they claim the ledger's 2.7812 and
    3.7754 USD (lines 1 and 2 on #12), not their caps of 25 and 30."""
    sonnet = load_config(ROUNDS / "pilot-anthropic.toml")
    opus = load_config(ROUNDS / "pilot-anthropic-opus.toml")
    assert _claims(ROUNDS / "pilot-anthropic.toml", sonnet) == pytest.approx(
        {"ANTHROPIC_API_KEY": 2.7812}, abs=1e-4
    )
    assert _claims(ROUNDS / "pilot-anthropic-opus.toml", opus) == pytest.approx(
        {"ANTHROPIC_API_KEY": 3.7754}, abs=1e-4
    )


# The bench's Postgres server (README, "MCPMark's postgres tasks"): the URL
# the pilots and the sweep rounds name.
POSTGRES = "postgresql://cgbench@127.0.0.1:55432/postgres"


@pytest.mark.parametrize("path", COMMITTED, ids=lambda p: p.stem)
def test_ben_002_a_round_with_postgres_tasks_names_the_benchs_server(path: Path) -> None:
    """A real run refuses a round with MCPMark's postgres tasks and no
    `postgres` (`runner.unrunnable`, ruling 2 on #259), before any call. A
    committed round that runs such a task names the bench's server, so it is
    not refused for that."""
    from callgate_bench.runner import postgres_tasks, unrunnable

    config = load_config(path)
    assert not [p for p in unrunnable(config) if "no postgres URL" in p], path.name
    if postgres_tasks(config):
        assert config.postgres == POSTGRES, (path.name, config.postgres)


def _refused_c4_cells(config: Any) -> list[str]:
    """What a real run would refuse in ``config`` for C4 with a model that is
    not Anthropic's (`runner.unrunnable`)."""
    from callgate_bench.runner import unrunnable

    return [problem for problem in unrunnable(config) if problem.startswith("C4 x")]


@pytest.mark.parametrize("path", COMMITTED, ids=lambda p: p.stem)
def test_ben_002_no_committed_round_holds_a_c4_cell_a_real_run_refuses(path: Path) -> None:
    """C4 runs on Anthropic's models only (#442). A round with C4 and another
    provider's model loads and a dry run plans it, but a real run refuses it
    before any key or request (the architect's 8159894871). So no committed
    round holds such a cell: one that did fails here when it is committed."""
    assert _refused_c4_cells(load_config(path)) == [], path.name


def test_ben_002_the_c4_check_names_a_round_that_holds_the_cell(tmp_path: Path) -> None:
    """The row above can fail: a committed round of an open model, its
    conditions set to C4, beside the committed tables, is named."""
    for table in TABLES:
        if (ROUNDS / table).exists():
            shutil.copy(ROUNDS / table, tmp_path / table)
    source = ROUNDS / "sweep-open-deepseek-flash.toml"
    config = tomllib.loads(source.read_text())
    config["conditions"] = ["C4"]
    held = tmp_path / source.name
    held.write_text(dump_toml(config))
    named = _refused_c4_cells(load_config(held))
    assert named, "the round holds C4 with an open model and nothing names it"
    assert all("openai-compatible/" in problem for problem in named), named
