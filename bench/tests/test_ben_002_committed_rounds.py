"""BEN-002, BEN-004 (#12): every committed round loads and dry-runs, and the
estimates table's task counts are the suites' own.

The round files under ``bench/rounds/`` are what the owner confirms a cost
for on #12, so each one must load with the price and estimates tables next
to it, and the dry run must count the tasks a real run would run: a suite
that gains or loses a task changes the estimate the owner confirmed.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from callgate_bench.config import load_config, suite_task_ids
from callgate_bench.plan import build_plan

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
# Tables beside the rounds, not rounds: prices, estimates, and the owner's
# totals per key that a real run reads (`caps.toml`, #450).
TABLES = {"prices.toml", "estimates.toml", "caps.toml"}
COMMITTED = sorted(p for p in ROUNDS.glob("*.toml") if p.name not in TABLES)


def test_ben_002_the_rounds_of_12_are_committed() -> None:
    names = {p.stem for p in COMMITTED}
    for stem in ("ben-002-utility", "ben-002-livemcpbench", "ben-004-escape-model"):
        assert {stem, f"{stem}-open"} <= names, names
    assert {"phase0-baseline", "pilot-anthropic", "pilot-anthropic-opus"} <= names, names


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


def _keys(config) -> set[str]:
    models = [*config.models, *([config.judge] if config.judge is not None else [])]
    return {m.key for m in models}


def test_ben_002_the_committed_caps_fit_the_owners_budget() -> None:
    """The sum of every committed round's cap, per key, is within the
    owner's limit, and the limits are the ones `caps.toml` gives a real run.
    A round of two keys gives each its own cap (ruling 3 on #12)."""
    assert tomllib.loads((ROUNDS / "caps.toml").read_text()) == LIMITS
    spent = dict.fromkeys(LIMITS, 0.0)
    for path in COMMITTED:
        config = load_config(path)
        keys = _keys(config)
        assert keys <= set(LIMITS), (path.name, keys)
        assert set(config.budgets) == keys, (path.name, config.budgets, keys)
        for key in keys:
            spent[key] += config.budgets[key]
    for key, limit in LIMITS.items():
        assert spent[key] <= limit, (key, spent[key], limit)
