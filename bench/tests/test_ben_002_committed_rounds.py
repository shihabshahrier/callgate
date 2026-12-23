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
TABLES = {"prices.toml", "estimates.toml"}
COMMITTED = sorted(p for p in ROUNDS.glob("*.toml") if p.name not in TABLES)


def test_ben_002_the_rounds_of_12_are_committed() -> None:
    names = {p.stem for p in COMMITTED}
    for stem in (
        "phase0-baseline",
        "ben-002-utility",
        "ben-002-livemcpbench",
        "ben-004-escape-model",
    ):
        assert {stem, f"{stem}-open"} <= names, names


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
