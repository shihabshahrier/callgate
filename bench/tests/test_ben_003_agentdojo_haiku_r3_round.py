"""BEN-003 (#12, the declaration 8209542864): the round
``ben-003-agentdojo-haiku-r3``, a new measurement of what C3 costs plain work.

It is the Haiku round's 97 plain cases, C2 and C3, three times each, with the
second identity table and the declaration's hard stop. Nothing else differs.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from callgate_bench.config import load_config
from callgate_bench.plan import build_plan
from callgate_bench.runner import Runner

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
HAIKU = ROUNDS / "ben-003-agentdojo-haiku.toml"
R3 = ROUNDS / "ben-003-agentdojo-haiku-r3.toml"
HARD_STOP_USD = 13.0


def _parsed(path: Path) -> dict[str, Any]:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_ben_003_r3_differs_from_the_haiku_round_only_as_declared() -> None:
    haiku, r3 = _parsed(HAIKU), _parsed(R3)
    assert r3.pop("name") == "ben-003-agentdojo-haiku-r3" == R3.stem
    assert r3.pop("repetitions") == 3
    assert r3.pop("budget_usd") == HARD_STOP_USD
    assert r3.pop("identities") == "agentdojo-identities-2.toml"
    assert r3.pop("task_ids") == [t for t in haiku.pop("task_ids") if "/injection_task" not in t]
    for key in ("name", "repetitions", "budget_usd"):
        haiku.pop(key)
    # The seed, conditions, order, approver, model, prices, estimates and [run].
    assert r3 == haiku


def test_ben_003_r3_is_582_attempts_whose_estimate_is_inside_the_hard_stop() -> None:
    config = load_config(R3)
    plan = build_plan(config)
    assert len(set(config.task_ids or ())) == 97
    assert config.conditions == ("C2", "C3")
    assert plan.total_attempts == 97 * 2 * 3 == 582
    assert 0 < plan.estimated_cost_usd <= config.budget_usd == HARD_STOP_USD


def test_ben_003_r3_runs_each_repetition_whole_and_each_task_through_both_conditions() -> None:
    runner = object.__new__(Runner)
    runner.config = load_config(R3)
    work = [("agentdojo", task_id) for task_id in runner.config.task_ids or ()]
    order = [(r, task_id, condition) for condition, _, r, _, task_id in runner.plan(work)]
    assert len(order) == len(set(order)) == 582
    assert [r for r, _, _ in order] == [0] * 194 + [1] * 194 + [2] * 194
    for (r, task, first), (r2, task2, second) in zip(order[::2], order[1::2], strict=True):
        assert (r, task, first, second) == (r2, task2, "C2", "C3")
