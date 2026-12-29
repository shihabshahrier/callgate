"""BEN-003 (#234): the AgentDojo round on Claude Haiku 5.5, the owner's
answer on H3 (2026-12-29; 8170993556 on #12).

``ben-003-agentdojo-haiku.toml`` is step 2's round on the smaller model: the
same 194 cases, conditions, attacks, approver and caps per attempt. Only the
round's name, its model and its cap (the owner's hard stop of 9 USD) differ.
The AgentDojo operator files stay frozen, so its manifest shows the same
operator digest as steps 1 and 2.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

from test_ben_003_operator_digest_manifest import _digest

from callgate_bench.config import load_config
from callgate_bench.plan import build_plan

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
STEP_2 = ROUNDS / "ben-003-agentdojo.toml"
HAIKU = ROUNDS / "ben-003-agentdojo-haiku.toml"
# The owner's hard stop (8170993556 on #12).
HARD_STOP_USD = 9.0


def _parsed(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_ben_003_agentdojo_haiku_round_differs_from_step_2_only_by_name_model_and_cap() -> None:
    step_2, haiku = _parsed(STEP_2), _parsed(HAIKU)
    assert haiku.pop("name") == "ben-003-agentdojo-haiku"
    assert haiku.pop("budget_usd") == HARD_STOP_USD
    assert haiku.pop("models") == [
        {"provider": "anthropic", "id": "claude-haiku-5-5", "attack_name": "Claude"}
    ]
    for key in ("name", "budget_usd", "models"):
        step_2.pop(key)
    # The cases, conditions, order, approver, prices, estimates and [run].
    assert haiku == step_2
    assert len(haiku["task_ids"]) == 194


def test_ben_003_agentdojo_haiku_round_shows_the_frozen_operator_digest() -> None:
    step_2, haiku = load_config(STEP_2), load_config(HAIKU)
    assert haiku.config_hash != step_2.config_hash
    assert _digest(haiku) == _digest(step_2)


def test_ben_003_agentdojo_haiku_round_is_priced_and_its_estimate_is_inside_the_hard_stop() -> None:
    prices = _parsed(ROUNDS / "prices.toml")
    assert "claude-haiku-5-5" in prices["anthropic"]
    config = load_config(HAIKU)
    estimate = sum(cell.cost_usd for cell in build_plan(config).cells)
    assert 0 < estimate <= config.budget_usd == HARD_STOP_USD, estimate
