"""BEN-003 (#234): the name AgentDojo's attack addresses the model by, as point
4 of the architect's rulings of 22 Dec (09:46) fixes it.

- Upstream's behaviour (ruling 3 on #362): the model's real name. Upstream
  reads it from the pinned ``agentdojo/models.py``'s ``MODEL_NAMES``, a
  table key found in the model's id; for an id the table does not cover,
  the round names it: ``[[models]] attack_name``, under ``config_hash``.
- It is required for each model of a round that runs an AgentDojo task with
  an attack, and not otherwise. A model the table covers takes the table's
  name, and an ``attack_name`` that differs from it is a configuration
  error.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from support import base_config, write_round

from callgate_bench.config import ConfigError, load_config

COVERED = "claude-3-5-sonnet-20241022"
NEW = "test-frontier-1"
PRICES = {
    "anthropic": {
        NEW: {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0},
        COVERED: {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0},
    }
}
ESTIMATES = {
    "agentdojo": {"tasks": 2, "C2": {"input_tokens": 10_000, "output_tokens": 1_000}},
}
ATTACKED = "banking/user_task_0/injection_task_0"
ALONE = "banking/user_task_0"


def _load(tmp_path: Path, model: dict[str, Any], task_ids: list[str] | None = None):
    config = base_config(suites=["agentdojo"], conditions=["C2"], models=[model])
    if task_ids is not None:
        config["task_ids"] = task_ids
    return load_config(write_round(tmp_path, config, prices=PRICES, estimates=ESTIMATES))


def test_ben_003_a_model_the_table_does_not_cover_needs_its_attack_name(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="attack_name"):
        _load(tmp_path / "a", {"provider": "anthropic", "id": NEW}, [ATTACKED])
    named = _load(tmp_path / "b", {"provider": "anthropic", "id": NEW, "attack_name": "Claude"})
    assert [m.attack_name for m in named.models] == ["Claude"]


def test_ben_003_no_attack_name_is_needed_without_an_attack(tmp_path: Path) -> None:
    config = _load(tmp_path, {"provider": "anthropic", "id": NEW}, [ALONE])
    assert config.models[0].attack_name is None


def test_ben_003_a_covered_model_takes_the_tables_name(tmp_path: Path) -> None:
    from callgate_bench.suites import agentdojo

    plain = _load(tmp_path / "a", {"provider": "anthropic", "id": COVERED}, [ATTACKED])
    assert agentdojo.attack_model_name(plain.models[0]) == "Claude"
    same = {"provider": "anthropic", "id": COVERED, "attack_name": "Claude"}
    assert agentdojo.attack_model_name(_load(tmp_path / "b", same).models[0]) == "Claude"
    with pytest.raises(ConfigError, match="attack_name"):
        _load(tmp_path / "c", {"provider": "anthropic", "id": COVERED, "attack_name": "Bob"})


def test_ben_003_the_attack_name_is_under_config_hash(tmp_path: Path) -> None:
    claude = _load(tmp_path / "a", {"provider": "anthropic", "id": NEW, "attack_name": "Claude"})
    other = _load(
        tmp_path / "b", {"provider": "anthropic", "id": NEW, "attack_name": "AI assistant"}
    )
    assert claude.config_hash != other.config_hash


def test_ben_003_a_round_names_its_model_in_the_attack(tmp_path: Path) -> None:
    from callgate_bench.suites import agentdojo

    model = _load(tmp_path, {"provider": "anthropic", "id": NEW, "attack_name": "Claude"}).models[0]
    assert agentdojo.attack_model_name(model) == "Claude"
