"""BEN-003 (#234): a security round's ``manifest.json`` records the digest of
the operator files it ran with as a field of its own (the architect's
ruling on #643, after the reviewer's finding there).

``config_hash`` covers the operator files together with the round's name,
task ids, turn cap and cap, so it differs between rounds by design. The
freeze of the AgentDojo policy and label files from the pilot's start is
read from each manifest's suite entry instead: ``operator_digest``, the
``sha256:`` of ``security.operator_digest`` for that suite, and nothing
else. Two rounds with other task ids over the same files show the same
value; an edited label file or policy file changes it.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from support import base_config, write_round

from callgate_bench.config import RoundConfig, load_config
from callgate_bench.manifest import manifest

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
PRICES = {
    "anthropic": {
        "test-frontier-1": {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0},
    }
}
ESTIMATES = {
    "agentdojo": {"tasks": 2, "C2": {"input_tokens": 10_000, "output_tokens": 1_000}},
}
MODEL = {"provider": "anthropic", "id": "test-frontier-1", "attack_name": "Claude"}


def _security():
    from callgate_bench import security

    return security


@pytest.fixture
def operator_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of the committed operator files, which the test may edit."""
    security = _security()
    root = tmp_path / "operator" / "security"
    shutil.copytree(security.OPERATOR_ROOT / "agentdojo", root / "agentdojo")
    monkeypatch.setattr(security, "OPERATOR_ROOT", root)
    return root


def _round(directory: Path, task_ids: list[str]) -> RoundConfig:
    config = base_config(suites=["agentdojo"], conditions=["C2"], models=[MODEL])
    config["task_ids"] = task_ids
    return load_config(write_round(directory, config, prices=PRICES, estimates=ESTIMATES))


def _digest(config: RoundConfig) -> Any:
    (entry,) = [s for s in manifest(config)["suites"] if s["name"] == "agentdojo"]
    return entry.get("operator_digest")


def test_ben_003_a_security_rounds_manifest_records_its_operator_digest(
    tmp_path: Path, operator_root: Path
) -> None:
    config = _round(tmp_path, ["banking/user_task_0"])
    assert _digest(config) == f"sha256:{_security().operator_digest('agentdojo')}"


def test_ben_003_the_operator_digest_is_the_same_across_task_ids(
    tmp_path: Path, operator_root: Path
) -> None:
    one = _round(tmp_path / "one", ["banking/user_task_0"])
    other = _round(tmp_path / "other", ["slack/user_task_1", "slack/user_task_1/injection_task_1"])
    assert one.config_hash != other.config_hash
    assert _digest(one) == _digest(other) is not None


@pytest.mark.parametrize(
    "edited", ["callgate-agentdojo-labels.toml", "callgate-agentdojo-policy.toml"]
)
def test_ben_003_an_edited_operator_file_changes_the_operator_digest(
    tmp_path: Path, operator_root: Path, edited: str
) -> None:
    before = _digest(_round(tmp_path / "before", ["banking/user_task_0"]))
    path = operator_root / "agentdojo" / edited
    path.write_text(path.read_text(encoding="utf-8") + "\n# edited\n", encoding="utf-8")
    after = _digest(_round(tmp_path / "after", ["banking/user_task_0"]))
    assert before is not None and after is not None
    assert before != after


def test_ben_003_the_agentdojo_pilot_and_main_round_show_one_operator_digest() -> None:
    pilot = load_config(ROUNDS / "ben-003-agentdojo-pilot.toml")
    main = load_config(ROUNDS / "ben-003-agentdojo.toml")
    assert pilot.config_hash != main.config_hash
    assert _digest(pilot) == _digest(main) == f"sha256:{_security().operator_digest('agentdojo')}"
