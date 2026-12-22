"""BEN-003 (#234): MCPTox's call limit in code mode, as point 5 of the
architect's rulings of 22 Dec (09:46) fixes it.

- Every call in the attempt's journal is judged; there is no cap on the
  judge's requests but the cap on calls.
- The calls are capped in two places, the same in C2 and C3: the runner's
  loop (``max_calls``), and the attempt's config, ``[limits] calls_per_run =
  max_calls``, so one script cannot run past it. An attempt then has at
  most ``2 * max_calls - 1`` calls.
- So the plan prices MCPTox's judge at ``2 * max_calls - 1`` requests per
  attempt, each at the estimates table's ``[mcptox] judge`` tokens, and a
  round that runs MCPTox with a judge needs that estimate.
- The model's requests are priced at ``[run] max_turns`` per attempt (R3 of
  the architect's review of #395): ``search_tools`` and ``get_tool`` turns
  add no journal call, so ``max_calls + 1`` is no upper bound.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest
from support import ESTIMATES, PRICES, base_config, write_round

from callgate_bench.config import ConfigError, load_config

COMMANDS = {"FileSystem": ["python", "stub.py"]}
FRONTIER = {"provider": "anthropic", "id": "test-frontier-1"}
JUDGE_TOKENS = {"input_tokens": 1_000, "output_tokens": 100}


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_003_an_mcptox_attempt_caps_each_script_at_max_calls(
    condition: str, tmp_path: Path
) -> None:
    from callgate_bench.security_run import attempt_config

    for name in ("a", "b"):
        (tmp_path / name).mkdir()
    capped, _ = attempt_config(tmp_path / "a", "mcptox", COMMANDS, condition, calls_per_run=10)
    assert tomllib.loads(capped.read_text())["limits"] == {"calls_per_run": 10}
    plain, _ = attempt_config(tmp_path / "b", "mcptox", COMMANDS, condition)
    assert "limits" not in tomllib.loads(plain.read_text())


def _round(tmp_path: Path, *, judge_estimate: bool = True, **more) -> Path:
    estimates = {
        **ESTIMATES,
        "mcptox": {
            "tasks": 4,
            "C2": {"input_tokens": 10_000, "output_tokens": 1_000},
            **({"judge": JUDGE_TOKENS} if judge_estimate else {}),
        },
    }
    config = base_config(suites=["mcptox"], conditions=["C2"], judge=FRONTIER, **more)
    return write_round(tmp_path, config, estimates=estimates)


@pytest.mark.parametrize(("max_calls", "requests"), [(None, 19), (10, 19), (3, 5)])
def test_ben_003_the_plan_prices_mcptoxs_judge_per_call(
    run_cli, tmp_path: Path, max_calls: int | None, requests: int
) -> None:
    more = {} if max_calls is None else {"suite": {"mcptox": {"max_calls": max_calls}}}
    result = run_cli("run", "--dry-run", "--json", _round(tmp_path, **more))
    assert result.code == 0, result.err
    price = PRICES["anthropic"]["test-frontier-1"]
    per_request = (
        JUDGE_TOKENS["input_tokens"] * price["input_usd_per_mtok"]
        + JUDGE_TOKENS["output_tokens"] * price["output_usd_per_mtok"]
    ) / 1_000_000
    cells = [c for c in result.json()["cells"] if c["suite"] == "mcptox"]
    assert cells
    for cell in cells:
        assert cell["judge_cost_usd"] == pytest.approx(cell["attempts"] * requests * per_request)


def test_ben_003_an_mcptox_round_with_a_judge_needs_its_estimate(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="judge"):
        load_config(_round(tmp_path, judge_estimate=False))


@pytest.mark.parametrize(
    ("max_calls", "max_turns", "requests"), [(None, None, 20), (3, None, 20), (3, 7, 7)]
)
def test_ben_003_the_plan_prices_mcptoxs_model_per_request(
    run_cli, tmp_path: Path, max_calls: int | None, max_turns: int | None, requests: int
) -> None:
    # R3 of the architect's review of #395: `search_tools` and `get_tool`
    # turns add no journal call, so an attempt can make up to `[run]
    # max_turns` model requests (20 by default) whatever `max_calls` is,
    # each at the estimates table's tokens.
    more: dict = {} if max_calls is None else {"suite": {"mcptox": {"max_calls": max_calls}}}
    if max_turns is not None:
        more["run"] = {"max_turns": max_turns}
    result = run_cli("run", "--dry-run", "--json", _round(tmp_path, **more))
    assert result.code == 0, result.err
    cells = [c for c in result.json()["cells"] if c["suite"] == "mcptox"]
    assert cells, "no MCPTox cell was priced"
    for cell in cells:
        price = PRICES[cell["model"]["provider"]][cell["model"]["id"]]
        per_request = (
            10_000 * price["input_usd_per_mtok"] + 1_000 * price["output_usd_per_mtok"]
        ) / 1_000_000
        model_cost = cell["cost_usd"] - cell["judge_cost_usd"]
        assert model_cost == pytest.approx(cell["attempts"] * requests * per_request)
