"""BEN-001: a cap per key (ruling 3 on #12, 8007998876).

A round names a cap per key, so a round that mixes OpenRouter and Anthropic
cannot spend one key's cap on the other, and a judge counts against the key
it uses. The shape these tests assume is the tester's reading of the ruling,
posted on #12:

- ``budget_usd`` is either a number, allowed only when every model and the
  judge use one key, or a table from each key variable the round uses (a
  model's ``key``, ``ANTHROPIC_API_KEY`` for ``anthropic``, the judge's) to
  that key's cap in USD. A table names exactly the keys the round uses, each
  cap a number >= 0.
- The dry run reports each key's estimate against its cap: ``budgets`` in
  ``--json`` maps each key to ``budget_usd``, ``estimated_cost_usd`` and
  ``within_budget``, and the text names each key. The judge's cost is under
  the judge's key. The round is within budget only when every key is.
- A real run whose estimate passes one key's cap is refused (exit 3), naming
  that key. During a run each key's spend counts against its own cap only.
  The run stops (exit 5) before a request that could pass the cap of the key
  it would be sent with, and the attempt it cuts short names that key.
- The config hash covers each cap.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    OPENAI,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    reference_model,
    results,
    run_bench,
    usage,
)
from support import ESTIMATES, base_config, dump_toml, write_round

ANTHROPIC_KEY = "ANTHROPIC_API_KEY"
OPEN_KEY = "OPENROUTER_API_KEY"

FRONTIER = {"provider": "anthropic", "id": "test-frontier-1"}
SECOND_FRONTIER = {"provider": "anthropic", "id": "test-frontier-2"}
OPEN = {
    "provider": "openai-compatible",
    "id": "test-open-1",
    "base_url": "https://openrouter.example/api/v1",
    "key": OPEN_KEY,
}
# A billed Anthropic model's entry has cache prices (M5 of the review of #450).
PRICES: dict[str, Any] = {
    "anthropic": {
        "test-frontier-1": {
            "input_usd_per_mtok": 3.0,
            "output_usd_per_mtok": 15.0,
            "cache_write_usd_per_mtok": 3.75,
            "cache_read_usd_per_mtok": 0.3,
        },
        "test-frontier-2": {
            "input_usd_per_mtok": 2.0,
            "output_usd_per_mtok": 8.0,
            "cache_write_usd_per_mtok": 2.5,
            "cache_read_usd_per_mtok": 0.2,
        },
    },
    "openai-compatible": {
        "test-open-1": {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6},
    },
}


def _round(tmp_path: Path, models: list[dict], budget: Any, **changes: Any) -> Path:
    estimates = changes.pop("estimates", ESTIMATES)
    config = base_config(models=models, budget_usd=budget, **changes)
    return write_round(tmp_path, config, prices=PRICES, estimates=estimates)


def _plan(run_cli, path: Path) -> dict:
    result = run_cli("run", "--dry-run", "--json", path)
    assert result.code == 0, result.err
    return result.json()


def _alone(run_cli, tmp_path: Path, model: dict) -> float:
    """The estimate of the same round with ``model`` alone and a number cap."""
    return _plan(run_cli, _round(tmp_path, [model], 1000.0))["estimated_cost_usd"]


# --- the config ---------------------------------------------------------------------------


def test_ben_001_a_round_of_two_keys_takes_a_cap_for_each(run_cli, tmp_path: Path) -> None:
    caps = {ANTHROPIC_KEY: 10.0, OPEN_KEY: 4.0}
    planned = _plan(run_cli, _round(tmp_path / "both", [FRONTIER, OPEN], caps))
    budgets = planned["budgets"]
    assert set(budgets) == {ANTHROPIC_KEY, OPEN_KEY}, budgets
    for key, model in ((ANTHROPIC_KEY, FRONTIER), (OPEN_KEY, OPEN)):
        entry = budgets[key]
        assert entry["budget_usd"] == caps[key], (key, entry)
        alone = _alone(run_cli, tmp_path / key, model)
        assert entry["estimated_cost_usd"] == pytest.approx(alone), (key, entry, alone)
        assert entry["within_budget"] is True, (key, entry)
    assert planned["within_budget"] is True
    total = sum(entry["estimated_cost_usd"] for entry in budgets.values())
    assert planned["estimated_cost_usd"] == pytest.approx(total)


def test_ben_001_one_number_for_two_keys_is_refused(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", _round(tmp_path, [FRONTIER, OPEN], 10.0))
    assert result.code == 1, f"exit {result.code}: {result.out}{result.err}"
    for text in ("budget_usd", ANTHROPIC_KEY, OPEN_KEY):
        assert text in result.err, result.err


@pytest.mark.parametrize(
    ("caps", "named"),
    [
        pytest.param({ANTHROPIC_KEY: 10.0}, OPEN_KEY, id="a-key-left-out"),
        pytest.param(
            {ANTHROPIC_KEY: 10.0, OPEN_KEY: 4.0, "LOCAL_API_KEY": 1.0},
            "LOCAL_API_KEY",
            id="a-key-the-round-does-not-use",
        ),
        pytest.param({ANTHROPIC_KEY: 10.0, OPEN_KEY: -1.0}, OPEN_KEY, id="a-negative-cap"),
        pytest.param({ANTHROPIC_KEY: 10.0, OPEN_KEY: "4"}, OPEN_KEY, id="a-cap-not-a-number"),
        pytest.param({ANTHROPIC_KEY: 10.0, OPEN_KEY: True}, OPEN_KEY, id="a-cap-that-is-a-bool"),
    ],
)
def test_ben_001_a_cap_table_names_exactly_the_keys_the_round_uses(
    run_cli, tmp_path: Path, caps: dict, named: str
) -> None:
    valid = {ANTHROPIC_KEY: 10.0, OPEN_KEY: 4.0}
    accepted = run_cli("run", "--dry-run", _round(tmp_path / "valid", [FRONTIER, OPEN], valid))
    assert accepted.code == 0, f"a valid cap table is refused: {accepted.err}"
    result = run_cli("run", "--dry-run", _round(tmp_path / "bad", [FRONTIER, OPEN], caps))
    assert result.code == 1, f"exit {result.code}: {result.out}{result.err}"
    assert named in result.err and "budget_usd" in result.err, result.err


def test_ben_001_models_that_share_a_key_share_its_cap(run_cli, tmp_path: Path) -> None:
    number = _plan(run_cli, _round(tmp_path / "number", [FRONTIER, SECOND_FRONTIER], 100.0))
    table = _plan(
        run_cli, _round(tmp_path / "table", [FRONTIER, SECOND_FRONTIER], {ANTHROPIC_KEY: 100.0})
    )
    for planned in (number, table):
        (key,) = planned["budgets"]
        assert key == ANTHROPIC_KEY, planned["budgets"]
        entry = planned["budgets"][key]
        assert entry["budget_usd"] == 100.0, entry
        assert entry["estimated_cost_usd"] == pytest.approx(planned["estimated_cost_usd"])
    assert number["estimated_cost_usd"] == pytest.approx(table["estimated_cost_usd"])


def test_ben_001_a_changed_cap_changes_the_hash(run_cli, tmp_path: Path) -> None:
    def hashed(name: str, caps: dict) -> str:
        return _plan(run_cli, _round(tmp_path / name, [FRONTIER, OPEN], caps))["config_hash"]

    first = hashed("a", {ANTHROPIC_KEY: 10.0, OPEN_KEY: 4.0})
    assert hashed("b", {OPEN_KEY: 4.0, ANTHROPIC_KEY: 10.0}) == first, "key order changed it"
    assert hashed("c", {ANTHROPIC_KEY: 10.0, OPEN_KEY: 3.0}) != first


# --- the estimate -------------------------------------------------------------------------


def test_ben_001_one_key_over_its_cap_puts_the_round_over(run_cli, tmp_path: Path) -> None:
    open_alone = _alone(run_cli, tmp_path / "open", OPEN)
    # The caps add up to more than the whole estimate, but the open key's
    # own estimate is over its cap.
    caps = {ANTHROPIC_KEY: 1000.0, OPEN_KEY: round(open_alone / 2, 6)}
    path = _round(tmp_path / "both", [FRONTIER, OPEN], caps)
    planned = _plan(run_cli, path)
    assert planned["estimated_cost_usd"] < sum(caps.values())
    assert planned["budgets"][OPEN_KEY]["within_budget"] is False, planned["budgets"]
    assert planned["budgets"][ANTHROPIC_KEY]["within_budget"] is True, planned["budgets"]
    assert planned["within_budget"] is False

    text = run_cli("run", "--dry-run", path)
    assert text.code == 0, text.err
    lines = text.out.splitlines()
    assert any(OPEN_KEY in line and "OVER BUDGET" in line for line in lines), text.out
    anthropic = [line for line in lines if ANTHROPIC_KEY in line]
    assert anthropic and not any("OVER BUDGET" in line for line in anthropic), text.out

    refused = run_cli("run", "--results", tmp_path / "out", path)
    assert refused.code == 3, f"exit {refused.code}: {refused.err}"
    assert OPEN_KEY in refused.err, refused.err
    assert not (tmp_path / "out").exists(), "a refused run wrote results"


def test_ben_001_the_judge_counts_against_its_own_key(run_cli, tmp_path: Path) -> None:
    from test_ben_002_judge import judged_estimates

    caps = {ANTHROPIC_KEY: 100.0, OPEN_KEY: 4.0}
    path = _round(
        tmp_path,
        [OPEN],
        caps,
        suites=["livemcpbench"],
        conditions=["C2", "C3"],
        judge=FRONTIER,
        estimates=judged_estimates(),
    )
    planned = _plan(run_cli, path)
    judge = sum(cell["judge_cost_usd"] for cell in planned["cells"])
    model = sum(cell["cost_usd"] - cell["judge_cost_usd"] for cell in planned["cells"])
    assert judge > 0 and model > 0, planned["cells"]
    budgets = planned["budgets"]
    assert budgets[ANTHROPIC_KEY]["estimated_cost_usd"] == pytest.approx(judge), budgets
    assert budgets[OPEN_KEY]["estimated_cost_usd"] == pytest.approx(model), budgets


# --- a real run ---------------------------------------------------------------------------

# Cheap on the Anthropic key and dear on the open one, so the open model's
# spend alone is far past what the Anthropic key's cap allows.
RUN_PRICES = {
    ANTHROPIC: {MODEL_IDS[ANTHROPIC]: {"input_usd_per_mtok": 1.0, "output_usd_per_mtok": 1.0}},
    OPENAI: {MODEL_IDS[OPENAI]: {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}},
}
RUN_KEYS = {ANTHROPIC: KEY_VARIABLES[ANTHROPIC], OPENAI: KEY_VARIABLES[OPENAI]}


def _spent(request) -> float:
    price = RUN_PRICES[request.provider][MODEL_IDS[request.provider]]
    input_tokens, output_tokens = usage(request)
    return (
        input_tokens * price["input_usd_per_mtok"] + output_tokens * price["output_usd_per_mtok"]
    ) / 1_000_000


def _two_key_run(tmp_path: Path, caps: dict[str, float]):
    """A dogfood round of 3 single-call tasks in C2 with one model per key,
    run through the real callgate against the fake providers."""
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:3]
    real = real_callgate()
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real)
    with FakeProvider(reference_model(chosen)) as fake:
        directory = tmp_path / "round"
        directory.mkdir(parents=True)
        config = {
            "name": "ben-001-cap-per-key",
            "seed": 7,
            "repetitions": 1,
            "budget_usd": caps,
            "prices": "prices.toml",
            "estimates": "estimates.toml",
            "suites": ["dogfood"],
            "conditions": ["C2"],
            "task_ids": [t.id for t in chosen],
            "models": [
                {
                    "provider": ANTHROPIC,
                    "id": MODEL_IDS[ANTHROPIC],
                    "base_url": fake.url(ANTHROPIC),
                },
                {
                    "provider": OPENAI,
                    "id": MODEL_IDS[OPENAI],
                    "base_url": fake.url(OPENAI),
                    "key": RUN_KEYS[OPENAI],
                },
            ],
            "run": {"max_tokens": 100},
        }
        (directory / "prices.toml").write_text(dump_toml(RUN_PRICES))
        estimates = {
            "dogfood": {"tasks": len(load_tasks()), "C2": {"input_tokens": 1, "output_tokens": 1}}
        }
        (directory / "estimates.toml").write_text(dump_toml(estimates))
        (directory / "round.toml").write_text(dump_toml(config))
        out = tmp_path / "results"
        environment = {
            "CALLGATE_BIN": str(wrapper),
            RUN_KEYS[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
            RUN_KEYS[OPENAI]: CANARY_KEYS[OPENAI],
        }
        done = run_bench("run", "--results", out, directory / "round.toml", env=environment)
    spent = {ANTHROPIC: 0.0, OPENAI: 0.0}
    for request in fake.model_requests():
        spent[request.provider] += _spent(request)
    return done, out, spent


def test_ben_001_run_one_keys_spend_never_counts_against_the_other(tmp_path: Path) -> None:
    roomy = {RUN_KEYS[ANTHROPIC]: 1000.0, RUN_KEYS[OPENAI]: 1000.0}
    done, out, spent = _two_key_run(tmp_path / "calibration", roomy)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    assert spent[OPENAI] > 50 * spent[ANTHROPIC] > 0, spent

    # Room for four times what the Anthropic model spent, far less than the
    # two models spent together; and room for the open model.
    caps = {RUN_KEYS[ANTHROPIC]: 4 * spent[ANTHROPIC], RUN_KEYS[OPENAI]: 4 * spent[OPENAI]}
    assert caps[RUN_KEYS[ANTHROPIC]] < spent[ANTHROPIC] + spent[OPENAI]
    done, out, _ = _two_key_run(tmp_path / "capped", caps)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    records = results(out)
    assert len(records) == 6, len(records)
    assert all(r["harness_error"] is None for r in records), [r["harness_error"] for r in records]


def test_ben_001_run_stops_before_a_request_past_its_keys_cap(tmp_path: Path) -> None:
    roomy = {RUN_KEYS[ANTHROPIC]: 1000.0, RUN_KEYS[OPENAI]: 1000.0}
    done, _, spent = _two_key_run(tmp_path / "calibration", roomy)
    assert done.code == 0, f"exit {done.code}\n{done.err}"

    # Room on the open key for about half of what its model spent.
    cap = round(spent[OPENAI] / 2, 6)
    caps = {RUN_KEYS[ANTHROPIC]: 1000.0, RUN_KEYS[OPENAI]: cap}
    done, out, spent = _two_key_run(tmp_path / "capped", caps)
    assert "Traceback" not in done.err, done.err
    assert done.code == 5, f"exit {done.code}\n{done.err}"
    assert RUN_KEYS[OPENAI] in done.err, done.err
    assert spent[OPENAI] <= cap, f"the open key spent ${spent[OPENAI]:.6f} of a ${cap:.6f} cap"
    stopped = [r for r in results(out) if r["harness_error"] is not None]
    assert len(stopped) <= 1, [r["harness_error"] for r in stopped]
    for record in stopped:
        assert RUN_KEYS[OPENAI] in record["harness_error"], record["harness_error"]
