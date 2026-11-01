"""BEN-001: config format.

A round config (TOML) names suites x conditions (C1 to C4) x models x
repetitions, plus a seed and a budget cap. Mistakes are reported as clear
errors: exit code 1, the offending field and value on stderr, no traceback.
Usage errors (bad arguments) exit 2, like ``callgate check``.
Config errors are checked through ``bench run --dry-run``.
"""

from __future__ import annotations

import copy
import re
import shutil
from pathlib import Path
from typing import Any

import pytest
from support import (
    ESTIMATES,
    FRONTIER,
    OPEN,
    PRICES,
    assert_clear_error,
    base_config,
    write_round,
)

HASH = re.compile(r"sha256:[0-9a-f]{64}")


def dry_run(run_cli, config_path: Path):
    return run_cli("run", "--dry-run", "--json", config_path)


# --- unknown suite, condition, model ------------------------------------------


def test_ben_001_config_unknown_suite_is_clear_error(run_cli, tmp_path: Path) -> None:
    # The estimates table knows "not-a-suite", so the error must come from the
    # harness's own list of suites, not from a missing estimate.
    estimates = {**ESTIMATES, "not-a-suite": ESTIMATES["mcpmark"]}
    path = write_round(tmp_path, base_config(suites=["not-a-suite"]), estimates=estimates)

    result = dry_run(run_cli, path)

    # Names the field and the bad value, and lists the suites it does know.
    assert_clear_error(result, "suites", "not-a-suite", "mcpmark", "mcp-universe")


def test_ben_001_config_unknown_condition_is_clear_error(run_cli, tmp_path: Path) -> None:
    path = write_round(tmp_path, base_config(conditions=["C1", "C5"]))

    result = dry_run(run_cli, path)

    assert_clear_error(result, "conditions", "C5", "C2", "C3")


@pytest.mark.parametrize("condition", ["c1", "direct", "1"])
def test_ben_001_config_condition_ids_are_exact(run_cli, tmp_path: Path, condition: str) -> None:
    path = write_round(tmp_path, base_config(conditions=[condition]))

    assert_clear_error(dry_run(run_cli, path), "conditions", condition)


@pytest.mark.parametrize(
    "model",
    [
        pytest.param({"provider": "anthropic", "id": "no-such-model"}, id="unknown-id"),
        pytest.param({"provider": "openai", "id": "test-frontier-1"}, id="wrong-provider"),
        pytest.param(
            {"provider": "no-such-provider", "id": "test-frontier-1"}, id="unknown-provider"
        ),
    ],
)
def test_ben_001_config_unknown_model_is_clear_error(
    run_cli, tmp_path: Path, model: dict[str, str]
) -> None:
    """A model is known when the price table has it under that exact provider."""
    path = write_round(tmp_path, base_config(models=[FRONTIER, model]))

    result = dry_run(run_cli, path)

    assert_clear_error(result, "models", model["provider"], model["id"])


# --- missing estimates ----------------------------------------------------------


def test_ben_001_config_missing_condition_estimate_is_clear_error(run_cli, tmp_path: Path) -> None:
    """C2 is a known condition, but the estimates table has no C2 numbers."""
    path = write_round(tmp_path, base_config(conditions=["C1", "C2"]))

    result = dry_run(run_cli, path)

    assert_clear_error(result, "mcpmark", "C2", "estimates.toml")


def test_ben_001_config_missing_suite_estimate_is_clear_error(run_cli, tmp_path: Path) -> None:
    estimates = {"mcpmark": ESTIMATES["mcpmark"]}
    path = write_round(tmp_path, estimates=estimates)

    result = dry_run(run_cli, path)

    assert_clear_error(result, "mcp-universe", "estimates.toml")


# --- shape of the config ----------------------------------------------------------


@pytest.mark.parametrize(
    "key", ["name", "seed", "repetitions", "budget_usd", "suites", "conditions", "models"]
)
def test_ben_001_config_missing_required_key_is_clear_error(
    run_cli, tmp_path: Path, key: str
) -> None:
    config = base_config()
    del config[key]
    path = write_round(tmp_path, config)

    assert_clear_error(dry_run(run_cli, path), key)


@pytest.mark.parametrize("key", ["provider", "id"])
def test_ben_001_config_model_without_provider_or_id_is_clear_error(
    run_cli, tmp_path: Path, key: str
) -> None:
    model = dict(OPEN)
    del model[key]
    path = write_round(tmp_path, base_config(models=[FRONTIER, model]))

    result = dry_run(run_cli, path)

    assert_clear_error(result, "models")
    assert re.search(rf"\b{key}\b", result.err), result.err


def test_ben_001_config_unknown_key_is_clear_error(run_cli, tmp_path: Path) -> None:
    """A misspelt key must not be ignored silently."""
    path = write_round(tmp_path, base_config(repetiton=3))

    assert_clear_error(dry_run(run_cli, path), "repetiton")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("repetitions", 0),
        ("repetitions", -1),
        ("repetitions", "3"),
        ("repetitions", 1.5),
        ("repetitions", True),
        ("budget_usd", -1.0),
        ("budget_usd", "10"),
        ("seed", "seven"),
        ("seed", True),
        ("name", ""),
        ("suites", []),
        ("suites", "mcpmark"),
        ("conditions", []),
        ("models", []),
    ],
)
def test_ben_001_config_invalid_value_is_clear_error(
    run_cli, tmp_path: Path, key: str, value: Any
) -> None:
    path = write_round(tmp_path, base_config(**{key: value}))

    assert_clear_error(dry_run(run_cli, path), key)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("suites", ["mcpmark", "mcp-universe", "mcpmark"]),
        ("conditions", ["C1", "C4", "C1"]),
        ("models", [FRONTIER, OPEN, FRONTIER]),
    ],
)
def test_ben_001_config_duplicate_entry_is_clear_error(
    run_cli, tmp_path: Path, key: str, value: list[Any]
) -> None:
    """A duplicate would run (and bill) the same cells twice."""
    path = write_round(tmp_path, base_config(**{key: value}))

    result = dry_run(run_cli, path)

    assert_clear_error(result, key)
    assert "duplicate" in result.err.lower(), result.err


def test_ben_001_config_invalid_toml_is_clear_error(run_cli, tmp_path: Path) -> None:
    path = write_round(tmp_path)
    path.write_text('name = "ben-001-test"\nrepetitions = \n')

    assert_clear_error(dry_run(run_cli, path), "round.toml")


def test_ben_001_config_file_not_found_is_clear_error(run_cli, tmp_path: Path) -> None:
    assert_clear_error(dry_run(run_cli, tmp_path / "missing.toml"), "missing.toml")


def test_ben_001_config_price_table_not_found_is_clear_error(run_cli, tmp_path: Path) -> None:
    path = write_round(tmp_path)
    (tmp_path / "prices.toml").unlink()

    assert_clear_error(dry_run(run_cli, path), "prices.toml")


def test_ben_001_config_paths_are_relative_to_the_config_file(run_cli, tmp_path: Path) -> None:
    """``prices`` and ``estimates`` resolve against the config's directory, not the cwd."""
    path = write_round(tmp_path / "round")
    # The isolated_env fixture has already moved the cwd somewhere else.
    assert Path.cwd() != path.parent

    result = dry_run(run_cli, path)

    assert result.code == 0, result.err


@pytest.mark.parametrize("value", ["nan", "inf", "-inf"])
def test_ben_001_config_budget_must_be_finite(run_cli, tmp_path: Path, value: str) -> None:
    path = write_round(tmp_path)
    text = path.read_text().replace("budget_usd = 10.0", f"budget_usd = {value}")
    assert f"budget_usd = {value}" in text
    path.write_text(text)

    assert_clear_error(dry_run(run_cli, path), "budget_usd")


def test_ben_001_config_unknown_key_in_a_model_is_clear_error(run_cli, tmp_path: Path) -> None:
    model = {**OPEN, "temprature": 0}
    path = write_round(tmp_path, base_config(models=[FRONTIER, model]))

    assert_clear_error(dry_run(run_cli, path), "models", "temprature")


def test_ben_001_config_negative_price_is_clear_error(run_cli, tmp_path: Path) -> None:
    prices = copy.deepcopy(PRICES)
    prices["openrouter"]["test-open-1"]["output_usd_per_mtok"] = -0.6
    path = write_round(tmp_path, prices=prices)

    assert_clear_error(dry_run(run_cli, path), "prices.toml", "output_usd_per_mtok")


def test_ben_001_config_suite_with_no_tasks_is_clear_error(run_cli, tmp_path: Path) -> None:
    estimates = copy.deepcopy(ESTIMATES)
    estimates["mcpmark"]["tasks"] = 0
    path = write_round(tmp_path, estimates=estimates)

    assert_clear_error(dry_run(run_cli, path), "estimates.toml", "mcpmark", "tasks")


# --- usage errors ---------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [["run"], ["frobnicate"], ["run", "--no-such-flag", "round.toml"], []],
    ids=["run-without-config", "unknown-command", "unknown-flag", "no-command"],
)
def test_ben_001_usage_error_exits_2(run_cli, args: list[str]) -> None:
    """Exit 2 is for usage errors only; a bad config is exit 1."""
    result = run_cli(*args)

    assert result.code == 2, result.err
    assert "Traceback" not in result.err


# --- config hash --------------------------------------------------------------------

REFORMATTED = """\
# Same round as base_config(), written differently.
models = [
  { id = "test-frontier-1", provider = "anthropic" },
  { id = "test-open-1",     provider = "openrouter" },
]
conditions  = [ "C1", "C4" ]
suites      = [ "mcpmark", "mcp-universe" ]

budget_usd  = 1e1          # USD
repetitions = 2
seed        = 7
estimates   = 'estimates.toml'
prices      = 'prices.toml'
name        = "ben-001-test"
"""


def config_hash(run_cli, path: Path) -> str:
    result = dry_run(run_cli, path)
    assert result.code == 0, result.err
    value = result.json()["config_hash"]
    assert HASH.fullmatch(value), value
    return value


def test_ben_001_config_hash_ignores_formatting(run_cli, tmp_path: Path) -> None:
    original = write_round(tmp_path / "a")
    reformatted = write_round(tmp_path / "b")
    reformatted.write_text(REFORMATTED)

    assert config_hash(run_cli, original) == config_hash(run_cli, reformatted)


def test_ben_001_config_hash_ignores_location(run_cli, tmp_path: Path) -> None:
    """Anyone can rerun a published config from any directory and get the same hash."""
    original = write_round(tmp_path / "a")
    shutil.copytree(tmp_path / "a", tmp_path / "elsewhere" / "copy")

    copied = tmp_path / "elsewhere" / "copy" / "round.toml"
    assert config_hash(run_cli, original) == config_hash(run_cli, copied)


def test_ben_001_config_hash_covers_the_prices_and_estimates_used(run_cli, tmp_path: Path) -> None:
    """A round's cost inputs are part of its identity: a changed price changes the hash."""
    original = write_round(tmp_path / "a")
    prices = copy.deepcopy(PRICES)
    prices["anthropic"]["test-frontier-1"]["input_usd_per_mtok"] = 3.5
    repriced = write_round(tmp_path / "b", prices=prices)
    estimates = copy.deepcopy(ESTIMATES)
    estimates["mcpmark"]["C1"]["input_tokens"] = 120_000
    re_estimated = write_round(tmp_path / "c", estimates=estimates)

    hashes = {config_hash(run_cli, p) for p in (original, repriced, re_estimated)}

    assert len(hashes) == 3


def test_ben_001_config_hash_ignores_table_paths(run_cli, tmp_path: Path) -> None:
    """Moving or renaming the tables, with the same contents, keeps the hash."""
    original = write_round(tmp_path / "a")
    moved = write_round(
        tmp_path / "b", base_config(prices="tables/p.toml", estimates="tables/e.toml")
    )
    (tmp_path / "b" / "tables").mkdir()
    (tmp_path / "b" / "prices.toml").rename(tmp_path / "b" / "tables" / "p.toml")
    (tmp_path / "b" / "estimates.toml").rename(tmp_path / "b" / "tables" / "e.toml")

    assert config_hash(run_cli, original) == config_hash(run_cli, moved)


@pytest.mark.parametrize(
    "change",
    [
        {"repetitions": 3},
        {"seed": 8},
        {"conditions": ["C1"]},
        {"models": [FRONTIER]},
    ],
    ids=["repetitions", "seed", "conditions", "models"],
)
def test_ben_001_config_hash_changes_with_content(
    run_cli, tmp_path: Path, change: dict[str, Any]
) -> None:
    original = write_round(tmp_path / "a")
    changed = write_round(tmp_path / "b", base_config(**change))

    assert config_hash(run_cli, original) != config_hash(run_cli, changed)
