"""BEN-001: dry run.

``bench run --dry-run CONFIG`` prints the run matrix and an estimated cost from
the token estimates and the price table, and makes no network calls.
``--json`` prints the same plan as one JSON object.

Expected numbers for the test round in ``support.py`` (2 repetitions):

    attempts = tasks x repetitions
    tokens   = attempts x tokens per task attempt
    cost     = input tokens x input price + output tokens x output price
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from support import FRONTIER, OPEN, base_config, write_round

# (suite, condition, provider, model id) -> (tasks, attempts, input tokens, output tokens, cost USD)
EXPECTED = {
    ("mcpmark", "C1", "anthropic", "test-frontier-1"): (4, 8, 800_000, 40_000, 3.0),
    ("mcpmark", "C1", "openrouter", "test-open-1"): (4, 8, 800_000, 40_000, 0.184),
    ("mcpmark", "C4", "anthropic", "test-frontier-1"): (4, 8, 240_000, 32_000, 1.2),
    ("mcpmark", "C4", "openrouter", "test-open-1"): (4, 8, 240_000, 32_000, 0.0672),
    ("mcp-universe", "C1", "anthropic", "test-frontier-1"): (3, 6, 300_000, 12_000, 1.08),
    ("mcp-universe", "C1", "openrouter", "test-open-1"): (3, 6, 300_000, 12_000, 0.0672),
    ("mcp-universe", "C4", "anthropic", "test-frontier-1"): (3, 6, 120_000, 6_000, 0.45),
    ("mcp-universe", "C4", "openrouter", "test-open-1"): (3, 6, 120_000, 6_000, 0.0276),
}
TOTAL_ATTEMPTS = 56
TOTAL_COST = 6.076

CANARY = "sk-canary-ben001-7d1c9e"


def cell_key(cell: dict) -> tuple[str, str, str, str]:
    return (cell["suite"], cell["condition"], cell["model"]["provider"], cell["model"]["id"])


def plan(run_cli, path: Path) -> dict:
    result = run_cli("run", "--dry-run", "--json", path)
    assert result.code == 0, result.err
    return result.json()


# --- the plan -------------------------------------------------------------------------


def test_ben_001_dry_run_valid_config_exits_zero(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", write_round(tmp_path))

    assert result.code == 0, result.err
    assert "Traceback" not in result.err


def test_ben_001_dry_run_json_is_one_json_object(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", "--json", write_round(tmp_path))

    assert result.code == 0, result.err
    assert isinstance(json.loads(result.out), dict)


def test_ben_001_dry_run_matrix_is_every_suite_condition_model(run_cli, tmp_path: Path) -> None:
    cells = plan(run_cli, write_round(tmp_path))["cells"]

    assert len(cells) == len(EXPECTED)
    assert {cell_key(c) for c in cells} == set(EXPECTED)


def test_ben_001_dry_run_counts_attempts(run_cli, tmp_path: Path) -> None:
    result = plan(run_cli, write_round(tmp_path))

    for cell in result["cells"]:
        tasks, attempts, *_ = EXPECTED[cell_key(cell)]
        assert cell["tasks"] == tasks, cell
        assert cell["repetitions"] == 2, cell
        assert cell["attempts"] == attempts, cell
    assert result["total_attempts"] == TOTAL_ATTEMPTS


def test_ben_001_dry_run_estimates_tokens(run_cli, tmp_path: Path) -> None:
    for cell in plan(run_cli, write_round(tmp_path))["cells"]:
        _, _, input_tokens, output_tokens, _ = EXPECTED[cell_key(cell)]
        assert cell["input_tokens"] == input_tokens, cell
        assert cell["output_tokens"] == output_tokens, cell


def test_ben_001_dry_run_estimates_cost_from_price_table(run_cli, tmp_path: Path) -> None:
    result = plan(run_cli, write_round(tmp_path))

    for cell in result["cells"]:
        *_, cost = EXPECTED[cell_key(cell)]
        assert cell["cost_usd"] == pytest.approx(cost, abs=1e-9), cell
    assert result["estimated_cost_usd"] == pytest.approx(TOTAL_COST, abs=1e-9)


def test_ben_001_dry_run_scales_with_repetitions(run_cli, tmp_path: Path) -> None:
    result = plan(run_cli, write_round(tmp_path, base_config(repetitions=5)))

    assert result["total_attempts"] == TOTAL_ATTEMPTS * 5 // 2
    assert result["estimated_cost_usd"] == pytest.approx(TOTAL_COST * 5 / 2, abs=1e-9)


def test_ben_001_dry_run_identifies_the_round(run_cli, tmp_path: Path) -> None:
    result = plan(run_cli, write_round(tmp_path))

    assert result["round"] == "ben-001-test"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", result["config_hash"]), result["config_hash"]


# --- budget cap -------------------------------------------------------------------------


def test_ben_001_dry_run_reports_budget(run_cli, tmp_path: Path) -> None:
    result = plan(run_cli, write_round(tmp_path))

    assert result["budget_usd"] == pytest.approx(10.0)
    assert result["within_budget"] is True


def test_ben_001_dry_run_flags_estimate_over_budget(run_cli, tmp_path: Path) -> None:
    """The dry run still succeeds; it reports that the round would be refused."""
    result = plan(run_cli, write_round(tmp_path, base_config(budget_usd=5.0)))

    assert result["estimated_cost_usd"] == pytest.approx(TOTAL_COST, abs=1e-9)
    assert result["within_budget"] is False


def test_ben_001_run_over_budget_refuses_before_any_network_call(
    run_cli, tmp_path: Path, network_guard
) -> None:
    path = write_round(tmp_path, base_config(budget_usd=5.0))

    result = run_cli("run", path)

    # Exit 3: a valid round refused for its cost, not a config error (1) or usage (2).
    assert result.code == 3, result.err
    assert "budget" in result.err.lower(), result.err
    assert "6.08" in result.err, result.err
    assert "5.00" in result.err, result.err
    assert network_guard == []


def test_ben_001_budget_equal_to_the_estimate_is_within_budget(run_cli, tmp_path: Path) -> None:
    estimate = plan(run_cli, write_round(tmp_path / "probe"))["estimated_cost_usd"]

    result = plan(run_cli, write_round(tmp_path / "exact", base_config(budget_usd=estimate)))

    assert result["estimated_cost_usd"] == estimate
    assert result["within_budget"] is True


def test_ben_001_dry_run_is_deterministic_and_in_config_order(run_cli, tmp_path: Path) -> None:
    path = write_round(tmp_path)

    first = run_cli("run", "--dry-run", "--json", path)
    second = run_cli("run", "--dry-run", "--json", path)
    text_first = run_cli("run", "--dry-run", path)
    text_second = run_cli("run", "--dry-run", path)

    assert first.out == second.out
    assert text_first.out == text_second.out
    # suites, then conditions, then models, each in the order the config lists them
    order = [cell_key(c) for c in first.json()["cells"]]
    assert order == [
        (suite, condition, model["provider"], model["id"])
        for suite in ["mcpmark", "mcp-universe"]
        for condition in ["C1", "C4"]
        for model in [FRONTIER, OPEN]
    ]


# --- human-readable output -----------------------------------------------------------


def test_ben_001_dry_run_prints_matrix_and_estimated_cost(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", write_round(tmp_path))

    assert result.code == 0, result.err
    lines = result.out.splitlines()
    for suite, condition, _provider, model in EXPECTED:
        assert any(
            suite in line and re.search(rf"\b{condition}\b", line) and model in line
            for line in lines
        ), f"no line for {suite} {condition} {model} in:\n{result.out}"
    assert re.search(r"\b56\b", result.out), result.out
    assert "$6.08" in result.out, result.out
    assert "$10.00" in result.out, result.out


# --- no network, no secrets ------------------------------------------------------------


@pytest.mark.parametrize("output", ["text", "json"])
def test_ben_001_dry_run_makes_no_network_calls(
    run_cli, tmp_path: Path, network_guard, output: str
) -> None:
    args = ["run", "--dry-run", *(["--json"] if output == "json" else []), write_round(tmp_path)]

    result = run_cli(*args)

    assert result.code == 0, result.err
    assert network_guard == [], f"dry run tried: {network_guard}"


def test_ben_001_network_guard_self_check(network_guard) -> None:
    """The guard used above really blocks and records. Passes before BEN-001 exists."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        with pytest.raises(RuntimeError, match="network guard"):
            sock.connect(("127.0.0.1", 9))
    with pytest.raises(RuntimeError, match="network guard"):
        socket.getaddrinfo("example.com", 443)
    with pytest.raises(RuntimeError, match="network guard"):
        subprocess.run(["true"], check=False)

    assert [event for event, _ in network_guard] == [
        "socket.connect",
        "socket.getaddrinfo",
        "subprocess.Popen",
    ]


def test_ben_001_dry_run_output_contains_no_api_keys(
    run_cli, tmp_path: Path, isolated_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("ANTHROPIC_API_KEY", "OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.setenv(name, f"{CANARY}-{name}")
    env_file = isolated_env / ".config" / "callgate" / "bench.env"
    env_file.parent.mkdir(parents=True)
    env_file.write_text(f"ANTHROPIC_API_KEY={CANARY}-file\nOPENROUTER_API_KEY={CANARY}-file\n")
    env_file.chmod(0o600)
    path = write_round(tmp_path)

    for args in (["run", "--dry-run", path], ["run", "--dry-run", "--json", path]):
        result = run_cli(*args)
        assert result.code == 0, result.err
        assert CANARY not in result.out + result.err


# --- the installed command -------------------------------------------------------------


def test_ben_001_bench_command_is_installed_and_runs_dry_run(tmp_path: Path) -> None:
    bench = Path(sys.executable).parent / "bench"
    assert bench.exists(), f"console script not installed at {bench}"
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path / "home"), "LANG": "C.UTF-8"}

    completed = subprocess.run(
        [bench, "run", "--dry-run", "--json", write_round(tmp_path / "round")],
        capture_output=True,
        text=True,
        env=env,
        cwd=tmp_path,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["total_attempts"] == TOTAL_ATTEMPTS
