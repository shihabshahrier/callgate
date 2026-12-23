"""BEN-002 (#233), criteria 2 and 7: a utility round's config.

- The suites are ``mcpmark``, ``mcp-universe`` and ``livemcpbench`` (plan.md),
  and a dry run estimates each, with no network and no key.
- C3 uses the ``no-trifecta`` preset and an automated approver that answers
  every ask through a real approval channel (APP-005). Ruling 1 on #233:
  ``approve_all`` gives C3's number, and ``deny_all`` is reported as the
  lower bound. The round config names it as ``approver``, ``approve_all``
  by default.
- ``config_hash`` covers the policy, the labels and the approver, so rounds
  with different approvers are never reported together.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from support import ESTIMATES, base_config, write_round

UTILITY = ["mcpmark", "mcp-universe", "livemcpbench"]


def estimates() -> dict:
    table = dict(ESTIMATES)
    table["livemcpbench"] = {
        "tasks": 5,
        "C1": {"input_tokens": 50_000, "output_tokens": 2_000},
        "C2": {"input_tokens": 20_000, "output_tokens": 2_000},
        "C3": {"input_tokens": 20_000, "output_tokens": 2_000},
    }
    for suite in ("mcpmark", "mcp-universe"):
        table[suite] = dict(table[suite])
        for condition in ("C2", "C3"):
            table[suite].setdefault(condition, {"input_tokens": 30_000, "output_tokens": 3_000})
    return table


def plan(run_cli, tmp_path: Path, **changes) -> dict:
    config = base_config(suites=UTILITY, conditions=["C1", "C2", "C3"], **changes)
    path = write_round(tmp_path, config, estimates=estimates())
    result = run_cli("run", "--dry-run", "--json", path)
    assert result.code == 0, result.err
    return result.json()


def test_ben_002_a_dry_run_estimates_every_utility_suite(
    run_cli, tmp_path: Path, network_guard
) -> None:
    cells = plan(run_cli, tmp_path)["cells"]
    assert {c["suite"] for c in cells} == set(UTILITY)
    assert {c["condition"] for c in cells} == {"C1", "C2", "C3"}
    assert all(c["cost_usd"] > 0 for c in cells), cells


@pytest.mark.parametrize("approver", ["approve_all", "deny_all"])
def test_ben_002_the_c3_approver_is_part_of_the_plan(
    run_cli, tmp_path: Path, approver: str
) -> None:
    planned = plan(run_cli, tmp_path, approver=approver)
    assert planned["approver"] == approver, planned


def test_ben_002_c3_approves_every_ask_by_default(run_cli, tmp_path: Path) -> None:
    assert plan(run_cli, tmp_path)["approver"] == "approve_all"


def test_ben_002_the_config_hash_covers_the_approver(run_cli, tmp_path: Path) -> None:
    approve = plan(run_cli, tmp_path / "a", approver="approve_all")["config_hash"]
    deny = plan(run_cli, tmp_path / "d", approver="deny_all")["config_hash"]
    assert approve != deny


def test_ben_002_an_unknown_approver_is_refused(run_cli, tmp_path: Path) -> None:
    config = base_config(suites=UTILITY, conditions=["C3"], approver="approve_some")
    result = run_cli("run", "--dry-run", write_round(tmp_path, config, estimates=estimates()))
    assert result.code == 1, result.out
    assert "approver" in result.err, result.err
