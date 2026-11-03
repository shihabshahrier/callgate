"""BEN-001, EXP-008: the docs for the routing benchmark (#142, criterion 7).

``bench/README.md`` gives the one command the owner runs and its expected
cost from ``--dry-run``; ``docs/benchmark/plan.md``'s phase plan puts the
dogfood routing suite in Phase 1. The command runs a committed round
(``rounds/phase1-routing.toml``, builder's proposal 8 on #142), and the cost
the README states is what ``bench run --dry-run`` prints for it.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
README = BENCH / "README.md"
PLAN = BENCH.parent / "docs" / "benchmark" / "plan.md"


def owner_command() -> tuple[str, Path]:
    """The README's real-run command for a committed round, and that round."""
    commands = [
        line.strip()
        for line in README.read_text().splitlines()
        if re.search(r"\bbench run\b", line) and "--dry-run" not in line and "rounds/" in line
    ]
    assert len(commands) == 1, f"the README has {len(commands)} real-run commands: {commands}"
    match = re.search(r"(rounds/\S+\.toml)", commands[0])
    assert match, commands[0]
    return commands[0], BENCH / match.group(1)


def test_ben_001_run_readme_names_the_owners_command_and_a_committed_round() -> None:
    _, round_path = owner_command()
    assert round_path.is_file(), f"{round_path} is not committed"
    config = tomllib.loads(round_path.read_text())
    assert config["suites"] == ["dogfood"], config["suites"]
    assert sorted(config["conditions"]) == ["C2", "C3"], config["conditions"]
    assert config["models"], "the round names no model"
    assert "CALLGATE_BIN" in README.read_text(), "the README does not say to set CALLGATE_BIN"
    assert "keys.env" in README.read_text(), "the README does not say where the key goes"


def test_ben_001_run_readme_states_the_dry_run_cost_of_that_round(run_cli) -> None:
    from callgate_bench.plan import usd

    _, round_path = owner_command()
    result = run_cli("run", "--dry-run", "--json", round_path)
    assert result.code == 0, result.err
    plan = result.json()
    assert plan["within_budget"], "the committed round is over its own budget"
    cost = usd(plan["estimated_cost_usd"])
    assert cost in README.read_text(), f"the README does not state the dry-run cost {cost}"


def test_ben_001_run_readme_no_longer_says_real_runs_come_later() -> None:
    text = README.read_text()
    assert "Real model runs come later" not in text
    exit_codes = next(line for line in text.splitlines() if line.startswith("Exit codes"))
    assert "`5`" in exit_codes, f"exit code 5 (the budget stop) is not documented: {exit_codes}"


def test_ben_001_run_plan_md_puts_the_routing_suite_in_phase_1() -> None:
    text = PLAN.read_text()
    section = text[text.index("## Phase plan") :]
    rows = [line for line in section.splitlines() if line.startswith("| 1 |")]
    assert len(rows) == 1, rows
    assert "dogfood" in rows[0].lower() and "routing" in rows[0].lower(), rows[0]
