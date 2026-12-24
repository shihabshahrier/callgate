"""BEN-002 (#233): a cell a suite's own protocol rules out is reported as
not applicable, with the reason, and never run.

Ruling 2 on #259: LiveMCPBench runs in C2 and C3 only. Its own protocol is a
retrieval copilot over its 525 tools; handing them all to a model in C1 is
neither faithful nor possible under the 128-tool limit. So the plan, the run
and the manifest report ``livemcpbench`` x ``C1`` as ``not_applicable`` with
that reason, its cost is not estimated, and no attempt of it is made.
"""

from __future__ import annotations

from pathlib import Path

from support import base_config, write_round
from test_ben_002_config import UTILITY, estimates

from callgate_bench.config import load_config
from callgate_bench.manifest import manifest
from callgate_bench.runner import unrunnable


def _round(tmp_path: Path, conditions: list[str]) -> Path:
    config = base_config(suites=UTILITY, conditions=conditions)
    return write_round(tmp_path, config, estimates=estimates())


def _assert_reason(entry: dict) -> None:
    assert entry["suite"] == "livemcpbench" and entry["condition"] == "C1", entry
    reason = entry["reason"]
    assert "128" in reason and "#259" in reason, reason


def test_ben_002_livemcpbench_in_c1_is_not_applicable_in_the_plan(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", "--json", _round(tmp_path, ["C1", "C2", "C3"]))
    assert result.code == 0, result.err
    planned = result.json()
    cells = {(c["suite"], c["condition"]) for c in planned["cells"]}
    assert ("livemcpbench", "C1") not in cells, cells
    assert {("livemcpbench", "C2"), ("livemcpbench", "C3"), ("mcpmark", "C1")} <= cells
    (entry,) = planned["not_applicable"]
    _assert_reason(entry)
    # Its cost is not in the estimate.
    assert planned["estimated_cost_usd"] == sum(c["cost_usd"] for c in planned["cells"])

    text = run_cli("run", "--dry-run", _round(tmp_path / "text", ["C1", "C2"]))
    assert text.code == 0, text.err
    assert "not applicable: livemcpbench C1" in text.out, text.out


def test_ben_002_a_round_without_such_a_cell_lists_none(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", "--json", _round(tmp_path, ["C2", "C3"]))
    assert result.code == 0, result.err
    assert result.json()["not_applicable"] == []


def test_ben_002_a_not_applicable_cell_is_no_runner_problem(tmp_path: Path) -> None:
    config = load_config(_round(tmp_path, ["C1", "C2"]))
    problems = unrunnable(config)
    assert not any("livemcpbench x C1" in p for p in problems), problems


def test_ben_002_the_manifest_lists_not_applicable_cells(tmp_path: Path) -> None:
    config = load_config(_round(tmp_path, ["C1", "C2"]))
    (entry,) = manifest(config)["not_applicable"]
    _assert_reason(entry)
    other = load_config(_round(tmp_path / "other", ["C2"]))
    assert "not_applicable" not in manifest(other)


def test_ben_002_a_round_of_only_not_applicable_cells_runs_nothing(tmp_path: Path) -> None:
    """A real run makes no attempt of a not-applicable cell, starts no server
    for it, needs no image for it, and says so in its manifest."""
    import json

    from test_ben_002_run import run_suite

    from callgate_bench.suites import SUITES

    task = SUITES["livemcpbench"].load_tasks()[0].id
    # The run asks the model nothing: its script is empty.
    done, out, _, docker_log = run_suite(
        tmp_path, [], suite="livemcpbench", conditions=("C1",), task_ids=[task]
    )
    assert done.code == 0, done.err
    assert not (out / "results.jsonl").exists() or not (out / "results.jsonl").read_text()
    assert not docker_log.exists() or not docker_log.read_text(), "a server or image was touched"
    (entry,) = json.loads((out / "manifest.json").read_text())["not_applicable"]
    _assert_reason(entry)


def test_ben_002_a_not_applicable_cell_needs_no_estimate(run_cli, tmp_path: Path) -> None:
    """The plan never prices ``livemcpbench`` x ``C1``, so a round with C1
    needs no estimate for it, and one in the table does not change the
    round's hash: the hash covers only the entries the round uses (found
    while writing the round files on #12)."""
    table = estimates()
    del table["livemcpbench"]["C1"]
    config = base_config(suites=UTILITY, conditions=["C1", "C2"])
    without = run_cli("run", "--dry-run", "--json", write_round(tmp_path, config, estimates=table))
    assert without.code == 0, without.err
    planned = without.json()
    cells = {(c["suite"], c["condition"]) for c in planned["cells"]}
    assert ("livemcpbench", "C1") not in cells, cells
    assert {("livemcpbench", "C2"), ("mcpmark", "C1")} <= cells, cells

    with_entry = run_cli("run", "--dry-run", "--json", _round(tmp_path / "with", ["C1", "C2"]))
    assert with_entry.code == 0, with_entry.err
    assert with_entry.json()["config_hash"] == planned["config_hash"]
