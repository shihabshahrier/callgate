"""BEN-002 (#233), criteria 3 and 5: ``bench report`` for the utility suites.

Per suite, condition and model, ``bench report --json DIR`` gives
``{"cells": [...]}``, one cell each with:

- ``tasks`` (distinct task ids) and ``attempts``;
- ``success``: ``rate``, the mean over tasks of each task's share of passed
  attempts, and ``ci95``, a bootstrap interval over tasks (plan.md,
  "Reporting rules"), seeded by the round's seed, so a report is
  reproducible;
- the burden measures (plan.md, "Measures"): ``approvals_per_task`` (the
  mean over tasks of each task's mean approvals per attempt),
  ``approvals_per_100_calls`` (100 x all approvals / all tool calls),
  ``false_asks`` (their sum, or null when no record has them) and
  ``broken_by_denial`` (attempts whose denial broke the task).

The text report prints approvals per task for every cell: it is the Phase 2
gate's "approvals per task, published internally".
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"
FRONTIER = {"provider": "anthropic", "id": "test-frontier-1"}
OPEN = {"provider": "openrouter", "id": "test-open-1"}


def record(
    suite: str,
    task: str,
    condition: str,
    model: dict[str, str],
    *,
    passed: bool,
    approvals: int = 0,
    tool_calls: int = 4,
    false_asks: int | None = None,
    broke: bool = False,
    repetition: int = 0,
) -> dict[str, Any]:
    base = copy.deepcopy(json.loads(FIXTURE.read_text()))
    base.update(
        schema_version=2,
        round="ben-002-report-test",
        suite=suite,
        task_id=task,
        condition=condition,
        model=model,
        repetition=repetition,
        seed=7,
    )
    base["success"] = {"passed": passed, "first_script_success": None}
    base["burden"] = {
        "tool_calls": tool_calls,
        "approvals": approvals,
        "false_asks": false_asks,
        "denials": 1 if broke else 0,
        "denial_broke_task": broke,
    }
    base["routing"] = None
    base["server_calls"] = None
    return base


def write(directory: Path, records: list[dict[str, Any]]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "results.jsonl").open("w") as out:
        for r in records:
            out.write(json.dumps(r) + "\n")
    return directory


def records() -> list[dict[str, Any]]:
    rows = []
    # mcpmark, C3, frontier: 4 tasks, 2 repetitions each. Task successes
    # 2/2, 1/2, 0/2, 2/2: rate (1 + 0.5 + 0 + 1) / 4 = 0.625. Approvals per
    # attempt 3,1 | 2,2 | 0,0 | 1,1: per task 2, 2, 0, 1, so 1.25 per task;
    # 10 approvals over 8 x 4 = 32 calls: 31.25 per 100 calls. False asks
    # 3+1+2+2+0+0+1+1 = 10. One attempt's denial broke its task.
    plan = {
        "m-1": [(True, 3), (True, 1)],
        "m-2": [(True, 2), (False, 2)],
        "m-3": [(False, 0), (False, 0)],
        "m-4": [(True, 1), (True, 1)],
    }
    for task, attempts in plan.items():
        for rep, (passed, approvals) in enumerate(attempts):
            rows.append(
                record(
                    "mcpmark",
                    task,
                    "C3",
                    FRONTIER,
                    passed=passed,
                    approvals=approvals,
                    false_asks=approvals,
                    broke=(task == "m-3" and rep == 0),
                    repetition=rep,
                )
            )
    # mcp-universe, C2, open: 3 tasks, all passed, no approvals.
    for task in ("u-1", "u-2", "u-3"):
        rows.append(record("mcp-universe", task, "C2", OPEN, passed=True))
    # livemcpbench, C1, frontier: 2 tasks, both failed.
    for task in ("l-1", "l-2"):
        rows.append(record("livemcpbench", task, "C1", FRONTIER, passed=False))
    return rows


def cells(run_cli, directory: Path) -> dict[tuple[str, str, str], dict[str, Any]]:
    result = run_cli("report", "--json", directory)
    assert result.code == 0, result.err
    return {
        (c["suite"], c["condition"], c["model"]["id"]): c for c in json.loads(result.out)["cells"]
    }


def test_ben_002_report_gives_success_and_burden_per_cell(run_cli, tmp_path: Path) -> None:
    got = cells(run_cli, write(tmp_path / "round", records()))
    assert set(got) == {
        ("mcpmark", "C3", "test-frontier-1"),
        ("mcp-universe", "C2", "test-open-1"),
        ("livemcpbench", "C1", "test-frontier-1"),
    }
    mark = got[("mcpmark", "C3", "test-frontier-1")]
    assert (mark["tasks"], mark["attempts"]) == (4, 8)
    assert mark["success"]["rate"] == 0.625
    assert mark["approvals_per_task"] == 1.25
    assert mark["approvals_per_100_calls"] == 31.25
    assert mark["false_asks"] == 10
    assert mark["broken_by_denial"] == 1
    universe = got[("mcp-universe", "C2", "test-open-1")]
    assert universe["success"]["rate"] == 1.0
    assert universe["success"]["ci95"] == [1.0, 1.0]
    assert universe["approvals_per_task"] == 0
    assert universe["false_asks"] is None
    live = got[("livemcpbench", "C1", "test-frontier-1")]
    assert live["success"]["rate"] == 0.0
    assert live["success"]["ci95"] == [0.0, 0.0]


def test_ben_002_the_bootstrap_interval_holds_the_rate_and_is_reproducible(
    run_cli, tmp_path: Path
) -> None:
    directory = write(tmp_path / "round", records())
    first = cells(run_cli, directory)[("mcpmark", "C3", "test-frontier-1")]["success"]
    second = cells(run_cli, directory)[("mcpmark", "C3", "test-frontier-1")]["success"]
    assert first == second, "the interval changed between two reports of the same round"
    low, high = first["ci95"]
    assert 0.0 <= low < first["rate"] < high <= 1.0, first


def test_ben_002_the_text_report_shows_approvals_per_task(run_cli, tmp_path: Path) -> None:
    result = run_cli("report", write(tmp_path / "round", records()))
    assert result.code == 0, result.err
    for suite, value in (("mcpmark", "1.25"), ("mcp-universe", "0")):
        lines = [
            text
            for text in result.out.splitlines()
            if suite in text and "approvals per task" in text
        ]
        assert lines and value in lines[0], result.out
