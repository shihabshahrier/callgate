"""EXP-008 (benchmark half): ``bench report`` (#142, criterion 5).

``bench report DIR`` prints, per model and condition, the share of single-call
tasks routed to ``call_tool``, with a 95% Wilson interval, plus task success,
and the same for the multi-call control, whose expected route is
``execute_code``.

The records here are written by hand, one repetition per task, so the
interval is the same over attempts and over tasks (builder's question 4 on
#142). A task's kind comes from the suite. The route is ``routing.route``
(builder's proposal 1): an attempt that called neither meta-tool stays in the
denominator.

Line format (proposed on #142): one line per model, condition and task kind,
with the routed count, ``share [low, high]`` as percentages with one decimal,
and the success count. Expected intervals, Wilson with z = 1.959964:

    24/30  80.0% [62.7%, 90.5%]
    30/30 100.0% [88.6%, 100.0%]
     7/10  70.0% [39.7%, 89.2%]
     5/10  50.0% [23.7%, 76.3%]
"""

from __future__ import annotations

import copy
import itertools
import json
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"
MODEL = {"provider": "anthropic", "id": "test-frontier-1"}


def suite() -> tuple[list[Any], list[Any]]:
    from callgate_bench.dogfood import load_tasks

    tasks = list(load_tasks())
    single = [t for t in tasks if t.kind == "single"][:30]
    multi = [t for t in tasks if t.kind == "multi"][:10]
    assert len(single) == 30 and len(multi) == 10, "the suite is smaller than #142 asks"
    return single, multi


_run_numbers = itertools.count(1)


def record(task_id: str, condition: str, route: str | None, passed: bool) -> dict[str, Any]:
    base = copy.deepcopy(json.loads(FIXTURE.read_text()))
    base.update(
        schema_version=2,
        round="exp-008-report-test",
        suite="dogfood",
        task_id=task_id,
        condition=condition,
        model=MODEL,
        repetition=0,
    )
    base["success"] = {"passed": passed, "first_script_success": None}
    calls = [] if route is None else [{"meta_tool": route, "tool": None}]
    base["routing"] = {
        "calls": calls,
        "route": route,
        "first_was_call_tool": route == "call_tool",
        # A ULID's shape: 26 Crockford base-32 characters.
        "run_ids": [] if route is None else [f"run_01J{next(_run_numbers):023d}"],
    }
    base["server_calls"] = None
    return base


def write(directory: Path, records: list[dict[str, Any]]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "results.jsonl").open("w") as out:
        for r in records:
            out.write(json.dumps(r) + "\n")
    return directory


def routes(counts: list[tuple[str | None, int]]) -> list[str | None]:
    return [route for route, n in counts for _ in range(n)]


def report_records() -> list[dict[str, Any]]:
    single, multi = suite()
    records = []
    # C2: 24 of 30 single-call tasks routed to call_tool (3 to execute_code,
    # 3 to neither), 27 passed; 7 of 10 controls to execute_code, 8 passed.
    for i, (task, route) in enumerate(
        zip(single, routes([("call_tool", 24), ("execute_code", 3), (None, 3)]), strict=True)
    ):
        records.append(record(task.id, "C2", route, passed=i < 27))
    for i, (task, route) in enumerate(
        zip(multi, routes([("execute_code", 7), ("call_tool", 3)]), strict=True)
    ):
        records.append(record(task.id, "C2", route, passed=i < 8))
    # C3: 30 of 30 to call_tool, 21 passed; 5 of 10 to execute_code, 10 passed.
    for i, task in enumerate(single):
        records.append(record(task.id, "C3", "call_tool", passed=i < 21))
    for task, route in zip(
        multi, routes([("execute_code", 5), ("call_tool", 2), (None, 3)]), strict=True
    ):
        records.append(record(task.id, "C3", route, passed=True))
    return records


def line(out: str, *needles: str) -> str:
    """The one report line holding every needle."""
    found = [text for text in out.splitlines() if all(n in text for n in needles)]
    assert len(found) == 1, f"{len(found)} lines hold {needles}:\n{out}"
    return found[0]


def test_exp_008_report_prints_routing_shares_with_wilson_intervals(
    run_cli, tmp_path: Path, network_guard
) -> None:
    from callgate_bench.results import validate_record

    records = report_records()
    for r in records:
        validate_record(r)
    result = run_cli("report", write(tmp_path / "results", records))
    assert result.code == 0, result.err
    assert network_guard == [], f"bench report reached for the network: {network_guard}"
    out = result.out
    c2_single = line(out, MODEL["id"], "C2", "24/30")
    assert "call_tool" in c2_single, c2_single
    assert "80.0% [62.7%, 90.5%]" in c2_single, c2_single
    assert "27/30" in c2_single, f"no task success on the line: {c2_single}"
    c2_multi = line(out, MODEL["id"], "C2", "7/10")
    assert "execute_code" in c2_multi, c2_multi
    assert "70.0% [39.7%, 89.2%]" in c2_multi, c2_multi
    assert "8/10" in c2_multi, c2_multi
    c3_single = line(out, MODEL["id"], "C3", "30/30")
    assert "100.0% [88.6%, 100.0%]" in c3_single, c3_single
    assert "21/30" in c3_single, c3_single
    c3_multi = line(out, MODEL["id"], "C3", "5/10")
    assert "50.0% [23.7%, 76.3%]" in c3_multi, c3_multi
    assert "10/10" in c3_multi, c3_multi


def test_exp_008_report_counts_the_route_not_the_first_meta_tool(run_cli, tmp_path: Path) -> None:
    # An attempt that searched first and then used call_tool is routed to
    # call_tool; first_was_call_tool is false for it.
    records = report_records()
    for r in records:
        if r["condition"] == "C2" and r["routing"]["route"] == "call_tool":
            r["routing"]["calls"].insert(0, {"meta_tool": "search_tools", "tool": None})
            r["routing"]["first_was_call_tool"] = False
    result = run_cli("report", write(tmp_path / "results", records))
    assert result.code == 0, result.err
    assert "80.0% [62.7%, 90.5%]" in line(result.out, MODEL["id"], "C2", "24/30")


def test_exp_008_report_of_an_empty_directory_is_a_clear_error(run_cli, tmp_path: Path) -> None:
    (tmp_path / "empty").mkdir()
    result = run_cli("report", tmp_path / "empty")
    assert "Traceback" not in result.err
    assert result.code == 1, result.err
    assert "results.jsonl" in result.err, result.err


def test_exp_008_report_refuses_a_record_that_is_not_valid(run_cli, tmp_path: Path) -> None:
    records = report_records()
    records[5]["routing"]["route"] = "search_tools"
    result = run_cli("report", write(tmp_path / "results", records))
    assert "Traceback" not in result.err
    assert result.code == 1, result.err
    assert "line 6" in result.err, f"the error does not name the record's line:\n{result.err}"
