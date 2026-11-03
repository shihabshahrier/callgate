"""EXP-008: what `bench report` decides (decisions on #142, review on #143).

- Records of different configs are never pooled.
- The route share is given over attempts and over tasks (a task counts as
  routed when most of its repetitions are); EXP-008 passes when both are at
  least 80%.
- Attempts cut off at `max_tokens` are left out and counted apart.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"
MODEL = {"provider": "anthropic", "id": "test-frontier-1"}
OTHER_HASH = "sha256:" + "1" * 64


def single_ids(n: int) -> list[str]:
    from callgate_bench.dogfood import load_tasks

    return [t.id for t in load_tasks() if t.kind == "single"][:n]


def record(task_id: str, route: str | None, *, repetition: int = 0, **changes: Any) -> dict:
    base = copy.deepcopy(json.loads(FIXTURE.read_text()))
    base.update(
        schema_version=2,
        round="exp-008-gate",
        suite="dogfood",
        task_id=task_id,
        condition="C2",
        model=MODEL,
        repetition=repetition,
    )
    base["success"] = {"passed": route == "call_tool", "first_script_success": None}
    base["routing"] = {
        "calls": [] if route is None else [{"meta_tool": route, "tool": None}],
        "route": route,
        "first_was_call_tool": route == "call_tool",
        "run_ids": [],
    }
    base["server_calls"] = None
    base.update(changes)
    return base


def write(directory: Path, records: list[dict]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    return directory


def lines_with(out: str, *needles: str) -> list[str]:
    return [line for line in out.splitlines() if all(n in line for n in needles)]


def test_exp_008_report_never_pools_two_configs(run_cli, tmp_path: Path) -> None:
    ids = single_ids(10)
    records = [record(i, "call_tool") for i in ids]
    records += [record(i, None, config_hash=OTHER_HASH) for i in ids]
    result = run_cli("report", write(tmp_path / "r", records))
    assert result.code == 0, result.err
    rows = lines_with(result.out, MODEL["id"], "C2", "single")
    assert len(rows) == 2, result.out
    assert any("10/10" in row for row in rows) and any("0/10" in row for row in rows), rows
    assert OTHER_HASH in result.out


def test_exp_008_report_gives_the_share_over_tasks_and_gates_on_both(
    run_cli, tmp_path: Path
) -> None:
    # 10 tasks, 3 repetitions each. 8 tasks routed in 2 of 3 repetitions
    # (most), 2 in none: 16/30 attempts (53.3%) but 8/10 tasks (80.0%).
    records = []
    for n, task_id in enumerate(single_ids(10)):
        for repetition in range(3):
            routed = n < 8 and repetition < 2
            records.append(record(task_id, "call_tool" if routed else None, repetition=repetition))
    result = run_cli("report", write(tmp_path / "r", records))
    assert result.code == 0, result.err
    (row,) = lines_with(result.out, MODEL["id"], "C2", "single")
    assert "16/30 53.3%" in row, row
    assert "8/10 80.0%" in row, row
    gate = lines_with(result.out, f"{MODEL['provider']}/{MODEL['id']} C2:")
    assert gate == [f"  {MODEL['provider']}/{MODEL['id']} C2: fail"], result.out


def test_exp_008_report_a_task_is_routed_only_when_most_of_its_repetitions_are(
    run_cli, tmp_path: Path
) -> None:
    # Re-verification of 1ddc14c: "most" is more than half. 10 tasks: 6
    # routed in 2 of 3 repetitions (routed), 2 in 1 of 3 (not routed), and 2
    # in 2 of 4 (half, not routed). So 6/10 tasks; counting a task routed
    # when any repetition is would give 10/10, and when half are, 8/10.
    plan = [(2, 3)] * 6 + [(1, 3)] * 2 + [(2, 4)] * 2
    records = []
    for task_id, (routed, repetitions) in zip(single_ids(10), plan, strict=True):
        for repetition in range(repetitions):
            route = "call_tool" if repetition < routed else None
            records.append(record(task_id, route, repetition=repetition))
    result = run_cli("report", write(tmp_path / "r", records))
    assert result.code == 0, result.err
    (row,) = lines_with(result.out, MODEL["id"], "C2", "single")
    assert "18/32" in row, row
    assert "6/10 60.0%" in row, row


def test_exp_008_report_passes_the_gate_at_80_percent(run_cli, tmp_path: Path) -> None:
    ids = single_ids(10)
    records = [record(i, "call_tool" if n < 8 else "execute_code") for n, i in enumerate(ids)]
    result = run_cli("report", write(tmp_path / "r", records))
    assert result.code == 0, result.err
    assert f"  {MODEL['provider']}/{MODEL['id']} C2: pass" in result.out.splitlines()


def test_exp_008_report_leaves_cut_off_attempts_out_and_counts_them(
    run_cli, tmp_path: Path
) -> None:
    ids = single_ids(5)
    records = [record(i, "call_tool") for i in ids[:4]]
    records.append(
        record(
            ids[4],
            None,
            harness_error="cut off: the response reached max_tokens (16000) before it finished",
        )
    )
    result = run_cli("report", write(tmp_path / "r", records))
    assert result.code == 0, result.err
    (row,) = lines_with(result.out, MODEL["id"], "C2", "single")
    assert "4/4 100.0%" in row, row
    assert "1 attempts left out: a response was cut off at max_tokens" in result.out
