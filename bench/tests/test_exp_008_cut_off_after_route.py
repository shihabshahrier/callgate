"""EXP-008: a response cut off at ``max_tokens`` after the model chose its
route, and a cut-off that comes with a harness failure (#143's
re-verification).

- The model chose already, so the attempt counts in the shares; the record
  says it was cut off (``routing.cut_off``), and ``bench report`` lists such
  attempts apart.
- A cut-off with an I1 mismatch (or a journal error) is the harness's
  failure: ``bench report`` counts it with the attempts the harness could not
  finish, not with the cut-offs.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from fakes import ANTHROPIC, MODEL_IDS, Raw, real_run, reference_model

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"


def test_exp_008_a_cut_off_after_the_route_is_taken_keeps_the_route(tmp_path: Path) -> None:
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    base = reference_model([task])

    def model(talk):
        if talk.turns == 0:
            return base(talk)
        return Raw(
            200,
            {
                "id": "msg_cut",
                "type": "message",
                "role": "assistant",
                "model": MODEL_IDS[ANTHROPIC],
                "content": [{"type": "text", "text": "The stock levels are"}],
                "stop_reason": "max_tokens",
                "usage": {"input_tokens": 10, "output_tokens": 100},
            },
        )

    run = real_run(tmp_path, model, task_ids=[task.id], run={"max_tokens": 100})
    assert "Traceback" not in run.done.err, run.done.err
    (record,) = run.records()
    assert record["harness_error"] is None, record["harness_error"]
    assert record["routing"]["route"] == "call_tool", record["routing"]
    assert record["routing"]["cut_off"] is True, record["routing"]


def record(task_id: str, route: str | None, harness_error: str | None, cut_off: bool) -> dict:
    base = copy.deepcopy(json.loads(FIXTURE.read_text()))
    base.update(
        schema_version=2,
        round="exp-008-cut-off",
        suite="dogfood",
        task_id=task_id,
        condition="C2",
        model={"provider": "anthropic", "id": "test-frontier-1"},
        harness_error=harness_error,
        server_calls=None,
    )
    base["success"] = {"passed": route == "call_tool", "first_script_success": None}
    base["routing"] = {
        "calls": [] if route is None else [{"meta_tool": route, "tool": None}],
        "route": route,
        "first_was_call_tool": route == "call_tool",
        "run_ids": [],
        "cut_off": cut_off,
    }
    return base


def test_exp_008_report_counts_a_late_cut_off_and_lets_an_i1_failure_win(
    run_cli, tmp_path: Path
) -> None:
    from callgate_bench.dogfood import load_tasks

    ids = [t.id for t in load_tasks() if t.kind == "single"][:4]
    cut = "cut off: the response reached max_tokens (16000) before it finished"
    records = [
        record(ids[0], "call_tool", None, False),
        # Cut off after `call_tool`: counted, and listed.
        record(ids[1], "call_tool", None, True),
        # Cut off before any route: left out as a cut-off.
        record(ids[2], None, cut, True),
        # Cut off, and an I1 mismatch: the harness failed.
        record(ids[3], None, f"{cut}; I1 reconciliation failed: x", True),
    ]
    directory = tmp_path / "r"
    directory.mkdir()
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    result = run_cli("report", directory)
    assert result.code == 0, result.err
    (row,) = [line for line in result.out.splitlines() if "C2" in line and "single" in line]
    assert "2/2 100.0%" in row, row
    assert "1 attempts left out: a response was cut off at max_tokens" in result.out
    assert "1 attempts counted although a response was cut off at max_tokens" in result.out
    assert "1 attempts left out: the harness could not finish them (harness_error)" in result.out, (
        result.out
    )


def test_exp_008_the_report_matches_the_runners_cut_off_error_whole() -> None:
    # The tester's note on ee7f8c5: the report recognises a cut-off by the
    # runner's own message, matched whole, not by the absence of "; ".
    from callgate_bench.runner import CUT_OFF_ERROR, cut_off_error

    assert CUT_OFF_ERROR.fullmatch(cut_off_error(16000))
    assert not CUT_OFF_ERROR.fullmatch(f"{cut_off_error(16000)}; I1 reconciliation failed: x")
    assert not CUT_OFF_ERROR.fullmatch("cut off: something else")
