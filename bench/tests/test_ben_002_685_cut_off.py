"""BEN-002 (#685, the architect's ruling 8162985039; point 1 of 8162993930
on #556): what a reply cut off at ``max_tokens`` counts as.

- **A utility suite** (``suite_attempt``: MCPMark, MCP-Universe,
  LiveMCPBench): the attempt ends and counts, in C1 to C4, whether or not a
  tool was called first. It is graded as it stands, its record has
  ``cut_off: true``, and a cut-off alone is never a ``harness_error``. The
  round gives every condition the same ``max_tokens``, so running into it is
  the condition's own result.
- **The routing round** (dogfood) keeps #143's rule: no route taken means
  nothing to count.
- **The report of a utility round** says, per condition, how many counted
  attempts ended at a cut-off.
- **A C4 response that takes the count past ``max_turns`` and is cut off**
  ends at ``max_turns``, with its line, before the cut-off is looked at.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    MODEL_IDS,
    Call,
    CodeAnswer,
    CodeCalls,
    Raw,
    real_run,
    reference_model,
    replay,
    results,
)
from test_ben_002_c4 import run_c4, solving_calls, transcript
from test_ben_002_run import run_suite


def cut(text: str = "The files are") -> Raw:
    """A response that reached ``max_tokens`` mid-text."""
    return Raw(
        200,
        {
            "id": "msg_cut",
            "type": "message",
            "role": "assistant",
            "model": MODEL_IDS[ANTHROPIC],
            "content": [{"type": "text", "text": text}],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 10, "output_tokens": 100},
        },
    )


def counted_as_it_stands(record: dict[str, Any]) -> None:
    assert record["harness_error"] is None, record["harness_error"]
    assert record["cut_off"] is True, record.get("cut_off")
    assert record["success"]["passed"] is False, record["success"]


CREATE = {"path": "/work/uppercase"}


@pytest.mark.parametrize("first", ["a_tool_call", "nothing"])
@pytest.mark.parametrize("condition", ["C1", "C2"])
def test_ben_002_685_a_utility_attempt_cut_off_counts_as_it_stands(
    tmp_path: Path, condition: str, first: str
) -> None:
    # The issue's two cases (a tool call that works, then the cut-off), and
    # the same with no tool call before it. C1 calls the server's tool
    # directly; C2 through callgate.
    if condition == "C1":
        call = Call("filesystem__create_directory", CREATE)
    else:
        call = Call("call_tool", {"tool": "filesystem.create_directory", "arguments": CREATE})
    steps = ([call] if first == "a_tool_call" else []) + [cut()]
    done, out, _, _ = run_suite(tmp_path, replay(*steps), conditions=(condition,))
    assert done.code == 0, done.err
    (record,) = results(out)
    counted_as_it_stands(record)
    # The report of the round says it, on the cell's line.
    from callgate_bench.report import report

    lines = [line for line in report(out).splitlines() if f"  {condition}  " in line]
    assert lines and "1 cut off at max_tokens" in lines[0], lines


def test_ben_002_685_a_c4_attempt_cut_off_after_its_code_runs_counts_as_it_stands(
    tmp_path: Path,
) -> None:
    calls = solving_calls()
    steps = [CodeCalls(calls[:1]), CodeCalls(calls[1:2], ended=True)]
    done, out, _, _, _ = run_c4(tmp_path, replay(*steps, CodeAnswer("partial", cut_off=True)))
    assert done.code == 0, done.err
    (record,) = results(out)
    counted_as_it_stands(record)


def test_ben_002_685_a_c4_response_past_max_turns_and_cut_off_ends_at_max_turns(
    tmp_path: Path,
) -> None:
    # The reviewer's case on #556: twenty code runs, and the response with
    # the twentieth's result cut at `max_tokens`, 21 turns of 20. It ends at
    # `max_turns`, with its line, before the cut-off is looked at; counted.
    calls = solving_calls()
    steps = [CodeCalls((calls[0],))] + [CodeCalls((calls[0],), ended=True) for _ in range(19)]
    done, out, _, _, requests = run_c4(
        tmp_path, replay(*steps, CodeAnswer("partial", cut_off=True))
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert len(requests) == 21, len(requests)
    kinds = [entry.get("kind") for entry in transcript(out, record)]
    assert "max_turns" in kinds, kinds


@pytest.mark.parametrize("case", ["no_route", "routed"])
def test_ben_002_685_the_routing_round_keeps_143s_rule(tmp_path: Path, case: str) -> None:
    # Dogfood: a cut-off before any route is the harness's (nothing to
    # count); one after the route counts, with `routing.cut_off`.
    from callgate_bench.dogfood import load_tasks
    from callgate_bench.report import CUT_OFF_ERROR

    task = next(t for t in load_tasks() if t.kind == "single")
    base = reference_model([task])

    def model(talk: Any) -> Any:
        if case == "routed" and talk.turns == 0:
            return base(talk)
        return cut("The stock levels are")

    run = real_run(tmp_path, model, task_ids=[task.id], run={"max_tokens": 100})
    assert "Traceback" not in run.done.err, run.done.err
    (record,) = run.records()
    if case == "no_route":
        assert CUT_OFF_ERROR.fullmatch(record["harness_error"] or ""), record["harness_error"]
    else:
        assert record["harness_error"] is None, record["harness_error"]
        assert record["routing"]["cut_off"] is True, record["routing"]
