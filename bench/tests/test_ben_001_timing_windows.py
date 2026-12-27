"""BEN-001 (#445 follow-up, item (1) of the architect's 15:59 comment):
the journal's intervals are clipped to the runner's own tool-call windows
on the wall clock.

Once a request passes the short wait, the call answers `approval_pending`
and the model goes on; the approval's wait, `[at - latency_ms, at]`, then
lies partly outside the time the runner waited on tools. Only the part of
each journal interval inside one of the runner's windows is callgate's
or the servers' share of `tool_ms`. The runner records each tool call's
window (its wall start, and its start plus the time it waited) in the
attempt's transcript.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from test_ben_001_timing import _dogfood, _single_tasks
from test_ben_001_timing_intervals import BASE, _approval, _call, _document

from callgate_bench.runner import callgate_time

# The helpers' times are BASE plus their offsets; a window is wall time.
BASE_MS = round(BASE.timestamp() * 1000)


def _w(*pairs: tuple[int, int]) -> list[tuple[int, int]]:
    """Windows from offsets after BASE, in wall milliseconds."""
    return [(BASE_MS + start, BASE_MS + end) for start, end in pairs]


def test_ben_001_timing_an_approvals_wait_outside_the_runners_windows_adds_nothing() -> None:
    # A call of 300 ms ends at 1300; its approval was asked at 500 and
    # answered at 3000, while the model was elsewhere. The runner waited on
    # tools from 900 to 1400 only: 500 ms. Of the wait, 900 to 1000 and
    # 1300 to 1400 lie in that window and outside the call: 200 ms.
    documents = [_document([_call(1, 1300, 300)], [_approval(3000, 2500)])]
    assert callgate_time(500, "C3", documents, _w((900, 1400))) == (0, 200)


def test_ben_001_timing_unclipped_the_same_wait_is_more_than_the_tool_time() -> None:
    # What the clip is for: with no windows, the journal accounts for
    # 2,500 ms of 500.
    documents = [_document([_call(1, 1300, 300)], [_approval(3000, 2500)])]
    with pytest.raises(ValueError, match="2500"):
        callgate_time(500, "C3", documents)


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_a_call_outside_the_runners_windows_is_a_disagreement(
    condition: str,
) -> None:
    # A call is sent only while the runner waits on a tool call, so its
    # interval lies inside a window. Windows 1000-1200 and 1250-1400; a
    # call 1100-1300 lies 50 ms outside them: the sources disagree, and the
    # error names the tool time and the journal's figure.
    documents = [_document([_call(1, 1300, 200)])]
    with pytest.raises(ValueError, match=r"350.*200|200.*350"):
        callgate_time(350, condition, documents, _w((1000, 1200), (1250, 1400)))


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_a_call_past_a_window_by_the_rounding_counts_inside_it(
    condition: str,
) -> None:
    # Two clocks, each to the millisecond: a call that starts 2 ms before
    # its window and ends 2 ms after it is inside it, and counts only there.
    documents = [_document([_call(1, 1302, 304)])]
    own, waited = callgate_time(300, condition, documents, _w((1000, 1300)))
    assert own == 0, own
    assert waited == (0 if condition == "C3" else None), waited


def test_ben_001_timing_windows_that_overlap_count_once() -> None:
    documents = [_document([_call(1, 1300, 300)])]
    own, _ = callgate_time(400, "C2", documents, _w((1000, 1300), (1100, 1400)))
    assert own == 400 - 300, own


def test_ben_001_timing_no_windows_leave_nothing_of_an_approvals_wait() -> None:
    # An attempt that waited on no tool: an approval's wait is none of its
    # tool time.
    documents = [_document([], [_approval(3000, 2500)])]
    assert callgate_time(0, "C3", documents, []) == (0, 0)


def test_ben_001_timing_a_call_with_no_window_at_all_is_a_disagreement() -> None:
    documents = [_document([_call(1, 1300, 300)])]
    with pytest.raises(ValueError, match="300 ms"):
        callgate_time(0, "C2", documents, [])


def test_ben_001_timing_efficiency_clips_to_the_attempts_windows() -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.tool_ms = 500
    attempt.tool_windows = _w((900, 1400))
    documents = [_document([_call(1, 1300, 300)], [_approval(3000, 2500)])]
    efficiency = runner.efficiency(attempt, 2000, "C3", documents)
    assert efficiency["timing_error"] is None, efficiency
    assert (efficiency["callgate_ms"], efficiency["approval_wait_ms"]) == (0, 200), efficiency


@pytest.mark.serial  # #532: measures time
def test_ben_001_timing_the_runner_records_each_tool_calls_window(tmp_path: Path) -> None:
    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    (record,) = run.records()
    tools = [event for event in run.raw(record["transcript"]) if event["kind"] == "tool"]
    assert tools, "the attempt made no tool call"
    total = 0
    for event in tools:
        start, end = event["window"]
        assert isinstance(start, int) and isinstance(end, int), event
        assert end - start == event["ms"], event
        total += event["ms"]
    starts = [event["window"][0] for event in tools]
    assert starts == sorted(starts), starts
    assert total == record["efficiency"]["tool_ms"], (total, record["efficiency"])


# ---- the architect's conditions on the refinement (8042317262) -------------------------------


@pytest.mark.parametrize(
    ("start", "end", "inside"),
    [(998, 1300, True), (997, 1300, False), (1000, 1302, True), (1000, 1303, False)],
    ids=["start-at-the-allowance", "start-one-past", "end-at-the-allowance", "end-one-past"],
)
def test_ben_001_timing_a_calls_end_may_pass_its_window_by_the_rounding_and_no_more(
    start: int, end: int, inside: bool
) -> None:
    # Condition 1: the allowance is ROUNDING_MS at each end, on its own:
    # 2 ms past the window's start (or end) is inside it, 3 ms is not, even
    # with the other end exactly inside.
    from callgate_bench.runner import ROUNDING_MS

    assert ROUNDING_MS == 2
    documents = [_document([_call(1, end, end - start)])]
    if inside:
        assert callgate_time(300, "C2", documents, _w((1000, 1300))) == (0, None)
    else:
        with pytest.raises(ValueError, match="outside"):
            callgate_time(300, "C2", documents, _w((1000, 1300)))


def test_ben_001_timing_the_record_keeps_the_whole_wait_beside_the_clipped_one() -> None:
    # Condition 3: nothing is lost by the clip. `approval_wait_ms` is the
    # wait inside the tool windows; `approval_wait_whole_ms` is the
    # journal's whole wait, each approval from its ask to its answer.
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.tool_ms = 500
    attempt.tool_windows = _w((900, 1400))
    documents = [_document([_call(1, 1300, 300)], [_approval(3000, 2500)])]
    efficiency = runner.efficiency(attempt, 4000, "C3", documents)
    assert efficiency["approval_wait_ms"] == 200, efficiency
    assert efficiency["approval_wait_whole_ms"] == 2500, efficiency


def test_ben_001_timing_the_whole_wait_is_c3s_alone() -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.tool_ms = 500
    attempt.tool_windows = _w((900, 1400))
    documents = [_document([_call(1, 1300, 300)])]
    efficiency = runner.efficiency(attempt, 4000, "C2", documents)
    assert "approval_wait_whole_ms" not in efficiency, efficiency


def test_ben_001_timing_the_whole_wait_is_null_when_an_approval_has_no_usable_time() -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.tool_ms = 500
    attempt.tool_windows = _w((900, 1400))
    documents = [_document([_call(1, 1300, 300)], [_approval(3000, None)])]
    efficiency = runner.efficiency(attempt, 4000, "C3", documents)
    assert efficiency["approval_wait_whole_ms"] is None, efficiency


def test_ben_001_timing_only_c3_may_carry_a_whole_wait() -> None:
    import json

    from test_ben_002_report import FIXTURE

    from callgate_bench.results import ResultValidationError, validate_record

    record = json.loads(FIXTURE.read_text())
    record["condition"] = "C3"
    record["efficiency"]["approval_wait_ms"] = 0
    record["efficiency"]["approval_wait_whole_ms"] = 2500
    validate_record(record)
    record["condition"] = "C2"
    record["efficiency"]["approval_wait_ms"] = None
    with pytest.raises(ResultValidationError, match="approval_wait_whole_ms"):
        validate_record(record)


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_a_call_may_run_past_a_window_the_runner_cut(condition: str) -> None:
    # Condition 2: the runner cut its tool call at 3000; callgate waited on
    # the server until 5000. The call counts inside the window alone, and
    # is no disagreement.
    documents = [_document([_call(1, 5000, 4000)])]
    window = _w((1000, 3000))
    own, waited = callgate_time(2000, condition, documents, window, window[0])
    assert own == 0, own
    assert waited == (0 if condition == "C3" else None), waited


def test_ben_001_timing_only_the_cut_window_may_be_overrun() -> None:
    # A call past a window the runner did not cut is still a disagreement.
    documents = [_document([_call(1, 5000, 4000)])]
    windows = _w((1000, 3000), (6000, 7000))
    with pytest.raises(ValueError, match="outside"):
        callgate_time(3000, "C2", documents, windows, windows[1])


# ---- the architect's read of 449a10ae (8043161594) ---------------------------------------------


class _Session:
    """A session whose `call_tool` raises ``error`` after ``seconds``."""

    def __init__(self, error: BaseException, seconds: float = 0.05) -> None:
        self.error, self.seconds = error, seconds

    async def call_tool(self, name, arguments):
        import asyncio

        await asyncio.sleep(self.seconds)
        raise self.error


@pytest.mark.serial  # #532: holds a time bound; measures time
@pytest.mark.parametrize(
    "error",
    [RuntimeError("the transport broke"), __import__("asyncio").CancelledError()],
    ids=["another-error", "cancelled"],
)
def test_ben_001_timing_any_end_of_a_tool_call_keeps_its_window(error: BaseException) -> None:
    # Fix 4: whatever ends the call (an error the runner does not handle,
    # a cancellation), its window and its time are the attempt's.
    import asyncio

    from callgate_bench import runner
    from callgate_bench.providers import ToolCall

    attempt = runner.Attempt()
    call = ToolCall("1", "call_tool", {"tool": "notes.list_notes", "arguments": {}})

    async def go() -> None:
        # The call takes 1 s, so its window is 1 s or more from one closed
        # at once (#523, #488).
        await runner.Runner.call(None, attempt, _Session(error, 1.0), call)  # type: ignore[arg-type]

    with pytest.raises(type(error)):
        asyncio.run(go())
    (window,) = attempt.tool_windows
    assert window[1] - window[0] == attempt.usage.tool_ms >= 1000, (window, attempt.usage)


def test_ben_001_timing_a_call_of_no_duration_outside_every_window_is_a_disagreement() -> None:
    # Fix 5: an interval of length 0 is checked too.
    documents = [_document([_call(1, 2000, 0)])]
    with pytest.raises(ValueError, match="outside"):
        callgate_time(300, "C2", documents, _w((1000, 1300)))


def test_ben_001_timing_a_call_spanning_two_tool_calls_is_a_disagreement() -> None:
    # Fix 5: both ends of a call lie in one window; one that starts in a
    # tool call and ends in the next was not sent within either.
    documents = [_document([_call(1, 2100, 1200)])]
    with pytest.raises(ValueError, match="outside"):
        callgate_time(400, "C2", documents, _w((900, 1300), (1900, 2200)))


def test_ben_001_timing_an_attempt_with_no_tool_call_has_no_windows_not_no_check() -> None:
    # Fix 5: no windows is [], for records this code writes: a journal call
    # with no tool call to hold it is a disagreement.
    from callgate_bench import runner

    attempt = runner.Attempt()
    assert attempt.tool_windows == []
    documents = [_document([_call(1, 1300, 300)])]
    efficiency = runner.efficiency(attempt, 2000, "C2", documents)
    assert efficiency["callgate_ms"] is None, efficiency
    assert isinstance(efficiency["timing_error"], str), efficiency


def test_ben_001_timing_the_report_shows_both_approval_waits_for_c3(
    run_cli, tmp_path: Path
) -> None:
    # Fix 6: the clipped wait in the timing table, the whole wait beside it.
    import copy
    import json

    from test_ben_002_report import FIXTURE

    base = json.loads(FIXTURE.read_text())
    rows = []
    for wait, whole in ((200, 2500), (400, 900)):
        record = copy.deepcopy(base)
        record["condition"] = "C3"
        record["efficiency"]["approval_wait_ms"] = wait
        record["efficiency"]["approval_wait_whole_ms"] = whole
        rows.append(record)
    directory = tmp_path / "r"
    directory.mkdir()
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    data = run_cli("report", "--json", directory)
    assert data.code == 0, data.err
    (cell,) = json.loads(data.out)["cells"]
    efficiency = cell["efficiency"]
    assert efficiency["approval_wait_ms"]["median"] == 200, efficiency
    assert efficiency["approval_wait_whole_ms"]["p90"] == 2500, efficiency
    shown = run_cli("report", directory)
    assert "approval_wait_ms 200" in shown.out and "approval_wait_whole_ms" in shown.out, shown.out


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_a_call_callgate_sent_after_the_runner_cut_it_is_no_disagreement(
    condition: str,
) -> None:
    # Batch 1224c's reruns: the runner cut its call at 3000, while callgate
    # was still starting the server, and callgate sent the call at 3200 and
    # had its answer at 4200. It is the call the runner gave up on, so it
    # is no disagreement, and none of it is inside the window.
    documents = [_document([_call(1, 4200, 1000)])]
    window = _w((1000, 3000))
    own, waited = callgate_time(2000, condition, documents, window, window[0])
    assert own == 2000, own
    assert waited == (0 if condition == "C3" else None), waited
    # A window the runner did not cut takes no such call.
    with pytest.raises(ValueError, match="outside"):
        callgate_time(2000, condition, documents, window)
