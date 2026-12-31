"""BEN-001 (#445), the review of #473: what callgate itself took is the
attempt's tool time less the wall time its journal accounts for, as the
union of intervals, not a sum.

The architect's review (8035361572, fixes 1 and 2) and its addition
(8035435291):

- A call's interval is ``[at - duration_ms, at]``, from its result in
  ``callgate runs show --json`` (``result.at``, RFC 3339 with milliseconds,
  which this PR adds); an approval's is ``[at - latency_ms, at]``.
- Downstream time is the length of the union of the calls' intervals; the
  approval wait is the part of the approvals' union the calls' union does not
  cover. ``callgate_ms`` is the tool time less both. Calls gathered by a
  script run together and wait together: two of 300 ms are about 300 ms on
  the wall, not 600.
- A result later replayed counts its original send's interval once: a
  replay is a count on that result, not a send of its own (the architect's
  delta read of #473 at 569b3918).
- A call whose result has no ``at`` or no integer ``duration_ms``, or an
  approval with no ``at`` or no integer ``latency_ms``, gives null: no
  guess.
- No clamp: a remainder below zero by more than the rounding (1 ms an end,
  so 2 ms per interval summed) means the sources disagree, and is a harness
  error naming the attempt; within the rounding it is 0.
- ``callgate_ms`` is for C2 and C3 only, every other condition null; the
  approval wait for C3 only; the schema says so.

Choices here that the review leaves open (a ``test-change:`` commit may move
them): ``callgate_time(tool_ms, condition, documents)`` keeps its signature
and returns ``(callgate_ms, approval_wait_ms)``; it raises ``ValueError``
naming both figures when the remainder is below the rounding; a call the gate
denied, which has no result because it was never sent, adds nothing and
keeps the figure.

The unit tests use journal documents shaped as ``runs show --json`` gives
them, so their numbers are exact. The two real-run tests (skipped without
``CALLGATE_BIN``) check that the records use the times the real ``runs show``
gives, and that a journal claiming more than the attempt's tool time ends in
a harness error.
"""

from __future__ import annotations

import json
import re
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from fakes import link_workers, real_callgate, real_run, reference_model, run_bench
from test_ben_001_timing import _single_tasks, _slow_tool_run

# The wall time every document's times are counted from.
BASE = datetime(2026, 12, 24, 12, 0, 0, tzinfo=UTC)
RFC3339_MS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z")


def callgate_time(tool_ms: int, condition: str | None, documents: list[dict[str, Any]]):
    from callgate_bench.runner import callgate_time

    return callgate_time(tool_ms, condition, documents)


def _at(ms: int) -> str:
    """``BASE`` plus ``ms``, as ``runs show`` writes a time."""
    at = BASE + timedelta(milliseconds=ms)
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03d}Z"


def _call(seq: int, end: int, duration_ms: Any, *, replayed: int = 0, **result: Any):
    """A call whose result came back at ``end`` after ``duration_ms``."""
    shown = {
        "status": "ok",
        "size": 2,
        "result_hash": "rh",
        "duration_ms": duration_ms,
        "error_code": None,
        "replayed": replayed,
        "at": _at(end),
    }
    shown.update(result)
    return {
        "seq": seq,
        "tool": "filesystem.list_directory",
        "caller": "code",
        "arguments": {"path": "/work"},
        "redacted": False,
        "args_hash": "ah",
        "decision": {"verdict": "allow", "code": None, "rules": ["r"]},
        "result": shown,
    }


def _denied(seq: int):
    """A call the gate denied: never sent, so no result."""
    call = _call(seq, 0, 0)
    call["decision"] = {"verdict": "deny", "code": "denied_by_rule", "rules": ["no"]}
    call["result"] = None
    return call


def _approval(end: int, latency_ms: Any, **fields: Any):
    """An approval answered at ``end`` after waiting ``latency_ms``."""
    shown = {
        "approval_id": f"apr_{end}",
        "kind": "call",
        "text": "Allow filesystem.list_directory?",
        "items": [],
        "expires_at": _at(end + 600_000),
        "channel": "terminal",
        "approver": "bench",
        "response": "approved",
        "latency_ms": latency_ms,
        "at": _at(end),
    }
    shown.update(fields)
    return shown


def _document(calls: list[dict[str, Any]], approvals: list[dict[str, Any]] | None = None):
    # As `runs show --json` gives a document: the run's own fields, its
    # state among them, under `run`.
    return {
        "run": {"id": "run_1", "mode": "code", "state": "done", "status": "ok"},
        "calls": calls,
        "approvals": approvals or [],
        "approvals_invalid": [],
        "grants": [],
        "grants_invalid": [],
        "states": [],
    }


# ---- fix 1: the union of intervals -------------------------------------------------------


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_two_gathered_calls_count_their_wall_time_once(condition: str) -> None:
    # Two calls of 300 ms a script gathered: [1000, 1300] and [1010, 1310],
    # 310 ms on the wall, not 600.
    documents = [_document([_call(1, 1300, 300), _call(2, 1310, 300)])]
    own, waited = callgate_time(400, condition, documents)
    assert own == 400 - 310, own
    assert waited == (0 if condition == "C3" else None), waited


def test_ben_001_timing_calls_one_after_another_count_each() -> None:
    documents = [_document([_call(1, 1300, 300), _call(2, 1700, 300)])]
    assert callgate_time(700, "C2", documents) == (100, None)


def test_ben_001_timing_overlapping_and_nested_calls_count_their_union() -> None:
    # [1000, 1300], [1200, 1500], [1600, 1700] and [1100, 1150] inside the
    # first: [1000, 1500] and [1600, 1700], 600 ms.
    calls = [_call(1, 1300, 300), _call(2, 1500, 300), _call(3, 1700, 100), _call(4, 1150, 50)]
    assert callgate_time(650, "C2", [_document(calls)]) == (50, None)


def test_ben_001_timing_the_union_runs_across_the_attempts_runs() -> None:
    # One script's run and the next's: the intervals are on one wall clock.
    documents = [_document([_call(1, 1300, 300)]), _document([_call(1, 1310, 300)])]
    assert callgate_time(400, "C2", documents) == (90, None)


def test_ben_001_timing_a_c3_batch_of_two_approvals_waits_once() -> None:
    # Two approvals asked together, [3000, 5000] and [3005, 5200]: 2200 ms of
    # wait, not 4195; then the two calls, gathered, [5300, 5400] and
    # [5300, 5450]: 150 ms downstream.
    approvals = [_approval(5000, 2000), _approval(5200, 2195)]
    calls = [_call(1, 5400, 100), _call(2, 5450, 150)]
    own, waited = callgate_time(2600, "C3", [_document(calls, approvals)])
    assert waited == 2200, waited
    assert own == 2600 - 150 - 2200, own


def test_ben_001_timing_a_wait_under_a_running_call_is_not_counted_twice() -> None:
    # One call runs [1000, 2000] while another's approval waits [1200, 2200]:
    # the wait is the part no call covers, [2000, 2200].
    documents = [_document([_call(1, 2000, 1000)], [_approval(2200, 1000)])]
    own, waited = callgate_time(1300, "C3", documents)
    assert waited == 200, waited
    assert own == 1300 - 1000 - 200, own


def test_ben_001_timing_a_replayed_result_counts_its_original_interval_once() -> None:
    # The replays are a count on the result, whose `at` and `duration_ms`
    # stay the original send's, which was this attempt's.
    calls = [_call(1, 1300, 300), _call(2, 2500, 500, replayed=1)]
    assert callgate_time(900, "C2", [_document(calls)]) == (100, None)


def test_ben_001_timing_a_denied_call_adds_nothing() -> None:
    calls = [_call(1, 1300, 300), _denied(2)]
    assert callgate_time(400, "C2", [_document(calls)]) == (100, None)


@pytest.mark.parametrize(
    "result",
    [
        {"at": None},
        {"at": "yesterday"},
        {"duration_ms": None},
        {"duration_ms": 300.0},
        {"duration_ms": True},
        {"duration_ms": -1},
        {"duration_ms": "300"},
        {"status": "unknown", "error_code": "unknown_outcome", "duration_ms": None},
    ],
    ids=[
        "no-at",
        "an-at-that-is-no-time",
        "no-duration",
        "a-float-duration",
        "a-bool-duration",
        "a-negative-duration",
        "a-string-duration",
        "an-unknown-outcome",
    ],
)
def test_ben_001_timing_a_call_with_no_usable_time_gives_null(result: dict[str, Any]) -> None:
    unusable = _call(2, 1700, 300)
    unusable["result"].update(result)
    documents = [_document([_call(1, 1300, 300), unusable])]
    for condition in ("C2", "C3"):
        own, _ = callgate_time(700, condition, documents)
        assert own is None, (condition, own)


def test_ben_001_timing_a_result_without_its_at_gives_null() -> None:
    # A journal from before `result.at`: the times are not there to read.
    unusable = _call(2, 1700, 300)
    del unusable["result"]["at"]
    own, _ = callgate_time(700, "C2", [_document([_call(1, 1300, 300), unusable])])
    assert own is None, own


@pytest.mark.parametrize(
    "fields",
    [{"at": None}, {"latency_ms": None}, {"latency_ms": 2000.5}, {"latency_ms": -5}],
    ids=["no-at", "no-latency", "a-float-latency", "a-negative-latency"],
)
def test_ben_001_timing_an_approval_with_no_usable_time_gives_null(fields: dict[str, Any]) -> None:
    unusable = _approval(5000, 2000)
    unusable.update(fields)
    documents = [_document([_call(1, 5400, 100)], [unusable])]
    assert callgate_time(2600, "C3", documents) == (None, None)


# ---- fix 1: no clamp ---------------------------------------------------------------------


def test_ben_001_timing_a_remainder_within_the_rounding_is_0() -> None:
    # Two intervals, 600 ms: 2 ms of rounding each, so down to 596 is 0.
    documents = [_document([_call(1, 1300, 300), _call(2, 2300, 300)])]
    assert callgate_time(597, "C2", documents) == (0, None)
    assert callgate_time(596, "C2", documents) == (0, None)


def test_ben_001_timing_a_remainder_below_the_rounding_is_an_error() -> None:
    documents = [_document([_call(1, 1300, 300), _call(2, 2300, 300)])]
    with pytest.raises(ValueError) as raised:
        callgate_time(595, "C2", documents)
    message = str(raised.value)
    assert "595" in message and "600" in message, message


def test_ben_001_timing_the_rounding_counts_the_approvals_intervals_too() -> None:
    # A call [1000, 1300] and an approval [1400, 1500]: 400 ms, two
    # intervals, so 4 ms of rounding.
    documents = [_document([_call(1, 1300, 300)], [_approval(1500, 100)])]
    assert callgate_time(396, "C3", documents) == (0, 100)
    with pytest.raises(ValueError):
        callgate_time(395, "C3", documents)


# ---- fix 2: C2 and C3 only ---------------------------------------------------------------


@pytest.mark.parametrize("condition", ["C1", "C4", None])
def test_ben_001_timing_callgate_ms_is_null_outside_c2_and_c3(condition: str | None) -> None:
    # C4 is the reference runtime, with no callgate: its tool time is not
    # callgate's.
    documents = [_document([_call(1, 1300, 300)], [_approval(1500, 100)])]
    assert callgate_time(400, condition, documents) == (None, None)


def _record(condition: str, callgate_ms: int | None, approval_wait_ms: int | None):
    record = json.loads((Path(__file__).parent / "fixtures" / "result-record.json").read_text())
    record["condition"] = condition
    # C4 has no approvals: null there (#442), so each case is about the
    # callgate figures alone.
    if condition == "C4":
        record["burden"]["approvals"] = None
    record["efficiency"]["callgate_ms"] = callgate_ms
    record["efficiency"]["approval_wait_ms"] = approval_wait_ms
    return record


@pytest.mark.parametrize(
    ("condition", "callgate_ms", "approval_wait_ms"),
    [("C1", 5, None), ("C4", 5, None), ("C2", 5, 0), ("C1", None, 0), ("C4", None, 0)],
)
def test_ben_001_timing_the_schema_refuses_callgate_figures_outside_their_conditions(
    condition: str, callgate_ms: int | None, approval_wait_ms: int | None
) -> None:
    from callgate_bench.results import ResultValidationError, validate_record

    with pytest.raises(ResultValidationError):
        validate_record(_record(condition, callgate_ms, approval_wait_ms))


@pytest.mark.parametrize(
    ("condition", "callgate_ms", "approval_wait_ms"),
    [
        ("C1", None, None),
        ("C4", None, None),
        ("C2", 5, None),
        ("C2", None, None),
        ("C3", 5, 0),
        ("C3", None, None),
    ],
)
def test_ben_001_timing_the_schema_takes_callgate_figures_in_their_conditions(
    condition: str, callgate_ms: int | None, approval_wait_ms: int | None
) -> None:
    from callgate_bench.results import validate_record

    validate_record(_record(condition, callgate_ms, approval_wait_ms))


# ---- through the real callgate -----------------------------------------------------------


def _union(intervals: list[tuple[int, int]]) -> int:
    total, reached = 0, None
    for start, end in sorted(intervals):
        if reached is None or start > reached:
            total += end - start
            reached = end
        elif end > reached:
            total += end - reached
            reached = end
    return total


def _ms(at: str) -> int:
    parsed = datetime.strptime(at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)
    return round(parsed.timestamp() * 1000)


def _raw(out: Path, reference: dict[str, Any]) -> list[dict[str, Any]]:
    data = (out / reference["path"]).read_text()
    return [json.loads(line) for line in data.splitlines() if line]


@pytest.mark.serial  # #532: measures time
def test_ben_001_timing_a_records_callgate_ms_is_from_runs_shows_result_times(
    tmp_path: Path,
) -> None:
    # The record's figure is the one its own journal gives, read from the
    # times the real `runs show --json` writes.
    out, records = _slow_tool_run(tmp_path)
    record = records["C2"]
    documents = _raw(out, record["journal"])
    intervals = []
    for document in documents:
        for call in document["calls"]:
            result = call["result"]
            if result is None:
                continue
            assert isinstance(result.get("at"), str), result
            assert RFC3339_MS.fullmatch(result["at"]), result
            assert isinstance(result["duration_ms"], int), result
            end = _ms(result["at"])
            intervals.append((end - result["duration_ms"], end))
    assert intervals, documents
    efficiency = record["efficiency"]
    remainder = efficiency["tool_ms"] - _union(intervals)
    assert remainder >= -2 * len(intervals), (remainder, efficiency)
    assert efficiency["callgate_ms"] == max(remainder, 0), (remainder, efficiency)


_DOCTOR = """#!@PYTHON@ -I
# runs show --json with each result's duration_ms 10 minutes longer; every
# other command as it was.
import json, os, subprocess, sys

inner = @INNER@
args = sys.argv[1:]
if args[:2] == ["runs", "show"] and "--json" in args:
    done = subprocess.run([inner, *args], capture_output=True, text=True)
    sys.stderr.write(done.stderr)
    out = done.stdout
    if done.returncode == 0:
        document = json.loads(out)
        for call in document.get("calls") or []:
            result = call.get("result")
            if isinstance(result, dict) and isinstance(result.get("duration_ms"), int):
                result["duration_ms"] += 600000
        out = json.dumps(document)
    sys.stdout.write(out)
    sys.exit(done.returncode)
os.execv(inner, [inner, *args])
"""


def test_ben_001_timing_a_journal_claiming_more_than_the_tool_time_keeps_the_grade(
    tmp_path: Path,
) -> None:
    # The sources disagree: a figure clamped to 0 would hide it, and a
    # harness error would throw away a paid attempt's grade. The grade
    # stands; the figures are null and `timing_error` says why (the
    # architect's delta read of #473 at 569b3918).
    real = real_callgate()
    doctor = tmp_path / "doctor"
    doctor.mkdir()
    wrapper = doctor / "callgate"
    wrapper.write_text(
        _DOCTOR.replace("@PYTHON@", sys.executable).replace(
            "@INNER@", repr(str(tmp_path / "bin" / "callgate"))
        )
    )
    wrapper.chmod(0o755)
    link_workers(doctor, real)
    tasks = _single_tasks(1)
    run = real_run(
        tmp_path,
        reference_model(tasks),
        conditions=("C2",),
        task_ids=[t.id for t in tasks],
        env={"CALLGATE_BIN": str(wrapper)},
    )
    records = run.records()
    assert len(records) == 1, (run.done.code, run.done.err)
    (record,) = records
    # The premise: the record's journal is the doctored one.
    durations = [
        call["result"]["duration_ms"]
        for document in run.raw(record["journal"])
        for call in document["calls"]
        if call["result"] is not None
    ]
    assert durations and min(durations) >= 600000, durations
    efficiency = record["efficiency"]
    assert record["harness_error"] is None, record
    # The grade stands, and the round ends as it would (the follow-up's
    # item 4, from the tester's read 8039177476).
    assert run.done.code == 0, run.done.err
    assert record["success"]["passed"] is True, record["success"]
    error = efficiency["timing_error"]
    assert isinstance(error, str), record
    assert str(efficiency["tool_ms"]) in error, error
    # And the journal's own figure: the union of its doctored intervals.
    intervals = [
        (_ms(call["result"]["at"]) - call["result"]["duration_ms"], _ms(call["result"]["at"]))
        for document in run.raw(record["journal"])
        for call in document["calls"]
        if call["result"] is not None
    ]
    assert str(_union(intervals)) in error, (error, intervals)
    assert efficiency["callgate_ms"] is None, efficiency
    assert efficiency["approval_wait_ms"] is None, efficiency
    # The run and the report say how many attempts have no callgate time.
    line = "1 of 1 attempts have no callgate time"
    assert line in run.done.err, run.done.err
    report = run_bench("report", run.out)
    assert report.code == 0, report.err
    assert line in report.out, report.out
