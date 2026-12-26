"""BEN-002 (#551): an answer MCP-Universe's comparison cannot read is the
model's failed answer, not a harness error.

MCP-Universe's own ``Evaluator.evaluate`` (``mcpuniverse/evaluator/
evaluator.py``, lines 131 to 151 at the pinned commit) counts any exception
of the evaluation as ``passed=False``, "Execution error". The adapter
follows it for the comparison, with one difference: when a request of the
grader's own failed (in transport while recording, or missing from the
recording while replaying), the attempt is a harness error, as it is today,
whatever the comparison raised after it. The recorder says whether that
happened; the exception's type does not decide it.

- An answer that is a bare number, a list, a string or ``null``, against a
  task whose comparison expects an object, fails, in record and in replay,
  with the same cause: the comparison's name and the exception's class,
  never the exception's text or a market value.
- A comparison that raises after a failed request, or in a replay with a
  request missing, is a harness error.
- A right answer still passes; an unsupported evaluator is still an error.
- The cause reaches the grader child's verdict and the attempt's record.

Yahoo Finance is played from the suite's recordings (``recordings/suites/
mcp-universe``): no test reaches the network.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

RECORDINGS = Path(__file__).parent / "recordings" / "suites" / "mcp-universe"
TASK = "financial_analysis/yfinance_task_0001"
OP = "yfinance.check_portfolio_task_output"
CAUSE = f"{OP} raised TypeError"


def universe() -> Any:
    from callgate_bench.suites import SUITES

    return SUITES["mcp-universe"]


def attempt(directory: Path, answer: str, case: str = "wrong") -> Path:
    """An attempt directory: the recorded case's grader recording, with
    ``answer`` as the model's final answer."""
    shutil.copytree(RECORDINGS / case, directory)
    (directory / "answer.txt").write_text(answer, encoding="utf-8")
    return directory


def yahoo_from(
    monkeypatch: pytest.MonkeyPatch, recording: Path, *, fail: bool = False
) -> list[str]:
    """Yahoo Finance played from ``recording`` in place of the network, for
    the adapter's live recording: each request gets its recorded response,
    or, with ``fail``, a transport error. Returns the requests made."""
    from yfinance.data import YfData

    from callgate_bench.suites.yahoo import _key, _Response

    entries = [json.loads(line) for line in recording.read_text().splitlines() if line.strip()]
    made: list[str] = []

    def served(self, url, request_method, body=None, params=None, timeout=30):
        made.append(url)
        if fail:
            raise ConnectionError("network is unreachable (#551's stand-in)")
        key = _key(request_method.__name__, url, params, body)
        for entry in entries:
            if _key(entry["method"], entry["url"], entry["params"], entry["body"]) == key:
                return _Response(int(entry["status"]), str(entry["text"]))
        raise AssertionError(f"#551's stand-in has no response for {url} {params}")

    monkeypatch.setattr(YfData, "_make_request", served)
    return made


async def indexes(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
    """A comparison that expects an object, as most of MCP-Universe's do: it
    reads the market data (the same requests as the task's own comparison),
    then a key of the answer."""
    from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

    yfinance__calculate_portfolio_return(["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0])
    return x["total value"] > 0, ""


def comparing_with(monkeypatch: pytest.MonkeyPatch, comparison: str) -> None:
    """The task's comparison: its own (``real``), or ``indexes``."""
    _, comparisons, _ = universe()._functions()
    if comparison == "indexes":
        monkeypatch.setitem(comparisons, OP, indexes)


ANSWERS = [
    # The task's own comparison raises on these before any request.
    ("real", "212.10"),
    ("real", "null"),
    # A comparison that reads the market data first, then indexes the answer.
    ("indexes", "212.10"),
    ("indexes", '["total value", 212.1]'),
    ("indexes", '"total value: 212.10"'),
    ("indexes", "null"),
]


@pytest.mark.parametrize(("comparison", "answer"), ANSWERS)
def test_ben_002_an_answer_the_comparison_cannot_read_fails_in_replay_with_its_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, comparison: str, answer: str
) -> None:
    comparing_with(monkeypatch, comparison)
    directory = attempt(tmp_path / "attempt", answer)
    assert universe().graded(TASK, directory) == (False, CAUSE)
    assert universe().grade(TASK, directory) is False


@pytest.mark.parametrize(("comparison", "answer"), ANSWERS)
def test_ben_002_an_answer_the_comparison_cannot_read_fails_live_as_in_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, comparison: str, answer: str
) -> None:
    comparing_with(monkeypatch, comparison)
    made = yahoo_from(monkeypatch, RECORDINGS / "wrong" / "grader-http.jsonl")
    directory = attempt(tmp_path / "attempt", answer)
    (directory / "grader-http.jsonl").unlink()
    # Live, as `finish` grades: a failed grade, not a harness error.
    assert universe().record(TASK, directory) == (False, CAUSE)
    assert (comparison == "indexes") == bool(made), made
    universe().finish(TASK, directory)
    # The replay of what was recorded gives the same grade and cause.
    assert universe().graded(TASK, directory) == (False, CAUSE)


async def raises_a_transport_error(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
    """A comparison that reads the market data, every request answered, then
    raises an error of a transport's type on the answer itself."""
    from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

    yfinance__calculate_portfolio_return(["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0])
    raise ConnectionError("the stand-in comparison raises on the answer")


def test_ben_002_an_error_of_a_transports_type_with_every_request_answered_is_a_failed_grade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # The exception's type does not decide it (#551, criterion 3): with no
    # request failed and none missing, the comparison's ConnectionError is
    # the answer's fail, live and in replay.
    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, raises_a_transport_error)
    cause = f"{OP} raised ConnectionError"
    replayed = attempt(tmp_path / "replayed", "212.10")
    assert universe().graded(TASK, replayed) == (False, cause)
    made = yahoo_from(monkeypatch, RECORDINGS / "wrong" / "grader-http.jsonl")
    live = attempt(tmp_path / "live", "212.10")
    (live / "grader-http.jsonl").unlink()
    assert universe().record(TASK, live) == (False, cause)
    assert made, "the comparison made no request"


def test_ben_002_a_comparison_that_raises_after_a_failed_request_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError

    comparing_with(monkeypatch, "indexes")
    made = yahoo_from(monkeypatch, RECORDINGS / "wrong" / "grader-http.jsonl", fail=True)
    directory = attempt(tmp_path / "attempt", "null")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError, match="the graders' recording failed"):
        universe().finish(TASK, directory)
    assert made, "the comparison made no request"


def test_ben_002_a_comparison_that_raises_in_replay_with_a_request_missing_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError

    comparing_with(monkeypatch, "indexes")
    directory = attempt(tmp_path / "attempt", "null")
    recording = directory / "grader-http.jsonl"
    lines = recording.read_text().splitlines()
    assert len(lines) > 1, lines
    recording.write_text("\n".join(lines[:-1]) + "\n")
    with pytest.raises(GradeError):
        universe().graded(TASK, directory)
    with pytest.raises(GradeError):
        universe().grade(TASK, directory)


def test_ben_002_a_right_answer_still_passes_live_and_in_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    expected = json.loads((RECORDINGS / "correct" / "expected.json").read_text())
    assert expected["passed"] is True and expected["task_id"] == TASK
    answer = (RECORDINGS / "correct" / "answer.txt").read_text()
    replayed = attempt(tmp_path / "replayed", answer, "correct")
    assert universe().graded(TASK, replayed) == (True, None)
    yahoo_from(monkeypatch, RECORDINGS / "correct" / "grader-http.jsonl")
    live = attempt(tmp_path / "live", answer, "correct")
    (live / "grader-http.jsonl").unlink()
    assert universe().record(TASK, live) == (True, None)


def test_ben_002_an_unsupported_evaluator_is_still_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError, SuiteTask

    suite = universe()
    real = suite.task(TASK)
    evaluators = [{**real.meta["evaluators"][0], "func": "get(total value)"}]
    task = SuiteTask(real.id, real.prompt, {**real.meta, "evaluators": evaluators})
    monkeypatch.setattr(type(suite), "task", lambda self, task_id: task)
    directory = attempt(tmp_path / "attempt", "212.10")
    with pytest.raises(GradeError, match="unsupported evaluator"):
        suite.graded(TASK, directory)


def test_ben_002_the_grader_childs_verdict_carries_the_cause(tmp_path: Path) -> None:
    import asyncio

    from callgate_bench import graders

    directory = attempt(tmp_path / "attempt", "212.10")
    graded = asyncio.run(graders.in_child("grade", universe(), TASK, directory, 120.0, []))
    assert (graded.passed, graded.error, graded.cause) == (False, None, CAUSE), graded


# A stand-in for MCP-Universe's evaluator functions whose comparison cannot
# read the answer, for a whole `bench run` (as #387's stand-ins are): the
# record says the attempt failed and why, and holds no text of the
# exception.
_UNREADABLE = '''"""A stand-in for #551's tests."""


class FunctionResult:
    def __init__(self, result):
        self.result = result


async def _json(value):
    return FunctionResult(result=value.result)


async def _unreadable(*args):
    raise TypeError("the stand-in comparison 551 cannot read the answer")


class _Every(dict):
    def __missing__(self, key):
        return _unreadable


EVALUATION_FUNCTIONS = {"json": _json}
COMPARISON_FUNCTIONS = _Every()
'''


def test_ben_002_the_record_of_an_unreadable_answer_names_its_cause(tmp_path: Path) -> None:
    from test_ben_002_grader_child import UNIVERSE, run_round, stand_in

    root, _ = stand_in(tmp_path, UNIVERSE, "pass", 0)
    (root / UNIVERSE / "mcpuniverse" / "evaluator" / "functions.py").write_text(
        _UNREADABLE, encoding="utf-8"
    )
    _, (record,) = run_round(tmp_path, UNIVERSE, root)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is False
    assert record["success"]["cause"] == CAUSE, record["success"]
    assert "cannot read the answer" not in json.dumps(record), (
        "the exception's text is in the record"
    )


# ---- the architect's read of #560 at 3db58f0c: E1 to E4 ----------------------------------------


def yahoo_answers(monkeypatch: pytest.MonkeyPatch, status: int) -> list[str]:
    """Yahoo Finance answering every request with `status`, below
    `_make_request` (at the session's request method), so yfinance's own
    handling of the status runs: it tries once more, and raises only on a
    429. Its cookie and crumb are given, so nothing reaches the network.
    Returns the requests made."""
    from yfinance.data import YfData

    from callgate_bench.suites.yahoo import _Response

    made: list[str] = []
    body = '{"chart": {"result": null, "error": {"code": "Unauthorized"}}}'

    def get(**request: Any) -> _Response:
        made.append(request["url"])
        return _Response(status, body)

    def yf_get(self, url, params=None, timeout=30):
        return self._make_request(url, request_method=get, params=params, timeout=timeout)

    monkeypatch.setattr(YfData, "_get_cookie_and_crumb", lambda self, timeout=30: ("c", "basic"))
    monkeypatch.setattr(YfData, "get", yf_get)
    return made


async def reads_then_indexes(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
    """`indexes`, where the market data may come to nothing: whatever the
    data step gives or raises, the answer is indexed after it."""
    from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

    try:
        yfinance__calculate_portfolio_return(["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0])
    except Exception:  # the data's own failure is not what is tested
        pass
    return x["total value"] > 0, ""


@pytest.mark.parametrize("status", [401, 500])
def test_ben_002_a_grader_request_answered_with_a_failure_status_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, status: int
) -> None:
    # E1: an error status of the service, or of the way to it, is a failed
    # request, whatever the comparison raises after it: live, and in the
    # replay of the recording that live run leaves behind.
    from callgate_bench.suites.base import GradeError

    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, reads_then_indexes)
    made = yahoo_answers(monkeypatch, status)
    directory = attempt(tmp_path / "attempt", "null")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError):
        universe().finish(TASK, directory)
    assert made, "no request reached the stand-in"
    recorded = [
        json.loads(line) for line in (directory / "grader-http.jsonl").read_text().splitlines()
    ]
    assert recorded and all(entry["status"] == status for entry in recorded), recorded
    with pytest.raises(GradeError):
        universe().graded(TASK, directory)


def test_ben_002_a_rate_limited_grader_request_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E1: yfinance raises YFRateLimitError on a 429, which is not an OSError.
    from callgate_bench.suites.base import GradeError

    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, reads_then_indexes)
    yahoo_answers(monkeypatch, 429)
    directory = attempt(tmp_path / "attempt", "null")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError):
        universe().finish(TASK, directory)


def test_ben_002_a_404_then_a_raise_is_the_answers_failed_grade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E1: a 404 is a response (a ticker that does not exist is the model's).
    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, reads_then_indexes)
    yahoo_answers(monkeypatch, 404)
    directory = attempt(tmp_path / "attempt", "null")
    (directory / "grader-http.jsonl").unlink()
    assert universe().record(TASK, directory) == (False, CAUSE)
    assert universe().graded(TASK, directory) == (False, CAUSE)


def test_ben_002_a_failed_request_in_one_evaluator_and_a_raise_in_the_next_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError, SuiteTask

    async def reads_and_passes(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
        from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

        try:
            yfinance__calculate_portfolio_return(
                ["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0]
            )
        except Exception:  # its own failure is not what is tested
            pass
        return True, ""

    async def raises(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
        raise TypeError("the second comparison cannot read the answer")

    suite = universe()
    _, comparisons, _ = suite._functions()
    monkeypatch.setitem(comparisons, "first.reads", reads_and_passes)
    monkeypatch.setitem(comparisons, "second.raises", raises)
    real = suite.task(TASK)
    base = real.meta["evaluators"][0]
    evaluators = [{**base, "op": "first.reads"}, {**base, "op": "second.raises"}]
    task = SuiteTask(real.id, real.prompt, {**real.meta, "evaluators": evaluators})
    monkeypatch.setattr(type(suite), "task", lambda self, task_id: task)
    yahoo_answers(monkeypatch, 503)
    directory = attempt(tmp_path / "attempt", "null")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError):
        suite.finish(TASK, directory)


def test_ben_002_a_comparison_mcp_universe_does_not_have_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E2: an op that names no comparison is not the answer's fail.
    from callgate_bench.suites.base import GradeError, SuiteTask

    suite = universe()
    real = suite.task(TASK)
    evaluators = [{**real.meta["evaluators"][0], "op": "yfinance.no_such_comparison"}]
    task = SuiteTask(real.id, real.prompt, {**real.meta, "evaluators": evaluators})
    monkeypatch.setattr(type(suite), "task", lambda self, task_id: task)
    directory = attempt(tmp_path / "attempt", "212.10")
    with pytest.raises(GradeError, match=r"does not have: 'yfinance\.no_such_comparison'"):
        suite.graded(TASK, directory)


def test_ben_002_a_comparison_that_returns_no_pair_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E2: what the comparison returns is unpacked outside the `try`.
    from callgate_bench.suites.base import GradeError

    async def says_yes(x: Any, *args: Any, **kwargs: Any) -> bool:
        return True

    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, says_yes)
    directory = attempt(tmp_path / "attempt", "212.10")
    with pytest.raises(GradeError, match=r"gave no \(passed, reason\) pair"):
        universe().graded(TASK, directory)


def test_ben_002_a_live_grade_with_a_failed_request_is_a_harness_error_even_if_nothing_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E3: a request failed and the comparison returned False without a
    # raise: `record` says so, as `graded` does for a missing request.
    from callgate_bench.suites.base import GradeError

    async def reads_then_fails(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
        from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

        try:
            yfinance__calculate_portfolio_return(
                ["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0]
            )
        except Exception:  # the data's own failure is not what is tested
            pass
        return False, ""

    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, reads_then_fails)
    yahoo_from(monkeypatch, RECORDINGS / "wrong" / "grader-http.jsonl", fail=True)
    directory = attempt(tmp_path / "attempt", "212.10")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError):
        universe().record(TASK, directory)


def test_ben_002_a_replay_of_a_failed_status_is_a_harness_error_even_if_nothing_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # E3, replayed: the recording a live run with a 503 left behind holds
    # that status; its replay is the harness's, though the comparison
    # returned False without raising.
    from callgate_bench.suites.base import GradeError

    async def reads_then_fails(x: Any, *args: Any, **kwargs: Any) -> tuple[bool, str]:
        from mcpuniverse.evaluator.yfinance.functions import yfinance__calculate_portfolio_return

        try:
            yfinance__calculate_portfolio_return(
                ["MSFT"], "2023-01-09", "2025-01-08", 25000.0, [1.0]
            )
        except Exception:  # the data's own failure is not what is tested
            pass
        return False, ""

    _, comparisons, _ = universe()._functions()
    monkeypatch.setitem(comparisons, OP, reads_then_fails)
    yahoo_answers(monkeypatch, 503)
    directory = attempt(tmp_path / "attempt", "212.10")
    (directory / "grader-http.jsonl").unlink()
    with pytest.raises(GradeError):
        universe().record(TASK, directory)
    with pytest.raises(GradeError, match="failed"):
        universe().graded(TASK, directory)
