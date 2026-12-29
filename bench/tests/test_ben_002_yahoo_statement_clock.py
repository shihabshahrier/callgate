"""BEN-002 (#714): the replay of MCP-Universe's graders matches a
fundamentals-timeseries request by everything but its ``period2``, when the
asked ``period2`` is a later UTC midnight.

Found by the regrades of #700 on 2026-12-29: in the pinned yfinance (0.2.61,
``scrapers/fundamentals.py``) the request behind ``Ticker.financials`` and
``Ticker.quarterly_financials`` carries ``period1`` (2016-12-31) and
``period2``, the next UTC midnight after the clock, in its URL. A replay on any
day after the round asked for a request the recording does not hold, and 18
attempts of three rounds became grading errors.

The ruling (8169613920 on #714):

1. A request to the fundamentals-timeseries path matches a recorded one when
   the method, the path, the body and every query parameter but ``period2``
   are equal, ``period1`` included, the asked ``period2`` is a UTC midnight (a
   whole multiple of 86,400) and it is no earlier than the recorded one. An
   earlier ``period2``, one that is not a midnight, another ``period1``,
   another ticker or another parameter is a miss, as before. Several matches
   are served as before: each once, in the recording's order, an exact match
   before one without its clock time.
2. A grader that raises while the replay has missed a request is a grading
   error that names the first missing request.

Nothing here reaches the network: Yahoo is a stand-in transport, and the
clock is set in the test.
"""

from __future__ import annotations

import importlib
import json
import urllib.parse
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from callgate_bench.suites import yahoo as yahoo_module

DAY = 86_400
HOST = "https://query2.finance.yahoo.com"
PATH = "/ws/fundamentals-timeseries/v1/finance/timeseries"
# yfinance's fixed start, 2016-12-31 at midnight UTC.
PERIOD1 = 1_483_142_400
# The round's case: task 0009 C1 of ben-002-utility was recorded at
# 2026-12-28 19:15:33 UTC, so its period2 is 2026-12-29 at midnight.
RECORDED_AT = 1_798_485_333
RECORDED = 1_798_502_400
TYPES = "annualTotalRevenue,annualGrossProfit,annualNetIncomeCommonStockholders"
GROSS_TASK = "financial_analysis/yfinance_task_0006"
NET_INCOME_TASK = "financial_analysis/yfinance_task_0010"


def universe() -> Any:
    from callgate_bench.suites import SUITES

    return SUITES["mcp-universe"]


def get() -> None:
    """Stands for yfinance's ``session.get``: the replay keys a request by
    its method's name."""


def post() -> None:
    """Another method, by name."""


def _url(
    ticker: str = "AAPL",
    period2: int = RECORDED,
    *,
    period1: int = PERIOD1,
    types: str = TYPES,
    host: str = HOST,
    path: str = PATH,
    more: str = "",
) -> str:
    """The URL yfinance builds for a statement: its query is in the URL."""
    return (
        f"{host}{path}/{ticker}?symbol={ticker}&type={types}"
        f"&period1={period1}&period2={period2}{more}"
    )


def _entry(url: str, text: str = '{"recorded": true}', method: str = "get") -> dict[str, Any]:
    return {"method": method, "url": url, "params": None, "body": None, "status": 200, "text": text}


def _recording(tmp_path: Path, entries: list[dict[str, Any]]) -> Path:
    recording = tmp_path / "grader-http.jsonl"
    recording.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
    return recording


def _replay(tmp_path: Path, entries: list[dict[str, Any]], url: str, method: Any = get) -> Any:
    """What the replay of ``entries`` answers to one request."""
    from yfinance.data import YfData

    with yahoo_module.yahoo("replay", _recording(tmp_path, entries)):
        return YfData()._make_request(url, method)


# ---- point 1: the match without period2 --------------------------------------------------


@pytest.mark.parametrize(
    "later",
    [0, DAY, 7 * DAY, 400 * DAY],
    ids=["the same day", "a day later", "a week later", "400 days later"],
)
def test_ben_002_a_statement_request_replays_at_a_midnight_no_earlier_than_recorded(
    tmp_path: Path, network_guard, later: int
) -> None:
    entries = [_entry(_url())]
    response = _replay(tmp_path, entries, _url(period2=RECORDED + later))
    assert (response.status_code, response.text) == (200, '{"recorded": true}')


STILL_MISSING = {
    "an earlier day": _url(period2=RECORDED - DAY),
    "a later time that is not a midnight": _url(period2=RECORDED + DAY + 1),
    "an hour after the recorded midnight": _url(period2=RECORDED + 3600),
    # As a grader asks on a clock that is not UTC: yfinance's period1 is the
    # local midnight of 2016-12-31.
    "another period1": _url(period2=RECORDED + DAY, period1=PERIOD1 - 6 * 3600),
    "another ticker": _url("MSFT", RECORDED + DAY),
    "another type list": _url(period2=RECORDED + DAY, types="annualTotalRevenue"),
    "another parameter added": _url(period2=RECORDED + DAY, more="&lang=en-US"),
    "another Yahoo host": _url(period2=RECORDED + DAY, host="https://query1.finance.yahoo.com"),
    "another path": _url(period2=RECORDED + DAY, path="/v10/finance/quoteSummary"),
}


@pytest.mark.parametrize("case", sorted(STILL_MISSING))
def test_ben_002_a_statement_request_that_differs_otherwise_is_still_missing(
    tmp_path: Path, network_guard, case: str
) -> None:
    from callgate_bench.suites.base import GradeError

    entries = [_entry(_url())]
    if case == "another path":
        entries = [_entry(_url(path="/v10/finance/quoteSummary"))]
        # Not vacuous: on its own day it is matched, exactly.
        assert _replay(tmp_path, entries, entries[0]["url"]).status_code == 200
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, STILL_MISSING[case])


def test_ben_002_a_statement_request_by_another_method_is_still_missing(
    tmp_path: Path, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError

    entries = [_entry(_url())]
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, _url(period2=RECORDED + DAY), post)
    assert _replay(tmp_path, entries, _url(period2=RECORDED + DAY), get).status_code == 200


def test_ben_002_a_statement_request_to_a_host_the_suite_does_not_list_is_matched_only_exactly(
    tmp_path: Path, network_guard
) -> None:
    # The shape is limited to the suite's listed Yahoo hosts, as #687's is
    # (8169613920's follow-up on #714).
    from callgate_bench.suites.base import GradeError

    other = "https://example.com"
    entries = [_entry(_url(host=other))]
    assert _replay(tmp_path, entries, _url(host=other)).status_code == 200
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, _url(period2=RECORDED + DAY, host=other))


def test_ben_002_a_statement_request_with_two_period2_fields_is_matched_only_exactly(
    tmp_path: Path, network_guard
) -> None:
    # The query must hold exactly one period2 (8170104260 on #717): a URL with
    # two is served as recorded and not on a later day.
    from callgate_bench.suites.base import GradeError

    twice = _url(more=f"&period2={RECORDED}")
    entries = [_entry(twice)]
    assert _replay(tmp_path, entries, twice).status_code == 200
    later = _url(period2=RECORDED + DAY, more=f"&period2={RECORDED + DAY}")
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, later)


def test_ben_002_a_statement_request_with_a_fragment_is_matched_only_exactly(
    tmp_path: Path, network_guard
) -> None:
    # The statement shape refuses a fragment, as #687's does (8170104260 on
    # #717): such a URL is served as recorded and not on a later day.
    from callgate_bench.suites.base import GradeError

    fragment = "#statement"
    entries = [_entry(_url() + fragment)]
    assert _replay(tmp_path, entries, _url() + fragment).status_code == 200
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, _url(period2=RECORDED + DAY) + fragment)


def test_ben_002_a_statement_request_with_another_body_is_still_missing(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    from callgate_bench.suites.base import GradeError

    recorded = _entry(_url()) | {"body": {"note": "recorded"}}
    later = _url(period2=RECORDED + DAY)
    with yahoo_module.yahoo("replay", _recording(tmp_path, [recorded])):
        with pytest.raises(GradeError, match="which the recording does not hold"):
            YfData()._make_request(later, get, body={"note": "other"})
        # Not vacuous: with the same body it is matched.
        assert YfData()._make_request(later, get, body={"note": "recorded"}).status_code == 200


# ---- point 1: several matches -------------------------------------------------------------


def test_ben_002_each_recorded_statement_request_answers_one_replayed_request(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    from callgate_bench.suites.base import GradeError

    later = _url(period2=RECORDED + DAY)
    with yahoo_module.yahoo("replay", _recording(tmp_path, [_entry(_url())])):
        assert YfData()._make_request(later, get).status_code == 200
        with pytest.raises(GradeError, match="which the recording does not hold"):
            YfData()._make_request(later, get)


def test_ben_002_an_exact_statement_request_is_taken_before_an_earlier_days(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    from callgate_bench.suites.base import GradeError

    later = _url(period2=RECORDED + DAY)
    entries = [_entry(_url(), '{"recorded": "earlier"}'), _entry(later, '{"recorded": "exact"}')]
    with yahoo_module.yahoo("replay", _recording(tmp_path, entries)):
        first = YfData()._make_request(later, get)
        second = YfData()._make_request(later, get)
        with pytest.raises(GradeError, match="which the recording does not hold"):
            YfData()._make_request(later, get)
    assert [first.text, second.text] == ['{"recorded": "exact"}', '{"recorded": "earlier"}']


def test_ben_002_statement_requests_matched_without_period2_are_served_in_recording_order(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    later = _url(period2=RECORDED + 2 * DAY)
    entries = [
        _entry(_url(period2=RECORDED + DAY), '{"recorded": "first"}'),
        _entry(_url(), '{"recorded": "second"}'),
    ]
    with yahoo_module.yahoo("replay", _recording(tmp_path, entries)):
        served = [YfData()._make_request(later, get).text for _ in entries]
    assert served == ['{"recorded": "first"}', '{"recorded": "second"}']


# ---- the graders, recorded on one day and graded on a later one --------------------------

# Each ticker's latest annual statement, made up; its quarter is a quarter of it.
STATEMENTS = {
    ticker: {
        "TotalRevenue": revenue,
        "GrossProfit": gross,
        "OperatingIncome": gross / 2,
        "ResearchAndDevelopment": revenue / 10,
        "NetIncomeCommonStockholders": income,
    }
    for ticker, revenue, gross, income in (
        ("PFE", 100.0e9, 60.0e9, 8.0e9),
        ("JNJ", 90.0e9, 63.0e9, 14.0e9),
        ("MSFT", 280.0e9, 190.0e9, 100.0e9),
    )
}
QUARTER = 0.25
ANSWERS = {
    GROSS_TASK: {
        "right": {
            "PFE": {"gross profit margin": "60.0"},
            "JNJ": {"gross profit margin": "70.0"},
            "company with higher gross profit margin": "JNJ",
        },
        "wrong": {
            "PFE": {"gross profit margin": "61.0"},
            "JNJ": {"gross profit margin": "70.0"},
            "company with higher gross profit margin": "PFE",
        },
    },
    NET_INCOME_TASK: {
        "right": {
            "MSFT": {
                "net income common stockholders annually": "100000000000",
                "net income common stockholders quarterly": "25000000000",
                "difference": "75000000000",
            }
        },
        "wrong": {
            "MSFT": {
                "net income common stockholders annually": "100000000000",
                "net income common stockholders quarterly": "26000000000",
                "difference": "74000000000",
            }
        },
    },
}


def _timeseries(url: str) -> dict[str, Any]:
    """A fundamentals-timeseries response as Yahoo gives it, enough for
    yfinance: one statement, at the end of 2025, for each type asked that
    ``STATEMENTS`` has."""
    parts = urllib.parse.urlsplit(url)
    ticker = parts.path.rsplit("/", 1)[-1]
    asked = dict(urllib.parse.parse_qsl(parts.query))["type"].split(",")
    scale = "quarterly" if asked[0].startswith("quarterly") else "annual"
    factor = QUARTER if scale == "quarterly" else 1.0
    stamp = int(datetime(2025, 12, 31, tzinfo=UTC).timestamp())
    result = []
    for name, value in STATEMENTS[ticker].items():
        key = scale + name
        if key not in asked:
            continue
        figure = value * factor
        result.append(
            {
                "meta": {"symbol": [ticker], "type": [key]},
                "timestamp": [stamp],
                key: [
                    {
                        "dataId": 1,
                        "asOfDate": "2025-12-31",
                        "periodType": "3M" if scale == "quarterly" else "12M",
                        "currencyCode": "USD",
                        "reportedValue": {"raw": figure, "fmt": f"{figure:.0f}"},
                    }
                ],
            }
        )
    return {"timeseries": {"result": result, "error": None}}


def _yahoo_stand_in(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Yahoo as a stand-in transport: a statement for any ticker of
    ``STATEMENTS``. Returns the URLs asked."""
    from yfinance.data import YfData

    from callgate_bench.suites.yahoo import _Response

    made: list[str] = []

    def served(self, url, request_method, body=None, params=None, timeout=30):
        made.append(url)
        if PATH not in url:
            raise AssertionError(f"#714's stand-in serves statements only: {url}")
        return _Response(200, json.dumps(_timeseries(url)))

    monkeypatch.setattr(YfData, "_make_request", served)
    return made


def _clock_at(monkeypatch: pytest.MonkeyPatch, seconds: int) -> None:
    """yfinance's statement clock (``pd.Timestamp.utcnow`` in
    ``scrapers/fundamentals.py``) reads ``seconds``; no other clock
    changes."""
    import pandas

    fundamentals = importlib.import_module("yfinance.scrapers.fundamentals")

    class Timestamp(pandas.Timestamp):
        @classmethod
        def utcnow(cls) -> pandas.Timestamp:
            return pandas.Timestamp(seconds, unit="s", tz="UTC")

    class Pandas:
        def __getattr__(self, name: str) -> Any:
            return getattr(pandas, name)

    clocked = Pandas()
    clocked.Timestamp = Timestamp  # type: ignore[attr-defined]
    monkeypatch.setattr(fundamentals, "pd", clocked)


def _period2s(urls: list[str]) -> set[int]:
    return {
        int(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))["period2"])
        for url in urls
    }


@pytest.mark.parametrize("answer", ["right", "wrong"])
@pytest.mark.parametrize(
    "task",
    [GROSS_TASK, NET_INCOME_TASK],
    # The two kinds the regrades found: a grader that fails on what the
    # replay could not answer (0006), and one that says it could not read
    # (0010).
    ids=["a grader that raises", "a grader that does not"],
)
@pytest.mark.parametrize("later", [DAY, 7 * DAY], ids=["a day later", "a week later"])
def test_ben_002_a_statement_grader_recorded_on_a_day_grades_the_same_on_a_later_day(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    network_guard,
    task: str,
    answer: str,
    later: int,
) -> None:
    from callgate_bench.runner import graded

    made = _yahoo_stand_in(monkeypatch)
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps(ANSWERS[task][answer]))
    _clock_at(monkeypatch, RECORDED_AT)
    recorded = universe().record(task, directory)
    assert recorded == (answer == "right", None), recorded
    assert made and _period2s(made) == {RECORDED}, made
    # On the round's day, as the regrades of 2026-12-28 found.
    assert graded(universe(), task, directory)[:2] == (answer == "right", None)
    _clock_at(monkeypatch, RECORDED_AT + later)
    passed, error, _ = graded(universe(), task, directory)
    assert (passed, error) == (answer == "right", None), error
    assert universe().grade(task, directory) is (answer == "right")


# ---- point 2: a grader that raises names what the replay missed --------------------------


def test_ben_002_a_grader_that_raises_after_a_miss_is_a_grading_error_naming_the_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    from callgate_bench.runner import graded

    made = _yahoo_stand_in(monkeypatch)
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps(ANSWERS[GROSS_TASK]["right"]))
    _clock_at(monkeypatch, RECORDED_AT)
    assert universe().record(GROSS_TASK, directory) == (True, None)
    # The recording loses its first statement: the grader's own function
    # catches the miss, returns None and fails on `None * 100`.
    recording = directory / "grader-http.jsonl"
    lines = recording.read_text().splitlines()
    first = json.loads(lines[0])["url"]
    assert first == made[0] and "/PFE?" in first, (first, made)
    recording.write_text("".join(line + "\n" for line in lines[1:]))
    passed, error, cause = graded(universe(), GROSS_TASK, directory)
    assert passed is False and cause is None, (passed, error, cause)
    assert error is not None and error.startswith("grading:"), error
    assert "the recording does not hold" in error and first in error, error


# ---- the grading's own zone -----------------------------------------------------------------

# A zone six hours behind UTC, in POSIX form, so no zone file is needed.
ZONE = "XST+6"
CHILD = """
import sys
# The test network guard cannot see a child's sockets, so the child blocks
# its own, as the guard does.
BLOCKED = {
    "socket.bind", "socket.connect", "socket.getaddrinfo", "socket.gethostbyaddr",
    "socket.gethostbyname", "socket.getnameinfo", "socket.sendmsg", "socket.sendto",
    "os.exec", "os.fork", "os.forkpty", "os.posix_spawn", "os.spawn", "os.system",
    "subprocess.Popen",
}
def guard(event, args):
    if event in BLOCKED:
        raise RuntimeError("blocked in the child: " + event)
sys.addaudithook(guard)
import datetime, importlib, json
from pathlib import Path
import pandas
seconds = int(sys.argv[3])
fundamentals = importlib.import_module("yfinance.scrapers.fundamentals")
class Timestamp(pandas.Timestamp):
    @classmethod
    def utcnow(cls):
        return pandas.Timestamp(seconds, unit="s", tz="UTC")
class Pandas:
    def __getattr__(self, name):
        return getattr(pandas, name)
clocked = Pandas()
clocked.Timestamp = Timestamp
fundamentals.pd = clocked
local = datetime.datetime(2016, 12, 31).timestamp()
from callgate_bench.runner import graded
from callgate_bench.suites import SUITES
passed, error, cause = graded(SUITES["mcp-universe"], sys.argv[2], Path(sys.argv[1]))
print(json.dumps({"local": local, "passed": passed, "error": error}))
"""


@pytest.mark.parametrize("later", [0, DAY], ids=["the same day", "a day later"])
def test_ben_002_a_kept_attempt_grades_to_its_record_in_a_process_of_another_zone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, later: int
) -> None:
    # The grading sets TZ=UTC itself (8169613920's follow-up on #714):
    # yfinance's period1 is the local midnight of 2016-12-31.
    import os
    import subprocess
    import sys

    _yahoo_stand_in(monkeypatch)
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps(ANSWERS[NET_INCOME_TASK]["right"]))
    _clock_at(monkeypatch, RECORDED_AT)
    assert universe().record(NET_INCOME_TASK, directory) == (True, None)
    recorded = [json.loads(line)["url"] for line in (directory / "grader-http.jsonl").open()]
    period1s = {
        dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query))["period1"] for u in recorded
    }
    assert period1s == {str(PERIOD1)}, period1s
    unreachable = "http://127.0.0.1:9"
    env = dict(os.environ, TZ=ZONE, HTTP_PROXY=unreachable, HTTPS_PROXY=unreachable)
    # The guard blocks process starts; it is off for this one start only,
    # and the child blocks its own network as the guard would.
    from conftest import _GuardState

    _GuardState.active = False
    try:
        done = subprocess.run(
            [
                sys.executable,
                "-c",
                CHILD,
                str(directory),
                NET_INCOME_TASK,
                str(RECORDED_AT + later),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
    finally:
        _GuardState.active = True
    assert done.returncode == 0, done.stderr[-2000:]
    got = json.loads(done.stdout.strip().splitlines()[-1])
    # Not vacuous: the child's own clock is six hours behind UTC.
    assert got["local"] == PERIOD1 + 6 * 3600, got
    assert (got["passed"], got["error"]) == (True, None), got
