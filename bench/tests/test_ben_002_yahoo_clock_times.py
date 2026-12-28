"""BEN-002 (#687): the replay of MCP-Universe's graders matches a
``history(period="max")`` request by everything but its two clock times.

Found by ``ben-002-utility``: tasks ``yfinance_task_0034`` and ``0035`` are
graded by ``yfinance.check_dividend_consistency_task_output``, which reads
``Ticker(t).dividends``, that is ``history(period="max")``. In the pinned
yfinance (0.2.61) that request takes ``period2`` from the clock and
``period1`` 3,122,064,000 s (99 years) before it, so a replay made later
than the recording never matched it, and a right answer became a
``harness_error``.

The ruling (8163352581 on #687):

1. A request is of this shape when it goes to a chart path
   (``/v8/finance/chart/<ticker>``) of a Yahoo host the suite lists, has
   both ``period1`` and ``period2``, and ``period2 - period1`` is exactly
   3,122,064,000.
2. It matches a recorded request of the same shape with the same host and
   path (so the same ticker) and every other parameter equal, whose
   ``period2`` is not later than the replayed one.
3. Every other request is matched exactly, as before; one the recording
   does not hold stays an error.

The clock is not touched for any other request. Nothing here reaches the
network: Yahoo is a stand-in transport.
"""

from __future__ import annotations

import importlib
import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from callgate_bench.suites import yahoo as yahoo_module

SPAN = 3_122_064_000
# The round's case: the recording's last request and the replay's first.
RECORDED_AT = 1_798_488_477
REPLAYED_AT = RECORDED_AT + 3
HOST = "https://query2.finance.yahoo.com"
DIVIDEND_TASK = "financial_analysis/yfinance_task_0035"
TICKERS = ("JNJ", "PG", "KO")


def universe() -> Any:
    from callgate_bench.suites import SUITES

    return SUITES["mcp-universe"]


def get() -> None:
    """Stands for yfinance's ``session.get``: the replay keys a request by
    its method's name."""


def _params(period2: int | None, span: int | None = SPAN, **other: Any) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if span is not None and period2 is not None:
        params["period1"] = period2 - span
    if period2 is not None:
        params["period2"] = period2
    params |= {"interval": "1d", "includePrePost": False, "events": "div,splits,capitalGains"}
    return params | other


def _entry(url: str, params: dict[str, Any], text: str = '{"recorded": true}') -> dict[str, Any]:
    return {
        "method": "get",
        "url": url,
        "params": params,
        "body": None,
        "status": 200,
        "text": text,
    }


def _replay(tmp_path: Path, entries: list[dict[str, Any]], url: str, params: dict[str, Any]) -> Any:
    """What the replay of ``entries`` answers to one request."""
    from yfinance.data import YfData

    recording = tmp_path / "grader-http.jsonl"
    recording.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
    with yahoo_module.yahoo("replay", recording):
        return YfData()._make_request(url, get, params=params)


# ---- rule 2: the narrow match ------------------------------------------------------------


def test_ben_002_a_max_history_request_replays_by_everything_but_its_clock_times(
    tmp_path: Path, network_guard
) -> None:
    url = f"{HOST}/v8/finance/chart/JNJ"
    entries = [_entry(url, _params(RECORDED_AT))]
    response = _replay(tmp_path, entries, url, _params(REPLAYED_AT))
    assert (response.status_code, response.text) == (200, '{"recorded": true}')
    # At the same second it was always matched, and still is.
    assert _replay(tmp_path, entries, url, _params(RECORDED_AT)).status_code == 200


STILL_MISSING = {
    # Another span: one second longer, or shorter, is not yfinance's `max`.
    "a span one second longer": (_params(RECORDED_AT), "JNJ", _params(REPLAYED_AT, SPAN + 1)),
    "a span one second shorter": (_params(RECORDED_AT), "JNJ", _params(REPLAYED_AT, SPAN - 1)),
    "another ticker": (_params(RECORDED_AT), "PG", _params(REPLAYED_AT)),
    "another interval": (_params(RECORDED_AT), "JNJ", _params(REPLAYED_AT, interval="1wk")),
    "another events": (_params(RECORDED_AT), "JNJ", _params(REPLAYED_AT, events="div")),
    "another parameter added": (_params(RECORDED_AT), "JNJ", _params(REPLAYED_AT, lang="en")),
    "a recorded period2 later than the replayed one": (
        _params(REPLAYED_AT),
        "JNJ",
        _params(RECORDED_AT),
    ),
    "only period2": (_params(RECORDED_AT, None), "JNJ", _params(REPLAYED_AT, None)),
    "only period1": (
        {k: v for k, v in _params(RECORDED_AT).items() if k != "period2"},
        "JNJ",
        {k: v for k, v in _params(REPLAYED_AT).items() if k != "period2"},
    ),
}


@pytest.mark.parametrize("case", sorted(STILL_MISSING))
def test_ben_002_a_clock_time_request_that_differs_otherwise_is_still_missing(
    tmp_path: Path, network_guard, case: str
) -> None:
    from callgate_bench.suites.base import GradeError

    recorded, ticker, replayed = STILL_MISSING[case]
    entries = [_entry(f"{HOST}/v8/finance/chart/JNJ", recorded)]
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, f"{HOST}/v8/finance/chart/{ticker}", replayed)


@pytest.mark.parametrize(
    ("recorded_url", "replayed_url"),
    [
        # Another Yahoo host the suite lists.
        (f"{HOST}/v8/finance/chart/JNJ", "https://query1.finance.yahoo.com/v8/finance/chart/JNJ"),
        # A host the suite does not list, though the path is a chart's.
        ("https://example.com/v8/finance/chart/JNJ", "https://example.com/v8/finance/chart/JNJ"),
        # A path that is not a chart's.
        (f"{HOST}/v10/finance/quoteSummary/JNJ", f"{HOST}/v10/finance/quoteSummary/JNJ"),
        (f"{HOST}/v8/finance/chart/JNJ/more", f"{HOST}/v8/finance/chart/JNJ/more"),
    ],
)
def test_ben_002_only_a_chart_path_of_a_listed_yahoo_host_is_matched_without_its_times(
    tmp_path: Path, network_guard, recorded_url: str, replayed_url: str
) -> None:
    from callgate_bench.suites.base import GradeError

    entries = [_entry(recorded_url, _params(RECORDED_AT))]
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, replayed_url, _params(REPLAYED_AT))


def test_ben_002_each_recorded_max_history_request_answers_one_replayed_request(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    from callgate_bench.suites.base import GradeError

    url = f"{HOST}/v8/finance/chart/JNJ"
    recording = tmp_path / "grader-http.jsonl"
    recording.write_text(json.dumps(_entry(url, _params(RECORDED_AT))) + "\n")
    with yahoo_module.yahoo("replay", recording):
        assert YfData()._make_request(url, get, params=_params(REPLAYED_AT)).status_code == 200
        with pytest.raises(GradeError, match="which the recording does not hold"):
            YfData()._make_request(url, get, params=_params(REPLAYED_AT + 1))


# ---- each condition of the shape (the second read of f389fb97, 8165604676) ---------------


def test_ben_002_a_max_history_request_over_http_is_not_matched_without_its_times(
    tmp_path: Path, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError

    url = "http://query2.finance.yahoo.com/v8/finance/chart/JNJ"
    entries = [_entry(url, _params(RECORDED_AT))]
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, url, _params(REPLAYED_AT))


def test_ben_002_a_max_history_request_with_a_query_in_its_url_is_not_matched_without_its_times(
    tmp_path: Path, network_guard
) -> None:
    from callgate_bench.suites.base import GradeError

    url = f"{HOST}/v8/finance/chart/JNJ?lang=en"
    entries = [_entry(url, _params(RECORDED_AT))]
    with pytest.raises(GradeError, match="which the recording does not hold"):
        _replay(tmp_path, entries, url, _params(REPLAYED_AT))


def test_ben_002_max_history_requests_that_differ_in_their_body_do_not_match_without_their_times(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    from callgate_bench.suites.base import GradeError

    url = f"{HOST}/v8/finance/chart/JNJ"
    recording = tmp_path / "grader-http.jsonl"
    recorded = _entry(url, _params(RECORDED_AT)) | {"body": {"note": "recorded"}}
    recording.write_text(json.dumps(recorded) + "\n")
    with yahoo_module.yahoo("replay", recording):
        with pytest.raises(GradeError, match="which the recording does not hold"):
            YfData()._make_request(url, get, body={"note": "other"}, params=_params(REPLAYED_AT))
        # Not vacuous: with the same body it is matched.
        same = YfData()._make_request(
            url, get, body={"note": "recorded"}, params=_params(REPLAYED_AT)
        )
        assert same.status_code == 200


def test_ben_002_an_exact_recorded_request_is_taken_before_an_earlier_one_of_the_same_shape(
    tmp_path: Path, network_guard
) -> None:
    from yfinance.data import YfData

    url = f"{HOST}/v8/finance/chart/JNJ"
    recording = tmp_path / "grader-http.jsonl"
    entries = [
        _entry(url, _params(RECORDED_AT), '{"recorded": "earlier"}'),
        _entry(url, _params(REPLAYED_AT), '{"recorded": "exact"}'),
    ]
    recording.write_text("".join(json.dumps(entry) + "\n" for entry in entries))
    with yahoo_module.yahoo("replay", recording):
        first = YfData()._make_request(url, get, params=_params(REPLAYED_AT))
        second = YfData()._make_request(url, get, params=_params(REPLAYED_AT))
    assert [first.text, second.text] == ['{"recorded": "exact"}', '{"recorded": "earlier"}']


# ---- the span is yfinance's own, and the issue's row -------------------------------------


def _chart(ticker: str, params: dict[str, Any]) -> dict[str, Any]:
    """A chart response as Yahoo gives it, enough for yfinance: its
    timezone, and for a range of times, a dividend in each year from 2014
    to 2025."""
    meta = {
        "currency": "USD",
        "symbol": ticker,
        "exchangeName": "NYQ",
        "instrumentType": "EQUITY",
        "gmtoffset": -18000,
        "timezone": "EST",
        "exchangeTimezoneName": "America/New_York",
        "regularMarketPrice": 150.0,
        "chartPreviousClose": 149.0,
        "priceHint": 2,
        "dataGranularity": "1d",
        "range": "",
        "validRanges": ["1d", "5d", "1mo", "max"],
    }
    if "period1" not in params:
        return {"chart": {"result": [{"meta": meta}], "error": None}}
    # 15 January of each year, 2014 to 2025, 15:00 UTC.
    stamps = [int(datetime(year, 1, 15, 15, tzinfo=UTC).timestamp()) for year in range(2014, 2026)]
    count = len(stamps)
    return {
        "chart": {
            "result": [
                {
                    "meta": meta | {"firstTradeDate": stamps[0], "regularMarketTime": stamps[-1]},
                    "timestamp": stamps,
                    "events": {
                        "dividends": {
                            str(stamp): {"amount": 1.0, "date": stamp} for stamp in stamps
                        }
                    },
                    "indicators": {
                        "quote": [
                            {name: [100.0] * count for name in ("open", "high", "low", "close")}
                            | {"volume": [1000] * count}
                        ],
                        "adjclose": [{"adjclose": [100.0] * count}],
                    },
                }
            ],
            "error": None,
        }
    }


def _yahoo_stand_in(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """Yahoo as a stand-in transport for the recording's live requests: a
    chart for any ticker. Returns the requests made, with their
    parameters."""
    from yfinance.data import YfData

    from callgate_bench.suites.yahoo import _Response

    made: list[dict[str, Any]] = []

    def served(self, url, request_method, body=None, params=None, timeout=30):
        made.append({"url": url, "params": dict(params or {})})
        ticker = url.rsplit("/", 1)[-1]
        if "/v8/finance/chart/" not in url:
            raise AssertionError(f"#687's stand-in serves charts only: {url}")
        return _Response(200, json.dumps(_chart(ticker, params or {})))

    monkeypatch.setattr(YfData, "_make_request", served)
    return made


def _clock_at(monkeypatch: pytest.MonkeyPatch, seconds: int) -> None:
    """yfinance's history clock reads ``seconds``; no other clock changes."""
    history = importlib.import_module("yfinance.scrapers.history")
    monkeypatch.setattr(history, "_time", SimpleNamespace(time=lambda: seconds))


def test_ben_002_the_span_the_replay_matches_is_the_pinned_yfinances_max_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # If a new yfinance asks `max` for another span, this row fails, and
    # the replay's rule is to be read again.
    import yfinance as yf

    _yahoo_stand_in(monkeypatch)
    _clock_at(monkeypatch, RECORDED_AT)
    recording = tmp_path / "grader-http.jsonl"
    with yahoo_module.yahoo("record", recording):
        yf.Ticker("JNJ").history(period="max")
    entries = [json.loads(line) for line in recording.read_text().splitlines() if line]
    timed = [e["params"] for e in entries if "period1" in e["params"]]
    assert len(timed) == 1, entries
    assert timed[0]["period2"] == RECORDED_AT, timed
    assert timed[0]["period2"] - timed[0]["period1"] == yahoo_module.MAX_HISTORY_SPAN == SPAN


def test_ben_002_a_dividend_grader_recorded_at_t_grades_the_same_replayed_at_t_plus_3(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # The issue's row: the task's own grader (`Ticker.dividends` for each
    # ticker of the answer), recorded live at t, then replayed at t + 3 s.
    made = _yahoo_stand_in(monkeypatch)
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps({"tickers": list(TICKERS)}))
    _clock_at(monkeypatch, RECORDED_AT)
    assert universe().record(DIVIDEND_TASK, directory) == (True, None)
    timed = [m for m in made if "period1" in m["params"]]
    assert len(timed) == len(TICKERS), made
    assert {m["params"]["period2"] for m in timed} == {RECORDED_AT}, timed
    _clock_at(monkeypatch, REPLAYED_AT)
    assert universe().graded(DIVIDEND_TASK, directory) == (True, None)
    assert universe().grade(DIVIDEND_TASK, directory) is True
