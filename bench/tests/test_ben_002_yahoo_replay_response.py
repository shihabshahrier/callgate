"""BEN-002 (#700): what MCP-Universe's graders read of a replayed response is
what they read of a live one.

Found by grading ``ben-002-utility`` again at ``6097763a``: the replay gives
yfinance a stand-in response (``yahoo._Response``) with no
``raise_for_status()``. The pinned yfinance (0.2.61) calls it in
``YfData.get_raw_json`` before it reads the body, so every read through
``get_raw_json`` (holders, ``quoteSummary``, analysis, funds) raised
``AttributeError`` in a replay. The graders caught it and graded ``failed``.
A recording that held a 200 and its whole body graded as if Yahoo had sent
nothing: six records of the round (``yfinance_task_0013`` and ``0015``, in
C1, C2 and C3) are wrong.

The rows, as accepted in 8167109277:

1. A recorded holders request replays into yfinance's own reader and gives
   the recorded holders.
2. A recorded 404 reaches the grader as a live 404 does.
3. A task graded by ``record`` over a stand-in transport and then by
   ``grade`` on that recording gets the same grade.
4. A read of anything the stand-in response does not have, during a replay,
   makes the attempt a grading error that names what was read, never
   ``failed``: a grader that could not read has not graded.
5. ``raise_for_status()`` raises what the live response raises, by type, for
   the HTTP library the pinned yfinance uses.

"Live" here is that library's own response object, built with no network.
Nothing reaches the network: Yahoo is a stand-in transport.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from callgate_bench.suites import yahoo as yahoo_module

HOST = "https://query2.finance.yahoo.com"
QUOTE_SUMMARY = f"{HOST}/v10/finance/quoteSummary"
HOLDERS_TASK = "financial_analysis/yfinance_task_0013"
TICKERS = ("MSFT", "AAPL", "AMZN")
# Each ticker's institutional holders, as (name, pctHeld): two hold more
# than 5% of all three, and one holds less.
HOLDERS = {
    "MSFT": [
        ("Vanguard Group Inc", 0.091),
        ("Blackrock Inc.", 0.072),
        ("State Street Corp", 0.039),
    ],
    "AAPL": [
        ("Vanguard Group Inc", 0.089),
        ("Blackrock Inc.", 0.066),
        ("State Street Corp", 0.037),
    ],
    "AMZN": [
        ("Vanguard Group Inc", 0.075),
        ("Blackrock Inc.", 0.061),
        ("State Street Corp", 0.034),
    ],
}
MADE_UP = "callgate_made_up_attribute"


def universe() -> Any:
    from callgate_bench.suites import SUITES

    return SUITES["mcp-universe"]


def get() -> None:
    """Stands for yfinance's ``session.get``: the replay keys a request by
    its method's name."""


def live_response(status: int, text: str, reason: str | None = None) -> Any:
    """The pinned yfinance's HTTP library's own response, as its session
    fills one in after a transfer (``curl_cffi``'s ``Session``:
    ``rsp.status_code`` from the transfer, ``rsp.ok = 200 <= rsp.status_code
    < 400``, ``rsp.reason`` from the status line, empty where the line has
    none, as in HTTP/2), with no transfer."""
    from curl_cffi.requests import Response

    response = Response()
    response.status_code = status
    response.ok = 200 <= status < 400
    response.reason = {200: "OK", 404: "Not Found"}.get(status, "") if reason is None else reason
    response.content = text.encode("utf-8")
    return response


def _holders_body(ticker: str) -> dict[str, Any]:
    """``quoteSummary``'s holders modules for ``ticker``, in the shape
    yfinance's ``Holders`` parses (``{"raw": ...}`` values)."""
    owners = [
        {
            "maxAge": 1,
            "reportDate": {"raw": 1_735_603_200},
            "organization": name,
            "pctHeld": {"raw": pct},
            "position": {"raw": 1_000_000 + index},
            "value": {"raw": 400_000_000 + index},
            "pctChange": {"raw": 0.01},
        }
        for index, (name, pct) in enumerate(HOLDERS[ticker])
    ]
    return {
        "quoteSummary": {
            "result": [
                {
                    "institutionOwnership": {"maxAge": 1, "ownershipList": owners},
                    "fundOwnership": {"maxAge": 1, "ownershipList": []},
                    "majorDirectHolders": {"maxAge": 1, "holders": []},
                    "majorHoldersBreakdown": {
                        "maxAge": 1,
                        "insidersPercentHeld": {"raw": 0.001},
                        "institutionsPercentHeld": {"raw": 0.73},
                        "institutionsFloatPercentHeld": {"raw": 0.73},
                        "institutionsCount": {"raw": 3},
                    },
                    "insiderTransactions": {"maxAge": 1, "transactions": []},
                    "insiderHolders": {"maxAge": 1, "holders": []},
                    "netSharePurchaseActivity": {"maxAge": 1},
                }
            ],
            "error": None,
        }
    }


def _yahoo_stand_in(
    monkeypatch: pytest.MonkeyPatch, status: int = 200, reason: str | None = None
) -> list[str]:
    """Yahoo as a stand-in transport for the recording's live requests: each
    ticker's holders, as the live library's own response with ``status``
    (and ``reason``, when given). Returns the URLs asked for."""
    from yfinance.data import YfData

    made: list[str] = []

    def served(self, url, request_method, body=None, params=None, timeout=30):
        made.append(url)
        if not url.startswith(f"{QUOTE_SUMMARY}/"):
            raise AssertionError(f"#700's stand-in serves holders only: {url}")
        ticker = url.rsplit("/", 1)[-1]
        if status != 200:
            return live_response(
                status,
                json.dumps({"quoteSummary": {"result": None, "error": {"code": "Not Found"}}}),
                reason,
            )
        return live_response(200, json.dumps(_holders_body(ticker)))

    monkeypatch.setattr(YfData, "_make_request", served)
    return made


def _holders(ticker: str) -> Any:
    """yfinance's own reader of a ticker's institutional holders: a fresh
    ``Ticker``, so nothing is read from an earlier one."""
    import yfinance as yf

    return yf.Ticker(ticker).institutional_holders


def _names(frame: Any) -> list[tuple[str, float]]:
    return [(str(row["Holder"]), float(row["pctHeld"])) for _, row in frame.iterrows()]


# ---- row 1: a recorded holders request replays into yfinance's own reader -----------------


def test_ben_002_a_recorded_holders_request_replays_the_recorded_holders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    made = _yahoo_stand_in(monkeypatch)
    recording = tmp_path / "grader-http.jsonl"
    with yahoo_module.yahoo("record", recording):
        live = _holders("MSFT")
    assert made == [f"{QUOTE_SUMMARY}/MSFT"], made
    assert _names(live) == HOLDERS["MSFT"], live
    with yahoo_module.yahoo("replay", recording) as replay:
        replayed = _holders("MSFT")
    assert (replay.missing, replay.failed) == ([], [])
    assert _names(replayed) == HOLDERS["MSFT"], replayed


# ---- row 2: a recorded 404 reaches the grader as a live 404 does -------------------------


def test_ben_002_a_recorded_404_reaches_yfinance_as_a_live_404_does(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # Live, the pinned yfinance's holders reader catches `requests`'
    # HTTPError, not its own library's, so curl_cffi's HTTPError comes out
    # of the reader to the grader, which catches it. A 404 is a response,
    # not a failed request (`FAILED_STATUSES`), so the recording keeps it.
    _yahoo_stand_in(monkeypatch, status=404)
    recording = tmp_path / "grader-http.jsonl"
    with yahoo_module.yahoo("record", recording) as recorded:
        with pytest.raises(Exception) as live:
            _holders("MSFT")
    assert recorded.failed == []
    with yahoo_module.yahoo("replay", recording) as replay:
        with pytest.raises(Exception) as replayed:
            _holders("MSFT")
    assert (replay.missing, replay.failed) == ([], [])
    assert type(replayed.value) is type(live.value), (type(replayed.value), type(live.value))
    assert str(replayed.value).startswith("HTTP Error 404"), replayed.value


# ---- row 2, the reason phrase (8168008394): recorded, never guessed ----------------------
#
# curl_cffi takes a response's reason from its status line, and an HTTP/2
# status line has none, so neither "Not Found" nor "" is right for every
# answer. The recording keeps the reason beside the status and the replay
# gives it back; an entry without one replays an empty reason.


@pytest.mark.parametrize("reason", ["Not Found", ""], ids=["http1", "http2"])
def test_ben_002_a_recorded_reason_comes_back_in_the_replayed_errors_message(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, reason: str
) -> None:
    _yahoo_stand_in(monkeypatch, status=404, reason=reason)
    recording = tmp_path / "grader-http.jsonl"
    with yahoo_module.yahoo("record", recording):
        with pytest.raises(Exception) as live:
            _holders("MSFT")
    assert str(live.value) == f"HTTP Error 404: {reason}", live.value
    (entry,) = [json.loads(line) for line in recording.read_text().splitlines() if line]
    assert entry.get("reason") == reason, entry
    with yahoo_module.yahoo("replay", recording) as replay:
        with pytest.raises(Exception) as replayed:
            _holders("MSFT")
    assert (replay.missing, replay.failed, replay.unread) == ([], [], [])
    assert str(replayed.value) == str(live.value), (replayed.value, live.value)


def test_ben_002_a_recorded_entry_without_a_reason_replays_an_empty_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard
) -> None:
    # Every recording so far: status and text, no reason.
    from curl_cffi.requests.exceptions import HTTPError

    _yahoo_stand_in(monkeypatch, status=404, reason="Not Found")
    recording = tmp_path / "grader-http.jsonl"
    with yahoo_module.yahoo("record", recording):
        with pytest.raises(HTTPError):
            _holders("MSFT")
    entries = [json.loads(line) for line in recording.read_text().splitlines() if line]
    for entry in entries:
        entry.pop("reason", None)
    recording.write_text("".join(json.dumps(e) + "\n" for e in entries), encoding="utf-8")
    with yahoo_module.yahoo("replay", recording) as replay:
        with pytest.raises(Exception) as replayed:
            _holders("MSFT")
    assert (replay.missing, replay.failed, replay.unread) == ([], [], [])
    assert str(replayed.value) == "HTTP Error 404: ", replayed.value


# ---- row 3: record and replay grade alike ------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "passed"),
    [
        (["Vanguard Group Inc", "Blackrock Inc."], True),
        (["Vanguard Group Inc"], False),
    ],
    ids=["right", "wrong"],
)
def test_ben_002_a_holders_task_graded_live_and_then_from_its_recording_gets_the_same_grade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, answer: list[str], passed: bool
) -> None:
    # The docstring's promise ("as when it was recorded, so a regrade
    # agrees"), on the task that found the fault.
    made = _yahoo_stand_in(monkeypatch)
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps({"companies": answer}), encoding="utf-8")
    live = universe().record(HOLDERS_TASK, directory)
    assert sorted(made) == sorted(f"{QUOTE_SUMMARY}/{t}" for t in TICKERS), made
    assert live[0] is passed, live
    assert universe().graded(HOLDERS_TASK, directory) == live
    assert universe().grade(HOLDERS_TASK, directory) is passed


# ---- row 4: a read the stand-in cannot answer is a grading error -------------------------


# A name with one leading underscore is a read like any other; only Python's
# own dunder probes are left out (8168008394).
@pytest.mark.parametrize("name", [MADE_UP, f"_{MADE_UP}"], ids=["plain", "one_underscore"])
def test_ben_002_a_read_the_replayed_response_does_not_have_is_a_grading_error_naming_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, name: str
) -> None:
    from yfinance.data import YfData

    from callgate_bench.runner import graded
    from callgate_bench.suites.base import GradeError

    url = f"{QUOTE_SUMMARY}/MSFT"
    directory = tmp_path / "attempt"
    directory.mkdir()
    (directory / "answer.txt").write_text(json.dumps({"companies": []}), encoding="utf-8")
    (directory / "grader-http.jsonl").write_text(
        json.dumps(
            {"method": "get", "url": url, "params": {}, "body": None, "status": 200, "text": "{}"}
        )
        + "\n",
        encoding="utf-8",
    )

    def grader(self, task, answer, requests):
        # A grader that catches every exception, as MCP-Universe's do, and
        # reads what no response it was ever given has.
        response = YfData()._make_request(url, get, params={})
        try:
            getattr(response, name)
        except Exception:
            return False, None
        return True, None

    monkeypatch.setattr(type(universe()), "_evaluate", grader)
    with pytest.raises(GradeError, match=name):
        universe().graded(HOLDERS_TASK, directory)
    passed, error, cause = graded(universe(), HOLDERS_TASK, directory)
    assert passed is False and cause is None, (passed, error, cause)
    assert error is not None and error.startswith("grading:") and name in error, error


# ---- row 5: raise_for_status raises the live library's own error -------------------------


def test_ben_002_the_pinned_yfinance_reads_responses_through_curl_cffi() -> None:
    # If yfinance moves to another HTTP library, row 5's "live" is that
    # library's, and this row says so by name.
    import curl_cffi.requests
    import yfinance.data

    assert yfinance.data.requests is curl_cffi.requests


@pytest.mark.parametrize("status", [404, 500, 429])
def test_ben_002_a_replayed_responses_raise_for_status_raises_the_live_librarys_error(
    status: int,
) -> None:
    live = live_response(status, "{}")
    with pytest.raises(Exception) as raised_live:
        live.raise_for_status()
    replayed = yahoo_module._Response(status, "{}")
    with pytest.raises(Exception) as raised_replayed:
        replayed.raise_for_status()
    assert type(raised_replayed.value) is type(raised_live.value), (
        type(raised_replayed.value),
        type(raised_live.value),
    )


@pytest.mark.parametrize("status", [200, 204, 302])
def test_ben_002_a_replayed_responses_raise_for_status_passes_where_the_live_one_does(
    status: int,
) -> None:
    assert live_response(status, "{}").raise_for_status() is None
    assert yahoo_module._Response(status, "{}").raise_for_status() is None
