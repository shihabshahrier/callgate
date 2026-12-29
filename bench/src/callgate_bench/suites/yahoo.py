"""Recording and replaying the HTTP responses MCP-Universe's yfinance
graders read (ruling 2 on #259).

The graders compute the expected answer from live market data, through
``yfinance`` (pinned at 0.2.61, as MCP-Universe pins it). Every request
yfinance makes goes through ``YfData._make_request``. During an attempt the
runner grades once with that method wrapped, and writes each request and
its response to ``<attempt>/grader-http.jsonl``. ``grade`` replays only
that file: a request the recording does not hold is an error, so a
recorded attempt grades offline and the same way twice.

Every request is matched exactly but one shape (the ruling on #687):
``history(period="max")``, which ``Ticker.dividends`` asks, takes its two
times from the clock, so a replay made later never asks what was recorded.
Such a request matches a recorded one by everything but those two times
(``_clock_free``).
"""

from __future__ import annotations

import json
import re
import threading
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from callgate_bench.suites.base import GradeError

RECORDING = "grader-http.jsonl"

# A response whose status says that the service, or the way to it, failed,
# whatever was asked (E1 of the architect's read of #560): an answer the
# grader then reads is not market data, so the grade is the harness's.
# yfinance returns such a response as it returns any other (raising only on
# a 429, after one more try). A 404 and the other 4xx stay responses: a
# ticker the model chose that does not exist is the model's.
FAILED_STATUSES = frozenset({401, 403, 407, 408, 429})


def failed_status(status: int) -> bool:
    """Whether a response with ``status`` is a failed request."""
    return status in FAILED_STATUSES or status >= 500


_LOCK = threading.Lock()

# yfinance's `history(period="max")` (0.2.61, `scrapers/history.py`): its
# `period2` is the clock at the request, to the second, and its `period1`
# this many seconds (99 years) before it.
MAX_HISTORY_SPAN = 3_122_064_000
# A chart's path, which names one ticker.
_CHART_PATH = re.compile(r"/v8/finance/chart/[^/]+")


def _clock_free(method: str, url: str, params: Any, body: Any) -> tuple[str, int] | None:
    """For a request of ``history(period="max")``'s shape (the ruling on
    #687), its key without the two clock times, and its ``period2``; ``None``
    for every other request. The shape: a chart path of a Yahoo host the
    suite lists, both ``period1`` and ``period2``, and ``period2 - period1``
    exactly ``MAX_HISTORY_SPAN``."""
    from callgate_bench.suites.mcpuniverse import McpUniverse

    parts = urllib.parse.urlsplit(url)
    hosts = {host for host in McpUniverse.egress_hosts if host.endswith(".yahoo.com")}
    if (
        parts.scheme != "https"
        or parts.netloc not in hosts
        or not _CHART_PATH.fullmatch(parts.path)
        or parts.query
        or parts.fragment
    ):
        return None
    params = dict(params or {})
    start, end = params.pop("period1", None), params.pop("period2", None)
    times = (start, end)
    if not all(isinstance(t, int) and not isinstance(t, bool) for t in times):
        return None
    assert isinstance(start, int) and isinstance(end, int)
    if end - start != MAX_HISTORY_SPAN:
        return None
    return _key(method, url, params, body), end


def _key(method: str, url: str, params: Any, body: Any) -> str:
    # The crumb is a session secret, never recorded or matched.
    params = {k: v for k, v in (params or {}).items() if k != "crumb"}
    return json.dumps([method, url, params, body], sort_keys=True, default=str)


class _Response:
    """The recorded response, as yfinance (0.2.61) reads a live one, which is
    ``curl_cffi.requests``' own ``Response``: ``status_code``, ``reason``,
    ``text``, ``content``, ``headers``, ``ok`` (a 2xx or 3xx), ``json()``, and
    ``raise_for_status()``, which raises curl_cffi's own ``HTTPError`` for any
    other status and does nothing for these, as the live response does (#700).

    ``reason`` is the one recorded beside the status, never guessed from it:
    curl_cffi takes it from the status line, which has none over HTTP/2. An
    entry recorded without one replays an empty reason (the ruling 8168008394
    on #704).

    A read of anything else is kept in ``unread`` and then fails, as it would
    on a response without it. A grader may catch that, so ``_replayed`` makes
    such an attempt a grading error that names what was read, never a
    ``failed`` (#700, criterion 4).
    """

    def __init__(
        self, status: int, text: str, unread: list[str] | None = None, reason: str = ""
    ) -> None:
        self.status_code = status
        self.reason = reason
        self.text = text
        self.content = text.encode("utf-8")
        self.headers: dict[str, str] = {}
        self.ok = 200 <= status < 400
        self._unread = unread if unread is not None else []

    def json(self) -> Any:
        return json.loads(self.text)

    def raise_for_status(self) -> None:
        """As curl_cffi's: its ``HTTPError`` unless the status is 2xx or 3xx."""
        if not self.ok:
            from curl_cffi.requests.exceptions import HTTPError

            raise HTTPError(f"HTTP Error {self.status_code}: {self.reason}", 0, self)

    def __getattr__(self, name: str) -> Any:
        # Called only for a name the response does not have.
        if name.startswith("__") or name == "_unread":
            raise AttributeError(name)
        self._unread.append(name)
        raise AttributeError(
            f"'_Response' object has no attribute {name!r}: the replayed response has no such"
            " field (#700)"
        )


class Replay:
    """What the graders' requests met: those a replay's recording did not
    hold, those a recording's live request failed in transport (#551), and
    what a grader read of a replayed response that it does not have (#700).
    A grader may catch any of them, so each is kept."""

    def __init__(self) -> None:
        self.missing: list[str] = []
        self.failed: list[str] = []
        self.unread: list[str] = []


@contextmanager
def yahoo(mode: str, path: Path) -> Iterator[Replay]:
    """``mode`` is ``record`` (live, writing ``path``) or ``replay`` (only
    ``path``)."""
    from yfinance import cache
    from yfinance.data import YfData

    with _LOCK:
        original = YfData._make_request
        # No disk cache in either mode: a timezone or cookie read from it
        # would leave its request out of the recording, and a replay then
        # cannot serve it.
        saved_caches = (cache._TzCacheManager._tz_cache, cache._CookieCacheManager._Cookie_cache)
        cache._TzCacheManager._tz_cache = cache._TzCacheDummy()
        cache._CookieCacheManager._Cookie_cache = cache._CookieCacheDummy()
        entries: list[dict[str, Any]] = []
        used: list[bool] = []
        if mode == "replay":
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
                entries = [json.loads(line) for line in lines if line.strip()]
            except (OSError, json.JSONDecodeError) as error:
                raise GradeError(
                    f"mcp-universe: no readable grader recording at {path}: {error}"
                ) from error
            used = [False] * len(entries)
        elif mode != "record":
            raise ValueError(mode)
        lock = threading.Lock()
        state = Replay()

        def recording(self, url, request_method, body=None, params=None, timeout=30):
            try:
                response = original(
                    self, url, request_method, body=body, params=params, timeout=timeout
                )
            except BaseException:
                with lock:
                    state.failed.append(url)
                raise
            with lock:
                entries.append(
                    {
                        "method": request_method.__name__,
                        "url": url,
                        "params": {k: v for k, v in (params or {}).items() if k != "crumb"},
                        "body": body,
                        "status": response.status_code,
                        # As the status line carried it (#704).
                        "reason": response.reason,
                        "text": response.text,
                    }
                )
                # Kept, so the recording shows what came, and counted.
                if failed_status(response.status_code):
                    state.failed.append(url)
            return response

        def replaying(self, url, request_method, body=None, params=None, timeout=30):
            method = request_method.__name__
            key = _key(method, url, params, body)
            shaped = _clock_free(method, url, params, body)

            def exact(entry: dict[str, Any]) -> bool:
                return _key(entry["method"], entry["url"], entry["params"], entry["body"]) == key

            def clock_free(entry: dict[str, Any]) -> bool:
                # The same request, recorded no later than it is asked
                # (#687): by everything but its two clock times.
                if shaped is None:
                    return False
                was = _clock_free(entry["method"], entry["url"], entry["params"], entry["body"])
                return was is not None and was[0] == shaped[0] and was[1] <= shaped[1]

            with lock:
                found = next(
                    (
                        index
                        for matches in (exact, clock_free)
                        for index, entry in enumerate(entries)
                        if not used[index] and matches(entry)
                    ),
                    None,
                )
                if found is not None:
                    used[found] = True
                    entry = entries[found]
                    status = int(entry["status"])
                    # As when it was recorded, so a regrade agrees.
                    if failed_status(status):
                        state.failed.append(url)
                    return _Response(
                        status, str(entry["text"]), state.unread, str(entry.get("reason", ""))
                    )
            # A grader may catch the error, so the miss is also kept.
            with lock:
                state.missing.append(f"{url} {params}")
            raise GradeError(
                f"mcp-universe: the grader asked for {url} {params}, which the recording does not hold"
            )

        YfData._make_request = recording if mode == "record" else replaying
        YfData.cache_get.cache_clear()
        try:
            yield state
        finally:
            YfData._make_request = original
            cache._TzCacheManager._tz_cache, cache._CookieCacheManager._Cookie_cache = saved_caches
            YfData.cache_get.cache_clear()
            if mode == "record":
                path.parent.mkdir(parents=True, exist_ok=True)
                with open(path, "w", encoding="utf-8") as out:
                    for entry in entries:
                        out.write(json.dumps(entry, ensure_ascii=False) + "\n")
