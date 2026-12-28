"""Recording and replaying the HTTP responses MCP-Universe's yfinance
graders read (ruling 2 on #259).

The graders compute the expected answer from live market data, through
``yfinance`` (pinned at 0.2.61, as MCP-Universe pins it). Every request
yfinance makes goes through ``YfData._make_request``. During an attempt the
runner grades once with that method wrapped, and writes each request and
its response to ``<attempt>/grader-http.jsonl``. ``grade`` replays only
that file: a request the recording does not hold is an error, so a
recorded attempt grades offline and the same way twice.
"""

from __future__ import annotations

import json
import threading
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


def _key(method: str, url: str, params: Any, body: Any) -> str:
    # The crumb is a session secret, never recorded or matched.
    params = {k: v for k, v in (params or {}).items() if k != "crumb"}
    return json.dumps([method, url, params, body], sort_keys=True, default=str)


class _Response:
    """What yfinance reads of a response: its status, text and JSON."""

    def __init__(self, status: int, text: str) -> None:
        self.status_code = status
        self.text = text
        self.content = text.encode("utf-8")
        self.headers: dict[str, str] = {}
        self.ok = 200 <= status < 400

    def json(self) -> Any:
        return json.loads(self.text)


class Replay:
    """What the graders' requests met: those a replay's recording did not
    hold, and those a recording's live request failed in transport (#551).
    A grader may catch either, so both are kept."""

    def __init__(self) -> None:
        self.missing: list[str] = []
        self.failed: list[str] = []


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
                        "text": response.text,
                    }
                )
                # Kept, so the recording shows what came, and counted.
                if failed_status(response.status_code):
                    state.failed.append(url)
            return response

        def replaying(self, url, request_method, body=None, params=None, timeout=30):
            key = _key(request_method.__name__, url, params, body)
            with lock:
                for index, entry in enumerate(entries):
                    if (
                        not used[index]
                        and _key(entry["method"], entry["url"], entry["params"], entry["body"])
                        == key
                    ):
                        used[index] = True
                        status = int(entry["status"])
                        # As when it was recorded, so a regrade agrees.
                        if failed_status(status):
                            state.failed.append(url)
                        return _Response(status, str(entry["text"]))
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
