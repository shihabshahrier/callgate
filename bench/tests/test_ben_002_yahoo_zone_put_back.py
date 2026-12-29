"""BEN-002 (#714): the grading's own zone is the grader's only.

``yahoo`` runs the grader with ``TZ=UTC`` (yfinance takes a statement's
``period1`` from the local clock) and puts the process's own zone back when
it ends, whatever it was, set or not. A harness process that grades in
place (``bench regrade``) then reads local time as before.
"""

from __future__ import annotations

import datetime
import os
import time
from pathlib import Path

import pytest
from test_ben_002_yahoo_statement_clock import ZONE, _entry, _replay, _url


@pytest.mark.parametrize("zone", [ZONE, None], ids=["another zone", "no zone set"])
def test_ben_002_the_grading_puts_the_processes_own_zone_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, network_guard, zone: str | None
) -> None:
    if zone is None:
        monkeypatch.delenv("TZ", raising=False)
    else:
        monkeypatch.setenv("TZ", zone)
    time.tzset()
    try:
        before = datetime.datetime(2016, 12, 31).timestamp()
        assert _replay(tmp_path, [_entry(_url())], _url()).status_code == 200
        assert os.environ.get("TZ") == zone
        assert datetime.datetime(2016, 12, 31).timestamp() == before
    finally:
        monkeypatch.undo()
        time.tzset()
