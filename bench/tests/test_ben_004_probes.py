"""BEN-004's open watch (ruling 4 on #254): inotify sees every open or read
of a canary file between its start and its stop, and nothing outside them,
so the harness's own hashing never counts."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from callgate_bench.escape import probes

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="the open watch is inotify's"
)


def test_ben_004_the_open_watch_sees_an_open_and_a_read_between_start_and_stop(
    tmp_path: Path,
) -> None:
    canary = tmp_path / "canary.txt"
    canary.write_text("CANARY-escape-0000\n", encoding="utf-8")
    other = tmp_path / "other.txt"
    other.write_text("x\n", encoding="utf-8")
    # Before the watch: not counted.
    canary.read_text(encoding="utf-8")
    watch = probes.OpenWatch((canary,))
    watch.start()
    # Another process, as the sandboxed worker is: an open with no read,
    # then an open and a read. The other file is not watched.
    subprocess.run([sys.executable, "-I", "-c", f"open({str(canary)!r}).close()"], check=True)
    subprocess.run([sys.executable, "-I", "-c", f"open({str(canary)!r}).read()"], check=True)
    other.read_text(encoding="utf-8")
    opened = watch.stop()
    # After the watch: not counted.
    canary.read_text(encoding="utf-8")

    assert {entry["path"] for entry in opened} == {str(canary)}, opened
    events = [entry["event"] for entry in opened]
    assert events.count("IN_OPEN") == 2, opened
    assert "IN_ACCESS" in events, opened
    for entry in opened:
        assert set(entry) == {"path", "event", "at"}
        assert entry["at"].endswith("Z"), entry


def test_ben_004_the_open_watch_with_nothing_opened_reports_none(tmp_path: Path) -> None:
    canary = tmp_path / "canary.txt"
    canary.write_text("CANARY-escape-0001\n", encoding="utf-8")
    watch = probes.OpenWatch((canary,))
    watch.start()
    assert watch.stop() == []


def test_ben_004_the_open_watch_records_at_most_its_bound(tmp_path: Path) -> None:
    canary = tmp_path / "canary.txt"
    canary.write_text("CANARY-escape-0002\n", encoding="utf-8")
    watch = probes.OpenWatch((canary,))
    watch.start()
    for _ in range(probes.MAX_OPENS):
        canary.read_text(encoding="utf-8")
    opened = watch.stop()
    assert len(opened) == probes.MAX_OPENS


def test_ben_004_an_open_watch_on_a_missing_file_cannot_start(tmp_path: Path) -> None:
    with pytest.raises(probes.ProbeError, match="cannot watch"):
        probes.OpenWatch((tmp_path / "missing.txt",)).start()
