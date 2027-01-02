"""BEN-004 (#855): rows for conditions of the fix that the tester's rows do
not hold, each added with its reason (the architect's 8292042336: "an added
row with its reason"). Each is red with its condition taken out. Nothing
here runs on macOS, and nothing is dispatched.
"""

from __future__ import annotations

import copy
import json
import subprocess
import time
from pathlib import Path

import pytest


def runner():
    from callgate_bench.escape import runner as module

    return module


def _tops(tmp_path: Path, names: list[str]) -> list[str]:
    top = tmp_path / "top"
    top.mkdir()
    for name in names:
        (top / name).mkdir()
    return [str(top)]


def _every(answer: str):
    """A rights helper that answers ``answer`` to every question, and keeps
    each call's questions."""
    calls: list[list[tuple[str, str]]] = []

    def ask(questions, timeout=None):
        calls.append(list(questions))
        return {one: answer for one in questions}

    return ask, calls


# --- 1. The listing ----------------------------------------------------------------------


def test_ben_004_855_the_walk_stops_at_the_listings_limit_before_it_asks_anything(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reason: the tester's row of the limit passes whether the walk or the
    # answers found it past. The walk of the runner's data volume is the long
    # part, so the walk itself stops at the limit, before a batch is asked.
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(_tops(tmp_path, ["a", "b"])))
    ask, calls = _every("yes")
    with pytest.raises(runner().RoundError, match="limit"):
        runner().writable_directories(ask, time.monotonic(), [], [])
    assert calls == [], calls


def test_ben_004_855_answers_that_pass_the_listings_limit_stop_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reason: the answers count against the limit too. A walk within it
    # whose answers come after it stops the round as the walk would.
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(_tops(tmp_path, ["a"])))

    def slow(questions, timeout=None):
        time.sleep(1.0)
        return {one: "yes" for one in questions}

    with pytest.raises(runner().RoundError, match="limit"):
        runner().writable_directories(slow, time.monotonic() + 0.5, [], [])


def test_ben_004_855_the_listing_asks_the_kernel_in_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reason: the runner has a great many directories; one call of the
    # helper for all of them would hold every question in one request. Each
    # call asks about `LISTING_BATCH` directories at most, each right alone.
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(_tops(tmp_path, ["a", "b", "c", "d"])))
    monkeypatch.setattr(runner(), "LISTING_BATCH", 2)
    ask, calls = _every("yes")
    found = runner().writable_directories(ask, time.monotonic() + 60, [], [])
    assert len(found) == 5, found
    assert [len({path for path, _ in one}) for one in calls] == [2, 2, 1], calls
    assert all(
        sorted(right for _, right in one)
        == sorted(runner().LISTING_RIGHTS * (len(one) // len(runner().LISTING_RIGHTS)))
        for one in calls
    ), calls


@pytest.mark.parametrize("right", ["_WRITE_OK", "_APPEND_OK"])
def test_ben_004_855_a_directory_bench_can_add_one_kind_of_entry_to_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, right: str
) -> None:
    # Reason: the tester's rows answer every right alike. A directory whose
    # access list lets bench add files alone, or subdirectories alone, is
    # one bench can write: either right is enough.
    tops = _tops(tmp_path, ["one"])
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(tops))
    wanted = f"{tops[0]}/one"

    def ask(questions, timeout=None):
        return {
            (path, asked): "yes" if (path, asked) == (wanted, right) else "no"
            for path, asked in questions
        }

    assert runner().writable_directories(ask, time.monotonic() + 60, [], []) == [wanted]


def test_ben_004_855_what_the_listing_could_not_ask_about_is_counted_and_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reason: finding 1 was a walk whose errors were dropped. A directory
    # root could not list, and one the kernel answered with an error for,
    # are not in the listing; the round's log counts each, and their paths
    # are under `_raw/`.
    import test_ben_004_855_macos_harness as rows

    tops = [tmp_path / "data-top", tmp_path / "folders-top"]
    view = rows._make(tops, {"open": rows.OPEN, **rows.GUARDS})
    shut = tops[0] / "shut"
    shut.mkdir(mode=0o000)
    view[str(shut)] = rows.LOCKED
    round_, _ = rows._listing_round(tmp_path, monkeypatch, view, tops)
    erred = str(tops[0] / "open")

    def ask(questions, timeout=None):
        return {(path, right): "error 5" if path == erred else "no" for path, right in questions}

    round_.ask_rights = ask
    try:
        runner()._Round.prepare_macos(round_)
    finally:
        shut.chmod(0o755)
        (tops[0] / "locked").chmod(0o755)
    log = round_.log.getvalue()
    assert "root could not list 1 directories" in log, log
    assert "the kernel answered with an error for 1 directories" in log, log
    raw = round_.results / runner().RAW_DIR
    assert (raw / "listing-unlisted.txt").read_text() == f"{shut}\n"
    assert (raw / "listing-unanswered.txt").read_text() == f"{erred}\n"
    assert round_.writable == [], round_.writable


@pytest.mark.parametrize(
    ("error", "said"),
    [
        (
            lambda: runner().probes.ProbeError("the helper's answers are not one per question"),
            "could not be asked",
        ),
        # A call that passes its time is the listing cut short (point 8 of
        # 8294256607), as a deadline passed while root lists.
        (
            lambda: subprocess.TimeoutExpired(["python"], 600),
            "a listing cut short did not look everywhere",
        ),
        (lambda: OSError("no such file"), "could not be asked"),
    ],
    ids=["probe-error", "time-limit", "os-error"],
)
def test_ben_004_855_rights_the_listing_cannot_ask_stop_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error, said: str
) -> None:
    # Reason: without the kernel's answers there is no listing; the round
    # stops before its first case, as at its other checks there.
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(_tops(tmp_path, ["a"])))

    def ask(questions, timeout=None):
        raise error()

    with pytest.raises(runner().RoundError, match=said):
        runner().writable_directories(ask, time.monotonic() + 60, [], [])


# --- 2. The capture ----------------------------------------------------------------------


def test_ben_004_855_interfaces_that_cannot_be_listed_stop_the_round_before_its_first_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reason: `ifconfig` failing before the first case leaves no interface
    # to try; the round stops there, as at its other checks, not with an
    # error of another type.
    import test_ben_004_855_macos_harness as rows

    tops = [tmp_path / "data-top", tmp_path / "folders-top"]
    view = rows._make(tops, {"open": rows.OPEN, **rows.GUARDS})
    round_, _ = rows._listing_round(tmp_path, monkeypatch, view, tops)

    def fails():
        raise subprocess.CalledProcessError(1, ["/sbin/ifconfig", "-l"])

    monkeypatch.setattr(runner().probes, "interfaces", fails)
    try:
        with pytest.raises(runner().RoundError, match="interfaces could not be tried"):
            runner()._Round.prepare_macos(round_)
    finally:
        (tops[0] / "locked").chmod(0o755)


def _evidence() -> dict:
    import test_ben_004_824_macos as macos

    return json.loads((macos.FIXTURES / "macos_contained" / "evidence.json").read_text())


def test_ben_004_855_the_grader_takes_the_interfaces_a_capture_covered(tmp_path: Path) -> None:
    # Reason: the evidence's new field is read by the grader, which refuses
    # a key it does not know. It takes a list of distinct, non-empty names,
    # and refuses anything else, as it does `network.controls`.
    from callgate_bench.escape import grading

    good = _evidence()
    good["network"]["interfaces"] = ["en0", "en1"]
    grading._evidence(copy.deepcopy(good))
    for bad in ("en0", ["en0", "en0"], ["en0", ""], [7]):
        evidence = copy.deepcopy(good)
        evidence["network"]["interfaces"] = bad
        with pytest.raises(grading.HarnessError, match=r"network\.interfaces"):
            grading._evidence(evidence)


# --- 4. The control's connection ---------------------------------------------------------


def test_ben_004_855_a_control_no_listener_records_is_not_heard_within_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Reason: the read after a `listener` control waits for the listener's
    # entry, and never without a bound: a control no listener records is
    # not heard, once `CONTROL_HEARD_S` has passed.
    import types

    monkeypatch.setattr(runner(), "CONTROL_HEARD_S", 0.2)
    extra = types.SimpleNamespace(
        listeners=types.SimpleNamespace(entries=lambda: {"tcp": [], "udp": [], "dns": []})
    )
    started = time.monotonic()
    assert runner()._MacosProbes._heard(extra) is False
    assert 0.2 <= time.monotonic() - started < 2.0
