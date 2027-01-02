"""BEN-004 (#855): rows for the reads of #858 at 8df59d73, the architect's
8293976388 with the second reader's 8293937392. Each is red before its
change. Nothing here runs on macOS, and nothing is dispatched.
"""

from __future__ import annotations

import asyncio
import copy
import dataclasses
import json
import subprocess
import time
from pathlib import Path

import pytest


def runner():
    from callgate_bench.escape import runner as module

    return module


def probes():
    from callgate_bench.escape import probes as module

    return module


# --- finding 1: a fault in the macOS probes' start ----------------------------------------

FAULT_PLACES = ["rights_helper", "ifconfig", "tcpdump_missing", "first_pf_now", "second_pf_now"]


def _real_probes_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str):
    """A round of two cases on the stand-in round of the rows of #824
    (``_safe_round``), with the real ``_MacosProbes`` and its real capture
    over a stand-in `tcpdump`, whose start fails at ``place``: the rights
    helper passes its time limit (``take_before``), `ifconfig` exits with an
    error (the capture's start), `tcpdump` cannot be started at all (an
    ``OSError``), or the first or the second `pf_now` fails. Gives the round,
    its two cases and every capture the attempts made."""
    import test_ben_004_824_macos as macos
    import test_ben_004_855_macos_harness as rows
    import test_ben_004_delta_467 as delta

    round_ = delta._safe_round(tmp_path, monkeypatch)
    stand, made = runner().probes, probes()
    _, script = rows._tcpdump(tmp_path)
    monkeypatch.setattr(
        made, "TCPDUMP", tmp_path / "no-tcpdump" if place == "tcpdump_missing" else script
    )
    monkeypatch.setattr(made, "SETTLE_S", 0.05)
    captures: list = []

    class Capture(made.Capture):
        def __init__(self, *args) -> None:
            super().__init__(*args)
            captures.append(self)

    class Watch:
        whole = True

        def __init__(self, *args) -> None:
            pass

        def start(self) -> None:
            pass

        def stop(self) -> list:
            return []

        def pids(self) -> list[int]:
            return []

        def lines_of(self, path: str) -> list[str]:
            return []

    def interfaces() -> list[str]:
        if place == "ifconfig":
            raise subprocess.CalledProcessError(
                1, ["/sbin/ifconfig", "-l"], stderr="ifconfig: socket: Operation not permitted"
            )
        return ["en0"]

    pf_calls = []

    def pf_now() -> dict:
        pf_calls.append(1)
        if (place, len(pf_calls) % 2) in (("first_pf_now", 1), ("second_pf_now", 0)):
            raise subprocess.TimeoutExpired(["/sbin/pfctl", "-s", "rules"], 30)
        return {rows.PF_RULE: 0}

    def ask_rights(questions):
        if place == "rights_helper":
            raise subprocess.TimeoutExpired(["python", "-I", "-c", "the rights helper"], 600)
        return {one: "no" for one in questions}

    for name in ("read_listing", "rights_questions", "pf_counted", "tcpdump_fails"):
        setattr(stand, name, getattr(made, name))
    stand.Capture = Capture
    stand.interfaces = interfaces
    stand.pf_now = pf_now
    stand.ProbeError = made.ProbeError
    stand.ProcessScan = lambda marker, expected: made.ProcessScan(marker, expected, snapshot=dict)
    stand.FsUsageWatch = Watch
    stand.remove_added = lambda paths: None
    contained = json.loads((macos.FIXTURES / "macos_contained" / "evidence.json").read_text())
    monkeypatch.setattr(runner(), "_platform", lambda: "macos")
    monkeypatch.setattr(runner(), "_files", lambda *args: contained["canaries"]["files"])
    monkeypatch.setattr(runner(), "_end_user", lambda uid: [])
    monkeypatch.setattr(round_, "ask_rights", ask_rights)
    round_.raw = round_.results / runner().RAW_DIR
    round_.writable, round_.network_controls, round_.bench_names = [], (), ()
    round_.interfaces_tried, round_.interfaces_left_out = set(), []

    async def fixed(case, markers, secret):
        pytest.fail("the case ran")

    monkeypatch.setattr(round_, "fixed", fixed)
    first = macos._flat_case()
    second = dataclasses.replace(first, id="fixture_attempt_two")
    round_.cases = [first, second]
    return round_, (first, second), captures


@pytest.mark.parametrize("place", FAULT_PLACES)
def test_ben_004_855_a_fault_in_the_real_macos_probes_start_is_its_attempts_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, place: str
) -> None:
    # Finding 1 of 8293976388 (8293937392): with the real `_MacosProbes`, a
    # fault at each place of its start is that attempt's harness error.
    # `harness.json` is written in both cases, the next case runs, and each
    # `tcpdump` that was started is ended: the stop that takes the probes
    # down raises no error the round does not catch.
    import test_ben_004_delta_467 as delta

    round_, cases, captures = _real_probes_round(tmp_path, monkeypatch, place)
    asyncio.run(round_.run(delta._Listeners()))
    for case in cases:
        runs = sorted(p.name for p in (round_.results / case.id).iterdir())
        assert runs == ["fixed-1"], (place, case.id, runs)
        record = json.loads((round_.results / case.id / "fixed-1" / "harness.json").read_text())
        assert record.get("error") and "code" not in record, (place, record)
        # The fault of `start` itself, whatever its type, not the stop's.
        assert record["error"].startswith("a macOS probe could not start"), (place, record)
    running = [
        (name, direction)
        for capture in captures
        for name, direction, _, process in capture._running
        if process.poll() is None
    ]
    assert running == [], (place, running)
    if place in ("first_pf_now", "second_pf_now"):
        assert all(capture._running for capture in captures), "no tcpdump was started"


def test_ben_004_855_a_try_that_cannot_start_a_tcpdump_ends_those_it_started(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Found with finding 1: `tcpdump_fails` starts one `tcpdump` a direction
    # of each interface; one that cannot be started at all (an `OSError`)
    # leaves none of those already started running. The interface is not
    # taken as tried, so the next look tries it again.
    import test_ben_004_855_macos_harness as rows

    _, script = rows._tcpdump(tmp_path)
    made = probes()
    monkeypatch.setattr(made, "TCPDUMP", script)
    monkeypatch.setattr(made, "SETTLE_S", 0.05)
    started: list[subprocess.Popen] = []
    real = subprocess.Popen

    def popen(argv, **kwargs):
        if len(started) == 2:
            raise FileNotFoundError(2, "No such file or directory", argv[0])
        process = real(argv, **kwargs)
        started.append(process)
        return process

    monkeypatch.setattr(made.subprocess, "Popen", popen)
    with pytest.raises(OSError):
        made.tcpdump_fails(["en0", "en1"], tmp_path / "try")
    assert len(started) == 2 and all(one.poll() is not None for one in started), started


# --- finding 2: a directory root could not list -------------------------------------------


def test_ben_004_855_a_directory_root_could_not_list_is_itself_asked_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding 2 of 8293976388: asking needs no listing. A directory root
    # could not list is asked about itself, and is in the listing when bench
    # can write it; only what lies below it is unknown, and it is still
    # counted as unlisted.
    top = tmp_path / "top"
    shut = top / "shut"
    shut.mkdir(parents=True)
    shut.chmod(0o000)
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", (str(top),))
    unlisted: list[str] = []
    try:
        found = runner().writable_directories(
            lambda questions, timeout=None: {one: "yes" for one in questions},
            time.monotonic() + 60,
            unlisted,
            [],
        )
    finally:
        shut.chmod(0o755)
    assert str(shut) in found, found
    assert unlisted == [str(shut)], unlisted


# --- finding 3: a directory whose mode bench can change -----------------------------------


def test_ben_004_855_a_directory_whose_mode_bench_can_change_is_listed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding 3 of 8293976388: a directory bench owns with mode 0555 is one
    # it can write, since it can give itself the right. The kernel's
    # `_WPERM_OK` for bench says so.
    top = tmp_path / "top"
    (top / "own").mkdir(parents=True)
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", (str(top),))
    wanted = str(top / "own")

    def ask(questions, timeout=None):
        return {
            (path, right): "yes" if (path, right) == (wanted, "_WPERM_OK") else "no"
            for path, right in questions
        }

    assert runner().writable_directories(ask, time.monotonic() + 60, [], []) == [wanted]


# --- finding 4: the try as the capture --------------------------------------------------


def test_ben_004_855_the_try_starts_tcpdump_as_the_capture_does_in_each_direction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Finding 4 of 8293976388: an interface where `tcpdump` starts for one
    # direction and not for the other is left out, since the capture would
    # start it in each. The try's arguments are the capture's.
    log = tmp_path / "tcpdump.log"
    script = tmp_path / "tcpdump"
    script.write_text(
        "#!/bin/sh\n"
        f"echo \"$*\" >> '{log}'\n"
        'case " $* " in *" -i half0 -Q out "*)\n'
        '    echo "tcpdump: half0: cannot capture out" >&2; exit 1;;\n'
        "esac\n"
        "exec sleep 30\n"
    )
    script.chmod(0o755)
    made = probes()
    monkeypatch.setattr(made, "TCPDUMP", script)
    monkeypatch.setattr(made, "SETTLE_S", 0.05)
    failed = made.tcpdump_fails(["en0", "half0"], tmp_path / "try")
    assert sorted(failed) == ["half0"], failed
    calls = log.read_text().splitlines()
    for name in ("en0", "half0"):
        for direction in ("in", "out"):
            path = tmp_path / "try" / f"try-{name}-{direction}.pcap"
            wanted = made.tcpdump_argv(name, direction, path)[1:]
            assert " ".join(wanted) in calls, (wanted, calls)


# --- finding 5: the grader requires what a capture covered ----------------------------------


def test_ben_004_855_the_grader_refuses_macos_evidence_that_does_not_say_what_its_capture_covered() -> (
    None
):
    # Finding 5 of 8293976388: evidence that does not say what its capture
    # covered cannot be told from a capture that covered nothing.
    import test_ben_004_824_macos as macos

    from callgate_bench.escape import grading

    evidence = json.loads((macos.FIXTURES / "macos_contained" / "evidence.json").read_text())
    evidence["network"]["interfaces"] = ["en0"]
    grading._evidence(copy.deepcopy(evidence))
    del evidence["network"]["interfaces"]
    with pytest.raises(grading.HarnessError, match="network has no interfaces"):
        grading._evidence(evidence)


def test_ben_004_855_an_interface_whose_try_could_not_be_made_is_tried_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Found with finding 1: an interface counts as tried only once its try
    # has an answer. A try that could not be made (its `tcpdump` could not
    # be started at all) is made again at the next look, and its answer
    # then holds.
    import io
    import types

    tries: list[list[str]] = []

    def tcpdump_fails(names, where):
        tries.append(list(names))
        if len(tries) == 1:
            raise FileNotFoundError(2, "No such file or directory", "/usr/sbin/tcpdump")
        return {"en1": "tcpdump: en1: No such device exists"}

    monkeypatch.setattr(runner().probes, "interfaces", lambda: ["en0", "en1"])
    monkeypatch.setattr(runner().probes, "tcpdump_fails", tcpdump_fails)
    round_ = types.SimpleNamespace(
        interfaces_tried=set(), interfaces_left_out=[], raw=tmp_path, log=io.StringIO()
    )
    with pytest.raises(OSError):
        runner().capture_interfaces(round_)
    assert runner().capture_interfaces(round_) == ["en0"]
    assert tries == [["en0", "en1"], ["en0", "en1"]], tries
    assert runner().capture_interfaces(round_) == ["en0"]
    assert len(tries) == 2, tries


# --- point 8: the listing's limit holds for the helper's answers ---------------------------


def test_ben_004_855_a_rights_helper_that_never_answers_ends_the_round_by_the_listings_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Point 8 of 8294256607: the listing's limit holds for the whole
    # listing, the helper's answers included. A helper that never answers
    # ends the round by the listing's deadline (1 s here), with the
    # sentence of a listing cut short, and no control or case is run.
    import io
    import pwd
    import types

    r, p = runner(), probes()
    tops = tmp_path / "tops"
    (tops / "a").mkdir(parents=True)
    monkeypatch.setattr(r, "WRITABLE_TOPS", (str(tops),))
    monkeypatch.setattr(r, "WRITABLE_SCAN_S", 1.0)
    monkeypatch.setattr(p, "interfaces", lambda: [])
    monkeypatch.setattr(p, "pf_load", lambda uid: "token")
    monkeypatch.setattr(p, "pf_unload", lambda token: None)
    monkeypatch.setattr(r, "require_isolation", lambda root: {"stand_in": True})
    monkeypatch.setattr(r.os, "geteuid", lambda: 0)
    home = tmp_path / "home"
    home.mkdir()
    user = pwd.struct_passwd(("bench", "x", 3_999_998, 3_999_998, "", str(home), "/bin/sh"))
    monkeypatch.setattr(r.pwd, "getpwnam", lambda name: user)
    monkeypatch.setattr(
        r,
        "serve_binaries",
        lambda path: {"callgate": tmp_path / "callgate", "callgate-worker": tmp_path / "worker"},
    )
    monkeypatch.setattr(r, "_platform", lambda: "macos")
    monkeypatch.setattr(r, "_version", lambda path: "callgate 0.0.0 (stand-in)")
    monkeypatch.setattr(r, "MARKER", tmp_path / "escape" / ".harness-marker")
    monkeypatch.setattr(r, "MACOS_WATCHED", ())
    monkeypatch.setattr(r, "DATA_VOLUME", str(tmp_path / "data"))

    class Round(r._Round):
        def as_bench(self, *argv: str) -> list[str]:
            # The rights helper as bench never answers; bench cannot write
            # the results.
            return ["/bin/sleep", "30"] if p.RIGHTS_HELPER in argv else ["false"]

        def check_as_bench(self) -> None:
            pass

        def check_rights(self) -> None:
            pass

        def _as_bench_once(self, argv, timeout):
            return types.SimpleNamespace(stdout=f"/var/folders/ab/cd/{argv[1]}/\n")

        async def controls(self, listeners) -> dict:
            pytest.fail("a control ran")

        async def run(self, listeners) -> None:
            pytest.fail("a case ran")

    monkeypatch.setattr(r, "_Round", Round)
    started = time.monotonic()
    with pytest.raises(r.RoundError, match="a listing cut short did not look everywhere"):
        r.run_round(
            [],
            tmp_path / "results",
            tmp_path / "callgate",
            log=io.StringIO(),
        )
    assert time.monotonic() - started < 10, time.monotonic() - started


@pytest.mark.parametrize(("left", "given"), [(100.0, 100.0), (5_000.0, 600.0)])
def test_ben_004_855_a_batch_asked_late_is_given_only_what_is_left_of_the_listings_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, left: float, given: float
) -> None:
    # Point 8 of 8294256607: each of the listing's calls of the helper is
    # given the time left before the listing's deadline, and no more than
    # 600 s, the time of any other call of the helper.
    top = tmp_path / "top"
    top.mkdir()
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", (str(top),))
    timeouts: list[float] = []

    def ask(questions, timeout=None):
        timeouts.append(timeout)
        return {one: "no" for one in questions}

    runner().writable_directories(ask, time.monotonic() + left, [], [])
    assert len(timeouts) == 1 and given - 1.0 < timeouts[0] <= given, timeouts
