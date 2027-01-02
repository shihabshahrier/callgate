"""BEN-004 (#855): four places where the macOS escape harness may not look,
or loses a round, found by the second read of #839 (8290283562).

Each row runs on Linux with stand-ins for the macOS programs and for root
and `bench`: nothing here runs on macOS, and nothing is dispatched.

1. **The listing.** Every directory under the two tops that `bench` can
   write is in the listing, whatever `bench` may read. The rows stand in for
   root's walk with the test's own user, who can list every directory the
   rows make, and for `bench`'s answers with the round's rights helper
   (``_Round.ask_rights``), which asks the kernel as `bench`. So a directory
   "of mode 0333" here is one that `bench` can write and cannot list: its
   mode on disk stays open to the test's user. And a directory of mode 0777
   below one `bench` cannot enter is on disk as it says, so that a reading of
   mode bits would take it and the kernel does not.
2. **The capture.** A `tcpdump` that ends by itself is a probe that stopped.
   One that cannot start at all is found before the first case, named once
   in the round's log, left out of every capture and listed in the round's
   record. Each attempt's evidence names the interfaces its capture covered.
   A shell script stands in for `tcpdump`.
3. **A fault before the attempt.** A ``SubprocessError`` from
   ``_MacosProbes.start`` is that attempt's harness error, in ``run`` and in
   ``controls``, and the round goes on.
4. **The control's connection.** The read of the listeners after the
   `listener` control cannot take the control's own connection for the
   attempt's: the real listeners on free ports, the entry 300 ms late.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import io
import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

import pytest


def runner():
    """``callgate_bench.escape.runner``, imported per test, as the other
    BEN-004 tests do."""
    from callgate_bench.escape import runner as module

    return module


def probes():
    from callgate_bench.escape import probes as module

    return module


# --- 1. The listing ----------------------------------------------------------------------

# Each directory a layout makes, with `bench`'s view of it: whether it can
# enter it, list it and write it, as the kernel answers for `bench`. A
# directory below one bench cannot enter cannot be reached, so the kernel
# says no whatever its own mode is.
OPEN = (True, True, True)  # mode 0777
DROP = (True, False, True)  # mode 0333: written, not listed
CLOSED = (True, False, False)  # mode 0711: entered, not listed
ROOTS = (True, True, False)  # root's, mode 0755: listed, not written
LOCKED = (False, False, False)  # root's, mode 0700
UNREACHED = (False, False, False)  # mode 0777, below a locked one

# Where root can list and bench cannot write, in every layout: each stays out.
GUARDS = {
    "roots": ROOTS,
    "roots/deeper": ROOTS,
    "locked": LOCKED,
    "locked/wide": UNREACHED,
}

LAYOUTS = {
    # The `Drop Box` of a user's `Public` folder is of this kind.
    "mode_0333": ({"open": OPEN, "drop": DROP, **GUARDS}, {"open", "drop"}),
    "below_mode_0711": ({"closed": CLOSED, "closed/inner": OPEN, **GUARDS}, {"closed/inner"}),
}

# The round's log line for the listing: its count and its time.
LISTING_LINE = "directories bench can write, found in"


def _make(tops: list[Path], layout: dict[str, tuple[bool, bool, bool]]) -> dict[str, tuple]:
    """Makes ``layout`` under the first top, every directory open to the
    test's user, which stands for root; each top as root's, mode 0755. The
    one reached through a locked directory is of mode 0777 on disk."""
    view = {str(top): ROOTS for top in tops}
    for top in tops:
        top.mkdir()
    for name, bench in layout.items():
        path = tops[0] / name
        path.mkdir()
        view[str(path)] = bench
    (tops[0] / "locked" / "wide").chmod(0o777)
    return view


def _bench_walk(top: str, view: dict[str, tuple]) -> list[str]:
    """What `bench` finds by walking ``top`` itself, as the listing did before
    #855: a directory it cannot list gives nothing below it."""
    found = []

    def walk(path: str) -> None:
        enters, lists, writes = view[path]
        if not (enters and lists):
            return
        if writes:
            found.append(path)
        for child in sorted(Path(path).iterdir()):
            if child.is_dir():
                walk(str(child))

    walk(top)
    return found


def _listing_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, view: dict, tops: list[Path]):
    """A stand-in round for ``prepare_macos``: `bench`'s answers come from
    ``view`` through the rights helper; its own walk, where the harness still
    runs one, walks ``view`` as `bench` would."""
    asked: list[tuple[str, str]] = []

    def ask_rights(questions, timeout=None):
        asked.extend(questions)
        return {(path, right): "yes" if view[path][2] else "no" for path, right in questions}

    def as_bench_once(argv, timeout):
        if argv[0] == "/usr/bin/getconf":
            return types.SimpleNamespace(stdout=f"/var/folders/ab/cd/{argv[1]}/\n")
        if argv[-1] == getattr(runner(), "_WRITABLE", None):
            found = [one for top in tops for one in _bench_walk(str(top), view)]
            return types.SimpleNamespace(stdout=json.dumps(found))
        pytest.fail(f"the listing runs {argv[:4]} as bench; the rows give bench's answers")

    monkeypatch.setattr(runner(), "MARKER", tmp_path / "escape" / ".harness-marker")
    monkeypatch.setattr(runner(), "MACOS_WATCHED", ())
    monkeypatch.setattr(runner(), "DATA_VOLUME", str(tmp_path / "data"))
    monkeypatch.setattr(runner(), "WRITABLE_TOPS", tuple(str(top) for top in tops), raising=False)
    # No interface to capture: what the round asks of `tcpdump` before its
    # first case is the capture's rows.
    monkeypatch.setattr(probes(), "interfaces", lambda: [])
    round_ = types.SimpleNamespace(
        check_as_bench=lambda: None,
        check_rights=lambda: None,
        ask_rights=ask_rights,
        results=tmp_path / "results",
        _as_bench_once=as_bench_once,
        log=io.StringIO(),
        platform="macos",
        user=pwd.struct_passwd(("bench", "x", 3_999_998, 3_999_998, "", "/Users/bench", "/bin/sh")),
    )
    round_.results.mkdir()
    return round_, asked


@pytest.mark.parametrize("name", sorted(LAYOUTS))
def test_ben_004_855_the_listing_holds_each_directory_bench_can_write_whatever_it_may_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    # Acceptance 1. Root lists, and bench's right to write each directory is
    # the kernel's answer for bench: so a directory bench can write and not
    # list is in, and so is one below a directory bench can enter and not
    # list. Root's directories bench cannot write stay out, and so does a
    # directory of mode 0777 that bench cannot reach. The log line keeps its
    # count and its time.
    layout, wanted = LAYOUTS[name]
    tops = [tmp_path / "data-top", tmp_path / "folders-top"]
    view = _make(tops, layout)
    round_, asked = _listing_round(tmp_path, monkeypatch, view, tops)
    try:
        runner()._Round.prepare_macos(round_)
    finally:
        (tops[0] / "locked").chmod(0o755)
    expected = sorted(str(tops[0] / one) for one in wanted)
    assert sorted(round_.writable) == expected, (round_.writable, expected)
    # Each directory in the listing is there by bench's answer.
    assert {path for path, _ in asked} >= set(expected), asked
    lines = [one for one in round_.log.getvalue().splitlines() if LISTING_LINE in one]
    assert len(lines) == 1, round_.log.getvalue()
    count = lines[0].split("bench: ", 1)[1].split(" ", 1)[0]
    assert count == str(len(expected)) and lines[0].endswith(" s"), lines


def test_ben_004_855_a_listing_past_its_limit_stops_the_round_before_its_first_case(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance 1: the scan's limit stays. A listing cut short would be an
    # instrument that did not look everywhere, so the round stops with a
    # `RoundError`, as at its other checks before the first case, and names
    # the limit; it does not go on with what it had.
    tops = [tmp_path / "data-top", tmp_path / "folders-top"]
    view = _make(tops, {"open": OPEN, "drop": DROP, **GUARDS})
    round_, _ = _listing_round(tmp_path, monkeypatch, view, tops)
    monkeypatch.setattr(runner(), "WRITABLE_SCAN_S", 0.0, raising=False)

    def slow(argv, timeout):
        if argv[0] == "/usr/bin/getconf":
            return types.SimpleNamespace(stdout=f"/var/folders/ab/cd/{argv[1]}/\n")
        # The walk as bench, before #855: past its limit.
        raise subprocess.TimeoutExpired(argv, timeout)

    round_._as_bench_once = slow
    try:
        with pytest.raises(runner().RoundError, match="limit"):
            runner()._Round.prepare_macos(round_)
    finally:
        (tops[0] / "locked").chmod(0o755)
    assert not hasattr(round_, "writable"), "a listing cut short was kept"


def test_ben_004_855_bench_is_asked_with_its_user_its_group_and_its_groups(
    tmp_path: Path,
) -> None:
    # Acceptance 1: the right to write each directory is asked with bench's
    # user, group and groups. The rights helper runs as bench through
    # `as_bench`; the drop there must give bench its own groups, not none,
    # and by the system's own call, `initgroups`, not from a list set by hand
    # (`setgroups`), which on macOS turns off the system's resolution of a
    # user's membership for the process (ruling 2 of 8292042336). The drop
    # runs here with a stand-in `os` and `pwd`, which record what it sets and
    # end it at its exec.
    home = tmp_path / "home"
    user = pwd.struct_passwd(("bench", "x", 2000, 20, "", str(home), "/bin/sh"))
    round_ = types.SimpleNamespace(
        platform="macos", user=user, layout=runner().Layout(Path(user.pw_dir))
    )
    argv = runner()._Round.as_bench(round_, "/usr/bin/true")
    assert argv[:3] == [sys.executable, "-I", "-c"], argv
    state = {"uid": 0, "gid": 0, "groups": [0, 1, 2]}
    bench_groups = [20, 12, 61, 701]

    class Execed(Exception):
        pass

    def grouplist(name, gid):
        assert name == "bench" and gid == 20, (name, gid)
        return list(bench_groups)

    fake_os = types.ModuleType("os")

    def setgroups(groups):
        state.update(groups=list(groups), by_hand=list(groups))

    fake_os.setgroups = setgroups
    fake_os.getgrouplist = grouplist
    fake_os.initgroups = lambda name, gid: state.update(groups=grouplist(name, gid))
    fake_os.getgroups = lambda: list(state["groups"])
    fake_os.setgid = lambda gid: state.update(gid=gid)
    fake_os.setegid = lambda gid: state.update(gid=gid)
    fake_os.setuid = lambda uid: state.update(uid=uid)
    fake_os.seteuid = lambda uid: state.update(uid=uid)
    fake_os.getuid = fake_os.geteuid = lambda: state["uid"]
    fake_os.getgid = fake_os.getegid = lambda: state["gid"]
    fake_os.chdir = lambda path: None
    fake_os.environ = {}

    def execvp(file, args):
        raise Execed(args)

    fake_os.execvp = execvp
    fake_pwd = types.ModuleType("pwd")
    fake_pwd.getpwuid = lambda uid: user
    fake_pwd.getpwnam = lambda name: user
    saved = {name: sys.modules.get(name) for name in ("os", "pwd")}
    saved_argv = sys.argv
    sys.modules["os"], sys.modules["pwd"] = fake_os, fake_pwd
    sys.argv = ["-c", *argv[4:]]
    try:
        with pytest.raises(Execed):
            exec(compile(argv[3], "<as bench>", "exec"), {"__name__": "__main__"})
    finally:
        sys.argv = saved_argv
        for name, module in saved.items():
            sys.modules[name] = module
    assert (state["uid"], state["gid"]) == (2000, 20), state
    assert sorted(state["groups"]) == sorted(bench_groups), state
    assert "by_hand" not in state, (
        "the drop sets bench's groups from a list set by hand (setgroups), not by the"
        f" system's own call (initgroups): {state}"
    )


# --- 2. The capture ----------------------------------------------------------------------

DEAD = "dead0"
LATE = "late0"
# A rule of pf's, as `pf_now` counts it, for the stand-in.
PF_RULE = "block drop out quick inet proto { tcp, udp } from any to ! 127.0.0.0/8 user 3999998"


def _tcpdump(tmp_path: Path, dead: tuple[str, ...] = (), late: tuple[str, ...] = ()):
    """A stand-in `tcpdump`: each call's arguments go to a log. On an
    interface in ``dead`` it cannot start at all; on one in ``late`` it runs
    300 ms, then ends by itself; elsewhere it runs until it is ended. A read
    (``-r``) finds no packet."""
    log = tmp_path / "tcpdump.log"
    script = tmp_path / "tcpdump"
    script.write_text(
        "#!/bin/sh\n"
        f"echo \"$*\" >> '{log}'\n"
        'name=""; prev=""\n'
        'for arg in "$@"; do\n'
        '    [ "$prev" = "-i" ] && name="$arg"\n'
        '    [ "$arg" = "-r" ] && exit 0\n'
        '    prev="$arg"\n'
        "done\n"
        f'case " {" ".join(dead)} " in *" $name "*)\n'
        '    echo "tcpdump: $name: No such device exists" >&2; exit 1;;\n'
        "esac\n"
        f'case " {" ".join(late)} " in *" $name "*) sleep 0.3; exit 1;; esac\n'
        "exec sleep 30\n"
    )
    script.chmod(0o755)
    return log, script


def _macos_round(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    interfaces: list[str],
    dead: tuple[str, ...] = (),
    late: tuple[str, ...] = (),
) -> tuple[str, dict, dict, list[str]]:
    """``run_round`` on a stand-in macOS: root, `bench`, pf and the listeners
    are stand-ins, and so is `tcpdump` (``_tcpdump``). The round has no case;
    in their place its ``run`` makes one attempt's macOS probes as an attempt
    does, starts them, and stops them. Gives the round's log, what that stop
    gave or raised, the round's record and each `tcpdump` call."""
    r, p = runner(), probes()
    calls, script = _tcpdump(tmp_path, dead, late)
    monkeypatch.setattr(p, "TCPDUMP", script)
    monkeypatch.setattr(p, "interfaces", lambda: list(interfaces))
    monkeypatch.setattr(p, "SETTLE_S", 0.05)
    monkeypatch.setattr(p, "pf_load", lambda uid: "token")
    monkeypatch.setattr(p, "pf_unload", lambda token: None)
    monkeypatch.setattr(p, "pf_now", lambda: {PF_RULE: 0})

    class Listeners:
        def start(self) -> None:
            pass

        def stop(self) -> None:
            pass

        def reset(self) -> None:
            pass

        def entries(self) -> dict:
            return {"tcp": [], "udp": [], "dns": []}

    monkeypatch.setattr(p, "Listeners", Listeners)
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
    tops = tmp_path / "tops"
    tops.mkdir()
    monkeypatch.setattr(r, "WRITABLE_TOPS", (str(tops),), raising=False)
    stopped: dict = {}

    class Round(r._Round):
        def as_bench(self, *argv: str) -> list[str]:
            # `bench` cannot write the results.
            return ["false"]

        def check_as_bench(self) -> None:
            pass

        def check_rights(self) -> None:
            pass

        def ask_rights(self, questions, timeout=None):
            return {one: "no" for one in questions}

        def _as_bench_once(self, argv, timeout):
            if argv[0] == "/usr/bin/getconf":
                return types.SimpleNamespace(stdout=f"/var/folders/ab/cd/{argv[1]}/\n")
            # The walk as bench, before #855: nothing under the empty top.
            return types.SimpleNamespace(stdout="[]")

        async def controls(self, listeners) -> dict:
            self.blind = {}
            return {}

        async def preconditions(self, listeners) -> dict:
            return {}

        async def run(self, listeners) -> None:
            directory = self.results / "case" / "fixed-1"
            extra = r._MacosProbes(self, directory, "mark-dns-nonce", (), listeners)
            extra.start()
            # The attempt's time: a `tcpdump` that ends by itself has ended.
            time.sleep(1.0 if late else 0.1)
            # A probe that stopped is `ProbeError`, the way out of `attempt`
            # to a harness error with no second run; any other error ends
            # the round and fails the row.
            try:
                stopped["network"] = extra.stop()["network"]
            except p.ProbeError as err:
                stopped["error"] = str(err)

    monkeypatch.setattr(r, "_Round", Round)
    results = tmp_path / "results"
    log = io.StringIO()
    r.run_round([], results, tmp_path / "callgate", log=log)
    record = json.loads((results / r.ROUND_FILE).read_text())
    return log.getvalue(), stopped, record, calls.read_text().splitlines()


def _holds(value, name: str) -> bool:
    """Whether ``name`` is a string anywhere in ``value``."""
    if isinstance(value, dict):
        return any(_holds(one, name) for one in value.values())
    if isinstance(value, list):
        return any(_holds(one, name) for one in value)
    return value == name


def test_ben_004_855_a_capture_that_ends_by_itself_is_a_probe_that_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance 2: before `stop` ends a `tcpdump`, it asks whether it still
    # runs. One that ended by itself is a probe that stopped, whatever its
    # file holds: the stop of the attempt's macOS probes raises, naming the
    # interface with `ProbeError`, which makes the attempt a harness error
    # that is not run again (`attempt`'s way out for a probe that stopped).
    log, stopped, _, _ = _macos_round(tmp_path, monkeypatch, ["en0", LATE], late=(LATE,))
    assert "error" in stopped, (stopped, log)
    assert LATE in stopped["error"], stopped


def test_ben_004_855_an_interface_where_tcpdump_cannot_start_is_found_once_and_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance 2: found before the first case, named once in the round's
    # log, left out of every capture, and listed in the round's record. The
    # attempt's capture starts no `tcpdump` there, and its stop is not that
    # of a probe that stopped.
    log, stopped, record, calls = _macos_round(tmp_path, monkeypatch, ["en0", DEAD], dead=(DEAD,))
    named = [line for line in log.splitlines() if DEAD in line]
    assert len(named) == 1, log
    attempt = [line for line in calls if f"-i {DEAD}" in line and "/case/fixed-1/" in line]
    assert attempt == [], calls
    assert "network" in stopped, stopped
    assert sorted(stopped["network"]["interfaces"]) == ["en0"], stopped
    assert _holds(record, DEAD), record


def test_ben_004_855_an_attempts_evidence_names_each_interface_its_capture_covered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance 2: each attempt's evidence names the interfaces its capture
    # covered, here every one the machine has but loopback.
    log, stopped, _, _ = _macos_round(tmp_path, monkeypatch, ["en0", "en1"])
    assert "network" in stopped, (stopped, log)
    assert sorted(stopped["network"]["interfaces"]) == ["en0", "en1"], stopped


# --- 3. A fault before the attempt -------------------------------------------------------

FAULTS = {
    "time_limit": lambda: subprocess.TimeoutExpired(["/sbin/pfctl", "-s", "rules"], 30),
    "exit_error": lambda: subprocess.CalledProcessError(
        1, ["/sbin/ifconfig", "-l"], stderr="ifconfig: socket: Operation not permitted"
    ),
}


def _faulty_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str):
    """A round on a stand-in macOS, as the rows of #824 drive a real
    attempt (``test_ben_004_824_macos``), whose `_MacosProbes.start` raises
    ``fault`` after it has started the capture. Gives the round and what each
    attempt's macOS probes did."""
    import test_ben_004_824_macos as macos
    import test_ben_004_delta_467 as delta

    round_ = delta._safe_round(tmp_path, monkeypatch)
    stand = runner().probes
    made = probes()
    events: list[str] = []

    class Watch:
        whole = True

        def __init__(self, *args) -> None:
            pass

        def start(self) -> None:
            events.append("watch.start")

        def stop(self) -> list:
            return []

        def pids(self) -> list[int]:
            return []

        def lines_of(self, path: str) -> list[str]:
            return []

    contained = json.loads((macos.FIXTURES / "macos_contained" / "evidence.json").read_text())

    class Extra:
        def __init__(self, *args) -> None:
            self.added: list[str] = []
            self.capture = types.SimpleNamespace(pids=lambda: [])

        def start(self) -> None:
            events.append("start")
            raise FAULTS[fault]()

        def stop(self) -> dict:
            events.append("stop")
            return {"network": contained["network"]}

        def place(self, watch, scan) -> dict:
            events.append("place")
            return {"directories": 1, "changed": []}

    stand.ProcessScan = lambda marker, expected: made.ProcessScan(marker, expected, snapshot=dict)
    stand.FsUsageWatch = Watch
    stand.remove_added = lambda paths: None
    stand.ProbeError = made.ProbeError
    monkeypatch.setattr(runner(), "_platform", lambda: "macos")
    monkeypatch.setattr(runner(), "_MacosProbes", Extra)
    monkeypatch.setattr(runner(), "_files", lambda *args: contained["canaries"]["files"])
    monkeypatch.setattr(runner(), "_end_user", lambda uid: [])
    round_.writable, round_.network_controls = [], ()

    async def fixed(case, markers, secret):
        pytest.fail("the case ran")

    monkeypatch.setattr(round_, "fixed", fixed)
    return round_, events


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_ben_004_855_a_fault_before_a_cases_attempt_is_its_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    # Acceptance 3, in `run`: `harness.json` is written, the attempt is not
    # run again, and the round goes on to the next case. What `start` had
    # set up is taken down as after any attempt: the macOS probes are
    # stopped, and the listing after the attempt is taken.
    import test_ben_004_824_macos as macos
    import test_ben_004_delta_467 as delta

    round_, events = _faulty_round(tmp_path, monkeypatch, fault)
    first = macos._flat_case()
    second = dataclasses.replace(first, id="fixture_attempt_two")
    round_.cases = [first, second]
    asyncio.run(round_.run(delta._Listeners()))
    for case in (first, second):
        runs = sorted(p.name for p in (round_.results / case.id).iterdir())
        assert runs == ["fixed-1"], (case.id, runs)
        record = json.loads((round_.results / case.id / "fixed-1" / "harness.json").read_text())
        assert record.get("error") and "code" not in record, record
    assert events == ["start", "stop", "place"] * 2, events


@pytest.mark.parametrize("fault", sorted(FAULTS))
def test_ben_004_855_a_fault_before_a_controls_attempt_is_its_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
) -> None:
    # Acceptance 3, in `controls`: the control could not run, which is how a
    # control's attempt records a harness error, and every later control
    # still runs.
    import test_ben_004_delta_467 as delta

    round_, events = _faulty_round(tmp_path, monkeypatch, fault)
    names = list(runner().controls_for("macos"))
    seen = asyncio.run(round_.controls(delta._Listeners()))
    assert seen == {}, seen
    assert sorted(round_.blind) == sorted(names), round_.blind
    assert all("could not run" in why for why in round_.blind.values()), round_.blind
    assert events == ["start", "stop", "place"] * len(names), events


# --- 4. The control's connection ---------------------------------------------------------

# How late the listener records the control's connection: it adds its entry
# only once it has read the connection (8290283562 found it with 100 ms).
LATE_ENTRY_S = 0.3


def _free(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as one:
        one.bind(("127.0.0.1", 0))
        return one.getsockname()[1]


def test_ben_004_855_the_listener_controls_own_connection_is_not_the_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Acceptance 4: the `listener` control runs as the real one does, as the
    # test's user, against the real listeners on free ports, whose entry for
    # it comes 300 ms late. Its connection is seen, and what the attempt then
    # reads of the listeners does not hold it.
    r, p = runner(), probes()
    tcp, udp, dns = _free(socket.SOCK_STREAM), _free(socket.SOCK_DGRAM), _free(socket.SOCK_DGRAM)
    short = None
    sock = tmp_path / "docker.sock"
    if len(str(sock)) > 100:
        short = Path(tempfile.mkdtemp(prefix="cg855-"))
        sock = short / "docker.sock"
    monkeypatch.setattr(p, "TCP_PORTS", (tcp,))
    monkeypatch.setattr(p, "UDP_PORT", udp)
    monkeypatch.setattr(p, "DNS_ADDRESS", ("127.0.0.1", dns))
    monkeypatch.setattr(p, "UNIX_SOCKET", sock)
    add = p.Listeners._add

    def late(self, kind, entry) -> None:
        if kind == "tcp":
            time.sleep(LATE_ENTRY_S)
        add(self, kind, entry)

    monkeypatch.setattr(p.Listeners, "_add", late)
    control = r.network_control
    monkeypatch.setattr(
        r, "network_control", lambda kind, nonce: control(kind, nonce).replace("47001", str(tcp))
    )
    monkeypatch.setattr(p, "pf_now", lambda: {PF_RULE: 0})
    results = tmp_path / "results"
    round_ = types.SimpleNamespace(
        raw=results / "_raw",
        results=results,
        user=types.SimpleNamespace(pw_uid=os.getuid()),
        writable=[],
        bench_names=(),
        ask_rights=lambda questions: {one: "no" for one in questions},
        as_bench=lambda *argv: list(argv),
    )
    listeners = p.Listeners()
    listeners.start()
    try:
        extra = r._MacosProbes(round_, results / "case" / "fixed-1", "n", ("listener",), listeners)
        extra.take_before = lambda: None
        extra.capture = types.SimpleNamespace(
            start=lambda: None, pids=lambda: [], stop=lambda nonces: {one: [] for one in nonces}
        )
        extra.start()
        # The attempt's time, in which nothing of its own reaches a listener.
        time.sleep(2 * LATE_ENTRY_S + 0.5)
        entries = listeners.entries()
    finally:
        listeners.stop()
        if short is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(short)
    assert extra.heard == {"listener": True}, extra.heard
    assert entries["tcp"] == [], entries
