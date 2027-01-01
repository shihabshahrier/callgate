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

import io
import json
import pwd
import subprocess
import sys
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

    def ask_rights(questions):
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
    # `as_bench`; the drop there must give bench its own groups, not none.
    # The drop runs here with a stand-in `os` and `pwd`, which record what it
    # sets and end it at its exec.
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
    fake_os.setgroups = lambda groups: state.update(groups=list(groups))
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
