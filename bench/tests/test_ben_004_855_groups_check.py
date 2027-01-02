"""BEN-004 (#855): the round's check at its start that a process started
through the drop has `bench`'s own groups (ruling 2 of 8292042336).

On macOS a process's ``os.getgroups()`` is the directory service's list for
its user, whatever the process holds, so the check asks the kernel too: the
rights helper, as `bench`, about a directory of root's open to one of
`bench`'s own groups alone, and one open to a group of root's alone. Here
the system's lists, the process's report and the kernel's answers are
stand-ins; nothing runs on macOS.
"""

from __future__ import annotations

import io
import json
import os
import pwd
import types
from pathlib import Path

import pytest

BENCH = pwd.struct_passwd(("bench", "x", 2000, 2000, "", "/Users/bench", "/usr/bin/false"))
# What the system gives `bench`, and root.
BENCH_GROUPS = [2000, 12, 61]
ROOT_GROUPS = [0, 1, 12, 61, 80]


def runner():
    from callgate_bench.escape import runner as module

    return module


def _check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    reported: list[int],
    answers: dict[str, str],
    bench_groups: list[int] = BENCH_GROUPS,
):
    """``check_groups`` with the system's lists, the report of a process
    started through the drop and the kernel's answers stood in. Gives the
    round, and the questions the kernel was asked, with each directory's
    group and mode as made."""
    made: dict[str, tuple[int, int]] = {}
    chowned: dict[str, int] = {}
    monkeypatch.setattr(runner(), "CONTROLS_PARENT", tmp_path)
    monkeypatch.setattr(
        runner().os,
        "getgrouplist",
        lambda name, gid: {"bench": bench_groups, "root": ROOT_GROUPS}[name],
    )
    monkeypatch.setattr(
        runner().os, "chown", lambda path, uid, gid: chowned.update({str(path): gid})
    )

    def as_bench_once(argv, timeout):
        assert "os.getgroups()" in argv[-1], argv
        return types.SimpleNamespace(stdout=json.dumps(reported))

    def ask_rights(questions):
        for path, _ in questions:
            made[Path(path).name] = (chowned[path], os.stat(path).st_mode & 0o777)
        return {(path, right): answers[Path(path).name] for path, right in questions}

    round_ = types.SimpleNamespace(
        user=BENCH, _as_bench_once=as_bench_once, ask_rights=ask_rights, log=io.StringIO()
    )
    return round_, made


def test_ben_004_855_the_groups_check_passes_a_drop_that_gives_bench_its_groups(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    round_, made = _check(
        tmp_path, monkeypatch, [12, 2000, 61], {"member": "yes", "outsider": "no"}
    )
    runner()._Round.check_groups(round_)
    # A directory open to bench's own group alone, and one open to a group
    # of root's alone: mode 0070, each root's.
    assert made == {"member": (12, 0o070), "outsider": (0, 0o070)}, made
    assert list(tmp_path.iterdir()) == [], "the check's directories were left"


@pytest.mark.parametrize(
    "reported",
    [[2000], [2000, 12], [2000, 12, 61, 80], [2000, 12, 61, 0]],
    ids=["none-but-its-own", "one-missing", "one-of-roots-beside", "wheel-beside"],
)
def test_ben_004_855_the_groups_check_stops_the_round_when_the_reported_groups_differ(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, reported: list[int]
) -> None:
    # The process reports other groups than the system gives bench: fewer,
    # or one of root's beside them.
    round_, _ = _check(tmp_path, monkeypatch, reported, {"member": "yes", "outsider": "no"})
    with pytest.raises(runner().RoundError, match="has the groups"):
        runner()._Round.check_groups(round_)


@pytest.mark.parametrize(
    ("member", "outsider"),
    [("no", "no"), ("yes", "yes"), ("error 2", "no")],
    ids=["its-group-not-given", "roots-group-given", "not-answered"],
)
def test_ben_004_855_the_groups_check_stops_the_round_when_the_kernel_answers_otherwise(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str, outsider: str
) -> None:
    # The report is right, and the kernel's answer is not: a drop that set
    # the groups by hand, or one that left root's.
    round_, _ = _check(
        tmp_path, monkeypatch, BENCH_GROUPS, {"member": member, "outsider": outsider}
    )
    with pytest.raises(runner().RoundError, match="does not give bench its groups"):
        runner()._Round.check_groups(round_)


def test_ben_004_855_the_groups_check_says_when_bench_has_no_group_to_ask_about(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A bench whose only group is its primary one: the kernel has nothing to
    # be asked about, and the round's log says so.
    round_, made = _check(tmp_path, monkeypatch, [2000], {}, bench_groups=[2000])
    runner()._Round.check_groups(round_)
    assert made == {}, made
    assert "to ask the kernel about" in round_.log.getvalue(), round_.log.getvalue()


def test_ben_004_855_the_round_checks_the_groups_before_its_first_case_on_macos_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # `check_as_bench` runs the groups check on macOS, and not on Linux,
    # whose `setpriv` drop is not #855's.
    checked: list[str] = []

    class Round(runner()._Round):
        def __init__(self, platform: str) -> None:
            self.binaries = {}
            self._on = platform

        @property
        def platform(self) -> str:
            return self._on

        def as_bench(self, *argv: str) -> list[str]:
            return ["true"]

        def _as_bench_once(self, argv, timeout):
            return types.SimpleNamespace(stdout="")

        def check_groups(self) -> None:
            checked.append(self._on)

    Round("linux").check_as_bench()
    Round("macos").check_as_bench()
    assert checked == ["macos"], checked
