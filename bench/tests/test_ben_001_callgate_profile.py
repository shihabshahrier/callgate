"""BEN-001 (#445, criterion 3): the build profile of the callgate under test.

The architect's ruling on #445: with ``CALLGATE_BIN`` given from outside,
the harness takes ``--callgate-profile release|debug``, and a paid round
refuses to start without it. The binaries also say it themselves (a debug
ELF build of this workspace has DWARF sections, a release one none; a file
that is not ELF is read by its path), so a profile they contradict is
refused, and a round on this machine without the flag records what they
show.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import real_callgate
from test_ben_001_billed_totals import _ledger, _round

from callgate_bench.binaries import profile_of


def test_ben_001_a_paid_round_without_its_callgate_profile_is_refused(
    run_cli, tmp_path: Path
) -> None:
    # api.anthropic.com is billed; the ledger and the committed totals let
    # it past every spending check, so what stops it is the profile.
    path = _round(tmp_path, None)
    _ledger(0.0)
    out = tmp_path / "out"
    refused = run_cli("run", "--results", out, path)
    assert refused.code == 1, f"exit {refused.code}\n{refused.err}"
    assert "--callgate-profile" in refused.err, refused.err
    assert not out.exists(), "a refused run wrote its results directory"


def test_ben_001_a_callgate_profile_the_binaries_do_not_show_is_refused(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = real_callgate()
    shown = profile_of(real)
    assert shown in ("release", "debug"), shown
    other = "debug" if shown == "release" else "release"
    monkeypatch.setenv("CALLGATE_BIN", str(real))
    path = _round(tmp_path, "http://127.0.0.1:9")
    refused = run_cli("run", "--callgate-profile", other, "--results", tmp_path / "out", path)
    assert refused.code == 1, f"exit {refused.code}\n{refused.err}"
    assert other in refused.err and shown in refused.err, refused.err


@pytest.mark.parametrize(
    ("parts", "profile"),
    [
        (("target", "debug"), "debug"),
        (("target", "release"), "release"),
        (("bin",), None),
    ],
    ids=["debug-path", "release-path", "no-profile-in-its-path"],
)
def test_ben_001_a_binary_that_is_not_elf_is_read_by_its_path(
    tmp_path: Path, parts: tuple[str, ...], profile: str | None
) -> None:
    directory = tmp_path.joinpath(*parts)
    directory.mkdir(parents=True)
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
        (directory / name).write_text("#!/bin/sh\n")
        (directory / name).chmod(0o755)
    assert profile_of(directory / "callgate") == profile
