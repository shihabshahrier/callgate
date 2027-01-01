"""BEN-004 (#855): an interface that is new at a later attempt is treated by
the rule of acceptance 2 at that attempt's start (ruling 3 of 8292042336).

The round runs on the stand-in macOS of the tester's rows
(``test_ben_004_855_macos_harness._macos_round``): the interface is not
there when the round starts, and is there at its attempt. Nothing here runs
on macOS, and nothing is dispatched.
"""

from __future__ import annotations

from pathlib import Path

import pytest

NEW = "new0"


class _Appears:
    """The machine's interfaces but loopback: ``en0`` when the round starts,
    and ``en0`` and ``NEW`` from the next look on."""

    def __init__(self) -> None:
        self.looks = 0

    def __iter__(self):
        self.looks += 1
        return iter(["en0"] if self.looks == 1 else ["en0", NEW])


def test_ben_004_855_an_interface_new_at_a_later_attempt_is_tried_there_by_the_same_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Ruling 3 of 8292042336: at each attempt's start, an interface not seen
    # before is tried. Where `tcpdump` cannot start, it is named once in the
    # round's log, left out from then on, and added to the round's record;
    # the attempt's capture covers the others, and its evidence says which.
    import test_ben_004_855_macos_harness as rows

    appears = _Appears()
    log, stopped, record, calls = rows._macos_round(tmp_path, monkeypatch, appears, dead=(NEW,))
    assert appears.looks >= 2, "the interfaces were not looked at again at the attempt"
    named = [line for line in log.splitlines() if NEW in line]
    assert len(named) == 1, log
    attempt = [line for line in calls if f"-i {NEW}" in line and "/case/fixed-1/" in line]
    assert attempt == [], calls
    # Tried once, as the capture would start it: one `tcpdump` a direction.
    tried = [line for line in calls if f"-i {NEW}" in line]
    assert sorted(line.split(" -Q ")[1].split()[0] for line in tried) == ["in", "out"], calls
    assert "network" in stopped, stopped
    assert stopped["network"]["interfaces"] == ["en0"], stopped
    assert rows._holds(record, NEW), record
