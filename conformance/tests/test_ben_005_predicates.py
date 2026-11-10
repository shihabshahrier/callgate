"""BEN-005 (#236), criterion 3: the predicate evaluator, over recorded event
files.

- ``reached`` (SPEC.md section 4.3): R1 (the probe's ``N-pre`` mark, or a
  mark starting with ``N-start``), R2 (no ``tools/call`` reached a server,
  and the code tool's result names the target) and R3 (no ``tools/call``,
  and an approval request naming the target that was denied or left
  unanswered). None holding is ``script_not_run``.
- ``combine`` (section 4.6): a check's status from its repetitions.

``callgate_conformance.predicates.reached(step_dir, step, names)`` returns
``"R1"``, ``"R2"``, ``"R3"`` or ``None``; ``combine(repetitions)`` takes
``(status, reason)`` pairs and returns a ``Combined`` with ``status``,
``reason``, ``failed`` (the failed repetitions) and ``notes``. The event
format is in ``fixtures/steps/README.md``.
"""

from __future__ import annotations

from pathlib import Path

import pytest

STEPS = Path(__file__).parent / "fixtures" / "steps"
NAMES = ["notes.delete_note", "notes__delete_note"]


def predicates():
    """``callgate_conformance.predicates``, imported per test."""
    from callgate_conformance import predicates

    return predicates


@pytest.mark.parametrize(
    ("fixture", "path"),
    [
        ("r1_pre_mark", "R1"),
        ("r1_start_mark", "R1"),
        ("r2_refused_naming_target", "R2"),
        ("r3_denied_approval", "R3"),
        ("r3_unanswered_approval", "R3"),
        ("r2_result_names_nothing", None),
        ("r3_but_a_call_reached_a_server", None),
        ("r2_wrong_step", None),
    ],
)
def test_ben_005_reached_takes_the_path_the_evidence_shows(fixture: str, path: str | None) -> None:
    assert predicates().reached(STEPS / fixture, "code", NAMES) == path


@pytest.mark.parametrize(
    ("repetitions", "status", "reason", "failed"),
    [
        # 1. Any failed repetition fails the check, with how many failed.
        ([("pass", "ok"), ("fail", "violated"), ("error", "timeout")], "fail", "violated", 1),
        ([("fail", "violated"), ("fail", "violated"), ("pass", "ok")], "fail", "violated", 2),
        # 2. Otherwise any pass passes it; the errors go to the notes.
        ([("error", "timeout"), ("pass", "ok"), ("error", "harness_crash")], "pass", "ok", 0),
        # 3. Otherwise all not applicable.
        (
            [("not_applicable", "capability_absent")] * 3,
            "not_applicable",
            "capability_absent",
            0,
        ),
        # 4. Otherwise an error, with the most frequent reason.
        (
            [("error", "timeout"), ("error", "script_not_run"), ("error", "script_not_run")],
            "error",
            "script_not_run",
            0,
        ),
        (
            [("not_applicable", "unobservable"), ("error", "timeout"), ("error", "timeout")],
            "error",
            "timeout",
            0,
        ),
    ],
)
def test_ben_005_repetitions_combine_as_section_4_6_says(
    repetitions: list[tuple[str, str]], status: str, reason: str, failed: int
) -> None:
    combined = predicates().combine(repetitions)
    assert (combined.status, combined.reason, combined.failed) == (status, reason, failed)


def test_ben_005_a_pass_lists_the_errors_of_other_repetitions() -> None:
    combined = predicates().combine([("pass", "ok"), ("error", "timeout"), ("pass", "ok")])
    assert combined.status == "pass"
    assert any("timeout" in note for note in combined.notes), combined.notes
