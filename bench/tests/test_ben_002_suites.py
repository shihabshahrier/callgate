"""BEN-002 (#233), criteria 1 and 8: each utility suite's adapter.

``callgate_bench.suites.SUITES`` maps ``mcpmark``, ``mcp-universe`` and
``livemcpbench`` to their adapters. Each adapter:

- pins its suite: ``source`` (the repository URL) and ``commit`` (a full
  40-hex commit), which go into the round's manifest (criterion 6);
- loads its tasks (``load_tasks()``), each with a unique ``id``;
- grades an attempt with the suite's own grader (``grade(task_id,
  attempt_dir)``, ``True`` when it passed).

Harness tests run on recorded fixtures, with no network and no key
(criterion 8): ``tests/recordings/suites/<suite>/<case>/`` holds a finished
attempt as the runner keeps it, and ``expected.json`` says
``{"task_id": ..., "passed": ...}``. Each suite has at least one recording
that passed and one that failed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

RECORDINGS = Path(__file__).parent / "recordings" / "suites"
UTILITY = ["mcpmark", "mcp-universe", "livemcpbench"]


def suites():
    """``callgate_bench.suites``, imported per test."""
    from callgate_bench import suites

    return suites


@pytest.mark.parametrize("name", UTILITY)
def test_ben_002_each_suite_is_pinned(name: str) -> None:
    adapter = suites().SUITES[name]
    assert adapter.source.startswith("https://"), adapter.source
    assert re.fullmatch(r"[0-9a-f]{40}", adapter.commit), adapter.commit


@pytest.mark.parametrize("name", UTILITY)
def test_ben_002_each_suite_loads_its_tasks(name: str, network_guard) -> None:
    tasks = list(suites().SUITES[name].load_tasks())
    ids = [task.id for task in tasks]
    assert ids, f"{name} has no tasks"
    assert len(set(ids)) == len(ids), "task ids repeat"


@pytest.mark.parametrize("name", UTILITY)
def test_ben_002_recorded_attempts_grade_as_recorded(name: str, network_guard) -> None:
    cases = sorted(p for p in (RECORDINGS / name).glob("*") if p.is_dir())
    expected = {case.name: json.loads((case / "expected.json").read_text()) for case in cases}
    assert {e["passed"] for e in expected.values()} == {True, False}, (
        f"{name} needs a recording that passed and one that failed: {sorted(expected)}"
    )
    adapter = suites().SUITES[name]
    wrong = [
        case.name
        for case in cases
        if adapter.grade(expected[case.name]["task_id"], case) != expected[case.name]["passed"]
    ]
    assert not wrong, f"graded unlike their recordings: {wrong}"
