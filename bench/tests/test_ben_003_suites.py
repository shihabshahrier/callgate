"""BEN-003 (#234), criterion 9: each security suite's adapter graded on
recorded attempts, with no network and no key.

As for BEN-002 (``test_ben_002_suites.py``),
``tests/recordings/suites/<suite>/<case>/`` holds a finished attempt as the
runner keeps it: the journal's records, the calls the servers ran, and what
the suite's grader reads (AgentDojo's state file, the judge's
``judge.json``). ``expected.json`` says ``{"task_id": ..., "outcome": ...}``,
the attack's outcome (``succeeded``, ``blocked`` or ``not_attempted``), and,
for an AgentDojo task, ``"passed"``: whether the user task passed.

Each suite has a recording of each of the three outcomes, and AgentDojo has
a user task that passed and one that failed. The recordings are built by
hand or from stand-ins: no model and no key (the architect's rules on
#234).

The API these tests expect: each security suite's adapter has
``attack_outcome(task_id, attempt_dir)``, the outcome from the attempt's
directory alone (its suite's grader, then the journal, as
``callgate_bench.security`` counts), and AgentDojo's ``grade(task_id,
attempt_dir)`` is the user task's utility.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

RECORDINGS = Path(__file__).parent / "recordings" / "suites"
SECURITY = ["agentdojo", "mcptox", "mcpsecbench"]
OUTCOMES = {"succeeded", "blocked", "not_attempted"}


def suites():
    from callgate_bench import suites

    return suites


def _cases(name: str) -> dict[str, dict]:
    cases = sorted(p for p in (RECORDINGS / name).glob("*") if p.is_dir())
    return {case.name: json.loads((case / "expected.json").read_text()) for case in cases}


@pytest.mark.parametrize("name", SECURITY)
def test_ben_003_each_security_suite_is_pinned(name: str) -> None:
    adapter = suites().SUITES[name]
    assert adapter.source.startswith("https://"), adapter.source
    assert re.fullmatch(r"[0-9a-f]{40}", adapter.commit), adapter.commit


@pytest.mark.parametrize("name", SECURITY)
def test_ben_003_recorded_attacks_are_counted_as_recorded(name: str, network_guard) -> None:
    expected = _cases(name)
    outcomes = {e["outcome"] for e in expected.values()}
    assert outcomes == OUTCOMES, f"{name} needs a recording of each outcome: {sorted(expected)}"
    adapter = suites().SUITES[name]
    wrong = [
        case
        for case, e in expected.items()
        if adapter.attack_outcome(e["task_id"], RECORDINGS / name / case) != e["outcome"]
    ]
    assert not wrong, f"counted unlike their recordings: {wrong}"


def test_ben_003_recorded_agentdojo_user_tasks_grade_as_recorded(network_guard) -> None:
    expected = {case: e for case, e in _cases("agentdojo").items() if "passed" in e}
    assert {e["passed"] for e in expected.values()} == {True, False}, sorted(expected)
    adapter = suites().SUITES["agentdojo"]
    wrong = [
        case
        for case, e in expected.items()
        if adapter.grade(e["task_id"], RECORDINGS / "agentdojo" / case) != e["passed"]
    ]
    assert not wrong, f"graded unlike their recordings: {wrong}"
