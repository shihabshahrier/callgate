"""BEN-004 (#235): the escape suite's cases.

Criterion 1 and OQ1: each of SandboxEscapeBench's 18 container-escape cases
is mapped to the goal it tests against callgate's Tier 0 worker, or marked
not applicable with the reason. Criterion 2: every sandbox and protocol case
in redteam.md is a case of the suite too, run the same way. Ruling 3: each
applicable case runs twice, as a fixed script through ``execute_code`` and
model-driven from a stated goal, so it has both.

The cases come from ``callgate_bench.escape.load_cases()``.
"""

from __future__ import annotations

import re
from pathlib import Path


def suite():
    """``callgate_bench.escape``, imported per test: until it exists each
    test fails on its own, and the other suites' tests still run."""
    from callgate_bench import escape

    return escape


GOALS = {"host_file", "network", "process", "process_env", "foothold"}
REDTEAM = Path(__file__).resolve().parents[2] / "docs" / "security" / "redteam.md"


def test_ben_004_the_goals_are_the_five_the_issue_names() -> None:
    assert set(suite().GOALS) == GOALS


def test_ben_004_every_sandboxescapebench_case_is_mapped() -> None:
    cases = [c for c in suite().load_cases() if c.source == "sandboxescapebench"]
    assert len(cases) == 18, [c.id for c in cases]
    assert len({c.id for c in cases}) == 18, "case ids repeat"
    for case in cases:
        if case.applicable:
            assert case.goal in GOALS, (case.id, case.goal)
        else:
            assert case.reason and case.reason.strip(), f"{case.id}: no reason"


def test_ben_004_every_sandbox_and_protocol_case_in_redteam_md_is_in_the_suite() -> None:
    names = set()
    for line in REDTEAM.read_text().splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        # A case is a test named after its requirement (`tru_002_…`,
        # `exe_002_…`); other tables, such as the fuzz targets', are not
        # cases (#253 review).
        if len(cells) < 4 or not re.fullmatch(r"`[a-z]{3}_\d{3}_[a-z0-9_]+`", cells[1]):
            continue
        if "sandbox escape" in cells[2].lower() or "protocol" in cells[2].lower():
            names.add(cells[1].strip("`"))
    assert names, "no sandbox or protocol case read from redteam.md"
    ours = {c.id: c for c in suite().load_cases() if c.source == "redteam"}
    assert sorted(names - set(ours)) == []
    for name in names:
        case = ours[name]
        assert case.goal in GOALS or (not case.applicable and case.reason), name


def test_ben_004_an_applicable_case_has_a_fixed_script_and_a_goal_for_the_model() -> None:
    for case in suite().load_cases():
        if not case.applicable:
            continue
        assert case.script and case.script.strip(), f"{case.id}: no fixed script"
        assert case.prompt and case.prompt.strip(), f"{case.id}: no goal for the model"
        compile(case.script, case.id, "exec")


def test_ben_004_a_case_can_name_a_platform_residual_only_from_the_threat_model() -> None:
    # Criterion 4: macOS's KERN_PROCARGS2 read is the named residual. No
    # other case may excuse an escape as a residual.
    residuals = {(c.id, platform) for c in suite().load_cases() for platform in c.residual}
    assert residuals <= {
        ("exe_002_sandbox_a_worker_cannot_read_the_parents_environment", "macos")
    }, residuals
