"""#534, criterion 7: each job of the pass reports its peak disk use.

Every job of the pass starts ``.github/scripts/disk-use.sh start`` right after
its checkout and runs ``disk-use.sh report`` as a last step that runs whatever
came before, so the table of job times can give each job's peak disk use from
the run's logs. The macOS jobs are not part of the pass, and the script reads
GNU df (#842).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github/workflows/ci.yml"
SCRIPT = REPO / ".github/scripts/disk-use.sh"
START = "bash .github/scripts/disk-use.sh start"
REPORT = "bash .github/scripts/disk-use.sh report"
#: A checkout pinned to a commit of actions/checkout.
CHECKOUT = re.compile(r"actions/checkout@[0-9a-f]{40}")
#: The step that, on a pull request, makes the merge's first parent the
#: base `changelog` and `advisories` compare with (#625).
SET_BASE = 'echo "BASE_SHA=$(git rev-parse --verify \'HEAD^1\')" >> "$GITHUB_ENV"'

# A stand-in df: `--output=avail` gives 777, and each other call gives the
# next of DF_VALUES's lines (the last one again once they run out).
STAND_IN_DF = """#!/usr/bin/env bash
case "$*" in *avail*) printf 'Avail\\n777\\n'; exit 0 ;; esac
n=$(cat "$DF_COUNT" 2>/dev/null || echo 0)
echo $((n + 1)) > "$DF_COUNT"
value=$(sed -n "$((n + 1))p" "$DF_VALUES")
[ -n "$value" ] || value=$(tail -n 1 "$DF_VALUES")
printf 'Used\\n%s\\n' "$value"
"""


def jobs() -> dict[str, Any]:
    return yaml.safe_load(CI.read_text())["jobs"]


def test_ci_534_every_job_of_the_pass_reports_its_peak_disk_use() -> None:
    for name, job in jobs().items():
        if name.startswith("macos-"):
            continue
        steps = job["steps"]
        runs = [step.get("run") for step in steps]
        assert "actions/checkout@" in steps[0].get("uses", ""), name
        # Every checkout is the merge, which holds disk-use.sh (#625).
        assert runs[1] == START, (name, runs[1])
        # `pass`'s last step is its rule, so it reports just before it.
        at = len(steps) - (2 if name == "pass" else 1)
        assert runs[at] == REPORT, (name, runs)
        assert steps[at].get("if") == "always()", (name, steps[at])
        assert runs.count(START) == 1 and runs.count(REPORT) == 1, (name, runs)


def test_ci_625_every_checkout_is_the_pinned_action_with_only_what_it_may_hold() -> None:
    # #625: a job that checked out the pull request's head ran main's
    # command lines (the workflow comes from the merge) against the head's
    # files, so a head older than a script main lists failed (#622's
    # hosted-fuzz.test.sh on #577). The rule is what a checkout may hold,
    # not a list of what it may not (the architect's 8132535611): every
    # checkout step of every job, the macOS jobs included and at any
    # position, is the pinned actions/checkout with `persist-credentials:
    # false` and, where the job needs history, `fetch-depth: 0`. A `ref`, a
    # `repository` or any other key fails without this test naming it.
    seen = 0
    for name, job in jobs().items():
        for step in job["steps"]:
            uses = step.get("uses", "")
            if "actions/checkout" not in uses:
                continue
            seen += 1
            assert CHECKOUT.fullmatch(uses), (name, uses)
            held = step.get("with") or {}
            assert set(held) <= {"persist-credentials", "fetch-depth"}, (name, held)
            assert held.get("persist-credentials") is False, (name, held)
            assert held.get("fetch-depth", 0) == 0, (name, held)
    assert seen, "ci.yml has no checkout"
    # The DCO check still reads the pull request's own commits, base..head.
    dco = next(s for s in jobs()["dco"]["steps"] if "dco-check.sh" in s.get("run", ""))
    assert dco["env"]["HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}", dco


def test_ci_625_changelog_and_advisories_compare_with_the_merges_first_parent() -> None:
    # Finding 1 of the architect's 8132494508: on a pull request the checkout
    # is the merge, so the base `--base` names must be the merge's first
    # parent. The event's base can be older than it (a pull request keeps
    # the base of its last push), and main's commits in between would then
    # count as the pull request's own change. A step on a pull request sets
    # BASE_SHA from `HEAD^1` before the steps that read it, and none of
    # those takes it from the event.
    for name in ("changelog", "advisories"):
        steps = jobs()[name]["steps"]
        runs = [step.get("run") or "" for step in steps]
        based = [at for at, line in enumerate(runs) if '--base "$BASE_SHA"' in line]
        assert based, (name, runs)
        sets = [at for at, line in enumerate(runs) if line == SET_BASE]
        assert len(sets) == 1 and sets[0] < based[0], (name, runs)
        assert steps[sets[0]].get("if") == "github.event_name == 'pull_request'", steps[sets[0]]
        for at in based:
            assert "BASE_SHA" not in (steps[at].get("env") or {}), (name, steps[at])


def run(tmp_path: Path, *args: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    # Not the job's environment: only what the script reads, and the stand-in
    # df first on PATH.
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        cwd=tmp_path,
        env={"PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}", **env},
        capture_output=True,
        text=True,
        timeout=30,
    )


@pytest.fixture
def stand_in(tmp_path: Path) -> dict[str, str]:
    (tmp_path / "bin").mkdir()
    df = tmp_path / "bin" / "df"
    df.write_text(STAND_IN_DF)
    df.chmod(0o755)
    (tmp_path / "values").write_text("1000\n1500\n1200\n")
    (tmp_path / "temp").mkdir()
    return {
        "DF_VALUES": str(tmp_path / "values"),
        "DF_COUNT": str(tmp_path / "count"),
        "RUNNER_TEMP": str(tmp_path / "temp"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "GITHUB_WORKSPACE": str(tmp_path),
    }


def test_ci_534_the_report_gives_the_peak_over_the_start_and_stops_the_sampler(
    tmp_path: Path, stand_in: dict[str, str]
) -> None:
    started = run(tmp_path, "start", env=stand_in)
    assert started.returncode == 0, started.stderr
    sampler = int((tmp_path / "temp" / "disk-use.pid").read_text())
    # The start read 1000; wait for the sampler's 1500 and 1200.
    deadline = time.monotonic() + 15
    count = tmp_path / "count"
    while time.monotonic() < deadline:
        if count.exists() and int(count.read_text() or 0) >= 3:
            break
        time.sleep(0.1)
    else:
        pytest.fail(f"the sampler read df {count.read_text() if count.exists() else 0} times")
    reported = run(tmp_path, "report", env=stand_in)
    assert reported.returncode == 0, reported.stderr
    line = "disk use: peak 500 MiB over the 1000 MiB in use at the start; 777 MiB free at the end"
    assert reported.stdout == line + "\n"
    assert (tmp_path / "summary").read_text() == line + "\n"
    # The sampler is gone. Its parent, the start's shell, has exited, so once
    # killed it is reaped by PID 1 (on the hosted runners no job runs in a
    # container, and PID 1 reaps); `kill(pid, 0)` would still find a zombie
    # that nothing reaped.
    time.sleep(0.3)
    with pytest.raises(ProcessLookupError):
        os.kill(sampler, 0)


def test_ci_534_a_report_without_a_measurement_does_not_fail_its_job(
    tmp_path: Path, stand_in: dict[str, str]
) -> None:
    no_start = run(tmp_path, "report", env=stand_in)
    assert (no_start.returncode, no_start.stdout) == (0, "disk use: not measured (no start)\n")
    without = {k: v for k, v in stand_in.items() if k != "RUNNER_TEMP"}
    for word in ("start", "report"):
        done = run(tmp_path, word, env=without)
        assert done.returncode == 0, (word, done.stderr)
        assert done.stdout == "disk use: not measured (RUNNER_TEMP is not set)\n", word


@pytest.mark.parametrize("args", [[], ["peak"], ["Start"]])
def test_ci_534_another_word_is_a_usage_error(
    tmp_path: Path, stand_in: dict[str, str], args: list[str]
) -> None:
    done = run(tmp_path, *args, env=stand_in)
    assert done.returncode == 2, done.stderr
    assert "usage: disk-use.sh start|report" in done.stderr
