"""#534, criterion 7: each job of the pass reports its peak disk use.

Every job of the pass starts ``.github/scripts/disk-use.sh start`` right after
its checkout and runs ``disk-use.sh report`` as a last step that runs whatever
came before, so the table of job times can give each job's peak disk use from
the run's logs. The platforms (macOS, Windows) are not part of the pass.
"""

from __future__ import annotations

import os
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


def checks_out_the_head(job: dict[str, Any]) -> bool:
    """A job whose checkout names a ref: the pull request's head, not its
    merge with main, which is where the workflow comes from."""
    return "ref" in job["steps"][0].get("with", {})


def test_ci_534_every_job_of_the_pass_reports_its_peak_disk_use() -> None:
    for name, job in jobs().items():
        if name == "platforms":
            continue
        steps = job["steps"]
        runs = [step.get("run") for step in steps]
        assert "actions/checkout@" in steps[0].get("uses", ""), name
        # A head older than the script has no disk-use.sh, and its lines must
        # not fail the job there (the reviewer's 8117846958).
        tail = " || true" if checks_out_the_head(job) else ""
        assert runs[1] == START + tail, (name, runs[1])
        # `pass`'s last step is its rule, so it reports just before it.
        at = len(steps) - (2 if name == "pass" else 1)
        assert runs[at] == REPORT + tail, (name, runs)
        assert steps[at].get("if") == "always()", (name, steps[at])
        assert runs.count(START + tail) == 1 and runs.count(REPORT + tail) == 1, (name, runs)


def test_ci_534_a_job_that_checks_out_the_head_passes_without_the_script(
    tmp_path: Path,
) -> None:
    # The reviewer's 8117846958: advisories, dco and changelog check out the
    # pull request's head, and a branch made before #595 has no
    # disk-use.sh, so `bash .github/scripts/disk-use.sh start` would exit 127
    # and fail the job. Each of their disk-use lines, run as the runner runs
    # a step, in a tree without the script, exits 0.
    heads = {n: j for n, j in jobs().items() if n != "platforms" and checks_out_the_head(j)}
    assert heads, "no job checks out the head"
    for name, job in heads.items():
        lines = [s["run"] for s in job["steps"] if "disk-use.sh" in s.get("run", "")]
        assert len(lines) == 2, (name, lines)
        for line in lines:
            done = subprocess.run(
                ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", line],
                cwd=tmp_path,
                env={"PATH": os.environ["PATH"]},
                capture_output=True,
                text=True,
                timeout=30,
            )
            assert done.returncode == 0, (name, line, done.returncode, done.stderr)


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
