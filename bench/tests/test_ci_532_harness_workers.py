"""#532: CI runs the harness tests on several workers, and the ``serial`` ones
on one.

The bench job's "Harness tests" step runs ``.github/scripts/bench-harness-tests.sh``,
as ``cargo xtask ci`` does: ``pytest -m "not serial" -n N``, then ``pytest -m
serial`` in one process, failing if either fails. A plain ``pytest -q``
still runs every test in one process. ``serial`` marks a test that holds a
time bound, measures time, or needs a resource only one test may hold; it
is registered, since ``--strict-markers`` is on. testing.md says how CI runs
these tests and what ``serial`` means.
"""

from __future__ import annotations

import os
import re
import shlex
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
SCRIPT = ".github/scripts/bench-harness-tests.sh"


def _harness_step() -> dict:
    workflow = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    steps = workflow["jobs"]["bench"]["steps"]
    named = [step for step in steps if step.get("name") == "Harness tests"]
    assert len(named) == 1, f"one 'Harness tests' step in the bench job: {named}"
    return named[0]


def _pytest_runs(script: str) -> list[list[str]]:
    """Each ``pytest`` command line of ``script``, split as the shell splits it."""
    runs = []
    for line in script.splitlines():
        words = shlex.split(line, comments=True)
        if "pytest" in words:
            runs.append(words[words.index("pytest") + 1 :])
    return runs


def _marker(words: list[str]) -> str | None:
    return words[words.index("-m") + 1] if "-m" in words else None


def _workers(words: list[str]) -> str | None:
    return words[words.index("-n") + 1] if "-n" in words else None


def test_ci_532_the_serial_marker_is_registered_and_pytest_runs_in_one_process() -> None:
    options = tomllib.loads((REPO / "bench" / "pyproject.toml").read_text())["tool"]["pytest"][
        "ini_options"
    ]
    markers = [marker.split(":", 1)[0].strip() for marker in options.get("markers", [])]
    assert "serial" in markers, f"`serial` is not registered: {markers}"
    # A plain run is one process, as before #532: no worker count by default.
    addopts = " ".join(options.get("addopts", []))
    assert not re.search(r"(^|\s)(-n|--numprocesses|--dist)\b", addopts), addopts


def test_ci_532_the_harness_step_runs_the_not_serial_tests_on_workers_then_the_serial_on_one() -> (
    None
):
    step = _harness_step()
    assert step["run"].strip() == f"bash {SCRIPT}", f"the step runs: {step['run']}"
    assert "working-directory" not in step, "the script finds bench itself"
    assert "CALLGATE_BIN" in step.get("env", {}), "the real-run tests need CALLGATE_BIN"
    script = (REPO / SCRIPT).read_text()
    runs = _pytest_runs(script)
    by_marker = {_marker(words): words for words in runs}
    assert len(runs) == 2 and set(by_marker) == {"not serial", "serial"}, (
        f"the script's pytest runs: {runs}"
    )
    assert all(words[:1] == ["-q"] for words in runs), runs
    workers = _workers(by_marker["not serial"])
    assert workers is not None and workers.isdigit() and int(workers) >= 2, (
        f"the not-serial run has no worker count of 2 or more: {by_marker['not serial']}"
    )
    assert _workers(by_marker["serial"]) is None, (
        f"the serial run is not one process: {by_marker['serial']}"
    )
    # The serial run goes on when the first fails, and the script fails if
    # either did: nothing swallows a failure, and it ends with the status of
    # both runs.
    assert "|| true" not in script, script
    assert re.search(r"^set -[a-z]*e", script, re.MULTILINE) is None, (
        "with `set -e` a failed not-serial run would skip the serial one"
    )
    assert re.search(r"^exit\s+\"?\$\w+", script, re.MULTILINE), (
        f"the script does not end with the status of both runs: {script}"
    )


def test_ci_532_cargo_xtask_ci_runs_the_same_script() -> None:
    # xtask's own test pairs each ci.yml command with a step; this one says
    # which: the script, not the old single `pytest -q`.
    source = (REPO / "xtask" / "src" / "ci.rs").read_text()
    assert re.search(rf'"bash",\s*&\["{re.escape(SCRIPT)}"\]', source), (
        "cargo xtask ci does not run the script"
    )
    assert '&["run", "--locked", "pytest", "-q"],\n            Some("bench")' not in source, (
        "cargo xtask ci still runs the bench tests in one process"
    )


# A stand-in ``uv`` for the script's runs: it records where it ran and its
# arguments, one run a line, and exits with the status the test gives the
# run's marker.
STAND_IN_UV = """#!/bin/sh
{ printf '%s' "$PWD"; for word in "$@"; do printf '\\037%s' "$word"; done; echo; } >> "$UV_LOG"
case "$*" in
  *"-m not serial"*) exit "$NOT_SERIAL_EXIT" ;;
  *"-m serial"*) exit "$SERIAL_EXIT" ;;
esac
exit 99
"""


@pytest.mark.parametrize(
    ("not_serial", "serial"),
    [(0, 0), (1, 0), (0, 1), (1, 2)],
    ids=["both-pass", "not-serial-fails", "serial-fails", "both-fail"],
)
def test_ci_532_the_script_runs_both_runs_and_fails_if_either_failed(
    tmp_path: Path, not_serial: int, serial: int
) -> None:
    # The tester's read of #559 (G1 to G3): the script's text can stay while
    # what it does breaks, so this runs it. A copy in a tree of its own, with
    # `bench/` beside `.github/scripts/`, and a stand-in `uv` first on PATH:
    # whichever run fails, both run, in order, from bench, and the script
    # fails exactly when one of them did.
    tree = tmp_path / "tree"
    (tree / ".github" / "scripts").mkdir(parents=True)
    (tree / "bench").mkdir()
    shutil.copy(REPO / SCRIPT, tree / SCRIPT)
    stand_ins = tmp_path / "bin"
    stand_ins.mkdir()
    (stand_ins / "uv").write_text(STAND_IN_UV)
    (stand_ins / "uv").chmod(0o755)
    log = tmp_path / "uv.log"
    # Not the job's part or shard: a `bench` shard on CI sets
    # CALLGATE_BENCH_PART=workers, and the script would run that part alone
    # (the first hosted run, #534).
    job = ("CALLGATE_BENCH_PART", "CALLGATE_BENCH_SHARD")
    env = {
        **{name: value for name, value in os.environ.items() if name not in job},
        "PATH": f"{stand_ins}{os.pathsep}{os.environ['PATH']}",
        "UV_LOG": str(log),
        "NOT_SERIAL_EXIT": str(not_serial),
        "SERIAL_EXIT": str(serial),
    }
    done = subprocess.run(
        ["bash", str(tree / SCRIPT)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    runs = [line.split("\x1f") for line in log.read_text().splitlines()]
    assert [_marker(words[1:]) for words in runs] == ["not serial", "serial"], (
        f"not both runs, in order: {runs}; stderr: {done.stderr}"
    )
    assert all(Path(words[0]) == (tree / "bench").resolve() for words in runs), runs
    assert all(words[1:5] == ["run", "--locked", "pytest", "-q"] for words in runs), runs
    if not_serial == 0 and serial == 0:
        assert done.returncode == 0, done
    else:
        assert done.returncode != 0, (
            f"the script passed with not-serial {not_serial} and serial {serial}: {done}"
        )
