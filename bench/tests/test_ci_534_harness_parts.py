"""#534, criterion 4: a harness job runs one part of the step.

``.github/scripts/bench-harness-tests.sh`` runs the tests not marked
``serial`` on workers, then the ``serial`` ones (#532). On GitHub's runners
each part runs in jobs of its own: ``CALLGATE_BENCH_PART=workers`` runs only
the first, ``serial`` only the second, and without the variable it runs both,
as ``cargo xtask ci`` does. Any other value stops it before any test. The
shard (``CALLGATE_BENCH_SHARD``) passes through to pytest's environment.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github/scripts/bench-harness-tests.sh"

FAKE_UV = """#!/bin/sh
printf '%s|%s\\n' "${CALLGATE_BENCH_SHARD:-}" "$*" >> "$UV_CALLS"
exit "${UV_STATUS:-0}"
"""


def run(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    (fake / "uv").write_text(FAKE_UV)
    (fake / "uv").chmod(0o755)
    calls = tmp_path / "calls"
    calls.unlink(missing_ok=True)
    base = {k: v for k, v in os.environ.items() if not k.startswith("CALLGATE_BENCH_")}
    result = subprocess.run(
        ["bash", str(SCRIPT)],
        env={**base, "PATH": f"{fake}:{base['PATH']}", "UV_CALLS": str(calls), **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    return result, calls.read_text().splitlines() if calls.exists() else []


WORKERS = "-m not serial -n 6 --dist worksteal"


def test_ci_534_without_a_part_the_script_runs_both_in_order(tmp_path: Path) -> None:
    result, calls = run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert [c.split("|")[1] for c in calls] == [
        f"run --locked pytest -q {WORKERS}",
        "run --locked pytest -q -m serial",
    ]


@pytest.mark.parametrize(
    ("part", "expected"),
    [
        ("workers", f"run --locked pytest -q {WORKERS}"),
        ("serial", "run --locked pytest -q -m serial"),
    ],
)
def test_ci_534_a_part_runs_alone_with_its_shard(tmp_path: Path, part: str, expected: str) -> None:
    result, calls = run(tmp_path, CALLGATE_BENCH_PART=part, CALLGATE_BENCH_SHARD="2/4")
    assert result.returncode == 0, result.stderr
    assert calls == [f"2/4|{expected}"]


def test_ci_534_a_failing_part_fails_the_step(tmp_path: Path) -> None:
    for part in ("workers", "serial", None):
        env = {"UV_STATUS": "1"} | ({"CALLGATE_BENCH_PART": part} if part else {})
        result, calls = run(tmp_path, **env)
        assert result.returncode == 1, (part, result.stderr)
        # Without a part, the serial run still goes after a failed first run.
        assert len(calls) == (2 if part is None else 1), (part, calls)


@pytest.mark.parametrize("part", ["", "both", "Workers", "serial workers"])
def test_ci_534_another_part_stops_the_step_before_any_test(tmp_path: Path, part: str) -> None:
    result, calls = run(tmp_path, CALLGATE_BENCH_PART=part)
    assert result.returncode == 2, result.stderr
    assert calls == []
    assert "CALLGATE_BENCH_PART" in result.stderr
