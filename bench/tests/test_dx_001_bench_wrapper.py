"""DX-001 (#40): ``callgate bench run`` is the harness's own ``bench run``.

The wrapper starts ``uv run --project <harness> --locked bench run <arguments>``
with ``CALLGATE_BIN`` set to the callgate that was run, and adds nothing. So
``callgate bench run <committed round> --dry-run --json`` prints the same plan
as ``bench run <round> --dry-run --json`` with ``CALLGATE_BIN`` set by hand. A
dry run calls no model.

Needs the callgate binary under test (``CALLGATE_BIN``) and ``uv`` with the
locked environment; the bench job has all three.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest
from fakes import real_callgate

BENCH = Path(__file__).resolve().parents[1]
ROUND = BENCH / "rounds" / "phase1-routing.toml"


def run_whole(
    command: list[str], *, cwd: Path, env: dict[str, str], timeout: float
) -> subprocess.CompletedProcess[str]:
    """Runs ``command`` in a session of its own, and ends all of it when it
    does not end by itself. ``subprocess.run`` kills only the process it
    started, which is uv, and uv's Python would stay (#688)."""
    with subprocess.Popen(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as process:
        try:
            out, err = process.communicate(timeout=timeout)
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
    return subprocess.CompletedProcess(command, process.returncode, out, err)


def test_dx_001_a_wrapper_test_that_times_out_leaves_no_process(tmp_path: Path) -> None:
    # As uv and its Python: a parent that waits for a child of its own.
    pid = tmp_path / "pid"
    script = f"sleep 60 & echo $! > {pid}.new; mv {pid}.new {pid}; wait"
    with pytest.raises(subprocess.TimeoutExpired):
        run_whole(["sh", "-c", script], cwd=tmp_path, env=dict(os.environ), timeout=2)
    child = pid.read_text().strip()
    until = time.monotonic() + 5
    while True:
        state = subprocess.run(
            ["ps", "-o", "stat=", "-p", child], capture_output=True, text=True, check=False
        ).stdout.strip()
        if not state or state.startswith("Z"):
            break
        assert time.monotonic() < until, f"the child still runs ({state})"
        time.sleep(0.05)


def test_dx_001_callgate_bench_run_prints_the_harnesss_own_dry_run_plan(
    run_cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    callgate = real_callgate()
    if shutil.which("uv") is None:
        if os.environ.get("CI"):
            pytest.fail("uv is not on PATH in CI: the bench job has it")
        pytest.skip("uv is not on PATH")
    monkeypatch.setenv("CALLGATE_BIN", str(callgate))
    direct = run_cli("run", "--dry-run", "--json", ROUND)
    assert direct.code == 0, direct.err

    # The wrapper sets CALLGATE_BIN itself; the caller's would be kept.
    env = {key: value for key, value in os.environ.items() if key != "CALLGATE_BIN"}
    wrapped = run_whole(
        [str(callgate), "bench", "run", str(ROUND), "--dry-run", "--json"],
        cwd=BENCH.parent,
        env=env,
        timeout=600,
    )

    assert wrapped.returncode == 0, wrapped.stderr
    assert json.loads(wrapped.stdout) == json.loads(direct.out)
