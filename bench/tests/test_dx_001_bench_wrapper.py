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

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from fakes import real_callgate

BENCH = Path(__file__).resolve().parents[1]
ROUND = BENCH / "rounds" / "phase1-routing.toml"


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
    wrapped = subprocess.run(
        [str(callgate), "bench", "run", str(ROUND), "--dry-run", "--json"],
        cwd=BENCH.parent,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )

    assert wrapped.returncode == 0, wrapped.stderr
    assert json.loads(wrapped.stdout) == json.loads(direct.out)
