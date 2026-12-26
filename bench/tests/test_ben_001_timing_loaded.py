"""BEN-001 (#445, criterion 3; item 4 of the architect's review of #473):
a cell says how many of its attempts ran above the CPU count, not only
whether one did, since on a busy box most will."""

from __future__ import annotations

import json
from pathlib import Path

from fakes import run_bench
from test_ben_001_timing import _cell, _fixed_records, _slow_tool_run, _write_results


def test_ben_001_timing_a_cell_counts_its_attempts_above_the_cpu_count(tmp_path: Path) -> None:
    import os

    out, records = _slow_tool_run(tmp_path / "run", delay_s=0.1)
    cpus = os.cpu_count() or 1
    fixed = _write_results(tmp_path / "fixed", out, _fixed_records(records, cpus))
    shown = run_bench("report", "--json", fixed)
    assert shown.code == 0, shown.err
    c1 = _cell(shown.json(), "C1")["efficiency"]
    c2 = _cell(shown.json(), "C2")["efficiency"]
    assert c1["loaded_attempts"] == 0 and c1["loaded"] is False, c1
    assert c2["loaded_attempts"] == 1 and c2["loaded"] is True, c2
    text = run_bench("report", fixed)
    assert "1 of 3 attempts ran above the CPU count" in text.out, text.out
    manifest = json.loads((fixed / "manifest.json").read_text())
    assert manifest["cpu_count"] == cpus
