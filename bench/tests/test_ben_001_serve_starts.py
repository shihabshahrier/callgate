"""BEN-001 (#441, criterion 5, as the architect answered 8039664288): the
test wrapper standing in for ``CALLGATE_BIN`` records each start's time.

It hands its process over to callgate (``exec``), so it records nothing of
how callgate ends: the runner, which waits for ``serve``, records that.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

from fakes import callgate_wrapper, starts


def test_ben_001_the_wrapper_records_each_starts_time(tmp_path: Path) -> None:
    wrapper, log = callgate_wrapper(tmp_path / "bin", Path("/bin/true"))
    before = time.time()
    done = subprocess.run([str(wrapper), "--version"], capture_output=True, check=False)
    after = time.time()
    assert done.returncode == 0, done.stderr
    (start,) = starts(log)
    assert isinstance(start["started_at"], float), start
    assert before <= start["started_at"] <= after, (before, start["started_at"], after)
    assert json.loads(log.read_text().splitlines()[0])["argv"] == ["--version"]


# ---- the runner records each serve it starts (#441, criterion 5) ---------------------------


def _serves(run, record) -> list[dict]:
    reference = record["serves"]
    return run.raw(reference)


def test_ben_001_each_serve_the_runner_starts_is_recorded_with_its_end(tmp_path: Path) -> None:
    from test_ben_001_timing import _dogfood, _single_tasks

    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    (record,) = run.records()
    (serve,) = _serves(run, record)
    assert isinstance(serve["pid"], int) and serve["pid"] > 0, serve
    assert isinstance(serve["started_at"], float), serve
    # The time the runner saw it ended (fix 3 of the read of 449a10ae).
    assert isinstance(serve["seen_ended_at"], float), serve
    assert serve["started_at"] <= serve["seen_ended_at"], serve
    # Its exit code or the signal that ended it, and what the client did to
    # stop it, as observed: here only closed its input.
    assert (serve["exit_code"] is None) != (serve["signal"] is None), serve
    assert serve["stopped_by"] == "input_closed", serve
    assert serve["running"] is False, serve
    assert "killed" not in serve and "ended_at" not in serve, serve


def test_ben_001_serves_log_is_kept_on_every_harness_error(tmp_path: Path) -> None:
    # A provider's 400 is a harness error with no I1 mismatch; callgate's
    # log is kept beside the records all the same, scrubbed (the
    # architect's answer on #441).
    from fakes import Status, real_run
    from test_ben_001_timing import _single_tasks

    tasks = _single_tasks(1)
    run = real_run(
        tmp_path,
        lambda talk: Status("bad_request"),
        conditions=("C2",),
        task_ids=[t.id for t in tasks],
    )
    (record,) = run.records()
    assert record["harness_error"] is not None, record
    kept = list((run.out / "kept").glob("*/callgate.log"))
    assert kept, f"no callgate.log kept: {sorted(p.name for p in run.out.rglob('*'))}"

