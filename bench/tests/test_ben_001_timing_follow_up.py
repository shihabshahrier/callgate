"""BEN-001 (#445), the follow-up PR: the small items from the last reads of
#473 (the architect's 16:18 comment on #445, from the tester's 8039177476).

- (3) `bench run`'s closing line says how many attempts have no callgate
  time in the same words when there are none.
- (6) `efficiency()` with documents that disagree with the attempt's tool
  time: no figure, the reason in `timing_error`, and no `harness_error`.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from test_ben_001_timing import _dogfood, _single_tasks
from test_ben_001_timing_intervals import _call, _document

CLOSING = "attempts have no callgate time because the journal and the runner disagree"


@pytest.mark.serial  # #532: measures time
def test_ben_001_timing_the_closing_line_counts_attempts_with_no_callgate_time_even_none(
    tmp_path: Path,
) -> None:
    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    assert f"0 of 1 {CLOSING}" in run.done.err, run.done.err


def test_ben_001_timing_efficiency_with_documents_that_disagree() -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.tool_ms = 100
    # The journal says one call took 600 ms of an attempt whose tool time
    # was 100: past the rounding.
    documents = [_document([_call(1, 1600, 600)])]
    efficiency = runner.efficiency(attempt, 2000, "C2", documents)
    assert efficiency["callgate_ms"] is None, efficiency
    assert efficiency["approval_wait_ms"] is None, efficiency
    error = efficiency["timing_error"]
    assert isinstance(error, str) and "100" in error and "600" in error, error
    assert attempt.harness_error is None, attempt.harness_error


def test_ben_001_timing_a_judges_time_is_its_own_not_the_harnesss() -> None:
    # The architect's item 3 of the review of #473: `judge_ms` beside
    # `judge_cost_usd`, so a judged suite's harness time is not mostly a
    # model's. Since #492 the judge comes after the model's loop, where the
    # attempt's latency ends: `judge_ms` is its own, outside the latency,
    # and the model's, tool and harness times add up to the latency alone.
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.model_ms = 400
    attempt.usage.tool_ms = 300
    attempt.judge_usage = runner.Usage(
        input_tokens=1_000, output_tokens=50, round_trips=1, cost_usd=0.01, model_ms=900
    )
    efficiency = runner.efficiency(attempt, 2000, "C2", [])
    assert efficiency["judge_ms"] == 900, efficiency
    assert efficiency["latency_ms"] == 2000, efficiency
    assert efficiency["harness_ms"] == 2000 - 400 - 300, efficiency
    parts = ("model_ms", "tool_ms", "harness_ms")
    assert sum(efficiency[k] for k in parts) == efficiency["latency_ms"], efficiency


def test_ben_001_timing_an_attempt_with_no_judge_has_no_judge_ms() -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.model_ms = 400
    efficiency = runner.efficiency(attempt, 1000, "C2", [])
    assert "judge_ms" not in efficiency, efficiency
    assert efficiency["harness_ms"] == 600, efficiency


_CALLS_NOT_A_LIST = """#!@PYTHON@ -I
# runs show --json with each run's `calls` a string; every other command as
# it was.
import json, os, subprocess, sys

inner = @INNER@
args = sys.argv[1:]
if args[:2] == ["runs", "show"] and "--json" in args:
    done = subprocess.run([inner, *args], capture_output=True, text=True)
    sys.stderr.write(done.stderr)
    out = done.stdout
    if done.returncode == 0:
        document = json.loads(out)
        document["calls"] = "not a list"
        out = json.dumps(document)
    sys.stdout.write(out)
    sys.exit(done.returncode)
os.execv(inner, [inner, *args])
"""


def test_ben_001_a_journal_document_of_the_wrong_shape_is_that_attempts_harness_error(
    tmp_path: Path,
) -> None:
    # The read of 449a10ae, "smaller": a document whose `calls` is not a
    # list ends neither the attempt's record nor the round; it is the
    # attempt's harness error, and the next attempt runs.
    import sys

    from fakes import link_workers, real_callgate, real_run, reference_model

    real = real_callgate()
    doctor = tmp_path / "doctor"
    doctor.mkdir()
    wrapper = doctor / "callgate"
    wrapper.write_text(
        _CALLS_NOT_A_LIST.replace("@PYTHON@", sys.executable).replace(
            "@INNER@", repr(str(tmp_path / "bin" / "callgate"))
        )
    )
    wrapper.chmod(0o755)
    link_workers(doctor, real)
    tasks = _single_tasks(2)
    run = real_run(
        tmp_path,
        reference_model(tasks),
        conditions=("C2",),
        task_ids=[t.id for t in tasks],
        env={"CALLGATE_BIN": str(wrapper)},
    )
    # A journal that cannot be read counts as I1's does: the round runs to
    # its end and exits 6, each record's harness_error saying why.
    assert run.done.code == 6, run.done.err
    records = run.records()
    assert [r["task_id"] for r in records] == [t.id for t in tasks], run.done.err
    for record in records:
        error = record["harness_error"] or ""
        assert "calls" in error and "journal" in error, record
