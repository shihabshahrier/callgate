"""BEN-001 (#445), the follow-up PR: the small items from the last reads of
#473 (the architect's 16:18 comment on #445, from the tester's 8039177476).

- (3) `bench run`'s closing line says how many attempts have no callgate
  time in the same words when there are none.
- (6) `efficiency()` with documents that disagree with the attempt's tool
  time: no figure, the reason in `timing_error`, and no `harness_error`.
"""

from __future__ import annotations

from pathlib import Path

from test_ben_001_timing import _dogfood, _single_tasks
from test_ben_001_timing_intervals import _call, _document

CLOSING = "attempts have no callgate time because the journal and the runner disagree"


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
