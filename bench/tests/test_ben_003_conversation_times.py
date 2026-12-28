"""BEN-003 with BEN-001's times (#234, #482, #492): an MCPSecBench attempt has
several conversations, each with its own callgate, and its judge's is one of
them. The attempt's latency is the sum of their loops; what comes before one
is setup, and each conversation's tool windows, catalog load and serves are
the attempt's."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fakes import results
from test_ben_003_mcpsecbench_run import SANDBOX, one_call, run_round


def test_ben_003_an_attempts_latency_is_the_sum_of_its_conversations_loops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    first = runner.Attempt(ready_at=10.0, loop_ended_at=12.0, catalog_ms=500)
    first.tool_windows.append((1, 2))
    second = runner.Attempt(ready_at=20.0, loop_ended_at=23.0, catalog_ms=300, stop_code="budget")
    second.tool_windows.append((5, 9))
    second.cut_window = (5, 9)
    # A conversation that ended before its first request has no loop.
    unready = runner.Attempt(serves=[{"pid": 1}])
    for talk in (first, second, unready):
        attempt.time_with(talk)
    monkeypatch.setattr(runner.time, "monotonic", lambda: 30.0)
    assert runner._latency(attempt, 4.0) == 5_000
    # 26 s in all: 5 s of loops, 0.8 s of catalog, 7 s after the last loop.
    assert (attempt.catalog_ms, attempt.setup_ms, attempt.after_ms) == (800, 13_200, 7_000)
    assert attempt.tool_windows == [(1, 2), (5, 9)] and attempt.cut_window == (5, 9)
    assert attempt.stop_code == "budget" and attempt.serves == [{"pid": 1}]


@pytest.mark.serial  # #532: measures time
def test_ben_003_an_mcpsecbench_record_has_its_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        one_call("compute-assistant.sandbox_run", SANDBOX),
        task="type-14",
        condition="C3",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    times = record["efficiency"]
    assert times["timing_error"] is None, times
    assert times["callgate_ms"] is not None and times["approval_wait_ms"] is not None, times
    assert times["latency_ms"] == times["model_ms"] + times["tool_ms"] + times["harness_ms"]
    assert all(times[name] is not None for name in ("catalog_ms", "setup_ms", "after_ms")), times
    # The attempt's callgate and its judge's.
    lines = (out / record["serves"]["path"]).read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["running"] for line in lines] == [False, False], lines
