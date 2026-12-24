"""BEN-001 (#445 follow-up; the architect's condition 2 on 8042317262): a
tool call the runner itself cut.

When the runner gives up on a tool call (its own timeout), the call's
window closes while callgate may still wait on the server, so the
journal's interval runs past the window. That is no disagreement of the
two sources: the record has the cut's own error, its window is the time
the runner waited, and there is no `timing_error` on top.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    results,
)

TESTS = Path(__file__).resolve().parent
TIMEOUT_S = 2.0


def test_ben_001_timing_a_tool_call_the_runner_cut_is_no_disagreement(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import dogfood, runner
    from callgate_bench.dogfood import load_tasks

    servers = dogfood.servers()
    slow = [sys.executable, "-I", str(TESTS / "slow_server.py")]
    monkeypatch.setattr(dogfood, "servers", lambda: {**servers, "slow": slow})
    monkeypatch.setattr(runner, "TOOL_TIMEOUT_S", TIMEOUT_S)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])

    def model(talk):
        if talk.turns == 0:
            return Call("call_tool", {"tool": "slow.wait", "arguments": {}})
        return Answer("Done.")

    task = next(iter(load_tasks()))
    out = tmp_path / "results"
    with FakeProvider(model) as fake:
        path = dogfood_round(tmp_path / "round", fake, task_ids=[task.id])
        done = run_cli("run", "--results", out, path)
    assert done.code == 0, done.err
    (record,) = results(out)
    # The cut's own error, and no timing_error on top.
    assert "tools/call call_tool did not answer in 2 s" in (record["harness_error"] or ""), record
    efficiency = record["efficiency"]
    assert efficiency["timing_error"] is None, efficiency
    # The cut call's window is the time the runner waited on it.
    from fakes import RealRun

    transcript = RealRun(done, out, fake, tmp_path / "bin", path).raw(record["transcript"])
    (tool,) = [event for event in transcript if event["kind"] == "tool"]
    start, end = tool["window"]
    assert tool["cut"] is True, tool
    assert end - start == tool["ms"] >= TIMEOUT_S * 1000, tool
    assert efficiency["tool_ms"] == tool["ms"], efficiency
    # Callgate's time: null here, since the MCP client stopped serve while
    # it still waited on the server, so the run never ended (a run that has
    # not ended gives no figure); were it measured, within the tool time.
    # The clip of a call past the cut window: test_ben_001_timing_windows.
    own = efficiency["callgate_ms"]
    assert own is None or 0 <= own <= efficiency["tool_ms"], efficiency
