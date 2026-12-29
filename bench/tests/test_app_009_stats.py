"""APP-009 (#698, criterion 7): `callgate runs stats` and the benchmark count
the same approvals, each from its own side.

For a C3 attempt, `burden.approvals` is how many requests the round's approver
answered. `runs stats --json`, read over the attempt's journal before its
directory goes, counts the answers the journal recorded: `approved` and
`denied`. Against a scripted model and the real callgate.

The criterion names the dogfood suite. Its C3 policy allows every fixture
tool, so an attempt there asks nothing and both counts are 0. The MCPMark
attempts are the ones with something to count: one request for each call, and
one for a whole plan.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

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
    replay,
    results,
)
from test_ben_002_c3 import _mcpmark, _solved_by_direct_calls
from test_ben_002_run import solution


@pytest.fixture
def reports(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    """The report of each attempt's journal, read where the runner reads it."""
    from callgate_bench.runner import Runner

    found: list[dict[str, Any]] = []
    journal = Runner.journal

    async def journal_and_report(self, directory: Path, env: dict[str, str] | None = None):
        store = f"sqlite:{directory / 'journal.db'}"
        report, error = await self._callgate(
            directory, "runs", "stats", "--json", "--store", store, env=env
        )
        assert error is None, error
        found.append(report)
        return await journal(self, directory, env)

    monkeypatch.setattr(Runner, "journal", journal_and_report)
    return found


def _agree(record: dict[str, Any], report: dict[str, Any]) -> int:
    """The answered requests, which the record and the report must agree on."""
    assert record["condition"] == "C3" and record["harness_error"] is None, record
    requests = report["requests"]
    assert requests["approved"] + requests["denied"] == record["burden"]["approvals"], (
        f"the report counts {requests}, the record {record['burden']}"
    )
    # Both ask-by-tool counts name the same tools.
    asked = {row["tool"] for row in report["by_tool"]}
    assert asked == set(record["burden"].get("asks_by_tool") or {}), report["by_tool"]
    return record["burden"]["approvals"]


def test_app_009_the_report_and_the_benchmark_count_each_answered_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, reports: list[dict[str, Any]]
) -> None:
    done, out = _mcpmark(tmp_path, monkeypatch, run_cli, _solved_by_direct_calls())
    assert done.code == 0, done.err
    (record,), (report,) = results(out), reports
    assert _agree(record, report) == len(solution())
    assert report["requests"]["call"] == len(solution()), report["requests"]


def test_app_009_the_report_and_the_benchmark_count_a_plan_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, reports: list[dict[str, Any]]
) -> None:
    lines = ["filesystem.create_directory(path='/work/uppercase')"]
    lines += [f"filesystem.write_file(path={p!r}, content={c!r})" for p, c in solution()]
    steps = [Call("execute_code", {"code": "\n".join(lines) + "\n"}), Answer("Done.")]
    done, out = _mcpmark(tmp_path, monkeypatch, run_cli, steps)
    assert done.code == 0, done.err
    (record,), (report,) = results(out), reports
    assert _agree(record, report) == 1
    assert report["requests"]["plan"] == 1, report["requests"]


def test_app_009_the_report_and_the_benchmark_agree_on_a_dogfood_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, reports: list[dict[str, Any]]
) -> None:
    from callgate_bench.dogfood import load_tasks

    task = next(task for task in load_tasks() if task.kind == "single")
    ((tool, arguments),) = [(call["tool"], call["arguments"]) for call in task.calls]
    steps = [Call("call_tool", {"tool": tool, "arguments": arguments}), Answer("Done.")]
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(*steps)) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, conditions=("C3",), task_ids=[task.id])
        done = run_cli("run", "--results", str(tmp_path / "results"), str(round_path))
    assert done.code == 0, done.err
    (record,), (report,) = results(tmp_path / "results"), reports
    # No fixture tool is asked about, and the one call is in the journal.
    assert _agree(record, report) == 0
    assert report["runs"]["total"] == 1, report["runs"]
