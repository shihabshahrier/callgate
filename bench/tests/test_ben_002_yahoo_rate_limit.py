"""BEN-002: an MCP-Universe attempt whose Yahoo Finance tool was rate-limited
is a harness error (#12, ruling (a) of 2026-12-23 on the tester's "pilot
ready" point 3).

MCP-Universe's yfinance server catches yfinance's ``YFRateLimitError`` and
hands its text to the model as the tool's answer, for example ``Error:
getting historical stock prices for CRM: Too Many Requests. Rate limited.
Try after a while.`` (the message is fixed at the pinned yfinance 0.2.61).
The model then answers without the data, and the attempt fails as if the
model had failed. A tool result from that server holding the message gives
the attempt a ``harness_error`` that says it was rate-limited; the grade is
kept beside it.

The attempt runs in-process (``run_cli``) with the suite's server table
pointed at a stand-in server that answers with the given text, and its live
grading replaced in this process, so nothing reaches Yahoo.
"""

from __future__ import annotations

import json
import re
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
    real_callgate,
    replay,
    results,
)
from test_ben_002_run import graders_in_this_process, suite_round

TASK = "financial_analysis/yfinance_task_0001"
LIMITED = (
    "Error: getting historical stock prices for CRM: Too Many Requests. "
    "Rate limited. Try after a while."
)
PRICES = '[{"Date": "2021-01-19", "Close": 212.10}]'

_DOCKER = """#!@PYTHON@
# A stand-in for docker: answers `image inspect` and runs the stand-in
# yfinance server (fake_yfinance_server.py) for any `run`.
import os, sys

argv = sys.argv[1:]
if argv[:2] == ["image", "inspect"]:
    sys.exit(0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or (argv[:2] == ["network", "ls"] and "--filter" in argv):
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(125)
os.execv(sys.executable, [sys.executable, @SERVER@, @TEXT@])
"""


@pytest.fixture
def stand_in_yfinance(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Points MCP-Universe's ``yfinance`` server at a stand-in, run with no
    network, and replaces the live grading: ``finish`` records nothing and
    ``grade`` fails the answer (a model failure, unless the rule applies)."""
    import dataclasses

    from callgate_bench.suites import SUITES

    suite = SUITES["mcp-universe"]
    servers = type(suite).servers

    def offline(self, task):
        return {
            name: dataclasses.replace(spec, network="none")
            for name, spec in servers(self, task).items()
        }

    monkeypatch.setattr(type(suite), "servers", offline)
    # The grader runs in this process, so the two below replace it: the live
    # one never runs.
    graders_in_this_process(monkeypatch)
    monkeypatch.setattr(type(suite), "finish", lambda self, task_id, d: None)
    monkeypatch.setattr(type(suite), "grade", lambda self, task_id, d: False)

    def docker_answering(text: str) -> Path:
        server = Path(__file__).resolve().parent / "fake_yfinance_server.py"
        docker = tmp_path / "docker" / "docker"
        docker.parent.mkdir(parents=True, exist_ok=True)
        docker.write_text(
            _DOCKER.replace("@PYTHON@", sys.executable)
            .replace("@SERVER@", repr(str(server)))
            .replace("@TEXT@", repr(text))
        )
        docker.chmod(0o755)
        return docker

    return docker_answering


def _attempt(tmp_path, monkeypatch, run_cli, docker: Path, text: str, condition: str) -> dict:
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    arguments = {"ticker": "CRM", "start_date": "2021-01-19", "end_date": "2021-01-20"}
    if condition == "C1":
        call = Call("yfinance__get_historical_stock_prices", arguments)
    else:
        call = Call(
            "call_tool",
            {"tool": "yfinance.get_historical_stock_prices", "arguments": arguments},
        )
    model = replay(call, Answer("I could not get CRM's prices."))
    with FakeProvider(model) as fake:
        round_path = suite_round(
            tmp_path / "round",
            fake,
            suite="mcp-universe",
            conditions=(condition,),
            task_ids=[TASK],
        )
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
        assert len(fake.model_requests()) == 2, "the model was not asked twice"
    assert done.code == 0, done.err
    # The stand-in's answer reached the model.
    marker = text.split(":")[-1].strip()[:40]
    transcripts = [p.read_text() for p in (out / "raw").glob("*.jsonl")]
    assert any(marker in t or json.dumps(marker)[1:-1] in t for t in transcripts), marker
    (record,) = results(out)
    return record


@pytest.mark.parametrize("condition", ["C1", "C2"])
def test_ben_002_a_rate_limited_yahoo_tool_result_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, stand_in_yfinance, condition: str
) -> None:
    record = _attempt(
        tmp_path, monkeypatch, run_cli, stand_in_yfinance(LIMITED), LIMITED, condition
    )
    error = record["harness_error"] or ""
    assert re.search(r"rate.?limit", error, re.IGNORECASE), error
    # The grade is kept beside it.
    assert record["success"]["passed"] is False, record["success"]


@pytest.mark.parametrize("condition", ["C1", "C2"])
def test_ben_002_a_yahoo_tool_result_with_data_is_not_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, stand_in_yfinance, condition: str
) -> None:
    record = _attempt(tmp_path, monkeypatch, run_cli, stand_in_yfinance(PRICES), PRICES, condition)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is False, record["success"]
