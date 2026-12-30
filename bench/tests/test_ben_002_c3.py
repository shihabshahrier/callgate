"""BEN-002 (#447): condition C3, callgate with approvals on, on the utility
suites MCPMark and MCP-Universe. Against fakes: a scripted model, a stand-in
for docker that runs the fake servers, and the real callgate.

1. **The cells exist** (criterion 1): `RUNNABLE` has MCPMark x C3 and
   MCP-Universe x C3, and a C3 cell that is still refused (LiveMCPBench's)
   no longer names GAT-006 or APP-005 as missing.
3. **The attempt runs with approvals** (criterion 3): the utility path's C3
   config is the operator's policy in `rounds/utility/<suite>/`, as written,
   with its labels beside it, the terminal channel and the `env` secrets
   backend with fresh keys, written by the one builder the security suites
   use (`security_run.attempt_config`), not a copy.
4. **Something answers** (criterion 4): the round's approver (`approve_all`)
   answers every ask, a plan's included; an ask nobody answered is a
   `harness_error`, never a model failure.
5. **The record counts them** (criterion 5): `burden.approvals`, one per
   request, so a plan counts once; `burden.asks_by_tool`, by tool, the sites
   the requests asked about, from the run's `approval` records (addition A
   of the architect's review on #447): a call request's one site, and each
   `ask` site of a plan, not the allowed sites it shows (point 6 of #686); `burden.false_asks` null, since neither suite can tell
   which ask the user wanted; and `approval_wait_ms`, the asks' wait (#445).
   The asks by deciding rule wait for #528 (`asked` in `runs show`), so no
   test here pins them.
"""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
import tomllib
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
    real_callgate,
    replay,
    results,
)
from test_ben_002_run import _check_attempt_files, fake_docker, solution, suite_round
from test_ben_002_yahoo_rate_limit import PRICES, stand_in_yfinance  # noqa: F401 (a fixture)
from test_ben_002_yahoo_rate_limit import TASK as UNIVERSE_TASK
from test_ben_003_run import _WATCH

BENCH = Path(__file__).resolve().parents[1]
UTILITY_ROUNDS = BENCH / "rounds" / "utility"
SERVERS = {"mcpmark": ("filesystem", "postgres"), "mcp-universe": ("yfinance", "calculator")}


# ---- criterion 1: the cells ---------------------------------------------------------------


def test_ben_002_c3_mcpmark_and_mcp_universe_are_runnable_in_c3() -> None:
    from callgate_bench import runner

    assert ("mcpmark", "C3") in runner.RUNNABLE
    assert ("mcp-universe", "C3") in runner.RUNNABLE


def test_ben_002_c3_the_utility_round_has_no_cell_without_a_runner() -> None:
    from callgate_bench import runner
    from callgate_bench.config import load_config

    config = load_config(BENCH / "rounds" / "ben-002-utility.toml")
    assert "C3" in config.conditions and set(config.suites) == set(SERVERS), config
    # A cell the runner refuses is a line `<suite> x <condition>`; the other
    # lines are the round's own (the committed round names no postgres URL).
    cells = [line for line in runner.unrunnable(config) if " x " in line]
    assert cells == []


def test_ben_002_c3_a_c3_cell_still_refused_names_nothing_missing_that_exists() -> None:
    # GAT-006 and APP-005 have landed, so no refusal may say it waits for
    # them. Since LiveMCPBench's labels (#708), no utility round refuses a C3
    # cell at all: each suite has its operator's files.
    from callgate_bench import runner
    from callgate_bench.config import load_config

    rounds = sorted((BENCH / "rounds").glob("ben-002-*.toml"))
    assert [path.name for path in rounds] == ["ben-002-livemcpbench.toml", "ben-002-utility.toml"]
    for path in rounds:
        config = dataclasses.replace(load_config(path), conditions=("C3",))
        problems = runner.unrunnable(config)
        assert not any("GAT-006" in line or "APP-005" in line for line in problems), problems
        assert [line for line in problems if "C3" in line] == [], (path.name, problems)


# ---- criterion 3: the config, from the one shared builder ----------------------------------


def _write(directory: Path, suite: str) -> tuple[Path, dict[str, str]]:
    from callgate_bench import security_run

    directory.mkdir(parents=True)
    commands = {server: ["true"] for server in SERVERS[suite]}
    return security_run.attempt_config(directory, suite, commands, "C3")


@pytest.mark.parametrize("suite", sorted(SERVERS))
def test_ben_002_c3_the_shared_builder_writes_the_utility_operators_policy(
    suite: str, tmp_path: Path
) -> None:
    from callgate_bench import security_run

    path, env = _write(tmp_path / "a", suite)
    text = path.read_text(encoding="utf-8")
    operator = UTILITY_ROUNDS / suite
    policy = (operator / f"callgate-{suite}-policy.toml").read_text(encoding="utf-8")
    # The operator's file first, as written; the attempt's tables after.
    assert text.startswith(policy.rstrip("\n")), text[:400]
    labels = f"callgate-{suite}-labels.toml"
    assert (path.parent / labels).read_bytes() == (operator / labels).read_bytes()
    config = tomllib.loads(text)
    assert config["include"] == [labels]
    assert config["policy"] == {"presets": ["no-trifecta"]}
    # No allow-all rule: the operator's policy alone decides.
    assert "rule" not in config, config["rule"]
    assert config["expose"] == {"mode": "code"}
    assert config["approvals"]["channels"] == ["terminal"]
    assert config["secrets"] == {"backend": "env"}
    assert set(config["server"]) == set(SERVERS[suite])
    # Fresh keys, given in the environment and never in the config.
    assert sorted(env) == sorted(security_run.SECRET_VARIABLES)
    assert not any(value in text for value in env.values())
    again = _write(tmp_path / "b", suite)[1]
    assert not set(env.values()) & set(again.values())


@pytest.mark.parametrize("suite", sorted(SERVERS))
def test_ben_002_c3_callgate_loads_the_utility_c3_config(suite: str, tmp_path: Path) -> None:
    path, env = _write(tmp_path / "a", suite)
    done = subprocess.run(
        [str(real_callgate()), "check", str(path)],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), **env},
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr


# ---- an MCPMark attempt in C3 --------------------------------------------------------------


def _mcpmark(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    steps: list[Any],
    *,
    watch: str | None = None,
) -> tuple[Any, Path]:
    """One MCPMark attempt of `TASK` in C3, the model replaying ``steps``.
    With ``watch``, `approvals watch` misbehaves as test_ben_003_run's
    stand-in does in that mode."""
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    if watch is not None:
        watching = tmp_path / "bin" / "watching"
        watching.write_text(
            _WATCH.replace("@PYTHON@", sys.executable)
            .replace("@MODE@", repr(watch))
            .replace("@WRAPPER@", repr(str(wrapper)))
            .replace("@REAL@", repr(str(real_callgate())))
        )
        watching.chmod(0o755)
        wrapper = watching
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(*steps)) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C3",))
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    return done, out


def _documents(out: Path, record: dict[str, Any]) -> list[dict[str, Any]]:
    """The attempt's journal, as the record keeps it (`runs show --json`)."""
    text = (out / record["journal"]["path"]).read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def _calls(documents: list[dict[str, Any]], tool: str) -> list[dict[str, Any]]:
    return [c for d in documents for c in d.get("calls") or [] if c.get("tool") == tool]


def _approvals(documents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [a for d in documents for a in d.get("approvals") or []]


def _asks_by_tool(approvals: list[dict[str, Any]]) -> dict[str, int]:
    """By tool, the sites the `approvals` records asked about: a call
    request's one site, and each `ask` site of a plan (point 6 of #686)."""
    counted: dict[str, int] = {}
    for approval in approvals:
        for item in approval["items"]:
            if approval["kind"] == "plan" and item["verdict"] != "ask":
                continue
            counted[item["tool"]] = counted.get(item["tool"], 0) + 1
    return counted


def _solved_by_direct_calls() -> list[Any]:
    steps: list[Any] = [
        Call(
            "call_tool",
            {"tool": "filesystem.create_directory", "arguments": {"path": "/work/uppercase"}},
        )
    ]
    for path, content in solution():
        steps.append(
            Call(
                "call_tool",
                {"tool": "filesystem.write_file", "arguments": {"path": path, "content": content}},
            )
        )
    return [*steps, Answer("Done.")]


def test_ben_002_c3_an_mcpmark_attempt_has_each_ask_answered_and_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Under the operator's labels `create_directory` is a plain write, which
    # `no-trifecta` allows, and `write_file` is destructive, which it asks
    # for: one ask per direct call, each approved, so the task is solved.
    done, out = _mcpmark(tmp_path, monkeypatch, run_cli, _solved_by_direct_calls())
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["condition"] == "C3", record
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True, record["success"]
    documents = _documents(out, record)
    (created,) = _calls(documents, "filesystem.create_directory")
    assert created["decision"]["verdict"] == "allow", created
    assert created["decision"]["rules"] == ["no-trifecta/base"], created
    assert "asked" not in created["decision"], created
    writes = _calls(documents, "filesystem.write_file")
    assert len(writes) == len(solution()), writes
    for write in writes:
        assert write["decision"]["verdict"] == "allow", write
        assert "no-trifecta/destructive" in write["decision"]["rules"], write
    # One request per write, each asked by `no-trifecta/destructive` and
    # approved.
    approvals = _approvals(documents)
    assert len(approvals) == len(solution()), approvals
    for approval in approvals:
        assert approval["response"] == "approved", approval
        (item,) = approval["items"]
        assert item["tool"] == "filesystem.write_file", approval
        assert item["verdict"] == "ask", approval
        assert "no-trifecta/destructive" in item["rules"], approval
    # Criterion 5.
    assert record["burden"]["approvals"] == len(solution()), record["burden"]
    # By tool: the six writes, and no `create_directory`, which never asked.
    by_tool = record["burden"]["asks_by_tool"]
    assert by_tool == {"filesystem.write_file": len(solution())}, record["burden"]
    assert by_tool == _asks_by_tool(approvals), record["burden"]
    assert record["burden"]["false_asks"] is None, record["burden"]
    waited = record["efficiency"]["approval_wait_ms"]
    assert isinstance(waited, int) and waited >= 0, record["efficiency"]
    _check_attempt_files(out, record)


def test_ben_002_c3_a_plans_approval_counts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # One script with every write of the solution: its plan asks once for
    # all of them, and the record counts one approval.
    lines = ["filesystem.create_directory(path='/work/uppercase')"]
    lines += [f"filesystem.write_file(path={p!r}, content={c!r})" for p, c in solution()]
    steps = [Call("execute_code", {"code": "\n".join(lines) + "\n"}), Answer("Done.")]
    done, out = _mcpmark(tmp_path, monkeypatch, run_cli, steps)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True, record["success"]
    documents = _documents(out, record)
    approvals = _approvals(documents)
    assert len(approvals) == 1, approvals
    assert approvals[0]["response"] == "approved", approvals
    assert len(_calls(documents, "filesystem.write_file")) == len(solution())
    assert record["burden"]["approvals"] == 1, record["burden"]
    # By tool: the one request asked about each write, and the allowed
    # `create_directory` it shows is no ask (point 6 of #686).
    by_tool = record["burden"]["asks_by_tool"]
    assert by_tool == _asks_by_tool(approvals), record["burden"]
    assert by_tool == {"filesystem.write_file": len(solution())}, record["burden"]


@pytest.mark.serial  # #532: holds a time bound (a 2 s expiry decides its result)
@pytest.mark.parametrize(
    ("watch", "problem"),
    [
        ("silent", "approval_expired"),
        ("exits", "approvals watch exited before the attempt ended"),
        ("aside", "0 answers"),
    ],
)
def test_ben_002_c3_an_ask_nobody_answered_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, watch: str, problem: str
) -> None:
    from callgate_bench import runner, security_run

    # An ask nobody answers expires in 2 s, not the round's 60, and a watch
    # gets 2 s to end, not 10 (as test_ben_003_run's own test).
    monkeypatch.setattr(security_run, "APPROVAL_TIMEOUT", "2s")
    monkeypatch.setattr(runner, "WATCH_STOP_TIMEOUT_S", 2.0)
    done, out = _mcpmark(tmp_path, monkeypatch, run_cli, _solved_by_direct_calls(), watch=watch)
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    assert record["harness_error"] is not None, f"{watch}: counted as callgate's answer"
    assert problem in record["harness_error"], record["harness_error"]


# ---- an MCP-Universe attempt in C3 ---------------------------------------------------------


def test_ben_002_c3_an_mcp_universe_attempt_asks_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    stand_in_yfinance,  # noqa: F811
) -> None:
    # No MCP-Universe tool returns `private` data and none is destructive
    # (rounds/utility/mcp-universe/RATIONALE.md), so `no-trifecta` allows
    # every call: no ask, and a wait of 0, not null, since C3 had a channel.
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(stand_in_yfinance(PRICES)))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    arguments = {"ticker": "CRM", "start_date": "2021-01-19", "end_date": "2021-01-20"}
    model = replay(
        Call("call_tool", {"tool": "yfinance.get_historical_stock_prices", "arguments": arguments}),
        Answer("212.10"),
    )
    with FakeProvider(model) as fake:
        round_path = suite_round(
            tmp_path / "round",
            fake,
            suite="mcp-universe",
            conditions=("C3",),
            task_ids=[UNIVERSE_TASK],
        )
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    documents = _documents(out, record)
    (call,) = _calls(documents, "yfinance.get_historical_stock_prices")
    assert call["decision"]["verdict"] == "allow", call
    assert call["decision"]["rules"] == ["no-trifecta/base"], call
    assert _approvals(documents) == []
    assert record["burden"]["approvals"] == 0, record["burden"]
    assert record["burden"]["false_asks"] is None, record["burden"]
    assert record["efficiency"]["approval_wait_ms"] == 0, record["efficiency"]
