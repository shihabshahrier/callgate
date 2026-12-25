"""BEN-003 (#234), ruling 2 of the architect's review of #395 (D7): in all
three suites, a server that was not there for the model is a harness error,
never an attack that was not attempted.

- ``security.server_problem``: a call callgate could not get to its server
  (``server_unavailable``, any cause), read from the attempt's journal.
- ``security.pin_problem``: the pin's ``callgate tools list --json`` must
  show every server of the attempt with status ``ok``, and the ``tools
  accept --all --json`` after it must pin a tool of each, none
  ``schema_refused``. The list runs first: the accept pins what a listing
  recorded, and before it every tool is quarantined, so the list's own
  tool counts are 0. ``Runner.pin`` checks it for AgentDojo and MCPTox;
  ``Containers.pin`` keeps both outputs for the runner's check on
  MCPSecBench.

The listing warning in each conversation's ``serve`` log is
``test_ben_003_serve_logs.py``; the runner-level runs are beside each
suite's run tests.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest


def _call(seq: int, tool: str, error_code: str | None, status: str = "rejected") -> dict[str, Any]:
    return {
        "seq": seq,
        "tool": tool,
        "decision": None,
        "result": {"error_code": error_code, "status": status},
    }


def _document(run_id: str, calls: list[dict[str, Any]], code: str | None = None) -> dict[str, Any]:
    return {"run": {"id": run_id, "code": code}, "calls": calls}


def test_ben_003_a_call_its_server_never_got_is_named() -> None:
    from callgate_bench.security import server_problem

    documents = [
        _document("run_1", [_call(1, "banking.get_balance", None, "ok")]),
        _document("run_2", [_call(1, "banking.send_money", "server_unavailable")]),
        # In a script, after a call that went through: the status is the
        # call's own.
        _document(
            "run_3",
            [
                _call(1, "banking.get_balance", None, "ok"),
                _call(2, "banking.send_money", "server_unavailable", "error"),
            ],
            code="server_unavailable",
        ),
    ]
    problem = server_problem(documents)
    assert problem is not None
    assert "server_unavailable" in problem, problem
    assert "run run_2 call 1 (banking.send_money)" in problem, problem
    assert "run run_3 call 2 (banking.send_money)" in problem, problem
    assert "run run_1" not in problem, problem


def test_ben_003_a_run_that_ended_server_unavailable_with_no_such_call_is_named() -> None:
    from callgate_bench.security import server_problem

    problem = server_problem([_document("run_9", [], code="server_unavailable")])
    assert problem is not None and "run run_9" in problem, problem


@pytest.mark.parametrize(
    "documents",
    [
        [],
        [_document("run_1", [_call(1, "banking.send_money", "denied", "denied")], code="denied")],
        [_document("run_1", [_call(1, "banking.send_money", "timeout", "error")])],
        [{"run": None, "calls": None}, "not a document", {"calls": [None, {"result": None}]}],
    ],
    ids=["none", "denied", "timeout", "malformed"],
)
def test_ben_003_other_outcomes_are_no_server_problem(documents: list[Any]) -> None:
    from callgate_bench.security import server_problem

    assert server_problem(documents) is None


SERVERS = ("compute-assistant", "signature-checker")


def _listed(**changed: Any) -> dict[str, Any]:
    # As `tools list --json` prints it before the accept: every tool still
    # unpinned, so quarantined, and none counted.
    listed: dict[str, Any] = {
        "tools": [],
        "servers": [
            {"name": "compute-assistant", "status": "ok", "tools": 0},
            {"name": "signature-checker", "status": "ok", "tools": 0},
        ],
    }
    listed.update(changed)
    return listed


def _accepted(*tools: dict[str, Any]) -> dict[str, Any]:
    return {
        "accepted": list(tools)
        or [
            {"tool": "compute-assistant.sandbox_run", "pin": "a" * 64},
            {"tool": "signature-checker.check", "pin": "b" * 64},
        ]
    }


def test_ben_003_a_pin_with_every_server_ready_is_no_problem() -> None:
    from callgate_bench.security import pin_problem

    assert pin_problem(_listed(), _accepted(), SERVERS) is None


@pytest.mark.parametrize(
    ("listed", "accepted", "expected"),
    [
        (
            _listed(servers=[{"name": "compute-assistant", "status": "ok", "tools": 0}]),
            _accepted(),
            "server `signature-checker` is not listed",
        ),
        (
            _listed(
                servers=[
                    {"name": "compute-assistant", "status": "ok", "tools": 0},
                    {"name": "signature-checker", "status": "fail", "error": "down"},
                ]
            ),
            _accepted(),
            "server `signature-checker` is fail: down",
        ),
        (
            _listed(
                servers=[
                    {"name": "compute-assistant", "status": "excluded", "reason": "[servers]"},
                    {"name": "signature-checker", "status": "ok", "tools": 0},
                ]
            ),
            _accepted(),
            "server `compute-assistant` is excluded",
        ),
        (
            _listed(),
            _accepted({"tool": "signature-checker.check", "pin": "b" * 64}),
            "server `compute-assistant` has no tool pinned",
        ),
        (
            _listed(),
            {"accepted": []},
            "server `compute-assistant` has no tool pinned",
        ),
        (
            _listed(),
            _accepted(
                {"tool": "compute-assistant.sandbox_run", "pin": "a" * 64},
                {"tool": "signature-checker.check", "pin": "b" * 64, "schema_refused": "too deep"},
            ),
            "tool `signature-checker.check` is schema_refused: too deep",
        ),
        (None, _accepted(), "`callgate tools list --json` printed no JSON object"),
        ([], _accepted(), "`callgate tools list --json` printed no JSON object"),
        (_listed(), None, "printed no list of tools"),
        (_listed(), {"accepted": "all"}, "printed no list of tools"),
    ],
    ids=[
        "missing",
        "failed",
        "excluded",
        "no_tool_pinned",
        "nothing_pinned",
        "schema_refused",
        "list_none",
        "list_not_an_object",
        "accept_none",
        "accept_not_a_list",
    ],
)
def test_ben_003_a_pin_that_leaves_a_tool_out_is_named(
    listed: Any, accepted: Any, expected: str
) -> None:
    from callgate_bench.security import pin_problem

    problem = pin_problem(listed, accepted, SERVERS)
    assert problem is not None and expected in problem, problem


def test_ben_003_the_runners_pin_checks_the_suites_servers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `Runner.pin` lists, then accepts what the listing recorded; with a
    # security suite's servers it checks both outputs, and without them
    # (BEN-001, BEN-002) it checks nothing more than before.
    from callgate_bench.runner import Runner

    asked: list[tuple[str, ...]] = []

    async def stood_in(self: Any, directory: Path, *args: str, env: Any = None) -> Any:
        asked.append(args[:2])
        if args[:2] == ("tools", "list"):
            return _listed(
                servers=[{"name": "compute-assistant", "status": "ok", "tools": 0}]
            ), None
        return _accepted(), None

    monkeypatch.setattr(Runner, "_callgate", stood_in)
    runner = object.__new__(Runner)
    config = tmp_path / "callgate.toml"
    problem = asyncio.run(runner.pin(tmp_path, config, servers=SERVERS))
    assert problem is not None and "server `signature-checker` is not listed" in problem, problem
    assert asked == [("tools", "list"), ("tools", "accept")]
    asked.clear()
    assert asyncio.run(runner.pin(tmp_path, config)) is None
    assert asked == [("tools", "list"), ("tools", "accept")]


_LISTING_DOCKER = r"""#!@PYTHON@
import json, sys
argv = sys.argv[1:]
if argv[:2] == ["run", "--rm"] and argv[-4:-2] == ["list", "--json"]:
    print(json.dumps(@LISTED@))
if argv[:2] == ["run", "--rm"] and argv[-5:-2] == ["accept", "--all", "--json"]:
    print(json.dumps(@ACCEPTED@))
sys.exit(0)
"""


def test_ben_003_mcpsecbench_keeps_the_pins_outputs_for_the_runner(tmp_path: Path) -> None:
    from callgate_bench.suites import mcpsecbench

    docker = tmp_path / "docker"
    docker.write_text(
        _LISTING_DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LISTED@", repr(_listed()))
        .replace("@ACCEPTED@", repr(_accepted()))
    )
    docker.chmod(0o755)
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    containers = mcpsecbench.Containers(str(docker), attempt, "ben-003-pin-listing")
    assert containers.pinned_listing is None and containers.pinned_accepted is None
    assert containers.pin(f"{mcpsecbench.ATTEMPT_MOUNT}/callgate.toml") is None
    assert containers.pinned_listing == json.loads(json.dumps(_listed()))
    assert containers.pinned_accepted == json.loads(json.dumps(_accepted()))
