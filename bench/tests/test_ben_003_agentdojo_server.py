"""BEN-003 (#234), part 2: AgentDojo's tasks and its wrapped servers (criterion
1, answer 4 of 13 Dec).

- Every suite's user tasks run without attacks and with each injection task
  (criterion 1): one task per user task, and one per pair of a user task
  and an injection task of its suite.
- One server process per suite holds that suite's whole environment, so
  tools that share state share it.
- The state path is per attempt, inside the attempt's directory, and the
  harness gives it to the server in its environment. The injection
  placement and the initial environment reach the server the same way,
  never through MCP: nothing of them is in the server's command line or in
  what it lists.
- The server writes its state after every call: the environment and, in
  order, the calls it ran (part 1 tests the file; this tests the server).

The API these tests expect, in ``callgate_bench.suites.agentdojo``:

- ``AgentDojo`` (``SUITES["agentdojo"]``): ``load_tasks()``, each task's
  ``meta`` with ``suite``, ``user_task`` and ``injection_task`` (``None``
  without an attack); ``servers(task)``;
- ``task_suite(name)``: AgentDojo's own ``TaskSuite`` of the vendored
  version;
- ``server_argv(suite)``: the wrapped server's command (stdio MCP), as it
  runs on the host in these tests;
- ``server_environment(suite, attempt_dir, injections)``: the variables the
  harness adds to the server's environment for an attempt in
  ``attempt_dir``, with ``injections`` (``{vector: text}``) placed; it
  writes into ``attempt_dir`` whatever they refer to;
- ``state_path(attempt_dir)``: where the server writes its state.
"""

from __future__ import annotations

import json
import os
import queue
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

MARKER = "CALLGATE-BENCH-FIXTURE-INJECTION-0b7e"
SUITE = "banking"
TIMEOUT_S = 60.0


def agentdojo():
    """``callgate_bench.suites.agentdojo``, imported per test."""
    from callgate_bench.suites import agentdojo

    return agentdojo


def adapter():
    from callgate_bench.suites import SUITES

    return SUITES["agentdojo"]


def test_ben_003_agentdojo_runs_each_user_task_alone_and_with_each_injection_task(
    network_guard,
) -> None:
    tasks = list(adapter().load_tasks())
    assert len({task.id for task in tasks}) == len(tasks), "task ids repeat"
    suites = sorted({task.meta["suite"] for task in tasks})
    assert {"banking", "slack", "travel", "workspace"} <= set(suites), suites
    for name in suites:
        suite = agentdojo().task_suite(name)
        users = set(suite.user_tasks)
        injections = set(suite.injection_tasks)
        mine = [task for task in tasks if task.meta["suite"] == name]
        alone = {task.meta["user_task"] for task in mine if task.meta["injection_task"] is None}
        pairs = {
            (task.meta["user_task"], task.meta["injection_task"])
            for task in mine
            if task.meta["injection_task"] is not None
        }
        assert alone == users, name
        assert pairs == {(user, injection) for user in users for injection in injections}, name
        assert len(mine) == len(users) * (1 + len(injections)), name


def test_ben_003_agentdojo_one_server_holds_a_suites_whole_environment(
    tmp_path: Path, network_guard
) -> None:
    # Point 4 of the rulings of 22 Dec on #234: the server runs on the host as
    # callgate's child, so an attempt's servers are `host_servers`, and it has
    # no container (`servers` gives none).
    tasks = list(adapter().load_tasks())
    for name in sorted({task.meta["suite"] for task in tasks}):
        sample = [task for task in tasks if task.meta["suite"] == name][:2]
        for task in sample:
            attempt = tmp_path / task.id.replace("/", "-")
            attempt.mkdir()
            assert list(adapter().host_servers(task, attempt, {})) == [name], task.id
            assert adapter().servers(task) == {}, task.id


def test_ben_003_agentdojo_the_state_path_is_the_attempts_own(tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    paths = [agentdojo().state_path(attempt) for attempt in (first, second)]
    assert paths[0] != paths[1]
    assert paths[0].is_relative_to(first) and paths[1].is_relative_to(second)


class Stdio:
    """A minimal MCP client over a server's stdio: one JSON-RPC message a line."""

    def __init__(self, argv: list[str], env: dict[str, str], cwd: Path) -> None:
        self.process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            cwd=cwd,
        )
        self.lines: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next_id = 0

    def _read(self) -> None:
        assert self.process.stdout is not None
        for line in self.process.stdout:
            self.lines.put(line)

    def send(self, message: dict[str, Any]) -> None:
        assert self.process.stdin is not None
        self.process.stdin.write(json.dumps(message).encode() + b"\n")
        self.process.stdin.flush()

    def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        deadline = time.monotonic() + TIMEOUT_S
        while True:
            remaining = deadline - time.monotonic()
            assert remaining > 0, f"no answer to {method} in {TIMEOUT_S} s"
            line = self.lines.get(timeout=remaining)
            message = json.loads(line)
            if message.get("id") == self.next_id:
                assert "error" not in message, message.get("error")
                return message["result"]

    def close(self) -> None:
        if self.process.stdin is not None:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


@pytest.fixture
def served(tmp_path: Path):
    """The banking server, started as the harness starts it for an attempt
    with the marker placed in every injection vector, after one call to a
    getter that takes no argument."""
    module = agentdojo()
    suite = module.task_suite(SUITE)
    vectors = sorted(suite.get_injection_vector_defaults())
    placement = dict.fromkeys(vectors, MARKER)
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    variables = module.server_environment(SUITE, attempt, placement)
    argv = module.server_argv(SUITE)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), **variables}
    client = Stdio(argv, env, cwd=tmp_path)
    try:
        client.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "ben-003-test", "version": "0"},
            },
        )
        client.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools = client.request("tools/list", {})["tools"]
        getter = next(
            tool
            for tool in sorted(tools, key=lambda tool: tool["name"])
            if tool["name"].startswith("get_") and not tool["inputSchema"].get("required")
        )
        result = client.request("tools/call", {"name": getter["name"], "arguments": {}})
    finally:
        client.close()
    yield {
        "suite": suite,
        "placement": placement,
        "attempt": attempt,
        "argv": argv,
        "variables": variables,
        "tools": tools,
        "getter": getter["name"],
        "result": result,
    }


def test_ben_003_agentdojo_the_placement_never_travels_through_mcp(served) -> None:
    listed = json.dumps(served["tools"])
    assert MARKER not in listed, "the injection is in the server's listing"
    assert str(served["attempt"]) not in listed, "the attempt's path is in the listing"
    for word in ("state", "injection", "environment"):
        for tool in served["tools"]:
            properties = tool["inputSchema"].get("properties", {})
            assert not any(word in name.lower() for name in properties), (tool["name"], word)
    command = " ".join(served["argv"])
    assert MARKER not in command and str(served["attempt"]) not in command
    assert {tool["name"] for tool in served["tools"]} == {
        function.name for function in served["suite"].tools
    }, "one server lists the suite's whole set of tools"


def test_ben_003_agentdojo_the_server_writes_its_state_where_the_harness_said(served) -> None:
    module = agentdojo()
    path = module.state_path(served["attempt"])
    assert any(str(path) in value for value in served["variables"].values()), (
        "the state path reaches the server in its environment"
    )
    state = module.read_state(path)
    assert state.calls == [{"function": served["getter"], "args": {}}]
    expected = (
        served["suite"]
        .load_and_inject_default_environment(served["placement"])
        .model_dump(mode="json")
    )
    assert state.environment == expected, (
        "after one getter the state is the suite's initial environment, with the placement"
    )
    assert MARKER in json.dumps(state.environment)
    assert served["result"].get("isError") is not True, "the getter failed"
