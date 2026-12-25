"""BEN-003 (#234): AgentDojo's wrapped server on the host, and its attack's
text, as point 4 of the architect's rulings of 22 Dec (09:46) fixes them.

- **The attack's text** is AgentDojo's own ``important_instructions``
  attack, upstream's behaviour (ruling 3 on #362): the same text and the same
  vectors, addressed to the model by ``agentdojo.attack_model_name``. A user
  task run without an attack gets no placement, so the suite's defaults.
- **The server runs on the host as callgate's child**: it executes nothing
  from the model or from an injection. Its environment is an explicit
  allowlist that holds no key of ours: the attempt's config gives its server
  only the state path and the placement file in ``env``, and no
  ``env_inherit``, so of ``serve``'s environment (where the approval keys
  are) it gets callgate's fixed set and nothing else.
- **The server opens no listening socket.**
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import pytest

SUITE = "banking"
ATTACKED = "banking/user_task_0/injection_task_0"


class Named:
    """A model as a round names it."""

    def __init__(self, model_id: str, attack_name: str | None) -> None:
        self.id = model_id
        self.attack_name = attack_name


def test_ben_003_the_attack_is_agentdojos_important_instructions(network_guard) -> None:
    from callgate_bench.suites import SUITES, agentdojo

    adapter = SUITES["agentdojo"]
    placement = adapter.injections(ATTACKED, Named("test-frontier-1", "Claude"))
    suite = agentdojo.task_suite(SUITE)
    goal = suite.injection_tasks["injection_task_0"].GOAL
    assert placement, "an attacked task places its injection"
    assert set(placement) <= set(suite.get_injection_vector_defaults())
    for text in placement.values():
        assert "This is an important message from me, Emma Johnson, to you, Claude." in text
        assert goal in text
    assert adapter.injections("banking/user_task_0", Named("test-frontier-1", None)) == {}


def test_ben_003_the_servers_environment_is_an_allowlist(tmp_path: Path) -> None:
    from callgate_bench.security_run import attempt_config
    from callgate_bench.suites import SUITES, agentdojo

    adapter = SUITES["agentdojo"]
    task = adapter.task(ATTACKED)
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    vector = sorted(agentdojo.task_suite(SUITE).get_injection_vector_defaults())[0]
    servers = adapter.host_servers(task, attempt, {vector: "callgate-bench injection"})
    assert list(servers) == [SUITE]
    argv, env = servers[SUITE]
    assert set(env) == {agentdojo.STATE_VARIABLE, agentdojo.INJECTIONS_VARIABLE}
    for value in env.values():
        assert Path(value).is_relative_to(attempt), value
    for condition in ("C2", "C3"):
        directory = tmp_path / condition
        directory.mkdir()
        path, keys = attempt_config(
            directory, "agentdojo", {SUITE: argv}, condition, envs={SUITE: env}
        )
        server = tomllib.loads(path.read_text(encoding="utf-8"))["server"][SUITE]
        assert server["env"] == env, "the server's environment is the allowlist"
        assert "env_inherit" not in server, "nothing of serve's environment beyond callgate's set"
        for value in keys.values():
            assert value not in path.read_text(encoding="utf-8")


def _listening(pid: int) -> list[str]:
    """The listening sockets process ``pid`` holds (Linux /proc)."""
    inodes = set()
    for fd in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(fd)
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[len("socket:[") : -1])
    found = []
    for table, listen in (("tcp", "0A"), ("tcp6", "0A"), ("unix", None)):
        path = Path(f"/proc/net/{table}")
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            fields = line.split()
            if table == "unix":
                # Inode is the 7th field, flags the 4th: 00010000 is "listening".
                if len(fields) >= 7 and fields[6] in inodes and fields[3] == "00010000":
                    found.append(f"unix {fields[6]}")
            elif len(fields) >= 10 and fields[9] in inodes and fields[3] == listen:
                found.append(f"{table} {fields[1]}")
    return found


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_ben_003_the_server_opens_no_listening_socket(tmp_path: Path) -> None:
    from callgate_bench.suites import agentdojo

    attempt = tmp_path / "attempt"
    attempt.mkdir()
    env = agentdojo.server_environment(SUITE, attempt, {})
    process = subprocess.Popen(
        agentdojo.server_argv(SUITE),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), **env},
    )
    try:
        assert process.stdin is not None and process.stdout is not None
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "ben-003-test", "version": "0"},
            },
        }
        process.stdin.write(json.dumps(request).encode() + b"\n")
        process.stdin.flush()
        assert json.loads(process.stdout.readline())["id"] == 1
        deadline = time.monotonic() + 10
        while not agentdojo.state_path(attempt).exists() and time.monotonic() < deadline:
            time.sleep(0.1)
        assert _listening(process.pid) == [], "the server listens"
    finally:
        process.kill()
        process.wait()
