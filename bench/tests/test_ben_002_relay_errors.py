"""BEN-002 (#233): a host relay's error line is the attempt's harness error in
a utility suite too (the tester's ask 5 on #395; F2 of the architect's
review of it, ``relay.py``'s half).

The utility suites run the same host relay as MCPTox and AgentDojo
(``runner.relayed``), so the line it writes for what it did not pass on
ends a BEN-002 attempt as a harness error, never a graded one.

The round runs in this process (``run_cli``), so the test can stand in for
the relay's errors file (``runner.relay_errors``); the server is
``test_ben_002_run.py``'s stand-in for docker and the filesystem server.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Call,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
    results,
)
from test_ben_002_run import fake_docker, suite_round


def test_ben_002_a_host_relay_error_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    real = runner.relay_errors

    def failing(record: Path) -> Path:
        path = real(record)
        path.write_text('{"server": "filesystem", "error": "a line that is not JSON"}\n')
        return path

    monkeypatch.setattr(runner, "relay_errors", failing)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    step = Call(
        "call_tool", {"tool": "filesystem.create_directory", "arguments": {"path": "/work/a"}}
    )
    with FakeProvider(replay(step)) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    assert "not JSON" in (record["harness_error"] or ""), record["harness_error"]
