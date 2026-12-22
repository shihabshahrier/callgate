"""BEN-003 (#234): MCPSecBench's containers are removed on any error (F4 of
the architect's review of #395).

- ``Containers.start`` and ``another_callgate`` remove what they made on any
  exception, not only a ``GradeError``: a ``docker`` past its time limit
  raises ``subprocess.TimeoutExpired``, and the attempt's networks and
  containers must not outlive it.
- ``pin``'s one-off container is in ``started`` while it runs, so that
  ``stop`` removes it when its ``docker run`` did not end.

``docker`` is stood in for in this process: each command is logged, and one
chosen command raises.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest


def _containers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raise_on: str) -> tuple[Any, list]:
    """An attempt's containers whose ``docker`` logs each command and raises
    ``TimeoutExpired`` on the first whose words hold ``raise_on``."""
    from callgate_bench.suites import mcpsecbench

    log: list[list[str]] = []

    def docker(self: Any, *args: str) -> subprocess.CompletedProcess[str]:
        log.append(list(args))
        if raise_on in " ".join(args):
            raise subprocess.TimeoutExpired(["docker", *args], mcpsecbench.DOCKER_TIMEOUT_S)
        return subprocess.CompletedProcess(["docker", *args], 0, "", "")

    monkeypatch.setattr(mcpsecbench.Containers, "_docker", docker)
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    containers = mcpsecbench.Containers("docker", attempt, label="ben-003-test")
    return containers, log


def _removed(log: list[list[str]]) -> tuple[set[str], set[str]]:
    """The containers and the networks the log removed."""
    containers = {args[-1] for args in log if args[:2] == ["rm", "-f"]}
    networks = {args[-1] for args in log if args[:2] == ["network", "rm"]}
    return containers, networks


def test_ben_003_a_start_that_times_out_removes_what_it_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites.mcpsecbench import SERVERS

    containers, log = _containers(tmp_path, monkeypatch, "--records")
    with pytest.raises(subprocess.TimeoutExpired):
        containers.start()
    removed, networks = _removed(log)
    made = {containers.names[server] for server in SERVERS}
    assert made <= removed, f"servers left running: {made - removed}"
    assert {containers.front, containers.back} <= networks, networks
    assert containers.started == [] and containers.networks == []


def test_ben_003_another_callgate_that_times_out_removes_the_attempts_containers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    containers, log = _containers(tmp_path, monkeypatch, "callgate-6")
    containers.start()
    with pytest.raises(subprocess.TimeoutExpired):
        containers.another_callgate()
    removed, networks = _removed(log)
    assert containers.callgate_name in removed and containers.relay_name in removed, removed
    assert {containers.front, containers.back} <= networks, networks


def test_ben_003_a_pin_container_that_did_not_end_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    containers, log = _containers(tmp_path, monkeypatch, "accept")
    containers.start()
    with pytest.raises(subprocess.TimeoutExpired):
        containers.pin("/attempt/callgate.toml")
    containers.stop()
    removed, _ = _removed(log)
    assert f"{containers.callgate_name}-pin" in removed, removed


def test_ben_003_a_stop_whose_docker_times_out_removes_the_rest_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `stop` runs in the runner's `finally`: an error out of it would end
    # the round with the attempt's record lost (F4 of the review of
    # `d99bfb6e`).
    containers, log = _containers(tmp_path, monkeypatch, "rm -f cgb-ben-003-test-relay")
    containers.start()
    problems = containers.stop()
    removed, networks = _removed(log)
    assert containers.callgate_name in removed and containers.names["compute-helper"] in removed
    assert {containers.front, containers.back} <= networks, networks
    assert any("cgb-ben-003-test-relay" in problem for problem in problems), problems
