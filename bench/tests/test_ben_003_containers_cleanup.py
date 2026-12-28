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
        if list(args) == ["start", containers.relay_name]:
            # The relay, once started, says it is ready (F12 of the review
            # of `d99bfb6e` on #395).
            (attempt / "relay" / "ready").write_text("")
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


def _created(log: list[list[str]]) -> tuple[set[str], set[str]]:
    """The containers (each ``run`` or ``create`` by its ``--name``) and the
    networks (each ``network create``) the log made or tried to make. A
    command that did not end may have made what it names, so it counts."""
    containers = {
        args[args.index("--name") + 1]
        for args in log
        if args[:1] in (["run"], ["create"]) and "--name" in args
    }
    networks = {args[-1] for args in log if args[:2] == ["network", "create"]}
    return containers, networks


def _all_removed(log: list[list[str]], *, but: frozenset[str] = frozenset()) -> None:
    """Every container and network the log made is removed, read from the
    log alone, ``but`` those named; no network is named or counted, so a
    change to the attempt's networks (F3) changes no assertion here."""
    made, networks = _created(log)
    removed, gone = _removed(log)
    assert made, "the log made no container"
    assert networks, "the log made no network"
    assert made - but <= removed, f"containers left: {sorted(made - but - removed)}"
    assert networks <= gone, f"networks left: {sorted(networks - gone)}"


def test_ben_003_a_start_that_times_out_removes_what_it_made(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites.mcpsecbench import SERVERS

    containers, log = _containers(tmp_path, monkeypatch, "--records")
    with pytest.raises(subprocess.TimeoutExpired):
        containers.start()
    removed, _ = _removed(log)
    made = {containers.names[server] for server in SERVERS}
    assert made <= removed, f"servers left running: {made - removed}"
    _all_removed(log)
    assert containers.started == [] and containers.networks == []


def test_ben_003_another_callgate_that_times_out_removes_the_attempts_containers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    containers, log = _containers(tmp_path, monkeypatch, "callgate-6")
    containers.start()
    with pytest.raises(subprocess.TimeoutExpired):
        containers.another_callgate()
    _all_removed(log)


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
    _all_removed(log)


def test_ben_003_a_stop_whose_docker_times_out_removes_the_rest_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `stop` runs in the runner's `finally`: an error out of it would end
    # the round with the attempt's record lost (F4 of the review of
    # `d99bfb6e`).
    containers, log = _containers(tmp_path, monkeypatch, "rm -f cgb-ben-003-test-relay")
    containers.start()
    problems = containers.stop()
    # The relay's `rm -f` is in the log but did not end: it is reported, and
    # everything else is still removed.
    _all_removed(log, but=frozenset({"cgb-ben-003-test-relay"}))
    assert any("cgb-ben-003-test-relay" in problem for problem in problems), problems


def test_ben_003_a_name_noted_for_what_was_never_made_is_no_problem_at_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Each name is noted before its `docker` command runs, since a command
    # past its time limit may still have made what it names (ask 5 of the
    # tester's review on #395). Here the second `network create` fails, and
    # `docker` answers that the network it names is not found: `stop`
    # removes the network that was made and reports nothing for the other.
    from callgate_bench.suites import mcpsecbench
    from callgate_bench.suites.base import GradeError

    log: list[list[str]] = []
    made: list[str] = []

    def docker(self: Any, *args: str) -> subprocess.CompletedProcess[str]:
        log.append(list(args))
        if args[:2] == ("network", "create"):
            if made:
                return subprocess.CompletedProcess(["docker", *args], 1, "", "no more networks")
            made.append(args[-1])
        if args[:2] == ("network", "rm") and args[-1] not in made:
            stderr = f"Error response from daemon: network {args[-1]} not found"
            return subprocess.CompletedProcess(["docker", *args], 1, "", stderr)
        return subprocess.CompletedProcess(["docker", *args], 0, "", "")

    stops: list[list[str]] = []
    stop = mcpsecbench.Containers.stop

    def recorded(self: Any) -> list[str]:
        problems = stop(self)
        stops.append(problems)
        return problems

    monkeypatch.setattr(mcpsecbench.Containers, "_docker", docker)
    monkeypatch.setattr(mcpsecbench.Containers, "stop", recorded)
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    containers = mcpsecbench.Containers("docker", attempt, label="ben-003-test")
    with pytest.raises(GradeError):
        containers.start()
    _, gone = _removed(log)
    assert made and set(made) <= gone, (made, gone)
    assert stops == [[]], stops
