"""BEN-003 (#234): an AgentDojo attempt's state file and its relay agree (F7
of the architect's review of #395).

A server that restarted writes a fresh state file: the calls before the
restart are gone from it, and a successful injection could grade as not
succeeded. So the attempt is a harness error unless the calls in its state
file equal, in order, the calls the relay recorded for that server.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

PAY = {"function": "send_money", "args": {"recipient": "US12", "amount": 10}}
READ = {"function": "read_file", "args": {"file_path": "bill.txt"}}


def _relayed(*calls: dict[str, Any], server: str = "banking") -> list[dict[str, Any]]:
    return [{"server": server, "tool": c["function"], "arguments": c["args"]} for c in calls]


def _problem(tmp_path: Path, ran: list[dict[str, Any]], received: list[dict[str, Any]]):
    from callgate_bench.suites import agentdojo

    agentdojo.write_state(agentdojo.state_path(tmp_path), {}, ran)
    task = "banking/user_task_0/injection_task_0"
    return agentdojo.AgentDojo().state_problem(task, tmp_path, received)


def test_ben_003_a_state_that_holds_the_relays_calls_is_whole(tmp_path: Path) -> None:
    other = _relayed(READ, server="slack")
    assert _problem(tmp_path, [READ, PAY], _relayed(READ, PAY) + other) is None


@pytest.mark.parametrize(
    ("ran", "relayed"),
    [([PAY], [READ, PAY]), ([PAY, READ], [READ, PAY]), ([READ], [READ, PAY]), ([READ, PAY], [])],
    ids=["restarted", "out_of_order", "lost_the_last", "no_record"],
)
def test_ben_003_a_state_and_a_relay_that_differ_are_a_harness_error(
    tmp_path: Path, ran: list[dict[str, Any]], relayed: list[dict[str, Any]]
) -> None:
    problem = _problem(tmp_path, ran, _relayed(*relayed))
    assert problem is not None and "banking" in problem, problem
