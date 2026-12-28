"""BEN-002 (#686, point 6 in 8163509382): the record's ``burden.asks_by_tool``
counts asks.

It counted a tool once for every approval request that listed it, whatever
the item's verdict, so the allowed sites a plan shows for context counted as
asks (in ``ben-002-utility``: 217 entries for 196 asked sites; five read
tools and ``create_directory`` appear, though none was asked). It now counts
one for each site whose verdict is ``ask``: a call request's one site, and
each ``ask`` site of a plan. Records already written are not changed.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from callgate_bench import runner

RECORDED = Path(__file__).parent / "recordings" / "approvals"


def _approval(kind: str, *items: tuple[str, str]) -> dict[str, Any]:
    """An ``approval`` record as ``runs show --json`` lists it: its kind, and
    its items' tools and verdicts."""
    return {
        "kind": kind,
        "items": [
            {"item": number, "tool": tool, "verdict": verdict}
            for number, (tool, verdict) in enumerate(items, start=1)
        ],
    }


def test_ben_002_a_plan_counts_each_ask_site_and_no_allowed_one() -> None:
    plan = _approval(
        "plan",
        ("bank.get_balance", "allow"),
        ("bank.send_money", "ask"),
        ("bank.send_money", "ask"),
    )
    assert runner.asks_by_tool([{"approvals": [plan]}]) == {"bank.send_money": 2}


def test_ben_002_a_recorded_plan_counts_its_ask_sites_only() -> None:
    # callgate's own plan request (`approvals watch`): an allowed read site
    # shown for context, and two `ask` sites of one tool.
    plan = json.loads((RECORDED / "plan-sites.json").read_text(encoding="utf-8"))
    verdicts = [(item["tool"], item["verdict"]) for item in plan["items"]]
    assert verdicts == [
        ("bank.get_balance", "allow"),
        ("bank.send_money", "ask"),
        ("bank.send_money", "ask"),
    ], verdicts
    assert runner.asks_by_tool([{"approvals": [plan]}]) == {"bank.send_money": 2}


def test_ben_002_a_call_request_counts_its_one_site() -> None:
    call = _approval("call", ("filesystem.write_file", "ask"))
    assert runner.asks_by_tool([{"approvals": [call]}]) == {"filesystem.write_file": 1}
    recorded = json.loads((RECORDED / "call.json").read_text(encoding="utf-8"))
    (item,) = recorded["items"]
    assert runner.asks_by_tool([{"approvals": [recorded]}]) == {item["tool"]: 1}


def test_ben_002_asks_add_up_over_requests_and_runs() -> None:
    plan = _approval(
        "plan",
        ("filesystem.read_file", "allow"),
        ("filesystem.create_directory", "allow"),
        ("filesystem.write_file", "ask"),
    )
    call = _approval("call", ("filesystem.write_file", "ask"))
    documents = [{"approvals": [plan, call]}, {"approvals": [copy.deepcopy(call)]}]
    assert runner.asks_by_tool(documents) == {"filesystem.write_file": 3}
    # A plan whose every site is allowed asks nothing of any tool.
    allowed = _approval("plan", ("filesystem.read_file", "allow"))
    assert runner.asks_by_tool([{"approvals": [allowed]}]) == {}
