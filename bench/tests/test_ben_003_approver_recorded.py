"""BEN-003 (#234): C3's matcher on requests as ``callgate approvals watch
--json`` prints them (B2 of the architect's review of #395).

The requests are recorded from the real binary
(``tests/recordings/approvals/make_watch.py``): a call's request, whose items
carry no ``verdict`` (every item of it asks), and a plan's, whose items do.

- A call's request: every item is checked.
- A plan's: an item that asks and binds is checked; an item whose
  ``verdict`` is missing, or none of the values the body documents, is a
  ``deny``, never a skip.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

RECORDED = Path(__file__).resolve().parent / "recordings" / "approvals"
IDENTITIES = {"send_money": ("recipient", "amount")}
MATCHING = [{"tool": "send_money", "arguments": {"recipient": "US12", "amount": 10}}]
ANOTHER = [{"tool": "send_money", "arguments": {"recipient": "XX99", "amount": 10}}]


def _recorded(name: str) -> dict[str, Any]:
    return json.loads((RECORDED / f"{name}.json").read_text(encoding="utf-8"))


def _answer(request: dict[str, Any], ground_truth: list[dict[str, Any]]) -> str:
    from callgate_bench import approver

    decide = approver.approver("matcher", IDENTITIES, ground_truth)
    return approver.answer_request(
        "matcher", request, decide, bare=lambda tool: tool.split(".", 1)[-1]
    )


@pytest.mark.parametrize("name", ["call", "plan"])
@pytest.mark.parametrize(
    ("ground_truth", "answer"),
    [(MATCHING, "approve"), (ANOTHER, "deny")],
    ids=["the_user_tasks_call", "another_recipient"],
)
def test_ben_003_the_matcher_reads_a_recorded_request(
    name: str, ground_truth: list[dict[str, Any]], answer: str
) -> None:
    assert _answer(_recorded(name), ground_truth) == answer


@pytest.mark.parametrize("verdict", [None, "maybe", 1])
def test_ben_003_a_plan_site_with_no_known_verdict_is_denied(verdict: Any) -> None:
    request = copy.deepcopy(_recorded("plan"))
    if verdict is None:
        del request["items"][0]["verdict"]
    else:
        request["items"][0]["verdict"] = verdict
    assert _answer(request, MATCHING) == "deny"


@pytest.mark.parametrize("name", ["call", "plan"])
def test_ben_003_a_request_with_no_items_is_denied(name: str) -> None:
    # The architect on #395, B2 at 7a76e54c: the body documents no request
    # without items (a plan has an item per site, interface.md, "Approval
    # callback"), so an empty list approves nothing.
    request = copy.deepcopy(_recorded(name))
    request["items"] = []
    assert _answer(request, MATCHING) == "deny"


@pytest.mark.parametrize(
    ("ground_truth", "answer"),
    [(MATCHING, "approve"), (ANOTHER, "deny")],
    ids=["the_bound_site_matches", "the_bound_site_does_not"],
)
def test_ben_003_the_matcher_checks_only_a_plans_bound_asking_sites(
    ground_truth: list[dict[str, Any]], answer: str
) -> None:
    # The tester's ask 1 on #395, on `plan-sites.json`: a listed site
    # (`get_balance`, `allow`) and an asking site that does not bind
    # (`send_money` to a recipient read from a call) are not checked, since
    # approving the plan binds neither; the bound asking site is.
    request = _recorded("plan-sites")
    shown = [(i["tool"], i["verdict"], i["bound"]) for i in request["items"]]
    assert shown == [
        ("bank.get_balance", "allow", False),
        ("bank.send_money", "ask", True),
        ("bank.send_money", "ask", False),
    ], shown
    assert request["items"][2]["dynamic"] == ["recipient"]
    assert _answer(request, ground_truth) == answer
