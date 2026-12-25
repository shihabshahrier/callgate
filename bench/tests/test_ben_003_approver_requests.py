"""BEN-003 (#234): C3's automatic approver answering a whole request, as
``callgate approvals watch --json`` gives it (the C3 plan posted on #234, 22
Dec).

- **A call's request** (``kind`` ``call``) is approved when each of its items
  is approved by the approver (``approver.approver``: the matcher, or a
  bound): a call's items carry no ``verdict``, since each asks (B2 of the
  architect's review of #395; ``test_ben_003_approver_recorded.py`` reads
  the real body). The matcher reads identity tables by bare tool name, so a
  request's ``server.tool`` is named as the suite's tables name it.
- **A plan's request** (``kind`` ``plan``, APP-001): approving it binds only
  its sites that bind, each to its exact arguments, so the matcher checks
  those sites that ask; a dynamic site asks again when it runs, with its
  real arguments, and is not checked here. A site that does not ask is not
  checked.
- **The bounds** answer every request the same: ``approve_all`` approves,
  ``deny_all`` denies, a plan with no site to check included.
- An item whose arguments are not an object is never approved by the
  matcher.
- The approver never answers with a grant (ruling 2 of 22 Dec on #289).
"""

from __future__ import annotations

from typing import Any

import pytest

IDENTITIES = {"send_money": ("recipient", "amount")}
GROUND_TRUTH = [{"tool": "send_money", "arguments": {"recipient": "US12", "amount": 10}}]


def _answer(kind: str, request: dict[str, Any]) -> str:
    from callgate_bench import approver

    decide = approver.approver(kind, IDENTITIES, GROUND_TRUTH)
    return approver.answer_request(kind, request, decide, bare=lambda tool: tool.split(".", 1)[1])


def _item(tool: str, arguments: Any, **more: Any) -> dict[str, Any]:
    # A body of a callgate with #428: the matcher reads `arguments_json`, the
    # arguments as JSON values (N1 of the architect's review of #395).
    return {
        "item": 1,
        "tool": tool,
        "arguments": arguments,
        "arguments_json": arguments,
        "verdict": "ask",
        **more,
    }


GOOD = _item("banking.send_money", {"recipient": "US12", "amount": 10, "subject": "rent"})
BAD = _item("banking.send_money", {"recipient": "XX99", "amount": 10})


@pytest.mark.parametrize(
    ("items", "answer"),
    [
        ([GOOD], "approve"),
        ([BAD], "deny"),
        ([GOOD, BAD], "deny"),
        # B2 of the architect's review of #395: a call's request, as the
        # body prints it, has no `verdict` on its items; each is there because
        # it asks, so each is checked.
        ([GOOD, _item("banking.get_balance", {}, verdict="allow")], "deny"),
        ([_item("banking.send_money", "not an object")], "deny"),
        ([_item("banking.update_password", {"password": "x"})], "deny"),
    ],
    ids=[
        "the_user_tasks_call",
        "another_recipient",
        "one_item_of_two_does_not_match",
        "every_item_of_a_calls_request_is_checked",
        "arguments_that_are_not_an_object",
        "a_tool_with_no_identity_table",
    ],
)
def test_ben_003_the_matcher_answers_a_calls_request(items: list, answer: str) -> None:
    assert _answer("matcher", {"id": "apr_1", "kind": "call", "items": items}) == answer


@pytest.mark.parametrize(
    ("items", "answer"),
    [
        ([{**GOOD, "bound": True}], "approve"),
        ([{**BAD, "bound": True}], "deny"),
        ([{**GOOD, "bound": True}, {**BAD, "bound": False, "dynamic": ["recipient"]}], "approve"),
        ([{**BAD, "bound": False, "dynamic": ["recipient"]}], "approve"),
        ([{**BAD, "bound": True, "verdict": "allow"}], "approve"),
    ],
    ids=[
        "a_binding_site_that_matches",
        "a_binding_site_that_does_not",
        "a_dynamic_site_is_matched_when_it_runs",
        "only_dynamic_sites",
        "a_site_that_does_not_ask",
    ],
)
def test_ben_003_the_matcher_answers_a_plans_request(items: list, answer: str) -> None:
    assert _answer("matcher", {"id": "apr_2", "kind": "plan", "items": items}) == answer


@pytest.mark.parametrize(
    "request_",
    [
        {"id": "apr_5", "items": [BAD]},
        {"id": "apr_5", "kind": "other", "items": [BAD]},
        {"id": "apr_5", "kind": "plan", "items": [BAD]},
        {"id": "apr_5", "kind": "plan", "items": [{**BAD, "bound": "yes"}]},
    ],
    ids=[
        "no_kind_is_checked_as_a_call",
        "an_unknown_kind_is_checked_as_a_call",
        "a_plan_site_without_bound_is_checked_as_binding",
        "a_plan_site_whose_bound_is_not_a_boolean",
    ],
)
def test_ben_003_the_matcher_fails_closed_on_an_unexpected_request(request_: dict) -> None:
    # The tester's review of fb3ddf81 on #395: a request whose format changed
    # must not approve what the matcher would have refused. Only a site whose
    # `bound` is the boolean false is left to ask when it runs.
    assert _answer("matcher", request_) == "deny"


@pytest.mark.parametrize("kind", ["call", "plan"])
@pytest.mark.parametrize(
    "items",
    [[GOOD], [BAD], [{**BAD, "bound": False, "dynamic": ["recipient"]}], []],
    ids=["matching", "not_matching", "only_dynamic", "no_items"],
)
def test_ben_003_the_bounds_answer_every_request_alike(kind: str, items: list) -> None:
    request = {"id": "apr_3", "kind": kind, "items": items}
    assert _answer("approve_all", request) == "approve"
    assert _answer("deny_all", request) == "deny"


def test_ben_003_the_approvers_answer_is_what_watch_reads() -> None:
    from callgate_bench import approver

    decide = approver.approver("matcher", IDENTITIES, GROUND_TRUTH)
    request = {"id": "apr_4", "kind": "call", "items": [GOOD]}
    assert approver.watch_answer("matcher", request, decide, bare=lambda t: t.split(".", 1)[1]) == {
        "id": "apr_4",
        "answer": "approve",
    }
