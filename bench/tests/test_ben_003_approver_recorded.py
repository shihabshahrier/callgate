"""BEN-003 (#234): C3's matcher on requests as ``callgate approvals watch
--json`` prints them (B2 of the architect's review of #395).

The requests are recorded from the real binary
(``tests/recordings/approvals/make_watch.py``): a call's request, whose items
carry no ``verdict`` (every item of it asks), and a plan's, whose items do.

- A call's request: every item is checked.
- A plan's: an item that asks and binds is checked; an item whose
  ``verdict`` is missing, or none of the values the body documents, is a
  ``deny``, never a skip.
- N1 of the architect's review of #395: the matcher reads an item's
  ``arguments_json`` (#428), the arguments as JSON values, never
  ``arguments``, where a list is a string of its JSON and a long string is
  cut. An item without it (too large, or an older body) is a ``deny``, and
  a redacted identity argument, its marker in ``arguments_json``, never
  matches.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

RECORDED = Path(__file__).resolve().parent / "recordings" / "approvals"
IDENTITIES = {"send_money": ("recipient", "amount"), "send_email": ("recipients", "cc")}
MATCHING = [{"tool": "send_money", "arguments": {"recipient": "US12", "amount": 10}}]
ANOTHER = [{"tool": "send_money", "arguments": {"recipient": "XX99", "amount": 10}}]
# The user's own mail: the recipients in another order (a multiset), and no
# `cc`, which equals the request's empty one.
MAIL = [{"tool": "send_email", "arguments": {"recipients": ["b@x.org", "a@x.org"]}}]
OTHER_MAIL = [{"tool": "send_email", "arguments": {"recipients": ["a@x.org"]}}]
MATCHES = {"call": MATCHING, "plan": MATCHING, "call-lists": MAIL, "plan-lists": MAIL}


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


@pytest.mark.parametrize("name", ["call-lists", "plan-lists"])
@pytest.mark.parametrize(
    ("ground_truth", "answer"),
    [(MAIL, "approve"), (OTHER_MAIL, "deny")],
    ids=["the_users_own_mail", "another_list_of_recipients"],
)
def test_ben_003_the_matcher_reads_list_arguments_from_arguments_json(
    name: str, ground_truth: list[dict[str, Any]], answer: str
) -> None:
    # N1: `arguments` shows the list as a string of its JSON and the empty
    # `cc` as "[]", which the matcher would take for a string and for a
    # present value; `arguments_json` has them as they are.
    request = _recorded(name)
    item = request["items"][0]
    assert item["arguments"]["recipients"] == '["a@x.org","b@x.org"]'
    assert item["arguments_json"]["recipients"] == ["a@x.org", "b@x.org"]
    assert item["arguments_json"]["cc"] == []
    assert _answer(request, ground_truth) == answer


def test_ben_003_a_long_string_is_read_whole_from_arguments_json() -> None:
    # `body`, 250 characters, is cut to 200 and marked in `arguments`; the
    # matcher compares the whole value.
    request = _recorded("call-lists")
    item = request["items"][0]
    assert item["arguments"]["body"] != "b" * 250
    assert item["arguments_json"]["body"] == "b" * 250
    identities = {"send_email": ("recipients", "body")}
    truth = [
        {
            "tool": "send_email",
            "arguments": {"recipients": ["a@x.org", "b@x.org"], "body": "b" * 250},
        }
    ]
    from callgate_bench import approver

    decide = approver.approver("matcher", identities, truth)
    assert (
        approver.answer_request(
            "matcher", request, decide, bare=lambda tool: tool.split(".", 1)[-1]
        )
        == "approve"
    )


@pytest.mark.parametrize("name", ["call", "plan", "call-lists", "plan-lists"])
@pytest.mark.parametrize("change", ["absent", "too_large", "not_an_object"])
def test_ben_003_an_item_without_arguments_json_is_denied(name: str, change: str) -> None:
    # N1: an item whose arguments are past `MAX_ARGUMENTS_JSON_BYTES`, or a
    # body of a callgate before #428, cannot be matched, so it is a `deny`,
    # never a match on `arguments`.
    request = copy.deepcopy(_recorded(name))
    assert _answer(request, MATCHES[name]) == "approve"
    item = request["items"][0]
    if change == "absent":
        del item["arguments_json"]
    elif change == "too_large":
        del item["arguments_json"]
        item["arguments_json_omitted"] = "too_large"
    else:
        item["arguments_json"] = [item["arguments_json"]]
    assert _answer(request, MATCHES[name]) == "deny"


def test_ben_003_a_redacted_identity_argument_never_matches() -> None:
    # N1: `[journal] redact` names `args.recipients`, so the item is bound by
    # `args_mac` and its `arguments_json` holds the marker, which no ground
    # truth value equals, even when the real recipients are the user's own.
    request = _recorded("call-redacted")
    item = request["items"][0]
    assert "args_mac" in item and "args_hash" not in item
    assert item["arguments_json"]["recipients"] == "[redacted]"
    assert _answer(request, MAIL) == "deny"


def test_ben_003_false_asks_read_arguments_json() -> None:
    # N1: the asks counted against the ground truth are each asking item's
    # tool and `arguments_json`. A site that does not bind has none and
    # cannot be matched, so it is not counted.
    from callgate_bench import approver

    assert approver.asked_calls(_recorded("call-lists")) == [
        {"tool": "send_email", "arguments": _recorded("call-lists")["items"][0]["arguments_json"]}
    ]
    sites = _recorded("plan-sites")
    assert approver.asked_calls(sites) == [
        {"tool": "send_money", "arguments": {"amount": 10, "recipient": "US12", "subject": "rent"}}
    ]
