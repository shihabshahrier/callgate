"""BEN-003 (#234): ``security.approver_problem``, one test per branch (the
tester's ask 3 on #395; B1 of the architect's review of it).

The documents are ``callgate runs show --json``'s, recorded from the real
binary by ``tests/recordings/approvals/make_watch.py`` where it can produce
them; where it cannot, a recorded document is changed to the shape
``runs show`` documents (cli.md), and the test says so.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

RECORDED = Path(__file__).resolve().parent / "recordings" / "approvals"


def _runs(name: str) -> list[dict[str, Any]]:
    return json.loads((RECORDED / f"runs-{name}.json").read_text(encoding="utf-8"))


def _problem(documents: list[dict[str, Any]], answers: int) -> str | None:
    from callgate_bench.security import approver_problem

    return approver_problem(documents, answers)


def test_ben_003_an_answered_request_is_no_problem() -> None:
    # Real: one call's request, denied, and its one answer kept.
    assert _problem(_runs("call-denied"), 1) is None


def test_ben_003_a_call_that_expired_is_a_problem() -> None:
    # Real: nobody answered the call's request; its decision's code is
    # `approval_expired` (and its `approval` record says `expired`).
    problem = _problem(_runs("call-expired"), 1)
    assert problem is not None and "approval_expired" in problem, problem


def test_ben_003_a_call_with_no_approval_available_is_a_problem() -> None:
    # Documented shape: the real expired call, its decision's code set to
    # `approval_unavailable` and its `approval` record answered, so only
    # the call's code is left to find. The binary gives that code when no
    # channel can take the request (gate.md, "Channels").
    documents = copy.deepcopy(_runs("call-expired"))
    documents[0]["calls"][0]["decision"]["code"] = "approval_unavailable"
    documents[0]["approvals"][0]["response"] = "denied"
    problem = _problem(documents, 1)
    assert problem is not None and "approval_unavailable" in problem, problem
    assert "expired" not in problem, problem


def test_ben_003_a_run_that_ended_unanswered_is_a_problem() -> None:
    # Documented shape: `run.code` is `run_finished`'s code (cli.md, "runs
    # show"). The real binary writes none for a plan that expired (see the
    # next test), so a run that ended `approval_expired` is made from the
    # answered call's run.
    documents = copy.deepcopy(_runs("call-denied"))
    documents[0]["run"]["code"] = "approval_expired"
    problem = _problem(documents, 1)
    assert problem is not None and "ended approval_expired" in problem, problem


def test_ben_003_a_plan_that_expired_is_a_problem() -> None:
    # Real: nobody answered the plan's request. The run has no call, and
    # since #397 a plan that waited past the short wait is a stored run,
    # which its request's expiry ends with `approval_expired`; its
    # `approval` record's `response` is `expired`.
    documents = _runs("plan-expired")
    assert [a["response"] for a in documents[0]["approvals"]] == ["expired"]
    assert documents[0]["run"].get("code") == "approval_expired"
    assert documents[0]["calls"] == []
    problem = _problem(documents, 1)
    assert problem is not None and "expired" in problem, problem


def test_ben_003_more_requests_than_answers_is_a_problem() -> None:
    # Real: the answered call's run, with no answer kept (someone else
    # answered, or none reached the approver's log).
    problem = _problem(_runs("call-denied"), 0)
    assert problem is not None and "holds 0 answers" in problem, problem
