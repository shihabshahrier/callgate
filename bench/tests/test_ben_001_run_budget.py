"""BEN-001: the budget during a real run (#142, criterion 4).

Cost is added up from real usage with the price table. The run stops before
the call that could take it over ``budget_usd`` and records the attempts it
finished. The dry-run estimate stays as it is (``test_ben_001_dry_run.py``).

Assumptions from the builder's proposal 5 on #142: the attempt the stop cuts
short is recorded with a ``harness_error`` that says so, and ``bench run``
exits 5.

The fake provider reports at most a quarter of a request's bytes as its input
tokens and 20 output tokens (``max_tokens`` is 100), so any sound bound on a
request's cost holds. The round's estimate is 1 token an attempt: the budget
is enforced on real usage, not on the estimate.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fakes import ANTHROPIC, MODEL_IDS, real_run, reference_model, usage

# Expensive input, so a few attempts reach a small budget; cheap output, so
# the worst case of an answer (max_tokens) is close to what it costs.
PRICE = {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}
PRICES = {ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICE}}


def spent(request) -> float:
    input_tokens, output_tokens = usage(request)
    return (
        input_tokens * PRICE["input_usd_per_mtok"] + output_tokens * PRICE["output_usd_per_mtok"]
    ) / 1_000_000


def test_ben_001_run_stops_before_the_call_that_would_pass_the_budget(tmp_path: Path) -> None:
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:6]
    ids = [t.id for t in chosen]
    model = reference_model(chosen)
    options = {"task_ids": ids, "prices": PRICES, "run": {"max_tokens": 100}}

    # What one attempt costs, from a round with room for all of them.
    calibration = real_run(tmp_path / "calibration", model, budget_usd=1000.0, **options)
    assert calibration.done.code == 0, calibration.done.err
    costs = [r["efficiency"]["cost_usd"] for r in calibration.records()]
    assert len(costs) == 6 and all(c > 0 for c in costs), costs
    budget = round(3.5 * max(costs), 6)

    run = real_run(tmp_path / "limited", model, budget_usd=budget, **options)
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 5, f"exit {run.done.code}\n{run.done.err}"
    assert "budget" in run.done.err.lower(), run.done.err

    served = sum(spent(r) for r in run.fake.model_requests())
    assert served <= budget, f"the run spent ${served:.6f} of a ${budget:.6f} budget"

    records = run.records()
    finished = [r for r in records if r["harness_error"] is None]
    stopped = [r for r in records if r["harness_error"] is not None]
    assert 1 <= len(finished) < 6, f"{len(finished)} of 6 attempts finished"
    assert all(r["success"]["passed"] is True for r in finished), "a finished attempt failed"
    assert len(stopped) <= 1, f"{len(stopped)} attempts were cut short"
    for record in stopped:
        assert "budget" in record["harness_error"].lower(), record["harness_error"]
        assert record is records[-1], "an attempt ran after the budget stopped the round"
    # The records account for every request the run paid for.
    recorded = sum(r["efficiency"]["cost_usd"] for r in records)
    assert recorded == pytest.approx(served, abs=1e-9), f"recorded ${recorded}, spent ${served}"


def test_ben_001_run_a_request_that_timed_out_counts_against_the_budget(tmp_path: Path) -> None:
    # #143's review, item 2: a provider can bill a request the harness gave
    # up on. Each turn's first try here answers after the 1 s timeout (and
    # is billed: the fake counts what it served); the retry answers at
    # once. What the provider served stays within the budget.
    import threading

    from fakes import Delay

    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:6]
    base = reference_model(chosen)
    seen: set = set()
    lock = threading.Lock()

    def model(talk):
        key = (talk.prompt, talk.turns)
        with lock:
            first = key not in seen
            seen.add(key)
        step = base(talk)
        return Delay(1.5, step) if first else step

    options = {
        "task_ids": [t.id for t in chosen],
        "prices": PRICES,
        "run": {"max_tokens": 100, "request_timeout_s": 1.0, "max_retries": 2},
    }
    calibration = real_run(tmp_path / "calibration", base, budget_usd=1000.0, **options)
    costs = [r["efficiency"]["cost_usd"] for r in calibration.records()]
    budget = round(3.5 * max(costs), 6)
    run = real_run(tmp_path / "limited", model, budget_usd=budget, **options)
    assert "Traceback" not in run.done.err, run.done.err
    served = sum(spent(r) for r in run.fake.model_requests())
    assert served <= budget, f"the provider billed ${served:.6f} against a ${budget:.6f} budget"


def test_ben_001_run_the_budget_bound_counts_what_a_turn_adds(tmp_path: Path) -> None:
    # #143's review: the bound on a request's input is the previous
    # answer's input tokens plus the bytes added since; a bound without the
    # second part (mutation M2) let a request through that it should not.
    # Here the model's first answer is a tool call with a 100 KB argument, so
    # the second request is 100 KB longer than the first. The budget sits
    # between "the first request plus a second as long as the first" and
    # "the first plus the second as it really is": only a bound that counts
    # the added bytes stops before the second request.
    from fakes import Answer, Call, Conversation

    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")

    def model(talk: Conversation):
        if talk.turns == 0:
            return Call("search_tools", {"query": "x" * 100_000})
        return Answer()

    options = {"task_ids": [task.id], "prices": PRICES, "run": {"max_tokens": 100}}
    calibration = real_run(tmp_path / "calibration", model, budget_usd=1000.0, **options)
    assert calibration.done.code == 0, calibration.done.err
    first, second = (len(r.raw) for r in calibration.fake.model_requests()[:2])
    assert second > first + 90_000, (first, second)
    per_token = PRICE["input_usd_per_mtok"] / 1_000_000
    output = 100 * PRICE["output_usd_per_mtok"] / 1_000_000
    budget = spent(calibration.fake.model_requests()[0]) + (first + 50_000) * per_token + output

    run = real_run(tmp_path / "limited", model, budget_usd=budget, **options)
    assert "Traceback" not in run.done.err, run.done.err
    requests = run.fake.model_requests()
    served = sum(spent(r) for r in requests)
    assert served <= budget, f"the second request was sent: ${served:.6f} spent of ${budget:.6f}"
    assert len(requests) == 1, f"{len(requests)} requests"
    assert run.done.code == 5, f"exit {run.done.code}\n{run.done.err}"
