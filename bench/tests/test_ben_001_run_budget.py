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
