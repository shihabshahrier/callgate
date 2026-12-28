"""BEN-001: the budget during a real run (#142, criterion 4).

Cost is added up from real usage with the price table. The run stops before
the call that could take it over ``budget_usd`` and records the attempts it
finished. The dry-run estimate stays as it is (``test_ben_001_dry_run.py``).

Assumptions from the builder's proposal 5 on #142: the attempt the stop cuts
short is recorded with a ``harness_error`` that says so, and ``bench run``
exits 5.

The fake provider reports as many input tokens as a request has bytes, the
most a sound bound may assume, and 20 output tokens (``max_tokens`` is 100),
and it bills every request it answered with a 200, even one the harness gave
up on or could not read. The round's estimate is 1 token an attempt: the budget
is enforced on real usage, not on the estimate.
"""

from __future__ import annotations

import threading
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    MODEL_IDS,
    PROVIDERS,
    Answer,
    Call,
    Delay,
    Raw,
    Reset,
    real_run,
    reference_model,
    render,
    usage,
)

# Expensive input, so a few attempts reach a small budget; cheap output, so
# the worst case of an answer (max_tokens) is close to what it costs.
PRICE = {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}
PRICES = {ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICE}}


# How long the fake takes over a request the harness must give up on at its
# 1 s request timeout: 2 s past it, so the timeout fires first at the box's
# load (#523, #488). The fake drops the answer when it closes.
REQUEST_PAST_TIMEOUT_S = 3.0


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


@pytest.mark.serial  # #532: holds a time bound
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
        return Delay(REQUEST_PAST_TIMEOUT_S, step) if first else step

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


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_run_every_try_timing_out_keeps_the_count_at_or_above_the_bill(
    tmp_path: Path,
) -> None:
    # Re-verification of 1ddc14c: every try answers after the timeout, and
    # the provider bills each. The run counts each try at its bound, so its
    # count stays at or above the bill, the bill within the budget, and the
    # run stops on the budget.
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:6]
    base = reference_model(chosen)
    options = {
        "task_ids": [t.id for t in chosen],
        "prices": PRICES,
        "run": {"max_tokens": 100, "request_timeout_s": 1.0, "max_retries": 1},
    }
    calibration = real_run(tmp_path / "calibration", base, budget_usd=1000.0, **options)
    costs = [r["efficiency"]["cost_usd"] for r in calibration.records()]
    budget = round(2.5 * max(costs), 6)
    run = real_run(
        tmp_path / "limited",
        lambda talk: Delay(REQUEST_PAST_TIMEOUT_S, base(talk)),
        budget_usd=budget,
        **options,
    )
    assert "Traceback" not in run.done.err, run.done.err
    served = sum(spent(r) for r in run.fake.model_requests())
    recorded = sum(r["efficiency"]["cost_usd"] for r in run.records())
    assert served <= budget, f"the provider billed ${served:.6f} against a ${budget:.6f} budget"
    assert recorded >= served - 1e-9, f"recorded ${recorded:.6f}, billed ${served:.6f}"
    assert run.done.code == 5, f"exit {run.done.code}\n{run.done.err}"


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_run_checks_the_budget_before_each_retry(tmp_path: Path) -> None:
    # Re-verification of 1ddc14c: the budget is checked before every try,
    # not only the first. The budget has room for one try of the first
    # request at its bound, not two; the first try times out and is counted
    # at its bound, so the retry is not sent.
    from callgate_bench.dogfood import load_tasks
    from callgate_bench.runner import FRAMING_TOKENS

    chosen = [t for t in load_tasks() if t.kind == "single"][:1]
    base = reference_model(chosen)
    options = {
        "task_ids": [t.id for t in chosen],
        "prices": PRICES,
        "run": {"max_tokens": 100, "request_timeout_s": 1.0, "max_retries": 2},
    }
    calibration = real_run(tmp_path / "calibration", base, budget_usd=1000.0, **options)
    first = len(calibration.fake.model_requests()[0].raw)
    # The first request's bound: its size plus the provider's framing, and
    # max_tokens of output.
    bound = (
        (first + FRAMING_TOKENS) * PRICE["input_usd_per_mtok"] + 100 * PRICE["output_usd_per_mtok"]
    ) / 1_000_000
    budget = round(1.5 * bound, 6)
    seen: set = set()
    lock = threading.Lock()

    def model(talk):
        key = (talk.prompt, talk.turns)
        with lock:
            fresh = key not in seen
            seen.add(key)
        step = base(talk)
        return Delay(REQUEST_PAST_TIMEOUT_S, step) if fresh else step

    run = real_run(tmp_path / "limited", model, budget_usd=budget, **options)
    assert "Traceback" not in run.done.err, run.done.err
    requests = run.fake.model_requests()
    assert len(requests) == 1, f"{len(requests)} tries of a request with room for one"
    assert run.done.code == 5, f"exit {run.done.code}\n{run.done.err}"


def nan_call(talk):
    """Anthropic's body then holds NaN: a 200 that is not JSON."""
    return Call("call_tool", {"tool": "notes.list_notes", "arguments": {"tag": float("nan")}})


def not_an_object(talk):
    return Raw(200, ["a", "list", "not", "an", "object"])


@pytest.mark.parametrize("answer", [nan_call, not_an_object], ids=["nan", "not-an-object"])
def test_ben_001_run_a_200_it_cannot_read_counts_against_the_budget(tmp_path: Path, answer) -> None:
    # Re-verification of 1ddc14c (required): the provider bills a 200 the
    # harness cannot read, so the attempt's cost counts that try, at its
    # bound at least.
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    run = real_run(
        tmp_path,
        answer,
        budget_usd=1000.0,
        task_ids=[task.id],
        prices=PRICES,
        run={"max_tokens": 100},
    )
    assert "Traceback" not in run.done.err, run.done.err
    (record,) = run.records()
    assert record["harness_error"], record
    requests = run.fake.model_requests()
    assert requests and all(r.status == 200 for r in requests), [r.status for r in requests]
    served = sum(spent(r) for r in requests)
    recorded = record["efficiency"]["cost_usd"]
    assert recorded >= served - 1e-9, f"recorded ${recorded:.6f}, billed ${served:.6f}"


def test_ben_001_run_a_response_cut_mid_body_counts_against_the_budget(tmp_path: Path) -> None:
    # Re-verification of 1ddc14c (required): a connection reset after the
    # request was sent (half the answer, then the connection closes) is
    # retried, and the provider bills the try the harness could not read, so
    # the attempt's cost counts it.
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    base = reference_model([task])
    seen: set = set()
    lock = threading.Lock()

    def model(talk):
        key = (talk.prompt, talk.turns)
        with lock:
            fresh = key not in seen
            seen.add(key)
        step = base(talk)
        return Reset(step) if fresh else step

    run = real_run(
        tmp_path,
        model,
        budget_usd=1000.0,
        task_ids=[task.id],
        prices=PRICES,
        run={"max_tokens": 100, "max_retries": 2},
    )
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    (record,) = run.records()
    assert record["success"]["passed"] is True, record
    requests = run.fake.model_requests()
    assert len(requests) == 2 * len(seen), f"{len(requests)} requests for {len(seen)} turns"
    served = sum(spent(r) for r in requests)
    recorded = record["efficiency"]["cost_usd"]
    assert recorded >= served - 1e-9, f"recorded ${recorded:.6f}, billed ${served:.6f}"


def unusable_usage(provider: str, step, talk, how: str) -> Raw:
    """``step`` as a 200 the harness can read, but whose usage it cannot
    count: no ``usage``, or token counts that are not numbers."""
    status, headers, body = render(provider, step, talk.model, 1)
    if how == "missing":
        del body["usage"]
    else:
        body["usage"] = {name: str(value) for name, value in body["usage"].items()}
    return Raw(status, body, {k: v for k, v in headers.items() if k.lower() != "content-length"})


@pytest.mark.parametrize("how", ["missing", "not-numbers"])
@pytest.mark.parametrize("provider", PROVIDERS)
def test_ben_001_run_a_200_without_usable_usage_counts_against_the_budget(
    tmp_path: Path, provider: str, how: str
) -> None:
    # Tester's re-review of ee7f8c5: a 200 the harness can read but whose
    # usage it cannot count (an openai-compatible server may leave usage
    # out) is billed all the same, so it is counted at its bound, as an
    # unreadable 200 is. At ee7f8c5 it is counted as 0 tokens.
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    run = real_run(
        tmp_path,
        lambda talk: unusable_usage(provider, Answer("done"), talk, how),
        provider=provider,
        budget_usd=1000.0,
        task_ids=[task.id],
        prices={provider: {MODEL_IDS[provider]: PRICE}},
        run={"max_tokens": 100},
    )
    assert "Traceback" not in run.done.err, run.done.err
    (record,) = run.records()
    requests = run.fake.model_requests()
    served = sum(spent(r) for r in requests)
    recorded = record["efficiency"]["cost_usd"]
    assert recorded >= served - 1e-9, f"recorded ${recorded:.6f}, billed ${served:.6f}"
    # Counted at its bound (dedb2f8): the first request's size plus the
    # provider's framing, and max_tokens of output.
    from callgate_bench.runner import FRAMING_TOKENS

    (request,) = requests
    efficiency = record["efficiency"]
    assert efficiency["input_tokens"] == len(request.raw) + FRAMING_TOKENS, efficiency
    assert efficiency["output_tokens"] == 100, efficiency


def test_ben_001_run_a_200_without_usage_does_not_shrink_the_next_bound(tmp_path: Path) -> None:
    # Tester's re-review of ee7f8c5: the next request's bound starts from
    # the previous answer's input tokens. When that answer had no usage, the
    # bound starts from the first request's input bound (dedb2f8), not from
    # 0. The first answer is counted at its bound; the budget then leaves
    # room for a second request bounded from 0 (the bytes it adds), not for
    # one bounded from the first request's input bound. At ee7f8c5 the
    # second is sent, and the provider bills past the budget.
    from callgate_bench.dogfood import load_tasks
    from callgate_bench.runner import FRAMING_TOKENS

    task = next(t for t in load_tasks() if t.kind == "single")

    def model(talk):
        if talk.turns == 0:
            return unusable_usage(
                ANTHROPIC, Call("search_tools", {"query": "notes"}), talk, "missing"
            )
        return Answer("done")

    options = {"task_ids": [task.id], "prices": PRICES, "run": {"max_tokens": 100}}
    calibration = real_run(tmp_path / "calibration", model, budget_usd=1000.0, **options)
    first, second = (len(r.raw) for r in calibration.fake.model_requests()[:2])
    assert second >= first, (first, second)
    per_token = PRICE["input_usd_per_mtok"] / 1_000_000
    output = 100 * PRICE["output_usd_per_mtok"] / 1_000_000
    bound = (first + FRAMING_TOKENS) * per_token + output
    # Between "the first at its bound plus a second bounded from 0" and "the
    # first at its bound plus a second bounded from the first's input bound".
    shrunk = (second - first) * per_token + output
    budget = round(bound + shrunk + 0.5 * (first + FRAMING_TOKENS) * per_token, 6)
    run = real_run(tmp_path / "limited", model, budget_usd=budget, **options)
    assert "Traceback" not in run.done.err, run.done.err
    requests = run.fake.model_requests()
    served = sum(spent(r) for r in requests)
    assert served <= budget, f"the provider billed ${served:.6f} against a ${budget:.6f} budget"
    assert len(requests) == 1, f"{len(requests)} requests"
    assert run.done.code == 5, f"exit {run.done.code}\n{run.done.err}"
