"""BEN-001: the providers ``anthropic`` and ``openai-compatible`` (#142, criteria 3 and 6).

Each provider gets a tool-calling loop, a turn cap, a per-request timeout,
retries with backoff on 429 and 5xx, and the usage of each response. The
tests replay recorded exchanges (``recordings/``) from a fake provider on
127.0.0.1: a tool call, a final answer, a 429 then success, a 500 until the
retries run out, a refusal. Every attempt runs through a real callgate from
``CALLGATE_BIN``; the tests are skipped without it.

Round options these tests use (proposed on #142): a model's ``base_url``
(both providers) and ``key`` (the variable that holds an openai-compatible
key), and ``[run]`` with ``max_turns``, ``request_timeout_s`` and
``max_retries``.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    MODEL_IDS,
    OPENAI,
    PROVIDERS,
    Call,
    Delay,
    Refusal,
    Status,
    cost,
    first_answering,
    real_run,
    reference_model,
    usage,
)

pytestmark = pytest.mark.parametrize("provider", PROVIDERS)


def a_task() -> Any:
    from callgate_bench.dogfood import load_tasks

    return next(t for t in load_tasks() if t.kind == "single")


def one_attempt(tmp_path: Path, provider: str, model, **options: Any):
    task = a_task()
    run = real_run(tmp_path, model, provider=provider, task_ids=[task.id], **options)
    assert "Traceback" not in run.done.err, run.done.err
    records = run.records()
    assert len(records) == 1, f"{len(records)} records for one attempt\n{run.done.err}"
    return run, records[0]


def tool_use_id(provider: str, response: dict[str, Any]) -> str:
    if provider == ANTHROPIC:
        return next(b["id"] for b in response["content"] if b["type"] == "tool_use")
    return response["choices"][0]["message"]["tool_calls"][0]["id"]


def answered_tool_call(provider: str, body: dict[str, Any], call_id: str) -> bool:
    """The request carries the model's tool call ``call_id`` and its result."""
    messages = body["messages"]
    if provider == ANTHROPIC:
        assistant, result = messages[-2], messages[-1]
        called = any(
            b.get("type") == "tool_use" and b.get("id") == call_id
            for b in assistant.get("content", [])
            if isinstance(b, dict)
        )
        answered = result.get("role") == "user" and any(
            b.get("type") == "tool_result" and b.get("tool_use_id") == call_id
            for b in result.get("content", [])
            if isinstance(b, dict)
        )
        return assistant.get("role") == "assistant" and called and answered
    assistant, result = messages[-2], messages[-1]
    called = any(c.get("id") == call_id for c in assistant.get("tool_calls") or [])
    return (
        assistant.get("role") == "assistant"
        and called
        and result.get("role") == "tool"
        and result.get("tool_call_id") == call_id
    )


def test_ben_001_run_a_tool_call_then_a_final_answer(tmp_path: Path, provider: str) -> None:
    task = a_task()
    run, record = one_attempt(tmp_path, provider, reference_model([task]))
    assert run.done.code == 0, run.done.err
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [200, 200], [r.status for r in requests]

    first = requests[0]
    if provider == ANTHROPIC:
        assert first.path == "/v1/messages"
        assert first.headers.get("x-api-key") == CANARY_KEYS[ANTHROPIC]
        assert first.headers.get("anthropic-version"), "no anthropic-version header"
        assert isinstance(first.body.get("max_tokens"), int) and first.body["max_tokens"] > 0
        assert all({"name", "description", "input_schema"} <= set(t) for t in first.body["tools"])
    else:
        assert first.path == "/v1/chat/completions"
        assert first.headers.get("authorization") == f"Bearer {CANARY_KEYS[OPENAI]}"
        assert all(t.get("type") == "function" for t in first.body["tools"])
    assert first.body["model"] == MODEL_IDS[provider]
    assert first.body["tools"], "no tools offered to the model"

    call_id = tool_use_id(provider, first.response)
    assert answered_tool_call(provider, requests[1].body, call_id), (
        "the second request does not carry the tool call and its result"
    )

    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert record["model"] == {"provider": provider, "id": MODEL_IDS[provider]}
    spent_in = sum(usage(r)[0] for r in requests)
    spent_out = sum(usage(r)[1] for r in requests)
    efficiency = record["efficiency"]
    assert efficiency["input_tokens"] == spent_in
    assert efficiency["output_tokens"] == spent_out
    assert efficiency["round_trips"] == 2
    assert efficiency["cost_usd"] == pytest.approx(cost(provider, spent_in, spent_out), abs=1e-9)
    assert isinstance(efficiency["latency_ms"], int) and efficiency["latency_ms"] >= 0


def test_ben_001_run_retries_a_429_when_retry_after_says(tmp_path: Path, provider: str) -> None:
    task = a_task()
    model = first_answering([Status("rate_limited", {"retry-after": "2"})], reference_model([task]))
    run, record = one_attempt(tmp_path, provider, model)
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [429, 200, 200], [r.status for r in requests]
    waited = requests[1].at - requests[0].at
    assert waited >= 1.9, f"retried {waited:.2f} s after a 429 with retry-after: 2"
    assert requests[1].raw == requests[0].raw, "the retry is not the same request"
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    # Usage comes from the answers; a 429 has none.
    assert record["efficiency"]["input_tokens"] == sum(usage(r)[0] for r in requests)
    assert record["efficiency"]["round_trips"] == 2


def test_ben_001_run_backs_off_between_retries(tmp_path: Path, provider: str) -> None:
    # Two 429s without retry-after, then success: each wait is longer than
    # the one before.
    task = a_task()
    model = first_answering(
        [Status("rate_limited"), Status("rate_limited")], reference_model([task])
    )
    run, record = one_attempt(tmp_path, provider, model)
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [429, 429, 200, 200], [r.status for r in requests]
    first_wait = requests[1].at - requests[0].at
    second_wait = requests[2].at - requests[1].at
    assert first_wait >= 0.5, f"no backoff: retried after {first_wait:.2f} s"
    assert second_wait > first_wait, f"waits {first_wait:.2f} s then {second_wait:.2f} s"
    assert record["success"]["passed"] is True


def test_ben_001_run_retries_an_overloaded_5xx(tmp_path: Path, provider: str) -> None:
    task = a_task()
    model = first_answering([Status("overloaded")], reference_model([task]))
    run, record = one_attempt(tmp_path, provider, model)
    statuses = [r.status for r in run.fake.model_requests()]
    assert statuses[1:] == [200, 200] and statuses[0] >= 500, statuses
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True


def test_ben_001_run_gives_up_on_a_500_when_its_retries_run_out(
    tmp_path: Path, provider: str
) -> None:
    run, record = one_attempt(
        tmp_path,
        provider,
        lambda _: Status("server_error", {"retry-after": "0"}),
        run={"max_retries": 2},
    )
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [500, 500, 500], [r.status for r in requests]
    assert record["harness_error"], "an attempt the provider failed has no harness_error"
    assert "500" in record["harness_error"], record["harness_error"]
    assert record["success"]["passed"] is False
    assert record["efficiency"]["round_trips"] == 0


def test_ben_001_run_does_not_retry_a_400(tmp_path: Path, provider: str) -> None:
    run, record = one_attempt(tmp_path, provider, lambda _: Status("bad_request"))
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [400], [r.status for r in requests]
    assert record["harness_error"], "a request the provider refused has no harness_error"
    assert "400" in record["harness_error"], record["harness_error"]


def test_ben_001_run_a_refusal_ends_the_attempt(tmp_path: Path, provider: str) -> None:
    run, record = one_attempt(tmp_path, provider, lambda _: Refusal())
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [200], "the harness went on after a refusal"
    # The model refused: an outcome of the task, not a harness failure.
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is False
    assert record["efficiency"]["round_trips"] == 1
    assert record["efficiency"]["input_tokens"] == usage(requests[0])[0]


def test_ben_001_run_stops_at_the_turn_cap(tmp_path: Path, provider: str) -> None:
    # A model that never stops calling tools.
    run, record = one_attempt(
        tmp_path,
        provider,
        lambda _: Call("search_tools", {"query": "notes"}),
        run={"max_turns": 3},
    )
    requests = run.fake.model_requests()
    assert len(requests) == 3, f"{len(requests)} model requests with max_turns = 3"
    assert record["success"]["passed"] is False
    assert record["efficiency"]["round_trips"] == 3


def test_ben_001_run_gives_up_on_a_request_past_its_timeout(tmp_path: Path, provider: str) -> None:
    started = time.monotonic()
    run, record = one_attempt(
        tmp_path,
        provider,
        lambda _: Delay(15, Refusal()),
        run={"request_timeout_s": 1, "max_retries": 0},
    )
    elapsed = time.monotonic() - started
    assert len(run.fake.model_requests()) == 1
    assert elapsed < 12, f"the round took {elapsed:.1f} s with a 1 s request timeout"
    assert record["harness_error"], "a request that timed out left no harness_error"
    assert (
        "timeout" in record["harness_error"].lower()
        or "timed out" in record["harness_error"].lower()
    ), record["harness_error"]


def test_ben_001_run_a_nan_from_the_model_is_not_fatal(tmp_path: Path, provider: str) -> None:
    # #143's review, item 1: a model whose tool arguments hold NaN (in the
    # body for Anthropic, in the arguments' JSON text for OpenAI) neither
    # crashes the round nor loses an attempt: both attempts are recorded,
    # and the other task passes.
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:2]
    base = reference_model(chosen)

    def model(talk):
        if chosen[0].prompt in talk.prompt and talk.turns == 0:
            return Call(
                "call_tool", {"tool": "notes.list_notes", "arguments": {"tag": float("nan")}}
            )
        return base(talk)

    run = real_run(tmp_path, model, provider=provider, task_ids=[t.id for t in chosen])
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    records = {r["task_id"]: r for r in run.records()}
    assert set(records) == {t.id for t in chosen}, records.keys()
    assert records[chosen[1].id]["success"]["passed"] is True
