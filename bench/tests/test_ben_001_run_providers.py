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

import json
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
    Raw,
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


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_run_retries_a_429_when_retry_after_says(tmp_path: Path, provider: str) -> None:
    task = a_task()
    # retry-after: 3, against the 1 s a retry without it waits: the bound,
    # 2.9 s, is 1 s or more from both (#523, #488).
    model = first_answering([Status("rate_limited", {"retry-after": "3"})], reference_model([task]))
    run, record = one_attempt(tmp_path, provider, model)
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [429, 200, 200], [r.status for r in requests]
    waited = requests[1].at - requests[0].at
    assert waited >= 2.9, f"retried {waited:.2f} s after a 429 with retry-after: 3"
    assert requests[1].raw == requests[0].raw, "the retry is not the same request"
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    # Usage comes from the answers; a 429 has none.
    assert record["efficiency"]["input_tokens"] == sum(usage(r)[0] for r in requests)
    assert record["efficiency"]["round_trips"] == 2


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_run_backs_off_between_retries(tmp_path: Path, provider: str) -> None:
    # Two 429s without retry-after, then success: each wait is longer than
    # the one before. The runner waits 1 s, then 2 s, between the arrivals;
    # no backoff (0 s) and a backoff that does not grow (1 s) are each 1 s
    # from the bounds (#523, #488).
    task = a_task()
    model = first_answering(
        [Status("rate_limited"), Status("rate_limited")], reference_model([task])
    )
    run, record = one_attempt(tmp_path, provider, model)
    requests = run.fake.model_requests()
    assert [r.status for r in requests] == [429, 429, 200, 200], [r.status for r in requests]
    first_wait = requests[1].at - requests[0].at
    second_wait = requests[2].at - requests[1].at
    assert first_wait >= 1.0, f"no backoff: retried after {first_wait:.2f} s"
    assert second_wait >= 2.0, f"waits {first_wait:.2f} s then {second_wait:.2f} s"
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


# How long the stand-in model takes to answer when an attempt must give up
# on it first: far past the 1 s request timeout.
UNANSWERED_FOR_S = 120


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_run_gives_up_on_a_request_past_its_timeout(tmp_path: Path, provider: str) -> None:
    # #523: timed from the stand-in model receiving the request to the
    # attempt's end, so no process start is in it. With a 1 s request
    # timeout, an attempt that gives up ends seconds after its request; one
    # that waited for the model would end 120 s after it. The bound, half of
    # that, is far from both at any load (#488). The fake drops the delayed
    # answer when it closes, so the test does not wait for it.
    run, record = one_attempt(
        tmp_path,
        provider,
        lambda _: Delay(UNANSWERED_FOR_S, Refusal()),
        run={"request_timeout_s": 1, "max_retries": 0},
    )
    ended = time.monotonic()
    requests = run.fake.model_requests()
    assert len(requests) == 1
    took = ended - requests[0].at
    assert took < UNANSWERED_FOR_S / 2, (
        f"the attempt ended {took:.1f} s after its request, with a 1 s request timeout"
    )
    assert record["harness_error"], "a request that timed out left no harness_error"
    assert (
        "timeout" in record["harness_error"].lower()
        or "timed out" in record["harness_error"].lower()
    ), record["harness_error"]


def test_ben_001_run_a_nan_from_the_model_is_not_fatal(tmp_path: Path, provider: str) -> None:
    # #143's review, item 1: a model whose tool arguments hold NaN (in the
    # body for Anthropic, in the arguments' JSON text for OpenAI) neither
    # crashes the round nor loses an attempt: both attempts are recorded,
    # and the other task passes. JSON has no NaN, so the harness reads
    # strictly (re-verification of 1ddc14c): Anthropic's body is not JSON,
    # which ends the attempt with a harness_error; OpenAI's arguments are not
    # JSON, which the model is told as the tool call's error.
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
    bad = records[chosen[0].id]
    # The attempt's files were written: the record holds no NaN.
    assert ".unwritten" not in json.dumps(bad), bad
    if provider == ANTHROPIC:
        assert bad["harness_error"] and "not JSON" in bad["harness_error"], bad
    else:
        assert bad["harness_error"] is None, bad
        tools = [e for e in run.raw(bad["transcript"]) if e.get("kind") == "tool"]
        assert tools and "not JSON" in tools[0]["error"], tools


def cut_off_body(provider: str, with_tool: bool) -> dict[str, Any]:
    """A 200 that stopped at ``max_tokens``: some text and, ``with_tool``, a
    tool call (whose arguments, for OpenAI, are cut short)."""
    if provider == ANTHROPIC:
        content: list[dict[str, Any]] = [
            {"type": "text", "text": "Let me think about this at length"}
        ]
        if with_tool:
            content.append({"type": "tool_use", "id": "toolu_x1", "name": "call_tool", "input": {}})
        return {
            "id": "msg_x",
            "type": "message",
            "role": "assistant",
            "model": MODEL_IDS[ANTHROPIC],
            "content": content,
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 10, "output_tokens": 100},
        }
    message: dict[str, Any] = {
        "role": "assistant",
        "content": "Let me think about this at length",
    }
    if with_tool:
        message["tool_calls"] = [
            {
                "id": "call_x1",
                "type": "function",
                "function": {"name": "call_tool", "arguments": '{"tool": "notes.li'},
            }
        ]
    return {
        "id": "chatcmpl_x",
        "object": "chat.completion",
        "model": MODEL_IDS[OPENAI],
        "choices": [{"index": 0, "message": message, "finish_reason": "length"}],
        "usage": {"prompt_tokens": 10, "completion_tokens": 100},
    }


@pytest.mark.parametrize("with_tool", [False, True], ids=["text", "tool-call"])
def test_ben_001_run_a_cut_off_response_is_its_own_outcome(
    tmp_path: Path, provider: str, with_tool: bool
) -> None:
    # #143's review: a response cut off at max_tokens (Anthropic's
    # `stop_reason: max_tokens`, OpenAI's `finish_reason: length`) ends the
    # attempt as cut off, and no tool call in it is made. `bench report`
    # leaves it out of the shares and counts it.
    from fakes import run_bench

    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:2]
    base = reference_model(chosen)

    def model(talk):
        if chosen[0].prompt in talk.prompt and talk.turns == 0:
            return Raw(200, cut_off_body(provider, with_tool))
        return base(talk)

    run = real_run(tmp_path, model, provider=provider, task_ids=[t.id for t in chosen])
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    records = {r["task_id"]: r for r in run.records()}
    cut = records[chosen[0].id]
    assert cut["harness_error"] and cut["harness_error"].startswith("cut off:"), cut
    assert cut["routing"]["route"] is None, cut["routing"]
    assert cut["burden"]["tool_calls"] == 0, cut["burden"]
    assert records[chosen[1].id]["success"]["passed"] is True
    report = run_bench("report", run.out)
    assert report.code == 0, report.err
    assert "1 attempts left out: a response was cut off at max_tokens" in report.out, report.out


def test_ben_001_run_reaches_a_loopback_provider_without_the_proxy(
    tmp_path: Path, provider: str
) -> None:
    # #143's review: a provider on this machine is never reached through a
    # proxy. The proxies point at a closed port and NO_PROXY is empty, so
    # only a direct connection reaches the fake.
    task = a_task()
    run = real_run(
        tmp_path,
        reference_model([task]),
        provider=provider,
        env={"NO_PROXY": "", "no_proxy": ""},
        task_ids=[task.id],
    )
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    (record,) = run.records()
    assert record["harness_error"] is None, record
    assert record["success"]["passed"] is True
    assert run.fake.model_requests()


def test_ben_001_run_records_an_attempt_whose_files_cannot_be_written(
    tmp_path: Path, provider: str
) -> None:
    # #143's review: an attempt whose raw files cannot be written is still
    # recorded, with its spend and a harness_error that says why, and the
    # round goes on. Here the first attempt's transcript file already exists
    # (raw files are never overwritten), at the path a round with room for
    # both attempts gives it.
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:2]
    ids = [t.id for t in chosen]
    model = reference_model(chosen)
    calibration = real_run(tmp_path / "calibration", model, provider=provider, task_ids=ids)
    assert calibration.done.code == 0, calibration.done.err
    first = {r["task_id"]: r for r in calibration.records()}[chosen[0].id]
    taken = tmp_path / "run" / "results" / first["transcript"]["path"]
    taken.parent.mkdir(parents=True)
    taken.write_text("{}\n")

    run = real_run(tmp_path / "run", model, provider=provider, task_ids=ids)
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    records = {r["task_id"]: r for r in run.records()}
    assert set(records) == set(ids), records.keys()
    bad = records[chosen[0].id]
    assert bad["harness_error"] and "could not be written" in bad["harness_error"], bad
    assert bad["efficiency"]["cost_usd"] > 0, bad["efficiency"]
    assert records[chosen[1].id]["success"]["passed"] is True
    assert taken.read_text() == "{}\n", "a raw file was overwritten"
