"""BEN-001: tries a provider may bill without an answer the harness can count
are counted at their bound (#143's re-verification).

A 200 whose body is not JSON, is not an object, or cannot be read as an
answer, and a request that broke off after it was sent (a reset
mid-response), are billed like any other; a request that never reached the
provider (a refused connection) is not.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx2
import pytest

from callgate_bench.config import Model, RunSettings
from callgate_bench.keys import Key
from callgate_bench.providers import Anthropic, ProviderError


class Meter:
    """A meter that records what it is told."""

    def __init__(self) -> None:
        self.tries = 0
        self.why: list[str] = []

    def before_try(self) -> None:
        self.tries += 1

    def unanswered(self, why: str) -> None:
        self.why.append(why)


def client(answer: Any) -> Anthropic:
    """A client whose every request ``answer`` (a function of the request)
    serves, with one retry and no waiting."""
    http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer), trust_env=False)
    settings = RunSettings(max_retries=1, request_timeout_s=5.0, max_tokens=100)
    model = Model("anthropic", "test-model", base_url="http://127.0.0.1:9")
    return Anthropic(model, Key("sk-test-not-a-key"), settings, http)


def send(answer: Any) -> tuple[Meter, Exception | None]:
    meter = Meter()

    async def go() -> Exception | None:
        try:
            await client(answer).send(b"{}", meter)
        except ProviderError as err:
            return err
        return None

    return meter, asyncio.run(go())


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize(
    ("content", "problem"),
    [
        (b"<html>not json</html>", "not JSON"),
        (b'"a string"', "not an object"),
        (b"[1, 2]", "not an object"),
        (b'{"content": [], "usage": {"input_tokens": NaN}}', "not JSON"),
        (b'{"unexpected": true}', "cannot be read"),
    ],
)
def test_ben_001_an_unreadable_200_is_counted_before_the_error(
    content: bytes, problem: str
) -> None:
    meter, error = send(lambda request: httpx2.Response(200, content=content))
    assert error is not None, "an unreadable 200 is an error"
    assert meter.tries == 1, "a 200 is not retried"
    assert len(meter.why) == 1 and problem in meter.why[0], meter.why


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_a_request_that_broke_off_after_it_was_sent_is_counted() -> None:
    def reset(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.RemoteProtocolError("peer closed the connection mid-response", request=request)

    meter, error = send(reset)
    assert error is not None
    assert meter.tries == 2, "it is retried"
    assert len(meter.why) == 2, meter.why
    assert all("failed after it was sent: RemoteProtocolError" in why for why in meter.why)


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_a_request_that_never_reached_the_provider_is_not_counted() -> None:
    def refused(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ConnectError("connection refused", request=request)

    meter, error = send(refused)
    assert error is not None
    assert meter.tries == 2
    assert meter.why == [], "a request the provider never got cannot be billed"
    assert "could not be sent: ConnectError" in str(error)


@pytest.mark.parametrize(
    ("usage", "input_tokens", "output_tokens"),
    [
        ({"input_tokens": 12, "output_tokens": 3}, 12, 3),
        # The cache counts add to the input; they may be left out.
        (
            {
                "input_tokens": 2,
                "cache_creation_input_tokens": 10,
                "cache_read_input_tokens": 5,
                "output_tokens": 3,
            },
            17,
            3,
        ),
        # No count the harness can use: the run counts the request at its bound.
        ({}, None, None),
        ({"input_tokens": "12", "output_tokens": 3}, None, 3),
        ({"input_tokens": 12, "output_tokens": -1}, 12, None),
        ({"input_tokens": 12, "cache_read_input_tokens": None, "output_tokens": 3}, None, 3),
        # A request always has input: an explicit 0 is no count either.
        ({"input_tokens": 0, "output_tokens": 3}, None, 3),
        ({"input_tokens": True, "output_tokens": 3}, None, 3),
    ],
)
def test_ben_001_usage_the_harness_cannot_count_is_none(
    usage: dict, input_tokens: int | None, output_tokens: int | None
) -> None:
    body = {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": usage}
    answer = client(lambda request: httpx2.Response(500)).read(body)
    assert (answer.input_tokens, answer.output_tokens) == (input_tokens, output_tokens)


@pytest.mark.parametrize("provider", ["anthropic", "openai-compatible"])
def test_ben_001_run_counts_an_explicit_zero_input_at_its_bound(tmp_path, provider: str) -> None:
    # The architect's decision on #143: a response reporting 0 input tokens
    # gives no count the harness can use (a request always has input), so
    # the run counts it at its bound, through the real runner.
    from fakes import ANTHROPIC, MODEL_IDS, Answer, Raw, real_run, render

    from callgate_bench.dogfood import load_tasks
    from callgate_bench.runner import FRAMING_TOKENS

    def zero_input(talk):
        status, headers, body = render(provider, Answer("done"), talk.model, 1)
        if provider == ANTHROPIC:
            body["usage"] = {"input_tokens": 0, "output_tokens": 5}
        else:
            body["usage"] = {"prompt_tokens": 0, "completion_tokens": 5, "total_tokens": 5}
        return Raw(
            status, body, {k: v for k, v in headers.items() if k.lower() != "content-length"}
        )

    task = next(t for t in load_tasks() if t.kind == "single")
    price = {"input_usd_per_mtok": 1000.0, "output_usd_per_mtok": 1.0}
    run = real_run(
        tmp_path,
        zero_input,
        provider=provider,
        budget_usd=1000.0,
        task_ids=[task.id],
        prices={provider: {MODEL_IDS[provider]: price}},
        run={"max_tokens": 100},
    )
    assert "Traceback" not in run.done.err, run.done.err
    (record,) = run.records()
    (request,) = run.fake.model_requests()
    efficiency = record["efficiency"]
    assert efficiency["input_tokens"] == len(request.raw) + FRAMING_TOKENS, efficiency
    assert efficiency["output_tokens"] == 100, efficiency
    responses = [e for e in run.raw(record["transcript"]) if e["kind"] == "response"]
    assert responses[0]["usage_counted_at_bound"] is True, responses[0]
