"""BEN-002 (#12, the architect's pins ruling, 8031904109): each open model
of the sweep runs on its maker's own OpenRouter endpoint, priced at that
endpoint's list price with no caching counted; the three cheap models run
the first 19 tasks of the sweep's seeded list and the two pro models the
first 10; and no request on the OpenAI-compatible path names a
``tool_choice`` other than ``auto``, the only one Z.AI accepts.

The endpoints and their prices were read from OpenRouter's endpoint lists
(``GET /api/v1/models/<id>/endpoints``, no key) at 2026-12-24 11:47:48 UTC.
Each maker's provider slug matches one endpoint of each model it serves
there (Z.AI's is tagged ``z-ai/fp8``), so the pins are the slugs.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import httpx2
import pytest

from callgate_bench.config import Model, RunSettings, load_config, suite_task_ids
from callgate_bench.keys import Key
from callgate_bench.providers import OpenAICompatible

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
OPENROUTER = "https://openrouter.ai/api/v1"

# Each open model: its round, the maker's endpoint it is pinned to, that
# endpoint's input and output prices (USD per million tokens), and how many
# tasks of the seeded list it runs.
PINS: dict[str, tuple[str, tuple[str, ...], float, float, int]] = {
    "qwen/qwen4-35b-a3b": ("sweep-open-qwen", ("alibaba",), 0.06, 0.36, 19),
    "deepseek/deepseek-v4.1-flash-1214": (
        "sweep-open-deepseek-flash",
        ("deepseek",),
        0.15,
        0.60,
        19,
    ),
    "z-ai/glm-5.3-flash": ("sweep-open-glm-flash", ("z-ai",), 0.15, 0.50, 19),
    "z-ai/glm-5.4": ("sweep-open-glm-pro", ("z-ai",), 1.40, 4.40, 10),
    "deepseek/deepseek-v4-pro-0813": ("sweep-open-deepseek-pro", ("deepseek",), 0.66, 1.98, 10),
}


def _round(model_id: str):
    config = load_config(ROUNDS / f"{PINS[model_id][0]}.toml")
    (model,) = config.models
    assert model.id == model_id, (config.name, model.id)
    return config, model


def _seeded() -> list[str]:
    """The sweep's one seeded list of both suites' tasks (rulings 4 and 5
    of 8008871436 on #12)."""
    pairs = [
        (suite, task) for suite in ("mcpmark", "mcp-universe") for task in suite_task_ids(suite)
    ]
    return [task for _, task in random.Random(7).sample(sorted(pairs), len(pairs))]


@pytest.mark.parametrize("model_id", sorted(PINS))
def test_ben_002_each_open_model_runs_on_its_makers_own_endpoint(model_id: str) -> None:
    _, model = _round(model_id)
    assert model.base_url == OPENROUTER
    assert model.upstream == PINS[model_id][1]


@pytest.mark.parametrize("model_id", sorted(PINS))
def test_ben_002_each_open_model_is_priced_at_its_makers_endpoint_with_no_caching_counted(
    model_id: str,
) -> None:
    config, model = _round(model_id)
    _, _, input_usd, output_usd, _ = PINS[model_id]
    price = config.prices[model]
    assert (price.input_usd_per_mtok, price.output_usd_per_mtok) == (input_usd, output_usd)
    # No caching counted: a token the endpoint caches costs what any input
    # token does, written or read, so the count is never below the bill.
    assert price.write_usd_per_mtok == price.read_usd_per_mtok == input_usd


@pytest.mark.parametrize("model_id", sorted(PINS))
def test_ben_002_the_cheap_three_run_the_first_19_tasks_and_the_pro_two_the_first_10(
    model_id: str,
) -> None:
    config, _ = _round(model_id)
    assert list(config.task_ids or ()) == _seeded()[: PINS[model_id][4]]


def _client(model_id: str) -> OpenAICompatible:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError("nothing is sent")

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(refuse), trust_env=False)
    model = Model(
        "openai-compatible",
        model_id,
        base_url=OPENROUTER,
        key="OPENROUTER_API_KEY",
        upstream=PINS[model_id][1],
    )
    return OpenAICompatible(model, Key("sk-not-a-key"), RunSettings(max_tokens=100), http)


TOOLS: list[dict[str, Any]] = [
    {
        "name": "execute_code",
        "description": "Run a script.",
        "inputSchema": {"type": "object", "properties": {"code": {"type": "string"}}},
    }
]


@pytest.mark.parametrize("model_id", ["z-ai/glm-5.3-flash", "z-ai/glm-5.4"])
def test_ben_002_an_openai_compatible_request_names_no_tool_choice_but_auto(model_id: str) -> None:
    """Z.AI accepts only ``tool_choice: auto`` (8031904109 on #12): each
    request of a conversation, the first with tools and one after a tool's
    answer, names none (the API's default with tools is ``auto``) or
    names ``auto``."""
    client = _client(model_id)
    first = client.body("s", [{"role": "user", "content": "go"}], TOOLS)
    assistant = {
        "role": "assistant",
        "content": None,
        "tool_calls": [
            {
                "id": "call_1",
                "type": "function",
                "function": {"name": "execute_code", "arguments": '{"code": "print(1)"}'},
            }
        ],
    }
    answered = {"role": "tool", "tool_call_id": "call_1", "content": "1"}
    after = client.body("s", [{"role": "user", "content": "go"}, assistant, answered], TOOLS)
    for body in (first, after):
        assert body["tools"], body
        assert body.get("tool_choice", "auto") == "auto", body
        assert body["provider"] == {"only": ["z-ai"], "allow_fallbacks": False}


def test_ben_002_a_real_attempt_sends_no_tool_choice_but_auto(tmp_path: Path) -> None:
    """The same through a real attempt (``CALLGATE_BIN``, the fake provider
    on 127.0.0.1): every request the runner sends on the OpenAI-compatible
    path, a tool call's and the final answer's, names no ``tool_choice``
    other than ``auto``."""
    from fakes import OPENAI, real_run, reference_model

    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    run = real_run(tmp_path, reference_model([task]), provider=OPENAI, task_ids=[task.id])
    assert run.done.code == 0, run.done.err
    requests = run.fake.model_requests()
    assert len(requests) >= 2, [r.status for r in requests]
    for request in requests:
        assert request.path == "/v1/chat/completions"
        assert request.body.get("tool_choice", "auto") == "auto", request.body
