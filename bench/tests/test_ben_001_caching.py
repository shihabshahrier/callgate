"""BEN-001: prompt caching (item 1 of the architect's list on #12).

The Anthropic provider marks each model request's stable prefix (its tools,
system line and task) for caching, and lets the provider cache the growing
conversation after it, as the provider's prompt caching documentation
describes it: one explicit ``cache_control`` breakpoint on the task's last
block, and the top-level ``cache_control`` for the tail. A judge's request,
one question asked once, is not marked: a write it never reads would only
cost more.

The tokens a response says were written to or read from the cache are
counted apart from the rest of its input, priced at ``prices.toml``'s
``cache_write_usd_per_mtok`` and ``cache_read_usd_per_mtok``, and recorded in
the record's ``efficiency``. A model with no cache prices is charged what a
cache never costs less than: a write at 1.25 times its input price (the
five-minute write, the only one the harness asks for), a read at its input
price. An openai-compatible provider caches by itself where it does;
``prompt_tokens_details.cached_tokens`` counts as read. The estimates table
may say how much of an attempt's input is written and read.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx2
import pytest
from support import ESTIMATES, base_config, write_round

from callgate_bench.config import ConfigError, Model, Price, RunSettings, load_config
from callgate_bench.keys import Key
from callgate_bench.providers import Anthropic, OpenAICompatible

EPHEMERAL = {"type": "ephemeral"}
TOOLS = [
    {"name": "execute_code", "description": "Runs a script.", "inputSchema": {"type": "object"}}
]


def _client(kind: type, provider: str) -> Any:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError("no request is sent in these tests")

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(refuse), trust_env=False)
    settings = RunSettings(max_retries=0, request_timeout_s=5.0, max_tokens=100)
    model = Model(provider, "test-model", base_url="http://127.0.0.1:9")
    return kind(model, Key("sk-test-not-a-key"), settings, http)


def anthropic() -> Anthropic:
    return _client(Anthropic, "anthropic")


def openai() -> OpenAICompatible:
    return _client(OpenAICompatible, "openai-compatible")


def _markers(value: Any) -> list[str]:
    """The JSON paths of every ``cache_control`` in ``value``."""
    found: list[str] = []

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if key == "cache_control":
                    found.append(path or "$")
                walk(child, f"{path}.{key}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{path}[{index}]")

    walk(value, "")
    return found


# --- the request ------------------------------------------------------------------------


def test_ben_001_a_model_request_marks_its_task_and_caches_its_tail() -> None:
    client = anthropic()
    messages = client.start("You run scripts.", "List the repositories.")
    messages += [
        {"role": "assistant", "content": [{"type": "text", "text": "ok"}]},
        {"role": "user", "content": [{"type": "text", "text": "and then?"}]},
    ]
    body = client.body("You run scripts.", messages, TOOLS)
    # One explicit breakpoint, on the task's last block: tools, system and
    # task are one cached prefix. The top level caches what follows.
    assert sorted(_markers(body)) == ["$", ".messages[0].content[0]"], _markers(body)
    assert body["cache_control"] == EPHEMERAL
    assert body["messages"][0]["content"][-1] == {
        "type": "text",
        "text": "List the repositories.",
        "cache_control": EPHEMERAL,
    }
    # The rest of the conversation is sent as it is.
    assert body["messages"][1:] == messages[1:]


def test_ben_001_marking_leaves_the_conversation_as_it_was() -> None:
    client = anthropic()
    messages = client.start("", "List the repositories.")
    kept = json.loads(json.dumps(messages))
    client.body("", messages, TOOLS)
    client.body("", messages, TOOLS)
    assert messages == kept, "the body changed the conversation it was given"


def test_ben_001_the_first_request_and_every_later_one_share_the_marked_prefix() -> None:
    # The cached prefix is byte-equal from request to request: what the
    # first one writes, the next ones read.
    client = anthropic()
    messages = client.start("You run scripts.", "List the repositories.")
    first = client.body("You run scripts.", messages, TOOLS)
    messages += [
        {"role": "assistant", "content": [{"type": "text", "text": "ok"}]},
        {"role": "user", "content": [{"type": "text", "text": "go on"}]},
    ]
    later = client.body("You run scripts.", messages, TOOLS)
    for key in ("model", "system", "tools"):
        assert first[key] == later[key], key
    assert first["messages"][0] == later["messages"][0]


def test_ben_001_a_judge_request_is_not_marked() -> None:
    client = anthropic()
    body = client.body("", client.start("", "Grade this answer."), [])
    assert _markers(body) == [], body


def test_ben_001_an_openai_compatible_request_is_not_marked() -> None:
    client = openai()
    body = client.body("You run scripts.", client.start("You run scripts.", "Go."), TOOLS)
    assert _markers(body) == [], body


# --- the response -----------------------------------------------------------------------


def _anthropic_answer(usage: dict[str, Any]) -> Any:
    return anthropic().read(
        {
            "content": [{"type": "text", "text": "done"}],
            "stop_reason": "end_turn",
            "usage": usage,
        }
    )


def test_ben_001_cache_writes_and_reads_are_counted_apart() -> None:
    answer = _anthropic_answer(
        {
            "input_tokens": 100,
            "cache_creation_input_tokens": 1_000,
            "cache_read_input_tokens": 5_000,
            "output_tokens": 50,
        }
    )
    # The request's whole input, and the parts of it the cache wrote and read.
    assert answer.input_tokens == 6_100
    assert answer.cache_write_tokens == 1_000
    assert answer.cache_read_tokens == 5_000
    assert answer.output_tokens == 50


def test_ben_001_a_response_with_no_cache_counts_has_none() -> None:
    answer = _anthropic_answer({"input_tokens": 100, "output_tokens": 50})
    assert (answer.input_tokens, answer.cache_write_tokens, answer.cache_read_tokens) == (
        100,
        0,
        0,
    )


def test_ben_001_openai_compatible_cached_tokens_count_as_read() -> None:
    answer = openai().read(
        {
            "choices": [
                {"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}
            ],
            "usage": {
                "prompt_tokens": 6_000,
                "completion_tokens": 50,
                "prompt_tokens_details": {"cached_tokens": 5_000},
            },
        }
    )
    assert (answer.input_tokens, answer.cache_write_tokens, answer.cache_read_tokens) == (
        6_000,
        0,
        5_000,
    )


@pytest.mark.parametrize("cached", [-1, "5000", 7_000, True])
def test_ben_001_a_cache_count_that_cannot_be_right_is_not_used(cached: Any) -> None:
    # Not a count, or more than the whole input: the usage is not one the
    # harness can use, so the request counts at its bound (#143).
    answer = openai().read(
        {
            "choices": [
                {"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}
            ],
            "usage": {
                "prompt_tokens": 6_000,
                "completion_tokens": 50,
                "prompt_tokens_details": {"cached_tokens": cached},
            },
        }
    )
    assert answer.input_tokens is None


# --- the price --------------------------------------------------------------------------


def test_ben_001_cached_tokens_are_priced_at_the_cache_prices() -> None:
    price = Price(
        input_usd_per_mtok=3.0,
        output_usd_per_mtok=15.0,
        cache_write_usd_per_mtok=3.75,
        cache_read_usd_per_mtok=0.3,
    )
    cost = price.cost_usd(
        input_tokens=6_100, output_tokens=50, cache_write_tokens=1_000, cache_read_tokens=5_000
    )
    assert cost == pytest.approx((100 * 3.0 + 1_000 * 3.75 + 5_000 * 0.3 + 50 * 15.0) / 1e6)


def test_ben_001_without_cache_prices_a_cache_never_costs_less_than_charged() -> None:
    price = Price(input_usd_per_mtok=3.0, output_usd_per_mtok=15.0)
    cost = price.cost_usd(
        input_tokens=6_100, output_tokens=50, cache_write_tokens=1_000, cache_read_tokens=5_000
    )
    assert cost == pytest.approx((100 * 3.0 + 1_000 * 3.75 + 5_000 * 3.0 + 50 * 15.0) / 1e6)
    # A request's worst case is its whole input written.
    assert price.worst_input_usd_per_mtok == pytest.approx(3.75)


def _prices(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "anthropic": {"test-frontier-1": entry},
        "openrouter": {"test-open-1": {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6}},
    }


def test_ben_001_the_price_table_takes_cache_prices(tmp_path: Path) -> None:
    entry = {
        "input_usd_per_mtok": 3.0,
        "output_usd_per_mtok": 15.0,
        "cache_write_usd_per_mtok": 3.75,
        "cache_read_usd_per_mtok": 0.3,
    }
    config = load_config(write_round(tmp_path, base_config(), prices=_prices(entry)))
    (price,) = [p for m, p in config.prices.items() if m.id == "test-frontier-1"]
    assert (price.cache_write_usd_per_mtok, price.cache_read_usd_per_mtok) == (3.75, 0.3)


@pytest.mark.parametrize("key", ["cache_write_usd_per_mtok", "cache_read_usd_per_mtok"])
@pytest.mark.parametrize("value", [-1, "0.3", True])
def test_ben_001_a_cache_price_that_is_not_a_price_is_refused(
    tmp_path: Path, key: str, value: Any
) -> None:
    entry = {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0, key: value}
    with pytest.raises(ConfigError, match=key):
        load_config(write_round(tmp_path, base_config(), prices=_prices(entry)))


def test_ben_001_the_cache_prices_are_in_the_hash(tmp_path: Path) -> None:
    def hashed(name: str, read: float) -> str:
        entry = {
            "input_usd_per_mtok": 3.0,
            "output_usd_per_mtok": 15.0,
            "cache_read_usd_per_mtok": read,
        }
        path = write_round(tmp_path / name, base_config(), prices=_prices(entry))
        return load_config(path).config_hash

    assert hashed("a", 0.3) != hashed("b", 0.25)


# --- the estimate -----------------------------------------------------------------------


def _estimates(**cache: int) -> dict[str, Any]:
    table = json.loads(json.dumps(ESTIMATES))
    for entry in table.values():
        for numbers in entry.values():
            if isinstance(numbers, dict):
                numbers.update(cache)
    return table


def test_ben_001_the_plan_prices_an_estimates_cached_input(run_cli, tmp_path: Path) -> None:
    entry = {
        "input_usd_per_mtok": 3.0,
        "output_usd_per_mtok": 15.0,
        "cache_write_usd_per_mtok": 3.75,
        "cache_read_usd_per_mtok": 0.3,
    }
    config = base_config(models=[{"provider": "anthropic", "id": "test-frontier-1"}])

    def planned(name: str, **cache: int) -> dict[str, Any]:
        path = write_round(
            tmp_path / name, config, prices=_prices(entry), estimates=_estimates(**cache)
        )
        result = run_cli("run", "--dry-run", "--json", path)
        assert result.code == 0, result.err
        return result.json()

    plain = planned("plain")
    cached = planned("cached", cache_write_tokens=0, cache_read_tokens=0)
    assert cached["estimated_cost_usd"] == pytest.approx(plain["estimated_cost_usd"])
    cell = plain["cells"][0]
    reads = planned("reads", cache_read_tokens=min(1_000, cell["input_tokens"] // cell["attempts"]))
    read_cell = reads["cells"][0]
    assert read_cell["cache_read_tokens"] == read_cell["attempts"] * min(
        1_000, cell["input_tokens"] // cell["attempts"]
    )
    assert reads["estimated_cost_usd"] < plain["estimated_cost_usd"]


def test_ben_001_an_estimate_caching_more_than_its_input_is_refused(tmp_path: Path) -> None:
    first = next(iter(ESTIMATES.values()))
    numbers = next(v for v in first.values() if isinstance(v, dict))
    table = _estimates(cache_read_tokens=numbers["input_tokens"] + 1)
    with pytest.raises(ConfigError, match="cache"):
        load_config(write_round(tmp_path, base_config(), estimates=table))
