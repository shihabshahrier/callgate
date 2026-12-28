"""BEN-001: the money findings of the architect's review of #450 at
``ab1b49b3`` (M1 to M9), each pinned before its fix.

- M1: one paid process per ledger, by an exclusive lock beside it.
- M2: a round's spent starts from the ledger's lines for that round.
- M3: the judge's tokens and cost are in the record, and `ledger add`
  counts them and `regrade.jsonl`'s.
- M4: OpenRouter: the round names the upstream providers it allows, the
  request pins them, the answer's reported cost and model are read; the
  charge is the larger cost; a model not asked for stops the round.
- M5: a billed model whose requests are cached has cache prices.
- M6: a billed model's prices are above zero; totals and caps are finite.
- M7: a 200 that ``read`` cannot handle is charged.
- M8: a judge's budget stop ends the attempt as a model's does.
- M9: the ledger lives where ``keys.env`` does; files open with
  ``O_NOFOLLOW``.
"""

from __future__ import annotations

import json
import math
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

import httpx2
import pytest
from support import ESTIMATES, base_config, write_round
from test_ben_001_ledger import (
    KEY,
    MODEL,
    home,
    ledger_lines,
    ledger_path,
    other_home,
    paid_round,
    write_ledger,
)

from callgate_bench.config import ConfigError, Model, RunSettings, load_config
from callgate_bench.keys import Key
from callgate_bench.providers import Anthropic, OpenAICompatible, ProviderError

OPENROUTER = "https://openrouter.ai/api/v1"

# ---- M1: one paid process per ledger -------------------------------------------------------

HOLDER = """
import sys, time
from callgate_bench.ledger import Ledger
with Ledger.here().hold("a test holding the ledger"):
    print("held", flush=True)
    time.sleep(120)
"""


def _hold(env: dict[str, str] | None = None) -> subprocess.Popen:
    process = subprocess.Popen(
        [sys.executable, "-c", HOLDER],
        stdout=subprocess.PIPE,
        env={**os.environ, **(env or {})},
        text=True,
    )
    assert process.stdout is not None
    assert process.stdout.readline().strip() == "held"
    return process


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_a_second_paid_process_on_one_ledger_sends_nothing(tmp_path: Path) -> None:
    write_ledger(home(), 0.0)
    holder = _hold()
    try:
        done, _, requests, _ = paid_round(tmp_path / "second", "second", total=100.0)
        assert done.code != 0, f"exit {done.code}: a second paid process ran"
        assert str(holder.pid) in done.err, done.err
        assert requests == [], "the second process sent a request"
    finally:
        holder.kill()
        holder.wait()
    # The holder killed, its lock went with it.
    again, _, sent, _ = paid_round(tmp_path / "after", "after", total=100.0)
    assert again.code == 0, again.err
    assert sent, "nothing ran once the holder was gone"


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_ledger_add_takes_the_lock_too(tmp_path: Path) -> None:
    from test_ben_001_ledger import paid_round as run

    env = other_home(tmp_path / "elsewhere")
    from fakes import run_bench

    assert run_bench("ledger", "init", env=env).code == 0
    done, out, _, _ = run(tmp_path / "run", "elsewhere", total=100.0, env=env)
    assert done.code == 0, done.err
    write_ledger(home(), 0.0)
    holder = _hold()
    try:
        added = run_bench("ledger", "add", "--from", out)
        assert added.code != 0 and str(holder.pid) in added.err, added.err
    finally:
        holder.kill()
        holder.wait()
    assert len(ledger_lines(home())) == 1, "ledger add wrote past a held lock"


# ---- M2: the round's cap counts what the ledger says it spent ------------------------------


def test_ben_001_a_round_at_its_cap_in_the_ledger_sends_nothing_again(tmp_path: Path) -> None:
    write_ledger(home(), 0.40, round_name="capped")
    for results in ("same", "new"):
        done, _, requests, _ = paid_round(tmp_path / results, "capped", total=100.0, cap=0.40)
        assert requests == [], f"{results}: a round at its cap sent again"
        assert done.code in (3, 5), f"exit {done.code}\n{done.err}"


# ---- M3: the judge's cost is the attempt's too ---------------------------------------------


def test_ben_001_the_record_carries_the_judges_tokens_and_cost(tmp_path: Path) -> None:
    from callgate_bench import runner

    attempt = runner.Attempt()
    attempt.usage.cost_usd = 0.25
    attempt.judge_usage = runner.Usage(
        input_tokens=1_000, output_tokens=50, round_trips=1, cost_usd=0.01
    )
    efficiency = runner.efficiency(attempt, latency_ms=12)
    assert efficiency["judge_input_tokens"] == 1_000
    assert efficiency["judge_output_tokens"] == 50
    assert efficiency["judge_cost_usd"] == pytest.approx(0.01)
    assert efficiency["cost_usd"] == pytest.approx(0.25)


def test_ben_001_ledger_add_counts_the_judge_and_the_regrades(tmp_path: Path) -> None:
    from fakes import results as read_results
    from fakes import run_bench

    env = other_home(tmp_path / "elsewhere")
    assert run_bench("ledger", "init", env=env).code == 0
    done, out, _, _ = paid_round(tmp_path / "run", "judged", total=100.0, env=env)
    assert done.code == 0, done.err
    records = read_results(out)
    # As a judged round's records hold them: the judge's cost beside the
    # model's, the judge in the manifest, and a regrade's cost.
    lines = []
    for record in records:
        record["efficiency"].update(
            judge_input_tokens=100, judge_output_tokens=10, judge_cost_usd=0.002
        )
        lines.append(json.dumps(record))
    (out / "results.jsonl").write_text("\n".join(lines) + "\n")
    manifest = json.loads((out / "manifest.json").read_text())
    manifest["judge"] = {"provider": "anthropic", "id": "test-judge-1", "key": KEY}
    (out / "manifest.json").write_text(json.dumps(manifest))
    regrade = {
        "attempt": records[0]["transcript"]["path"],
        "previous": "judge.1.json",
        "judge_model": {"provider": "anthropic", "id": "test-judge-1"},
        "cost_usd": 0.005,
    }
    (out / "regrade.jsonl").write_text(json.dumps(regrade) + "\n")

    added = run_bench("ledger", "add", "--from", out)
    assert added.code == 0, added.err
    spent = sum(line["cost_usd"] for line in ledger_lines(home()))
    model = sum(r["efficiency"]["cost_usd"] for r in records)
    assert spent == pytest.approx(model + 0.002 * len(records) + 0.005), spent


# ---- M4: OpenRouter -------------------------------------------------------------------------


def _openrouter_round(tmp_path: Path, upstream: Any) -> Path:
    model: dict[str, Any] = {
        "provider": "openai-compatible",
        "id": "deepseek/deepseek-v3.2",
        "base_url": OPENROUTER,
        "key": "OPENROUTER_API_KEY",
    }
    if upstream is not None:
        model["upstream"] = upstream
    prices = {
        "openai-compatible": {
            "deepseek/deepseek-v3.2": {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6}
        }
    }
    return write_round(tmp_path, base_config(models=[model]), prices=prices, estimates=ESTIMATES)


def test_ben_001_an_openrouter_model_names_its_upstream_providers(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="upstream"):
        load_config(_openrouter_round(tmp_path / "none", None))
    for bad in ("all", [], ["deepinfra", 7]):
        with pytest.raises(ConfigError, match="upstream"):
            load_config(_openrouter_round(tmp_path / f"bad-{bad!r}", bad))
    named = load_config(_openrouter_round(tmp_path / "named", ["deepinfra"]))
    assert named.models[0].upstream == ("deepinfra",)
    anyone = load_config(_openrouter_round(tmp_path / "any", "any"))
    assert anyone.models[0].upstream == "any"


def _openai(upstream: Any = ("deepinfra",)) -> OpenAICompatible:
    def refuse(request: httpx2.Request) -> httpx2.Response:
        raise AssertionError("nothing is sent")

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(refuse), trust_env=False)
    model = Model(
        "openai-compatible",
        "deepseek/deepseek-v3.2",
        base_url=OPENROUTER,
        key="OPENROUTER_API_KEY",
        upstream=upstream,
    )
    return OpenAICompatible(model, Key("sk-not-a-key"), RunSettings(max_tokens=100), http)


def test_ben_001_an_openrouter_request_pins_its_upstream_providers() -> None:
    body = _openai().body("s", [{"role": "user", "content": "go"}], [])
    assert body["provider"] == {"only": ["deepinfra"], "allow_fallbacks": False}
    assert "provider" not in _openai("any").body("s", [{"role": "user", "content": "go"}], [])


def _openai_answer(**fields: Any) -> dict[str, Any]:
    body = {
        "model": "deepseek/deepseek-v3.2",
        "provider": "DeepInfra",
        "choices": [{"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1_000, "completion_tokens": 10, "cost": 0.0042},
    }
    body.update(fields)
    return body


def test_ben_001_an_openrouter_answers_cost_and_model_are_read() -> None:
    answer = _openai().read(_openai_answer())
    assert answer.reported_cost_usd == pytest.approx(0.0042)
    assert answer.served_model == "deepseek/deepseek-v3.2"
    assert answer.served_by == "DeepInfra"
    other = _openai().read(_openai_answer(model="deepseek/deepseek-v3.1"))
    assert other.served_model == "deepseek/deepseek-v3.1"


def test_ben_001_the_charge_is_the_larger_of_the_two_costs() -> None:
    from callgate_bench.runner import charged_usd

    assert charged_usd(0.003, 0.0042) == pytest.approx(0.0042)
    assert charged_usd(0.005, 0.0042) == pytest.approx(0.005)
    assert charged_usd(0.005, None) == pytest.approx(0.005)


def test_ben_001_a_model_not_asked_for_stops_the_round() -> None:
    from callgate_bench.runner import BudgetStop, ModelMismatch, check_served

    assert issubclass(ModelMismatch, BudgetStop)
    check_served(_openai().model, _openai().read(_openai_answer()))
    with pytest.raises(ModelMismatch, match=r"deepseek/deepseek-v3\.1"):
        check_served(
            _openai().model, _openai().read(_openai_answer(model="deepseek/deepseek-v3.1"))
        )


# ---- M5 and M6: prices -----------------------------------------------------------------------


def _anthropic_round(tmp_path: Path, price: dict[str, Any]) -> Path:
    model = {"provider": "anthropic", "id": "test-frontier-1"}
    return write_round(
        tmp_path,
        base_config(models=[model], suites=["mcpmark"], conditions=["C1"]),
        prices={"anthropic": {"test-frontier-1": price}},
        estimates=ESTIMATES,
    )


def test_ben_001_a_billed_cached_model_without_cache_prices_is_refused(
    run_cli, tmp_path: Path
) -> None:
    path = _anthropic_round(tmp_path, {"input_usd_per_mtok": 2.0, "output_usd_per_mtok": 10.0})
    refused = run_cli("run", "--results", tmp_path / "out", path)
    assert refused.code == 1, f"exit {refused.code}: {refused.err}"
    assert "cache_read_usd_per_mtok" in refused.err, refused.err
    dry = run_cli("run", "--dry-run", path)
    assert "cache" in dry.out + dry.err, dry.out


@pytest.mark.parametrize("key", ["input_usd_per_mtok", "output_usd_per_mtok"])
def test_ben_001_a_billed_model_priced_at_zero_is_refused(tmp_path: Path, key: str) -> None:
    price = {
        "input_usd_per_mtok": 2.0,
        "output_usd_per_mtok": 10.0,
        "cache_write_usd_per_mtok": 2.5,
        "cache_read_usd_per_mtok": 0.1,
        key: 0.0,
    }
    with pytest.raises(ConfigError, match=key):
        load_config(_anthropic_round(tmp_path, price))


@pytest.mark.parametrize("total", ["inf", "nan"])
def test_ben_001_a_total_that_is_not_finite_is_refused(tmp_path: Path, total: str) -> None:
    from callgate_bench.ledger import LedgerError, read_caps

    path = tmp_path / "caps.toml"
    path.write_text(f"{KEY} = {total}\n")
    with pytest.raises(LedgerError, match=KEY):
        read_caps(path)


def test_ben_001_the_committed_round_prices_hold_cache_prices() -> None:
    import tomllib

    prices = tomllib.loads((Path(__file__).parent.parent / "rounds" / "prices.toml").read_text())
    for model, price in prices["anthropic"].items():
        for key in ("cache_write_usd_per_mtok", "cache_read_usd_per_mtok"):
            assert key in price and price[key] > 0, (model, key)


# ---- M7: a 200 that read cannot handle is charged -------------------------------------------


class _Meter:
    def __init__(self) -> None:
        self.unanswered_tries: list[str] = []

    def before_try(self) -> None:
        pass

    def unanswered(self, why: str) -> None:
        self.unanswered_tries.append(why)


def _sent(client_kind: type, provider: str, body: Any) -> tuple[_Meter, Exception | None]:
    def answer(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, content=json.dumps(body).encode())

    http = httpx2.AsyncClient(transport=httpx2.MockTransport(answer), trust_env=False)
    model = Model(provider, "test-model", base_url="http://127.0.0.1:9", key="K")
    client = client_kind(model, Key("sk-not-a-key"), RunSettings(max_retries=0), http)
    meter = _Meter()
    import asyncio

    try:
        asyncio.run(client.send(b"{}", meter))
    except ProviderError as err:
        return meter, err
    return meter, None


def test_ben_001_a_tool_calls_value_read_cannot_iterate_is_charged() -> None:
    body = _openai_answer()
    body["choices"][0]["message"]["tool_calls"] = 7
    meter, error = _sent(OpenAICompatible, "openai-compatible", body)
    assert isinstance(error, ProviderError), error
    assert meter.unanswered_tries, "a 200 left no charge"


def test_ben_001_no_200_body_leaves_a_request_uncharged() -> None:
    rng = random.Random(450)

    def anything(depth: int = 0) -> Any:
        kind = rng.randrange(7 if depth < 3 else 4)
        if kind == 0:
            return None
        if kind == 1:
            return rng.choice([True, False, 0, -1, 7, 1.5, math.pi])
        if kind == 2:
            return rng.choice(["", "x", "tool_use", "end_turn", "max_tokens"])
        if kind == 3:
            return rng.randrange(10**6)
        if kind == 4:
            return [anything(depth + 1) for _ in range(rng.randrange(3))]
        keys = [
            "content",
            "choices",
            "message",
            "usage",
            "tool_calls",
            "type",
            "input",
            "stop_reason",
            "input_tokens",
            "output_tokens",
            "prompt_tokens",
            "id",
            "name",
        ]
        return {rng.choice(keys): anything(depth + 1) for _ in range(rng.randrange(4))}

    for _ in range(300):
        body = {
            k: anything()
            for k in rng.sample(
                ["content", "choices", "usage", "stop_reason", "model", "provider"], 3
            )
        }
        for kind, provider in ((Anthropic, "anthropic"), (OpenAICompatible, "openai-compatible")):
            meter, error = _sent(kind, provider, body)
            if error is not None:
                assert meter.unanswered_tries, (provider, body, error)


# ---- M8: a judge's budget stop ---------------------------------------------------------------


def test_ben_001_a_judges_budget_stop_ends_the_attempt_as_a_models_does() -> None:
    import asyncio

    from callgate_bench import runner

    attempt = runner.Attempt()

    async def stopped(*args, **kwargs):
        raise runner.BudgetStop("stopped at the budget: the judge's key")

    problems: list[str] = []
    asyncio.run(runner.judged(stopped, attempt, problems.append))
    assert attempt.stopped is True
    assert attempt.harness_error and "judge" in attempt.harness_error, attempt.harness_error


# ---- M9: the ledger's place and its files ----------------------------------------------------


def test_ben_001_the_ledger_is_where_keys_env_is_whatever_xdg_says(monkeypatch, tmp_path) -> None:
    from callgate_bench.keys import keys_file
    from callgate_bench.ledger import ledger_path as where

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "elsewhere"))
    assert where().parent == keys_file().parent


def test_ben_001_a_ledger_that_is_a_link_is_refused(tmp_path: Path) -> None:
    from callgate_bench.ledger import Ledger, LedgerError

    write_ledger(home(), 1.0)
    real = ledger_path(home())
    target = tmp_path / "elsewhere.jsonl"
    target.write_text(real.read_text())
    target.chmod(0o600)
    real.unlink()
    real.symlink_to(target)
    with pytest.raises(LedgerError):
        Ledger.here().charge("r", KEY, MODEL, 0.1)
    assert target.read_text().count("\n") == 1, "a write followed the link"
