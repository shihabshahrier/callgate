"""BEN-002 (#233), ruling 3 on #259: LiveMCPBench's judge.

LiveMCPBench grades with a model judge. The runner asks the judge once, at the
end of each attempt, with the request the vendored evaluator builds, and
records the request and the answer in ``<attempt>/judge.json``; ``grade`` reads
only that. So:

- the judge model is pinned in the round config as ``[judge]`` (a model, as
  ``models`` lists them), priced like any model, and covered by
  ``config_hash``; its prompt is the vendored evaluator's, covered by the
  suite's digest;
- ``[<suite>] judge`` in the estimates table gives its tokens per attempt, and
  the plan counts its cost in each judged cell;
- a dry run needs no judge, but a real run of a judged suite without one is
  refused before any call;
- the judge sees the calls the servers received, each as upstream's copilot
  wrote them (``{"server_name", "tool_name", "params"}``) with the tool's
  description from the suite's ``tools.json``, and the model's final answer;
- its request goes through the round's budget like any request, and its usage
  is recorded beside its answer.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx2
import pytest
from fakes import ANTHROPIC, CANARY_KEYS, MODEL_IDS, Answer, FakeProvider, replay
from support import PRICES, base_config, write_round
from test_ben_002_config import estimates

from callgate_bench import runner
from callgate_bench.config import ConfigError, Model, Price, RunSettings, load_config
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS
from callgate_bench.runner import Budget, unrunnable
from callgate_bench.suites import SUITES

SUITE = SUITES["livemcpbench"]
FRONTIER = {"provider": "anthropic", "id": "test-frontier-1"}
OPEN = {"provider": "openrouter", "id": "test-open-1"}


def judged_estimates() -> dict:
    table = estimates()
    table["livemcpbench"] = dict(table["livemcpbench"])
    table["livemcpbench"]["judge"] = {"input_tokens": 4_000, "output_tokens": 300}
    return table


def judged_round(tmp_path: Path, *, judge: dict | None = FRONTIER, **changes) -> Path:
    config = base_config(suites=["mcpmark", "livemcpbench"], conditions=["C2"], **changes)
    if judge is not None:
        config["judge"] = judge
    return write_round(tmp_path, config, estimates=judged_estimates())


# ---- the round config -------------------------------------------------------------------


def test_ben_002_the_judge_is_pinned_in_the_round_config(tmp_path: Path) -> None:
    config = load_config(judged_round(tmp_path / "a"))
    assert (config.judge.provider, config.judge.id) == ("anthropic", "test-frontier-1")
    other = load_config(judged_round(tmp_path / "b", judge=OPEN))
    assert (other.judge.provider, other.judge.id) == ("openrouter", "test-open-1")
    assert config.config_hash != other.config_hash
    none = load_config(judged_round(tmp_path / "c", judge=None))
    assert none.judge is None
    assert none.config_hash not in (config.config_hash, other.config_hash)


def test_ben_002_an_unpriced_judge_is_refused(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="judge"):
        load_config(judged_round(tmp_path, judge={"provider": "anthropic", "id": "no-price"}))


def test_ben_002_a_judged_suite_needs_the_judges_estimate(tmp_path: Path) -> None:
    config = base_config(suites=["livemcpbench"], conditions=["C2"], judge=FRONTIER)
    path = write_round(tmp_path, config, estimates=estimates())
    with pytest.raises(ConfigError, match="judge"):
        load_config(path)


def test_ben_002_a_real_run_of_livemcpbench_needs_a_judge(tmp_path: Path) -> None:
    problems = unrunnable(load_config(judged_round(tmp_path / "none", judge=None)))
    assert any("livemcpbench" in p and "judge" in p for p in problems), problems
    problems = unrunnable(load_config(judged_round(tmp_path / "set")))
    assert not any("judge" in p for p in problems), problems


def test_ben_002_the_plan_counts_the_judges_cost(run_cli, tmp_path: Path) -> None:
    result = run_cli("run", "--dry-run", "--json", judged_round(tmp_path))
    assert result.code == 0, result.err
    planned = result.json()
    assert planned["judge"] == {"provider": "anthropic", "id": "test-frontier-1"}
    price = PRICES["anthropic"]["test-frontier-1"]
    per_attempt = (
        4_000 * price["input_usd_per_mtok"] + 300 * price["output_usd_per_mtok"]
    ) / 1_000_000
    for cell in planned["cells"]:
        if cell["suite"] == "livemcpbench":
            assert cell["judge_cost_usd"] == pytest.approx(cell["attempts"] * per_attempt)
            assert cell["cost_usd"] > cell["judge_cost_usd"] > 0
        else:
            assert cell["judge_cost_usd"] == 0
    assert planned["estimated_cost_usd"] == pytest.approx(
        sum(c["cost_usd"] for c in planned["cells"])
    )


# ---- what the judge sees ------------------------------------------------------------------


def test_ben_002_the_judge_sees_the_calls_the_servers_received() -> None:
    received = [
        {"server": "calculator", "tool": "calculate", "arguments": {"expression": "6*7"}},
        {"server": "Ant-Design-Components", "tool": "nope", "arguments": {}},
    ]
    calls, descriptions = SUITE.judge_inputs(received)
    assert [json.loads(c) for c in calls] == [
        {"server_name": "calculator", "tool_name": "calculate", "params": {"expression": "6*7"}},
        {"server_name": "Ant Design Components", "tool_name": "nope", "params": {}},
    ]
    assert descriptions.startswith("Server: calculator\nTool: calculate\nDescription: ")
    assert "Tool nope not found in server Ant Design Components." in descriptions


# ---- asking it ------------------------------------------------------------------------------


def test_ben_002_the_judge_is_asked_once_and_recorded(tmp_path: Path) -> None:
    task = SUITE.load_tasks()[0]
    received = [{"server": "calculator", "tool": "calculate", "arguments": {"expression": "1"}}]
    verdict = 'Thoughts: The agent did complete every key point.\nStatus: "success"'
    price = Price(input_usd_per_mtok=3.0, output_usd_per_mtok=15.0)
    budget = Budget(limit=5.0)

    async def ask(fake: FakeProvider):
        model = Model(provider=ANTHROPIC, id=MODEL_IDS[ANTHROPIC], base_url=fake.url(ANTHROPIC))
        async with httpx2.AsyncClient(timeout=None, trust_env=False) as http:
            client = CLIENTS[ANTHROPIC](model, Key(CANARY_KEYS[ANTHROPIC]), RunSettings(), http)
            return await runner.judge_attempt(
                client, SUITE, task, "the final answer", received, tmp_path, budget, price
            )

    with FakeProvider(replay(Answer(verdict))) as fake:
        usage = asyncio.run(ask(fake))
        (request,) = fake.model_requests()
    record = json.loads((tmp_path / "judge.json").read_text(encoding="utf-8"))
    assert record["task_id"] == task.id
    assert record["judge_model"] == {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]}
    assert record["answer"] == verdict
    assert record["usage"]["cost_usd"] == pytest.approx(usage.cost_usd)
    assert usage.round_trips == 1 and usage.cost_usd > 0
    assert budget.spent == pytest.approx(usage.cost_usd)
    assert SUITE.grade(task.id, tmp_path) is True
    # The judge got the vendored evaluator's request, with no tools.
    talk = request.conversation
    system, _ = SUITE.judge_prompt()
    assert talk.system == system
    assert task.prompt in talk.prompt and "the final answer" in talk.prompt
    assert '"tool_name": "calculate"' in talk.prompt
    assert talk.tools == []
