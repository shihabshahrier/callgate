"""BEN-002 (#233), ruling 3 on #259: ``bench regrade``.

``bench regrade`` is the only way to judge a round's attempts again. It costs
money, so it runs within the round config's budget and with the owner's
approval (O15); a dry run says what it would cost first.

``bench regrade [--dry-run] --results DIR ROUND``:

- finds every judged attempt in ``DIR`` (``raw/<attempt>/judge.json``) and
  sends its recorded request, unchanged, to ``ROUND``'s ``[judge]``;
- keeps the previous record as ``judge.<n>.json`` (1, 2, ...) and writes the
  new answer to ``judge.json``, which the suite's ``grade`` reads;
- appends one line per attempt to ``DIR/regrade.jsonl``: the attempt, the
  task, the verdict before and after, the judge and the cost; it never
  changes ``results.jsonl``;
- refuses, before any request, a round with no ``[judge]`` (exit 1) and one
  whose estimate, the judge's tokens per attempt times the attempts, is over
  ``budget_usd`` (exit 3); it stops before a request that could pass the
  budget (exit 5).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx2
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    Answer,
    FakeProvider,
    replay,
)
from support import base_config, write_round
from test_ben_002_judge import judged_estimates

from callgate_bench import runner
from callgate_bench.config import Model, Price, RunSettings
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS
from callgate_bench.runner import Budget
from callgate_bench.suites import SUITES

SUITE = SUITES["livemcpbench"]
FAILURE = 'Thoughts: The agent did not complete every key point.\nStatus: "failure"'
SUCCESS = 'Thoughts: The agent did complete every key point.\nStatus: "success"'


def judged_results(tmp_path: Path, attempts: int = 2) -> Path:
    """A results directory whose attempts the judge answered `failure`."""
    results = tmp_path / "results"
    tasks = SUITE.load_tasks()[:attempts]
    received = [{"server": "calculator", "tool": "calculate", "arguments": {"expression": "1"}}]

    async def judge(fake: FakeProvider) -> None:
        model = Model(provider=ANTHROPIC, id=MODEL_IDS[ANTHROPIC], base_url=fake.url(ANTHROPIC))
        async with httpx2.AsyncClient(timeout=None, trust_env=False) as http:
            client = CLIENTS[ANTHROPIC](model, Key(CANARY_KEYS[ANTHROPIC]), RunSettings(), http)
            for index, task in enumerate(tasks):
                attempt = results / "raw" / f"livemcpbench-attempt-{index}"
                attempt.mkdir(parents=True)
                await runner.judge_attempt(
                    client,
                    SUITE,
                    task,
                    f"answer {index}",
                    received,
                    attempt,
                    Budget(limit=5.0),
                    Price(input_usd_per_mtok=3.0, output_usd_per_mtok=15.0),
                )

    with FakeProvider(replay(*[Answer(FAILURE)] * attempts)) as fake:
        asyncio.run(judge(fake))
    (results / "results.jsonl").write_text('{"kept": "as it is"}\n', encoding="utf-8")
    return results


def regrade_round(tmp_path: Path, fake: FakeProvider | None, **changes) -> Path:
    judge = {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]}
    if fake is not None:
        judge["base_url"] = fake.url(ANTHROPIC)
    config = base_config(suites=["livemcpbench"], conditions=["C2"], judge=judge, **changes)
    return write_round(tmp_path / "round", config, estimates=judged_estimates())


def test_ben_002_regrade_asks_the_judge_again_and_keeps_the_old_answer(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    results = judged_results(tmp_path)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        done = run_cli("regrade", "--results", results, regrade_round(tmp_path, fake))
        requests = fake.model_requests()
    assert done.code == 0, done.err
    assert len(requests) == 2
    lines = [
        json.loads(line)
        for line in (results / "regrade.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert sorted(line["attempt"] for line in lines) == [
        "livemcpbench-attempt-0",
        "livemcpbench-attempt-1",
    ]
    for line in lines:
        attempt = results / "raw" / line["attempt"]
        assert (line["passed_before"], line["passed_after"]) == (False, True), line
        assert line["judge_model"] == {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC]}
        assert line["cost_usd"] > 0
        old = json.loads((attempt / "judge.1.json").read_text(encoding="utf-8"))
        new = json.loads((attempt / "judge.json").read_text(encoding="utf-8"))
        assert (old["answer"], new["answer"]) == (FAILURE, SUCCESS)
        # The same request, sent again unchanged.
        assert new["messages"] == old["messages"]
        assert SUITE.grade(line["task_id"], attempt) is True
    assert (results / "results.jsonl").read_text(encoding="utf-8") == '{"kept": "as it is"}\n'


def test_ben_002_a_dry_regrade_says_what_it_would_cost(run_cli, tmp_path: Path) -> None:
    results = judged_results(tmp_path)
    with FakeProvider(replay()) as fake:
        done = run_cli("regrade", "--dry-run", "--results", results, regrade_round(tmp_path, fake))
        requests = fake.model_requests()
    assert done.code == 0, done.err
    assert requests == []
    assert "2 judged attempts" in done.out and "$" in done.out, done.out
    assert not (results / "regrade.jsonl").exists()


def test_ben_002_a_regrade_over_budget_is_refused(run_cli, tmp_path: Path, monkeypatch) -> None:
    results = judged_results(tmp_path)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay()) as fake:
        done = run_cli(
            "regrade", "--results", results, regrade_round(tmp_path, fake, budget_usd=0.000001)
        )
        requests = fake.model_requests()
    assert done.code == 3, done.err
    assert requests == []
    assert not (results / "regrade.jsonl").exists()
    assert not list(results.rglob("judge.1.json"))


def test_ben_002_a_regrade_needs_a_judge(run_cli, tmp_path: Path) -> None:
    results = judged_results(tmp_path)
    config = base_config(suites=["livemcpbench"], conditions=["C2"])
    done = run_cli(
        "regrade",
        "--results",
        results,
        write_round(tmp_path / "round", config, estimates=judged_estimates()),
    )
    assert done.code == 1, done.err
    assert "judge" in done.err, done.err
