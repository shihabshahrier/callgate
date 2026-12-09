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

The results a regrade reads are its own round's (ruling 2 on #259), so each
test makes ``results.jsonl`` that round's run (``of_round``).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx2
import pytest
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
from test_ben_002_report import FRONTIER, record, write

from callgate_bench import runner
from callgate_bench.config import Model, Price, RunSettings, load_config
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS
from callgate_bench.runner import Budget
from callgate_bench.suites import SUITES
from callgate_bench.suites.base import GradeError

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
    return results


def of_round(results: Path, round_path: Path) -> Path:
    """``round_path``, once ``results/results.jsonl`` is that round's run: one
    failed record per judged attempt, of the round's ``config_hash``, that
    cost nothing, so the whole budget is left (rulings 1 and 2 on #259)."""
    config_hash = load_config(round_path).config_hash
    with (results / "results.jsonl").open("w", encoding="utf-8") as out:
        for index, _ in enumerate(sorted((results / "raw").glob("*/judge.json"))):
            row = record("livemcpbench", f"t{index}", "C2", FRONTIER, passed=False)
            row["config_hash"] = config_hash
            row["efficiency"] = dict(row["efficiency"], cost_usd=0.0)
            out.write(json.dumps(row) + "\n")
    return round_path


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
        round_path = of_round(results, regrade_round(tmp_path, fake))
        run = (results / "results.jsonl").read_text(encoding="utf-8")
        done = run_cli("regrade", "--results", results, round_path)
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
    assert (results / "results.jsonl").read_text(encoding="utf-8") == run


def test_ben_002_a_dry_regrade_says_what_it_would_cost(run_cli, tmp_path: Path) -> None:
    results = judged_results(tmp_path)
    with FakeProvider(replay()) as fake:
        done = run_cli(
            "regrade",
            "--dry-run",
            "--results",
            results,
            of_round(results, regrade_round(tmp_path, fake)),
        )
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
            "regrade",
            "--results",
            results,
            of_round(results, regrade_round(tmp_path, fake, budget_usd=0.000001)),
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
        of_round(results, write_round(tmp_path / "round", config, estimates=judged_estimates())),
    )
    assert done.code == 1, done.err
    assert "judge" in done.err, done.err


def test_ben_002_grade_refuses_a_judge_record_of_the_wrong_shape(tmp_path: Path) -> None:
    # `bench report` grades through `grade` too, so a malformed judge.json
    # is a GradeError (a harness_error), never an AttributeError (ruling on
    # the tester's review of c4424f2).
    results = judged_results(tmp_path, attempts=1)
    attempt = results / "raw" / "livemcpbench-attempt-0"
    path = attempt / "judge.json"
    record_ = json.loads(path.read_text(encoding="utf-8"))
    task_id = record_["task_id"]
    assert SUITE.grade(task_id, attempt) is False
    system = record_["messages"][0]
    for messages in (
        [1, "two"],
        [system],
        [system, {"role": "user", "content": "not a list of blocks"}],
        [system, {"role": "user", "content": [{"type": "image"}]}],
        [{"role": "user", "content": system["content"]}, record_["messages"][1]],
    ):
        path.write_text(json.dumps(dict(record_, messages=messages)), encoding="utf-8")
        with pytest.raises(GradeError):
            SUITE.grade(task_id, attempt)
    path.write_text(json.dumps([record_]), encoding="utf-8")
    with pytest.raises(GradeError):
        SUITE.grade(task_id, attempt)


def test_ben_002_a_report_refuses_a_malformed_regrade_line(run_cli, tmp_path: Path) -> None:
    results = tmp_path / "results"
    write(results, [record("livemcpbench", "t0", "C2", FRONTIER, passed=False)])
    (results / "regrade.jsonl").write_text('{"attempt": 1}\n', encoding="utf-8")
    done = run_cli("report", results)
    assert done.code == 1, (done.code, done.err)
    assert "regrade.jsonl: line 1" in done.err, done.err


class Killed(BaseException):
    """The process dying, as far as the regrade can tell."""


def test_ben_002_a_regrade_killed_between_its_log_and_its_record(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # The architect on the tester's review of bc77047 (#259): regrade.jsonl
    # is written and fsynced first. A regrade killed after an attempt's line
    # and before its record leaves judge.json as it was. `bench report`
    # shows the verdict in place and counts the attempt as
    # regrade_incomplete, and the line's cost is spent. A later regrade
    # completes it.
    from callgate_bench import regrade
    from callgate_bench.runner import _raw_name

    results = judged_results(tmp_path, attempts=1)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        round_path = regrade_round(tmp_path, fake)
        config = load_config(round_path)
        # The run's record, and its attempt directory named as the runner
        # names it, which is how the report finds a regrade's line.
        task = SUITE.load_tasks()[0]
        row = record("livemcpbench", task.id, "C2", FRONTIER, passed=False)
        row["config_hash"] = config.config_hash
        row["efficiency"] = dict(row["efficiency"], cost_usd=0.0)
        (results / "results.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
        name = _raw_name("livemcpbench", task.id, "C2", FRONTIER["provider"], FRONTIER["id"], "r0")
        (results / "raw" / "livemcpbench-attempt-0").rename(results / "raw" / name)
        attempt = results / "raw" / name
        before = (attempt / "judge.json").read_bytes()

        def killed(*_: object) -> None:
            raise Killed

        monkeypatch.setattr(regrade, "_replace", killed)
        with pytest.raises(Killed):
            run_cli("regrade", "--results", results, round_path)
        monkeypatch.undo()
        monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])

        (line,) = [
            json.loads(text)
            for text in (results / "regrade.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert (line["passed_before"], line["passed_after"]) == (False, True), line
        assert line["cost_usd"] > 0, line
        # The record was never replaced, nor copied.
        assert (attempt / "judge.json").read_bytes() == before
        assert not (attempt / "judge.1.json").exists()
        assert SUITE.grade(task.id, attempt) is False

        # The report shows the verdict in place, and says the regrade did
        # not take effect.
        as_json = run_cli("report", "--json", results)
        as_text = run_cli("report", results)
        assert as_json.code == 0, as_json.err
        (cell,) = [c for c in json.loads(as_json.out)["cells"] if c["suite"] == "livemcpbench"]
        assert cell["success"]["rate"] == 0.0, cell
        assert cell["regrade_incomplete"] == 1, cell
        assert cell.get("regraded", 0) == 0, cell
        assert "regrade incomplete (1)" in as_text.out, as_text.out
        # Its cost is spent: the log counts, so a crash can only overcount.
        assert regrade.spent_usd(config, results) == pytest.approx(line["cost_usd"])

        # The next regrade names it, judges it again, and takes effect.
        done = run_cli("regrade", "--results", results, round_path)
        assert done.code == 0, done.err
        assert "stopped before its record was written" in done.out, done.out
        assert name in done.out, done.out
    second = json.loads((results / "regrade.jsonl").read_text(encoding="utf-8").splitlines()[1])
    assert SUITE.grade(task.id, attempt) is True
    as_json = run_cli("report", "--json", results)
    (cell,) = [c for c in json.loads(as_json.out)["cells"] if c["suite"] == "livemcpbench"]
    assert cell["success"]["rate"] == 1.0, cell
    assert cell["regraded"] == 1, cell
    assert cell.get("regrade_incomplete", 0) == 0, cell
    assert regrade.spent_usd(config, results) == pytest.approx(
        line["cost_usd"] + second["cost_usd"]
    )
