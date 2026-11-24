"""``bench regrade`` (BEN-002, ruling 3 on #259): the only way to judge a
round's judged attempts again.

Each attempt the judge graded (``raw/<attempt>/judge.json``) has its recorded
request sent again, unchanged, to the round's ``[judge]``, through the
round's budget. The previous record is kept as ``judge.<n>.json``, the new
answer goes to ``judge.json``, which the suite's ``grade`` reads, and one line
per attempt goes to ``regrade.jsonl``: the attempt, the task, the verdict
before and after, the judge and the cost. ``results.jsonl`` is never changed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2

from callgate_bench.config import RoundConfig
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS
from callgate_bench.runner import Budget, BudgetStop, _loopback_url, ask_judge, judge_record
from callgate_bench.suites import SUITES
from callgate_bench.suites.base import GradeError

# The judged suite of a record written before records named their suite.
DEFAULT_SUITE = "livemcpbench"


class RegradeError(ValueError):
    """The results or the round cannot be regraded; nothing was sent."""


@dataclass
class Judged:
    """One judged attempt: its directory, suite and recorded request."""

    directory: Path
    suite: str
    record: dict[str, Any]


@dataclass
class Outcome:
    regraded: int
    stopped: str | None = None


def judged_attempts(results: Path) -> list[Judged]:
    """Every judged attempt under ``results``, in name order."""
    out = []
    for path in sorted((results / "raw").glob("*/judge.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as err:
            raise RegradeError(f"{path} cannot be read: {err}") from err
        suite = record.get("suite", DEFAULT_SUITE)
        if suite not in SUITES or not SUITES[suite].judged:
            raise RegradeError(f"{path} names no judged suite: {suite!r}")
        messages = record.get("messages")
        if not isinstance(messages, list) or len(messages) != 2:
            raise RegradeError(f"{path} holds no judge request")
        out.append(Judged(directory=path.parent, suite=suite, record=record))
    return out


def estimate_usd(config: RoundConfig, attempts: list[Judged]) -> float:
    """The judge's tokens per attempt (the estimates table) at its price."""
    if config.judge is None:
        raise RegradeError(f"{config.path.name} has no [judge]: name the model to judge with")
    price = config.prices[config.judge]
    total = 0.0
    for attempt in attempts:
        estimate = config.judge_estimates.get(attempt.suite)
        if estimate is None:
            raise RegradeError(
                f"{config.path.name} does not run {attempt.suite}: add it to suites, with its"
                " judge estimate"
            )
        total += (
            estimate.input_tokens * price.input_usd_per_mtok
            + estimate.output_tokens * price.output_usd_per_mtok
        ) / 1_000_000
    return total


def _next_old(directory: Path) -> Path:
    n = 1
    while (directory / f"judge.{n}.json").exists():
        n += 1
    return directory / f"judge.{n}.json"


async def regrade(config: RoundConfig, results: Path, attempts: list[Judged], key: Key) -> Outcome:
    judge = config.judge
    if judge is None:
        raise RegradeError(f"{config.path.name} has no [judge]: name the model to judge with")
    price = config.prices[judge]
    budget = Budget(config.budget_usd)
    done = 0
    async with httpx2.AsyncClient(
        timeout=None, trust_env=not _loopback_url(judge.base_url)
    ) as http:
        client = CLIENTS[judge.provider](judge, key, config.run, http)
        for attempt in attempts:
            suite = SUITES[attempt.suite]
            record = attempt.record
            task_id = str(record.get("task_id"))
            try:
                before = suite.grade(task_id, attempt.directory)
            except GradeError:
                before = None
            messages = record["messages"]
            system = messages[0]["content"]
            text = messages[1]["content"][0]["text"]
            try:
                answer, usage, counted = await ask_judge(client, system, text, budget, price)
            except BudgetStop as stop:
                return Outcome(regraded=done, stopped=str(stop))
            current = attempt.directory / "judge.json"
            current.rename(_next_old(attempt.directory))
            new = judge_record(suite, task_id, client, messages, answer, usage, counted)
            current.write_text(json.dumps(new, ensure_ascii=False, indent=2) + "\n", "utf-8")
            try:
                after: bool | None = suite.grade(task_id, attempt.directory)
                error = None
            except GradeError as err:
                after, error = None, str(err)
            line = {
                "attempt": attempt.directory.name,
                "suite": attempt.suite,
                "task_id": task_id,
                "passed_before": before,
                "passed_after": after,
                "grade_error": error,
                "judge_model": {"provider": judge.provider, "id": judge.id},
                "cost_usd": usage.cost_usd,
                "config_hash": config.config_hash,
            }
            with (results / "regrade.jsonl").open("a", encoding="utf-8") as out:
                out.write(json.dumps(line, ensure_ascii=False) + "\n")
            done += 1
    return Outcome(regraded=done)
