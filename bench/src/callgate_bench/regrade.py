"""``bench regrade`` (BEN-002, ruling 3 on #259): the only way to judge a
round's judged attempts again.

Each attempt the judge graded (``raw/<attempt>/judge.json``) has its recorded
request sent again, unchanged, to the round's ``[judge]``. The previous record
is kept as ``judge.<n>.json``, the new answer goes to ``judge.json``, which the
suite's ``grade`` reads, and one line per attempt goes to ``regrade.jsonl``:
the attempt, the task, the verdict before and after, the judge and the cost.
``results.jsonl`` is never changed; ``bench report`` reads each attempt's
latest verdict from ``regrade.jsonl``.

The architect's rulings on the tester's review of ``c4424f2`` (#259):

1. A regrade spends what the round has left: ``budget_usd``, minus the run's
   recorded ``cost_usd`` in ``results.jsonl``, minus earlier regrades'
   ``cost_usd`` in ``regrade.jsonl``.
2. Only the results' own round config regrades them: ``ROUND``'s
   ``config_hash`` must equal the results'. Judging with another model is a
   new round.
3. A judge request that fails stops the regrade with what was done kept:
   the attempts before it stay regraded and logged.
"""

from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2

from callgate_bench.config import RoundConfig
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS, ProviderError
from callgate_bench.report import ReportError, read_records
from callgate_bench.runner import Budget, BudgetStop, _loopback_url, ask_judge, judge_record
from callgate_bench.suites import SUITES
from callgate_bench.suites.base import GradeError, judge_request

# The judged suite of a record written before records named their suite.
DEFAULT_SUITE = "livemcpbench"


class RegradeError(ValueError):
    """The results or the round cannot be regraded; nothing was sent."""


@dataclass
class Judged:
    """One judged attempt: its directory, suite and recorded request, with
    the request's system prompt and user text."""

    directory: Path
    suite: str
    record: dict[str, Any]
    system: str
    text: str


@dataclass
class Outcome:
    """How a regrade ended: the attempts regraded, and why it stopped early,
    if it did: before a request that could pass the budget (``stopped``), or
    at a judge request that failed (``failed``), with ``left`` not regraded."""

    regraded: int
    stopped: str | None = None
    failed: str | None = None
    left: int = 0


def judged_attempts(results: Path) -> list[Judged]:
    """Every judged attempt under ``results``, in name order."""
    out = []
    for path in sorted((results / "raw").glob("*/judge.json")):
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as err:
            raise RegradeError(f"{path} cannot be read: {err}") from err
        if not isinstance(record, dict):
            raise RegradeError(f"{path} holds no judge request")
        suite = record.get("suite", DEFAULT_SUITE)
        if suite not in SUITES or not SUITES[suite].judged:
            raise RegradeError(f"{path} names no judged suite: {suite!r}")
        # Every record is checked before any request is sent, so a bad one
        # late in the list costs nothing (the tester's review of c4424f2).
        request = judge_request(record.get("messages"))
        if request is None:
            raise RegradeError(
                f"{path} holds no judge request: its messages are not a system message and"
                " a user text block, as the runner writes them"
            )
        system, text = request
        out.append(
            Judged(directory=path.parent, suite=suite, record=record, system=system, text=text)
        )
    return out


def spent_usd(config: RoundConfig, results: Path) -> float:
    """What the round has spent: its run's recorded cost and earlier
    regrades' (ruling 1). Refuses results that are not ``config``'s round's
    (ruling 2)."""
    try:
        records = read_records(results)
    except ReportError as err:
        raise RegradeError(str(err)) from err
    hashes = sorted({record["config_hash"] for record in records})
    if hashes != [config.config_hash]:
        raise RegradeError(
            f"{results} holds the results of config_hash {', '.join(hashes)}, and"
            f" {config.path.name}'s config_hash is {config.config_hash}: a regrade uses only"
            " its own round's config (judging with another model is a new round)"
        )
    spent = sum(record["efficiency"]["cost_usd"] for record in records)
    path = results / "regrade.jsonl"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return spent
    except (OSError, UnicodeDecodeError) as err:
        raise RegradeError(f"cannot read {path}: {err}") from err
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            cost = json.loads(line)["cost_usd"]
        except (ValueError, TypeError, KeyError) as err:
            raise RegradeError(f"{path}: line {number} is not a regrade line: {err}") from err
        if isinstance(cost, bool) or not isinstance(cost, int | float) or cost < 0:
            raise RegradeError(f"{path}: line {number} has no cost_usd")
        spent += cost
    return spent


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


def _replace(directory: Path, new: dict[str, Any]) -> None:
    """Keeps ``judge.json`` as ``judge.<n>.json`` and puts ``new`` in its
    place. The new record is written to a temporary file first and renamed
    over ``judge.json``, so ``judge.json`` always holds a whole record, the
    old or the new, whatever stops the process."""
    current = directory / "judge.json"
    temporary = directory / "judge.json.tmp"
    with temporary.open("w", encoding="utf-8") as out:
        out.write(json.dumps(new, ensure_ascii=False, indent=2) + "\n")
        out.flush()
        os.fsync(out.fileno())
    shutil.copyfile(current, _next_old(directory))
    os.replace(temporary, current)


async def regrade(
    config: RoundConfig, results: Path, attempts: list[Judged], key: Key, limit_usd: float
) -> Outcome:
    """Regrades ``attempts`` in order, spending at most ``limit_usd``, what
    the round has left (ruling 1)."""
    judge = config.judge
    if judge is None:
        raise RegradeError(f"{config.path.name} has no [judge]: name the model to judge with")
    price = config.prices[judge]
    budget = Budget(limit_usd)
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
            try:
                answer, usage, counted = await ask_judge(
                    client, attempt.system, attempt.text, budget, price
                )
            except BudgetStop as stop:
                return Outcome(regraded=done, stopped=str(stop), left=len(attempts) - done)
            except ProviderError as err:
                # Ruling 4: what was done stays done and logged.
                return Outcome(
                    regraded=done,
                    failed=f"{attempt.directory.name}: {err}",
                    left=len(attempts) - done,
                )
            new = judge_record(suite, task_id, client, record["messages"], answer, usage, counted)
            _replace(attempt.directory, new)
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
