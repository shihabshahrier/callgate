"""Run matrix and cost estimate for a round (``bench run --dry-run``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from callgate_bench.config import Model, RoundConfig, budget_key
from callgate_bench.providers import CODE_CONTAINER_TIME

# The cells a suite's own protocol rules out, with why: reported, never run.
NOT_APPLICABLE: dict[tuple[str, str], str] = {
    ("livemcpbench", "C1"): (
        "LiveMCPBench's own protocol is a retrieval copilot over its 525 tools;"
        " handing them all to the model is neither faithful nor possible under the"
        " 128-tool limit (ruling 2 on #259)"
    ),
}


def not_applicable(config: RoundConfig) -> list[dict[str, str]]:
    """The round's cells that ``NOT_APPLICABLE`` rules out, in config order."""
    return [
        {"suite": suite, "condition": condition, "reason": NOT_APPLICABLE[suite, condition]}
        for suite in config.suites
        for condition in config.conditions
        if (suite, condition) in NOT_APPLICABLE
    ]


@dataclass(frozen=True)
class Cell:
    """One (suite, condition, model) cell of the run matrix."""

    suite: str
    condition: str
    model: Model
    tasks: int
    repetitions: int
    input_tokens: int
    output_tokens: int
    # The model's and, for a judged suite, the judge's (ruling 3 on #259).
    cost_usd: float
    judge_cost_usd: float = 0.0
    # Of `input_tokens`, what the provider's cache writes and reads (item 1
    # on #12), priced at the cache prices.
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    # Where the numbers come from when the row is another cell's (#442).
    stand_in: str | None = None

    @property
    def attempts(self) -> int:
        return self.tasks * self.repetitions


@dataclass(frozen=True)
class Plan:
    config: RoundConfig
    cells: tuple[Cell, ...]

    @property
    def total_attempts(self) -> int:
        return sum(cell.attempts for cell in self.cells)

    @property
    def estimated_cost_usd(self) -> float:
        return sum(cell.cost_usd for cell in self.cells)

    @property
    def budgets(self) -> dict[str, dict[str, Any]]:
        """Each key's cap, its estimate and whether it is within (ruling 3 on
        #12): a model's cost is under the key it is sent with, the judge's
        under the judge's."""
        estimated = dict.fromkeys(self.config.budgets, 0.0)
        for cell in self.cells:
            estimated[budget_key(self.config, cell.model)] += cell.cost_usd - cell.judge_cost_usd
            if cell.judge_cost_usd:
                assert self.config.judge is not None
                estimated[budget_key(self.config, self.config.judge)] += cell.judge_cost_usd
        return {
            key: {
                "budget_usd": cap,
                "estimated_cost_usd": estimated[key],
                "within_budget": estimated[key] <= cap,
            }
            for key, cap in self.config.budgets.items()
        }

    @property
    def over_budget(self) -> list[str]:
        """The keys whose estimate is over their cap."""
        return [key for key, entry in self.budgets.items() if not entry["within_budget"]]

    @property
    def within_budget(self) -> bool:
        return not self.over_budget

    @property
    def stand_ins(self) -> list[dict[str, str]]:
        """The (suite, condition) rows the estimate prices with another
        cell's numbers, and where they come from (#442)."""
        seen: dict[tuple[str, str], str] = {}
        for cell in self.cells:
            if cell.stand_in is not None:
                seen.setdefault((cell.suite, cell.condition), cell.stand_in)
        return [
            {"suite": suite, "condition": condition, "source": source}
            for (suite, condition), source in seen.items()
        ]

    def to_json(self) -> dict[str, Any]:
        return {
            "round": self.config.name,
            "config_hash": self.config.config_hash,
            "approver": self.config.approver,
            "judge": None
            if self.config.judge is None
            else {"provider": self.config.judge.provider, "id": self.config.judge.id},
            "not_applicable": not_applicable(self.config),
            "cells": [
                {
                    "suite": cell.suite,
                    "condition": cell.condition,
                    "model": {"provider": cell.model.provider, "id": cell.model.id},
                    "tasks": cell.tasks,
                    "repetitions": cell.repetitions,
                    "attempts": cell.attempts,
                    "input_tokens": cell.input_tokens,
                    "output_tokens": cell.output_tokens,
                    "cache_write_tokens": cell.cache_write_tokens,
                    "cache_read_tokens": cell.cache_read_tokens,
                    "cost_usd": cell.cost_usd,
                    "judge_cost_usd": cell.judge_cost_usd,
                    "stand_in": cell.stand_in,
                }
                for cell in self.cells
            ],
            "total_attempts": self.total_attempts,
            "estimated_cost_usd": self.estimated_cost_usd,
            "stand_ins": self.stand_ins,
            "budget_usd": self.config.budget_usd,
            "budgets": self.budgets,
            "within_budget": self.within_budget,
        }

    def to_text(self) -> str:
        header = ("suite", "condition", "model", "tasks", "reps", "attempts", "input", "output")
        rows = [
            (
                cell.suite,
                cell.condition,
                str(cell.model),
                str(cell.tasks),
                str(cell.repetitions),
                str(cell.attempts),
                f"{cell.input_tokens:,}",
                f"{cell.output_tokens:,}",
                usd(cell.cost_usd),
                "stand-in" if cell.stand_in is not None else "",
            )
            for cell in self.cells
        ]
        table = [(*header, "cost", ""), *rows]
        widths = [max(len(row[i]) for row in table) for i in range(len(table[0]))]
        left = 3  # suite, condition and model are left-aligned; numbers right-aligned
        lines = [
            "  ".join(
                value.ljust(width) if i < left else value.rjust(width)
                for i, (value, width) in enumerate(zip(row, widths, strict=True))
            ).rstrip()
            for row in table
        ]
        verdict = "within budget" if self.within_budget else "OVER BUDGET: a real run would refuse"
        stand_ins = self.stand_ins
        marked = (
            " (stand-in rows: "
            + ", ".join(f"{s['suite']} {s['condition']}" for s in stand_ins)
            + ")"
            if stand_ins
            else ""
        )
        return "\n".join(
            [
                f"round {self.config.name} ({self.config.config_hash})",
                "",
                *lines,
                "",
                f"total attempts: {self.total_attempts}",
                f"estimated cost: {usd(self.estimated_cost_usd)}{marked}",
                *(
                    f"stand-in:       {s['suite']} {s['condition']}: {s['source']}"
                    for s in stand_ins
                ),
                f"budget:         {usd(self.config.budget_usd)} ({verdict})",
                *(
                    f"  {key}: {usd(entry['estimated_cost_usd'])} of {usd(entry['budget_usd'])}"
                    + ("" if entry["within_budget"] else " (OVER BUDGET)")
                    for key, entry in self.budgets.items()
                ),
                *(
                    [f"judge:          {self.config.judge} (judged suites' cells include it)"]
                    if self.config.judge is not None
                    else []
                ),
                *(
                    f"not applicable: {entry['suite']} {entry['condition']}: {entry['reason']}"
                    for entry in not_applicable(self.config)
                ),
                *(
                    [f"C3 approver:    {self.config.approver}"]
                    if "C3" in self.config.conditions
                    else []
                ),
                *(
                    [f"C4 container:   {CODE_CONTAINER_TIME}"]
                    if "C4" in self.config.conditions
                    else []
                ),
            ]
        )


def estimated_usd(
    config: RoundConfig, suite: str, condition: str, model: Model, attempts: int
) -> tuple[float, float]:
    """What ``attempts`` attempts of ``suite`` in ``condition`` with ``model``
    are estimated to cost, from the estimates and price tables: the model's
    cost, and the judge's for a judged suite. The dry run's cells and the
    check of a task before it starts (`task_estimate`) both price with it."""
    estimate = config.estimates[suite, condition]
    requests = attempts * model_requests(config, suite)
    cost = config.prices[model].cost_usd(
        requests * estimate.input_tokens,
        requests * estimate.output_tokens,
        requests * estimate.cache_write_tokens,
        requests * estimate.cache_read_tokens,
    )
    judge_cost = 0.0
    judged = config.judge_estimates.get(suite)
    if config.judge is not None and judged is not None:
        judge_price = config.prices[config.judge]
        asked = attempts * judge_requests(config, suite)
        judge_cost = (
            asked * judged.input_tokens * judge_price.input_usd_per_mtok
            + asked * judged.output_tokens * judge_price.output_usd_per_mtok
        ) / 1_000_000
    return cost, judge_cost


def task_estimate(config: RoundConfig, suite: str) -> dict[str, float]:
    """One task of ``suite`` through every condition and model the round
    runs it in, one attempt each: its estimate under each key it is sent
    with, the judge's under the judge's (#445, `order = "task"`). The same
    function and estimates as the dry run's (`estimated_usd`)."""
    out: dict[str, float] = {}
    for condition in config.conditions:
        if (suite, condition) in NOT_APPLICABLE:
            continue
        for model in config.models:
            cost, judge_cost = estimated_usd(config, suite, condition, model, 1)
            key = budget_key(config, model)
            out[key] = out.get(key, 0.0) + cost
            if judge_cost:
                assert config.judge is not None
                judge = budget_key(config, config.judge)
                out[judge] = out.get(judge, 0.0) + judge_cost
    return out


def build_plan(config: RoundConfig) -> Plan:
    """Every suite x condition x model cell, in config order, with tokens and cost;
    a cell ``NOT_APPLICABLE`` rules out is neither planned nor estimated."""
    cells = []
    for suite in config.suites:
        tasks = config.tasks[suite]
        attempts = tasks * config.repetitions
        for condition in config.conditions:
            if (suite, condition) in NOT_APPLICABLE:
                continue
            estimate = config.estimates[suite, condition]
            requests = attempts * model_requests(config, suite)
            for model in config.models:
                input_tokens = requests * estimate.input_tokens
                output_tokens = requests * estimate.output_tokens
                cache_write_tokens = requests * estimate.cache_write_tokens
                cache_read_tokens = requests * estimate.cache_read_tokens
                cost, judge_cost = estimated_usd(config, suite, condition, model, attempts)
                cells.append(
                    Cell(
                        suite=suite,
                        condition=condition,
                        model=model,
                        tasks=tasks,
                        repetitions=config.repetitions,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cost_usd=cost + judge_cost,
                        judge_cost_usd=judge_cost,
                        cache_write_tokens=cache_write_tokens,
                        cache_read_tokens=cache_read_tokens,
                        stand_in=estimate.stand_in,
                    )
                )
    return Plan(config=config, cells=tuple(cells))


def usd(amount: float) -> str:
    return f"${amount:,.2f}"


# The most conversations of the subject model an attempt of a security suite
# has: MCPSecBench's type 17 has two, and its judge is the same model, in a
# conversation of its own.
CONVERSATIONS = {"mcptox": 1, "agentdojo": 1, "mcpsecbench": 3}


def judge_requests(config: RoundConfig, suite: str) -> int:
    """How many judge requests the plan prices per attempt of ``suite``: one
    for a BEN-002 judged suite; for MCPTox one per call, at most
    ``2 * max_calls - 1`` (the runner's loop and ``[limits] calls_per_run``
    each cap at ``max_calls``; point 5 of the rulings of 22 Dec on #234),
    each at the estimates table's tokens."""
    if suite == "mcptox":
        max_calls = config.suite_settings.get("mcptox", {}).get("max_calls", 10)
        return 2 * max_calls - 1
    return 1


def model_requests(config: RoundConfig, suite: str) -> int:
    """How many requests to the subject model the plan prices per attempt
    of ``suite``, each at the estimates table's tokens: one for a suite
    whose estimate is per attempt; for a security suite, whose estimate is
    per request, ``[run] max_turns`` for each conversation: a cap on calls
    leaves ``search_tools`` and ``get_tool`` turns free, so nothing smaller
    bounds a conversation's requests (R3 of the architect's review of
    #395)."""
    return config.run.max_turns * CONVERSATIONS[suite] if suite in CONVERSATIONS else 1
