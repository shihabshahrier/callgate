"""Run matrix and cost estimate for a round (``bench run --dry-run``)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from callgate_bench.config import Model, RoundConfig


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
    cost_usd: float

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
    def within_budget(self) -> bool:
        return self.estimated_cost_usd <= self.config.budget_usd

    def to_json(self) -> dict[str, Any]:
        return {
            "round": self.config.name,
            "config_hash": self.config.config_hash,
            "approver": self.config.approver,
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
                    "cost_usd": cell.cost_usd,
                }
                for cell in self.cells
            ],
            "total_attempts": self.total_attempts,
            "estimated_cost_usd": self.estimated_cost_usd,
            "budget_usd": self.config.budget_usd,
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
            )
            for cell in self.cells
        ]
        table = [(*header, "cost"), *rows]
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
        return "\n".join(
            [
                f"round {self.config.name} ({self.config.config_hash})",
                "",
                *lines,
                "",
                f"total attempts: {self.total_attempts}",
                f"estimated cost: {usd(self.estimated_cost_usd)}",
                f"budget:         {usd(self.config.budget_usd)} ({verdict})",
                *(
                    [f"C3 approver:    {self.config.approver}"]
                    if "C3" in self.config.conditions
                    else []
                ),
            ]
        )


def build_plan(config: RoundConfig) -> Plan:
    """Every suite x condition x model cell, in config order, with tokens and cost."""
    cells = []
    for suite in config.suites:
        tasks = config.tasks[suite]
        attempts = tasks * config.repetitions
        for condition in config.conditions:
            estimate = config.estimates[suite, condition]
            for model in config.models:
                price = config.prices[model]
                input_tokens = attempts * estimate.input_tokens
                output_tokens = attempts * estimate.output_tokens
                cost = (
                    input_tokens * price.input_usd_per_mtok
                    + output_tokens * price.output_usd_per_mtok
                ) / 1_000_000
                cells.append(
                    Cell(
                        suite=suite,
                        condition=condition,
                        model=model,
                        tasks=tasks,
                        repetitions=config.repetitions,
                        input_tokens=input_tokens,
                        output_tokens=output_tokens,
                        cost_usd=cost,
                    )
                )
    return Plan(config=config, cells=tuple(cells))


def usd(amount: float) -> str:
    return f"${amount:,.2f}"
