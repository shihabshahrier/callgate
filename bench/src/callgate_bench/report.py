"""``bench report DIR``: the routing shares of a round (EXP-008, BEN-001; #142).

For each model, condition and kind of dogfood task, one line: how many
attempts took the expected route (``call_tool`` for a single-call task,
``execute_code`` for a multi-call control), that share with its 95% Wilson
interval, and how many attempts passed their task's check. The route is the
record's ``routing.route``, the first ``call_tool`` or ``execute_code``; an
attempt that called neither counts as not routed. The interval is over
attempts, so with more than one repetition a task counts more than once.

Attempts the harness could not finish (``harness_error``) are left out of the
counts, and their number is printed under the table.
"""

from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from callgate_bench.results import ResultValidationError, validate_record

# z for a two-sided 95% interval.
Z = 1.959964

EXPECTED_ROUTE = {"single": "call_tool", "multi": "execute_code"}


class ReportError(ValueError):
    """The results directory cannot be reported on."""


@dataclass
class Tally:
    attempts: int = 0
    routed: int = 0
    passed: int = 0


def wilson(successes: int, n: int) -> tuple[float, float]:
    """The 95% Wilson score interval of ``successes`` out of ``n``."""
    if n == 0:
        return 0.0, 1.0
    p = successes / n
    z2 = Z * Z
    centre = (p + z2 / (2 * n)) / (1 + z2 / n)
    half = Z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / (1 + z2 / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def percent(share: float) -> str:
    return f"{100 * share:.1f}%"


def read_records(directory: Path) -> list[dict[str, Any]]:
    """Every record of ``directory/results.jsonl``, each validated."""
    path = directory / "results.jsonl"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ReportError(
            f"no results.jsonl in {directory}: is it a `bench run --results` directory?"
        ) from None
    except (OSError, UnicodeDecodeError) as err:
        raise ReportError(f"cannot read {path}: {err}") from None
    records = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except ValueError as err:
            raise ReportError(f"{path}: line {number} is not JSON: {err}") from None
        try:
            validate_record(record)
        except ResultValidationError as err:
            raise ReportError(f"{path}: line {number} is not a valid record: {err}") from None
        records.append(record)
    if not records:
        raise ReportError(f"{path} holds no records")
    return records


def report(directory: Path) -> str:
    """The report of the round in ``directory``, as text."""
    from callgate_bench.dogfood import load_tasks

    kinds = {task.id: task.kind for task in load_tasks()}
    records = read_records(directory)
    tallies: dict[tuple[str, str, str], Tally] = defaultdict(Tally)
    left_out = 0
    other = 0
    for record in records:
        kind = kinds.get(record["task_id"]) if record["suite"] == "dogfood" else None
        if kind is None or record["routing"] is None:
            other += 1
            continue
        if record["harness_error"] is not None:
            left_out += 1
            continue
        model = f"{record['model']['provider']}/{record['model']['id']}"
        tally = tallies[(model, record["condition"], kind)]
        tally.attempts += 1
        tally.routed += record["routing"]["route"] == EXPECTED_ROUTE[kind]
        tally.passed += record["success"]["passed"] is True
    rows = [("model", "condition", "tasks", "route", "routed", "share [95% Wilson]", "passed")]
    for (model, condition, kind), tally in sorted(tallies.items()):
        low, high = wilson(tally.routed, tally.attempts)
        rows.append(
            (
                model,
                condition,
                kind,
                EXPECTED_ROUTE[kind],
                f"{tally.routed}/{tally.attempts}",
                f"{percent(tally.routed / tally.attempts)} [{percent(low)}, {percent(high)}]",
                f"{tally.passed}/{tally.attempts}",
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip() for row in rows
    ]
    rounds = sorted({record["round"] for record in records})
    out = [f"round {', '.join(rounds)}: {len(records)} records", "", *lines]
    if left_out:
        out += [
            "",
            f"{left_out} attempts left out: the harness could not finish them (harness_error)",
        ]
    if other:
        out += ["", f"{other} records are not of the dogfood routing suite and are not counted"]
    return "\n".join(out) + "\n"
