"""``bench report DIR``: the routing shares of a round (EXP-008, BEN-001; #142).

Records of different configs (`config_hash`) are reported apart, never
pooled. For each model, condition and kind of dogfood task, one line:
- the route share over attempts: how many took the expected route
  (``call_tool`` for a single-call task, ``execute_code`` for a multi-call
  control), with its 95% Wilson interval;
- the route share over tasks, a task counting as routed when most of its
  repetitions are, with its interval over tasks;
- for single-call tasks, how many attempts' first meta-tool was
  ``call_tool`` (#142's AC 5, literally; the route share is what EXP-008
  uses);
- how many attempts passed their task's check.

The route is the record's ``routing.route``, the first ``call_tool`` or
``execute_code``; an attempt that called neither counts as not routed.
EXP-008 passes for a model and condition when both route shares of its
single-call tasks are at least 80% (decision on #142): the intervals are
reported, not gated, since repetitions of one task are not independent.

Attempts cut off at ``max_tokens`` and attempts the harness could not finish
(``harness_error``) are left out of the counts, and their numbers are
printed under the table.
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

# EXP-008's bar for both route shares (decision on #142).
GATE = 0.8


class ReportError(ValueError):
    """The results directory cannot be reported on."""


@dataclass
class Tally:
    attempts: int = 0
    routed: int = 0
    # Attempts whose first meta-tool was `call_tool` (#142's AC 5, literally).
    first: int = 0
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
    # Records of different configs (another policy, another C3) are never
    # pooled (decision on #142).
    by_config: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_config[record["config_hash"]].append(record)
    out: list[str] = []
    for config_hash, group in sorted(by_config.items()):
        if out:
            out.append("")
        out += _config_report(config_hash, group, kinds)
    return "\n".join(out) + "\n"


def _config_report(
    config_hash: str, records: list[dict[str, Any]], kinds: dict[str, str]
) -> list[str]:
    tallies: dict[tuple[str, str, str], Tally] = defaultdict(Tally)
    # Per task, its repetitions' routes: a task is routed when most are.
    per_task: dict[tuple[str, str, str], dict[str, list[bool]]] = defaultdict(
        lambda: defaultdict(list)
    )
    cut_off = 0
    cut_late = 0
    left_out = 0
    other = 0
    for record in records:
        kind = kinds.get(record["task_id"]) if record["suite"] == "dogfood" else None
        if kind is None or record["routing"] is None:
            other += 1
            continue
        if record["harness_error"] is not None:
            # Only a cut-off alone; an I1 mismatch or a journal error with it
            # is the harness's failure, and wins (#143).
            if (
                record["harness_error"].startswith("cut off:")
                and "; " not in record["harness_error"]
            ):
                cut_off += 1
            else:
                left_out += 1
            continue
        cut_late += record["routing"].get("cut_off") is True
        model = f"{record['model']['provider']}/{record['model']['id']}"
        key = (model, record["condition"], kind)
        routed = record["routing"]["route"] == EXPECTED_ROUTE[kind]
        tally = tallies[key]
        tally.attempts += 1
        tally.routed += routed
        tally.first += record["routing"]["first_was_call_tool"] is True
        tally.passed += record["success"]["passed"] is True
        per_task[key][record["task_id"]].append(routed)
    header = (
        "model",
        "condition",
        "tasks",
        "route",
        "routed (attempts) [95% Wilson]",
        "routed (tasks) [95% Wilson]",
        "first was call_tool",
        "passed",
    )
    rows = [header]
    gates = []
    for key, tally in sorted(tallies.items()):
        model, condition, kind = key
        tasks = per_task[key]
        task_routed = sum(1 for routes in tasks.values() if sum(routes) * 2 > len(routes))
        attempt_share = tally.routed / tally.attempts
        task_share = task_routed / len(tasks)
        first = (
            f"{tally.first}/{tally.attempts} {percent(tally.first / tally.attempts)}"
            if kind == "single"
            else "-"
        )
        rows.append(
            (
                model,
                condition,
                kind,
                EXPECTED_ROUTE[kind],
                _share(tally.routed, tally.attempts),
                _share(task_routed, len(tasks)),
                first,
                f"{tally.passed}/{tally.attempts}",
            )
        )
        if kind == "single":
            verdict = "pass" if attempt_share >= GATE and task_share >= GATE else "fail"
            gates.append(f"  {model} {condition}: {verdict}")
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    lines = [
        "  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip() for row in rows
    ]
    rounds = sorted({record["round"] for record in records})
    out = [f"round {', '.join(rounds)} ({config_hash}): {len(records)} records", "", *lines]
    if gates:
        out += [
            "",
            "EXP-008, single-call tasks routed to call_tool: the route share over attempts and"
            f" over tasks both at least {percent(GATE)} (the intervals are reported, not gated)",
            *gates,
        ]
    if cut_off:
        out += [
            "",
            f"{cut_off} attempts left out: a response was cut off at max_tokens",
        ]
    if cut_late:
        out += [
            "",
            f"{cut_late} attempts counted although a response was cut off at max_tokens:"
            " the route was taken before it",
        ]
    if left_out:
        out += [
            "",
            f"{left_out} attempts left out: the harness could not finish them (harness_error)",
        ]
    if other:
        out += ["", f"{other} records are not of the dogfood routing suite and are not counted"]
    return out


def _share(routed: int, n: int) -> str:
    """``routed/n share [low, high]``."""
    low, high = wilson(routed, n)
    return f"{routed}/{n} {percent(routed / n)} [{percent(low)}, {percent(high)}]"
