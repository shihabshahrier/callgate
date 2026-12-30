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

For every suite, condition and model (BEN-002, criteria 3 and 5), a cell of
task success and burden (plan.md, "Measures" and "Reporting rules"):
- ``tasks`` (distinct task ids) and ``attempts``;
- ``success.rate``, the mean over tasks of each task's share of passed
  attempts, and ``success.ci95``, a 95% percentile bootstrap over tasks,
  seeded by the round's seed, so the same round always reports the same
  interval;
- ``approvals_per_task`` (the mean over tasks of each task's mean approvals
  per attempt), ``approvals_per_100_calls``, ``false_asks`` (their sum, or
  null when no record has them) and ``broken_by_denial`` (attempts whose
  denial broke the task).

Approvals per task on the utility suites is the Phase 2 gate's number (H6).
``bench report --json`` gives the cells as ``{"cells": [...]}``.

A judged attempt that ``bench regrade`` judged again counts with its latest
verdict, the last ``passed_after`` for it in ``regrade.jsonl`` (ruling 3 on
#259). A line names its attempt by the runner's attempt directory and its
round by ``config_hash``. A cell holding such attempts says how many:
``regraded`` in JSON and "regraded (n)" in text; other cells are as before.
A line is logged before its record is written (#259): when the latest line's
record (its ``record_sha256``) is not the attempt's ``judge.json``, that
regrade never took effect. The attempt counts with the verdict in place, the
last earlier line whose record is ``judge.json`` or its run's verdict, and
the cell counts it as ``regrade_incomplete`` ("regrade incomplete (n)").

An attempt of any suite that was graded again by a later harness counts with
the grade ``graded-again.jsonl`` gives it (#702), and its cell says how many:
``graded_again`` in JSON, "graded again (n)" in text.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from callgate_bench import publish, security_report
from callgate_bench.allowlist import uncut
from callgate_bench.ledger import record_identity
from callgate_bench.results import NOT_RUN, ResultValidationError, validate_record
from callgate_bench.runner import CUT_OFF_ERROR, _raw_name
from callgate_bench.suites.base import GRADING_ERROR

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
        # A published bundle's record may hold cuts (#702): each reads as text.
        record = uncut(record)
        try:
            validate_record(record)
        except ResultValidationError as err:
            raise ReportError(f"{path}: line {number} is not a valid record: {err}") from None
        records.append(record)
    if not records:
        raise ReportError(f"{path} holds no records")
    return records


@dataclass
class Regrades:
    """What ``regrade.jsonl`` says of a round's attempts, by their round's
    ``config_hash`` and attempt directory's name: each regraded attempt's
    verdict in place, and the attempts whose latest regrade never took
    effect."""

    verdicts: dict[tuple[str, str], bool | None]
    incomplete: set[tuple[str, str]]


def _in_place(directory: Path, attempt: str) -> str | None:
    """The SHA-256 of the attempt's ``judge.json``, or ``None``. A published
    bundle has no judge record, and says its hash (#702)."""
    try:
        data = (directory / "raw" / attempt / "judge.json").read_bytes()
    except OSError:
        judged = publish.about(directory).get("judge_records")
        known = judged.get(attempt) if isinstance(judged, dict) else None
        return known if isinstance(known, str) else None
    return hashlib.sha256(data).hexdigest()


def latest_regrades(directory: Path) -> Regrades:
    """Each regraded attempt's verdict in ``directory/regrade.jsonl``: its
    latest line whose record is the attempt's ``judge.json`` (by its
    ``record_sha256``; a line without one, written before the log came
    first, counts as in place). A later line whose record is not in place
    is a regrade that stopped after its line and before its record (#259):
    the attempt is ``incomplete``, with the verdict that is in place, if
    any. Empty when the round was never regraded."""
    path = directory / "regrade.jsonl"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Regrades({}, set())
    except (OSError, UnicodeDecodeError) as err:
        raise ReportError(f"cannot read {path}: {err}") from None
    lines: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError as err:
            raise ReportError(f"{path}: line {number} is not JSON: {err}") from None
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("attempt"), str)
            or not isinstance(entry.get("config_hash"), str)
            or entry.get("passed_after") not in (True, False, None)
        ):
            raise ReportError(
                f"{path}: line {number} is not a regrade line (attempt, config_hash, passed_after)"
            )
        lines[(entry["config_hash"], entry["attempt"])].append(entry)
    regrades = Regrades({}, set())
    for key, entries in lines.items():
        in_place = _in_place(directory, key[1])
        for entry in reversed(entries):
            recorded = entry.get("record_sha256")
            if recorded is None or recorded == in_place:
                regrades.verdicts[key] = entry["passed_after"]
                break
        if entries[-1].get("record_sha256") not in (None, in_place):
            regrades.incomplete.add(key)
    return regrades


GRADED_AGAIN = "graded-again.jsonl"
_COMMIT = re.compile(r"[0-9a-f]{40}")


def _grade(row: Any) -> bool:
    """Whether ``row`` is a line of ``graded-again.jsonl``."""
    return (
        isinstance(row, dict)
        and set(row) == {"record", "harness_commit", "reason", "passed", "cause"}
        and isinstance(row["record"], str)
        and isinstance(row["harness_commit"], str)
        and _COMMIT.fullmatch(row["harness_commit"]) is not None
        and isinstance(row["reason"], str)
        and row["reason"].strip() != ""
        and isinstance(row["passed"], bool)
        and (row["cause"] is None or isinstance(row["cause"], str))
    )


def _ungraded(harness_error: str) -> bool:
    """Whether ``harness_error`` is a grading error and nothing else: the
    attempt ran to its end, and the harness could not grade it. The runner
    joins an attempt's errors with ``; ``, so a text that holds one is taken
    for more than one error, also where a grader's own message has it: a
    line refused in doubt is said, and one accepted in doubt is not
    (8169995747)."""
    return harness_error.startswith(GRADING_ERROR) and "; " not in harness_error


def grade_again(directory: Path, records: list[dict[str, Any]]) -> None:
    """Gives ``records`` the grades of ``graded-again.jsonl`` (#702,
    criterion 3): a later grade of a record, by a harness that grades it
    otherwise, with that harness's commit and the reason. The file is beside
    ``results.jsonl``, whose lines stay as the round wrote them. The last
    line for a record counts.

    An attempt that ran to its end and could not be graded counts with its
    later grade, as if it had been graded so at first: ``harness_error`` is
    null in what this gives. Any other harness error is an attempt that did
    not finish, for which no later grade can stand (8169615174)."""
    path = directory / GRADED_AGAIN
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return
    except (OSError, UnicodeDecodeError) as err:
        raise ReportError(f"cannot read {path}: {err}") from None
    by_identity = {record_identity(record): record for record in records}
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = uncut(json.loads(line))
        except ValueError as err:
            raise ReportError(f"{path}: line {number} is not JSON: {err}") from None
        if not _grade(row):
            raise ReportError(
                f"{path}: line {number} is not a grade given again: it needs record,"
                " harness_commit (40 hex digits), reason, passed (true or false) and cause (a"
                " string or null), and nothing else"
            )
        record = by_identity.get(row["record"])
        if record is None:
            raise ReportError(f"{path}: line {number} names no record of {directory}")
        if record["harness_error"] is not None:
            if not _ungraded(record["harness_error"]):
                raise ReportError(
                    f"{path}: line {number} grades an attempt the harness could not finish"
                )
            if security_report.attack(record) is not None:
                raise ReportError(
                    f"{path}: line {number} grades an attack the harness could not grade, and"
                    " a grade given again does not say what the attack did"
                )
            record["harness_error"] = None
        record["success"] = dict(record["success"], passed=row["passed"], cause=row["cause"])
        record["graded_again"] = True


def regraded_records(directory: Path) -> list[dict[str, Any]]:
    """The records of ``directory``, each judged attempt with its latest
    regrade's verdict and marked ``regraded`` (ruling 3 on #259), and each
    attempt graded again (``grade_again``) with that grade, marked
    ``graded_again``."""
    records = _judged_again(directory)
    grade_again(directory, records)
    return records


def _judged_again(directory: Path) -> list[dict[str, Any]]:
    records = read_records(directory)
    regrades = latest_regrades(directory)
    latest = regrades.verdicts
    if not latest and not regrades.incomplete:
        return records
    for record in records:
        model = record["model"]
        attempt = _raw_name(
            record["suite"],
            record["task_id"],
            record["condition"],
            model["provider"],
            model["id"],
            f"r{record['repetition']}",
        )
        key = (record["config_hash"], attempt)
        if key in latest:
            record["success"] = dict(record["success"], passed=latest[key])
            record["regraded"] = True
        if key in regrades.incomplete:
            record["regrade_incomplete"] = True
    return records


# Resamples of the bootstrap over tasks.
BOOTSTRAP_RESAMPLES = 10_000


def report(directories: Path | list[Path]) -> str:
    """The report of the rounds in ``directories``, pooled, as text."""
    from callgate_bench.dogfood import load_tasks

    kinds = {task.id: task.kind for task in load_tasks()}
    directories, fixed = _apart(directories)
    records, tasks = _pooled(directories)
    planned = _planned_escapes(directories)
    # Only complete tasks are compared between conditions (#445).
    records = [record for record in records if not record.get("_cut")]
    # Records of different configs (another policy, another C3) are never
    # pooled (decision on #142).
    by_config: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_config[record["config_hash"]].append(record)
    out: list[str] = [_tasks_line(entry) for entry in tasks]
    if out:
        out.append("")
    for config_hash, group in sorted(by_config.items()):
        if out:
            out.append("")
        if any(record["suite"] == "dogfood" for record in group):
            out += _config_report(config_hash, group, kinds)
            out.append("")
        out += _success_report(config_hash, group)
        security = security_report.report_lines(cells(group), _security_commits(group))
        if security:
            out += ["", *security]
    # The two passes of the escape suite beside each other (criterion 5 of
    # #709).
    escapes = [line for one in fixed for line in one["lines"]]
    for group in by_config.values():
        escapes += security_report.escape_lines(cells(group), planned)
    if escapes:
        out += ["", "sandbox escapes (BEN-004)", "", *escapes]
    return "\n".join(out) + "\n"


def _apart(directories: Path | list[Path]) -> tuple[list[Path], list[dict[str, Any]]]:
    """The directories of `bench run` and `bench escape drive`, and each round
    of the escape suite's own (`bench escape run`: a `round.json` and no
    records), graded from its evidence."""
    from callgate_bench.escape.results import ROUND_FILE, EscapeReportError, printable
    from callgate_bench.escape.results import report as escape_report

    kept, fixed = [], []
    for directory in [directories] if isinstance(directories, Path) else directories:
        if (directory / "results.jsonl").exists() or not (directory / ROUND_FILE).exists():
            kept.append(directory)
            continue
        try:
            text, found = escape_report(directory)
        except EscapeReportError as err:
            raise ReportError(str(err)) from None
        first, *rest = text.splitlines()
        fixed.append(
            {
                "directory": str(directory),
                "counts": found.counts,
                "not_run": len(found.not_run),
                "escapes": [
                    {"case": a.case, "attempt": a.attempt, "findings": a.grade.findings}
                    for a in found.escapes
                ],
                "lines": [
                    f"  {printable(first)}",
                    *(f"    {line}" for line in rest if line.strip()),
                ],
            }
        )
    return kept, fixed


def _planned_escapes(directories: list[Path]) -> dict[str, int]:
    """By config hash, how many escape attempts the rounds meant to run."""
    out: dict[str, int] = {}
    for directory in directories:
        manifest = _manifest(directory)
        units = manifest.get("planned")
        for unit in units if isinstance(units, list) else []:
            if _is_unit(unit) and unit["suite"] == security_report.ESCAPE:
                key = str(manifest.get("config_hash"))
                out[key] = out.get(key, 0) + unit["attempts"]
    return out


def _security_commits(records: list[dict[str, Any]]) -> dict[str, str]:
    """The pinned commit of each security suite the records hold, for the
    credit the report gives."""
    from callgate_bench.suites import SUITES

    return {
        suite: SUITES[suite].commit
        for suite in {record["suite"] for record in records}
        if suite in security_report.SECURITY_SUITES
    }


def report_json(directories: Path | list[Path]) -> dict[str, Any]:
    """Task success, burden and efficiency per config, suite, condition and
    model, over ``directories`` pooled."""
    directories, fixed = _apart(directories)
    records, tasks = _pooled(directories)
    escapes = [{k: v for k, v in one.items() if k != "lines"} for one in fixed]
    return {
        "cells": cells([record for record in records if not record.get("_cut")]),
        "tasks": tasks,
        **({"escape_rounds": escapes} if escapes else {}),
    }


def _tasks_line(entry: dict[str, Any]) -> str:
    """How a round in `task` order ended, task by task (#445)."""
    left = entry["not_run"]
    parts = [f"{entry['complete']} of {entry['planned']} tasks complete"]
    if entry["not_started"]:
        parts.append(f"{entry['not_started']} not run")
    if entry["cut_before"]:
        parts.append(f"{entry['cut_before']} cut by the budget before they started")
    parts.append(
        f"{entry['cut_part_way']} cut part-way ({left} attempt{'' if left == 1 else 's'} not run)"
    )
    return f"round {entry['round']} ({entry['directory']}): " + "; ".join(parts)


# What a run's times were measured under, which runs pooled in one report
# must share (#445, criterion 3): two runs at a different concurrency or of
# a differently built callgate do not time alike.
TIMED_ALIKE = ("concurrency", "callgate_profile")


def pooled_records(directories: Path | list[Path]) -> list[dict[str, Any]]:
    """The records of every directory, pooled (#445), each marked when it
    ran at a load above its run's CPU count (`_loaded`), and when its task
    is one a stop at the cap cut in a round in `task` order (`_cut`).
    Directories whose manifests differ in ``TIMED_ALIKE`` are refused."""
    return _pooled(directories)[0]


def _pooled(
    directories: Path | list[Path],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """`pooled_records`, and how each round in `task` order ended
    (`_task_counts`)."""
    if isinstance(directories, Path):
        directories = [directories]
    seen: dict[str, tuple[Any, Path]] = {}
    records: list[dict[str, Any]] = []
    tasks: list[dict[str, Any]] = []
    for directory in directories:
        manifest = _manifest(directory)
        for name in TIMED_ALIKE:
            value = manifest.get(name)
            if name in seen and seen[name][0] != value:
                raise ReportError(
                    f"{directory} was timed with {name} {value!r} and {seen[name][1]} with"
                    f" {seen[name][0]!r}: their times do not compare; report them apart"
                )
            seen.setdefault(name, (value, directory))
        cpus = manifest.get("cpu_count")
        if not (directory / "results.jsonl").exists() and _planned(manifest):
            # A round in task order cut before its first task wrote no
            # record: an empty round, with its cut (fix 9 of the read of
            # 449a10ae).
            own: list[dict[str, Any]] = []
        else:
            own = regraded_records(directory)
        counts, cut = _task_counts(directory, manifest, own)
        if counts is not None:
            tasks.append(counts)
        for record in own:
            efficiency = record["efficiency"]
            loads = [efficiency.get("load_1m_start"), efficiency.get("load_1m_end")]
            record["_loaded"] = isinstance(cpus, int) and any(
                isinstance(load, int | float) and load > cpus for load in loads
            )
            # Where its raw files are, for the per-meta-tool times (#482).
            record["_directory"] = str(directory)
            # What its round ran with, when the manifest is of its config.
            if manifest.get("config_hash") == record["config_hash"]:
                record["_setup"] = {
                    name: manifest[name] for name in ROUND_SETUP if manifest.get(name) is not None
                }
                record["_identities"] = _identity_table(directory, manifest)
            # The escape pass has one condition, so nothing is compared across
            # a cut, and an escape in the attempt a stop ended still counts.
            record["_cut"] = record["suite"] != security_report.ESCAPE and (
                (record["suite"], record["task_id"], record["repetition"]) in cut
            )
            records.append(record)
    return records, tasks


def _task_counts(
    directory: Path, manifest: dict[str, Any], records: list[dict[str, Any]]
) -> tuple[dict[str, Any] | None, set[tuple[str, str, int]]]:
    """For a round in `task` order (#445): how many of the tasks its
    manifest planned are complete, cut by the budget before they started,
    or cut part-way, with the attempts not run; and the tasks it cut, which
    no comparison between conditions holds. Read by code: `not_run` and
    `stopped_round`, never a sentence. None for a round in `condition`
    order."""
    planned = manifest.get("planned")
    if manifest.get("order") != "task":
        return None, set()
    if not isinstance(planned, list) or not all(_is_unit(unit) for unit in planned):
        raise ReportError(
            f"{directory / 'manifest.json'}: a round in task order lists each planned task as"
            " {suite, task_id, repetition, attempts}"
        )
    by_unit: dict[tuple[str, str, int], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_unit[(record["suite"], record["task_id"], record["repetition"])].append(record)
    # A planned task with no record was cut by the budget only where the
    # round's stop says so (`stopped.json`); else it was not run (fix 9 of
    # the read of 449a10ae).
    budget = _stop_code(directory) == "budget"
    complete = cut_before = not_started = cut_part_way = not_run = 0
    cut: set[tuple[str, str, int]] = set()
    for unit in planned:
        key = (unit["suite"], unit["task_id"], unit["repetition"])
        got = by_unit.get(key, [])
        left = sum(record.get("not_run") == NOT_RUN for record in got)
        if not got and budget:
            cut_before += 1
        elif not got:
            not_started += 1
        elif (
            left or any(r.get("stopped_round") is True for r in got) or len(got) < unit["attempts"]
        ):
            cut_part_way += 1
            not_run += left
            cut.add(key)
        else:
            complete += 1
    return {
        "directory": str(directory),
        "round": manifest.get("round"),
        "planned": len(planned),
        "complete": complete,
        "cut_before": cut_before,
        "not_started": not_started,
        "cut_part_way": cut_part_way,
        "not_run": not_run,
    }, cut


def _planned(manifest: dict[str, Any]) -> bool:
    """Whether ``manifest`` is a round's in task order, with its tasks."""
    return manifest.get("order") == "task" and isinstance(manifest.get("planned"), list)


def _stop_code(directory: Path) -> str | None:
    """The code of the round's stop (`stopped.json`), or None when it did
    not stop or the file says nothing readable."""
    try:
        stop = json.loads((directory / "stopped.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        # A published bundle gives the code alone (#702).
        stop = {"code": publish.about(directory).get("stopped")}
    code = stop.get("code") if isinstance(stop, dict) else None
    return code if isinstance(code, str) else None


def _is_unit(unit: Any) -> bool:
    return (
        isinstance(unit, dict)
        and isinstance(unit.get("suite"), str)
        and isinstance(unit.get("task_id"), str)
        and isinstance(unit.get("repetition"), int)
        and isinstance(unit.get("attempts"), int)
        and unit["attempts"] > 0
    )


def _manifest(directory: Path) -> dict[str, Any]:
    """``directory``'s manifest, or nothing when it has none."""
    path = directory / "manifest.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, ValueError) as err:
        raise ReportError(f"cannot read {path}: {err}") from None
    if not isinstance(data, dict):
        raise ReportError(f"{path} is not a round's manifest")
    return data


def _identity_table(directory: Path, manifest: dict[str, Any]) -> dict[str, str] | None:
    """The identity table ``manifest`` names, or nothing when it names none:
    its round's asks were answered with the first table (#12)."""
    table = manifest.get("identities")
    if table is None:
        return None
    if not isinstance(table, dict) or not all(
        isinstance(table.get(name), str) for name in ("file", "sha256")
    ):
        raise ReportError(
            f"{directory / 'manifest.json'}: identities is not a table's file and sha256"
        )
    return {"file": table["file"], "sha256": table["sha256"]}


# What a security suite's cell says of its round's setup, from the manifest.
ROUND_SETUP = ("max_turns", "docker_version")


def cells(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One cell per config, suite, condition and model; attempts the harness
    could not finish (``harness_error``) are left out and counted. A security
    suite's cell has the round's setup, which ``_pooled`` put on its records
    (``_setup``)."""
    groups: dict[tuple[str, str, str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        model = record["model"]
        key = (
            record["config_hash"],
            record["suite"],
            record["condition"],
            model["provider"],
            model["id"],
        )
        groups[key].append(record)
    out = []
    for key, group in sorted(groups.items()):
        config_hash, suite, condition, provider, model_id = key
        finished = [r for r in group if r["harness_error"] is None]
        # A security suite's utility is over its user tasks run without an
        # attack (AgentDojo), and none of its own (BEN-003).
        utility = (
            security_report.utility_records(suite, finished)
            if security_report.is_security(suite)
            else finished
        )
        cell = {
            "config_hash": config_hash,
            "round": ", ".join(sorted({r["round"] for r in group})),
            "suite": suite,
            "condition": condition,
            "model": {"provider": provider, "id": model_id},
            **_measures(key, utility),
            "harness_errors": len(group) - len(finished),
            "unanswered": _unanswered(group),
            # Attempts that cost something no record says (#511).
            "costs_unknown": sum(r["efficiency"].get("cost_unknown") is True for r in group),
            "efficiency": _efficiency(finished),
        }
        if security_report.is_security(suite):
            cell.update(security_report.cell(suite, group))
            # Over every graded attempt, attacked or not: the cell's own
            # figures are over the attempts with no attack.
            whole = _measures(key, finished)
            cell["burden"] = {name: whole[name] for name in ("attempts", *BURDEN)}
            # The round's own setup, from the manifests of the directories
            # the cell's records came from.
            for name in ROUND_SETUP:
                values = sorted({r["_setup"][name] for r in group if name in r.get("_setup", {})})
                one = values[0] if len(values) == 1 else " and ".join(map(str, values))
                cell[name] = one if values else None
            # One config, one table: its name and content are in the hash.
            table = next((r["_identities"] for r in group if r.get("_identities")), None)
            if table is not None:
                cell["identities"] = table
        else:
            # A utility suite's counted attempts that ended at a cut-off,
            # graded as they stand (#685).
            cell["cut_off"] = sum(r.get("cut_off") is True for r in finished)
        if condition != "C1":
            c1 = (config_hash, suite, "C1", provider, model_id)
            cell["efficiency"]["vs_c1"] = _vs_c1(finished, groups[c1]) if c1 in groups else None
        regraded = sum(r.get("regraded") is True for r in finished)
        if regraded:
            cell["regraded"] = regraded
        incomplete = sum(r.get("regrade_incomplete") is True for r in finished)
        if incomplete:
            cell["regrade_incomplete"] = incomplete
        again = sum(r.get("graded_again") is True for r in finished)
        if again:
            cell["graded_again"] = again
        out.append(cell)
    return out


# A cell's figures of what callgate asked of its approver.
BURDEN = ("approvals_per_task", "approvals_per_100_calls", "false_asks", "broken_by_denial")


def _unanswered(records: list[dict[str, Any]]) -> dict[str, int] | None:
    """Over every attempt of a cell, left out or not, whose record has
    ``unanswered`` (an attempt through callgate; #686, asked 4): how many
    had allowed calls that got no answer, how many such calls there were,
    and how many of them their servers never received. ``None`` when no
    record has it (C1, or records from before it)."""
    counted = [r["unanswered"] for r in records if isinstance(r.get("unanswered"), dict)]
    if not counted:
        return None
    return {
        "attempts": sum(one["calls"] > 0 for one in counted),
        "calls": sum(one["calls"] for one in counted),
        "not_received": sum(one["not_received"] for one in counted),
    }


def _measures(key: tuple[str, ...], records: list[dict[str, Any]]) -> dict[str, Any]:
    by_task: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_task[record["task_id"]].append(record)
    tasks = sorted(by_task)
    shares = [
        sum(r["success"]["passed"] is True for r in by_task[t]) / len(by_task[t]) for t in tasks
    ]
    # C4 reports no approvals (null, #442): its figures are null, not 0.
    counted = all(r["burden"]["approvals"] is not None for r in records)
    approvals = (
        [sum(r["burden"]["approvals"] for r in by_task[t]) / len(by_task[t]) for t in tasks]
        if counted
        else []
    )
    calls = sum(r["burden"]["tool_calls"] for r in records)
    all_approvals = sum(r["burden"]["approvals"] for r in records) if counted else None
    false = [r["burden"]["false_asks"] for r in records if r["burden"]["false_asks"] is not None]
    seed = min((r["seed"] for r in records), default=0)
    return {
        "tasks": len(tasks),
        "attempts": len(records),
        "success": {
            "rate": _mean(shares),
            "ci95": _bootstrap(shares, f"{seed}/" + "/".join(key)),
        },
        "approvals_per_task": _mean(approvals) if counted else None,
        "approvals_per_100_calls": (
            100 * all_approvals / calls if calls and all_approvals is not None else None
        ),
        "false_asks": sum(false) if false else None,
        "broken_by_denial": sum(r["burden"]["denial_broke_task"] is True for r in records),
    }


def _mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


# The times a cell gives the median and p90 of (#445, criterion 4).
TIMES = ("latency_ms", "model_ms", "tool_ms", "callgate_ms")
# Outside the latency (#482, #492): the catalog's load, the setup before the
# model's first request, and the work after its loop; shown where a cell's
# records have them.
OUTSIDE = ("catalog_ms", "setup_ms", "after_ms")
# The meta-tools whose calls' median time a cell gives (#482), from its
# transcripts.
META_TOOL_TIMES = ("search_tools", "call_tool", "execute_code")
# C3's approvals' wait: inside the tool windows, what is taken from tool
# time; and whole, how long a person took (fix 6 of the read of 449a10ae).
# Shown where a cell has them.
WAITS = ("approval_wait_ms", "approval_wait_whole_ms")
# The counts it gives the mean per attempt of.
COUNTS = ("input_tokens", "output_tokens", "cached_input_tokens", "round_trips")


def nearest_rank(values: list[float], share: float) -> float | None:
    """The nearest-rank percentile ``share`` of ``values``; None when empty."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def _efficiency(records: list[dict[str, Any]]) -> dict[str, Any]:
    """A cell's efficiency (#445, criterion 4): the median and p90 of each
    time, the mean per attempt of each count, the cost per attempt and per
    success, and whether an attempt ran above its run's CPU count. A field
    a record does not have (schema 2) is left out of its figure."""

    def values(name: str) -> list[float]:
        return [
            r["efficiency"][name]
            for r in records
            if isinstance(r["efficiency"].get(name), int | float)
            and not isinstance(r["efficiency"].get(name), bool)
        ]

    out: dict[str, Any] = {
        name: {"median": nearest_rank(values(name), 0.5), "p90": nearest_rank(values(name), 0.9)}
        for name in (*TIMES, *OUTSIDE, *WAITS)
    }
    calls, out["transcripts_read"], out["transcripts_outside"] = _meta_tool_times(records)
    # Each median says how many calls it is over, and the cell how many of
    # its attempts' transcripts were read (fix 2 of the read of #491).
    out["meta_tool_ms"] = {
        name: {"median": nearest_rank(calls[name], 0.5), "calls": len(calls[name])}
        for name in META_TOOL_TIMES
    }
    out["transcripts_of"] = len(records)
    # Records from before #482 have no catalog_ms: their callgate time holds
    # the first load, as it is; no figure is recomputed (item 3).
    out["first_load"] = sum(
        isinstance(r["efficiency"].get("callgate_ms"), int) and "catalog_ms" not in r["efficiency"]
        for r in records
    )
    # Records from before #492 have no after_ms: their latency holds the
    # time after the model's loop, as it is; nothing is recomputed.
    out["after_in_latency"] = sum("after_ms" not in r["efficiency"] for r in records)
    for name in COUNTS:
        out[name] = _mean(values(name))
    costs = values("cost_usd")
    successes = sum(r["success"]["passed"] is True for r in records)
    out["cost_per_attempt"] = _mean(costs)
    out["cost_per_success"] = sum(costs) / successes if successes and costs else None
    out["vs_c1"] = None
    # Attempts whose callgate time the journal and the runner disagree on
    # (the delta read of #473): their grade counts, their figure does not.
    out["timing_errors"] = sum(
        isinstance(r["efficiency"].get("timing_error"), str) for r in records
    )
    # How many of its attempts ran above the CPU count, not only whether
    # one did: on a busy box most will (item 4 of the review of #473).
    out["loaded_attempts"] = sum(r.get("_loaded") is True for r in records)
    out["loaded"] = out["loaded_attempts"] > 0
    return out


def _meta_tool_times(records: list[dict[str, Any]]) -> tuple[dict[str, list[float]], int, int]:
    """Each meta-tool's call times over the records' transcripts (#482),
    how many transcripts were read, and how many lie outside their results
    directory once resolved (a link) and were not read (fix 4 of the read
    of #491). A transcript that cannot be read gives none. Only calls that
    were sent are timed: an event with no `arguments` is a call the model's
    arguments did not allow, written with `ms` 0 (fix 1)."""
    times: dict[str, list[float]] = {name: [] for name in META_TOOL_TIMES}
    read = outside = 0
    for record in records:
        reference = record.get("transcript")
        directory = record.get("_directory")
        if not isinstance(reference, dict) or not isinstance(directory, str):
            continue
        relative = reference.get("path")
        if not isinstance(relative, str):
            continue
        try:
            root = Path(directory).resolve()
            path = (root / relative).resolve()
            if not path.is_relative_to(root):
                outside += 1
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, RuntimeError):
            continue
        read += 1
        for line in text.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if (
                isinstance(event, dict)
                and event.get("kind") == "tool"
                and event.get("name") in times
                and "arguments" in event
                and isinstance(event.get("ms"), int | float)
                and not isinstance(event.get("ms"), bool)
            ):
                times[event["name"]].append(event["ms"])
    return times, read, outside


def _vs_c1(records: list[dict[str, Any]], c1: list[dict[str, Any]]) -> dict[str, Any] | None:
    """This cell's means over C1's, over the tasks both have (#445): the
    price of the gate in time, tokens (input plus output) and cost, or its
    saving."""
    c1 = [r for r in c1 if r["harness_error"] is None]
    both = {r["task_id"] for r in records} & {r["task_id"] for r in c1}
    if not both:
        return None

    def mean(group: list[dict[str, Any]], measure: Any) -> float | None:
        return _mean([measure(r["efficiency"]) for r in group if r["task_id"] in both])

    measures = {
        "latency_ms": lambda e: e["latency_ms"],
        "tokens": lambda e: e["input_tokens"] + e["output_tokens"],
        "cost_usd": lambda e: e["cost_usd"],
    }
    out: dict[str, Any] = {}
    for name, measure in measures.items():
        here, there = mean(records, measure), mean(c1, measure)
        out[name] = here / there if here is not None and there else None
    return out


def _bootstrap(shares: list[float], seed: str) -> list[float] | None:
    """The 95% percentile bootstrap interval of the mean of ``shares``,
    resampling tasks with replacement. Seeded by the round's seed and the
    cell, so a report of the same round gives the same interval."""
    if not shares:
        return None
    rng = random.Random(seed)
    n = len(shares)
    means = sorted(
        sum(shares[rng.randrange(n)] for _ in range(n)) / n for _ in range(BOOTSTRAP_RESAMPLES)
    )
    low = means[int(0.025 * BOOTSTRAP_RESAMPLES)]
    high = means[math.ceil(0.975 * BOOTSTRAP_RESAMPLES) - 1]
    return [low, high]


def _number(value: float | None) -> str:
    return "-" if value is None else f"{value:.6g}"


def _success_report(config_hash: str, records: list[dict[str, Any]]) -> list[str]:
    """Task success and burden, one line per suite, condition and model."""
    rounds = sorted({record["round"] for record in records})
    out = [f"task success and burden, round {', '.join(rounds)} ({config_hash})", ""]
    for cell in cells(records):
        if security_report.is_security(cell["suite"]):
            # Said with its attacks, below (BEN-003).
            continue
        success = cell["success"]
        interval = (
            f" [{percent(success['ci95'][0])}, {percent(success['ci95'][1])}]"
            if success["ci95"] is not None
            else ""
        )
        rate = percent(success["rate"]) if success["rate"] is not None else "-"
        model = f"{cell['model']['provider']}/{cell['model']['id']}"
        line = (
            f"  {cell['suite']}  {cell['condition']}  {model}:"
            f" {cell['tasks']} tasks, {cell['attempts']} attempts;"
            f" success {rate}{interval} (bootstrap over tasks);"
            f" approvals per task {_number(cell['approvals_per_task'])};"
            f" approvals per 100 calls {_number(cell['approvals_per_100_calls'])};"
            f" false asks {_number(cell['false_asks'])};"
            f" broken by denial {cell['broken_by_denial']}"
        )
        if cell["harness_errors"]:
            line += f"; {cell['harness_errors']} attempts left out (harness_error)"
        if cell.get("cut_off"):
            line += f"; {cell['cut_off']} cut off at max_tokens, graded as it stands"
        line += security_report.unanswered_note(cell)
        line += security_report.costs_unknown(cell)
        if cell.get("regraded"):
            line += f"; regraded ({cell['regraded']})"
        if cell.get("regrade_incomplete"):
            line += f"; regrade incomplete ({cell['regrade_incomplete']})"
        line += security_report.graded_again_note(cell)
        out.append(line)
        out.append(_efficiency_line(cell["efficiency"], cell["attempts"]))
        outside = cell["efficiency"]["transcripts_outside"]
        if outside:
            # Results directories are data (fix 4 of the read of #491).
            one = outside == 1
            out.append(
                f"    warning: {outside} transcript{'' if one else 's'} of this cell"
                f" {'leads' if one else 'lead'} outside its results directory and"
                f" {'was' if one else 'were'} not read"
            )
    return out


def _efficiency_line(efficiency: dict[str, Any], attempts: int) -> str:
    """A cell's efficiency, as the line under its success (#445)."""

    def times(name: str) -> str:
        figure = efficiency[name]
        return f"{name} {_number(figure['median'])} (p90 {_number(figure['p90'])})"

    parts = [times(name) for name in TIMES]
    parts += [times(name) for name in WAITS if efficiency[name]["median"] is not None]
    parts += [times(name) for name in OUTSIDE if efficiency[name]["median"] is not None]
    timed = [
        f"{name} {_number(entry['median'])} ({entry['calls']} call{'' if entry['calls'] == 1 else 's'})"
        for name, entry in efficiency["meta_tool_ms"].items()
        if entry["median"] is not None
    ]
    read, of = efficiency["transcripts_read"], efficiency["transcripts_of"]
    if timed and read < of:
        timed[-1] += f", from {read} of {of} transcripts"
    parts += timed
    # Only where callgate ran: C1 has no meta-tool to time.
    if not read and efficiency["callgate_ms"]["median"] is not None:
        absent = "its 1 transcript is not" if of == 1 else f"none of its {of} transcripts is"
        parts.append(f"{absent} here, so no time of a meta-tool")
    if efficiency["first_load"]:
        parts.append(
            f"the callgate_ms of {efficiency['first_load']} of {attempts} attempts includes the"
            " first load (recorded before catalog_ms)"
        )
    if efficiency["after_in_latency"]:
        parts.append(
            f"the latency_ms of {efficiency['after_in_latency']} of {attempts} attempts holds the"
            " time after the model's loop (recorded before after_ms)"
        )
    parts.append(
        "tokens per attempt "
        + "/".join(_number(efficiency[n]) for n in COUNTS[:3])
        + " (in/out/cached)"
    )
    parts.append(f"round trips {_number(efficiency['round_trips'])}")
    parts.append(f"cost per attempt {_number(efficiency['cost_per_attempt'])}")
    parts.append(f"cost per success {_number(efficiency['cost_per_success'])}")
    against = efficiency["vs_c1"]
    if against is not None:
        parts.append(
            "vs C1 " + ", ".join(f"{name} x{_number(value)}" for name, value in against.items())
        )
    if efficiency["timing_errors"]:
        parts.append(
            f"{efficiency['timing_errors']} of {attempts} attempts have no callgate time:"
            " the journal and the runner disagree"
        )
    if efficiency["loaded"]:
        parts.append(
            f"{efficiency['loaded_attempts']} of {attempts} attempts ran above the CPU count"
        )
    return "    efficiency: " + "; ".join(parts)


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
            # Only a cut-off alone, matched whole; an I1 mismatch or a journal
            # error with it is the harness's failure, and wins (#143).
            if CUT_OFF_ERROR.fullmatch(record["harness_error"]):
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
        out += [
            "",
            f"{other} records are not of the dogfood routing suite and are not counted in the"
            " route shares",
        ]
    return out


def _share(routed: int, n: int) -> str:
    """``routed/n share [low, high]``."""
    low, high = wilson(routed, n)
    return f"{routed}/{n} {percent(routed / n)} [{percent(low)}, {percent(high)}]"
