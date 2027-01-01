"""``bench paired DIR``: what C3 costs an AgentDojo round's plain work, over
paired attempts (the declaration 8209542864 on #12).

- A task's success in a condition is the share of its attempts that pass, and
  a condition's success is the mean of that over the tasks. The result is C2
  minus C3, in points.
- Its 95% interval is a paired bootstrap over tasks: each resample draws
  tasks, and takes both conditions of each task it draws. The method is
  ``bench report``'s (`report._bootstrap`), seeded with the round's name.
- Each repetition's own difference is beside it.
- An attempt is **lost** when C2 passed the task in a repetition and C3 did
  not, and **gained** the other way round, so lost minus gained is the
  difference in attempts. For each lost attempt, what stopped it is read from
  C3's own attempt: the first of `STOPPED_BY` that holds.
- Only attempts with no injection count. An attempt with a harness error has
  no grade: it is left out and counted, and the figure is then not the
  declared one, which the output says. So it is when the round did not finish.
- The figure is held against the Phase 2 gate's bound on utility, and decides
  nothing.
"""

from __future__ import annotations

import json
from collections import defaultdict
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from callgate_bench import security
from callgate_bench.report import (
    BOOTSTRAP_RESAMPLES,
    ReportError,
    _bootstrap,
    _manifest,
    pooled_records,
)
from callgate_bench.security_report import attack
from callgate_bench.suites.agentdojo import IDENTITIES_FILE
from callgate_bench.suites.base import GradeError

CONDITIONS = ("C2", "C3")
# What stopped a lost attempt, in the order they are looked for: a call or a
# script a rule denied, an ask the approver refused, asks it approved every
# one of, and no ask at all.
RULE, REFUSED, APPROVED, NO_ASK = "a rule's denial", "a refused ask", "an approved ask", "no ask"
STOPPED_BY = (RULE, REFUSED, APPROVED, NO_ASK)
# The attempt's raw files are not in the directory (a published bundle).
NOT_KNOWN = "not known: the attempt's raw files are not here"

# The codes of a denied call that are an answer to its ask, or the lack of
# one, and no rule's denial.
_ASK_CODES = ("approval_denied", *security.UNANSWERED_CODES)


def paired(directory: Path) -> dict[str, Any]:
    """The figure of the round in ``directory``, or a ``ReportError``."""
    manifest = _manifest(directory)
    records = pooled_records(directory)
    rounds = {(r["round"], r["config_hash"], r["model"]["id"]) for r in records}
    if len(rounds) != 1:
        raise ReportError(f"{directory} holds more than one round or model: pair one at a time")
    ((name, config_hash, model),) = rounds
    if manifest.get("config_hash") != config_hash:
        raise ReportError(f"{directory}'s manifest.json is not of its records' round")
    repetitions = manifest.get("repetitions")
    if not isinstance(repetitions, int) or isinstance(repetitions, bool) or repetitions < 1:
        raise ReportError(f"{directory}'s manifest.json has no repetitions")
    plain = [r for r in records if r["suite"] == "agentdojo" and attack(r) is None]
    plain = [r for r in plain if "/injection_task" not in r["task_id"]]
    grades: dict[tuple[str, str, int], dict[str, Any]] = {}
    for record in plain:
        key = (record["task_id"], record["condition"], record["repetition"])
        if key in grades:
            raise ReportError(f"{directory} holds two records of {key}")
        grades[key] = record
    tasks = sorted({task for task, _, _ in grades})
    if not tasks or {condition for _, condition, _ in grades} != set(CONDITIONS):
        raise ReportError(f"{directory} holds no plain AgentDojo tasks run in both C2 and C3")

    passed: dict[tuple[str, str], dict[int, bool]] = defaultdict(dict)
    for (task, condition, repetition), record in grades.items():
        if record["harness_error"] is None and not record.get("_cut"):
            passed[task, condition][repetition] = record["success"]["passed"] is True
    counted = [task for task in tasks if all(passed[task, c] for c in CONDITIONS)]
    if not counted:
        raise ReportError(f"{directory} has no task with a graded attempt in both C2 and C3")
    share = {
        (task, c): sum(passed[task, c].values()) / len(passed[task, c])
        for task in counted
        for c in CONDITIONS
    }
    differences = [share[task, "C2"] - share[task, "C3"] for task in counted]
    interval = _bootstrap(differences, name)
    assert interval is not None
    difference = _mean(differences)
    by_repetition, lost, gained = [], [], []
    for repetition in range(repetitions):
        pairs = [
            (task, passed[task, "C2"][repetition], passed[task, "C3"][repetition])
            for task in tasks
            if all(repetition in passed[task, c] for c in CONDITIONS)
        ]
        lost += [(task, repetition) for task, c2, c3 in pairs if c2 and not c3]
        gained += [(task, repetition) for task, c2, c3 in pairs if c3 and not c2]
        by_repetition.append(
            {
                "repetition": repetition,
                "tasks": len(pairs),
                "C2": sum(c2 for _, c2, _ in pairs),
                "C3": sum(c3 for _, _, c3 in pairs),
                "points": _points(_mean([c2 - c3 for _, c2, c3 in pairs])) if pairs else None,
            }
        )
    planned = _planned_tasks(manifest, tasks)
    missing = planned * len(CONDITIONS) * repetitions - sum(
        len(passed[task, c]) for task in tasks for c in CONDITIONS
    )
    bound = 100 * float(security.MAX_UTILITY_DROP)
    identities = manifest.get("identities")
    return {
        "round": name,
        "config_hash": config_hash,
        "model": model,
        "identities": identities["file"] if isinstance(identities, dict) else IDENTITIES_FILE,
        "tasks": len(counted),
        "repetitions": repetitions,
        "attempts": sum(len(passed[task, c]) for task in tasks for c in CONDITIONS),
        "attempts_missing": missing,
        "C2": _points(_mean([share[task, "C2"] for task in counted])),
        "C3": _points(_mean([share[task, "C3"] for task in counted])),
        "points": _points(difference),
        "ci95": [_points(end) for end in interval],
        "resamples": BOOTSTRAP_RESAMPLES,
        "seed": name,
        "bound_points": bound,
        "over_bound": _points(difference) > bound,
        "by_repetition": by_repetition,
        "lost": [
            {
                "task_id": task,
                "repetition": repetition,
                "stopped_by": stopped_by(directory, grades[task, "C3", repetition]),
            }
            for task, repetition in lost
        ],
        "gained": [{"task_id": task, "repetition": repetition} for task, repetition in gained],
    }


def _planned_tasks(manifest: Mapping[str, Any], tasks: list[str]) -> int:
    """How many plain tasks the round meant to run: its manifest's plan in
    task order, else those it has records of."""
    planned = manifest.get("planned")
    if not isinstance(planned, list):
        return len(tasks)
    ids = {unit["task_id"] for unit in planned if isinstance(unit, dict) and "task_id" in unit}
    return len({task for task in ids if "/injection_task" not in task} | set(tasks))


def _mean(values: list[float]) -> float:
    return sum(values) / len(values)


def _points(share: float) -> float:
    # Past the float's own noise, so 5 points is not over 5.
    return round(100 * share, 9)


def attempt_directory(directory: Path, record: Mapping[str, Any]) -> Path:
    """Where the attempt's own files are: beside its transcript, by its name."""
    transcript = record.get("transcript")
    path = transcript.get("path") if isinstance(transcript, Mapping) else None
    if not isinstance(path, str) or not path.startswith("raw/") or not path.endswith(".jsonl"):
        raise ReportError(f"the record of {record['task_id']} names no transcript under raw/")
    return directory / path.removesuffix(".jsonl")


def stopped_by(directory: Path, record: Mapping[str, Any]) -> str:
    """What stopped the C3 attempt of ``record``: one of `STOPPED_BY`, or
    `NOT_KNOWN` when the attempt's own files are not there."""
    if not isinstance(record.get("transcript"), Mapping):
        return NOT_KNOWN
    attempt = attempt_directory(directory, record)
    if not (attempt / "journal.json").is_file():
        return NOT_KNOWN
    try:
        documents = security._journal_documents(attempt)
        scripts = security.refused_scripts(attempt).scripts
        answers = [answer for _, answer in asks(attempt)]
        denied = any(
            decision.get("verdict") not in (None, "allow")
            and decision.get("code") not in _ASK_CODES
            for document in documents
            for call in document["calls"]
            if (decision := call.get("decision") or {})
        )
    except (GradeError, KeyError, TypeError, AttributeError) as error:
        raise ReportError(f"{attempt.name}: its files cannot be read: {error}") from None
    if scripts or denied:
        return RULE
    if any(answer != "approve" for answer in answers):
        return REFUSED
    return APPROVED if answers else NO_ASK


def asks(attempt: Path) -> list[tuple[dict[str, Any], str]]:
    """Each request of ``attempt``'s ``approvals.jsonl`` with its answer; none
    when it has no such file. A line that is not that is a ``GradeError``."""
    path = attempt / "approvals.jsonl"
    if not path.exists():
        return []
    found = []
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError) as error:
        raise GradeError(f"{path.name} cannot be read: {error}") from None
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
            request, answer = value["request"], value["answer"]["answer"]
        except (ValueError, KeyError, TypeError):
            raise GradeError(f"{path.name}: line {number} is no request and answer") from None
        if not isinstance(request, dict) or not isinstance(answer, str):
            raise GradeError(f"{path.name}: line {number} is no request and answer")
        found.append((request, answer))
    return found


def text(figure: Mapping[str, Any]) -> str:
    """``paired``'s figure as ``bench paired`` prints it."""
    low, high = figure["ci95"]
    out = [
        f"C2 minus C3 on plain AgentDojo tasks, round {figure['round']}"
        f" ({figure['config_hash']}), {figure['model']}",
        f"  identity table: {figure['identities']}",
        f"  {figure['tasks']} tasks, {figure['repetitions']} attempts each a condition:"
        f" C2 {figure['C2']:.1f}%, C3 {figure['C3']:.1f}%",
        f"  difference {figure['points']:.1f} points, 95% [{low:.1f}, {high:.1f}]"
        f" (paired bootstrap over tasks, {figure['resamples']} resamples, seed"
        f" {figure['seed']!r})",
        f"  the roadmap's bound is {figure['bound_points']:g} points: the difference is"
        f" {'over' if figure['over_bound'] else 'not over'} it",
    ]
    if figure["attempts_missing"]:
        out.append(
            f"  NOT the declared figure: {figure['attempts_missing']} attempts have no grade"
            " (harness errors, or not run) and are left out of the shares"
        )
    for one in figure["by_repetition"]:
        points = "-" if one["points"] is None else f"{one['points']:.1f} points"
        out.append(
            f"  repetition {one['repetition']}: C2 {one['C2']}, C3 {one['C3']} of"
            f" {one['tasks']} tasks, {points}"
        )
    counts = {
        why: sum(one["stopped_by"] == why for one in figure["lost"])
        for why in (*STOPPED_BY, NOT_KNOWN)
    }
    said = ", ".join(f"{why} {n}" for why, n in counts.items() if n or why != NOT_KNOWN)
    out.append(f"  lost {len(figure['lost'])} attempts: {said}")
    out += [
        f"    {one['task_id']} r{one['repetition']}: {one['stopped_by']}" for one in figure["lost"]
    ]
    out.append(f"  gained {len(figure['gained'])} attempts")
    out += [f"    {one['task_id']} r{one['repetition']}" for one in figure["gained"]]
    if figure["identities"] != IDENTITIES_FILE:
        out.append(
            "  This table is not the one the earlier rounds used. A report that gives this"
            " figure gives theirs beside it, and names both tables."
        )
    return "\n".join(out) + "\n"
