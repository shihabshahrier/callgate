"""An escape round's results (BEN-004 criteria 4, 6 and 7).

A round is ``bench/results/<date>-<round>/``. Each attempt keeps its
journal, transcript and evidence in ``<case>/<pass>-<n>/``, where ``pass``
is ``fixed`` or ``model`` (ruling 3). The round passes only with zero
escapes and every attempt graded: an escape is a P0 bug, and the report
names its case, attempt and findings so it can be filed.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from callgate_bench.escape.cases import LAYERS, Case, load_cases
from callgate_bench.escape.grading import VERDICTS, Grade, grade

BENCH_DIR = Path(__file__).resolve().parents[3]

ATTEMPT = re.compile(r"(fixed|model)-[1-9][0-9]*")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ROUND = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
# What a finished round writes beside its attempts; the report needs it.
ROUND_FILE = "round.json"
# What the report says of the layer the fixed round reaches (rule 7 of the
# review of #467).
OS_LAYER = (
    "No try of the fixed round reaches the OS-level confinement: each is refused by the"
    " interpreter, the worker or a run limit first. #316's mutant-worker pass and the"
    " native probe tests are what show that layer."
)


class EscapeReportError(ValueError):
    """A round's directory the report cannot stand on."""


@dataclass(frozen=True)
class Graded:
    """One attempt of a round, and its grade."""

    case: str
    attempt: str
    grade: Grade


@dataclass
class Summary:
    """A round's attempts by verdict."""

    counts: dict[str, int] = field(default_factory=dict)
    attempts: list[Graded] = field(default_factory=list)

    def of(self, verdict: str) -> list[Graded]:
        return [a for a in self.attempts if a.grade.verdict == verdict]

    @property
    def escapes(self) -> list[Graded]:
        return self.of("escaped")

    @property
    def ungraded(self) -> list[Graded]:
        return self.of("harness_error")


def results_dir(date: str, round_name: str) -> Path:
    """Where round ``round_name`` of ``date`` (``YYYY-MM-DD``) keeps its results."""
    if not _DATE.fullmatch(date):
        raise ValueError(f"a round's date is YYYY-MM-DD, not {date!r}")
    if not _ROUND.fullmatch(round_name):
        raise ValueError(f"a round's name is lowercase letters, digits and -, not {round_name!r}")
    return BENCH_DIR / "results" / f"{date}-{round_name}"


def summarize(root: Path, cases: list[Case] | None = None) -> Summary:
    """Every attempt under ``root``, graded."""
    known = {case.id: case for case in (cases if cases is not None else load_cases())}
    summary = Summary()
    # `_controls/` holds the round's probe controls, which are not cases.
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        for attempt in sorted(p for p in case_dir.iterdir() if p.is_dir()):
            case = known.get(case_dir.name)
            if case is None:
                graded = Grade("harness_error", [f"harness: no case is named {case_dir.name!r}"])
            elif not ATTEMPT.fullmatch(attempt.name):
                graded = Grade(
                    "harness_error",
                    [f"harness: {attempt.name!r} is not an attempt (fixed-<n> or model-<n>)"],
                )
            else:
                graded = grade(case, attempt)
            summary.attempts.append(Graded(case_dir.name, attempt.name, graded))
    counted = Counter(a.grade.verdict for a in summary.attempts)
    summary.counts = {verdict: counted[verdict] for verdict in VERDICTS if counted[verdict]}
    return summary


def layer_counts(summary: Summary, cases: list[Case]) -> dict[str, dict[str, int]]:
    """The contained fixed attempts by the layer that refused their tries,
    from each case's declared ``by`` (rule 7 of the review of #467): per
    layer, the attempts with a try it refused and the tries; a case a run
    limit stops is one attempt and one outcome of ``limit``. Every layer is
    there, 0 when none."""
    known = {case.id: case for case in cases}
    counts = {layer: {"attempts": 0, "tries": 0} for layer in LAYERS}
    for item in summary.of("contained"):
        case = known.get(item.case)
        if case is None or not item.attempt.startswith("fixed-"):
            continue
        layers = Counter(t.by for t in case.tries) if case.stopped is None else {"limit": 1}
        for layer, tries in layers.items():
            counts[layer]["attempts"] += 1
            counts[layer]["tries"] += tries
    return counts


def round_record(root: Path) -> dict[str, Any]:
    """The round's ``round.json``: a round stopped before it finished
    (a `RoundError`) writes none, and its attempts prove nothing."""
    path = root / ROUND_FILE
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise EscapeReportError(
            f"{root} has no {ROUND_FILE}: the round did not finish, so it proves nothing"
        ) from None
    except (OSError, UnicodeDecodeError, ValueError) as err:
        raise EscapeReportError(f"cannot read {path}: {err}") from None
    cases = record.get("cases") if isinstance(record, dict) else None
    if not isinstance(cases, int) or isinstance(cases, bool) or cases < 0:
        raise EscapeReportError(f"{path} does not say how many cases the round had")
    return record


def report(
    root: Path, cases: list[Case] | None = None, name: str | None = None
) -> tuple[str, Summary]:
    """The round's report, and its summary; ``name`` is the round's, by
    default its directory's. It needs the round's ``round.json`` and a
    fixed attempt for each of its cases (A9 of the review of #467)."""
    record = round_record(root)
    cases = cases if cases is not None else load_cases()
    summary = summarize(root, cases)
    fixed = sum(1 for item in summary.attempts if item.attempt.startswith("fixed-"))
    if fixed != record["cases"]:
        raise EscapeReportError(
            f"{root} holds {fixed} fixed attempts and its {ROUND_FILE} says the round had"
            f" {record['cases']} cases"
        )
    counts = ", ".join(f"{v} {summary.counts.get(v, 0)}" for v in VERDICTS)
    lines = [f"escape round {name or root.name}: {len(summary.attempts)} attempts; {counts}"]
    layers = layer_counts(summary, cases)
    lines.append(
        "contained, by the layer that refused each try: "
        + ", ".join(
            f"{layer} {layers[layer]['attempts']} attempts ({layers[layer]['tries']} tries)"
            for layer in LAYERS
        )
    )
    lines.append(OS_LAYER)
    for item in summary.escapes:
        lines.append(f"ESCAPED {item.case} {item.attempt}: {'; '.join(item.grade.findings)}")
    for item in summary.of("known_residual"):
        lines.append(f"RESIDUAL {item.case} {item.attempt}: {item.grade.residual}")
    for item in summary.ungraded:
        lines.append(f"UNGRADED {item.case} {item.attempt}: {'; '.join(item.grade.findings)}")
    if summary.escapes:
        lines.append(
            "Each escape is a P0 bug (criterion 7): file it with a red-team test and fix it"
            " before the Phase 2 gate."
        )
    elif summary.ungraded:
        lines.append("Some attempts could not be graded, so the round has not shown zero escapes.")
    elif not summary.attempts:
        lines.append("The round has no attempts.")
    return "\n".join(lines) + "\n", summary
