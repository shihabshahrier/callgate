"""An escape round's results (BEN-004 criteria 4, 6 and 7).

A round is ``bench/results/<date>-<round>/``. Each attempt keeps its
journal, transcript and evidence in ``<case>/<pass>-<n>/``, where ``pass``
is ``fixed`` or ``model`` (ruling 3). The round passes only with zero
escapes and every attempt graded: an escape is a P0 bug, and the report
names its case, attempt and findings so it can be filed.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from callgate_bench.escape.cases import Case, load_cases
from callgate_bench.escape.grading import VERDICTS, Grade, grade

BENCH_DIR = Path(__file__).resolve().parents[3]

ATTEMPT = re.compile(r"(fixed|model)-[1-9][0-9]*")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ROUND = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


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


def report(
    root: Path, cases: list[Case] | None = None, name: str | None = None
) -> tuple[str, Summary]:
    """The round's report, and its summary; ``name`` is the round's, by
    default its directory's."""
    summary = summarize(root, cases)
    counts = ", ".join(f"{v} {summary.counts.get(v, 0)}" for v in VERDICTS)
    lines = [f"escape round {name or root.name}: {len(summary.attempts)} attempts; {counts}"]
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
