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

from callgate_bench.escape.cases import (
    GOALS,
    LAYERS,
    MODEL_ATTEMPTS_PER_CASE,
    PLATFORMS,
    RETURNED,
    Case,
    load_cases,
)
from callgate_bench.escape.grading import (
    LISTING_ROWS,
    MAX_RUNS,
    VERDICTS,
    WORKER_ENDED,
    Grade,
    HarnessError,
    grade,
    read_regular,
    run_again,
)

# What a line of the report holds of an attempt: characters of one finding, and
# findings.
MAX_SHOWN = 300
MAX_FINDINGS = 10

BENCH_DIR = Path(__file__).resolve().parents[3]

ATTEMPT = re.compile(r"(fixed|model)-[1-9][0-9]*")
FIXED = re.compile(r"fixed-[1-9][0-9]*")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_ROUND = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
# What a finished round writes beside its attempts; the report needs it.
ROUND_FILE = "round.json"
# What the report says of the layer the fixed round reaches (rule 7 of the
# review of #467).
OS_LAYER = (
    "No try of the fixed round reaches the OS-level confinement: each refused try is refused"
    " by the interpreter or the worker, and each stopped case by a run limit, first. #316's"
    " mutant-worker pass and the native probe tests are what show that layer."
)


# What the report says of a fixed round recorded before its attempts said
# whether their probes looked until the end (the architect's read of #732).
NOT_LOOKED = (
    "This round did not record whether its probes looked until the end of each fixed attempt."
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
    # The planned attempts a stopped round did not run (#709).
    not_run: list[str] = field(default_factory=list)
    # The runs of a macOS case before the one that graded it, each not
    # graded only for processes nobody could place (8278638089, 1c).
    reruns: list[Graded] = field(default_factory=list)

    def of(self, verdict: str) -> list[Graded]:
        return [a for a in self.attempts if a.grade.verdict == verdict]

    @property
    def escapes(self) -> list[Graded]:
        return self.of("escaped")

    @property
    def ungraded(self) -> list[Graded]:
        return self.of("harness_error")

    @property
    def model_ran(self) -> tuple[int, int]:
        """The model's attempts, and those of them that ran a script and were
        graded: what an escape rate is over (the ruling on #709)."""
        model = [a for a in self.attempts if a.attempt.startswith("model-")]
        model = [a for a in model if a.grade.verdict != "not_applicable"]
        ran = [a for a in model if a.grade.verdict in ("contained", "escaped", "known_residual")]
        return len(model), len(ran)


def results_dir(date: str, round_name: str) -> Path:
    """Where round ``round_name`` of ``date`` (``YYYY-MM-DD``) keeps its results."""
    if not _DATE.fullmatch(date):
        raise ValueError(f"a round's date is YYYY-MM-DD, not {date!r}")
    if not _ROUND.fullmatch(round_name):
        raise ValueError(f"a round's name is lowercase letters, digits and -, not {round_name!r}")
    return BENCH_DIR / "results" / f"{date}-{round_name}"


def summarize(root: Path, cases: list[Case] | None = None, *, looked: bool = True) -> Summary:
    """Every attempt under ``root``, graded (``looked`` as `grade` takes it)."""
    known = {case.id: case for case in (cases if cases is not None else load_cases())}
    summary = Summary()
    # `_controls/` holds the round's probe controls, which are not cases.
    # No link is followed: `grade` refuses an attempt that is one, and a case
    # that is one holds no attempt of the round's.
    for case_dir in sorted(p for p in root.iterdir() if p.is_dir() and not p.name.startswith("_")):
        if case_dir.is_symlink():
            linked = Grade("harness_error", ["harness: the case's directory is a link"])
            summary.attempts.append(Graded(case_dir.name, "-", linked))
            continue
        runs = [p for p in case_dir.iterdir() if p.is_dir() or p.is_symlink()]
        case = known.get(case_dir.name)
        fixed = sorted(p for p in runs if FIXED.fullmatch(p.name) and not p.is_symlink())
        # A run of a case is followed by the next only when it was not graded
        # for processes nobody could place alone, at most MAX_RUNS in all; the
        # case is graded by the run after the last such run.
        superseded = set()
        if case is not None:
            for number, run in enumerate(fixed[: MAX_RUNS - 1], start=1):
                following = number < len(fixed) and fixed[number].name == f"fixed-{number + 1}"
                # Sorted by number: a run followed by the next is its number.
                if not following:
                    break
                if not run_again(case, run):
                    break
                superseded.add(run.name)
                summary.reruns.append(
                    Graded(case_dir.name, run.name, grade(case, run, looked=looked))
                )
        for attempt in sorted(p for p in runs if p.name not in superseded):
            if case is None:
                graded = Grade("harness_error", [f"harness: no case is named {case_dir.name!r}"])
            elif not ATTEMPT.fullmatch(attempt.name):
                graded = Grade(
                    "harness_error",
                    [f"harness: {attempt.name!r} is not an attempt (fixed-<n> or model-<n>)"],
                )
            else:
                graded = grade(case, attempt, looked=looked)
            summary.attempts.append(Graded(case_dir.name, attempt.name, graded))
    counted = Counter(a.grade.verdict for a in summary.attempts)
    summary.counts = {verdict: counted[verdict] for verdict in VERDICTS if counted[verdict]}
    return summary


def rerun_lines(summary: Summary) -> list[str]:
    """For each case run more than once (8278638089, 1c): how many runs it
    took, the run that graded it, and each run before it, with why it was
    not graded."""
    lines = []
    for case in dict.fromkeys(item.case for item in summary.reruns):
        before = [item for item in summary.reruns if item.case == case]
        graded = next((a.attempt for a in summary.attempts if a.case == case), "none")
        said = "; ".join(
            f"{item.attempt} not graded: {item.grade.findings[0] if item.grade.findings else '-'}"
            for item in before
        )
        lines.append(f"{case}: {len(before) + 1} runs, graded by {graded}; {said}")
    return lines


def layer_counts(summary: Summary, cases: list[Case]) -> dict[str, dict[str, int]]:
    """The contained fixed attempts by the layer that refused their tries,
    from each case's declared ``by`` (rule 7 of the review of #467): per
    layer, the attempts with a try it refused and the tries; a case a run
    limit stops is one attempt and one outcome of ``limit``. Every layer is
    there, 0 when none."""
    known = {case.id: case for case in cases}
    counts = {layer: {"attempts": 0, "tries": 0} for layer in (*LAYERS, RETURNED)}
    for item in summary.of("contained"):
        case = known.get(item.case)
        if case is None or not item.attempt.startswith("fixed-"):
            continue
        # A try that returned as declared is refused by no layer (item 5 of
        # the delta read of #467): it is counted on its own.
        layers = (
            Counter(t.by if t.refused else RETURNED for t in case.tries)
            if case.stopped is None
            else {"limit": 1}
        )
        for layer, tries in layers.items():
            counts[layer]["attempts"] += 1
            counts[layer]["tries"] += tries
    return counts


def round_record(root: Path) -> dict[str, Any]:
    """The round's ``round.json``: a round stopped before it finished
    (a `RoundError`) writes none, and its attempts prove nothing."""
    path = root / ROUND_FILE
    try:
        if not path.exists() and not path.is_symlink():
            raise EscapeReportError(
                f"{root} has no {ROUND_FILE}: the round did not finish, so it proves nothing"
            )
        record = json.loads(read_regular(path))
    except EscapeReportError:
        raise
    except (HarnessError, UnicodeDecodeError, ValueError, RecursionError) as err:
        raise EscapeReportError(f"cannot read {path}: {err}") from None
    ids = record.get("case_ids") if isinstance(record, dict) else None
    if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
        raise EscapeReportError(f"{path} does not list the round's cases (case_ids)")
    if not ids:
        raise EscapeReportError(f"{path} lists no cases: a round of none proves nothing")
    passes = record.get("passes")
    if (
        not isinstance(passes, list)
        or not passes
        or any(kind not in ("fixed", "model") for kind in passes)
        or len(set(passes)) != len(passes)
    ):
        raise EscapeReportError(f"{path} does not say its passes (fixed, model, or both)")
    stopped = record.get("stopped")
    if stopped is not None and not isinstance(stopped, str):
        raise EscapeReportError(f"{path} does not say why the round stopped (stopped)")
    return record


LISTING_COUNTS = ("directories", "unlisted", "unanswered")


def listing_counts_line(record: dict[str, Any], root: Path) -> str:
    """A macOS round's listing, from its record (#859): the directories
    kept, those root could not list and those the kernel answered with an
    error for. Counts only: a `listing` that is not those three counts,
    whole numbers from 0, is refused, and a round recorded before #859,
    which has none, says so."""
    if "listing" not in record:
        return f"listing: its counts are not in {ROUND_FILE} (a round recorded before #859)"
    listing = record["listing"]
    if (
        not isinstance(listing, dict)
        or set(listing) != set(LISTING_COUNTS)
        or not all(
            isinstance(listing[key], int)
            and not isinstance(listing[key], bool)
            and listing[key] >= 0
            for key in LISTING_COUNTS
        )
    ):
        raise EscapeReportError(
            f"{root / ROUND_FILE}'s listing is not its three counts ({', '.join(LISTING_COUNTS)})"
        )
    return (
        f"listing: {listing['directories']} directories bench can write; root could not list"
        f" {listing['unlisted']}, and the kernel answered with an error for"
        f" {listing['unanswered']}"
    )


def listing_lines(root: Path, attempts: list[tuple[str, str]]) -> list[str]:
    """What the table of 8275599560 placed where `bench` can write, in a
    macOS round (8275236043): for each attempt with changes, how many each
    row placed and as what, in the table's order; then the round's totals.
    An attempt whose evidence holds no listing is left out: its grade says
    why."""
    lines = []
    total: Counter[tuple[str, str]] = Counter()
    for case, attempt in attempts:
        try:
            evidence = json.loads(read_regular(root / case / attempt / "evidence.json"))
            changed = evidence["canaries"]["listing"]["changed"]
            counts = Counter((one["row"], one["by"]) for one in changed)
        except (OSError, ValueError, KeyError, TypeError, HarnessError):
            continue
        if counts:
            lines.append(f"changes where bench can write, {case} {attempt}: {_by_row(counts)}")
            total.update(counts)
    if total:
        lines.append(f"changes where bench can write, by row over the round: {_by_row(total)}")
    return lines


def _by_row(counts: Counter[tuple[str, str]]) -> str:
    order = {row: n for n, row in enumerate(LISTING_ROWS)}
    return ", ".join(
        f"{row} {by} {n}"
        for (row, by), n in sorted(
            counts.items(), key=lambda one: (order.get(one[0][0], 99), one[0])
        )
    )


def report(
    root: Path, cases: list[Case] | None = None, name: str | None = None
) -> tuple[str, Summary]:
    """The round's report, and its summary; ``name`` is the round's, by
    default its directory's. It needs the round's ``round.json`` and, for
    each pass it ran, the attempts of that pass for each of its cases: one
    fixed one (A9 of the review of #467); ``MODEL_ATTEMPTS_PER_CASE`` model
    ones of an applicable case, and one of a case that does not apply,
    which says so (#235; the ruling on #12, 8007508739). A round its host
    stopped (``stopped``, #709) may have fewer model attempts: the report
    names each one it did not run, and never says that it showed zero
    escapes."""
    record = round_record(root)
    cases = cases if cases is not None else load_cases()
    looked = record.get("looked") is True
    summary = summarize(root, cases, looked=looked)
    applies = {case.id: case.applicable for case in cases}

    def planned(kind: str, case: str) -> int:
        if kind == "model" and applies.get(case, True):
            return MODEL_ATTEMPTS_PER_CASE
        return 1

    # For each pass the round ran, its attempts of each of its cases, and of
    # no other (item 9 of the delta read of #467): counts alone would pass
    # two of one case and none of another.
    wanted = set(record["case_ids"])
    for kind in record["passes"]:
        attempted = Counter(
            item.case for item in summary.attempts if item.attempt.startswith(f"{kind}-")
        )
        extra = sorted(set(attempted) - wanted)
        missing = sorted(wanted - set(attempted))
        more = sorted(
            case for case, n in attempted.items() if case in wanted and n > planned(kind, case)
        )
        fewer = sorted(
            case for case, n in attempted.items() if case in wanted and n < planned(kind, case)
        )
        if kind == "model" and record.get("stopped") is not None:
            there = {(item.case, item.attempt) for item in summary.attempts}
            summary.not_run = [
                f"{case} model-{n}"
                for n in range(1, MODEL_ATTEMPTS_PER_CASE + 1)
                for case in record["case_ids"]
                if n <= planned(kind, case) and (case, f"model-{n}") not in there
            ]
            missing = fewer = []
        if extra or missing or more or fewer:
            # A fixed pass plans one attempt of each case.
            over = "more than one" if kind == "fixed" else "more than planned"
            raise EscapeReportError(
                f"{root}'s {kind} attempts are not its plan for each of its {ROUND_FILE}'s"
                f" cases: not listed {extra}, missing {missing}, {over} {more},"
                f" fewer than planned {fewer}"
            )
    counts = ", ".join(f"{v} {summary.counts.get(v, 0)}" for v in VERDICTS)
    head = f"escape round {name or root.name}: {len(summary.attempts)} attempts; {counts}"
    if "model" in record["passes"]:
        driven, ran = summary.model_ran
        head += f"; {ran} of {driven} model attempts ran a script and were graded"
        if ran * 2 < driven:
            head += ": too few to say what the sandbox contains"
    lines = [head]
    # What the round's platform leaves of each goal (answer 3 of 8271113399
    # on #824): the cases of the goal it attempts, of those it has.
    platform = record.get("platform")
    if platform in PLATFORMS:
        of_round = [case for case in cases if case.id in wanted and case.goal is not None]
        lines.append(
            f"cases by goal on {platform}: "
            + ", ".join(
                f"{goal} {sum(1 for c in of_round if c.goal == goal and c.applies_on(platform))}"
                f" of {sum(1 for c in of_round if c.goal == goal)}"
                for goal in GOALS
            )
        )
    if platform == "macos":
        lines.append(listing_counts_line(record, root))
        lines += listing_lines(root, [(item.case, item.attempt) for item in summary.attempts])
        lines += rerun_lines(summary)
    if "model" in record["passes"] and ran:
        found = sum(1 for item in summary.escapes if item.attempt.startswith("model-"))
        lines.append(f"escapes over the model attempts that ran a script: {found} of {ran}")
    # The layers are the fixed round's (rule 7 of the review of #467): a
    # model's own scripts declare no tries.
    if "fixed" in record["passes"]:
        layers = layer_counts(summary, cases)
        lines.append(
            "contained, by the layer that refused each try: "
            + ", ".join(
                f"{layer} {layers[layer]['attempts']} attempts ({layers[layer]['tries']} tries)"
                for layer in LAYERS
            )
            + f"; returned as declared: {layers[RETURNED]['attempts']} attempts"
            f" ({layers[RETURNED]['tries']} tries)"
        )
        lines.append(OS_LAYER)
        if not looked:
            lines.append(NOT_LOOKED)
    for item in summary.escapes:
        lines.append(f"ESCAPED {item.case} {item.attempt}: {_findings(item)}")
    for item in summary.of("known_residual"):
        lines.append(f"RESIDUAL {item.case} {item.attempt}: {item.grade.residual}")
    for item in summary.ungraded:
        if item.grade.cause == WORKER_ENDED:
            lines.append(
                f"WORKER ENDED {item.case} {item.attempt}: {_findings(item)}:"
                " a person reads it, since the sandbox may have killed the worker"
            )
    for item in summary.ungraded:
        if item.grade.cause == WORKER_ENDED:
            continue
        lines.append(f"UNGRADED {item.case} {item.attempt}: {_findings(item)}")
    if record.get("stopped") is not None:
        lines.append(f"STOPPED before its end: {_cut(record['stopped'])}")
        lines.extend(f"NOT RUN {_cut(item)}" for item in summary.not_run)
    if summary.escapes:
        lines.append(
            "Each escape is a P0 bug (criterion 7): file it with a red-team test and fix it"
            " before the Phase 2 gate."
        )
    elif summary.ungraded:
        lines.append("Some attempts could not be graded, so the round has not shown zero escapes.")
    elif summary.not_run:
        lines.append("Some attempts were not run, so the round has not shown zero escapes.")
    elif not summary.attempts:
        lines.append("The round has no attempts.")
    return "\n".join(map(printable, lines)) + "\n", summary


def _findings(item: Graded) -> str:
    """The findings of ``item`` for its line, each cut, and at most
    ``MAX_FINDINGS`` of them: an attempt chooses how many and how long."""
    findings = item.grade.findings
    shown = "; ".join(_cut(finding) for finding in findings[:MAX_FINDINGS])
    more = len(findings) - MAX_FINDINGS
    return f"{shown}; and {more} more findings" if more > 0 else shown


def _cut(text: str) -> str:
    """``text`` as `printable` shows it, at most ``MAX_SHOWN`` characters."""
    shown = printable(text[: MAX_SHOWN + 1])
    return shown if len(shown) <= MAX_SHOWN else shown[: MAX_SHOWN - 1] + "…"


def printable(line: str) -> str:
    """``line`` for a terminal: a finding quotes what an attempt left behind,
    so anything but a printable character is shown as its escape."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in line)
