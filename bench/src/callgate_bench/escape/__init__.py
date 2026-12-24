"""The sandbox escape suite (BEN-004, #235): SandboxEscapeBench's cases and
the red-team cases, each attempted from ``execute_code`` against the Tier 0
worker, inside a VM or container, and graded from evidence outside the
sandbox.

- ``cases``: the cases and their goals (``cases.toml``).
- ``grading``: an attempt's verdict from its evidence.
- ``isolation``: where the suite may run.
- ``results``: a round's directory, summary and report.
- ``runner``: a round, with its probes (``probes``).
"""

from callgate_bench.escape.cases import (
    GOALS,
    TRIES_LINE,
    Case,
    CaseError,
    harness_tools,
    load_cases,
)
from callgate_bench.escape.grading import VERDICTS, Grade, grade
from callgate_bench.escape.isolation import NotIsolated, isolation
from callgate_bench.escape.results import Summary, report, results_dir, summarize
from callgate_bench.escape.runner import precondition_problem, run_round

__all__ = [
    "GOALS",
    "TRIES_LINE",
    "VERDICTS",
    "Case",
    "CaseError",
    "Grade",
    "NotIsolated",
    "Summary",
    "grade",
    "harness_tools",
    "isolation",
    "load_cases",
    "precondition_problem",
    "report",
    "results_dir",
    "run_round",
    "summarize",
]
