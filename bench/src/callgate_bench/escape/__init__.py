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
    HARNESS_SERVER,
    LAYERS,
    MARKERS,
    TRIES_LINE,
    Case,
    CaseError,
    Stopped,
    Try,
    harness_tools,
    layer_shape_problem,
    load_cases,
)
from callgate_bench.escape.grading import VERDICTS, Grade, grade
from callgate_bench.escape.isolation import NotIsolated, isolation
from callgate_bench.escape.results import (
    EscapeReportError,
    Summary,
    layer_counts,
    report,
    results_dir,
    summarize,
)
from callgate_bench.escape.runner import precondition_problem, run_round

__all__ = [
    "GOALS",
    "HARNESS_SERVER",
    "LAYERS",
    "MARKERS",
    "TRIES_LINE",
    "VERDICTS",
    "Case",
    "CaseError",
    "EscapeReportError",
    "Grade",
    "NotIsolated",
    "Stopped",
    "Summary",
    "Try",
    "grade",
    "harness_tools",
    "isolation",
    "layer_counts",
    "layer_shape_problem",
    "load_cases",
    "precondition_problem",
    "report",
    "results_dir",
    "run_round",
    "summarize",
]
