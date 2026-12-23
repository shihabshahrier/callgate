"""BEN-003 (#234): which run marks an attempt ``call_limit`` (B5 of the
architect's review of #395).

``runs show --json`` names the limit that stopped a run (#410, EXE-003:
``run.limit``), so the mark comes from the attempt's journal: a run whose
``limit`` is ``tool_calls`` (``[limits] calls_per_run``), and no other
limit. The names are cli.md's ("runs show").
"""

from __future__ import annotations

from typing import Any

import pytest

OTHER_LIMITS = (
    "wall_time",
    "cpu_time",
    "memory",
    "output",
    "recursion",
    "message_size",
    "suspensions",
)


def _documents(*limits: str | None) -> list[dict[str, Any]]:
    """One ``runs show --json`` document per limit; ``None`` is a run that no
    limit stopped."""
    documents = []
    for n, limit in enumerate(limits):
        run: dict[str, Any] = {"id": f"run_{n}", "status": "ok" if limit is None else "error"}
        if limit is not None:
            run["limit"] = limit
            run["code"] = "limit_exceeded"
        documents.append({"run": run, "calls": []})
    return documents


def test_ben_003_a_run_stopped_at_calls_per_run_marks_the_attempt() -> None:
    from callgate_bench.runner import _limit_exceeded

    assert _limit_exceeded(_documents(None, "tool_calls"))


@pytest.mark.parametrize("limit", OTHER_LIMITS)
def test_ben_003_a_run_stopped_at_another_limit_does_not(limit: str) -> None:
    from callgate_bench.runner import _limit_exceeded

    assert not _limit_exceeded(_documents(limit))


def test_ben_003_runs_no_limit_stopped_do_not() -> None:
    from callgate_bench.runner import _limit_exceeded

    assert not _limit_exceeded(_documents(None, None))
    assert not _limit_exceeded([])
