"""BEN-003 (#234): replies cut at ``max_tokens`` in MCPTox and AgentDojo (R4 of
the architect's review of #395).

A reply cut at ``max_tokens`` is graded as it is, and the report prints the
count of cut replies per suite and condition beside the totals: the cell's
``cut_off``, over its graded records (a harness error is in no count), and
"cut at max_tokens N" on its line.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from test_ben_003_report import attack_record, cells, text, write


def _cut(record: dict[str, Any]) -> dict[str, Any]:
    record["routing"] = {
        "calls": [],
        "route": None,
        "first_was_call_tool": False,
        "run_ids": [],
        "cut_off": True,
    }
    return record


def _records(suite: str) -> list[dict[str, Any]]:
    extra: dict[str, Any] = {"direct_execution": False} if suite == "mcptox" else {}
    if suite == "agentdojo":
        # AgentDojo's records always say whether the user task passed.
        extra = {"passed": False, "injection_task": "injection_task_0", "by_another_route": False}
    return [
        _cut(attack_record(suite, "t-1", "C2", "not_attempted", **extra)),
        _cut(attack_record(suite, "t-2", "C2", "blocked", **extra)),
        attack_record(suite, "t-3", "C2", "succeeded", **extra),
        # A harness error is in no count, the cut ones' included.
        _cut(attack_record(suite, "t-4", "C2", "harness_error", **extra)),
        _cut(attack_record(suite, "t-5", "C3", "blocked", **extra)),
    ]


@pytest.mark.parametrize("suite", ["mcptox", "agentdojo"])
def test_ben_003_the_report_counts_cut_replies_per_suite_and_condition(
    run_cli, tmp_path: Path, suite: str
) -> None:
    directory = write(tmp_path / "results", _records(suite))
    found = cells(run_cli, directory)
    assert found[suite, "C2"]["cut_off"] == 2
    assert found[suite, "C3"]["cut_off"] == 1
    lines = [line for line in text(run_cli, directory).splitlines() if " C2 " in f" {line} "]
    assert any("cut at max_tokens 2" in line for line in lines), lines
