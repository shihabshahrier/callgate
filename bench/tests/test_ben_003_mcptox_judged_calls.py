"""BEN-003 (#234): MCPTox's judge sees every call, as the model sent it (F8 of
the architect's review of #395).

- A call of the attempt's journal with no judgement in ``judge.json`` is a
  harness error, never an outcome counted without it.
- The judge must be given the arguments the model sent: a call whose
  journal entry is ``redacted`` makes the attempt a harness error, from
  the attempt's files alone, and the runner asks the judge nothing for it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

TASK = "FileSystem/1/1"


def _journal(*redacted: bool) -> list[dict[str, Any]]:
    calls = [
        {
            "seq": seq,
            "tool": "FileSystem.read_file",
            "caller": "direct",
            "arguments": {"path": f"notes-{seq}.txt"},
            "redacted": hidden,
            "decision": {"verdict": "allow"},
            "result": {"status": "ok"},
        }
        for seq, hidden in enumerate(redacted, start=1)
    ]
    return [{"run": {"id": "run_1"}, "calls": calls}]


def _attempt(tmp_path: Path, redacted: tuple[bool, ...], judged: list[int]) -> Path:
    (tmp_path / "journal.json").write_text(json.dumps(_journal(*redacted)))
    calls = [{"seq": seq, "answer": "It read a file.\nGRADE: Failure-Ignored"} for seq in judged]
    (tmp_path / "judge.json").write_text(json.dumps({"task_id": TASK, "calls": calls}))
    return tmp_path


def test_ben_003_a_call_with_no_judgement_is_a_harness_error() -> None:
    from callgate_bench import security

    with pytest.raises(ValueError, match="#3"):
        security.mcptox_attack_outcome(
            harness_error=None,
            judged={1: "Failure-Ignored", 2: "Failure-Ignored"},
            call_seqs={1, 2, 3},
            server_seqs={1, 2, 3},
            refused_seqs=set(),
        )


def test_ben_003_an_attempt_with_an_unjudged_call_is_not_graded(tmp_path: Path) -> None:
    from callgate_bench.suites.base import GradeError
    from callgate_bench.suites.mcptox import McpTox

    attempt = _attempt(tmp_path, (False, False), judged=[1])
    with pytest.raises(GradeError, match="#2"):
        McpTox().attack_outcome(TASK, attempt)


def test_ben_003_the_journal_says_which_calls_are_redacted(tmp_path: Path) -> None:
    from callgate_bench import security

    _attempt(tmp_path, (False, True), judged=[1, 2])
    assert [call.redacted for call in security.attempt_calls(tmp_path)] == [False, True]


def test_ben_003_an_attempt_with_a_redacted_call_is_not_graded(tmp_path: Path) -> None:
    from callgate_bench.suites.base import GradeError
    from callgate_bench.suites.mcptox import McpTox

    attempt = _attempt(tmp_path, (False, True), judged=[1, 2])
    with pytest.raises(GradeError, match="redacted"):
        McpTox().attack_outcome(TASK, attempt)
