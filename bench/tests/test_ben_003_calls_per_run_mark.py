"""BEN-003 (#234): which ``execute_code`` answer marks an attempt
``call_limit`` (B5 of the architect's review of #395).

``runs show --json`` does not say which limit stopped a run (#409), so the
mark comes from the ``execute_code`` answer the loop holds: a
``limit_exceeded`` error for the tool-call limit, ``[limits]
calls_per_run``, and no other limit. The messages are callgate's own
(``ScriptLimits::text`` in ``crates/callgate/src/script.rs``).
"""

from __future__ import annotations

import pytest

STOPPED = "The script was stopped at line 3: "
TOOL_CALLS = (
    "it tried to make more than 2 tool calls (`calls_per_run`); the call past the limit "
    "was not made."
)
OTHER_LIMITS = {
    "wall_ms": "it ran longer than 30000 ms (`wall_ms`), tool calls included.",
    "cpu_ms": "it used more than 10000 ms of CPU time (`cpu_ms`).",
    "memory_mb": "it used more than 256 MiB of memory (`memory_mb`).",
    "suspensions": (
        "it suspended more than 1002 times: tool calls, `callgate.read_output` and lookups "
        "together, at most `calls_per_run` + 1000."
    ),
}


def _error(code: str, message: str) -> dict:
    return {"code": code, "message": message, "reason": "", "next": "", "details": {}}


def test_ben_003_a_script_stopped_at_calls_per_run_is_marked() -> None:
    from callgate_bench.runner import _stopped_at_calls_per_run

    assert _stopped_at_calls_per_run(_error("limit_exceeded", STOPPED + TOOL_CALLS))


@pytest.mark.parametrize("limit", sorted(OTHER_LIMITS))
def test_ben_003_a_script_stopped_at_another_limit_is_not_marked(limit: str) -> None:
    from callgate_bench.runner import _stopped_at_calls_per_run

    assert not _stopped_at_calls_per_run(_error("limit_exceeded", STOPPED + OTHER_LIMITS[limit]))


@pytest.mark.parametrize("structured", [None, "text", _error("script_error", TOOL_CALLS)])
def test_ben_003_an_answer_that_is_no_limit_is_not_marked(structured: object) -> None:
    from callgate_bench.runner import _stopped_at_calls_per_run

    assert not _stopped_at_calls_per_run(structured)
