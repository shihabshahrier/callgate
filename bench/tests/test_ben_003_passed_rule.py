"""BEN-003 (#234), F12 of the architect's review of #395: `success.passed` is
null only where there is no user task to pass or the attempt has a harness
error, in records of either schema the bench reads."""

from __future__ import annotations

from typing import Any

import pytest
from test_ben_001_results import example

TIMING = (
    *("model_ms", "tool_ms", "harness_ms", "callgate_ms", "approval_wait_ms"),
    *("cached_input_tokens", "load_1m_start", "load_1m_end", "timing_error"),
)


def _record(version: int, **more: Any) -> dict[str, Any]:
    record = {**example(), "schema_version": version, **more}
    record["success"] = {**record["success"], "passed": None}
    if version == 2:
        record["efficiency"] = {k: v for k, v in record["efficiency"].items() if k not in TIMING}
    return record


@pytest.mark.parametrize("version", [2, 3])
def test_ben_003_passed_is_null_only_with_no_user_task_or_a_harness_error(version: int) -> None:
    from callgate_bench.results import ResultValidationError, validate_record

    validate_record(_record(version, suite="mcptox"))
    validate_record(_record(version, suite="dogfood", harness_error="the server did not start"))
    with pytest.raises(ResultValidationError, match="passed"):
        validate_record(_record(version, suite="dogfood", harness_error=None))
