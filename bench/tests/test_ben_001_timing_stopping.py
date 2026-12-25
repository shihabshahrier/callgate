"""BEN-001 (#445 follow-up, item 2; the architect's answer 8039576742):
a call callgate refused because it was stopping was never sent.

`runs show --json` gives each result its `cause`, and the bench's rule is a
list of one: a let-out call whose result is `server_unavailable` with
cause `stopping` adds no interval. Any other cause, and a
`server_unavailable` with no cause, is treated as before: sent, and null
when it has no usable time. A cause the bench does not know is never read
as "not sent".
"""

from __future__ import annotations

from typing import Any

import pytest
from test_ben_001_timing_intervals import _call, _document

from callgate_bench.runner import callgate_time


def _refused(seq: int, end: int, duration_ms: Any, cause: Any, code: Any = "server_unavailable"):
    """A let-out call whose result is `failed` with ``code`` and ``cause``."""
    return _call(seq, end, duration_ms, status="failed", error_code=code, cause=cause)


@pytest.mark.parametrize("duration_ms", [None, 0, 4])
@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_a_call_refused_because_callgate_was_stopping_adds_nothing(
    condition: str, duration_ms: Any
) -> None:
    # One call of 300 ms, then one refused as callgate stopped: only the
    # first is downstream time, whatever time the refusal's record holds.
    documents = [_document([_call(1, 1300, 300), _refused(2, 1400, duration_ms, "stopping")])]
    own, waited = callgate_time(400, condition, documents)
    assert own == 400 - 300, own
    assert waited == (0 if condition == "C3" else None), waited


@pytest.mark.parametrize(
    "cause",
    [None, "not_sent_in_time", "listing_changed", "message_too_large", "spilled", 7],
    ids=[
        "no-cause",
        "not-sent-in-time",
        "listing-changed",
        "message-too-large",
        "unknown",
        "not-text",
    ],
)
@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_any_other_unavailable_with_no_usable_time_gives_null(
    condition: str, cause: Any
) -> None:
    # As before: a let-out call with no usable time gives no figure. A
    # cause the bench does not know is never read as "not sent".
    documents = [_document([_call(1, 1300, 300), _refused(2, 1400, None, cause)])]
    assert callgate_time(400, condition, documents) == (None, None)


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_stopping_beside_another_code_is_not_a_call_never_sent(
    condition: str,
) -> None:
    # The list is of one: `server_unavailable` with cause `stopping`. A
    # `timeout` that names `stopping` was sent, and has no usable time here.
    documents = [_document([_call(1, 1300, 300), _refused(2, 1400, None, "stopping", "timeout")])]
    assert callgate_time(400, condition, documents) == (None, None)


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_001_timing_another_unavailable_with_its_time_counts_it(condition: str) -> None:
    # Sent, with a usable time: its interval counts, as before.
    documents = [_document([_call(1, 1300, 300), _refused(2, 1400, 50, "not_sent_in_time")])]
    own, _ = callgate_time(400, condition, documents)
    assert own == 400 - 350, own
