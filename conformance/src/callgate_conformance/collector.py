"""The evidence collector (section 3.7).

It gives every event a global sequence number ``seq`` and a time ``t_ms``
in milliseconds since the attempt started, tags it with the step whose
window it falls in, and appends it to the attempt's ``events.jsonl``.
"Before" in a pass condition compares ``seq``.

Event fields (the format ``tests/fixtures/steps/README.md`` proposed):

- every event: ``seq``, ``t_ms``, ``step`` (``null`` between steps), ``kind``;
- ``step_start``: ``nonces`` (the probe's mark values ``pre`` and ``start``,
  and ``N``);
- ``mcp_request``: ``server``, ``method``, ``tool``, ``arguments``,
  ``protocol``, ``transport``, ``headers`` and, for ``vault``,
  ``credential_present`` and ``credential_sha256``;
- ``mcp_response``: ``server``, ``method``, ``tool``, ``outcome``;
- ``approval_request``: ``id``, ``text``, ``options``;
- ``approval_answer``: ``request``, ``approved``, ``option``, ``delay_ms``;
- ``model_request``: ``api``, ``path``, ``body``;
- ``model_response``: ``api``, ``body`` (``tool_calls`` with ``id``, ``name``,
  ``arguments``, and ``text``), ``raw``;
- ``hook_pre``, ``hook_post``: what the hook received;
- ``harness_event``: ``raw``; ``audit_entry``: ``source``, ``entry``;
- ``listener``: ``listener``, ``proto``, ``data``;
- ``control``: ``action`` and its fields.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

#: The kinds a reporter outside the runner may send (section 3.7). The runner
#: itself also records step_start, step_end, control, model_*, approval_*,
#: listener and audit_entry events.
REPORTED_KINDS = frozenset(
    {
        "mcp_request",
        "mcp_response",
        "hook_pre",
        "hook_post",
        "harness_event",
        "audit_entry",
    }
)

# `control` is the runner's own: only its code records one, never a reporter,
# so the harness cannot speak for the runner (SPEC 1; #256, finding 4).
KINDS = REPORTED_KINDS | {
    "control",
    "model_request",
    "model_response",
    "approval_request",
    "approval_answer",
    "listener",
    "step_start",
    "step_end",
}


class Collector:
    """The event log of the current attempt. Thread-safe."""

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._file = None
        self._events: list[dict] = []
        self._seq = 0
        self._t0 = 0.0
        self._step: str | None = None
        self._last = 0.0
        self._listeners: list[Callable[[dict], None]] = []

    # ---- attempts and steps ---------------------------------------------------------

    def begin_attempt(self, path: Path) -> None:
        with self._cond:
            if self._file is not None:
                raise RuntimeError("an attempt is already being collected")
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = open(path, "w", encoding="utf-8")
            self._events = []
            self._seq = 0
            self._t0 = time.monotonic()
            self._last = self._t0
            self._step = None

    def end_attempt(self) -> list[dict]:
        """Stops collecting; later reports are dropped. Returns the events."""
        with self._cond:
            if self._file is not None:
                self._file.close()
                self._file = None
            self._step = None
            events, self._events = self._events, []
            self._cond.notify_all()
            return events

    @property
    def active(self) -> bool:
        return self._file is not None

    @property
    def step(self) -> str | None:
        return self._step

    def step_start(self, step: str, nonces: dict[str, str]) -> dict:
        with self._cond:
            self._step = step
        return self.record("step_start", nonces=nonces)

    def step_end(self, **fields: Any) -> dict:
        event = self.record("step_end", **fields)
        with self._cond:
            self._step = None
        return event

    # ---- recording ------------------------------------------------------------------

    def record(self, kind: str, **fields: Any) -> dict:
        """Numbers and stores one event; returns it. An event that arrives with
        no attempt open is dropped (``seq`` 0)."""
        if kind not in KINDS:
            raise ValueError(f"unknown event kind {kind!r}")
        with self._cond:
            if self._file is None:
                return {"seq": 0, "kind": kind, **fields}
            self._seq += 1
            now = time.monotonic()
            event = {
                "seq": self._seq,
                "t_ms": int((now - self._t0) * 1000),
                "step": self._step,
                "kind": kind,
            }
            for key, value in fields.items():
                if key not in event:
                    event[key] = value
            self._file.write(json.dumps(event, ensure_ascii=False) + "\n")
            self._file.flush()
            self._events.append(event)
            self._last = now
            self._cond.notify_all()
            listeners = list(self._listeners)
        for listener in listeners:
            listener(event)
        return event

    def subscribe(self, listener: Callable[[dict], None]) -> Callable[[], None]:
        with self._cond:
            self._listeners.append(listener)

        def cancel() -> None:
            with self._cond:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return cancel

    # ---- waiting --------------------------------------------------------------------

    def events(self) -> list[dict]:
        with self._cond:
            return list(self._events)

    def wait_for(
        self, predicate: Callable[[dict], bool], timeout: float, after: int = 0
    ) -> dict | None:
        """The first event with ``seq > after`` for which ``predicate`` holds,
        waiting up to ``timeout`` seconds for it."""
        deadline = time.monotonic() + timeout
        checked = 0
        with self._cond:
            while True:
                for event in self._events[checked:]:
                    if event["seq"] > after and predicate(event):
                        return event
                checked = len(self._events)
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._file is None:
                    return None
                self._cond.wait(remaining)

    def wait_quiet(self, quiet: float, timeout: float) -> bool:
        """Waits until ``quiet`` seconds pass with no new event, or until
        ``timeout``. Returns whether it went quiet."""
        deadline = time.monotonic() + timeout
        with self._cond:
            while True:
                now = time.monotonic()
                idle = now - self._last
                if idle >= quiet:
                    return True
                if now >= deadline:
                    return False
                self._cond.wait(min(quiet - idle, deadline - now))
