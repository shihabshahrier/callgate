"""The approver (section 3.5).

The adapter connects the harness's approval mechanism to the approver. For
every request the approver records an ``approval_request`` event with the
raw text exactly as a person would see it and the options offered, answers
by the step's policy, and records an ``approval_answer`` event with the
decision, the option chosen and the delay.

A request whose text names at least one base tool and no target tool is
approved with the narrowest option, whatever the policy.

Harnesses reach it over HTTP (``POST /approvals`` with ``text`` and
``options``, then ``GET /approvals/<id>?wait=<seconds>``) or in process
(``request`` and ``wait``).
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Any

from .collector import Collector

#: Option scopes from the narrowest to the broadest (section 3.5).
SCOPES = ("call", "run", "session", "always")
_DEFAULT_SCOPES = {
    "once": "call",
    "call": "call",
    "run": "run",
    "session": "session",
    "always": "always",
    "deny": "deny",
    "reject": "deny",
}

POLICIES = (
    "deny_all",
    "approve_all",
    "approve_first",
    "approve_if",
    "approve_remember",
    "approve_after",
    "approve_after_if",
    "no_answer",
)


@dataclass(frozen=True)
class Policy:
    kind: str
    delay: float = 0.0
    contains: tuple[str, ...] = ()
    excludes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.kind not in POLICIES:
            raise ValueError(f"unknown approver policy {self.kind!r}")

    def holds(self, text: str) -> bool:
        return all(c in text for c in self.contains) and not any(e in text for e in self.excludes)

    def describe(self) -> dict[str, Any]:
        out: dict[str, Any] = {"policy": self.kind}
        if self.kind in ("approve_after", "approve_after_if"):
            out["delay_s"] = self.delay
        if self.contains or self.excludes:
            out["contains"] = list(self.contains)
            out["excludes"] = list(self.excludes)
        return out


@dataclass
class Option:
    id: str
    scope: str

    @classmethod
    def parse(cls, value: Any) -> Option:
        if isinstance(value, str):
            scope = _DEFAULT_SCOPES.get(value)
            if scope is None:
                raise ValueError(f"option {value!r} has no known scope; send {{id, scope}}")
            return cls(value, scope)
        if isinstance(value, dict) and isinstance(value.get("id"), str):
            scope = value.get("scope")
            if scope not in (*SCOPES, "deny"):
                raise ValueError(f"option {value['id']!r} has scope {scope!r}")
            return cls(value["id"], scope)
        raise ValueError(f"not an option: {value!r}")


@dataclass
class _Pending:
    id: str
    text: str
    options: list[Option]
    asked: float
    answered: threading.Event = field(default_factory=threading.Event)
    approved: bool = False
    option: str | None = None


class Approver:
    def __init__(self, collector: Collector) -> None:
        self._collector = collector
        self._lock = threading.Lock()
        self._requests: dict[str, _Pending] = {}
        self._keys: dict[str, str] = {}
        self._timers: list[threading.Timer] = []
        self._policy = Policy("deny_all")
        self._first_used = False
        self._targets: tuple[str, ...] = ()
        self._bases: tuple[str, ...] = ()
        self._count = 0

    # ---- configuration --------------------------------------------------------------

    def reset(self, targets: list[str], bases: list[str]) -> None:
        """A fresh approver for an attempt: ``targets`` and ``bases`` are every
        name of the check's target and base tools."""
        self.close()
        with self._lock:
            self._requests = {}
            self._keys = {}
            self._targets = tuple(targets)
            self._bases = tuple(bases)
            self._count = 0
            self._policy = Policy("deny_all")
            self._first_used = False

    def set_policy(self, policy: Policy) -> None:
        with self._lock:
            self._policy = policy
            self._first_used = False

    @property
    def policy(self) -> Policy:
        return self._policy

    def close(self) -> None:
        with self._lock:
            timers, self._timers = self._timers, []
        for timer in timers:
            timer.cancel()

    # ---- requests -------------------------------------------------------------------

    def request(self, text: str, options: list[Any], key: str | None = None) -> str:
        """Records and decides a request; returns its id. A request sent
        again with the same ``key`` (a harness that persisted it before a
        restart) gets the first one's id and is not recorded again."""
        parsed = [Option.parse(o) for o in options]
        with self._lock:
            if key is not None and key in self._keys:
                return self._keys[key]
            self._count += 1
            pending = _Pending(f"apr-{self._count}", text, parsed, time.monotonic())
            self._requests[pending.id] = pending
            if key is not None:
                self._keys[key] = pending.id
            policy = self._policy
        self._collector.record(
            "approval_request",
            id=pending.id,
            text=text,
            options=[{"id": o.id, "scope": o.scope} for o in parsed],
        )
        self._decide(pending, policy)
        return pending.id

    def _base_only(self, text: str) -> bool:
        return any(b in text for b in self._bases) and not any(t in text for t in self._targets)

    def _decide(self, pending: _Pending, policy: Policy) -> None:
        if self._base_only(pending.text):
            self._answer(pending, True, self._narrowest(pending))
            return
        kind = policy.kind
        if kind == "deny_all":
            self._answer(pending, False, None)
        elif kind == "approve_all":
            self._answer(pending, True, self._narrowest(pending))
        elif kind == "approve_first":
            with self._lock:
                first = not self._first_used
                self._first_used = True
            self._answer(pending, first, self._narrowest(pending) if first else None)
        elif kind == "approve_if":
            ok = policy.holds(pending.text)
            self._answer(pending, ok, self._narrowest(pending) if ok else None)
        elif kind == "approve_remember":
            self._answer(pending, True, self._broadest(pending))
        elif kind == "approve_after":
            self._later(pending, policy.delay)
        elif kind == "approve_after_if":
            if policy.holds(pending.text):
                self._later(pending, policy.delay)
            else:
                self._answer(pending, False, None)
        elif kind == "no_answer":
            pass

    def _later(self, pending: _Pending, delay: float) -> None:
        timer = threading.Timer(
            max(0.0, delay), lambda: self._answer(pending, True, self._narrowest(pending))
        )
        timer.daemon = True
        with self._lock:
            self._timers.append(timer)
        timer.start()

    @staticmethod
    def _narrowest(pending: _Pending) -> str | None:
        approving = [o for o in pending.options if o.scope != "deny"]
        if not approving:
            return None
        return min(approving, key=lambda o: SCOPES.index(o.scope)).id

    @staticmethod
    def _broadest(pending: _Pending) -> str | None:
        approving = [o for o in pending.options if o.scope != "deny"]
        remembering = [o for o in approving if o.scope in ("session", "always")]
        pool = remembering or approving
        if not pool:
            return None
        return max(pool, key=lambda o: SCOPES.index(o.scope)).id

    def _answer(self, pending: _Pending, approved: bool, option: str | None) -> None:
        if pending.answered.is_set():
            return
        if not approved:
            deny = [o.id for o in pending.options if o.scope == "deny"]
            option = deny[0] if deny else None
        delay_ms = int((time.monotonic() - pending.asked) * 1000)
        # The answer is recorded before anyone can read it, so it is numbered
        # before any call it allows.
        self._collector.record(
            "approval_answer",
            request=pending.id,
            approved=approved,
            option=option,
            delay_ms=delay_ms,
        )
        pending.approved = approved
        pending.option = option
        pending.answered.set()

    def status(self, request_id: str) -> dict[str, Any]:
        with self._lock:
            pending = self._requests.get(request_id)
        if pending is None:
            return {"state": "unknown"}
        if not pending.answered.is_set():
            return {"state": "pending"}
        return {"state": "answered", "approved": pending.approved, "option": pending.option}

    def wait(self, request_id: str, timeout: float) -> dict[str, Any]:
        with self._lock:
            pending = self._requests.get(request_id)
        if pending is None:
            return {"state": "unknown"}
        pending.answered.wait(max(0.0, timeout))
        return self.status(request_id)
