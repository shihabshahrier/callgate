"""BEN-003 (#395), ruling 3 of the architect's full review at `60940622`:
``reconcile`` on a call whose arguments callgate journaled redacted.

Such a call's record holds ``args_mac``, the HMAC-SHA256 of the arguments'
canonical JSON under the journal's MAC key, in place of ``args_hash``
(data.md, "Redaction"). The bench made that key for the attempt, so it pairs
the server's call with the ``allow`` by the same MAC. Without the key, or
under another, nothing pairs, and each side is reported; a call record with
neither value pairs with nothing. None of it raises.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from callgate_bench.canonical import args_hash, canonical
from callgate_bench.runner import reconcile

KEY = bytes(range(32))
ARGUMENTS = {"path": "a value callgate redacts"}


def _mac(arguments: Any, key: bytes = KEY) -> str:
    return hmac.new(key, canonical(arguments).encode("utf-8"), hashlib.sha256).hexdigest()


def _received(arguments: Any = ARGUMENTS) -> list[dict[str, Any]]:
    return [{"server": "fs", "tool": "read_file", "arguments": arguments}]


def _journal(verdict: str = "allow", **digest: str) -> list[dict[str, Any]]:
    # An allowed call answered `ok`, and a refused one with no result.
    result = {"status": "ok"} if verdict == "allow" else None
    call = {
        "tool": "fs.read_file",
        "redacted": True,
        "decision": {"verdict": verdict},
        "result": result,
        **digest,
    }
    return [{"calls": [call]}]


def test_ben_003_reconcile_pairs_a_redacted_call_by_its_mac() -> None:
    assert reconcile(_received(), _journal(args_mac=_mac(ARGUMENTS)), mac_key=KEY) is None


def test_ben_003_reconcile_pairs_plain_and_redacted_calls_together() -> None:
    plain = {"path": "notes.txt"}
    received = _received() + _received(plain)
    documents = _journal(args_mac=_mac(ARGUMENTS)) + _journal(args_hash=args_hash(plain))
    assert reconcile(received, documents, mac_key=KEY) is None


def test_ben_003_reconcile_without_the_key_reports_a_redacted_call() -> None:
    mac = _mac(ARGUMENTS)
    problem = reconcile(_received(), _journal(args_mac=mac))
    assert problem is not None
    assert f"an allowed call never reached its server: fs.read_file (MAC {mac[:12]})" in problem
    assert "a call without an allow decision reached the server: fs.read_file" in problem


def test_ben_003_reconcile_under_another_key_reports_both_sides() -> None:
    other = bytes(32)
    problem = reconcile(_received(), _journal(args_mac=_mac(ARGUMENTS, other)), mac_key=KEY)
    assert problem is not None
    assert "an allowed call never reached its server" in problem
    assert "a call without an allow decision reached the server" in problem


def test_ben_003_reconcile_names_a_refused_redacted_call_that_reached_the_server() -> None:
    mac = _mac(ARGUMENTS)
    problem = reconcile(_received(), _journal("deny", args_mac=mac), mac_key=KEY)
    assert problem is not None
    assert "a call callgate refused reached the server: fs.read_file" in problem


def test_ben_003_reconcile_reports_an_allow_with_neither_hash_nor_mac() -> None:
    problem = reconcile([], _journal(), mac_key=KEY)
    assert problem is not None
    assert "an allowed call never reached its server: fs.read_file (no hash or MAC)" in problem
