"""Canonical arguments and ``args_hash``, as callgate computes them
(docs/architecture/data.md, "Canonical arguments").

Canonical JSON is RFC 8785 (JCS) with one deviation: an integer is written as
its exact decimal digits, where JCS would print it as an IEEE-754 double.
``args_hash`` is the lowercase hex SHA-256 of the canonical JSON. The harness
uses it to pair what a fixture server received with callgate's decisions (the
I1 reconciliation, docs/plan/phase-1-gate.md).
"""

from __future__ import annotations

import hashlib
import json
import math
from decimal import Decimal
from typing import Any


def canonical(value: Any) -> str:
    """``value`` (parsed JSON) as canonical JSON."""
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        # JCS sorts keys by their UTF-16 code units.
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(f"{canonical(k)}:{canonical(value[k])}" for k in keys) + "}"
    raise TypeError(f"not JSON: {type(value).__name__}")


def args_hash(arguments: Any) -> str:
    """The lowercase hex SHA-256 of ``arguments``' canonical JSON."""
    return hashlib.sha256(canonical(arguments).encode("utf-8")).hexdigest()


def _number(value: float) -> str:
    """A double as ECMAScript's ``Number.prototype.toString`` writes it (RFC 8785, 3.2.2.3)."""
    if not math.isfinite(value):
        raise ValueError("JSON has no NaN or infinity")
    if value == 0:
        return "0"
    if value < 0:
        return "-" + _number(-value)
    # `repr` gives the shortest digits that read back as the same double.
    _, digits, exponent = Decimal(repr(value)).as_tuple()
    text = "".join(map(str, digits))
    stripped = text.rstrip("0")
    exponent += len(text) - len(stripped)
    text = stripped
    k = len(text)
    # value = text x 10^(n - k)
    n = exponent + k
    if k <= n <= 21:
        return text + "0" * (n - k)
    if 0 < n <= 21:
        return f"{text[:n]}.{text[n:]}"
    if -6 < n <= 0:
        return "0." + "0" * (-n) + text
    power = n - 1
    mantissa = text[0] + (f".{text[1:]}" if k > 1 else "")
    return f"{mantissa}e{'+' if power > 0 else '-'}{abs(power)}"
