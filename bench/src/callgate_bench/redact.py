"""What the bench may keep or print of text it did not write.

An exception's message, a process's stderr, a log or a model's words may
hold a key. The rule (item 1 of the architect's delta read of #395): such
text is scrubbed with every secret the attempt has before it is cut, joined
or stored, since a key across a cut is no longer found and leaves its first
characters. ``cut`` is the one function that shortens it. The code that
meets the text first (docker's stderr, a relay's record) does not know the
secrets, so the runner holds them here, for the process: a round runs one
attempt at a time.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

_held: tuple[str, ...] = ()


def hold(secrets: Iterable[str]) -> None:
    """Makes ``secrets`` the ones ``clean`` and ``cut`` remove, in place of
    those held before."""
    global _held
    _held = tuple(sorted({secret for secret in secrets if secret}, key=len, reverse=True))


def scrub(value: Any, secrets: Iterable[str]) -> Any:
    """``value`` (JSON) with every one of ``secrets`` replaced by ``[key]``, in
    strings and keys alike: a provider or a proxy may echo a key (#143)."""
    secrets = tuple(secrets)
    if isinstance(value, str):
        for secret in secrets:
            if secret:
                value = value.replace(secret, "[key]")
        return value
    if isinstance(value, list):
        return [scrub(item, secrets) for item in value]
    if isinstance(value, dict):
        return {scrub(key, secrets): scrub(item, secrets) for key, item in value.items()}
    return value


def clean(text: str) -> str:
    """``text`` with no held secret, and with what UTF-8 cannot write (a lone
    surrogate) escaped."""
    return scrub(text, _held).encode("utf-8", "backslashreplace").decode("utf-8")


def cut(text: str, limit: int = 300) -> str:
    """``text``, ``clean``, at most ``limit`` characters long."""
    text = clean(text)
    return text if len(text) <= limit else text[: limit - 1] + "…"
