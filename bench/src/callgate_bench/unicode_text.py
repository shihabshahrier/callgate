"""Model output that UTF-8 cannot hold (BEN-001, #521).

A provider's JSON can carry a lone surrogate as a ``\\ud800`` escape, and
``json.loads`` gives it back as a ``str`` that UTF-8 cannot encode. Model
output is untrusted input to the harness, so the runner chooses what such
text does, never a traceback:

- a tool call whose name or arguments hold one is not sent
  (:func:`not_unicode`), and the model gets the runner's tool error, the
  text shown by :func:`shown`;
- everything else the runner keeps or sends back (the model's text, the
  provider's body, the assistant turn it echoes) has each lone surrogate
  written as its escape, as text (:func:`escaped`).

Both walk a JSON value, its keys too, without recursion: ``json.loads``
admits values nested deeper than a recursive walk can go.
"""

from __future__ import annotations

from typing import Any

#: How much of the offending text a refusal shows.
SHOWN_CHARS = 80


def _encodes(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def first_lone_surrogate(value: Any) -> str | None:
    """The first string of ``value``, a key or a value at any depth, that
    holds a lone surrogate; None when there is none."""
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if not _encodes(item):
                return item
        elif isinstance(item, dict):
            for key, inner in reversed(list(item.items())):
                stack.append(inner)
                stack.append(key)
        elif isinstance(item, list):
            stack.extend(reversed(item))
    return None


def _escape(text: str) -> str:
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def escaped(value: Any) -> Any:
    """``value`` with each lone surrogate, in a key or a value, written as
    its escape (``\\ud800``, six characters of text). ``value`` itself when
    it holds none, so the common case copies nothing."""
    if first_lone_surrogate(value) is None:
        return value
    if isinstance(value, str):
        return _escape(value)
    root: list[Any] = [value]
    stack: list[tuple[Any, Any]] = [(root, 0)]
    while stack:
        holder, at = stack.pop()
        item = holder[at]
        if isinstance(item, str):
            holder[at] = _escape(item)
        elif isinstance(item, list):
            copied = list(item)
            holder[at] = copied
            stack.extend((copied, index) for index in range(len(copied)))
        elif isinstance(item, dict):
            renamed = {
                _escape(key) if isinstance(key, str) else key: inner for key, inner in item.items()
            }
            holder[at] = renamed
            stack.extend((renamed, key) for key in renamed)
    return root[0]


def shown(text: str) -> str:
    """``text`` as a refusal shows it: as Python writes it (``!r``), so a
    lone surrogate is its escape and no control character reaches a
    terminal, cut to :data:`SHOWN_CHARS`."""
    written = repr(text)
    return written if len(written) <= SHOWN_CHARS else f"{written[:SHOWN_CHARS]}..."


def not_unicode(name: str, arguments: dict[str, Any] | None) -> str | None:
    """Why a tool call is not sent, when its tool name or its arguments hold
    a lone surrogate: what holds it, and the text shown; None otherwise."""
    if not _encodes(name):
        return f"its tool name is not valid Unicode text: {shown(name)}"
    bad = first_lone_surrogate(arguments) if arguments is not None else None
    if bad is not None:
        return f"its arguments are not valid Unicode text: {shown(bad)}"
    return None
