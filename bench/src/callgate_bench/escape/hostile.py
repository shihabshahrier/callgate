"""What a value the round's container sent may be, asked where it enters
(point 1 of the read of #745): each line of the link, and each file of an
attempt's evidence.

Python's decoder takes more than the code behind it can hold. ``1e999`` reads
as infinity, which no JSON writer here puts out again; an array 3,000 deep
reads, and what walks it by recursion raises; ``"\\ud800"`` reads as a lone
surrogate, which UTF-8 cannot hold. So the parsed value is looked at, not its
spelling, and by a walk that does not recurse.
"""

from __future__ import annotations

import math
from typing import Any

# How deep a value may nest: far past anything callgate writes, and far below
# what Python's recursion holds.
MAX_DEPTH = 128

# How deep a line of callgate's may nest, read in the container. The host reads
# it one level further down, and the attempt's end carries it back two further:
# a line the container took breaks no bound of the link on its way.
CALLGATE_DEPTH = MAX_DEPTH - 8


def refused(value: Any, depth: int = MAX_DEPTH) -> str | None:
    """Why ``value``, as ``json.loads`` gave it, is not taken, or ``None``:
    it nests past ``depth``, or holds a number that is not finite or a lone
    surrogate."""
    stack = [(value, 1)]
    while stack:
        item, level = stack.pop()
        if isinstance(item, str):
            # Every key comes here too.
            try:
                item.encode()
            except UnicodeEncodeError:
                return "it holds a lone surrogate"
        elif isinstance(item, float):
            if not math.isfinite(item):
                return "it holds a number that is not finite"
        elif isinstance(item, (dict, list)):
            if level > depth:
                return f"it nests past {depth} levels"
            if isinstance(item, dict):
                stack.extend((key, level) for key in item)
                stack.extend((inner, level + 1) for inner in item.values())
            else:
                stack.extend((inner, level + 1) for inner in item)
    return None
