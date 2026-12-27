"""The harness tests' shards on CI (#534, criterion 4).

A job runs its part of the collected tests with
``CALLGATE_BENCH_SHARD=<i>/<n>``. A test falls to the shard its node id's
SHA-256 gives, so every process and every machine splits the same tests the
same way, whatever ``PYTHONHASHSEED`` is, and ``n`` jobs together run each
collected test once. ``bench/tests/conftest.py`` deselects the others.
"""

from __future__ import annotations

import hashlib
import re

VARIABLE = "CALLGATE_BENCH_SHARD"

_SHARD = re.compile(r"([1-9][0-9]*)/([1-9][0-9]*)")


def parse_shard(value: str) -> tuple[int, int]:
    """``(i, n)`` from ``"i/n"``, with ``1 <= i <= n``; spaces around it are dropped."""
    found = _SHARD.fullmatch(value.strip())
    if found is None or int(found.group(1)) > int(found.group(2)):
        raise ValueError(f"{VARIABLE} is {value!r}: it must be i/n with 1 <= i <= n, as 2/3")
    return int(found.group(1)), int(found.group(2))


def shard_of(node_id: str, count: int) -> int:
    """The shard, from 1 to ``count``, that ``node_id`` falls to."""
    digest = hashlib.sha256(node_id.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % count + 1
