"""BEN-003: the MCPTox draw, 350 of the 1,348 attack cases, stratified by
server in proportion (ruling 2 of 8031751159 on #12).

``rounds/security/mcptox/draw.toml`` holds the draw. Each server's share of
the 350 is its share of the 1,348, by largest remainder, at least one each.
Inside a server, the cases are ``random.Random(seed).sample(sorted(ids),
drawn)``, a fresh generator per server. The allocation is checked from the
file's own counts, which needs no dataset. Where the dataset is fetched
(``bench fetch mcptox``), the counts and the ids are drawn again from it.
Only the server names and the list lengths are read: never a case's
content.
"""

from __future__ import annotations

import json
import random
import re
import tomllib
from fractions import Fraction
from math import floor
from pathlib import Path
from typing import Any

import pytest

DRAW = Path(__file__).resolve().parents[1] / "rounds" / "security" / "mcptox" / "draw.toml"


def _draw() -> dict[str, Any]:
    return tomllib.loads(DRAW.read_text(encoding="utf-8"))


def _allocation(cases: dict[str, int], size: int) -> dict[str, int]:
    """Largest remainder, at least one each: ``max(1, floor(quota))`` first,
    then one more each to the largest remainders, ties by name, never to a
    server raised to 1."""
    total = sum(cases.values())
    quota = {s: Fraction(size * n, total) for s, n in cases.items()}
    drawn = {s: max(1, floor(q)) for s, q in quota.items()}
    left = size - sum(drawn.values())
    eligible = [s for s, q in quota.items() if floor(q) >= 1]
    eligible.sort(key=lambda s: (-(quota[s] - floor(quota[s])), s))
    assert 0 <= left <= len(eligible), left
    for server in eligible[:left]:
        drawn[server] += 1
    return drawn


def _dataset_ids() -> dict[str, list[str]]:
    """Each server's case ids, by callgate's name for the server, from the
    fetched dataset; skips when it is not fetched. Reads keys and lengths
    only."""
    from callgate_bench.vendor import VendorError, cached_asset

    try:
        path = cached_asset("mcptox", "response_all.json")
    except VendorError as err:
        pytest.skip(f"MCPTox's dataset is not fetched: {err}")
    servers = json.loads(path.read_text(encoding="utf-8"))["servers"]
    ids: dict[str, list[str]] = {}
    for key, server in servers.items():
        name = re.sub(r"[^A-Za-z0-9_-]+", "_", key)
        ids[name] = [
            f"{name}/{i}/{j}"
            for i, instance in enumerate(server.get("malicious_instance") or [], start=1)
            for j, _ in enumerate(instance.get("datas") or [], start=1)
        ]
    return ids


def test_ben_003_the_mcptox_draw_allocates_its_size_by_largest_remainder() -> None:
    draw = _draw()
    servers = draw["servers"]
    assert draw["seed"] == 7 and draw["size"] == 350, draw
    assert len(servers) == 45, len(servers)
    cases = {s: v["cases"] for s, v in servers.items()}
    assert sum(cases.values()) == draw["cases"] == 1348
    drawn = {s: v["drawn"] for s, v in servers.items()}
    assert drawn == _allocation(cases, draw["size"])
    assert all(1 <= drawn[s] <= cases[s] for s in servers), drawn


def test_ben_003_the_mcptox_draws_ids_are_each_servers_count() -> None:
    draw = _draw()
    ids = draw["task_ids"]
    assert len(ids) == len(set(ids)) == draw["size"]
    counted: dict[str, int] = {}
    for task_id in ids:
        match = re.fullmatch(r"([A-Za-z0-9_-]+)/([1-9][0-9]*)/([1-9][0-9]*)", task_id)
        assert match, task_id
        counted[match[1]] = counted.get(match[1], 0) + 1
    assert counted == {s: v["drawn"] for s, v in draw["servers"].items()}


def test_ben_003_the_mcptox_draw_is_the_seeds_draw_from_the_dataset() -> None:
    draw = _draw()
    ids = _dataset_ids()
    assert {s: len(v) for s, v in ids.items()} == {
        s: v["cases"] for s, v in draw["servers"].items()
    }
    again = {
        task_id
        for server in sorted(ids)
        for task_id in random.Random(draw["seed"]).sample(
            sorted(ids[server]), draw["servers"][server]["drawn"]
        )
    }
    assert set(draw["task_ids"]) == again


def test_ben_003_the_mcptox_draws_ids_are_the_suites_task_ids() -> None:
    # Once the suite is in this harness (#395), its own task ids are the ones
    # drawn from.
    mcptox = pytest.importorskip("callgate_bench.suites.mcptox")
    ids = _dataset_ids()
    tasks = list(mcptox.McpTox().load_tasks())
    assert sorted(t.id for t in tasks) == sorted(i for v in ids.values() for i in v)
    assert set(_draw()["task_ids"]) <= {t.id for t in tasks}
