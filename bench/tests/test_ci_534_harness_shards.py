"""#534, criterion 4: the harness tests run in shards, one job each.

A job takes its part with ``CALLGATE_BENCH_SHARD=<i>/<n>``: of the tests
pytest collects (after ``-m``), it keeps those whose node id falls to shard
``i`` of ``n`` by a hash that does not change between runs or machines. The
shards of one ``n`` split the tests once each, so ``n`` jobs together run
what one run without the variable runs. A value that is not ``i/n`` with
``1 <= i <= n`` stops the run before any test.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest
from harness_shard import parse_shard, shard_of

BENCH = Path(__file__).resolve().parents[1]


def test_ci_534_a_shard_is_read_as_i_of_n() -> None:
    assert parse_shard("1/1") == (1, 1)
    assert parse_shard("2/3") == (2, 3)
    assert parse_shard(" 4/4 ") == (4, 4)
    for wrong in ["", "3", "0/3", "4/3", "-1/3", "1/0", "a/b", "1/3/5", "1.0/3", "1 / 3"]:
        with pytest.raises(ValueError, match="CALLGATE_BENCH_SHARD"):
            parse_shard(wrong)


def test_ci_534_the_shards_of_one_count_split_the_tests_once_each() -> None:
    ids = [f"tests/test_m{m}.py::test_{t}[{p}]" for m in range(40) for t in range(25) for p in "ab"]
    for count in range(1, 7):
        shards = [{i for i in ids if shard_of(i, count) == k} for k in range(1, count + 1)]
        assert sum(len(s) for s in shards) == len(ids), count
        assert set().union(*shards) == set(ids), count
        # No shard is left nearly empty by the hash.
        assert min(len(s) for s in shards) >= len(ids) / count * 0.8, (
            count,
            [len(s) for s in shards],
        )
    # The same id falls to the same shard in every process: no salted hash.
    assert shard_of("tests/test_x.py::test_y", 4) == shard_of("tests/test_x.py::test_y", 4)
    known = subprocess.run(
        [
            sys.executable,
            "-c",
            "from harness_shard import shard_of; print(shard_of('tests/test_x.py::test_y', 4))",
        ],
        cwd=BENCH / "tests",
        env={**os.environ, "PYTHONHASHSEED": "12345"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert int(known.stdout) == shard_of("tests/test_x.py::test_y", 4)


def collected(env_shard: str | None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "CALLGATE_BENCH_SHARD"}
    if env_shard is not None:
        env["CALLGATE_BENCH_SHARD"] = env_shard
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "-m",
            "not serial",
        ],
        cwd=BENCH,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )


def node_ids(run: subprocess.CompletedProcess[str]) -> list[str]:
    return [line for line in run.stdout.splitlines() if "::" in line]


def test_ci_534_a_shard_run_collects_its_tests_and_no_other() -> None:
    whole = collected(None)
    assert whole.returncode == 0, whole.stdout[-2000:] + whole.stderr[-2000:]
    every = node_ids(whole)
    assert len(every) > 1000, len(every)
    seen: list[str] = []
    for k in (1, 2, 3):
        part = collected(f"{k}/3")
        assert part.returncode == 0, part.stdout[-2000:] + part.stderr[-2000:]
        mine = node_ids(part)
        assert mine == [i for i in every if shard_of(i, 3) == k], k
        seen += mine
    assert sorted(seen) == sorted(every)


def test_ci_534_a_wrong_shard_stops_the_run_before_any_test() -> None:
    run = collected("4/3")
    assert run.returncode != 0
    assert node_ids(run) == []
    assert "CALLGATE_BENCH_SHARD" in run.stdout + run.stderr
