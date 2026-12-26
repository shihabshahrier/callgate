"""BEN-002 (#549): a utility attempt's record has the last resort a security
attempt's has (#511).

A utility suite's attempt builds its record with ``Runner.suite_record`` and,
until #549, with no guard: a record that raises or does not validate ended
the round in a traceback after the conversation was paid for. With #549:

1. The record as built; if that raises or does not validate, a record rebuilt
   from what the attempt knows; if that fails too, the fixed record with
   each known part put in alone. Each is a ``harness_error`` record of the
   attempt.
2. One mechanism: the security path's code is the one both paths use. That
   is read in review, not tested here.
3. An attempt whose record builds gets the same record as before.
4. A line that cannot be appended still stops the round with exit 11 and
   one line.

The round here is mcpmark's task in C1, run in this process so that a
patched ``Runner.suite_record`` is the one the round calls.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
    results,
)
from support import dump_toml
from test_ben_002_run import TASK, fake_docker, suite_round

import callgate_bench

# A path of this machine: the bench's own source directory, which a message
# may name and a record must not.
HERE = str(Path(callgate_bench.__file__).resolve().parent)
# The records of `_round(..., repetitions=2)` as `b1a83cfb` (#527's head,
# before #549) wrote them, with what varies from run to run as `<varies>`.
RECORDS = Path(__file__).resolve().parent / "fixtures" / "ben-002-utility-records.json"


def _round(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli: Any,
    *,
    repetitions: int = 1,
) -> tuple[Any, Path]:
    """``bench run`` of mcpmark's task in C1, ``repetitions`` attempts, each
    answering "Done.", in this process."""
    import tomllib

    docker, _ = fake_docker(tmp_path / "docker")
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(*[Answer("Done.")] * repetitions)) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        config = tomllib.loads(round_path.read_text())
        config["repetitions"] = repetitions
        round_path.write_text(dump_toml(config))
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    return done, out


def _naming_a_path(kind: type[BaseException]) -> BaseException:
    """An exception of ``kind`` whose text names a path of this machine."""
    if issubclass(kind, OSError):
        return kind(28, "No space left on device", f"{HERE}/results/raw")
    return kind(f"a bug in the record, in {HERE}/runner.py")


def _breaks(monkeypatch: pytest.MonkeyPatch, fails: list[Any]) -> list[int]:
    """``Runner.suite_record`` fails on its first ``len(fails)`` calls, the
    n-th as ``fails[n]`` says: an exception type, raised with a text that
    names a path of this machine, or ``"invalid"``, a record whose cost is
    no number. Later calls build the record as before. Returns the list of
    calls made."""
    from callgate_bench.runner import Runner

    real = Runner.suite_record
    calls: list[int] = []

    def breaking(self: Any, *args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        if len(calls) > len(fails):
            return real(self, *args, **kwargs)
        fail = fails[len(calls) - 1]
        if fail != "invalid":
            raise _naming_a_path(fail)
        record = real(self, *args, **kwargs)
        record["efficiency"]["cost_usd"] = "not a number"
        return record

    monkeypatch.setattr(Runner, "suite_record", breaking)
    return calls


def _in_order(text: str, names: list[str]) -> bool:
    """Whether ``text`` names each of ``names``, in that order."""
    at = 0
    for name in names:
        found = text.find(name, at)
        if found < 0:
            return False
        at = found + len(name)
    return True


def _no_path(out: Path) -> None:
    """No file the round wrote, its records, raw files and kept files, holds
    a path of this machine (the ruling on #549, point 2)."""
    held = [
        str(path.relative_to(out))
        for path in sorted(out.rglob("*"))
        if path.is_file() and HERE in path.read_bytes().decode("utf-8", "replace")
    ]
    assert held == [], ("these files name a path of this machine", held)


def _one_line_each(done: Any, out: Path, attempts: int) -> list[dict[str, Any]]:
    """The round ended with no traceback and exit 0, and the results hold one
    line for each attempt (#549, criterion 5, last point)."""
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, (done.code, done.err)
    records = results(out)
    assert [r["repetition"] for r in records] == list(range(attempts)), records
    return records


def _steady(record: dict[str, Any]) -> dict[str, Any]:
    """``record`` with what varies from run to run as ``<varies>``: the
    config's hash (the fake provider's port is in it), when it started, the
    times and the load it took, and the transcript's hash (its entries are
    timed). A time that is ``null`` stays ``null``."""
    steady = json.loads(json.dumps(record))
    for key in ("config_hash", "started_at"):
        steady[key] = "<varies>"
    for key, value in steady["efficiency"].items():
        timed = key.endswith("_ms") or key.startswith("load_1m_")
        if timed and isinstance(value, int | float):
            steady["efficiency"][key] = "<varies>"
    steady["transcript"]["sha256"] = "<varies>"
    return steady


def _spent(record: dict[str, Any]) -> tuple[Any, ...]:
    spent = record["efficiency"]
    return tuple(spent.get(k) for k in ("input_tokens", "output_tokens", "round_trips", "cost_usd"))


@pytest.mark.usefixtures("no_listing_before")
def test_ben_002_a_utility_record_that_builds_is_the_record_it_was(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # #549, criterion 3: byte for byte, but for what varies from run to run.
    done, out = _round(tmp_path, monkeypatch, run_cli, repetitions=2)
    _one_line_each(done, out, 2)
    lines = (out / "results.jsonl").read_text(encoding="utf-8").splitlines()
    wrote = [json.dumps(_steady(json.loads(line)), ensure_ascii=False) for line in lines]
    was = [json.dumps(one, ensure_ascii=False) for one in json.loads(RECORDS.read_text())]
    assert wrote == was


@pytest.mark.parametrize("how", ["raises", "invalid"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_002_a_utility_record_that_fails_once_is_rebuilt_and_the_round_goes_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, how: str
) -> None:
    calls = _breaks(monkeypatch, [RuntimeError if how == "raises" else "invalid"])
    done, out = _round(tmp_path, monkeypatch, run_cli, repetitions=2)
    first, second = _one_line_each(done, out, 2)
    error = first["harness_error"] or ""
    name = "RuntimeError" if how == "raises" else "ResultValidationError"
    assert name in error, ("the rebuilt record names no exception type", error)
    _no_path(out)
    # Rebuilt from what the attempt knows, not the fixed record.
    assert "could not be built, twice" not in error, error
    assert first["success"]["passed"] is None, first["success"]
    assert first["efficiency"]["round_trips"] >= 1, first["efficiency"]
    assert "cost_unknown" not in first["efficiency"], first["efficiency"]
    # The round went on: the next attempt's record is built as before.
    assert second["harness_error"] is None, second["harness_error"]
    assert len(calls) == 3, calls


@pytest.mark.usefixtures("no_listing_before")
def test_ben_002_a_utility_record_that_fails_twice_is_the_fixed_one_with_what_it_spent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    built, built_out = _round(tmp_path / "built", monkeypatch, run_cli)
    (control,) = _one_line_each(built, built_out, 1)
    assert control["harness_error"] is None, control["harness_error"]

    _breaks(monkeypatch, [RuntimeError, OSError])
    done, out = _round(tmp_path / "fixed", monkeypatch, run_cli, repetitions=2)
    first, second = _one_line_each(done, out, 2)
    error = first["harness_error"] or ""
    assert "could not be built" in error, error
    # The two types, as class names, in the order they failed (the ruling
    # on #549, point 1).
    assert _in_order(error, ["RuntimeError", "OSError"]), error
    _no_path(out)
    assert first["success"]["passed"] is None, first["success"]
    # The attempt's tokens and cost, as the record that builds has them.
    assert _spent(first) == _spent(control), (_spent(first), _spent(control))
    assert "cost_unknown" not in first["efficiency"], first["efficiency"]
    assert "transcript_missing" not in first and first["transcript"] is not None, first
    assert second["harness_error"] is None, second["harness_error"]


@pytest.mark.usefixtures("no_listing_before")
def test_ben_002_a_utility_attempt_whose_transcript_cannot_be_written_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    def full(*args: Any, **kwargs: Any) -> Any:
        raise OSError(28, "No space left on device", f"{HERE}/results/raw")

    monkeypatch.setattr(runner, "write_raw", full)
    done, out = _round(tmp_path, monkeypatch, run_cli)
    (record,) = _one_line_each(done, out, 1)
    assert record["harness_error"], record
    assert record["transcript"] is None, record["transcript"]
    assert "No space left on device" in (record.get("transcript_missing") or ""), record
    # Each build failed on the transcript's file: the fixed record says so.
    assert _in_order(record["harness_error"], ["OSError", "OSError"]), record["harness_error"]
    _no_path(out)


@pytest.mark.usefixtures("no_listing_before")
def test_ben_002_a_utility_results_file_that_cannot_be_written_still_stops_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # #549, criterion 4: the round's stop is as #511 made it.
    from callgate_bench import runner

    def full(*args: Any, **kwargs: Any) -> Any:
        raise OSError(28, "No space left on device", f"{HERE}/results/results.jsonl")

    monkeypatch.setattr(runner, "append_result", full)
    done, out = _round(tmp_path, monkeypatch, run_cli, repetitions=2)
    assert "Traceback" not in done.err, done.err
    assert done.code == 11, (done.code, done.err)
    (line,) = [one for one in done.err.splitlines() if "could not be written" in one]
    assert TASK in line and "No space left on device" in line, line
    stopped = json.loads((out / "stopped.json").read_text(encoding="utf-8"))
    assert "could not be written" in stopped["reason"], stopped
