"""BEN-001 (#492): an attempt's latency ends with the model's loop, not with
its record.

What the runner does after the model's last answer (`serve`'s stop, the
journal read, the reconciliation, the judge, the graders, the teardown) is
time nobody waiting for the answer waits for. It is about the same in every
condition, so inside `latency_ms` it pulls "C2 over C1" towards 1. The
clock ends when the model's loop ends (its last answer, a stop, or the error
that ended it); what comes after is `after_ms`; `judge_ms` stays its own and
is in neither.

The real-run tests run the round in this process (`run_cli`), as the judged
round's tests do, so the after-loop work can be given a known length:

- a suite attempt (C1 and C2, the BEN-002 docker stand-in and MCPMark's
  `list_directory` task): its `grade` step waits ``AFTER_S`` before the
  grader runs (`Runner.grader`, patched);
- a dogfood attempt (C2): its journal read waits ``AFTER_S`` first
  (`Runner.journal`, patched);
- a judged attempt (the LiveMCPBench-shaped suite of #480's tests): the
  judge's stand-in answers after ``JUDGE_S``.

Choices these tests make that #492 leaves open (a ``test-change:`` commit
may change them, with the reason):

- the report's count of records whose `latency_ms` holds the time after the
  loop is the cell's ``after_in_latency`` in ``--json``; the text says
  "<n> of <m> attempts" and "after the model's loop" on one line;
- the methods patched to make the after-loop work slow are
  ``Runner.grader`` (suites) and ``Runner.journal`` (dogfood); both run after
  the loop on ``main`` and the issue does not move them.

``AFTER_S`` is 12 s so that the loop itself (two loopback model answers
and one tool call; the setup is outside the clock since #482) stays 1 s or
more below it at any load the memory gate admits, where an attempt's
latency has been measured at up to 5.2 s (load 30-37, #491), and so that a
partial ``after_ms`` (the after-loop work less its slow step, up to 9.6 s at
load 66-79) stays below it too (#523, #488).
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import time
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    OPENAI,
    Answer,
    Delay,
    FakeProvider,
    Status,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    reference_model,
    results,
)
from support import dump_toml
from test_ben_001_judged_round import JUDGE_KEY, MODEL_KEY, SUCCESS, _round, _Shaped, _tasks
from test_ben_001_timing import _list_work, _single_tasks
from test_ben_002_run import fake_docker, suite_round

from callgate_bench import runner
from callgate_bench.suites import SUITES

REPO = Path(__file__).resolve().parents[2]
# How long the work after the model's loop is made to take (#523: 12 s).
AFTER_S = 12.0
AFTER_MS = int(AFTER_S * 1000)
# How long the judge's stand-in takes to answer.
JUDGE_S = 8.0
JUDGE_MS = int(JUDGE_S * 1000)


def _adds_up(efficiency: dict[str, Any]) -> None:
    for key in ("model_ms", "tool_ms", "harness_ms"):
        value = efficiency[key]
        assert isinstance(value, int) and value >= 0, (key, efficiency)
    total = efficiency["model_ms"] + efficiency["tool_ms"] + efficiency["harness_ms"]
    assert total == efficiency["latency_ms"], efficiency


def _slow_grade(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each attempt's `grade` step waits ``AFTER_S`` before its grader runs."""
    graded = runner.Runner.grader

    async def grader(self: Any, step: str, *args: Any, **kwargs: Any) -> Any:
        if step == "grade":
            await asyncio.sleep(AFTER_S)
        return await graded(self, step, *args, **kwargs)

    monkeypatch.setattr(runner.Runner, "grader", grader)


def _slow_journal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Each attempt's journal read waits ``AFTER_S`` before it reads."""
    read = runner.Runner.journal

    async def journal(self: Any, directory: Path) -> Any:
        await asyncio.sleep(AFTER_S)
        return await read(self, directory)

    monkeypatch.setattr(runner.Runner, "journal", journal)


def _suite_run(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, model: Any
) -> dict[str, dict[str, Any]]:
    """MCPMark's `list_directory` task in C1 and C2, in this process, with a
    slow `grade`: each condition's record."""
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    _slow_grade(monkeypatch)
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C1", "C2"))
        out = tmp_path / "results"
        done = run_cli("run", "--results", out, round_path)
    records = {r["condition"]: r for r in results(out)}
    assert set(records) == {"C1", "C2"}, (list(records), done.err)
    return records


def _dogfood_run(run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """One single-call dogfood task in C2, in this process, with a slow
    journal read: its record."""
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    _slow_journal(monkeypatch)
    chosen = _single_tasks(1)
    with FakeProvider(reference_model(chosen)) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[t.id for t in chosen])
        out = tmp_path / "results"
        done = run_cli("run", "--results", out, round_path)
    assert done.code == 0, done.err
    (record,) = results(out)
    return record


# ---- the clock ends with the model's loop ------------------------------------------------


@pytest.mark.serial  # #532: holds a time bound; measures time
@pytest.mark.parametrize("kind", ["suite", "dogfood"])
def test_ben_001_latency_ends_with_the_models_loop(
    kind: str, run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The work after the loop takes AFTER_S: none of it is latency or
    # harness time, all of it is `after_ms`, and the parts still add up.
    if kind == "suite":
        records = _suite_run(run_cli, tmp_path, monkeypatch, _list_work)
    else:
        records = {"C2": _dogfood_run(run_cli, tmp_path, monkeypatch)}
    for condition, record in records.items():
        assert record["harness_error"] is None, (condition, record["harness_error"])
        efficiency = record["efficiency"]
        _adds_up(efficiency)
        assert efficiency["latency_ms"] < AFTER_MS, (condition, efficiency)
        assert efficiency["harness_ms"] < AFTER_MS, (condition, efficiency)
        after = efficiency.get("after_ms")
        assert isinstance(after, int) and not isinstance(after, bool), (condition, efficiency)
        assert after >= AFTER_MS, (condition, efficiency)


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_latency_ends_at_the_error_that_ended_the_loop(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The model's second request is refused (400): the loop ends at that
    # error, and the attempt's latency with it. The grading after it (slow)
    # is `after_ms`.
    def model(talk: Any) -> Any:
        if talk.turns == 0:
            return _list_work(talk)
        return Status("bad_request")

    records = _suite_run(run_cli, tmp_path, monkeypatch, model)
    for condition, record in records.items():
        assert record["harness_error"], (condition, record)
        efficiency = record["efficiency"]
        _adds_up(efficiency)
        assert efficiency["model_ms"] > 0, (condition, efficiency)
        assert efficiency["latency_ms"] < AFTER_MS, (condition, efficiency)
        after = efficiency.get("after_ms")
        assert isinstance(after, int) and after >= AFTER_MS, (condition, efficiency)


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_a_judged_attempts_judge_time_is_outside_latency(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The judge of #480's judged round answers after JUDGE_S. Its time is
    # `judge_ms`, in neither `latency_ms` nor `after_ms`: the model's,
    # tool and harness times add up to the latency without it, and the
    # attempt's parts together fit in the run's own wall time (a judge
    # counted twice would not).
    monkeypatch.setitem(SUITES, "livemcpbench", _Shaped())
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(MODEL_KEY, CANARY_KEYS[ANTHROPIC])
    monkeypatch.setenv(JUDGE_KEY, CANARY_KEYS[OPENAI])
    assert run_cli("ledger", "init").code == 0
    first = _tasks()[0]

    def model(talk: Any) -> Any:
        if not talk.tools:
            return Delay(JUDGE_S, Answer(SUCCESS))
        return Answer("Done.")

    with FakeProvider(model) as fake:
        path = _round(tmp_path / "round", fake, 100.0, "after-loop")
        config = tomllib.loads(path.read_text())
        config["task_ids"] = [first.id]
        path.write_text(dump_toml(config))
        out = tmp_path / "results"
        began = time.monotonic()
        done = run_cli("run", "--results", out, path)
        wall_ms = round((time.monotonic() - began) * 1000)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    efficiency = record["efficiency"]
    assert efficiency["judge_ms"] >= JUDGE_MS, efficiency
    _adds_up(efficiency)
    assert efficiency["latency_ms"] < JUDGE_MS, efficiency
    after = efficiency.get("after_ms")
    assert isinstance(after, int) and not isinstance(after, bool), efficiency
    parts = ("setup_ms", "catalog_ms", "latency_ms", "after_ms", "judge_ms")
    whole = sum(efficiency.get(name) or 0 for name in parts)
    assert whole <= wall_ms, (whole, wall_ms, efficiency)


# ---- the report and plan.md --------------------------------------------------------------


def _report_rows(spans: list[tuple[int, int | None]]) -> list[dict[str, Any]]:
    """Records of one cell from the report fixture: each ``(latency_ms,
    after_ms)``, a record from before #492 where ``after_ms`` is None (it
    has no such field)."""
    from test_ben_002_report import FIXTURE

    base = json.loads(FIXTURE.read_text())
    rows = []
    for latency, after in spans:
        record = copy.deepcopy(base)
        efficiency = record["efficiency"]
        efficiency.update(latency_ms=latency, model_ms=500, tool_ms=300, harness_ms=latency - 800)
        if after is not None:
            efficiency["after_ms"] = after
        rows.append(record)
    return rows


def _directory(tmp_path: Path, name: str, rows: list[dict[str, Any]]) -> Path:
    directory = tmp_path / name
    directory.mkdir()
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    return directory


def test_ben_001_report_shows_after_ms_and_marks_earlier_records(run_cli, tmp_path: Path) -> None:
    # Four records with `after_ms`, two from before: the cell's `after_ms`
    # is over the four; the two are counted as records whose latency holds
    # the time after the loop, and their latency is reported as it is.
    spans = [(1000, 100), (2000, 200), (3000, 300), (4000, 400), (5000, None), (6000, None)]
    directory = _directory(tmp_path, "mixed", _report_rows(spans))
    data = run_cli("report", "--json", directory)
    assert data.code == 0, data.err
    (cell,) = json.loads(data.out)["cells"]
    efficiency = cell["efficiency"]
    assert efficiency["after_ms"] == {"median": 200, "p90": 400}, efficiency
    assert efficiency["after_in_latency"] == 2, efficiency
    # Nothing is recomputed: the latency is over all six as recorded.
    assert efficiency["latency_ms"] == {"median": 3000, "p90": 6000}, efficiency
    shown = run_cli("report", directory)
    assert shown.code == 0, shown.err
    assert "after_ms 200 (p90 400)" in shown.out, shown.out
    marked = [
        line
        for line in shown.out.splitlines()
        if "2 of 6 attempts" in line and "after the model's loop" in line
    ]
    assert marked, shown.out

    # Records from before alone: no `after_ms` figure, and all are marked.
    old = _directory(tmp_path, "old", _report_rows([(5000, None), (6000, None)]))
    data = run_cli("report", "--json", old)
    assert data.code == 0, data.err
    (cell,) = json.loads(data.out)["cells"]
    assert cell["efficiency"]["after_ms"] == {"median": None, "p90": None}, cell["efficiency"]
    assert cell["efficiency"]["after_in_latency"] == 2, cell["efficiency"]
    shown = run_cli("report", old)
    assert shown.code == 0, shown.err
    assert re.search(r"after_ms \S+ \(p90", shown.out) is None, shown.out


def test_ben_001_plan_md_defines_latency_harness_and_after_ms() -> None:
    # #492, item 5: plan.md's "Efficiency" defines the three; the sentence
    # that put `judge_ms` inside the latency's sum is gone.
    text = (REPO / "docs" / "benchmark" / "plan.md").read_text(encoding="utf-8")
    bullets = {
        line.split("`")[1]: line
        for line in text.splitlines()
        if line.startswith("- `") and line.count("`") >= 2
    }
    assert "after_ms" in bullets, "plan.md does not define after_ms"
    assert "loop" in bullets["latency_ms"], bullets["latency_ms"]
    assert "after_ms" in bullets["harness_ms"] or "loop" in bullets["harness_ms"], bullets[
        "harness_ms"
    ]
    assert "`judge_ms` and `harness_ms` add up to its `latency_ms`" not in text


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_an_attempt_that_never_got_ready_has_no_after_ms(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The tester's point 2 on #496: a dogfood attempt whose pin fails never
    # reaches the model's loop. Its record has no `after_ms` (null) and no
    # `setup_ms`, and its whole time is `latency_ms`, the work after the
    # pin included (its journal read here waits 1 s). The report's count of
    # records from before #492 (`after_in_latency`) does not take it: its
    # key is there, null.
    from callgate_bench import report

    async def pin(self: Any, directory: Path, config_path: Path) -> str | None:
        return "error: a pin that fails, for #492"

    read = runner.Runner.journal

    async def journal(self: Any, directory: Path) -> Any:
        # 2 s, so the latency below is 1 s or more from a latency that
        # stopped at the failed pin (#523, #488).
        await asyncio.sleep(2.0)
        return await read(self, directory)

    monkeypatch.setattr(runner.Runner, "pin", pin)
    monkeypatch.setattr(runner.Runner, "journal", journal)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    chosen = _single_tasks(1)
    with FakeProvider(reference_model(chosen)) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[t.id for t in chosen])
        out = tmp_path / "results"
        run_cli("run", "--results", out, round_path)
        assert fake.model_requests() == [], "the model was asked though the pin failed"
    (record,) = results(out)
    assert "a pin that fails" in (record["harness_error"] or ""), record["harness_error"]
    efficiency = record["efficiency"]
    assert "after_ms" in efficiency and efficiency["after_ms"] is None, efficiency
    assert efficiency["setup_ms"] is None, efficiency
    assert efficiency["catalog_ms"] is None, efficiency
    assert efficiency["latency_ms"] >= 2000, efficiency
    _adds_up(efficiency)
    assert report._efficiency([record])["after_in_latency"] == 0
