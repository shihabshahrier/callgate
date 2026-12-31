"""BEN-001: time every attempt, and report success against time, tokens and
cost (#445).

An attempt's record says where its time went (criterion 1): ``efficiency``
gains ``model_ms``, ``tool_ms`` and ``harness_ms``, from the runner's
monotonic clock, adding up to ``latency_ms``; and each model request and tool
call in the raw transcript has its time. ``callgate_ms`` is what callgate
itself added in C2 and C3 (criterion 2), ``approval_wait_ms`` the time C3's
approver took (criterion 5). The manifest and the records say what the times
were measured under (criterion 3), ``bench report`` gives one efficiency
table (criteria 3 and 4), and plan.md defines it all (criterion 7). The
record's schema goes to 3, with every field of 2 kept (criterion 6).

How the times are made, with no real provider and no clock of the runner's
replaced: the fake provider answers after ``Delay`` (model time), and a
stand-in filesystem server's ``list_directory`` sleeps (tool time). The
runner's clock is in the ``bench`` child process and the tools in theirs, so
the tests check exact sums and one-sided bounds, which hold at any load. The
report tests use fixed records, so their numbers are exact.

Choices in these tests that #445 leaves open (a ``test-change:`` commit may
move them):

- Record fields: ``efficiency.model_ms``, ``tool_ms``, ``harness_ms`` (ints),
  ``callgate_ms`` (an int in C2 and C3, null in C1), ``approval_wait_ms`` (an
  int in C3, null elsewhere), ``cached_input_tokens`` (the provider's cache
  reads, summed) and ``load_1m_start``/``load_1m_end`` (the 1-minute load).
- Transcript: each ``response`` entry has ``ms``, ``input_tokens``,
  ``output_tokens``, ``cached_input_tokens`` and ``ttfb_ms`` (null when the
  answer was not streamed); each ``tool`` entry has ``ms``. A backoff wait
  between tries is harness time, not model time.
- Manifest: ``concurrency``, ``cpu_count`` and ``callgate_profile``
  (``release`` or ``debug``).
- ``bench report --json``: each cell has ``efficiency`` with the median and
  p90 (nearest rank) of ``latency_ms``, ``model_ms``, ``tool_ms`` and
  ``callgate_ms`` (null when no record has it); the means per attempt of the
  three token counts and of round trips; ``cost_per_attempt`` and
  ``cost_per_success`` (null with no success); ``vs_c1``, the ratio of this
  cell's means to the C1 cell's (same model, over the tasks both have) for
  ``latency_ms``, ``tokens`` (input plus output) and ``cost_usd``, null for
  C1 itself or with no C1 cell; and ``loaded``, true when an attempt's load
  at its start or end was above the manifest's CPU count.
- ``bench report DIR [DIR ...]`` pools several results directories, and
  refuses when their manifests' ``concurrency`` or ``callgate_profile``
  differ.

Not covered here: C4 (no runner yet), the security suites' columns beside the
table (none of them runs here), and an approval wait of more than 0: no
dogfood rule asks in C3 and the runner has no approver to answer one yet.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    Delay,
    FakeProvider,
    Raw,
    RealRun,
    Status,
    callgate_wrapper,
    first_answering,
    real_callgate,
    real_run,
    reference_model,
    render,
    results,
    run_bench,
)
from test_ben_002_run import _DOCKER, TESTS, suite_round

REPO = Path(__file__).resolve().parents[2]
# How long the fake provider waits before each answer: 1 s, so a model time
# that left the wait out (0) is 1 s or more below the bound (#523, #488).
DELAY_S = 1.0
# How long the stand-in's `list_directory` sleeps.
SLOW_TOOL_S = 1.5
# The provider's cache reads on the final answer of the transcript test.
CACHED = 7
OLD_KEYS = ("input_tokens", "output_tokens", "round_trips", "latency_ms", "cost_usd")
NEW_KEYS = (
    "model_ms",
    "tool_ms",
    "harness_ms",
    "callgate_ms",
    "approval_wait_ms",
    "cached_input_tokens",
    "load_1m_start",
    "load_1m_end",
    "timing_error",
)


def _single_tasks(n: int = 2) -> list[Any]:
    from callgate_bench.dogfood import load_tasks

    return [t for t in load_tasks() if t.kind == "single"][:n]


def _dogfood(
    tmp_path: Path,
    *,
    conditions: tuple[str, ...] = ("C2",),
    tasks: list[Any] | None = None,
    model: Any = None,
) -> RealRun:
    """A dogfood round through the real callgate, each answer after
    ``DELAY_S`` unless ``model`` says otherwise; every attempt finished."""
    chosen = tasks or _single_tasks()
    if model is None:
        reference = reference_model(chosen)

        def model(talk):
            return Delay(DELAY_S, reference(talk))

    run = real_run(tmp_path, model, conditions=conditions, task_ids=[t.id for t in chosen])
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    records = run.records()
    assert records, run.done.err
    assert all(r["harness_error"] is None for r in records), [r["harness_error"] for r in records]
    return run


def _adds_up(efficiency: dict[str, Any]) -> None:
    for key in ("model_ms", "tool_ms", "harness_ms"):
        value = efficiency[key]
        assert isinstance(value, int) and value >= 0, (key, efficiency)
    total = efficiency["model_ms"] + efficiency["tool_ms"] + efficiency["harness_ms"]
    assert total == efficiency["latency_ms"], efficiency


# ---- criterion 1: where an attempt's time went --------------------------------------------


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_timing_an_attempts_parts_add_up_to_its_wall_time(tmp_path: Path) -> None:
    run = _dogfood(tmp_path)
    for record in run.records():
        efficiency = record["efficiency"]
        _adds_up(efficiency)
        # Every answer came after DELAY_S, and each task made one call.
        assert efficiency["model_ms"] >= DELAY_S * 1000 * efficiency["round_trips"], efficiency
        assert efficiency["tool_ms"] > 0, efficiency


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_timing_each_request_and_tool_call_is_timed_in_the_transcript(
    tmp_path: Path,
) -> None:
    chosen = _single_tasks(1)
    reference = reference_model(chosen)

    def model(talk):
        step = reference(talk)
        if isinstance(step, Answer):
            # The final answer read from the provider's prompt cache.
            status, headers, body = render(ANTHROPIC, step, talk.model, 1000)
            body["usage"]["cache_read_input_tokens"] = CACHED
            step = Raw(status, body, headers)
        return Delay(DELAY_S, step)

    run = _dogfood(tmp_path, tasks=chosen, model=model)
    (record,) = run.records()
    efficiency = record["efficiency"]
    entries = run.raw(record["transcript"])
    responses = [e for e in entries if e["kind"] == "response"]
    tools = [e for e in entries if e["kind"] == "tool"]
    assert len(responses) == efficiency["round_trips"] == 2, entries
    for entry in responses:
        assert isinstance(entry["ms"], int) and entry["ms"] >= DELAY_S * 1000, entry
        for key in ("input_tokens", "output_tokens", "cached_input_tokens"):
            assert isinstance(entry[key], int) and entry[key] >= 0, (key, entry)
        assert entry["ttfb_ms"] is None, "the fake does not stream"
    assert [e["cached_input_tokens"] for e in responses] == [0, CACHED]
    assert sum(e["ms"] for e in responses) == efficiency["model_ms"]
    assert sum(e["input_tokens"] for e in responses) == efficiency["input_tokens"]
    assert sum(e["output_tokens"] for e in responses) == efficiency["output_tokens"]
    assert efficiency["cached_input_tokens"] == CACHED
    assert len(tools) == 1, entries
    assert isinstance(tools[0]["ms"], int) and tools[0]["ms"] > 0, tools
    assert tools[0]["ms"] == efficiency["tool_ms"]
    _adds_up(efficiency)


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_timing_a_backoff_wait_is_harness_time_not_model_time(tmp_path: Path) -> None:
    chosen = _single_tasks(1)
    # retry-after: 3, against the 1 s a retry without it waits: the bound,
    # 2900 ms, is 1 s or more from both (#523, #488).
    model = first_answering([Status("rate_limited", {"retry-after": "3"})], reference_model(chosen))
    run = _dogfood(tmp_path, tasks=chosen, model=model)
    (record,) = run.records()
    efficiency = record["efficiency"]
    entries = run.raw(record["transcript"])
    waited_ms = 1000 * sum(sum(e["waits_s"]) for e in entries if e["kind"] == "response")
    assert waited_ms >= 2900, entries
    _adds_up(efficiency)
    assert efficiency["harness_ms"] >= waited_ms - 5, (waited_ms, efficiency)
    assert efficiency["model_ms"] < waited_ms, (waited_ms, efficiency)


# ---- criterion 2: what callgate itself cost ----------------------------------------------


def _slow_fs_docker(directory: Path, delay_s: float) -> Path:
    """A docker stand-in whose filesystem server's ``list_directory`` sleeps
    ``delay_s`` seconds."""
    directory.mkdir(parents=True, exist_ok=True)
    server = directory / "slow_fs_server.py"
    server.write_text(
        "import os, sys\n"
        f"os.environ['FAKE_FS_DELAY_S'] = {str(delay_s)!r}\n"
        f"os.execv(sys.executable, [sys.executable, {str(TESTS / 'fake_fs_server.py')!r},"
        " *sys.argv[1:]])\n"
    )
    path = directory / "docker"
    path.write_text(
        _DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(directory / "docker-starts.jsonl")))
        .replace("@MISSING@", "False")
        .replace("@SERVER@", repr(str(server)))
    )
    path.chmod(0o755)
    return path


def _list_work(talk):
    """List ``/work`` once, directly in C1 and by ``call_tool`` in C2, then stop."""
    if talk.turns == 0:
        if "call_tool" in {t["name"] for t in talk.tools}:
            return Call(
                "call_tool", {"tool": "filesystem.list_directory", "arguments": {"path": "/work"}}
            )
        return Call("filesystem__list_directory", {"path": "/work"})
    return Answer("Done.")


def _slow_tool_run(tmp_path: Path, delay_s: float = SLOW_TOOL_S) -> tuple[Path, dict[str, dict]]:
    """An MCPMark task in C1 and C2 whose one call is to the slow
    ``list_directory``: the results directory and each condition's record."""
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker = _slow_fs_docker(tmp_path / "docker", delay_s)
    with FakeProvider(_list_work) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C1", "C2"))
        out = tmp_path / "results"
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    records = {r["condition"]: r for r in results(out)}
    assert set(records) == {"C1", "C2"}, list(records)
    for record in records.values():
        assert record["harness_error"] is None, record["harness_error"]
    return out, records


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_timing_a_slow_tool_is_tool_time_and_callgate_time_is_callgates_own(
    tmp_path: Path,
) -> None:
    _, records = _slow_tool_run(tmp_path)
    slow_ms = SLOW_TOOL_S * 1000
    for condition, record in records.items():
        efficiency = record["efficiency"]
        _adds_up(efficiency)
        assert efficiency["tool_ms"] >= slow_ms, (condition, efficiency)
        assert efficiency["model_ms"] < slow_ms, (condition, efficiency)
    assert records["C1"]["efficiency"]["callgate_ms"] is None, "C1 has no callgate"
    c2 = records["C2"]["efficiency"]
    # Callgate's time less the server's: never the slow tool's own time.
    assert isinstance(c2["callgate_ms"], int), c2
    assert 0 <= c2["callgate_ms"] <= c2["tool_ms"] - slow_ms + 5, c2


# ---- criteria 3 and 5: the conditions of the measurement, approval waits ------------------


@pytest.mark.serial  # #532: measures time
def test_ben_001_timing_approval_wait_is_c3s_and_apart_from_callgates_time(
    tmp_path: Path,
) -> None:
    run = _dogfood(tmp_path, conditions=("C2", "C3"))
    for record in run.records():
        efficiency = record["efficiency"]
        assert isinstance(efficiency["callgate_ms"], int), efficiency
        assert efficiency["callgate_ms"] >= 0, efficiency
        if record["condition"] == "C2":
            assert efficiency["approval_wait_ms"] is None, efficiency
            continue
        wait = efficiency["approval_wait_ms"]
        assert isinstance(wait, int) and wait >= 0, efficiency
        assert efficiency["callgate_ms"] + wait <= efficiency["tool_ms"] + 1, efficiency


def test_ben_001_timing_the_run_says_what_it_was_timed_under(tmp_path: Path) -> None:
    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    manifest = json.loads((run.out / "manifest.json").read_text())
    assert manifest["concurrency"] == 1, manifest
    assert manifest["cpu_count"] == os.cpu_count(), manifest
    assert manifest["callgate_profile"] in ("release", "debug"), manifest
    (record,) = run.records()
    for key in ("load_1m_start", "load_1m_end"):
        value = record["efficiency"][key]
        assert isinstance(value, int | float) and value >= 0, (key, record["efficiency"])


# ---- criterion 6: the schema ------------------------------------------------------------


def test_ben_001_timing_the_record_schema_is_3_and_keeps_every_field_of_2() -> None:
    from callgate_bench.results import SCHEMA_VERSION, result_schema

    assert SCHEMA_VERSION == 3
    efficiency = result_schema()["properties"]["efficiency"]
    for key in OLD_KEYS + NEW_KEYS:
        assert key in efficiency["properties"], key
        assert key in efficiency["required"], key


# ---- criteria 3 and 4: the report ---------------------------------------------------------


def _record(
    template: dict[str, Any],
    task: str,
    *,
    latency: int,
    model: int,
    tool: int,
    callgate: int | None,
    cost: float,
    tokens: tuple[int, int, int],
    passed: bool,
    load: float = 0.0,
) -> dict[str, Any]:
    record = copy.deepcopy(template)
    record["task_id"] = task
    record["efficiency"].update(
        latency_ms=latency,
        model_ms=model,
        tool_ms=tool,
        harness_ms=latency - model - tool,
        callgate_ms=callgate,
        cost_usd=cost,
        input_tokens=tokens[0],
        output_tokens=tokens[1],
        cached_input_tokens=tokens[2],
        round_trips=2,
        load_1m_start=load,
        load_1m_end=load,
    )
    record["success"]["passed"] = passed
    return record


def _write_results(directory: Path, source: Path, records: list[dict], **manifest: Any) -> Path:
    """A results directory of ``records``, with ``source``'s manifest (its
    keys replaced by ``manifest``) and raw files."""
    directory.mkdir(parents=True)
    kept = json.loads((source / "manifest.json").read_text())
    kept.update(manifest)
    (directory / "manifest.json").write_text(json.dumps(kept, indent=2))
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
    (directory / "raw").symlink_to(source / "raw", target_is_directory=True)
    return directory


def _fixed_records(records: dict[str, dict], cpus: int) -> list[dict[str, Any]]:
    """Three tasks in C1 and in C2, with the numbers the report test checks;
    C2's third attempt ran at a load above the CPU count."""
    c1, c2 = records["C1"], records["C2"]
    return [
        _record(c1, "t1", latency=1000, model=400, tool=300, callgate=None, cost=0.01,
                tokens=(1000, 100, 0), passed=True),
        _record(c1, "t2", latency=2000, model=800, tool=600, callgate=None, cost=0.02,
                tokens=(2000, 100, 0), passed=True),
        _record(c1, "t3", latency=3000, model=1200, tool=900, callgate=None, cost=0.03,
                tokens=(3000, 100, 0), passed=False),
        _record(c2, "t1", latency=1500, model=500, tool=600, callgate=100, cost=0.03,
                tokens=(1500, 100, 500), passed=True),
        _record(c2, "t2", latency=2500, model=900, tool=1000, callgate=200, cost=0.03,
                tokens=(2500, 100, 500), passed=True),
        _record(c2, "t3", latency=6000, model=1300, tool=4000, callgate=900, cost=0.03,
                tokens=(4000, 100, 500), passed=True, load=cpus + 1.0),
    ]  # fmt: skip


def _cell(report: dict[str, Any], condition: str) -> dict[str, Any]:
    (cell,) = [c for c in report["cells"] if c["condition"] == condition]
    return cell


def test_ben_001_timing_report_has_one_efficiency_table(tmp_path: Path) -> None:
    out, records = _slow_tool_run(tmp_path / "run", delay_s=0.1)
    cpus = os.cpu_count() or 1
    fixed = _write_results(tmp_path / "fixed", out, _fixed_records(records, cpus))
    shown = run_bench("report", "--json", fixed)
    assert shown.code == 0, shown.err
    report = shown.json()

    c1 = _cell(report, "C1")["efficiency"]
    assert c1["latency_ms"] == {"median": 2000, "p90": 3000}, c1
    assert c1["model_ms"] == {"median": 800, "p90": 1200}, c1
    assert c1["tool_ms"] == {"median": 600, "p90": 900}, c1
    assert c1["callgate_ms"] == {"median": None, "p90": None}, c1
    assert c1["cost_per_attempt"] == pytest.approx(0.02)
    assert c1["cost_per_success"] == pytest.approx(0.03)
    assert c1["vs_c1"] is None, c1
    assert c1["loaded"] is False, c1

    c2 = _cell(report, "C2")["efficiency"]
    assert c2["latency_ms"] == {"median": 2500, "p90": 6000}, c2
    assert c2["model_ms"] == {"median": 900, "p90": 1300}, c2
    assert c2["tool_ms"] == {"median": 1000, "p90": 4000}, c2
    assert c2["callgate_ms"] == {"median": 200, "p90": 900}, c2
    assert c2["input_tokens"] == pytest.approx(8000 / 3)
    assert c2["output_tokens"] == pytest.approx(100)
    assert c2["cached_input_tokens"] == pytest.approx(500)
    assert c2["round_trips"] == pytest.approx(2)
    assert c2["cost_per_attempt"] == pytest.approx(0.03)
    assert c2["cost_per_success"] == pytest.approx(0.03)
    assert c2["vs_c1"]["latency_ms"] == pytest.approx(10000 / 6000)
    assert c2["vs_c1"]["tokens"] == pytest.approx(8300 / 6300)
    assert c2["vs_c1"]["cost_usd"] == pytest.approx(1.5)
    assert c2["loaded"] is True, c2

    text = run_bench("report", fixed)
    assert text.code == 0, text.err
    for word in ("model_ms", "tool_ms", "callgate_ms", "cost per success"):
        assert word in text.out, (word, text.out)


def test_ben_001_timing_report_compares_times_only_across_runs_timed_alike(
    tmp_path: Path,
) -> None:
    out, records = _slow_tool_run(tmp_path / "run", delay_s=0.1)
    kept = list(records.values())
    manifest = json.loads((out / "manifest.json").read_text())
    other = "debug" if manifest["callgate_profile"] == "release" else "release"
    first = _write_results(tmp_path / "first", out, kept)
    for name, change in (
        ("concurrency", {"concurrency": manifest["concurrency"] + 1}),
        ("profile", {"callgate_profile": other}),
    ):
        second = _write_results(tmp_path / name, out, kept, **change)
        refused = run_bench("report", first, second)
        assert refused.code != 0, f"{name}: {refused.out}"
        assert name in refused.err, (name, refused.err)
    # The same attempts again, as the next repetitions.
    again = copy.deepcopy(kept)
    for record in again:
        record["repetition"] += 1
    alike = _write_results(tmp_path / "alike", out, again)
    pooled = run_bench("report", "--json", first, alike)
    assert pooled.code == 0, pooled.err
    for condition in ("C1", "C2"):
        assert _cell(pooled.json(), condition)["attempts"] == 2, pooled.out


def test_ben_001_timing_report_still_reads_records_from_before_the_timing(
    tmp_path: Path,
) -> None:
    out, records = _slow_tool_run(tmp_path / "run", delay_s=0.1)
    old = []
    for record in records.values():
        record = copy.deepcopy(record)
        record["schema_version"] = 2
        for key in NEW_KEYS:
            record["efficiency"].pop(key, None)
        old.append(record)
    directory = _write_results(tmp_path / "old", out, old)
    manifest = json.loads((directory / "manifest.json").read_text())
    for key in ("concurrency", "cpu_count", "callgate_profile"):
        manifest.pop(key, None)
    (directory / "manifest.json").write_text(json.dumps(manifest))
    shown = run_bench("report", "--json", directory)
    assert shown.code == 0, shown.err
    for record in old:
        efficiency = _cell(shown.json(), record["condition"])["efficiency"]
        latency = record["efficiency"]["latency_ms"]
        assert efficiency["latency_ms"] == {"median": latency, "p90": latency}, efficiency
        assert efficiency["model_ms"] == {"median": None, "p90": None}, efficiency


# ---- criterion 7: the definitions ---------------------------------------------------------


def test_ben_001_timing_plan_md_defines_the_efficiency_measures() -> None:
    text = (REPO / "docs" / "benchmark" / "plan.md").read_text()
    found = re.search(r"^(#+) Efficiency\s*$", text, re.MULTILINE)
    assert found, "plan.md has no Efficiency section"
    rest = text[found.end() :]
    end = re.search(rf"^#{{1,{len(found.group(1))}}} ", rest, re.MULTILINE)
    section = rest[: end.start()] if end else rest
    for word in (
        "latency_ms",
        "model_ms",
        "tool_ms",
        "harness_ms",
        "callgate_ms",
        "approval_wait_ms",
        "cost per success",
    ):
        assert word in section, word
