"""BEN-001 (#482): the cold start of a ``serve`` is ``catalog_ms``, apart from
the tool time, and the report shows it beside per-meta-tool times.

Round ``phase1-routing`` (#22) read ``callgate_ms`` at about 700 ms, nearly
all of it the first tool call of each attempt: the first use of a new
``serve``, not the gate. #482 asks:

1. After ``serve`` answers ``initialize`` and before the model's first
   request, the runner waits until the catalog is loaded and records that
   time as ``efficiency.catalog_ms``, outside ``tool_ms`` and outside
   ``latency_ms``. ``callgate_ms`` is then callgate's own time on the calls
   the model made.
2. ``bench report`` shows ``catalog_ms`` (median, p90) per cell beside
   ``callgate_ms``, and the median time of each meta-tool (``search_tools``,
   ``call_tool``, ``execute_code``) over the calls in the cell's
   transcripts.
3. Records from before are reported as they are, with a line saying their
   ``callgate_ms`` includes the first load.

The serve test uses the BEN-002 stand-ins: a docker stand-in that starts
the fake filesystem server, here slow to start: it waits ``SLOW_START_S``
before it serves, so before it answers ``initialize`` (the architect's
answer on #482, 8049469187). A server slow to list would make every call
slow, since callgate lists the server again on each call (#490), which is
not the cold start this issue measures. The report test writes fixed records and transcripts, so
its numbers are exact.

Choices these tests make that #482 leaves open (a ``test-change:`` commit
may move them):

- ``bench report --json``: each cell's ``efficiency`` has ``catalog_ms``
  as ``{"median", "p90"}`` (nearest rank, as the other times), and
  ``meta_tool_ms``, one entry per meta-tool with its ``median`` over the
  calls (null when the cell has none).
- The text report: ``catalog_ms <median> (p90 <p90>)`` in the style of the
  other times, ``<meta-tool> <median>`` for each meta-tool, and a line
  holding ``callgate_ms`` and ``first load`` for records with no
  ``catalog_ms``.
"""

from __future__ import annotations

import copy
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    results,
    run_bench,
)
from test_ben_001_timing import _list_work
from test_ben_002_run import _DOCKER, TESTS, suite_round

REPO = Path(__file__).resolve().parents[2]
# How long the stand-in filesystem server takes to start serving. The
# acceptance in #482 names 500 ms. At 2 s, the tester's eight runs on #491
# (8054608048, load 30 to 37) saw an attempt's latency reach 2180 to 5233 ms;
# 5 s gives it room under load (the architect's 8054650143), and each bound
# below stays below one slow start, so a start that leaked into the bounded
# time still fails it. The time bounds in this file, and their room:
# - `>= SLOW_START_MS` (catalog_ms, setup_ms): the stand-in sleeps all of
#   SLOW_START_S before it serves, so the time cannot be shorter; it has no
#   upper bound.
# - `< SLOW_START_MS` (tool_ms, the first call's ms, latency_ms): a fast
#   call or attempt, with 5 s under the bound.
# The other tests start the stand-in in 0.1 s and bound no time.
SLOW_START_S = 5.0
SLOW_START_MS = int(SLOW_START_S * 1000)

_SLOW_START_SERVER = """\
# The fake filesystem server, serving after @DELAY@ s: slow to start.
import json, runpy, sys, time

with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps({"started_at": time.time()}) + "\\n")
time.sleep(@DELAY@)
sys.argv = [@FAKE@, *sys.argv[1:]]
runpy.run_path(@FAKE@, run_name="__main__")
"""


def _slow_start_docker(directory: Path, delay_s: float) -> Path:
    """A docker stand-in whose filesystem server waits ``delay_s`` seconds
    before it serves (so before it answers ``initialize``); each start is
    logged to ``starts.jsonl``."""
    directory.mkdir(parents=True, exist_ok=True)
    server = directory / "slow_start_server.py"
    server.write_text(
        _SLOW_START_SERVER.replace("@DELAY@", repr(delay_s))
        .replace("@LOG@", repr(str(directory / "starts.jsonl")))
        .replace("@FAKE@", repr(str(TESTS / "fake_fs_server.py")))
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


def _slow_start_run(
    tmp_path: Path, delay_s: float, conditions: tuple[str, ...]
) -> tuple[Path, dict[str, dict]]:
    """An MCPMark task whose one call is ``list_directory``, through a
    server slow to start: the results directory and each condition's record."""
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker = _slow_start_docker(tmp_path / "docker", delay_s)
    with FakeProvider(_list_work) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=conditions)
        out = tmp_path / "results"
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    assert done.code == 0, f"exit {done.code}\n{done.err}"
    records = {r["condition"]: r for r in results(out)}
    assert set(records) == set(conditions), list(records)
    for record in records.values():
        assert record["harness_error"] is None, record["harness_error"]
    return out, records


def _transcript(directory: Path, record: dict[str, Any]) -> list[dict[str, Any]]:
    path = directory / record["transcript"]["path"]
    return [json.loads(line) for line in path.read_text().splitlines() if line]


# ---- item 1: the record ---------------------------------------------------------------------


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_catalog_ms_is_outside_tool_time(tmp_path: Path) -> None:
    out, records = _slow_start_run(tmp_path, SLOW_START_S, ("C2",))
    assert (tmp_path / "docker" / "starts.jsonl").exists(), "the slow server never started"
    efficiency = records["C2"]["efficiency"]
    catalog = efficiency.get("catalog_ms")
    assert isinstance(catalog, int) and not isinstance(catalog, bool), efficiency
    # The runner waited for the slow start before the model's first request.
    assert catalog >= SLOW_START_MS, efficiency
    # ... and none of it is tool time or callgate's own time: the model's
    # first call does not pay the load. (latency_ms is bounded in
    # test_ben_001_setup_and_catalog_are_outside_the_attempts_latency: the
    # pin and its own start of the slow server are setup_ms since #482.)
    assert efficiency["tool_ms"] < SLOW_START_MS, efficiency
    assert isinstance(efficiency["callgate_ms"], int), efficiency
    assert 0 <= efficiency["callgate_ms"] <= efficiency["tool_ms"], efficiency
    parts = efficiency["model_ms"] + efficiency["tool_ms"] + efficiency["harness_ms"]
    assert parts == efficiency["latency_ms"], efficiency
    calls = [e for e in _transcript(out, records["C2"]) if e["kind"] == "tool"]
    assert calls and calls[0]["name"] == "call_tool", calls
    assert calls[0]["ms"] < SLOW_START_MS, calls[0]


def test_ben_001_plan_md_defines_catalog_ms() -> None:
    # Item 1: "say which" ready signal the runner waits for.
    text = (REPO / "docs" / "benchmark" / "plan.md").read_text()
    found = re.search(r"^(#+) Efficiency\s*$", text, re.MULTILINE)
    assert found, "plan.md has no Efficiency section"
    assert "catalog_ms" in text[found.end() :], "plan.md does not define catalog_ms"


# ---- items 2 and 3: the report ---------------------------------------------------------------

# Each attempt's meta-tool calls: (name, ms). The medians over the calls
# (nearest rank) are search_tools 650 (of 6, 650, 700), call_tool 10 (of 8,
# 10, 12) and execute_code 20.
C2_CALLS = {
    "t1": [("search_tools", 700), ("call_tool", 10)],
    "t2": [("search_tools", 650), ("call_tool", 8), ("call_tool", 12)],
    "t3": [("search_tools", 6), ("execute_code", 20)],
}
C2_CATALOG = {"t1": 900, "t2": 1200, "t3": 700}
C2_CALLGATE = {"t1": 12, "t2": 30, "t3": 20}


def _fixed(directory: Path, source: Path, records: dict[str, dict], *, catalog: bool) -> Path:
    """Three C1 and three C2 attempts with fixed times and transcripts;
    without ``catalog``, as records from before #482 (no ``catalog_ms``)."""
    directory.mkdir(parents=True)
    shutil.copy(source / "manifest.json", directory / "manifest.json")
    shutil.copytree(source / "raw", directory / "raw")
    from callgate_bench.results import write_raw

    fixed = []
    for condition in ("C1", "C2"):
        template = records[condition]
        kept = [e for e in _transcript(source, template) if e["kind"] != "tool"]
        for task in ("t1", "t2", "t3"):
            record = copy.deepcopy(template)
            record["task_id"] = task
            if condition == "C1":
                calls = [("filesystem__list_directory", 300)]
            else:
                calls = C2_CALLS[task]
                record["efficiency"]["callgate_ms"] = C2_CALLGATE[task]
            if catalog and condition == "C2":
                record["efficiency"]["catalog_ms"] = C2_CATALOG[task]
            elif not catalog:
                record["efficiency"].pop("catalog_ms", None)
                record["schema_version"] = 3
            entries = [
                *kept,
                *({"kind": "tool", "name": n, "arguments": {}, "ms": ms} for n, ms in calls),
            ]
            record["transcript"] = write_raw(directory, f"fixed-{condition}-{task}", entries)
            fixed.append(record)
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in fixed))
    return directory


def _cell(report: dict[str, Any], condition: str) -> dict[str, Any]:
    (cell,) = [c for c in report["cells"] if c["condition"] == condition]
    return cell


def _one_line(out: str, *needles: str) -> str:
    found = [text for text in out.splitlines() if all(n in text for n in needles)]
    assert len(found) == 1, f"{len(found)} lines hold {needles}:\n{out}"
    return found[0]


def test_ben_001_report_shows_cold_and_per_tool_times(tmp_path: Path) -> None:
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))

    new = _fixed(tmp_path / "new", out, records, catalog=True)
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    c2 = _cell(shown.json(), "C2")["efficiency"]
    assert c2["catalog_ms"] == {"median": 900, "p90": 1200}, c2
    assert c2["callgate_ms"] == {"median": 20, "p90": 30}, c2
    medians = {name: entry["median"] for name, entry in c2["meta_tool_ms"].items()}
    assert medians == {"search_tools": 650, "call_tool": 10, "execute_code": 20}, c2
    c1 = _cell(shown.json(), "C1")["efficiency"]
    assert all(entry["median"] is None for entry in c1["meta_tool_ms"].values()), c1
    assert set(c1["meta_tool_ms"]) == {"search_tools", "call_tool", "execute_code"}, c1

    text = run_bench("report", new)
    assert text.code == 0, text.err
    _one_line(text.out, "catalog_ms 900 (p90 1200)")
    for needle in ("search_tools 650", "call_tool 10", "execute_code 20"):
        _one_line(text.out, needle)
    assert "first load" not in text.out, text.out

    # Item 3: the same attempts as records from before, reported as they are.
    before = _fixed(tmp_path / "before", out, records, catalog=False)
    old = run_bench("report", "--json", before)
    assert old.code == 0, old.err
    c2 = _cell(old.json(), "C2")["efficiency"]
    assert c2["catalog_ms"] == {"median": None, "p90": None}, c2
    assert c2["callgate_ms"] == {"median": 20, "p90": 30}, c2
    old_text = run_bench("report", before)
    assert old_text.code == 0, old_text.err
    _one_line(old_text.out, "callgate_ms", "first load")


# ---- the architect's ruling on the red step (#482, 20:13): setup_ms ----------------------------


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_setup_and_catalog_are_outside_the_attempts_latency(tmp_path: Path) -> None:
    # What is done once before the model's first request (the pin, which
    # starts and lists the slow server; serve's start and handshake) is
    # `setup_ms`, and the catalog's load is `catalog_ms`: neither is in
    # `latency_ms` nor `harness_ms`, and the parts still add up. Both slow
    # starts are outside the attempt's clock (the pin's and serve's), so its
    # latency is below one of them.
    out, records = _slow_start_run(tmp_path, SLOW_START_S, ("C2",))
    efficiency = records["C2"]["efficiency"]
    setup = efficiency.get("setup_ms")
    assert isinstance(setup, int) and setup >= SLOW_START_MS, efficiency
    assert efficiency["catalog_ms"] >= SLOW_START_MS, efficiency
    parts = efficiency["model_ms"] + efficiency["tool_ms"] + efficiency["harness_ms"]
    assert parts == efficiency["latency_ms"], efficiency
    assert efficiency["latency_ms"] < SLOW_START_MS, efficiency
    # The harness's own call that loads the catalog is not the model's.
    routing = records["C2"]["routing"]
    assert [c["meta_tool"] for c in routing["calls"]] == ["call_tool"], routing
    assert routing["route"] == "call_tool", routing
    events = _transcript(out, records["C2"])
    (loaded,) = [e for e in events if e["kind"] == "catalog"]
    assert loaded["ms"] == efficiency["catalog_ms"], loaded
    assert all(e["name"] != "search_tools" for e in events if e["kind"] == "tool"), events


@pytest.mark.serial  # #532: measures time
def test_ben_001_a_c1_attempt_has_setup_and_no_catalog(tmp_path: Path) -> None:
    # C1 talks to the servers directly: their start and listing are its
    # setup, and there is no callgate catalog.
    _, records = _slow_start_run(tmp_path, 0.1, ("C1",))
    efficiency = records["C1"]["efficiency"]
    assert efficiency["catalog_ms"] is None, efficiency
    assert isinstance(efficiency["setup_ms"], int), efficiency
    parts = efficiency["model_ms"] + efficiency["tool_ms"] + efficiency["harness_ms"]
    assert parts == efficiency["latency_ms"], efficiency


def test_ben_001_report_shows_setup_where_records_have_it(tmp_path: Path) -> None:
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))
    new = _fixed(tmp_path / "new", out, records, catalog=True)
    rows = [json.loads(line) for line in (new / "results.jsonl").read_text().splitlines()]
    for row, setup in zip(rows, (100, 200, 300, 400, 500, 600), strict=True):
        row["efficiency"]["setup_ms"] = setup
    (new / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    assert _cell(shown.json(), "C2")["efficiency"]["setup_ms"] == {"median": 500, "p90": 600}
    text = run_bench("report", new)
    _one_line(text.out, "setup_ms 500 (p90 600)")


# ---- the architect's read of #491 (8050067611): four fixes ---------------------------------


def _rewrite(directory: Path, condition: str, task: str, change: Any) -> None:
    """Rewrites the transcript of ``condition``'s attempt at ``task`` in a
    ``_fixed`` directory to ``change(entries)``, and its record to match."""
    from callgate_bench.results import write_raw

    rows = [json.loads(line) for line in (directory / "results.jsonl").read_text().splitlines()]
    (row,) = [r for r in rows if r["condition"] == condition and r["task_id"] == task]
    entries = _transcript(directory, row)
    (directory / row["transcript"]["path"]).unlink()
    row["transcript"] = write_raw(directory, f"rewritten-{condition}-{task}", change(entries))
    (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


# A call the model's arguments did not allow, as `Runner.call` writes it:
# never sent, so no `arguments`, and `ms` 0.
NOT_MADE = {
    "kind": "tool",
    "name": "call_tool",
    "error": "error: the call was not made: the arguments are not a JSON object",
    "ms": 0,
}


def test_ben_001_a_call_never_made_is_not_in_the_meta_tool_median(tmp_path: Path) -> None:
    # Fix 1: only calls that were sent are timed. Two not-made calls would
    # pull call_tool's median from 10 to 8 (of 0, 0, 8, 10, 12).
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))
    new = _fixed(tmp_path / "new", out, records, catalog=True)
    for task in ("t1", "t3"):
        _rewrite(new, "C2", task, lambda entries: [*entries, dict(NOT_MADE)])
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    entry = _cell(shown.json(), "C2")["efficiency"]["meta_tool_ms"]["call_tool"]
    assert entry["median"] == 10, entry
    assert entry["calls"] == 3, entry

    # The tester's 8054608048, point 1: a call that was sent (it has its
    # `arguments`) and took under 1 ms still counts; a rule keyed on `ms`
    # 0 would drop it. Of 0, 8, 10, 12 the median is 8.
    sent = {"kind": "tool", "name": "call_tool", "arguments": {"tool": "x.y"}, "ms": 0}
    _rewrite(new, "C2", "t2", lambda entries: [*entries, dict(sent)])
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    entry = _cell(shown.json(), "C2")["efficiency"]["meta_tool_ms"]["call_tool"]
    assert entry == {"median": 8, "calls": 4}, entry


def test_ben_001_a_call_never_made_is_written_without_arguments() -> None:
    # The shape fix 1's rule reads: the runner writes a call it did not make
    # with no `arguments`, as records already written have it.
    import asyncio

    from callgate_bench import runner
    from callgate_bench.providers import ToolCall

    attempt = runner.Attempt()
    call = ToolCall(id="1", name="call_tool", arguments=None, problem="not a JSON object")
    _, text, is_error = asyncio.run(runner.Runner.call(None, attempt, None, call))
    assert is_error and "not made" in text, text
    (event,) = attempt.transcript
    assert event["kind"] == "tool" and "arguments" not in event, event


def test_ben_001_meta_tool_medians_say_what_they_are_over(tmp_path: Path) -> None:
    # Fix 2: each median has the number of calls it is over, and the cell
    # the number of its attempts' transcripts read; the text says so when
    # fewer than all were read.
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))
    new = _fixed(tmp_path / "new", out, records, catalog=True)
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    c2 = _cell(shown.json(), "C2")["efficiency"]
    calls = {name: entry["calls"] for name, entry in c2["meta_tool_ms"].items()}
    assert calls == {"search_tools": 3, "call_tool": 3, "execute_code": 1}, c2
    assert c2["transcripts_read"] == 3, c2
    text = run_bench("report", new)
    assert text.code == 0, text.err
    _one_line(text.out, "call_tool 10 (3 calls)")
    _one_line(text.out, "execute_code 20 (1 call)")
    assert " transcripts" not in text.out, text.out

    # A partly copied raw/: one C2 transcript is missing.
    rows = [json.loads(line) for line in (new / "results.jsonl").read_text().splitlines()]
    (t2,) = [r for r in rows if r["condition"] == "C2" and r["task_id"] == "t2"]
    (new / t2["transcript"]["path"]).unlink()
    part = run_bench("report", "--json", new)
    assert part.code == 0, part.err
    c2 = _cell(part.json(), "C2")["efficiency"]
    assert c2["transcripts_read"] == 2, c2
    assert c2["meta_tool_ms"]["call_tool"] == {"median": 10, "calls": 1}, c2
    part_text = run_bench("report", new)
    _one_line(part_text.out, "call_tool 10 (1 call)", "from 2 of 3 transcripts")

    # No raw/ at all, as a committed results directory: no median is shown,
    # and C2 says why (8171601082 on #721). C1 has no meta-tool to time.
    shutil.rmtree(new / "raw")
    bare = run_bench("report", "--json", new)
    assert bare.code == 0, bare.err
    c2 = _cell(bare.json(), "C2")["efficiency"]
    assert c2["transcripts_read"] == 0, c2
    assert all(e == {"median": None, "calls": 0} for e in c2["meta_tool_ms"].values()), c2
    bare_text = run_bench("report", new)
    assert "call_tool" not in bare_text.out, bare_text.out
    _one_line(bare_text.out, "none of its 3 transcripts is here, so no time of a meta-tool")
    c1, c2_text = bare_text.out.split("  C2  ")
    assert "transcripts" not in c1 and "transcripts" in c2_text, bare_text.out


def test_ben_001_a_catalog_load_that_answers_an_error_is_a_harness_error(
    tmp_path: Path, monkeypatch: Any, run_cli: Any
) -> None:
    # Fix 3: the catalog was not shown to be loaded, so there is no
    # catalog_ms, and the attempt is a harness error naming the call and
    # the answer. callgate answers a search whose query is not a string
    # with an error.
    from callgate_bench import runner

    monkeypatch.setattr(runner, "CATALOG_CALL", ("search_tools", {"query": 5}))
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker = _slow_start_docker(tmp_path / "docker", 0.1)
    with FakeProvider(_list_work) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        out = tmp_path / "results"
        monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
        monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
        monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
        run_cli("run", "--results", out, round_path)
        requests = fake.model_requests()
    (record,) = results(out)
    error = record["harness_error"]
    assert isinstance(error, str), record
    assert "search_tools" in error and "catalog" in error, error
    assert len(error) < 1000, error
    assert record["efficiency"]["catalog_ms"] is None, record["efficiency"]
    assert record["efficiency"]["setup_ms"] is None, record["efficiency"]
    assert requests == [], "the model was asked though the catalog did not load"
    (event,) = [e for e in _transcript(out, record) if e["kind"] == "catalog"]
    assert event["is_error"] is True, event


def test_ben_001_a_catalog_load_answering_a_long_error_is_cut() -> None:
    # Fix 3: the answer's text in the harness error is cut.
    import asyncio

    from mcp.types import CallToolResult, TextContent

    from callgate_bench import runner

    class Session:
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            return CallToolResult(
                content=[TextContent(type="text", text="x" * 50_000)], isError=True
            )

    attempt = runner.Attempt()
    try:
        asyncio.run(runner._load_catalog(attempt, Session()))
    except Exception as error:  # the harness's own error, whatever its class
        text = str(error)
    else:
        raise AssertionError("an error answer was taken as the catalog's load")
    assert "search_tools" in text and "x" * 100 in text and len(text) < 1000, text[:200]
    assert attempt.catalog_ms is None


def test_ben_001_a_transcript_path_outside_the_directory_is_refused(tmp_path: Path) -> None:
    # Fix 4: results directories are data. A `..`, an absolute path or one
    # that is not a string is not a valid record (the schema's
    # `_RELATIVE_PATH`), so the report refuses it and names the line.
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))
    for name, path in (("up", "../outside.jsonl"), ("absolute", "/etc/hostname"), ("number", 5)):
        directory = _fixed(tmp_path / name, out, records, catalog=True)
        rows = [json.loads(x) for x in (directory / "results.jsonl").read_text().splitlines()]
        rows[-1]["transcript"]["path"] = path
        (directory / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        shown = run_bench("report", "--json", directory)
        assert shown.code != 0, (name, shown.out)
        assert f"line {len(rows)} is not a valid record" in shown.err, (name, shown.err)
        assert "Traceback" not in shown.err, (name, shown.err)


def test_ben_001_a_transcript_linked_outside_the_directory_is_not_read(tmp_path: Path) -> None:
    # Fix 4: a path the schema takes may still lead outside once resolved
    # (a link): it gives no times, and one warning line.
    out, records = _slow_start_run(tmp_path / "run", 0.1, ("C1", "C2"))
    new = _fixed(tmp_path / "new", out, records, catalog=True)
    rows = [json.loads(line) for line in (new / "results.jsonl").read_text().splitlines()]
    (t1,) = [r for r in rows if r["condition"] == "C2" and r["task_id"] == "t1"]
    inside = new / t1["transcript"]["path"]
    outside = tmp_path / "outside.jsonl"
    shutil.move(inside, outside)
    inside.symlink_to(outside)
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    c2 = _cell(shown.json(), "C2")["efficiency"]
    assert c2["transcripts_read"] == 2, c2
    assert c2["transcripts_outside"] == 1, c2
    assert c2["meta_tool_ms"]["call_tool"]["calls"] == 2, c2
    text = run_bench("report", new)
    assert text.code == 0, text.err
    _one_line(text.out, "1 transcript", "outside its results directory")

    # The tester's 8054608048, point 2: a link that resolves inside the
    # directory is still read; a rule that skipped every link would not.
    (t2,) = [r for r in rows if r["condition"] == "C2" and r["task_id"] == "t2"]
    linked = new / t2["transcript"]["path"]
    moved = new / "raw" / "elsewhere.jsonl"
    shutil.move(linked, moved)
    linked.symlink_to(moved)
    shown = run_bench("report", "--json", new)
    assert shown.code == 0, shown.err
    c2 = _cell(shown.json(), "C2")["efficiency"]
    assert c2["transcripts_read"] == 2, c2
    assert c2["transcripts_outside"] == 1, c2
    assert c2["meta_tool_ms"]["call_tool"]["calls"] == 2, c2


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_the_catalog_load_has_its_own_time_limit(monkeypatch: Any) -> None:
    # The catalog's load is the harness's call, not the model's: a tool
    # call's limit (`TOOL_TIMEOUT_S`, which a test may lower to cut the
    # model's call) does not bound it. Found by
    # test_ben_001_timing_a_tool_call_the_runner_cut_is_no_disagreement,
    # which lowers it to 2 s and, at load 30, saw the catalog's load cut
    # instead (4 of 4 runs).
    import asyncio

    from mcp.types import CallToolResult, TextContent

    from callgate_bench import runner

    monkeypatch.setattr(runner, "TOOL_TIMEOUT_S", 0.05)

    # A 1.5 s load, so a `catalog_ms` that left the load out (0) is 1 s or
    # more below the bound (#523, #488).
    class Session:
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            await asyncio.sleep(1.5)
            return CallToolResult(content=[TextContent(type="text", text="catalog.x")])

    attempt = runner.Attempt()
    asyncio.run(runner._load_catalog(attempt, Session()))
    assert isinstance(attempt.catalog_ms, int) and attempt.catalog_ms >= 1500, attempt.catalog_ms


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_a_catalog_load_that_never_answers_is_cut(monkeypatch: Any) -> None:
    # The architect's ruling on #491: the catalog's own limit does bound
    # it. A load that does not answer within `CATALOG_TIMEOUT_S` is cut, and
    # the error names the catalog's load.
    import asyncio
    import time

    import pytest
    from mcp.types import CallToolResult

    from callgate_bench import runner

    monkeypatch.setattr(runner, "CATALOG_TIMEOUT_S", 0.05)

    class Session:
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
            await asyncio.sleep(30)
            raise AssertionError("the load was not cut")

    attempt = runner.Attempt()
    began = time.monotonic()
    with pytest.raises(TimeoutError, match="the catalog's load"):
        asyncio.run(runner._load_catalog(attempt, Session()))
    assert time.monotonic() - began < 10, "the load was waited for, not cut"
    assert attempt.catalog_ms is None
