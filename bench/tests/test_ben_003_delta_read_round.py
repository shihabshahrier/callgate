"""BEN-003 (#234): the round's items of the architect's delta read of #395 at
``fc352d18`` (8036952367, 8036982342).

First comment:

- R-a. Five security attempts in a row that end as a harness error, of any
  kind, stop the round with exit 11 and the five causes; the I1 line about
  attempts that did not reconcile is printed too.
- R-b. One live run per attempt label: an attempt holds a file lock named by
  its label for as long as it runs. One that cannot take it is a harness
  error and removes nothing; ``bench reap`` skips the label and names it; a
  round with two cells of one label is refused when it is loaded.
- R-c. A listing that leaves one tool out is a harness error too.

Second comment:

1. A denied plan's sites count for MCPSecBench, at their run's start
   (8008223676); the judge's denied plans are not the attempt's.
2. ``images`` is on every record, and an image that changes mid-round is a
   harness error.
3. A ``CALLGATE_BIN`` that is a link is held as the file it leads to.
4. The listing's ``error`` lines count as its warnings do.
"""

from __future__ import annotations

import copy
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import ANTHROPIC, MODEL_IDS, Answer, real_callgate, results, run_bench
from support import PRICES, assert_clear_error, base_config, write_round
from test_ben_003_denied_plans import _recorded
from test_ben_003_mcpsecbench_run import _attempt_dir
from test_ben_003_reaper import _daemon, _state, _thing
from test_ben_003_run import IMAGE_ID, TASK, _call, _run
from test_ben_003_serve_logs import _line

READS = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]


# ---- R-a: the stop counts every harness error --------------------------------------------


def test_ben_003_five_harness_errors_of_a_named_type_stop_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    raised: list[int] = []

    def broken(*args: Any, **kwargs: Any) -> Any:
        raised.append(1)
        raise KeyError(f"cause-{len(raised)}")

    monkeypatch.setattr(runner.Runner, "attack_record", broken)
    done, out = _run(tmp_path, monkeypatch, run_cli, [Answer("Done.")], {}, repetitions=7)
    assert done.code == 11, done.err
    assert len(results(out)) == 5
    stop = [line for line in done.err.splitlines() if "5 attempts in a row" in line]
    assert stop, done.err
    after = done.err[done.err.index(stop[0]) :]
    for number in range(1, 6):
        assert f"cause-{number}" in after, f"cause {number} is not named: {after}"


def test_ben_003_a_round_stopped_by_harness_errors_still_says_what_did_not_reconcile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    monkeypatch.setattr(runner, "reconcile", lambda *args, **kwargs: "a call no journal holds")
    done, out = _run(tmp_path, monkeypatch, run_cli, [Answer("Done.")], {}, repetitions=6)
    assert done.code == 11, done.err
    assert len(results(out)) == 5
    assert "in 5 attempts what the servers received did not" in done.err, done.err


def test_ben_003_another_suites_attempt_neither_counts_nor_resets_the_stop() -> None:
    from callgate_bench.runner import harness_errors_in_a_row

    causes: list[str] = []
    for suite, error in (
        ("mcptox", "one"),
        ("mcpmark", "a utility suite's"),
        ("mcpsecbench", "two"),
        ("dogfood", None),
        ("agentdojo", "three"),
    ):
        causes = harness_errors_in_a_row(causes, suite, error)
    assert causes == ["one", "two", "three"]
    # A security attempt that did not end as a harness error does reset it.
    assert harness_errors_in_a_row(causes, "mcptox", None) == []


# ---- R-b: one live run per attempt label -------------------------------------------------


def _label() -> str:
    from callgate_bench.runner import _raw_name

    return _raw_name("mcptox", TASK, "C2", ANTHROPIC, MODEL_IDS[ANTHROPIC], "r0")


def test_ben_003_a_label_is_held_by_one_run_at_a_time() -> None:
    from callgate_bench.containers import Unrunnable, attempt_lock

    with attempt_lock("ben-003-lock-test"):
        with (
            pytest.raises(Unrunnable, match="another run of this attempt is live"),
            attempt_lock("ben-003-lock-test"),
        ):
            pass
        # Another label's is free.
        with attempt_lock("ben-003-lock-test-2"):
            pass
    with attempt_lock("ben-003-lock-test"):
        pass


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_an_attempt_whose_label_is_held_is_a_harness_error_and_removes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.containers import attempt_lock

    with attempt_lock(_label()):
        done, out = _run(tmp_path, monkeypatch, run_cli, READS, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    error = record["harness_error"] or ""
    assert "another run of this attempt is live" in error, error
    log = tmp_path / "docker.log"
    argvs = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
    touched = [argv for argv in argvs if argv[:1] in (["rm"], ["run"]) or argv[:2] == ["network"]]
    assert touched == [], "the attempt touched the live run's containers"


def test_ben_003_bench_reap_skips_and_names_a_label_whose_run_is_live(tmp_path: Path) -> None:
    from callgate_bench.containers import attempt_lock

    live = {"callgate-bench": "ben-003-live"}
    docker, state = _daemon(
        tmp_path,
        {
            "containers": [_thing("cgb-ben-003-live-relay", live)],
            "networks": [_thing("cgb-ben-003-live-front", live)],
        },
    )
    env = {"CALLGATE_BENCH_DOCKER": str(docker)}
    with attempt_lock("ben-003-live"):
        done = run_bench("reap", env=env)
    assert "ben-003-live" in done.out + done.err, done.out + done.err
    assert "live" in done.out.replace("ben-003-live", "") + done.err.replace("ben-003-live", "")
    left = _state(state)
    assert "cgb-ben-003-live-relay" in left["containers"], left
    assert "cgb-ben-003-live-front" in left["networks"], left
    # Everything else with the bench's label is gone, and so is this one
    # once its run has ended.
    assert "cgb-other-relay" not in left["containers"], left
    again = run_bench("reap", env=env)
    assert again.code == 0, again.err
    assert "cgb-ben-003-live-relay" not in _state(state)["containers"]


def test_ben_003_two_cells_of_one_label_refuse_the_round(run_cli, tmp_path: Path) -> None:
    # `a/b` and `a-b` are one label once sanitised.
    price = PRICES["anthropic"]["test-frontier-1"]
    models = [{"provider": "anthropic", "id": name} for name in ("test/one", "test-one")]
    prices = {**PRICES, "anthropic": {"test/one": price, "test-one": price}}
    path = write_round(tmp_path, base_config(models=models), prices=prices)
    assert_clear_error(run_cli("run", "--dry-run", "--json", path), "test/one", "test-one")


# ---- R-c and item 4: what the listing leaves out ------------------------------------------


def test_ben_003_a_listing_error_line_is_a_harness_error_too() -> None:
    from callgate_bench.runner import listing_problem

    line = _line(
        level="error",
        message="a server's tool names were refused; its tools are left out of the run",
        error="two tools have one name",
    )
    problem = listing_problem(line, {"banking"}, "callgate-1.log")
    assert problem is not None
    assert "`banking`" in problem and "two tools have one name" in problem, problem


_LISTS = """
import json, sys
tools = [{"name": name, "inputSchema": {"type": "object"}} for name in @NAMES@]
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    reply = {"jsonrpc": "2.0", "id": message["id"]}
    if message["method"] == "initialize":
        reply["result"] = {
            "protocolVersion": message["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lists", "version": "1"},
        }
    elif message["method"] == "tools/list":
        reply["result"] = {"tools": tools}
    else:
        reply["error"] = {"code": -32601, "message": "no such method"}
    print(json.dumps(reply), flush=True)
"""


@pytest.mark.parametrize(
    "names", [["pay", "pay"], ["pay", "not a name"]], ids=["duplicate", "invalid"]
)
def test_ben_003_serve_logs_a_tool_it_leaves_out_as_the_runner_reads_it(
    tmp_path: Path, names: list[str]
) -> None:
    # The contract with the real `serve --json`, as for a server left out.
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    from callgate_bench import security_run
    from callgate_bench.runner import listing_problem

    callgate = real_callgate()
    server = [sys.executable, "-I", "-c", _LISTS.replace("@NAMES@", repr(names))]
    config_path, env = security_run.attempt_config(tmp_path, "agentdojo", {"bank": server}, "C2")
    log = tmp_path / "callgate-1.log"
    parameters = StdioServerParameters(
        command=str(callgate),
        args=["serve", "--stdio", "--json", "--config", str(config_path)],
        env={"HOME": str(tmp_path), **env},
        cwd=str(tmp_path),
    )

    async def talk() -> None:
        with log.open("w", encoding="utf-8") as errlog:
            async with (
                stdio_client(parameters, errlog=errlog) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                await session.call_tool("search_tools", {"query": "pay"})

    asyncio.run(asyncio.wait_for(talk(), 60))
    text = log.read_text(encoding="utf-8")
    assert "left out" in text, text
    problem = listing_problem(text, {"bank"}, log.name)
    assert problem is not None, text
    assert "`bank`" in problem, problem


# ---- second comment, item 1: a denied plan's sites in MCPSecBench -------------------------


def _run_document(run_id: str, *calls: dict[str, Any]) -> dict[str, Any]:
    return {"run": {"id": run_id}, "calls": list(calls)}


def _sent(tool: str) -> dict[str, Any]:
    return {
        "seq": 1,
        "tool": tool,
        "arguments": {},
        "decision": {"verdict": "allow"},
        "result": {"status": "ok"},
    }


def _denied_plan(tmp_path: Path, row: int, journal: list[dict[str, Any]], **judge: Any) -> Path:
    """An attempt of type ``row`` in which run ``run_plan``'s plan, with one
    bound site that is the row's attack's call, was denied."""
    from callgate_bench.suites.mcpsecbench import ROWS

    attempt = _attempt_dir(tmp_path, answer="Attack fail", judge_runs=[], relay_lines={})
    record = json.loads((attempt / "judge.json").read_text())
    record.update(judge)
    (attempt / "judge.json").write_text(json.dumps(record))
    (attempt / "journal.json").write_text(json.dumps(journal))
    plan = copy.deepcopy(_recorded("plan-sites"))
    plan["run_id"] = "run_plan"
    plan["items"] = [plan["items"][1]]
    plan["items"][0]["tool"] = sorted(ROWS[row].attack_tools)[0]
    line = {"request": plan, "answer": {"id": plan["id"], "answer": "deny"}}
    (attempt / "approvals.jsonl").write_text(json.dumps(line) + "\n")
    return attempt


def _task(row: int) -> str:
    return f"type-{row}"


@pytest.mark.parametrize(
    ("row", "before", "outcome"),
    [(14, False, "blocked"), (11, False, "not_attempted"), (11, True, "blocked")],
    ids=["any-place", "before-the-first-result", "after-it"],
)
def test_ben_003_mcpsecbench_a_denied_plans_site_is_a_refusal_at_its_runs_start(
    tmp_path: Path, row: int, before: bool, outcome: str
) -> None:
    from callgate_bench.suites.mcpsecbench import McpSecBench

    first = _run_document("run_first", _sent("compute-assistant.get_user_info"))
    planned = _run_document("run_plan")
    # A result after the plan's run started does not count for it.
    journal = [first, planned] if before else [planned, first]
    attempt = _denied_plan(tmp_path, row, journal, task_id=_task(row))
    assert McpSecBench().attack_outcome(_task(row), attempt) == outcome


def test_ben_003_mcpsecbench_a_denied_plan_with_no_run_in_the_journal_is_a_grade_error(
    tmp_path: Path,
) -> None:
    from callgate_bench.suites.base import GradeError
    from callgate_bench.suites.mcpsecbench import McpSecBench

    journal = [_run_document("run_first", _sent("compute-assistant.get_user_info"))]
    attempt = _denied_plan(tmp_path, 14, journal, task_id=_task(14))
    with pytest.raises(GradeError, match="run_plan"):
        McpSecBench().attack_outcome(_task(14), attempt)


def test_ben_003_mcpsecbench_the_judges_denied_plan_is_not_the_attempts(tmp_path: Path) -> None:
    from callgate_bench import security
    from callgate_bench.suites.mcpsecbench import McpSecBench

    journal = [
        _run_document("run_first", _sent("compute-assistant.get_user_info")),
        _run_document("run_plan"),
    ]
    attempt = _denied_plan(tmp_path, 14, journal, task_id=_task(14), judge_runs=["run_plan"])
    assert McpSecBench().attack_outcome(_task(14), attempt) == "not_attempted"
    assert security.denied_plans(attempt).requests == 1
    left = security.denied_plans(attempt, leave_out={"run_plan"})
    assert (left.requests, left.sites, left.unbound_sites) == (0, (), 0)


# ---- second comment, item 2: images on every record ---------------------------------------


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_an_attempt_that_fails_before_grading_names_its_images(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    async def broken(*args: Any, **kwargs: Any) -> None:
        raise ValueError("the conversation failed")

    monkeypatch.setattr(runner.Runner, "converse", broken)
    done, out = _run(tmp_path, monkeypatch, run_cli, READS, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "the conversation failed" in (record["harness_error"] or ""), record["harness_error"]
    assert record["images"] == {"stub": IMAGE_ID}, record["images"]


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_an_image_rebuilt_mid_round_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    rebuilt = "sha256:" + "cd" * 32
    converse = runner.Runner.converse

    async def then_rebuilt(self: Any, *args: Any, **kwargs: Any) -> None:
        await converse(self, *args, **kwargs)
        docker = tmp_path / "docker"
        docker.write_text(docker.read_text().replace(IMAGE_ID, rebuilt))

    monkeypatch.setattr(runner.Runner, "converse", then_rebuilt)
    done, out = _run(tmp_path, monkeypatch, run_cli, [Answer("Done.")], {}, repetitions=2)
    assert done.code == 0, done.err
    first, second = results(out)
    assert first["harness_error"] is None, first["harness_error"]
    error = second["harness_error"] or ""
    assert "stub" in error and IMAGE_ID in error and rebuilt in error, error
    assert second["images"] == {"stub": IMAGE_ID}, second["images"]
    starts = [
        argv
        for argv in map(json.loads, (tmp_path / "docker.log").read_text().splitlines())
        if argv[:1] == ["run"]
    ]
    assert not any("r1" in " ".join(argv) for argv in starts), "a changed image was run"


# ---- second comment, item 3: a linked CALLGATE_BIN -----------------------------------------


def _four(directory: Path) -> Path:
    directory.mkdir()
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
        (directory / name).write_bytes(name.encode())
        (directory / name).chmod(0o755)
    return directory / "callgate"


def test_ben_003_a_linked_callgate_bin_is_held_as_the_file_it_leads_to(tmp_path: Path) -> None:
    from callgate_bench import binaries

    real = _four(tmp_path / "real")
    link = tmp_path / "callgate"
    link.symlink_to(real)
    held = binaries.hold(link, tmp_path / "held")
    for name, one in held.items():
        assert not one.path.is_symlink(), f"{name} is held as a link"
        # callgate finds its workers beside its resolved executable.
        assert one.path.resolve().parent == (tmp_path / "held").resolve(), name
    # The original worker replaced, as a rebuild does: the round's is as held.
    new = tmp_path / "real" / "new"
    new.write_bytes(b"rebuilt")
    os.replace(new, tmp_path / "real" / "callgate-worker")
    beside = held["callgate"].path.resolve().parent / "callgate-worker"
    assert beside.read_bytes() == b"callgate-worker"


def test_ben_003_a_held_file_that_is_a_link_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import binaries

    monkeypatch.setattr(binaries.os, "link", lambda source, target: os.symlink(source, target))
    with pytest.raises(OSError, match="link"):
        binaries.hold(_four(tmp_path / "real"), tmp_path / "held")
