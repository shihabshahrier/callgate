"""BEN-002 (#233), criterion 1, the first step of the real-run plan on #259:
a utility-suite attempt in C1 (the model calls the suite's servers directly)
and C2 (through a real ``callgate serve``), against fakes.

- Each of the suite's servers runs as ``docker run`` (taken from
  ``CALLGATE_BENCH_DOCKER``, as ``CALLGATE_BIN`` is), locked down: no network,
  every capability dropped, no new privileges, the box's user, and only the
  attempt's own state mounted. Here a stand-in for ``docker`` logs how it was
  started and runs a fake filesystem server on the mounted directory.
- A relay between the client (the runner in C1, callgate in C2) and each
  server records every ``tools/call`` the server received, for the I1
  reconciliation and the record's ``server_calls``.
- The attempt directory is kept under ``raw/<attempt>/``, listed with each
  file's SHA-256 in the record's ``attempt_files``, and the suite's own
  grader grades it there.
- LiveMCPBench's C4, which #442 leaves out (C4 lists every tool), and an
  image that is not built or not defined yet refuse the round: each exits 4
  before any model call. C3 has operator files for every utility suite
  (#447, #708), and is test_ben_002_c3's and test_ben_002_c3_livemcpbench's. Servers
  that need the internet go through the egress proxy (test_ben_002_egress).
"""

from __future__ import annotations

import hashlib
import itertools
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
    MODEL_IDS,
    PRICES,
    Answer,
    Call,
    Conversation,
    FakeProvider,
    callgate_wrapper,
    every_file_text,
    real_callgate,
    replay,
    results,
    run_bench,
    serves,
)
from support import dump_toml

TESTS = Path(__file__).resolve().parent
SOLVED = TESTS / "recordings/suites/mcpmark/solved/state/file_context/uppercase"
TASK = "filesystem/easy/file_context/uppercase"

_DOCKER = """#!@PYTHON@
# A stand-in for docker (BEN-002 run tests): logs each start, answers
# `image inspect`, and runs the fake filesystem server on the /work mount.
import json, os, sys

argv = sys.argv[1:]
with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps({"argv": argv}) + "\\n")
if argv[:2] == ["image", "inspect"]:
    sys.exit(1 if @MISSING@ else 0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or argv[:2] == ["network", "ls"]:
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(125)
valued = {"--network", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus",
          "--user", "--mount", "--label", "--name"}
mounts, i = {}, 1
while i < len(argv) and argv[i].startswith("-"):
    if argv[i] in valued:
        if argv[i] == "--mount":
            parts = dict(p.split("=", 1) for p in argv[i + 1].split(","))
            mounts[parts["dst"]] = parts["src"]
        i += 2
    else:
        i += 1
os.execv(sys.executable, [sys.executable, @SERVER@, mounts["/work"]])
"""


def fake_docker(directory: Path, *, missing: bool = False) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "docker-starts.jsonl"
    path = directory / "docker"
    path.write_text(
        _DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(log)))
        .replace("@MISSING@", repr(missing))
        .replace("@SERVER@", repr(str(TESTS / "fake_fs_server.py")))
    )
    path.chmod(0o755)
    return path, log


def docker_starts(log: Path) -> list[list[str]]:
    if not log.exists():
        return []
    return [json.loads(line)["argv"] for line in log.read_text().splitlines() if line]


def suite_round(
    directory: Path,
    fake: FakeProvider,
    *,
    suite: str = "mcpmark",
    conditions: tuple[str, ...] = ("C1",),
    task_ids: list[str] | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    config: dict[str, Any] = {
        "name": "ben-002-run",
        "seed": 7,
        "repetitions": 1,
        "budget_usd": 5.0,
        "prices": "prices.toml",
        "estimates": "estimates.toml",
        "suites": [suite],
        "conditions": list(conditions),
        "task_ids": task_ids or [TASK],
        "models": [
            {"provider": ANTHROPIC, "id": MODEL_IDS[ANTHROPIC], "base_url": fake.url(ANTHROPIC)}
        ],
    }
    (directory / "prices.toml").write_text(
        dump_toml({ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]}})
    )
    estimates = {
        suite: {"tasks": 1, **{c: {"input_tokens": 1, "output_tokens": 1} for c in conditions}}
    }
    (directory / "estimates.toml").write_text(dump_toml(estimates))
    path = directory / "round.toml"
    path.write_text(dump_toml(config))
    return path


def solution() -> list[tuple[str, str]]:
    """The files that solve the task: (path in the container, content)."""
    return [
        (f"/work/uppercase/{p.name}", p.read_text(encoding="utf-8"))
        for p in sorted(SOLVED.iterdir())
    ]


def run_suite(tmp_path: Path, model, *, missing_image: bool = False, **options: Any):
    wrapper, callgate_log = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, docker_log = fake_docker(tmp_path / "docker", missing=missing_image)
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake, **options)
        out = tmp_path / "results"
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    return done, out, callgate_log, docker_log


# ---- the container -----------------------------------------------------------------------


def test_ben_002_a_suite_server_runs_in_a_locked_down_container(tmp_path: Path) -> None:
    from callgate_bench.containers import docker_argv
    from callgate_bench.suites import SUITES

    suite = SUITES["mcpmark"]
    task = suite.task(TASK)
    (spec,) = suite.servers(task).values()
    attempt = tmp_path / "attempt"
    argv = docker_argv("docker", spec, attempt, label="ben-002-run")
    assert argv[:4] == ["docker", "run", "--rm", "-i"]
    flags = argv[: argv.index(spec.image)]
    pairs = list(itertools.pairwise(flags))
    assert ("--network", "none") in pairs
    assert ("--cap-drop", "ALL") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert ("--user", f"{os.getuid()}:{os.getgid()}") in pairs
    mounts = [value for flag, value in pairs if flag == "--mount"]
    assert mounts == [f"type=bind,src={attempt / 'state/file_context'},dst=/work"]
    assert argv[argv.index(spec.image) + 1 :] == list(spec.argv)


def test_ben_002_a_server_that_needs_the_internet_needs_the_egress_network(
    tmp_path: Path,
) -> None:
    from callgate_bench.containers import Unrunnable, docker_argv
    from callgate_bench.suites import SUITES

    suite = SUITES["mcp-universe"]
    task = next(iter(suite.load_tasks()))
    specs = suite.servers(task)
    assert any(spec.network == "egress" for spec in specs.values())
    egress = next(spec for spec in specs.values() if spec.network == "egress")
    with pytest.raises(Unrunnable, match="egress"):
        docker_argv("docker", egress, tmp_path, label="x")


def test_ben_002_mcp_universes_servers_run_as_its_server_list_says() -> None:
    from callgate_bench.suites import SUITES

    suite = SUITES["mcp-universe"]
    task = suite.task("financial_analysis/yfinance_task_0001")
    specs = suite.servers(task)
    # mcpuniverse/mcp/configs/server_list.json at the pinned commit 0df6c42.
    assert specs["yfinance"].argv == ("python3", "-m", "mcpuniverse.mcp.servers.yahoo_finance")
    assert specs["calculator"].argv == ("python3", "-m", "mcp_server_calculator")
    assert (specs["yfinance"].network, specs["calculator"].network) == ("egress", "none")


# ---- the relay ---------------------------------------------------------------------------


def test_ben_002_the_relay_records_each_call_the_server_received(tmp_path: Path) -> None:
    import anyio
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    root = tmp_path / "root"
    root.mkdir()
    record = tmp_path / "calls.jsonl"
    parameters = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "callgate_bench.relay",
            "--server",
            "filesystem",
            "--record",
            str(record),
            "--",
            sys.executable,
            str(TESTS / "fake_fs_server.py"),
            str(root),
        ],
    )

    async def session() -> str:
        with open(tmp_path / "server.log", "w") as errlog:
            return await talk(errlog)

    async def talk(errlog) -> str:
        async with (
            stdio_client(parameters, errlog=errlog) as (read, write),
            ClientSession(read, write) as client,
        ):
            await client.initialize()
            await client.call_tool("write_file", {"path": "/work/a.txt", "content": "hi"})
            result = await client.call_tool("read_text_file", {"path": "/work/a.txt"})
            return result.content[0].text

    assert anyio.run(session) == "hi"
    lines = [json.loads(line) for line in record.read_text().splitlines()]
    assert lines == [
        {
            "server": "filesystem",
            "tool": "write_file",
            "arguments": {"path": "/work/a.txt", "content": "hi"},
        },
        {"server": "filesystem", "tool": "read_text_file", "arguments": {"path": "/work/a.txt"}},
    ]


# ---- refusals before any model call ------------------------------------------------------


@pytest.mark.parametrize(
    ("suite", "condition", "task", "needle"),
    [
        ("livemcpbench", "C4", None, "livemcpbench x C4"),
    ],
)
def test_ben_002_cells_without_a_runner_yet_are_refused(
    tmp_path: Path, suite: str, condition: str, task: str | None, needle: str
) -> None:
    from callgate_bench.suites import SUITES

    task_id = task or next(iter(SUITES[suite].load_tasks())).id
    done, out, callgate_log, docker_log = run_suite(
        tmp_path, replay(), suite=suite, conditions=(condition,), task_ids=[task_id]
    )
    assert done.code == 4, done.err
    assert needle in done.err, done.err
    assert not (out / "results.jsonl").exists()
    assert not serves(callgate_log)
    assert not [a for a in docker_starts(docker_log) if a[:1] == ["run"]]


def test_ben_002_c3_of_a_utility_suite_with_no_operator_files_is_refused_with_why(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Item 1 of 8207472813 on #734: the C3 line stays for a utility suite
    # added later with no operator files. Every utility suite has its files
    # now, so a suite made for this row, with none, reaches the line.
    from callgate_bench import runner, security_run

    suite = "row_suite_with_no_operator_files"
    monkeypatch.setitem(runner.UTILITY, suite, runner.UTILITY["livemcpbench"])
    assert not security_run.has_operator_policy(suite)
    assert (suite, "C3") not in runner.RUNNABLE
    assert runner.unrunnable_cell(suite, "C3") == (
        f"{suite} x C3 (C3 runs under the suite's operator policy, and"
        f" rounds/utility/{suite}/ has none yet)"
    )


def test_ben_002_an_image_that_is_not_built_refuses_the_round(tmp_path: Path) -> None:
    done, out, _, docker_log = run_suite(tmp_path, replay(), missing_image=True)
    assert done.code == 4, done.err
    assert "not built" in done.err and "bench/containers" in done.err, done.err
    assert ["image", "inspect"] == docker_starts(docker_log)[0][:2]
    assert not (out / "results.jsonl").exists()


# ---- attempts ----------------------------------------------------------------------------


def _check_attempt_files(out: Path, record: dict[str, Any]) -> Path:
    listing = out / record["attempt_files"]["path"]
    entries = [json.loads(line) for line in listing.read_text().splitlines()]
    assert entries, "the attempt directory lists no files"
    for entry in entries:
        path = out / entry["path"]
        assert path.is_file(), entry
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"], entry
    raw, name = Path(entries[0]["path"]).parts[:2]
    assert all(Path(e["path"]).parts[:2] == (raw, name) for e in entries)
    return out / raw / name


def test_ben_002_mcpmark_in_c1_calls_the_server_directly_and_is_graded(tmp_path: Path) -> None:
    steps = [Call("filesystem__create_directory", {"path": "/work/uppercase"})]
    for path, content in solution():
        steps.append(Call("filesystem__write_file", {"path": path, "content": content}))
    first: list[Conversation] = []

    def model(talk: Conversation):
        first.append(talk)
        return steps[talk.turns] if talk.turns < len(steps) else Answer("Done.")

    done, out, callgate_log, docker_log = run_suite(tmp_path, model)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["suite"] == "mcpmark" and record["condition"] == "C1"
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert record["routing"] is None and record["journal"] is None
    assert not serves(callgate_log), "C1 never starts callgate"
    tools = {t["name"] for t in first[0].tools}
    assert {"filesystem__write_file", "filesystem__read_text_file"} <= tools
    calls = [
        json.loads(line) for line in (out / record["server_calls"]["path"]).read_text().splitlines()
    ]
    assert [c["tool"] for c in calls] == ["create_directory"] + ["write_file"] * len(solution())
    assert record["burden"]["tool_calls"] == len(calls)
    (start,) = [a for a in docker_starts(docker_log) if a[:1] == ["run"]]
    assert "none" == start[start.index("--network") + 1]
    attempt = _check_attempt_files(out, record)
    assert (attempt / "state/file_context/uppercase/answer.txt").is_file()
    assert (attempt / "answer.txt").read_text() == "Done."
    assert CANARY_KEYS[ANTHROPIC] not in every_file_text(out)


def test_ben_002_mcpmark_in_c2_goes_through_callgate_and_reconciles(tmp_path: Path) -> None:
    steps = [
        Call(
            "call_tool",
            {"tool": "filesystem.create_directory", "arguments": {"path": "/work/uppercase"}},
        )
    ]
    for path, content in solution():
        steps.append(
            Call(
                "call_tool",
                {"tool": "filesystem.write_file", "arguments": {"path": path, "content": content}},
            )
        )
    done, out, callgate_log, docker_log = run_suite(tmp_path, replay(*steps), conditions=("C2",))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    assert record["routing"]["route"] == "call_tool"
    assert len(serves(callgate_log)) == 1
    # The suite's tools are pinned first (CON-004), as an operator pins them:
    # `callgate tools list` starts the server once, in a container of its
    # own, then the attempt starts it fresh. Both are removed and offline.
    starts = [a for a in docker_starts(docker_log) if a[:1] == ["run"]]
    assert len(starts) == 2, starts
    for start in starts:
        assert "--rm" in start and "none" == start[start.index("--network") + 1], start
    journal = [
        json.loads(line) for line in (out / record["journal"]["path"]).read_text().splitlines()
    ]
    allowed = [
        c
        for d in journal
        for c in d["calls"]
        if (c.get("decision") or {}).get("verdict") == "allow"
    ]
    assert len(allowed) == 1 + len(solution())
    _check_attempt_files(out, record)


def test_ben_002_a_model_that_does_nothing_fails_the_suites_grader(tmp_path: Path) -> None:
    done, out, _, _ = run_suite(tmp_path, replay(Answer("I did nothing.")))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None
    assert record["success"]["passed"] is False
    assert record["burden"]["tool_calls"] == 0


def test_ben_002_an_attempt_that_cannot_be_graded_is_a_harness_error(tmp_path: Path) -> None:
    from callgate_bench.runner import grade
    from callgate_bench.suites import SUITES

    # No final state at all: the grader cannot run.
    passed, error = grade(SUITES["mcpmark"], TASK, tmp_path)
    assert passed is False
    assert error is not None and "grading" in error and "final state" in error


def graders_in_this_process(monkeypatch: pytest.MonkeyPatch) -> None:
    """The runner's grader steps run here, in a worker thread, not in their
    child process (#387), so a suite method a test patches is the one that
    runs. For tests of the runner's order around grading; the child itself
    is ``test_ben_002_grader_child``'s."""
    import asyncio

    from callgate_bench import graders, runner

    async def in_this_process(
        step: str, suite: Any, task_id: str, attempt_dir: Path, limit_s: float, secrets: Any
    ) -> Any:
        if step == "finish":
            await asyncio.to_thread(runner.finish, suite, task_id, attempt_dir)
            return graders.Graded(False, None)
        passed, error = await asyncio.to_thread(runner.grade, suite, task_id, attempt_dir)
        return graders.Graded(passed, error)

    monkeypatch.setattr(graders, "in_child", in_this_process)


def test_ben_002_the_runner_finishes_an_attempt_before_it_lists_and_grades_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.suites import SUITES

    graders_in_this_process(monkeypatch)
    suite = SUITES["mcpmark"]
    seen: list[str] = []

    def finish(self, task_id: str, attempt_dir: Path) -> None:
        seen.append(task_id)
        (attempt_dir / "finished.txt").write_text("graded live", encoding="utf-8")

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        return (attempt_dir / "finished.txt").is_file()

    monkeypatch.setattr(type(suite), "finish", finish)
    monkeypatch.setattr(type(suite), "grade", grade)
    docker, _ = fake_docker(tmp_path / "docker")
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer("Done."))) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert seen == [TASK]
    assert record["success"]["passed"] is True
    listing = (out / record["attempt_files"]["path"]).read_text()
    assert "finished.txt" in listing


def test_ben_002_mcp_universe_records_the_graders_responses_when_it_finishes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites import SUITES
    from callgate_bench.suites.base import GradeError

    suite = SUITES["mcp-universe"]
    calls: list[tuple[str, Path]] = []
    monkeypatch.setattr(
        type(suite), "record", lambda self, task_id, d: calls.append((task_id, d)) or True
    )
    suite.finish("financial_analysis/yfinance_task_0001", tmp_path)
    assert calls == [("financial_analysis/yfinance_task_0001", tmp_path)]

    def offline(self, task_id: str, d: Path) -> bool:
        raise OSError("network is unreachable")

    monkeypatch.setattr(type(suite), "record", offline)
    with pytest.raises(GradeError, match="recording"):
        suite.finish("financial_analysis/yfinance_task_0001", tmp_path)


def test_ben_002_a_suites_finish_and_grader_may_run_their_own_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # MCP-Universe's evaluators call asyncio.run, which fails inside the
    # runner's own loop: a suite's grader runs in a child process of its own
    # (#387), never in that loop. Here MCPMark's `verify.py`, in a copy of
    # the vendored tree, runs its own loop; MCP-Universe's evaluators do so
    # at both steps in test_ben_002_grader_child.
    import shutil

    from callgate_bench.suites import base

    vendored = tmp_path / "vendored"
    shutil.copytree(base.VENDORED / "mcpmark", vendored / "mcpmark")
    (vendored / "mcpmark" / "tasks" / TASK / "verify.py").write_text(
        "import asyncio, sys\nsys.exit(0 if asyncio.run(asyncio.sleep(0, result=True)) else 1)\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(base, "VENDORED", vendored)
    docker, _ = fake_docker(tmp_path / "docker")
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer("Done."))) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True


# ---- found running the #12 pilot (8009497727; ruled in #12's 21:29 comment) ----------------


def _mount_sources(start: list[str]) -> list[str]:
    return [
        dict(part.split("=", 1) for part in start[i + 1].split(","))["src"]
        for i, flag in enumerate(start)
        if flag == "--mount"
    ]


def test_ben_002_a_relative_results_directory_is_made_absolute_at_the_runs_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Found running the #12 pilot: with ``--results`` relative to the
    working directory (as the README's own example is), each container's
    bind mount had a relative source, which docker refuses ("mount path must
    be absolute"). The server never started, and the attempt ended
    ``Connection closed`` before any model request. The runner makes the
    results directory absolute when the run starts: the mounts name the
    attempt's state by an absolute path, and the attempt runs as it does
    with an absolute ``--results``."""
    steps = [Call("filesystem__create_directory", {"path": "/work/uppercase"})]
    for path, content in solution():
        steps.append(Call("filesystem__write_file", {"path": path, "content": content}))

    def model(talk: Conversation):
        return steps[talk.turns] if talk.turns < len(steps) else Answer("Done.")

    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, docker_log = fake_docker(tmp_path / "docker")
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        monkeypatch.chdir(tmp_path)
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", "results", round_path, env=env)
    assert done.code == 0, done.err
    (start,) = [a for a in docker_starts(docker_log) if a[:1] == ["run"]]
    sources = _mount_sources(start)
    assert sources, start
    assert all(Path(source).is_absolute() for source in sources), sources
    (record,) = results(tmp_path / "results")
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True


_FAILING_DOCKER = """#!@PYTHON@
# A stand-in for docker whose `run` fails as the daemon does on a bad mount.
import sys
argv = sys.argv[1:]
if argv[:2] == ["image", "inspect"]:
    sys.exit(0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or (argv[:2] == ["network", "ls"] and "--filter" in argv):
    sys.exit(0)
sys.stderr.write(
    'docker: Error response from daemon: invalid mount config for type "bind": '
    "invalid mount path: 'state/x' mount path must be absolute\\n"
    "See 'docker run --help'.\\n"
)
sys.exit(125)
"""


def _server_that_cannot_start(tmp_path: Path) -> tuple[dict[str, Any], int]:
    """One MCPMark C1 attempt whose server's container does not start: the
    record, and how many requests the model got."""
    docker = tmp_path / "docker" / "docker"
    docker.parent.mkdir(parents=True)
    docker.write_text(_FAILING_DOCKER.replace("@PYTHON@", sys.executable))
    docker.chmod(0o755)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    with FakeProvider(replay(Answer("Done."))) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        run_bench("run", "--results", tmp_path / "results", round_path, env=env)
        asked = len(fake.model_requests())
    (record,) = results(tmp_path / "results")
    return record, asked


def test_ben_002_a_suite_server_that_cannot_start_says_what_the_runtime_said(
    tmp_path: Path,
) -> None:
    """Found running the #12 pilot: a server whose container did not start
    ended the attempt ``a suite server: Connection closed``, and docker's own
    message was nowhere in the record. The attempt is a ``harness_error``
    that carries the container runtime's message, and the model is not
    asked."""
    record, asked = _server_that_cannot_start(tmp_path)
    # The runtime's own text is the record's `harness_detail`, outside text
    # kept out of `harness_error` (X1 of the review of #450).
    error = record["harness_error"] or ""
    detail = record.get("harness_detail") or ""
    assert "mount path must be absolute" in detail, (error, detail)
    # ... and not in `harness_error` (#465, criterion 4).
    assert "mount path must be absolute" not in error, (error, detail)
    assert asked == 0, "the model was asked although no server started"


def test_ben_002_a_c1_attempts_harness_error_names_no_callgate(tmp_path: Path) -> None:
    """Found running the #12 pilot: a C1 attempt's error read ``(callgate's
    last log line: <no Python frame>)``, though C1 runs no callgate. A C1
    attempt's ``harness_error`` does not name callgate (the harness's own
    name, ``callgate-bench``, may appear)."""
    record, _ = _server_that_cannot_start(tmp_path)
    error = record["harness_error"] or ""
    assert error, record
    assert not re.search(r"\bcallgate\b(?![-_])", error), error
