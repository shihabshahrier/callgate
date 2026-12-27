"""BEN-001 (#441, criterion 5, as the architect answered 8039664288): the
test wrapper standing in for ``CALLGATE_BIN`` records each start's time.

It hands its process over to callgate (``exec``), so it records nothing of
how callgate ends: the runner, which waits for ``serve``, records that.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest
from fakes import callgate_wrapper, starts


@pytest.mark.serial  # #532: measures time
def test_ben_001_the_wrapper_records_each_starts_time(tmp_path: Path) -> None:
    wrapper, log = callgate_wrapper(tmp_path / "bin", Path("/bin/true"))
    before = time.time()
    done = subprocess.run([str(wrapper), "--version"], capture_output=True, check=False)
    after = time.time()
    assert done.returncode == 0, done.stderr
    (start,) = starts(log)
    assert isinstance(start["started_at"], float), start
    assert before <= start["started_at"] <= after, (before, start["started_at"], after)
    assert json.loads(log.read_text().splitlines()[0])["argv"] == ["--version"]


# ---- the runner records each serve it starts (#441, criterion 5) ---------------------------


def _serves(run, record) -> list[dict]:
    reference = record["serves"]
    return run.raw(reference)


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_each_serve_the_runner_starts_is_recorded_with_its_end(tmp_path: Path) -> None:
    from test_ben_001_timing import _dogfood, _single_tasks

    run = _dogfood(tmp_path, tasks=_single_tasks(1))
    (record,) = run.records()
    (serve,) = _serves(run, record)
    assert isinstance(serve["pid"], int) and serve["pid"] > 0, serve
    assert isinstance(serve["started_at"], float), serve
    # The time the runner saw it ended (fix 3 of the read of 449a10ae).
    assert isinstance(serve["seen_ended_at"], float), serve
    assert serve["started_at"] <= serve["seen_ended_at"], serve
    # Its exit code or the signal that ended it, and what the client did to
    # stop it, as observed: here only closed its input, serve having
    # `runner.SERVE_STOP_GRACE_S` to end once it does.
    from callgate_bench import runner

    assert runner.SERVE_STOP_GRACE_S >= 5.0
    assert (serve["exit_code"] is None) != (serve["signal"] is None), serve
    assert serve["stopped_by"] == "input_closed", serve
    assert serve["running"] is False, serve
    assert "killed" not in serve and "ended_at" not in serve, serve


def test_ben_001_serves_log_is_kept_on_every_harness_error(tmp_path: Path) -> None:
    # A provider's 400 is a harness error with no I1 mismatch; callgate's
    # log is kept beside the records all the same, scrubbed (the
    # architect's answer on #441).
    from fakes import Status, real_run
    from test_ben_001_timing import _single_tasks

    tasks = _single_tasks(1)
    run = real_run(
        tmp_path,
        lambda talk: Status("bad_request"),
        conditions=("C2",),
        task_ids=[t.id for t in tasks],
    )
    (record,) = run.records()
    assert record["harness_error"] is not None, record
    kept = list((run.out / "kept").glob("*/callgate.log"))
    assert kept, f"no callgate.log kept: {sorted(p.name for p in run.out.rglob('*'))}"


# ---- the architect's read of 449a10ae (8043161594), fixes 2 and 3 ------------------------------

_DEAF = """#!@PYTHON@ -I
# CALLGATE_BIN: `serve` answers nothing and ignores its stop (its input
# closing, and SIGTERM); every other command is the real callgate's.
import os, signal, sys, time
if "serve" in sys.argv[1:]:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    while True:
        time.sleep(60)
os.execv(@REAL@, [@REAL@, *sys.argv[1:]])
"""


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_a_serve_that_ignores_its_stop_is_recorded_as_the_client_killed_it(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # Fix 3: what the client did is observed, not inferred from the signal.
    # This serve answers nothing (the initialize step's limit ends the
    # attempt) and ignores its input closing and SIGTERM: the client
    # escalates to SIGKILL.
    import sys

    from fakes import (
        ANTHROPIC,
        CANARY_KEYS,
        KEY_VARIABLES,
        Answer,
        FakeProvider,
        RealRun,
        dogfood_round,
        link_workers,
        real_callgate,
        results,
    )

    from callgate_bench import runner
    from callgate_bench.dogfood import load_tasks

    real = real_callgate()
    directory = tmp_path / "bin"
    directory.mkdir()
    deaf = directory / "callgate"
    deaf.write_text(_DEAF.replace("@PYTHON@", sys.executable).replace("@REAL@", repr(str(real))))
    deaf.chmod(0o755)
    link_workers(directory, real)
    monkeypatch.setattr(runner, "INITIALIZE_TIMEOUT_S", 1.0)
    monkeypatch.setenv("CALLGATE_BIN", str(deaf))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    task = next(iter(load_tasks()))
    out = tmp_path / "results"
    with FakeProvider(lambda talk: Answer()) as fake:
        path = dogfood_round(tmp_path / "round", fake, task_ids=[task.id])
        done = run_cli("run", "--results", out, path)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "initialize" in (record["harness_error"] or ""), record
    (serve,) = RealRun(done, out, fake, directory, path).raw(record["serves"])
    assert serve["stopped_by"] == "killed", serve
    assert serve["signal"] == 9 and serve["exit_code"] is None, serve
    assert serve["running"] is False, serve


def test_ben_001_a_serve_still_running_adds_its_sentence_to_another_harness_error() -> None:
    # Fix 3: a serve still running when the attempt ends is said, whatever
    # other harness error the attempt has.
    from callgate_bench import runner

    class _Running:
        pid = 4_000_001
        returncode = None

    attempt = runner.Attempt()
    attempt.harness_error = "callgate: initialize did not answer in 60 s"
    runner._note_serves(attempt, [{"process": _Running(), "started_at": 1.0, "stopped_by": None}])
    (serve,) = attempt.serves
    assert serve["running"] is True and serve["seen_ended_at"] is None, serve
    assert attempt.harness_error.startswith("callgate: initialize"), attempt.harness_error
    assert "pid 4000001" in attempt.harness_error and "still running" in attempt.harness_error


def test_ben_001_a_kept_file_is_scrubbed_then_cut_to_its_last_bytes(tmp_path: Path) -> None:
    # Fix 2: the one scrub-then-cut function: keys go first, then the file
    # is cut to its last KEPT_FILE_BYTES, and its first line says so.
    from callgate_bench import runner

    bound = runner.KEPT_FILE_BYTES
    secret = "sk-test-0123456789abcdef"
    text = f"start {secret}\n" + "x" * (3 * bound) + f"\nend {secret}\n"
    work = tmp_path / "work"
    work.mkdir()
    (work / "callgate.log").write_text(text)

    class _Runner:
        results = tmp_path / "results"

        def secrets(self) -> list[str]:
            return [secret]

    kept = runner.Runner.keep(_Runner(), work, "attempt-1")  # type: ignore[arg-type]
    shown = (kept / "callgate.log").read_text()
    first, rest = shown.split("\n", 1)
    assert str(bound) in first and str(len(runner.scrub(text, [secret]))) in first, first
    assert len(rest.encode()) <= bound, len(rest.encode())
    assert secret not in shown, "a key survived"
    # The cut keeps the end, where the error is.
    assert rest.endswith("\nend [key]\n"), rest[-80:]


def test_ben_001_a_kept_file_under_the_bound_is_kept_whole(tmp_path: Path) -> None:
    from callgate_bench import runner

    work = tmp_path / "work"
    work.mkdir()
    (work / "callgate.log").write_text("a short log\n")

    class _Runner:
        results = tmp_path / "results"

        def secrets(self) -> list[str]:
            return []

    kept = runner.Runner.keep(_Runner(), work, "attempt-1")  # type: ignore[arg-type]
    assert (kept / "callgate.log").read_text() == "a short log\n"


def test_ben_001_a_suite_attempts_log_is_kept_on_every_harness_error(tmp_path: Path) -> None:
    # Fix 2: as for a dogfood attempt, a utility suite's attempt keeps
    # callgate's log on any harness error, not only on a mismatch.
    from fakes import (
        ANTHROPIC,
        CANARY_KEYS,
        KEY_VARIABLES,
        FakeProvider,
        Status,
        callgate_wrapper,
        real_callgate,
        results,
        run_bench,
    )
    from test_ben_002_run import fake_docker, suite_round

    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    out = tmp_path / "results"
    with FakeProvider(lambda talk: Status("bad_request")) as fake:
        path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        done = run_bench(
            "run",
            "--results",
            out,
            path,
            env={
                "CALLGATE_BIN": str(wrapper),
                "CALLGATE_BENCH_DOCKER": str(docker),
                KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
            },
        )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is not None, record
    kept = list((out / "kept").glob("*/callgate.log"))
    assert kept, f"no callgate.log kept: {sorted(str(p.relative_to(out)) for p in out.rglob('*'))}"


# ---- the architect's delta read of 5a10fe8a, points 1 to 4 -------------------------------------


def test_ben_001_a_suite_attempts_serve_is_recorded_too(tmp_path: Path) -> None:
    # Point 3: a utility suite's attempt in C2 starts its serve through the
    # same client as a dogfood attempt, and its record names it.
    from fakes import (
        ANTHROPIC,
        CANARY_KEYS,
        KEY_VARIABLES,
        Answer,
        FakeProvider,
        RealRun,
        callgate_wrapper,
        real_callgate,
        results,
        run_bench,
    )
    from test_ben_002_run import fake_docker, suite_round

    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    out = tmp_path / "results"
    with FakeProvider(lambda talk: Answer()) as fake:
        path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        done = run_bench(
            "run",
            "--results",
            out,
            path,
            env={
                "CALLGATE_BIN": str(wrapper),
                "CALLGATE_BENCH_DOCKER": str(docker),
                KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
            },
        )
    assert done.code == 0, done.err
    (record,) = results(out)
    (serve,) = RealRun(done, out, fake, tmp_path / "bin", path).raw(record["serves"])
    assert serve["stopped_by"] in ("input_closed", "terminated", "killed"), serve
    assert serve["running"] is False, serve


def _child(*, own_group: bool, ignore_term: bool) -> subprocess.Popen:
    import sys

    code = "import signal, time\n"
    if ignore_term:
        code += "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
    code += "print('ready', flush=True)\ntime.sleep(60)\n"
    child = subprocess.Popen(
        [sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, start_new_session=own_group
    )
    assert child.stdout is not None and child.stdout.readline() == b"ready\n"
    return child


class _Process:
    """What the escalation reads of the client's process."""

    def __init__(self, child: subprocess.Popen) -> None:
        self.child, self.pid = child, child.pid

    @property
    def returncode(self):
        return self.child.poll()


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_the_escalation_signals_a_group_leaders_group(monkeypatch) -> None:
    # Point 4: a serve the client started in a session of its own (its pid
    # is its group): SIGTERM, ignored, then SIGKILL, to its group.
    import asyncio
    import os

    from callgate_bench import runner

    child = _child(own_group=True, ignore_term=True)
    try:
        assert os.getpgid(child.pid) == child.pid
        entry: dict = {}
        asyncio.run(runner._escalate(_Process(child), entry, 0.5))
        assert entry["stopped_by"] == "killed", entry
        assert child.wait(timeout=5) == -9
    finally:
        if child.poll() is None:
            child.kill()


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_the_escalation_never_signals_a_group_the_serve_does_not_lead(
    monkeypatch,
) -> None:
    # Point 4: were the client to start serve in the runner's own group,
    # the group is not signalled (it is the runner's), the process alone is.
    import asyncio
    import os

    from callgate_bench import runner

    child = _child(own_group=False, ignore_term=False)
    groups: list[int] = []
    real_killpg = os.killpg
    monkeypatch.setattr(runner.os, "killpg", lambda g, s: groups.append(g) or real_killpg(g, s))
    try:
        assert os.getpgid(child.pid) == os.getpgrp() != child.pid
        entry: dict = {}
        asyncio.run(runner._escalate(_Process(child), entry, 2.0))
        assert entry["stopped_by"] == "terminated", entry
        assert child.wait(timeout=5) == -15
        assert os.getpgrp() not in groups, groups
    finally:
        if child.poll() is None:
            child.kill()


def test_ben_001_the_escalation_of_a_serve_gone_already_says_so() -> None:
    # Point 4: a serve that ended before the escalation (its group gone) is
    # noted, not skipped without a word.
    import asyncio

    from callgate_bench import runner

    child = _child(own_group=True, ignore_term=False)
    child.kill()
    child.wait(timeout=5)
    entry: dict = {}
    asyncio.run(runner._escalate(_Process(child), entry, 0.5))
    assert entry["stopped_by"] == "input_closed", entry
    assert "gone" in entry["escalation"], entry


@pytest.mark.serial  # #532: holds a time bound
def test_ben_001_the_escalation_signals_the_group_of_a_leader_gone_already() -> None:
    # Point 4, the architect's last word on it: the leader reaped, its
    # children still in its group (a worker, a downstream server). The
    # group is signalled as the client does, and the grandchild goes.
    import asyncio
    import os
    import sys
    import time

    from callgate_bench import runner

    # The grandchild says "ready" once it ignores SIGTERM, on the pipe it
    # shares with its parent, so no signal reaches it before.
    code = (
        "import subprocess, sys\n"
        "child = subprocess.Popen([sys.executable, '-I', '-c', "
        "'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
        " print(\"ready\", flush=True); time.sleep(60)'])\n"
        "print(child.pid, flush=True)\n"
    )
    leader = subprocess.Popen(
        [sys.executable, "-I", "-c", code], stdout=subprocess.PIPE, start_new_session=True
    )
    assert leader.stdout is not None
    grandchild = int(leader.stdout.readline())
    assert leader.stdout.readline() == b"ready\n"
    leader.wait(timeout=10)
    try:
        assert os.getpgid(grandchild) == leader.pid, "the grandchild left its group"
        entry: dict = {}
        asyncio.run(runner._escalate(_Process(leader), entry, 0.5))
        assert entry["stopped_by"] == "killed", entry
        assert "group" in entry["escalation"], entry
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild, 0)
            except ProcessLookupError:
                break
            time.sleep(0.05)
        else:
            raise AssertionError(f"the grandchild {grandchild} is still running")
    finally:
        try:
            os.killpg(leader.pid, 9)
        except ProcessLookupError:
            pass
