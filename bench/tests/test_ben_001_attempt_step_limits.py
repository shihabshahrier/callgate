"""BEN-001 (#379, criterion 1): every step of a dogfood attempt that waits on
callgate has a time limit.

A ``callgate serve`` that never answers its ``initialize``, or answers it and
then never answers ``tools/list``, ends its attempt within that step's limit
as a ``harness_error`` naming the step. The child is killed and reaped before
the next attempt starts, and the round goes on to that attempt.

``CALLGATE_BIN`` is a wrapper: the round's first ``serve`` is a stand-in that
stalls at the step and ignores SIGTERM, SIGHUP and the end of its input, so
only SIGKILL ends it. Every other start (each later ``serve``, ``tools list``,
``tools accept``, ``runs list``, ``runs show``) runs the real callgate.

The limits are read from the runner by name (criterion 2: named constants
beside ``TOOL_TIMEOUT_S`` and ``JOURNAL_TIMEOUT_S``).
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    dogfood_round,
    link_workers,
    real_callgate,
    reference_model,
    results,
    run_bench,
)

# The runner's constants for the two steps (#379, criterion 2).
INITIALIZE_LIMIT = "INITIALIZE_TIMEOUT_S"
LIST_TOOLS_LIMIT = "LIST_TOOLS_TIMEOUT_S"
# Used for this test's own bound only while a constant is missing.
ASSUMED_LIMIT_S = 60.0
# The stalled attempt's other steps: two `callgate` starts to pin the tools,
# the MCP client's stop (2 s after closing stdin, then SIGTERM, 2 s, SIGKILL),
# and the journal read, which finds no journal. Generous for a loaded box.
ATTEMPT_SLACK_S = 60.0
# The whole round: the stalled attempt and one ordinary attempt (#364: up to
# 7 s an attempt at load 20 in a debug build).
ROUND_SLACK_S = 180.0

_STALLING = '''#!@PYTHON@ -I
"""CALLGATE_BIN for #379: the round's first serve stalls at @STEP@; every other start is callgate."""
import json, os, signal, sys, time
state = @STATE@
real = @REAL@
argv = sys.argv[1:]
if "serve" in argv:
    with open(os.path.join(state, "serves"), "a+", encoding="utf-8") as f:
        f.seek(0)
        first = not f.read()
        f.write(f"{os.getpid()}\\n")
    if first:
        with open(os.path.join(state, "stalled.pid"), "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        if @STEP@ == "tools/list":
            # Answer the handshake, then nothing: tools/list waits for ever.
            for line in sys.stdin:
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if isinstance(message, dict) and message.get("method") == "initialize":
                    params = message.get("params") or {}
                    result = {
                        "protocolVersion": params.get("protocolVersion"),
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "stalling", "version": "0"},
                    }
                    reply = {"jsonrpc": "2.0", "id": message["id"], "result": result}
                    sys.stdout.write(json.dumps(reply) + "\\n")
                    sys.stdout.flush()
        while True:
            time.sleep(3600)
    # A later serve: is the stalled one still there as the next attempt starts?
    with open(os.path.join(state, "stalled.pid"), encoding="utf-8") as f:
        pid = int(f.read())
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            stalled = f.read().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        stalled = None
    with open(os.path.join(state, "later-serves.jsonl"), "a", encoding="utf-8") as f:
        f.write(json.dumps({"stalled": stalled}) + "\\n")
os.execv(real, [real, *argv])
'''


def _stalling_callgate(directory: Path, real: Path, state: Path, step: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    wrapper = directory / "callgate"
    wrapper.write_text(
        _STALLING.replace("@PYTHON@", sys.executable)
        .replace("@STEP@", repr(step))
        .replace("@STATE@", repr(str(state)))
        .replace("@REAL@", repr(str(real)))
    )
    wrapper.chmod(0o755)
    link_workers(directory, real)
    return wrapper


def _state(pid: int) -> str | None:
    """The process's state letter (``Z`` for a zombie), or None when it is gone."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except FileNotFoundError:
        return None


def _stalled_round(tmp_path: Path, step: str, limit_name: str) -> None:
    from callgate_bench import runner
    from callgate_bench.dogfood import load_tasks

    real = real_callgate()
    limit = getattr(runner, limit_name, None)
    bound = (limit if limit is not None else ASSUMED_LIMIT_S) + ROUND_SLACK_S
    tasks = list(load_tasks())[:2]
    state = tmp_path / "state"
    state.mkdir()
    wrapper = _stalling_callgate(tmp_path / "bin", real, state, step)
    out = tmp_path / "results"
    stalled_pid: int | None = None
    left_running: str | None = None
    with FakeProvider(reference_model(tasks)) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[t.id for t in tasks])
        try:
            done = run_bench(
                "run",
                "--results",
                out,
                round_path,
                env={
                    "CALLGATE_BIN": str(wrapper),
                    KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
                },
                timeout=bound,
            )
        except subprocess.TimeoutExpired:
            pytest.fail(
                f"bench run did not finish in {bound:g} s: a callgate serve that never answers"
                f" {step} stalls the round"
            )
        finally:
            # Whatever happened, no stand-in outlives the test.
            pid_file = state / "stalled.pid"
            if pid_file.exists():
                stalled_pid = int(pid_file.read_text())
                left_running = _state(stalled_pid)
                if left_running is not None and left_running != "Z":
                    os.kill(stalled_pid, signal.SIGKILL)

    assert stalled_pid is not None, "the round's first callgate serve never started"
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, f"bench run exited {done.code}:\n{done.err}"
    assert left_running is None or left_running == "Z", (
        f"the stalled callgate serve (pid {stalled_pid}) was still running after the round,"
        f" state {left_running}"
    )

    first, second = results(out)
    assert first["task_id"] == tasks[0].id, first["task_id"]
    error = first["harness_error"]
    assert error is not None and step in error, (
        f"the stalled attempt's harness_error does not name {step}: {error!r}"
    )
    assert first["success"]["passed"] is False, first["success"]
    # Killed and reaped before the next attempt's callgate started.
    later = [json.loads(line) for line in (state / "later-serves.jsonl").read_text().splitlines()]
    assert later and later[0] == {"stalled": None}, (
        f"when the next attempt started, the stalled serve was {later[:1]}"
        " (state R or S: still running; Z: killed but not reaped)"
    )
    # The round went on, and the next attempt ran as any other.
    assert second["task_id"] == tasks[1].id, second["task_id"]
    assert second["harness_error"] is None, second["harness_error"]
    assert second["success"]["passed"] is True, second["success"]

    # Within the step's limit, read from the runner by name (criterion 2).
    assert limit is not None, f"callgate_bench.runner has no {limit_name}"
    took = first["efficiency"]["latency_ms"] / 1000
    assert took <= limit + ATTEMPT_SLACK_S, (
        f"the stalled attempt took {took:.1f} s; {limit_name} is {limit:g} s"
    )


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_an_attempt_whose_serve_never_answers_initialize_ends_within_its_limit(
    tmp_path: Path,
) -> None:
    _stalled_round(tmp_path, "initialize", INITIALIZE_LIMIT)


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_001_an_attempt_whose_serve_never_answers_tools_list_ends_within_its_limit(
    tmp_path: Path,
) -> None:
    _stalled_round(tmp_path, "tools/list", LIST_TOOLS_LIMIT)
