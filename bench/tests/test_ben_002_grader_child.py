"""BEN-002 (#387): a suite's grader runs in a child process with a time limit.

MCPMark's ``verify.py`` and MCP-Universe's evaluators are the suites' own
code. Each runs in a child process of ``bench run``, never in the harness's
own process:

- past ``callgate_bench.runner.GRADER_TIMEOUT_S`` the child is killed and
  reaped, with the processes it started; the attempt is a ``harness_error``
  that names the grader, and the round goes on to the next attempt, which is
  graded (criterion 1);
- the child's environment holds no model key and no judge key, and holds
  the attempt's state path the grader reads (criterion 3);
- a child that dies, or an MCP-Universe evaluator that raises, is a
  ``harness_error`` with the child's last output, never a pass or a fail;
  an MCPMark ``verify.py`` that raises is a graded fail, as today
  (criterion 5, as corrected on #387).

The stand-in graders are planted in a copy of the vendored tree. ``bench
run`` runs in a child of the test, with ``callgate_bench.suites.base.VENDORED``
pointed at that copy. So the harness tells the grader's child which tree to
grade from (the suite's ``root``). It reads the limit when each grader
starts (``Runner.grader``): the grader that is to hang gets a few seconds,
``LIMIT_S``, and every other grader gets ``NORMAL_LIMIT_S``, so no test
depends on a normal grader's child (a Python start and the suite's imports)
finishing in a few seconds on a loaded box (#423). MCP-Universe's evaluators run
twice an attempt, at ``finish`` (live, recording) and at ``grade``
(replaying): both are its grader.

Each stand-in run appends its process id to ``runs`` and writes its
environment (``os.environ`` and ``/proc/self/environ``, the block the process
started with) to ``env-<n>.json``. Run ``n == at`` does what the test asks.
Every other run passes, and records whether the processes of a run that hung
still exist.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    DEAD_PROXY,
    KEY_VARIABLES,
    FakeProvider,
    callgate_wrapper,
    every_file_text,
    real_callgate,
    replay,
    results,
)
from support import dump_toml
from test_ben_002_run import suite_round

TESTS = Path(__file__).resolve().parent
VENDORED = TESTS.parent / "suites"
MCPMARK = "mcpmark"
UNIVERSE = "mcp-universe"
TASKS = {
    MCPMARK: "filesystem/easy/file_context/uppercase",
    UNIVERSE: "financial_analysis/yfinance_task_0001",
}
# The limit of the grader that hangs, and how long past it its attempt may
# take to end (a SIGTERM's grace, a loaded box).
LIMIT_S = 5.0
SLACK_S = 30.0
# Every other grader's limit: a normal run's child on a loaded box (#423).
NORMAL_LIMIT_S = 60.0
# The whole `bench run`. Past it, the grader has stalled the round.
RUN_CAP_S = 150.0

# `bench run` with the vendored tree at argv[1] and the limits in argv[2]
# (JSON): `normal` for every grader, but `limit` for the one whose child
# makes the stand-in's run `at`. That child is a `step` grader (`finish` or
# `grade`), and a step's child makes `per_child` runs, one after another's,
# so the step and the runs made before a grader starts (the `state`
# directory's `runs`) say whether it is that one. Each grader's limit is
# written to `state`'s `limits`: its step, the runs made before it, and
# the limit.
#
# The hanging grader's limit is counted from when the stand-in says it
# hangs (`hung.json`), not from its child's start (#436): the runner counts
# a grader's limit from the child's start (`graders.in_child`), and on a
# loaded box a child's start (a Python start and the suite's imports) can
# take longer than `limit`, which would end it before it ran, and leave
# the stand-in's `runs` without its run, so a later grader would be taken
# for the one that hangs. So the hook's `wait_for` in `graders`, for that
# grader alone, waits for the stand-in's word (or the child's end, or
# `normal` at most) and then gives the runner's own wait `limit`. How long
# the grader took to end after that word, killed and reaped, is written to
# `state`'s `counted`.
_LAUNCH = (
    "import json, sys\n"
    "from pathlib import Path\n"
    "import callgate_bench.containers as containers\n"
    "import callgate_bench.runner as runner\n"
    "import callgate_bench.suites.base as base\n"
    "base.VENDORED = Path(sys.argv[1])\n"
    "limits = json.loads(sys.argv[2])\n"
    "runner.GRADER_TIMEOUT_S = limits['normal']\n"
    "if limits['at']:\n"
    "    import asyncio\n"
    "    import callgate_bench.graders as graders\n"
    "    state = Path(limits['state'])\n"
    "    armed = {'on': False, 'word': None}\n"
    "    class Waits:\n"
    "        def __getattr__(self, name):\n"
    "            return getattr(asyncio, name)\n"
    "        async def wait_for(self, awaitable, limit_s):\n"
    "            if not armed['on']:\n"
    "                return await asyncio.wait_for(awaitable, limit_s)\n"
    "            task = asyncio.ensure_future(awaitable)\n"
    "            loop = asyncio.get_running_loop()\n"
    "            until = loop.time() + limits['normal']\n"
    "            while not (state / 'hung.json').exists() and not task.done():\n"
    "                if loop.time() >= until:\n"
    "                    break\n"
    "                await asyncio.sleep(0.05)\n"
    "            armed['word'] = loop.time()\n"
    "            return await asyncio.wait_for(task, limit_s)\n"
    "    graders.asyncio = Waits()\n"
    "    graded = runner.Runner.grader\n"
    "    async def grader(self, step, *args, **kwargs):\n"
    "        runs = state / 'runs'\n"
    "        made = len(runs.read_text().split()) if runs.exists() else 0\n"
    "        hangs = step == limits['step'] and (\n"
    "            made < limits['at'] <= made + limits['per_child']\n"
    "        )\n"
    "        runner.GRADER_TIMEOUT_S = limits['limit'] if hangs else limits['normal']\n"
    "        with open(state / 'limits', 'a', encoding='utf-8') as f:\n"
    "            f.write(f'{step} {made} {runner.GRADER_TIMEOUT_S}\\n')\n"
    "        armed.update(on=hangs, word=None)\n"
    "        try:\n"
    "            return await graded(self, step, *args, **kwargs)\n"
    "        finally:\n"
    "            armed['on'] = False\n"
    "            if hangs and armed['word'] is not None:\n"
    "                took = asyncio.get_running_loop().time() - armed['word']\n"
    "                (state / 'counted').write_text(f'{took}\\n', encoding='utf-8')\n"
    "    runner.Runner.grader = grader\n"
    "containers.box_ip_json = lambda: '[]'\n"
    "from callgate_bench.cli import main\n"
    "raise SystemExit(main(sys.argv[3:]))\n"
)

_DOCKER = """#!@PYTHON@
# A stand-in for docker (#387): answers what the runner asks, and runs the
# fake filesystem server on the /work mount, or on an empty directory for a
# server that has none (MCP-Universe's).
import json, os, sys
argv = sys.argv[1:]
if argv[:2] == ["image", "inspect"]:
    sys.exit(0)
if argv[:2] == ["network", "inspect"]:
    print(json.dumps([{"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}}]))
    sys.exit(0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or (argv[:2] == ["network", "ls"] and "--filter" in argv):
    sys.exit(0)
if argv[:2] == ["network", "ls"]:
    print("bridge-id")
    sys.exit(0)
if argv[:1] == ["network"] or argv[:1] == ["stop"]:
    sys.exit(0)
if argv[:1] == ["logs"]:
    print("2026/11/10 12:00:00| Accepting HTTP Socket connections at conn1 local=[::]:3128")
    sys.exit(0)
if argv[:2] == ["run", "-d"]:
    print("proxy-container-id")
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(125)
valued = {"--network", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus",
          "--user", "--mount", "--label", "--name", "-e", "--entrypoint"}
mounts, i = {}, 1
while i < len(argv) and argv[i].startswith("-"):
    if argv[i] in valued:
        if argv[i] == "--mount":
            parts = dict(p.split("=", 1) for p in argv[i + 1].split(","))
            mounts[parts["dst"]] = parts["src"]
        i += 2
    else:
        i += 1
os.execv(sys.executable, [sys.executable, @SERVER@, mounts.get("/work", @EMPTY@)])
"""

# The stand-in grader's core, shared by MCPMark's `verify.py` and
# MCP-Universe's evaluator functions.
_CORE = '''"""A stand-in grader for #387's tests."""
import json, os, signal, subprocess, sys, time

_STATE = @STATE@
_BEHAVIOUR = @BEHAVIOUR@
_AT = @AT@


def _state(pid):
    """A process's state letter, or None when it does not exist."""
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            return f.read().rsplit(")", 1)[1].split()[0]
    except OSError:
        return None


def _step():
    # A slow start, once: the run that is to be run `_AT` waits before it
    # says it runs, as a grader's child on a loaded box can (#436). Runs
    # come one after another, so the runs made so far say which run this is.
    slow = os.path.join(_STATE, "slow-start")
    try:
        with open(os.path.join(_STATE, "runs"), encoding="utf-8") as f:
            made = len(f.read().split())
    except OSError:
        made = 0
    if made + 1 == _AT and os.path.exists(slow):
        with open(slow, encoding="utf-8") as f:
            seconds = float(f.read())
        os.unlink(slow)
        time.sleep(seconds)
    with open(os.path.join(_STATE, "runs"), "a", encoding="utf-8") as f:
        f.write(f"{os.getpid()}\\n")
    with open(os.path.join(_STATE, "runs"), encoding="utf-8") as f:
        n = len(f.read().split())
    with open("/proc/self/environ", "rb") as f:
        initial = f.read().decode("utf-8", "replace")
    earlier = {}
    try:
        with open(os.path.join(_STATE, "hung.json"), encoding="utf-8") as f:
            hung = json.load(f)
        earlier = {name: _state(pid) for name, pid in hung.items()}
    except OSError:
        pass
    with open(os.path.join(_STATE, f"env-{n}.json"), "w", encoding="utf-8") as f:
        json.dump(
            {"pid": os.getpid(), "environ": dict(os.environ), "initial": initial,
             "earlier": earlier},
            f,
        )
    if n != _AT:
        return
    if _BEHAVIOUR == "hang":
        try:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        except ValueError:  # not a main thread: the harness's own process
            pass
        waiting = subprocess.Popen(["sleep", "599.387"])
        with open(os.path.join(_STATE, "hung.json"), "w", encoding="utf-8") as f:
            json.dump({"grader": os.getpid(), "its child": waiting.pid}, f)
        print("stand-in grader 387: waiting for ever", flush=True)
        while True:
            time.sleep(1)
    if _BEHAVIOUR == "raise":
        print("stand-in grader 387: about to raise", flush=True)
        raise RuntimeError("the stand-in grader 387 broke")
    if _BEHAVIOUR == "die":
        print("stand-in grader 387: about to die", flush=True)
        os.kill(os.getpid(), signal.SIGKILL)
'''

_VERIFY = """

_step()
sys.exit(0)
"""

_FUNCTIONS = """

class FunctionResult:
    def __init__(self, result):
        self.result = result


async def _json(value):
    _step()
    return FunctionResult(result=value.result)


async def _compare(*args):
    return True, ""


class _Every(dict):
    def __missing__(self, key):
        return _compare


EVALUATION_FUNCTIONS = {"json": _json}
COMPARISON_FUNCTIONS = _Every()
"""


def _evaluators() -> int:
    """How many evaluators MCP-Universe's task has: its grader runs once each."""
    from callgate_bench.suites import SUITES

    return len(SUITES[UNIVERSE].task(TASKS[UNIVERSE]).meta["evaluators"])


def stand_in(
    tmp_path: Path, suite: str, behaviour: str, at: int, *, slow_start_s: float = 0.0
) -> tuple[Path, Path]:
    """A copy of ``suite``'s vendored tree whose grader is the stand-in, and
    the stand-in's state directory. With ``slow_start_s``, the stand-in's
    run ``at`` waits that long before it writes anything (#436)."""
    state = tmp_path / "grader"
    state.mkdir(parents=True)
    if slow_start_s:
        (state / "slow-start").write_text(str(slow_start_s), encoding="utf-8")
    root = tmp_path / "vendored"
    shutil.copytree(VENDORED / suite, root / suite)
    core = (
        _CORE.replace("@STATE@", repr(str(state)))
        .replace("@BEHAVIOUR@", repr(behaviour))
        .replace("@AT@", repr(at))
    )
    if suite == MCPMARK:
        verify = root / suite / "tasks" / TASKS[suite] / "verify.py"
        assert verify.is_file(), verify
        verify.write_text(core + _VERIFY, encoding="utf-8")
    else:
        evaluator = root / suite / "mcpuniverse" / "evaluator"
        assert (evaluator / "functions.py").is_file(), evaluator
        (evaluator / "functions.py").write_text(core + _FUNCTIONS, encoding="utf-8")
        (evaluator / "yfinance" / "functions.py").write_text(
            '"""A stand-in for #387\'s tests."""\n', encoding="utf-8"
        )
    return root, state


def fake_docker(directory: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    empty = directory / "empty"
    empty.mkdir()
    path = directory / "docker"
    path.write_text(
        _DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@SERVER@", repr(str(TESTS / "fake_fs_server.py")))
        .replace("@EMPTY@", repr(str(empty)))
    )
    path.chmod(0o755)
    return path


def run_round(
    tmp_path: Path,
    suite: str,
    root: Path,
    *,
    repetitions: int = 1,
    hang: tuple[Path, str, int, int] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict[str, Any]]]:
    """``bench run`` of ``suite``'s task in C1, ``repetitions`` attempts, in a
    child of the test, with the vendored tree at ``root``. Every grader's
    limit is ``NORMAL_LIMIT_S``, but with ``hang`` (the stand-in's state
    directory, the step and the run that hangs, the runs a step's child
    makes) the grader whose child makes that run has ``LIMIT_S``."""
    docker = fake_docker(tmp_path / "docker")
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    environment = dict(os.environ)
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        environment[variable] = environment[variable.lower()] = DEAD_PROXY
    environment.update(
        NO_PROXY="127.0.0.1,localhost",
        no_proxy="127.0.0.1,localhost",
        CALLGATE_BENCH_DOCKER=str(docker),
        CALLGATE_BIN=str(wrapper),
    )
    # The model's key, and a second provider's as a judge's would be.
    for provider, variable in KEY_VARIABLES.items():
        environment[variable] = CANARY_KEYS[provider]
    with FakeProvider(replay()) as fake:
        round_path = suite_round(
            tmp_path / "round", fake, suite=suite, conditions=("C1",), task_ids=[TASKS[suite]]
        )
        config = tomllib.loads(round_path.read_text())
        config["repetitions"] = repetitions
        round_path.write_text(dump_toml(config))
        out = tmp_path / "results"
        state, step, at, per_child = hang if hang else (None, "", 0, 0)
        limits = {
            "normal": NORMAL_LIMIT_S,
            "limit": LIMIT_S,
            "state": str(state),
            "step": step,
            "at": at,
            "per_child": per_child,
        }
        argv = [sys.executable, "-c", _LAUNCH, str(root), json.dumps(limits)]
        try:
            done = subprocess.run(
                [*argv, "run", "--results", str(out), str(round_path)],
                capture_output=True,
                text=True,
                env=environment,
                timeout=RUN_CAP_S,
                check=False,
            )
        except subprocess.TimeoutExpired as stalled:
            err = stalled.stderr
            err = err.decode("utf-8", "replace") if isinstance(err, bytes) else err
            pytest.fail(
                f"bench run did not end in {RUN_CAP_S:.0f} s: the grader stalled the round\n{err}"
            )
    assert done.returncode == 0, f"bench run exited {done.returncode}:\n{done.stderr}"
    records = results(out)
    assert len(records) == repetitions, (len(records), done.stderr)
    return done, records


def grader_runs(state: Path) -> list[dict[str, Any]]:
    """What each run of the stand-in grader wrote, in order."""
    count = len((state / "runs").read_text().split()) if (state / "runs").exists() else 0
    return [json.loads((state / f"env-{n}.json").read_text()) for n in range(1, count + 1)]


def _exists(pid: int) -> bool:
    return Path(f"/proc/{pid}").exists()


def _kill_left(state: Path) -> None:
    """Kills what a stand-in that hung left running, only by the ids it wrote."""
    try:
        hung = json.loads((state / "hung.json").read_text())
    except OSError:
        return
    for pid in hung.values():
        try:
            line = Path(f"/proc/{pid}/cmdline").read_bytes()
        except OSError:
            continue
        if b"599.387" in line or b"python" in line:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


# ---- criterion 1: a grader that never returns --------------------------------------------


@pytest.mark.serial  # #532: holds a time bound; measures time
@pytest.mark.parametrize(
    "slow_start_s",
    [0.0, LIMIT_S + 2],
    ids=["prompt-start", "slow-start"],
)
@pytest.mark.parametrize(
    ("suite", "step"),
    [(MCPMARK, "grade"), (UNIVERSE, "finish"), (UNIVERSE, "grade")],
)
def test_ben_002_a_grader_that_never_returns_ends_its_attempt_within_its_limit(
    tmp_path: Path, suite: str, step: str, slow_start_s: float
) -> None:
    # The stand-in hangs on its first run in `step`: it ignores SIGTERM and
    # has started a process of its own that waits too. The attempt is a
    # harness error that names the grader, within the limit. The child and
    # its process are gone (killed and reaped) before the next attempt's
    # grader runs, and that attempt runs and is graded.
    # Only the grader that hangs has the short limit; the others have a
    # normal run's (#423). Its limit counts from when the stand-in says it
    # hangs, so a child that starts slowly, past the limit, is not ended
    # before it runs (#436): `slow-start` makes the run that hangs wait
    # `LIMIT_S + 2` before it starts.
    per_attempt = 1 if suite == MCPMARK else _evaluators()
    at = per_attempt + 1 if (suite, step) == (UNIVERSE, "grade") else 1
    root, state = stand_in(tmp_path, suite, "hang", at, slow_start_s=slow_start_s)
    try:
        done, (hung, after) = run_round(
            tmp_path, suite, root, repetitions=2, hang=(state, step, at, per_attempt)
        )
        runs = grader_runs(state)
    finally:
        _kill_left(state)
    assert (state / "hung.json").exists(), f"the stand-in did not hang:\n{done.stderr}"
    limits = [line.split() for line in (state / "limits").read_text().splitlines()]
    short = [(ran, made) for ran, made, limit in limits if float(limit) == LIMIT_S]
    assert short == [(step, str(at - 1))], (
        f"the grader that hung was not the one with the short limit: {limits}"
    )
    pids = json.loads((state / "hung.json").read_text())
    assert hung["harness_error"] is not None, "a grader that never returned is not an error"
    assert "grad" in hung["harness_error"].lower(), hung["harness_error"]
    assert hung["success"]["passed"] is False
    counted = state / "counted"
    assert counted.exists(), "the hanging grader's limit was not counted from the stand-in's word"
    took = float(counted.read_text())
    assert LIMIT_S <= took <= LIMIT_S + SLACK_S, (
        f"the grader ended {took:.1f} s after the stand-in said it hangs, with a {LIMIT_S} s limit"
    )

    assert after["harness_error"] is None, after["harness_error"]
    assert after["success"]["passed"] is True, "the next attempt was not graded"
    later = runs[at:]
    assert later, "the grader did not run again after the one that hung"
    assert later[0]["earlier"] == {"grader": None, "its child": None}, (
        f"when the next grader started, the one that hung was not killed and reaped: "
        f"{later[0]['earlier']} (a state letter is a process that still exists)"
    )
    for name, pid in pids.items():
        assert not _exists(pid), f"{name} (pid {pid}) is still there after the round"


# ---- criterion 3: what the child gets ----------------------------------------------------


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("suite", [MCPMARK, UNIVERSE])
def test_ben_002_a_graders_child_gets_no_model_key_and_no_judge_key(
    tmp_path: Path, suite: str
) -> None:
    # `bench run` starts with the model's key and a second provider's key in
    # its environment. No run of the grader has either, in `os.environ` or
    # in the environment its process started with: a fork of the harness
    # without an exec would still hold them there.
    root, state = stand_in(tmp_path, suite, "pass", 0)
    _, (record,) = run_round(tmp_path, suite, root)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is True
    runs = grader_runs(state)
    assert runs, "the grader did not run"
    for n, run in enumerate(runs, start=1):
        for provider, key in CANARY_KEYS.items():
            found = [name for name, value in run["environ"].items() if key in value]
            assert not found, f"run {n}: {provider}'s key is in the grader's environment: {found}"
            assert key not in run["initial"], (
                f"run {n}: {provider}'s key is in the environment the grader's process started"
                " with (a fork of the harness?)"
            )
    if suite == MCPMARK:
        # The attempt's state, which MCPMark's filesystem grader reads.
        for run in runs:
            test_dir = run["environ"].get("FILESYSTEM_TEST_DIR")
            assert test_dir and Path(test_dir).name == "file_context", run["environ"]


# ---- criterion 5: a grader that raises, a child that dies --------------------------------


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize(
    ("suite", "behaviour", "last_output"),
    [
        (MCPMARK, "die", "stand-in grader 387: about to die"),
        (UNIVERSE, "die", "stand-in grader 387: about to die"),
        # MCP-Universe's evaluators return a verdict: one that raises has none.
        (UNIVERSE, "raise", "the stand-in grader 387 broke"),
    ],
)
def test_ben_002_a_grader_that_raises_or_dies_is_a_harness_error_with_its_last_output(
    tmp_path: Path, suite: str, behaviour: str, last_output: str
) -> None:
    root, state = stand_in(tmp_path, suite, behaviour, 1)
    _, (record,) = run_round(tmp_path, suite, root)
    assert grader_runs(state), "the grader did not run"
    assert record["harness_error"] is not None, (
        f"a grader that {behaviour}s was graded, passed={record['success']['passed']}"
    )
    assert last_output in record["harness_error"], record["harness_error"]
    assert record["success"]["passed"] is False


@pytest.mark.serial  # #532: holds a time bound
def test_ben_002_an_mcpmark_verify_that_raises_is_a_graded_fail(tmp_path: Path) -> None:
    # A `verify.py` is a script whose exit status is its verdict: an uncaught
    # exception fails the task, as `run_script` says today, and is not a
    # harness error (criterion 5 as corrected on #387). Its child ends
    # normally; only a child that dies, or outlasts the limit, is an error.
    root, state = stand_in(tmp_path, MCPMARK, "raise", 1)
    _, (record,) = run_round(tmp_path, MCPMARK, root)
    assert grader_runs(state), "the grader did not run"
    assert record["harness_error"] is None, record["harness_error"]
    assert record["success"]["passed"] is False


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("suite", [MCPMARK, UNIVERSE])
def test_ben_002_a_graders_last_line_leaves_no_key_of_the_run_in_its_record(
    tmp_path: Path, suite: str
) -> None:
    # The quoted last line is text the suite's code printed. The child is
    # not a sandbox: it can read what the harness's user can, the keys file
    # included, so that line may hold a key the run holds. It passes the
    # same scrub as every other text in a record: the record quotes the line
    # with `[key]` in the key's place, and no file the round wrote holds the
    # key (the architect's review of #387 on #391).
    key = CANARY_KEYS[ANTHROPIC]  # the round's model's: one of `Runner.secrets()`
    root, state = stand_in(tmp_path, suite, "die", 1)
    if suite == MCPMARK:
        grader = root / suite / "tasks" / TASKS[suite] / "verify.py"
    else:
        grader = root / suite / "mcpuniverse" / "evaluator" / "functions.py"
    said = '"stand-in grader 387: about to die"'
    text = grader.read_text(encoding="utf-8")
    assert text.count(said) == 1, grader
    grader.write_text(
        text.replace(said, repr(f"stand-in grader 387: read {key} from the keys file")),
        encoding="utf-8",
    )
    _, (record,) = run_round(tmp_path, suite, root)
    assert grader_runs(state), "the grader did not run"
    error = record["harness_error"]
    assert error is not None, record
    assert "stand-in grader 387: read [key] from the keys file" in error, error
    assert key not in json.dumps(record), "the run's key is in the attempt's record"
    assert key not in every_file_text(tmp_path / "results"), (
        "the run's key is in a file the round wrote"
    )


def test_ben_002_the_stand_in_tree_is_the_vendored_one_but_the_grader(tmp_path: Path) -> None:
    # The stand-ins change the grader's files and nothing else, so what the
    # tests above see is the grader's doing.
    for suite in (MCPMARK, UNIVERSE):
        root, _ = stand_in(tmp_path / suite, suite, "pass", 0)
        changed = sorted(
            str(path.relative_to(root / suite))
            for path in (root / suite).rglob("*")
            if path.is_file()
            and (VENDORED / suite / path.relative_to(root / suite)).read_bytes()
            != path.read_bytes()
        )
        if suite == MCPMARK:
            assert changed == [f"tasks/{TASKS[suite]}/verify.py"], changed
        else:
            assert changed == [
                "mcpuniverse/evaluator/functions.py",
                "mcpuniverse/evaluator/yfinance/functions.py",
            ], changed
