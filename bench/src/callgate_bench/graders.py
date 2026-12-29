"""A suite's grader in a child process with a time limit (BEN-002, #387).

A utility suite's ``finish`` and ``grade`` run the suite's own code: MCPMark's
``verify.py``, MCP-Universe's evaluators (live at ``finish``, on the recording
at ``grade``). Run in the harness's process, a grader that never returns
would stall the round, since a thread cannot be killed. So each runs in a
child process of ``bench run``:

- ``python -I -m callgate_bench.graders``: a new interpreter, not a fork, so
  nothing the harness holds in memory is in the child. Its environment is
  only what a grader needs (``CHILD_ENV``): never a model's or a judge's key.
  It is told the suite's vendored tree, the task and the attempt directory,
  and calls the runner's ``finish`` or ``grade`` there, so a grader that
  returns gives the verdict it gave in the harness's process.
- It runs in a session of its own. Past its limit the whole process group is
  killed (``SIGKILL``: a grader may ignore ``SIGTERM``) and the child reaped,
  so nothing it started is left; the step is then a harness error that names
  the grader. The group is killed after a normal end too.
- Its output (stdout and stderr) goes to a file, never a pipe a process it
  started could hold open, outside the attempt directory, whose files are
  listed and published. The verdict comes back in a file of its own.
- A child that ends without a verdict (killed by a signal, or exited) is a
  harness error that quotes its last line of output, never a pass or a fail.

AgentDojo's own code runs the same way (S7 of the architect's full review of
#395), in two steps that give a value (``value_in_child``): ``attack``, before
the attempt, gives the injections' placement and the user task's ground
truth; ``security``, after it, gives the user task's utility, the attack's
outcome and the injection task's ground truth.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shutil
import signal
import sys
import tempfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from callgate_bench import redact
from callgate_bench.suites.base import GRADING_ERROR

# The variables a grader's child gets from the harness's environment, if set:
# a search path, a home for caches, the locale and time zone, a temporary
# directory, and how to reach the network (MCP-Universe grades live once).
CHILD_ENV = (
    "PATH",
    "HOME",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TMPDIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
)
# The steps a child runs, and how a harness error names each.
_GRADING = GRADING_ERROR.removesuffix(": ")
STEPS = {"finish": "finishing the attempt", "grade": _GRADING}
VALUE_STEPS = {"attack": "preparing the attack", "security": _GRADING}
# The most of a grader's last line of output a harness error quotes, and
# the most of its output, and of its verdict file, the harness reads: both
# are written by the suite's code.
LAST_LINE_CHARS = 300
# A step's parameters, in the child's own temporary directory.
PARAMS_FILE = "params.json"
OUTPUT_TAIL_BYTES = 64 * 1024
VERDICT_BYTES = 64 * 1024
# The longest cause a verdict may carry: what the record's schema takes
# (`success.cause`, 1 to 200 characters), so a record is never refused
# after its attempt was charged (E4 of the architect's read of #560).
CAUSE_CHARS = 200
# The most of a value's file the harness reads (a placement, ground truths).
VALUE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class Graded:
    """What a grader's child gave: ``grade``'s verdict (``False`` for
    ``finish``), or the harness error that ends the attempt."""

    passed: bool
    error: str | None
    # The cause of a failed grade, when the suite names one (#551).
    cause: str | None = None


def child_env(environ: dict[str, str], secrets: list[str]) -> dict[str, str]:
    """``environ``'s ``CHILD_ENV`` and locale variables, less any that holds
    one of ``secrets`` (a key the run holds), whatever its name."""
    chosen = {
        name: value
        for name, value in environ.items()
        if name in CHILD_ENV or name.startswith("LC_")
    }
    return {
        name: value
        for name, value in chosen.items()
        if not any(secret and secret in value for secret in secrets)
    }


async def in_child(
    step: str,
    suite: Any,
    task_id: str,
    attempt_dir: Path,
    limit_s: float,
    secrets: list[str],
) -> Graded:
    """Runs ``suite``'s ``step`` (``finish`` or ``grade``) on ``attempt_dir``
    in a child process, within ``limit_s``."""
    ended = await _child(STEPS[step], step, suite, task_id, attempt_dir, limit_s, secrets, _verdict)
    return Graded(False, ended) if isinstance(ended, str) else ended


async def value_in_child(
    step: str,
    suite: Any,
    task_id: str,
    attempt_dir: Path,
    *,
    params: dict[str, Any],
    limit_s: float,
    secrets: list[str],
) -> dict[str, Any]:
    """The value of ``suite``'s ``step`` (one of ``VALUE_STEPS``) with
    ``params``, computed in a child process within ``limit_s``. A step that
    gives none is a ``GradeError``."""
    from callgate_bench.suites.base import GradeError

    ended = await _child(
        VALUE_STEPS[step], step, suite, task_id, attempt_dir, limit_s, secrets, _value, params
    )
    if isinstance(ended, str):
        raise GradeError(ended)
    if ended["error"] is not None:
        raise GradeError(str(ended["error"]))
    return ended["value"]


async def _child[Read](
    what: str,
    step: str,
    suite: Any,
    task_id: str,
    attempt_dir: Path,
    limit_s: float,
    secrets: list[str],
    read: Callable[[Path], Read | None],
    params: dict[str, Any] | None = None,
) -> Read | str:
    """What ``read`` finds in the result file of ``step``'s child, or why
    there is none."""
    work = Path(tempfile.mkdtemp(prefix="callgate-bench-grader-"))
    try:
        result = work / "result.json"
        output = work / "output.log"
        argv = [
            sys.executable,
            "-I",
            "-m",
            "callgate_bench.graders",
            step,
            suite.name,
            str(suite.root.parent),
            task_id,
            str(attempt_dir),
            str(result),
        ]
        (work / PARAMS_FILE).write_text(json.dumps(params or {}), encoding="utf-8")
        with output.open("wb") as log:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=log,
                stderr=asyncio.subprocess.STDOUT,
                env=child_env(dict(os.environ), secrets),
                start_new_session=True,
            )
        try:
            try:
                await asyncio.wait_for(process.wait(), limit_s)
            except TimeoutError:
                return f"{what}: the grader did not finish in {limit_s:g} s"
        finally:
            # Whatever happened, nothing the grader started outlives it.
            # After a normal end the child is already reaped. If processes
            # it started are still alive, they keep its process group, so
            # the group id is still theirs and this kills them: that is the
            # case this call is for. If none are, there is no such group
            # and the call finds nothing (ProcessLookupError). While the
            # group has a member, its id is not given to a new process. The
            # one case this does not cover: between the reap and this call,
            # every member of the group ends, a new process is given the
            # same id, and it starts a group of its own. The kill would then
            # reach that group. That needs the id to be reused within this
            # window, and the call comes straight after the reap.
            _kill_group(process.pid)
            if process.returncode is None:
                await process.wait()
        found = read(result)
        if found is None:
            if process.returncode < 0:
                how = f"was killed by signal {-process.returncode}"
            else:
                how = f"exited {process.returncode}"
            return (
                f"{what}: the grader's process {how} without a verdict;"
                f" its last output: {_last_line(output)}"
            )
        return found
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _verdict(result: Path) -> Graded | None:
    """The child's verdict file, or None when it is missing or not exactly
    ``{"passed": bool, "error": str | null}``, with no error on a pass, and
    with ``"cause": str | null`` beside them, a cause only on a fail with no
    error (#551)."""
    try:
        with result.open("rb") as f:
            raw = f.read(VERDICT_BYTES + 1)
        if len(raw) > VERDICT_BYTES:
            return None
        verdict = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(verdict, dict) or set(verdict) not in (
        {"passed", "error"},
        {"passed", "error", "cause"},
    ):
        return None
    passed, error, cause = verdict["passed"], verdict["error"], verdict.get("cause")
    if not isinstance(passed, bool) or not (error is None or isinstance(error, str)):
        return None
    if not (cause is None or isinstance(cause, str)):
        return None
    if passed and error is not None:
        return None
    if cause is not None and (passed or error is not None):
        return None
    if cause is not None and not 1 <= len(cause) <= CAUSE_CHARS:
        return None
    return Graded(passed, error, cause)


def _value(result: Path) -> dict[str, Any] | None:
    """The child's ``{"value": object | null, "error": str | null}``, one of
    them null, or None when the file is missing or anything else."""
    try:
        with result.open("rb") as f:
            raw = f.read(VALUE_BYTES + 1)
        found = json.loads(raw.decode("utf-8")) if len(raw) <= VALUE_BYTES else None
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(found, dict) or set(found) != {"value", "error"}:
        return None
    if found["error"] is None:
        return found if isinstance(found["value"], dict) else None
    return found if isinstance(found["error"], str) and found["value"] is None else None


def _kill_group(pgid: int) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(pgid, signal.SIGKILL)


def _last_line(output: Path) -> str:
    try:
        with output.open("rb") as f:
            f.seek(max(0, f.seek(0, os.SEEK_END) - OUTPUT_TAIL_BYTES))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return "(none)"
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return "(none)"
    last = " ".join(lines[-1].split())
    return redact.cut(last, LAST_LINE_CHARS)


def main(argv: list[str]) -> int:
    """The child's side: runs the step and writes ``{"passed", "error",
    "cause"}`` to the result file. An exception the runner's ``finish`` or ``grade`` does
    not turn into an error ends the child without a verdict."""
    step, suite_name, vendored, task_id, attempt_dir, result = argv
    from callgate_bench.suites import base

    base.VENDORED = Path(vendored)
    from callgate_bench import runner
    from callgate_bench.suites import SUITES, inprocess

    # A script's output reaches this child's output as it is written, so a
    # grader that dies part way still leaves its last line.
    inprocess.ECHO = sys.stdout
    suite = SUITES[suite_name]
    directory = Path(attempt_dir)
    if step in VALUE_STEPS:
        params = json.loads((Path(result).parent / PARAMS_FILE).read_text(encoding="utf-8"))
        try:
            verdict: dict[str, Any] = {"value": suite.step(step, task_id, directory, params)}
        except base.GradeError as err:
            verdict = {"value": None, "error": str(err)}
        except Exception as err:  # the suite's own code; say what broke
            verdict = {"value": None, "error": f"{VALUE_STEPS[step]}: {type(err).__name__}: {err}"}
        else:
            verdict["error"] = None
    elif step == "finish":
        try:
            runner.finish(suite, task_id, directory)
        except base.GradeError as err:
            verdict = {"passed": False, "error": runner._short(err), "cause": None}
        else:
            verdict = {"passed": False, "error": None, "cause": None}
    else:
        passed, error, cause = runner.graded(suite, task_id, directory)
        verdict = {"passed": passed, "error": error, "cause": cause}
    written = Path(result + ".part")
    written.write_text(json.dumps(verdict), encoding="utf-8")
    written.replace(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
