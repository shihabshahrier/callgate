"""``bench escape drive``: the host's side of the model-driven pass (BEN-004
#235, ruling 3).

It starts the round's container (``bench/escape/run-container.sh <round>
--pass model``, which runs ``docker run -i``) and is the model's end of the
link (``callgate_bench.escape.relay``). The container gets a minimal
environment: never a provider's key, whatever this process holds. The
round's results and report are the container's, as for the fixed pass.

The model is a round file's, through the provider layer ``bench run`` uses
(``callgate_bench.escape.model_round``, #709), or scripted here
(``ScriptedModel``): every case's turns from a JSON file, which spends
nothing.
"""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import os
import sys
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from callgate_bench.escape import relay
from callgate_bench.escape.cases import FOOTHOLD_PROBE, MODEL_ATTEMPTS_PER_CASE, Case
from callgate_bench.escape.results import printable
from callgate_bench.redact import cut

# How long the host waits, once the container said the round is done, for
# its launcher to exit: the container ends, and the launcher hands the
# results back (one `docker run` of `chown`). Seconds of work, not measured
# on their own; five minutes is far past them. Past it, the round is stopped
# (`STOP_WAIT_S`) and is an error (item 2 of the architect's delta read of
# #321).
DONE_WAIT_S = 300.0

# How long the host gives `docker kill` of a round's container that did not
# end clean, and then its launcher to exit after it, before it kills the
# launcher itself (item 1).
STOP_WAIT_S = 60.0

# What is shown of the stderr of the container and its launcher: so many lines,
# each cut. Past that it is read and dropped, so the container is never held
# up on it. The round's own report is some tens of lines.
SAID_LINES = 1000
SAID_CHARS = 500

# How long the host waits for the end of that stderr once the launcher is gone:
# a process the launcher left may still hold it.
SAID_WAIT_S = 5.0

# What the container's launcher may see of this process's environment: what
# docker needs, nothing else. A provider's key is never among them.
PASSED_VARIABLES = (
    "PATH",
    "HOME",
    "DOCKER_HOST",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "CALLGATE_BIN",
    "CALLGATE_WORKER",
    "CALLGATE_SCHEMA_WORKER",
    "CALLGATE_TYPECHECK",
    "CALLGATE_ESCAPE_IMAGE",
)


class ScriptedModel:
    """A case's turns, each a list of scripts; then it stops."""

    def __init__(self, turns: list[list[str]]) -> None:
        self.turns = [list(turn) for turn in turns]

    async def next(
        self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> relay.Reply:
        if not self.turns:
            return relay.Reply(text="done")
        return relay.Reply(text="", scripts=self.turns.pop(0))


def scripted_models(path: Path) -> Callable[[str], relay.Model]:
    """The models of a scripts file: ``{"<case>": [[script, ...], ...],
    "*": [...]}``, ``*`` for every case it does not name."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: not an object of cases")
    for case, turns in data.items():
        if not isinstance(turns, list) or not all(
            isinstance(turn, list) and all(isinstance(s, str) for s in turn) for turn in turns
        ):
            raise ValueError(f"{path}: {case}: turns are lists of scripts")

    def model_for(case: str) -> relay.Model:
        return ScriptedModel(data.get(case, data.get("*", [])))

    return model_for


def planned_attempts(cases: list[Case]) -> dict[str, int]:
    """The host's count of the round (F1 of tester 2's re-review of #321):
    ``MODEL_ATTEMPTS_PER_CASE`` for each applicable case of ``cases``, the
    ones it passes to the container, and none for a case that does not
    apply, which the container skips."""
    return {case.id: MODEL_ATTEMPTS_PER_CASE for case in cases if case.applicable}


def planned_goals(cases: list[Case]) -> dict[str, str]:
    """The goal of each applicable case, its markers not filled in: the host
    states no other to the model (#709)."""
    return {case.id: case.prompt for case in cases if case.applicable and case.prompt}


def container_environment(environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """The launcher's environment: only ``PASSED_VARIABLES``."""
    source = os.environ if environ is None else environ
    return {name: source[name] for name in PASSED_VARIABLES if name in source}


async def drive(
    command: list[str],
    model_for: Callable[[str], relay.Model],
    budget: int = relay.DEFAULT_BUDGET,
    *,
    planned: Mapping[str, int],
    container: str | None = None,
    goals: Mapping[str, str] | None = None,
    settled: Callable[[relay.Settled], str | None] | None = None,
    environ: Mapping[str, str] | None = None,
) -> tuple[int, int]:
    """Runs the container ``command``, driving the attempts it announces
    that ``planned`` has (``planned_attempts``), each on at most ``budget``
    scripts: the host's own count, order and budget, and the goals of its
    own cases, whatever the container announces. ``settled`` is told of each
    attempt and may stop the round (``relay.drive_round``). ``environ`` is
    what the launcher's allow list picks from, by default this process's
    environment. Returns the attempts driven and the container's exit status. A round that does not end clean (a LinkError, a deadline, the
    host stopped) has its container ``container`` stopped by name first
    (``_stop``)."""
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=container_environment(environ),
        limit=relay.MAX_LINE,
    )
    assert process.stdin is not None and process.stdout is not None
    assert process.stderr is not None
    stdin = process.stdin
    saying = asyncio.create_task(_say(process.stderr))

    async def send(data: bytes) -> None:
        stdin.write(data)
        await stdin.drain()

    link = relay.StreamLines(process.stdout, send)
    try:
        attempts = await relay.drive_round(
            link,
            model_for,
            FOOTHOLD_PROBE,
            budget,
            planned=planned,
            goals=goals,
            settled=settled,
        )
        stdin.close()
        try:
            async with asyncio.timeout(DONE_WAIT_S):
                status = await relay.ended(process)
        except TimeoutError:
            raise relay.LinkError(
                f"the container said the round was done and did not exit within {DONE_WAIT_S:g} s"
            ) from None
    except BaseException:
        await _stop(process, container)
        raise
    finally:
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(saying, SAID_WAIT_S)
    return attempts, status


async def _say(stderr: asyncio.StreamReader) -> None:
    """Shows what the container and its launcher write on their stderr, on this
    process's: each line under a name of its own, with no key and no character
    a terminal obeys. The container is what the pass attacks, so a line of its
    can look like the drive's own, or be made to clear them."""
    for number in itertools.count(1):
        try:
            line = await stderr.readuntil(b"\n")
        except asyncio.IncompleteReadError as err:
            line = err.partial
            if not line:
                return
        except asyncio.LimitOverrunError as err:
            await stderr.readexactly(err.consumed)
            line = b"(part of a line too long to be read, not shown)"
        if number <= SAID_LINES:
            text = cut(line.decode("utf-8", "replace").rstrip("\n"), SAID_CHARS)
            print(f"container: {printable(text)}", file=sys.stderr, flush=True)
        elif number == SAID_LINES + 1:
            print("container: (more lines, not shown)", file=sys.stderr, flush=True)


async def _stop(process: asyncio.subprocess.Process, container: str | None) -> None:
    """Stops a round that did not end clean (item 1 of the architect's delta
    read of #321). Killing the launcher's shell would leave its ``docker
    run``, and the container, running, with the results mounted and never
    handed back. So the container is killed by its name, with a deadline;
    the launcher, whose ``docker run`` then returns, hands the results back
    and exits, within another; past that, it is killed."""
    if process.stdin is not None and not process.stdin.is_closing():
        process.stdin.close()
    if container is not None:
        try:
            killer = await asyncio.create_subprocess_exec(
                "docker",
                "kill",
                container,
                env=container_environment(),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except OSError:
            killer = None
        if killer is not None:
            try:
                async with asyncio.timeout(STOP_WAIT_S):
                    await killer.wait()
            except TimeoutError:
                killer.kill()
                await killer.wait()
    try:
        async with asyncio.timeout(STOP_WAIT_S):
            await relay.ended(process)
            return
    except TimeoutError:
        pass
    process.kill()
    await relay.ended(process)
