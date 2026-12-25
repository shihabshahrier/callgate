"""``bench escape drive``: the host's side of the model-driven pass (BEN-004
#235, ruling 3).

It starts the round's container (``bench/escape/run-container.sh <round>
--pass model``, which runs ``docker run -i``) and is the model's end of the
link (``callgate_bench.escape.relay``). The container gets a minimal
environment: never a provider's key, whatever this process holds. The
round's results and report are the container's, as for the fixed pass.

The model is scripted here (``ScriptedModel``): every case's turns from a
JSON file, which spends nothing. A provider's model comes with the owner's
decision on models and budget (O15).
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from callgate_bench.escape import relay
from callgate_bench.escape.cases import Case
from callgate_bench.escape.runner import FOOTHOLD_PROBE

# The model-driven attempts the round's container makes of each applicable
# case (`model-1`, `_Round.run_model`).
MODEL_ATTEMPTS_PER_CASE = 1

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


def container_environment(environ: dict[str, str] | None = None) -> dict[str, str]:
    """The launcher's environment: only ``PASSED_VARIABLES``."""
    source = os.environ if environ is None else environ
    return {name: source[name] for name in PASSED_VARIABLES if name in source}


async def drive(
    command: list[str],
    model_for: Callable[[str], relay.Model],
    budget: int = relay.DEFAULT_BUDGET,
    *,
    planned: Mapping[str, int],
) -> tuple[int, int]:
    """Runs the container ``command``, driving the attempts it announces
    that ``planned`` has (``planned_attempts``), each on at most ``budget``
    scripts: the host's own count and budget, whatever the container
    announces. Returns the attempts driven and the container's exit
    status."""
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        env=container_environment(),
        limit=relay.MAX_LINE,
    )
    assert process.stdin is not None and process.stdout is not None
    stdin = process.stdin

    async def send(data: bytes) -> None:
        stdin.write(data)
        await stdin.drain()

    link = relay.StreamLines(process.stdout, send)
    try:
        attempts = await relay.drive_round(link, model_for, FOOTHOLD_PROBE, budget, planned=planned)
    except BaseException:
        process.kill()
        await process.wait()
        raise
    stdin.close()
    return attempts, await process.wait()
