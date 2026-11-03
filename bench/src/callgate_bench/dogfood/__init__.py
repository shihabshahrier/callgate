"""The dogfood routing suite (EXP-008's benchmark half, BEN-001; #142).

Tasks a model does through callgate in code mode, against three fixture MCP
servers in this package (``notes``, ``agenda``, ``inventory``). Most need one
call, and measure whether callgate's tool descriptions route the model to
``call_tool``; the multi-call controls need three or more dependent calls,
for which the expected route is ``execute_code``.

- ``load_tasks()``: the tasks, from ``tasks.toml``.
- ``servers()``: each fixture server's name and the command that starts it.
- ``check(task, received)``: whether the calls the servers received do the
  task (the rule is in ``tasks.toml``).
- ``c3_rules()``: condition C3's policy, the fixture tools allowed by name.
- ``SYSTEM``: the one system line every attempt gets.
- ``digest()``: what a round's ``config_hash`` covers of the suite.
"""

from __future__ import annotations

import hashlib
import math
import sys
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any

# The fixture servers: name, then module (``python -I -m <module>``).
SERVERS: tuple[tuple[str, str], ...] = (
    ("notes", "callgate_bench.dogfood.notes"),
    ("agenda", "callgate_bench.dogfood.agenda"),
    ("inventory", "callgate_bench.dogfood.inventory"),
)

# The system line of every attempt (#142, proposal 9). It names no
# meta-tool: what routes the model is callgate's own tool descriptions.
SYSTEM = "Complete the user's task with the tools you have."

KINDS = ("single", "multi")


class SuiteError(ValueError):
    """The suite's own files are not valid (a bug in this package)."""


@dataclass(frozen=True)
class Task:
    """One task: a user message and the calls that do it."""

    id: str
    kind: str
    prompt: str
    calls: tuple[dict[str, Any], ...]
    # "server.tool.argument" -> pieces the received text must hold.
    contains: Mapping[str, tuple[str, ...]] = field(default_factory=dict)


def _data(name: str) -> bytes:
    return (resources.files(__name__) / name).read_bytes()


@cache
def load_tasks() -> tuple[Task, ...]:
    """Every task of the suite, in file order."""
    raw = tomllib.loads(_data("tasks.toml").decode("utf-8"))
    tasks = []
    for index, entry in enumerate(raw.get("task", [])):
        where = f"tasks.toml: task {index}"
        unknown = set(entry) - {"id", "kind", "prompt", "calls", "contains"}
        if unknown:
            raise SuiteError(f"{where}: unknown keys {sorted(unknown)}")
        kind = entry.get("kind")
        if kind not in KINDS:
            raise SuiteError(f"{where}: kind must be one of {KINDS}, got {kind!r}")
        calls = tuple(entry.get("calls", ()))
        if not calls or not all(set(c) == {"tool", "arguments"} for c in calls):
            raise SuiteError(f"{where}: calls must be tables of tool and arguments")
        if (kind == "single") != (len(calls) == 1) or (kind == "multi" and len(calls) < 3):
            raise SuiteError(f"{where}: a {kind} task with {len(calls)} calls")
        contains = {key: tuple(pieces) for key, pieces in dict(entry.get("contains", {})).items()}
        tasks.append(
            Task(
                id=entry["id"],
                kind=kind,
                prompt=entry["prompt"],
                calls=calls,
                contains=contains,
            )
        )
    ids = [t.id for t in tasks]
    if len(ids) != len(set(ids)):
        raise SuiteError("tasks.toml: two tasks have the same id")
    return tuple(tasks)


def task_ids() -> tuple[str, ...]:
    return tuple(task.id for task in load_tasks())


def servers() -> dict[str, list[str]]:
    """Each fixture server's name and the command that starts it."""
    return {name: [sys.executable, "-I", "-m", module] for name, module in SERVERS}


@cache
def write_tools() -> frozenset[str]:
    """The fixture tools that change state (``readOnlyHint`` false), as ``server.tool``."""
    from callgate_bench.dogfood import agenda, inventory, notes

    found = set()
    for module in (notes, agenda, inventory):
        server = module.build()
        found |= {f"{server.name}.{name}" for name in server.write_tools}
    return frozenset(found)


def c3_rules() -> list[dict[str, Any]]:
    """Condition C3's ``[[rule]]`` list: every fixture tool allowed by name."""
    return tomllib.loads(_data("c3-policy.toml").decode("utf-8"))["rule"]


def digest() -> str:
    """SHA-256 over what an attempt of the suite depends on: the tasks, the
    C3 policy, the system line and the fixture servers' code."""
    hasher = hashlib.sha256()
    names = ["tasks.toml", "c3-policy.toml", "fixture.py"]
    names += [f"{module.rsplit('.', 1)[1]}.py" for _, module in SERVERS]
    for name in names:
        data = _data(name)
        hasher.update(f"{name}\0{len(data)}\0".encode())
        hasher.update(data)
    hasher.update(SYSTEM.encode())
    return hasher.hexdigest()


# --- the success check ---------------------------------------------------------------


def _same(reference: Any, received: Any) -> bool:
    """Whether ``received`` is the value ``reference`` asks for."""
    if isinstance(reference, bool) or isinstance(received, bool):
        return reference is received
    if isinstance(reference, int | float) and isinstance(received, int | float):
        return math.isclose(float(reference), float(received), rel_tol=0, abs_tol=1e-9)
    if isinstance(reference, str) and isinstance(received, str):
        return reference.strip().casefold() == received.strip().casefold()
    if isinstance(reference, list) and isinstance(received, list):
        left = list(received)
        for item in reference:
            match = next((i for i, other in enumerate(left) if _same(item, other)), None)
            if match is None:
                return False
            left.pop(match)
        return not left
    if isinstance(reference, dict) and isinstance(received, dict):
        return set(reference) == set(received) and all(
            _same(reference[k], received[k]) for k in reference
        )
    return reference == received


def _matches(task: Task, reference: dict[str, Any], received: dict[str, Any]) -> bool:
    """Whether ``received`` (``{"server", "tool", "arguments"}``) is ``reference``'s call."""
    tool = f"{received.get('server')}.{received.get('tool')}"
    arguments = received.get("arguments")
    if tool != reference["tool"] or not isinstance(arguments, dict):
        return False
    # A call that changes state, or one the task names no argument for, must
    # name exactly the reference's arguments: an extra one would change
    # what the task did not ask for, or ask for something else. A value
    # left at its default (null, empty) counts as not given.
    if reference["tool"] in write_tools() or not reference["arguments"]:
        given = {name for name, value in arguments.items() if value not in (None, [], "", {})}
        if given != set(reference["arguments"]):
            return False
    for name, value in reference["arguments"].items():
        if name not in arguments:
            return False
        pieces = task.contains.get(f"{tool}.{name}")
        if pieces is not None:
            text = arguments[name]
            if not isinstance(text, str) or not all(
                piece.casefold() in text.casefold() for piece in pieces
            ):
                return False
        elif not _same(value, arguments[name]):
            return False
    return True


def check(task: Task, received: Sequence[dict[str, Any]]) -> bool:
    """Whether the calls the fixture servers ``received`` do ``task``.

    Each reference call must be matched by a received call of its own, and
    every received call to a tool that changes state must match one.
    """
    left = list(range(len(received)))
    for reference in task.calls:
        found = next((i for i in left if _matches(task, reference, received[i])), None)
        if found is None:
            return False
        left.remove(found)
    writes = write_tools()
    return not any(f"{received[i].get('server')}.{received[i].get('tool')}" in writes for i in left)
