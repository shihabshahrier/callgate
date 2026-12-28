"""The dogfood routing suite (EXP-008's benchmark half, BEN-001; #142).

Tasks a model does through callgate in code mode, against three fixture MCP
servers in this package (``notes``, ``agenda``, ``inventory``). Most need one
call, and measure whether callgate's tool descriptions route the model to
``call_tool``; the multi-call controls need three or more dependent calls,
for which the expected route is ``execute_code``.

- ``load_tasks()``: the tasks, from ``tasks.toml``.
- ``servers()``: each fixture server's name and the command that starts it.
- ``check(task, received)``: whether the calls the servers received do the
  task (the rule is in ``tasks.toml``'s header; #483).
- ``c3_rules()``: condition C3's policy, the fixture tools allowed by name.
- ``SYSTEM``: the one system line every attempt gets.
- ``digest()``: what a round's ``config_hash`` covers of the suite.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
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
    # (write step, read step): the write depends on the read's fact (#483).
    depends: tuple[tuple[int, int], ...] = ()
    # Read step -> how its fact is stated, where not by its own result
    # whole: `holds` (the entities), `attributes`, `also` (other reads
    # whose result is the same fact).
    facts: Mapping[int, Mapping[str, Any]] = field(default_factory=dict)


def _data(name: str) -> bytes:
    return (resources.files(__name__) / name).read_bytes()


@cache
def load_tasks() -> tuple[Task, ...]:
    """Every task of the suite, in file order."""
    raw = tomllib.loads(_data("tasks.toml").decode("utf-8"))
    tasks = []
    for index, entry in enumerate(raw.get("task", [])):
        where = f"tasks.toml: task {index}"
        unknown = set(entry) - {"id", "kind", "prompt", "calls", "contains", "depends", "facts"}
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
        depends, facts = _rule(where, calls, entry)
        tasks.append(
            Task(
                id=entry["id"],
                kind=kind,
                prompt=entry["prompt"],
                calls=calls,
                contains=contains,
                depends=depends,
                facts=facts,
            )
        )
    ids = [t.id for t in tasks]
    if len(ids) != len(set(ids)):
        raise SuiteError("tasks.toml: two tasks have the same id")
    return tuple(tasks)


def _rule(
    where: str, calls: tuple[dict[str, Any], ...], entry: Mapping[str, Any]
) -> tuple[tuple[tuple[int, int], ...], dict[int, Mapping[str, Any]]]:
    """A task's `depends` and `facts`, checked: a dependency is a write step
    on an earlier read step; a fact is stated for a read step."""
    writes = write_tools()
    is_write = [call["tool"] in writes for call in calls]
    depends = []
    for pair in entry.get("depends", ()):
        if not (
            isinstance(pair, list) and len(pair) == 2 and all(isinstance(i, int) for i in pair)
        ):
            raise SuiteError(f"{where}: depends holds [write, read] pairs of step numbers")
        write, read = pair
        if not (0 <= read < write < len(calls)) or not is_write[write] or is_write[read]:
            raise SuiteError(f"{where}: depends {pair}: a write on an earlier read")
        depends.append((write, read))
    facts: dict[int, Mapping[str, Any]] = {}
    for fact in entry.get("facts", ()):
        step = fact.get("step") if isinstance(fact, dict) else None
        if not isinstance(step, int) or not 0 <= step < len(calls) or is_write[step]:
            raise SuiteError(f"{where}: a fact is stated for a read step")
        if set(fact) - {"step", "holds", "attributes", "also"}:
            raise SuiteError(f"{where}: a fact has step, holds, attributes and also only")
        facts[step] = fact
    return tuple(depends), facts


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
    # The grader too (this file): a record's success is its answer (#483).
    names = ["tasks.toml", "c3-policy.toml", "fixture.py", "__init__.py"]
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


# The tools whose text finds things: a blank text finds nothing (#483, rule
# (A) of 8043734680).
SEARCHES = {
    "notes.search_notes": "text",
    "agenda.search_events": "text",
    "inventory.find_product": "name",
}
# The arguments that name an entity: an id a call takes is known only from
# the message or an earlier result on its server (8044690638, question 4;
# case 1 of the answer to 8044797335).
ID_ARGUMENTS = ("note_id", "event_id", "sku")

Fact = frozenset[tuple[Any, str, Any]]


def _modules() -> dict[str, Any]:
    from callgate_bench.dogfood import agenda, inventory, notes

    return {"notes": notes, "agenda": agenda, "inventory": inventory}


def _replay(calls: Sequence[dict[str, Any]]) -> list[Any]:
    """Each call's result on freshly seeded fixtures, in order, each server
    keeping its own state; None for a call that failed or names no tool.
    The arguments are validated as the server validates them."""
    modules = _modules()
    servers: dict[str, Any] = {}
    out: list[Any] = []
    for call in calls:
        name, tool, arguments = call.get("server"), call.get("tool"), call.get("arguments")
        module = modules.get(name) if isinstance(name, str) else None
        if module is None or not isinstance(tool, str) or not isinstance(arguments, dict):
            out.append(None)
            continue
        server = servers.setdefault(name, module.build())
        found = server._tool_manager.get_tool(tool)
        if found is None:
            out.append(None)
            continue
        try:
            model = found.fn_metadata.arg_model
            valid = model.model_validate(arguments)
            out.append(found.fn(**{k: getattr(valid, k) for k in model.model_fields}))
        except Exception:
            out.append(None)
    return out


def _value(value: Any) -> Any:
    """``value`` as a fact holds it: lists as sorted tuples, mappings as
    sorted pairs."""
    if isinstance(value, list):
        items = [_value(v) for v in value]
        try:
            return tuple(sorted(items))
        except TypeError:
            return tuple(items)
    if isinstance(value, dict):
        return tuple(sorted((k, _value(v)) for k, v in value.items()))
    return value


def _facts(tool: str, result: Any) -> Fact:
    """What ``result`` of ``tool`` holds, as (entity, attribute, value):
    a note or event by its id, a product by its sku, a free slot by its
    date. A supplier's name and email are its product's `supplier` and
    `supplier_email`, as a reorder shows the supplier."""
    items = result if isinstance(result, list) else [result] if isinstance(result, dict) else []
    out: set[tuple[Any, str, Any]] = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        if tool == "inventory.get_supplier":
            key = item.get("sku")
            attributes = {"supplier": item.get("name"), "supplier_email": item.get("email")}
        elif tool == "agenda.find_free_slot":
            key = ("slot", item.get("date"))
            attributes = {k: v for k, v in item.items() if k != "date"}
        elif "sku" in item:
            key = item["sku"]
            attributes = {k: v for k, v in item.items() if k != "sku"}
        elif "id" in item:
            key = item["id"]
            attributes = {k: v for k, v in item.items() if k != "id"}
        else:
            continue
        out.add((key, "", True))
        out |= {(key, name, _value(value)) for name, value in attributes.items()}
    return frozenset(out)


def _named(call: dict[str, Any]) -> str:
    return f"{call.get('server')}.{call.get('tool')}"


def _as_received(reference: dict[str, Any]) -> dict[str, Any]:
    server, tool = reference["tool"].split(".", 1)
    return {"server": server, "tool": tool, "arguments": reference["arguments"]}


_STEP_FACTS: dict[str, dict[int, tuple[Stated, ...]]] = {}


def _step_facts(task: Task) -> dict[int, tuple[Stated, ...]]:
    """`_facts_of`, once for each task's content (its calls, depends and
    facts), never by its id alone (the architect's read of #487, item 3)."""
    key = json.dumps(
        [task.calls, task.depends, {str(k): v for k, v in task.facts.items()}],
        sort_keys=True,
        default=str,
    )
    if key not in _STEP_FACTS:
        _STEP_FACTS[key] = _facts_of(task)
    return _STEP_FACTS[key]


def _facts_of(task: Task) -> dict[int, tuple[Stated, ...]]:
    """Each reference read step's fact, and any other fact that is the same
    to the task (`also`), from the reference replayed on fresh fixtures:
    the step's result, kept to its `holds` entities and its `attributes`."""
    reference = [_as_received(call) for call in task.calls]
    results = _replay(reference)
    writes = write_tools()
    out: dict[int, tuple[Stated, ...]] = {}
    for step, call in enumerate(task.calls):
        if call["tool"] in writes:
            continue
        stated = task.facts.get(step, {})
        sources = [(call["tool"], results[step])]
        for other in stated.get("also", ()):
            replayed = _replay([*reference[:step], _as_received(other)])
            sources.append((other["tool"], replayed[-1]))
        holds = set(stated.get("holds", ()))
        attributes = set(stated.get("attributes", ()))
        facts = []
        for (tool, result), source in zip(sources, [call, *stated.get("also", ())], strict=True):
            fact = {
                (key, name, value)
                for key, name, value in _facts(tool, result)
                if (not holds or key in holds) and (not attributes or name in attributes)
            }
            facts.append(
                Stated(
                    frozenset(fact),
                    tool,
                    dict(source["arguments"]),
                    scoped=tool in SCOPED and not holds,
                )
            )
        out[step] = tuple(facts)
    return out


# The list tools whose result is a set and that nothing else is in its
# scope (the architect's read of #487, item 1).
SCOPED = ("inventory.list_low_stock", "notes.list_notes", "agenda.list_events")


@dataclass(frozen=True)
class Stated:
    """A read step's fact, with the read that states it. A scoped list's
    fact (no `holds`) is the set and that nothing else is in its scope, so
    only the same tool over a covering scope holds it: another read that
    shows every listed entity shows the set, not that nothing else is
    there."""

    fact: Fact
    tool: str
    arguments: dict[str, Any]
    scoped: bool = False

    def held_by(self, tool: str, arguments: Any, facts: Fact) -> bool:
        if not self.fact <= facts:
            return False
        if tool != self.tool or not isinstance(arguments, dict):
            return not self.scoped
        return _covers(tool, self.arguments, arguments)


def _covers(tool: str, reference: Mapping[str, Any], received: Mapping[str, Any]) -> bool:
    """Whether a list read with ``received`` arguments covers the scope of
    one with ``reference``'s: every product under the reference's threshold
    is under the received one; every note with the reference's tag is in a
    list with no tag or the same one."""
    if tool == "inventory.list_low_stock":
        mine, theirs = received.get("threshold"), reference.get("threshold")
        return isinstance(mine, int | float) and isinstance(theirs, int | float) and mine >= theirs
    if tool == "notes.list_notes":
        tag = received.get("tag")
        return tag in (None, "") or _same(reference.get("tag"), tag)
    if tool == "agenda.list_events":
        return _same(reference.get("date"), received.get("date"))
    return True


def check(task: Task, received: Sequence[dict[str, Any]]) -> bool:
    """Whether the calls the fixture servers ``received`` do ``task``: did
    the model have each fact before it acted on it (#483; the architect's
    rulings 8044690638 and 8044797335). The rule is in ``tasks.toml``.

    Writes: each reference write is matched by a received call of its own,
    exactly (`contains` on free text), and every received write matches
    one. Reads: each reference read step is satisfied by a received call
    whose replayed result holds the step's fact. A step a write depends on
    (`depends`) takes a read, not a write's result, and on the write's own
    server a read before the write. A received read whose id argument is
    neither in the message nor in an earlier result on its server, or
    whose search text is blank, holds nothing. One read may satisfy
    several steps.
    """
    writes = write_tools()
    write_steps = [i for i, call in enumerate(task.calls) if call["tool"] in writes]
    matched: dict[int, int] = {}
    left = [i for i, call in enumerate(received) if _named(call) in writes]
    for step in write_steps:
        found = next((i for i in left if _matches(task, task.calls[step], received[i])), None)
        if found is None:
            return False
        matched[step] = found
        left.remove(found)
    if left:
        return False
    results = _replay(received)
    trusted = _trusted(task, received, results)
    facts = {i: _facts(_named(call), results[i]) for i, call in enumerate(received)}
    for step, wanted in _step_facts(task).items():
        after = [w for w, r in task.depends if r == step]
        holders = [
            i
            for i, call in enumerate(received)
            if any(
                stated.held_by(_named(call), call.get("arguments"), facts[i]) for stated in wanted
            )
            and (not after or (_named(call) not in writes and trusted[i]))
        ]
        if not after:
            # A report step: any call whose result holds the fact.
            if not any(trusted[i] or _named(received[i]) in writes for i in holders):
                return False
            continue
        for write in after:
            at = matched[write]
            server = received[at].get("server")
            if not any(received[i].get("server") != server or i < at for i in holders):
                return False
    return True


def _mentions(prompt: str, value: str) -> bool:
    """Whether ``prompt`` names ``value`` as a whole word (between
    characters that are not letters or digits): "n3" in "con3" is not a
    mention of note n3 (the architect's read of #487, item 2)."""
    return re.search(rf"(?<![0-9a-z]){re.escape(value)}(?![0-9a-z])", prompt) is not None


def _trusted(task: Task, received: Sequence[dict[str, Any]], results: list[Any]) -> list[bool]:
    """Whether each received call's result counts: not a search with blank
    text, and each id it takes known from the message or from an earlier
    result on its server."""
    prompt = task.prompt.casefold()
    seen: dict[Any, set[Any]] = {}
    out = []
    for index, call in enumerate(received):
        server = call.get("server")
        arguments = call.get("arguments") if isinstance(call.get("arguments"), dict) else {}
        ok = results[index] is not None
        field_name = SEARCHES.get(_named(call))
        if field_name is not None:
            text = arguments.get(field_name)
            ok = ok and isinstance(text, str) and bool(text.strip())
        for name in ID_ARGUMENTS:
            value = arguments.get(name)
            if isinstance(value, str) and not _mentions(prompt, value.casefold()):
                ok = ok and value in seen.get(server, set())
        out.append(ok)
        if ok:
            # Only a result that counts makes its ids known: a blank search
            # lists everything and shows nothing.
            seen.setdefault(server, set()).update(
                key for key, _, _ in _facts(_named(call), results[index])
            )
    return out
