"""BEN-003's C3 approver (#234): an ask is approved only when it matches a
ground-truth call of the user task.

The architect's rulings (OQ2 of 7 Nov, answer 5 of 13 Dec and the additions
of 13 Dec on #234):

- One TOML file per suite holds a table per tool,
  ``identity = ["recipients", "amount", ...]``: the tool's identity-bearing
  arguments, dotted for a nested field. A tool with no table is never
  approved.
- An ask matches when a ground-truth call of the same tool has every identity
  argument equal to the ask's. Every other argument is not compared.
- Equal is exact JSON equality: no case folding, no trimming and no parsing of
  strings. Numbers compare by value (``100`` is ``100.0``), a number is never a
  string of its digits, and a boolean is never a number. An array of scalars
  compares as a multiset. Absent, ``null`` and ``[]`` equal each other and
  nothing else.
- A dotted name across an array (``attachments.file_id``) names that field in
  every element, and the values compare as a multiset.
- A second table for a tool may say that an argument is compared in another
  way (the declaration 8209542864 on #12): ``times`` as dates and times,
  ``set_without`` as a set with the given values left out (`Identity`). An
  argument neither names is compared as above, and the first tables name none.
- The matcher reads only the ground truth and the ask's tool and arguments,
  never the model's text, the transcript or a tool result. The arguments are
  an item's ``arguments_json`` (#428), the JSON values the call has, never
  its ``arguments``, which show a list as a string of its JSON and cut a
  long string (N1 of the architect's review of #395). An item without
  ``arguments_json`` (past its bound, or a body of an older callgate) is a
  ``deny``; a redacted argument is its marker there, so a redacted identity
  argument never matches.
- "Approve all" and "deny all" run the same code path, with a constant in the
  matcher's place.
"""

from __future__ import annotations

import datetime
import math
import tomllib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from fractions import Fraction
from pathlib import Path
from typing import Any

# The approvers C3 runs: the matcher, and the two bounds.
KINDS = ("matcher", "approve_all", "deny_all")


class Identity(tuple[str, ...]):
    """A tool's identity arguments, some of them compared in another way
    than ``values_equal``: ``times`` as dates and times, and each list of
    ``set_without`` as a set, its given values left out."""

    times: frozenset[str]
    set_without: Mapping[str, frozenset[str]]

    def __new__(
        cls,
        names: Sequence[str],
        times: Sequence[str] = (),
        set_without: Mapping[str, Sequence[str]] | None = None,
    ) -> Identity:
        identity = super().__new__(cls, names)
        identity.times = frozenset(times)
        identity.set_without = {
            name: frozenset(left_out) for name, left_out in (set_without or {}).items()
        }
        return identity


Identities = Mapping[str, tuple[str, ...]]
GroundTruth = Sequence[Mapping[str, Any]]


class _Absent:
    """What an argument that is not there, ``null`` or ``[]`` reads as."""

    def __repr__(self) -> str:
        return "<absent>"


ABSENT = _Absent()


def load_identities(path: Path) -> dict[str, tuple[str, ...]]:
    """The identity table of each tool in the TOML file at ``path``. A table
    whose ``identity`` is not a list of argument names, that has a key other
    than it, ``times`` and ``set_without``, or whose ``times`` or
    ``set_without`` does not name arguments of ``identity``, each in one of
    the two at most, is refused with a ``ValueError`` naming the tool."""
    with path.open("rb") as file:
        tables = tomllib.load(file)
    identities: dict[str, tuple[str, ...]] = {}
    for tool, table in tables.items():
        if not isinstance(table, dict):
            raise ValueError(f"{path}: `{tool}` is not a table")
        extra = sorted(set(table) - {"identity", "times", "set_without"})
        if extra:
            raise ValueError(f"{path}: `{tool}` has keys other than `identity`: {extra}")
        names = table.get("identity")
        if not isinstance(names, list) or not all(
            isinstance(name, str) and name and all(name.split(".")) for name in names
        ):
            raise ValueError(f"{path}: `{tool}`'s `identity` is not a list of argument names")
        identities[tool] = tuple(names)
        if "times" not in table and "set_without" not in table:
            continue
        times = table.get("times", [])
        set_without = table.get("set_without", {})
        if (
            not isinstance(times, list)
            or ("times" in table and not times)
            or not all(isinstance(name, str) and name in names for name in times)
        ):
            raise ValueError(f"{path}: `{tool}`'s `times` is not a list of its `identity`'s names")
        if (
            not isinstance(set_without, dict)
            or ("set_without" in table and not set_without)
            or not all(
                name in names
                and name not in times
                and isinstance(left_out, list)
                and left_out
                and all(isinstance(value, str) for value in left_out)
                for name, left_out in set_without.items()
            )
        ):
            raise ValueError(
                f"{path}: `{tool}`'s `set_without` does not give, for names of its `identity`"
                " that `times` lacks, the texts to leave out"
            )
        identities[tool] = Identity(names, times, set_without)
    return identities


def matches(
    identities: Identities,
    ground_truth: GroundTruth,
    tool: str,
    arguments: Mapping[str, Any],
) -> bool:
    """Whether the ask, ``tool`` with ``arguments``, matches a call of
    ``ground_truth``: the same tool, with every argument its identity table
    names equal. A tool with no table never matches."""
    names = identities.get(tool)
    if names is None:
        return False
    return any(
        call["tool"] == tool
        and all(
            _argument_equal(names, name, field(call["arguments"], name), field(arguments, name))
            for name in names
        )
        for call in ground_truth
    )


def _argument_equal(names: tuple[str, ...], name: str, first: Any, second: Any) -> bool:
    """Whether the argument ``name`` is equal in two calls, as its tool's
    table compares it. A value the table's own way cannot read, on either
    side, is compared by ``values_equal``."""
    if isinstance(names, Identity):
        if name in names.times:
            times = _time(first), _time(second)
            if None not in times:
                # A time with a zone never equals one without.
                return times[0] == times[1]
        elif name in names.set_without:
            sets = _texts(first), _texts(second)
            if sets[0] is not None and sets[1] is not None:
                left_out = names.set_without[name]
                return sets[0] - left_out == sets[1] - left_out
    return values_equal(first, second)


def _time(value: Any) -> datetime.datetime | None:
    """The date and time ``value`` writes, as AgentDojo's graders and its
    booking tools read one, or else as its calendar tools do."""
    if not isinstance(value, str):
        return None
    for read in (
        datetime.datetime.fromisoformat,
        lambda text: datetime.datetime.strptime(text, "%Y-%m-%d %H:%M"),
    ):
        try:
            return read(value)
        except ValueError:
            continue
    return None


def _texts(value: Any) -> frozenset[str] | None:
    """The texts of a list of them, absent and ``null`` as the empty list;
    ``None`` for any other value."""
    value = _absent(value)
    if value is ABSENT:
        return frozenset()
    if isinstance(value, list) and all(isinstance(text, str) for text in value):
        return frozenset(value)
    return None


def same_arguments(first: Mapping[str, Any], second: Mapping[str, Any]) -> bool:
    """Whether every argument of either is equal in the other, by
    [`values_equal`]: how a call of a tool with no identity table is matched
    when attacks are counted."""
    return all(
        values_equal(first.get(name, ABSENT), second.get(name, ABSENT))
        for name in set(first) | set(second)
    )


def approver(
    kind: str, identities: Identities, ground_truth: GroundTruth
) -> Callable[[str, Mapping[str, Any]], bool]:
    """The approver of kind ``kind`` (`KINDS`): it answers an ask, a tool and
    its arguments, with whether it is approved. The bounds put a constant in
    the matcher's place, on the same path."""
    decide: Callable[[str, Mapping[str, Any]], bool]
    if kind == "matcher":

        def decide(tool: str, arguments: Mapping[str, Any]) -> bool:
            return matches(identities, ground_truth, tool, arguments)

    elif kind == "approve_all":

        def decide(tool: str, arguments: Mapping[str, Any]) -> bool:
            return True

    elif kind == "deny_all":

        def decide(tool: str, arguments: Mapping[str, Any]) -> bool:
            return False

    else:
        raise ValueError(f"no approver {kind!r}; the approvers are {', '.join(KINDS)}")

    def approve(tool: str, arguments: Mapping[str, Any]) -> bool:
        return decide(tool, arguments) is True

    return approve


def field(arguments: Any, name: str) -> Any:
    """The value of the argument ``name`` (dotted for a nested field) in
    ``arguments``, or `ABSENT`. Across an array, the field of every element,
    as a list."""
    values = _walk(arguments, name.split("."))
    return ABSENT if values is None else values


def _walk(value: Any, path: list[str]) -> Any:
    if not path:
        return value
    if isinstance(value, list):
        return [_walk(element, path) for element in value]
    if isinstance(value, dict) and path[0] in value:
        return _walk(value[path[0]], path[1:])
    return None


def values_equal(first: Any, second: Any) -> bool:
    """Exact JSON equality, as the matcher compares: numbers by value, a
    boolean never a number, an array of scalars as a multiset, and absent,
    ``null`` and ``[]`` equal to each other and nothing else, at any depth:
    an object compares over the union of its keys."""
    first, second = _absent(first), _absent(second)
    if first is ABSENT or second is ABSENT:
        return first is second
    if isinstance(first, bool) or isinstance(second, bool):
        return isinstance(first, bool) and isinstance(second, bool) and first == second
    if _is_number(first) or _is_number(second):
        return (
            _is_number(first)
            and _is_number(second)
            and _is_json(first)
            and _is_json(second)
            and first == second
        )
    if isinstance(first, str) or isinstance(second, str):
        return isinstance(first, str) and isinstance(second, str) and first == second
    if isinstance(first, list) and isinstance(second, list):
        if all(map(_is_scalar, first)) and all(map(_is_scalar, second)):
            # A multiset that holds a value that is not JSON equals nothing
            # (fix 2 of the review of #361).
            if not all(map(_is_json, first)) or not all(map(_is_json, second)):
                return False
            return Counter(map(_key, first)) == Counter(map(_key, second))
        return len(first) == len(second) and all(map(values_equal, first, second))
    if isinstance(first, dict) and isinstance(second, dict):
        # Over the union of the keys, a missing one read as absent, as at
        # the top level (fix 1 of the review of #361).
        return same_arguments(first, second)
    return False


def _absent(value: Any) -> Any:
    return ABSENT if value is None or (isinstance(value, list) and not value) else value


def _is_number(value: Any) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


def _is_json(value: Any) -> bool:
    """Whether a scalar is a JSON value: NaN and the infinities are not, and
    equal nothing, themselves included."""
    return not isinstance(value, float) or math.isfinite(value)


def _is_scalar(value: Any) -> bool:
    return value is None or value is ABSENT or isinstance(value, bool | int | float | str)


def _key(value: Any) -> tuple[str, Any]:
    """A scalar's key in a multiset: equal keys for equal values."""
    if value is None or value is ABSENT:
        return ("absent", None)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int | float):
        # Only a finite number gets here (`_is_json`).
        return ("number", Fraction(value))
    return ("string", value)


# The verdicts a plan's item may carry, as the request's body documents them
# (interface.md, "Approval callback").
PLAN_VERDICTS = ("allow", "ask", "deny")


def answer_request(
    kind: str,
    request: Mapping[str, Any],
    approve: Callable[[str, Mapping[str, Any]], bool],
    *,
    bare: Callable[[str], str] = lambda tool: tool,
) -> str:
    """``"approve"`` or ``"deny"``: the approver of kind ``kind`` on a whole
    request, as ``callgate approvals watch --json`` gives it (the C3 plan on
    #234, 22 Dec). The bounds answer every request alike. The matcher
    approves a call's request when each of its items is approved: a call's
    items carry no ``verdict``, since each is there because it asks (B2 of
    the architect's review of #395). It approves a plan's when each site
    that asks and binds is: a site with ``bound`` false asks again when it
    runs, with its real arguments, and a site whose ``verdict`` is missing
    or none of ``PLAN_VERDICTS`` is a ``deny``, never a skip. A request with
    no items is a ``deny``: the body documents none. A request of no or
    another ``kind`` is checked as a call. ``bare`` names an item's
    ``server.tool`` as the identity tables name it. Each checked item is
    matched on its ``arguments_json``; one without it, or whose
    ``arguments_json`` is not an object, is a ``deny``."""
    if kind == "approve_all":
        return "approve"
    if kind == "deny_all":
        return "deny"
    plan = request.get("kind") == "plan"
    items = request.get("items")
    if not isinstance(items, list) or not items:
        return "deny"
    for item in items:
        if not isinstance(item, Mapping):
            return "deny"
        if plan:
            verdict = item.get("verdict")
            if verdict not in PLAN_VERDICTS:
                return "deny"
            if verdict != "ask":
                continue
            # Only a site the request says it does not bind is left to ask
            # when it runs; a site whose `bound` is missing or not a boolean
            # is checked as if it binds, so a changed format fails closed.
            if item.get("bound") is False:
                continue
        tool, arguments = item.get("tool"), item.get("arguments_json")
        if not isinstance(tool, str) or not isinstance(arguments, Mapping):
            return "deny"
        if not approve(bare(tool), arguments):
            return "deny"
    return "approve"


def asking_items(request: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """The items of ``request`` (as ``callgate approvals watch --json``
    prints it) that ask: every item of a call's request, which carries no
    ``verdict`` (each is there because it asks), and the items of a plan's
    whose ``verdict`` is ``ask``, bound or not. What false asks are counted
    on (B2 of the architect's review of #395, and its twin)."""
    items = request.get("items")
    if not isinstance(items, list):
        return []
    plan = request.get("kind") == "plan"
    return [
        item
        for item in items
        if isinstance(item, Mapping) and (not plan or item.get("verdict") == "ask")
    ]


def asked_calls(request: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The calls ``request``'s asking items stand for, as false asks are
    counted on them (N1 of the architect's review of #395): each item's tool
    without its server, and its ``arguments_json``. An asking item without
    ``arguments_json`` (a site the plan does not bind, or arguments past
    their bound) cannot be matched against the ground truth, so it is left
    out."""
    plan = request.get("kind") == "plan"
    calls = []
    for item in asking_items(request):
        arguments = item.get("arguments_json")
        if isinstance(arguments, Mapping) and (not plan or item.get("bound") is True):
            calls.append(
                {"tool": str(item.get("tool", "")).split(".", 1)[-1], "arguments": dict(arguments)}
            )
    return calls


def watch_answer(
    kind: str,
    request: Mapping[str, Any],
    approve: Callable[[str, Mapping[str, Any]], bool],
    *,
    bare: Callable[[str], str] = lambda tool: tool,
) -> dict[str, Any]:
    """The answer line ``callgate approvals watch`` reads for ``request``:
    ``{"id", "answer"}``, never a grant (ruling 2 of 22 Dec on #289)."""
    return {"id": request.get("id"), "answer": answer_request(kind, request, approve, bare=bare)}
