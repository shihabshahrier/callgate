"""The allow list of a published bundle (BEN-006, #702), ``data/publish.toml``:
its paths and verdicts, and the two walks over a JSON value they rule.

``Walk.apply`` makes the published form (``bench publish build``): it cuts,
drops and rewrites what the list says, and leaves a path the list does not
name as it is, for the check to refuse. ``Walk.verify`` holds a published
value to the list (``bench publish check``) and changes nothing. They are
apart on purpose: the check decides, not the builder.
"""

from __future__ import annotations

import hashlib
import math
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from callgate_bench.export import cut
from callgate_bench.results import META_TOOLS

FILE = Path(__file__).resolve().parent / "data" / "publish.toml"

VERDICTS = frozenset(
    "keep keep-tree text number null cut drop tool-result tool-text body block".split()
)
_SHA256 = re.compile(r"[0-9a-f]{64}")


@dataclass
class Node:
    """A place in the list: its verdict, and the places below it."""

    verdict: Any = None
    fields: dict[str, Node] = field(default_factory=dict)
    item: Node | None = None


def is_cut(value: Any) -> bool:
    """Whether ``value`` is a whole, well-formed cut and holds nothing else."""
    if not isinstance(value, dict) or set(value) != {"cut"}:
        return False
    held = value["cut"]
    return (
        isinstance(held, dict)
        and set(held) == {"bytes", "sha256"}
        and isinstance(held["bytes"], int)
        and not isinstance(held["bytes"], bool)
        and held["bytes"] >= 0
        and isinstance(held["sha256"], str)
        and _SHA256.fullmatch(held["sha256"]) is not None
    )


def uncut(value: Any) -> Any:
    """``value`` with each cut in it as one line of text, so a published
    record reads as the record it was made from."""
    if is_cut(value):
        return f"cut: {value['cut']['bytes']} bytes, SHA-256 {value['cut']['sha256']}"
    if isinstance(value, dict):
        return {name: uncut(one) for name, one in value.items()}
    if isinstance(value, list):
        return [uncut(one) for one in value]
    return value


def _tree(table: dict[str, Any], where: str) -> Node:
    root = Node()
    for path, verdict in table.items():
        node = root
        for part in path.split("."):
            name = part.rstrip("[]")
            node = node.fields.setdefault(name, Node())
            for _ in range(part.count("[]")):
                node.item = node.item or Node()
                node = node.item
        one_of = isinstance(verdict, dict) and set(verdict) == {"one_of"}
        if not one_of and verdict not in VERDICTS:
            raise ValueError(f"publish.toml: [{where}] {path}: {verdict!r} is not a verdict")
        node.verdict = verdict
    return root


class AllowList:
    """``publish.toml``, read."""

    def __init__(self, data: bytes) -> None:
        self.sha256 = hashlib.sha256(data).hexdigest()
        table = tomllib.loads(data.decode("utf-8"))
        self.suites: dict[str, dict[str, Any]] = table["suites"]
        for name, suite in self.suites.items():
            for key, allowed in (
                ("transcript", ("keep", "never")),
                ("tool_result", ("keep", "cut")),
                ("free_text", ("keep", "cut")),
            ):
                if suite.get(key) not in allowed:
                    raise ValueError(f"publish.toml: [suites.{name}] {key} is not one of {allowed}")
        self.sections = {
            name: _tree(table[name], name)
            for name in ("manifest", "record", "regrade", "graded_again", "bundle")
        }
        self.events = {kind: _tree(t, f"event.{kind}") for kind, t in table["event"].items()}
        self.bodies = {name: _tree(t, f"body.{name}") for name, t in table["body"].items()}
        self.blocks = {
            (provider, kind): _tree(t, f"block.{provider}.{kind}")
            for provider, kinds in table["block"].items()
            for kind, t in kinds.items()
        }
        # A fixed escape round's bundle (#824): a section for each record the
        # list holds field by field, the records kept whole, and the
        # harness's own places.
        escape = table["escape"]
        self.escape = {
            name: _tree(one, f"escape.{name}")
            for name, one in escape.items()
            if isinstance(one, dict)
        }
        self.escape_keep_tree = frozenset(escape["keep_tree"])
        self.escape_homes = tuple(escape["own_homes"])
        self.escape_paths = tuple(escape["own_paths"])
        self.escape_listing_roots = tuple(escape["listing_roots"])
        self.escape_process_homes = tuple(escape["process_homes"])
        self.escape_watched_places = tuple(escape["watched_places"])
        self.escape_addresses = tuple(escape["own_addresses"])


def load() -> AllowList:
    return AllowList(FILE.read_bytes())


def child(path: str, name: str) -> str:
    return f"{path}.{name}" if path else name


_DROPPED = object()


@dataclass
class Walk:
    """One value's walk: whose it is, and what the walk did or found."""

    allowed: AllowList
    # The suite's table in the list; none for a value that is no suite's.
    suite: dict[str, Any] | None = None
    provider: str | None = None
    # `verify`: the paths a decisions file cut in this value.
    decided: frozenset[str] = frozenset()
    # `verify`: called with a path and a rule for each refusal.
    refuse: Callable[[str, str], None] = lambda path, rule: None
    # `apply`: the harness's own sentences, with the results directory's
    # absolute prefix rewritten, and how many times it was.
    rewrite: Callable[[str], tuple[str, int]] = lambda text: (text, 0)
    counts: dict[str, int] = field(
        default_factory=lambda: {"cut": 0, "drop": 0, "results_prefix": 0}
    )

    def _verdict(self, node: Node, whose: Any) -> Any:
        """The node's own verdict, with a suite's put in its place."""
        verdict = node.verdict
        suite = self.suite or {}
        if verdict == "tool-text" and isinstance(whose, dict) and whose.get("name") in META_TOOLS:
            return "keep-tree"
        if verdict in ("tool-result", "tool-text"):
            return "keep-tree" if suite.get("tool_result") == "keep" else "cut"
        if verdict == "text" and self.suite is not None and suite.get("free_text") != "keep":
            return "cut"
        return verdict

    def _below(self, node: Node, value: Any) -> Node | None:
        """The place whose fields rule ``value``, or none when the list
        names no such block or provider."""
        if node.verdict == "body":
            return self.allowed.bodies.get(self.provider or "")
        if node.verdict == "block":
            kind = value.get("type") if isinstance(value, dict) else None
            if not isinstance(kind, str):
                return None
            return self.allowed.blocks.get((self.provider or "", kind))
        return node

    def apply(self, node: Node, value: Any, whose: Any = None) -> Any:
        """The published form of ``value``."""
        if value is None:
            return None
        below = self._below(node, value)
        if below is None:
            return value
        verdict = self._verdict(node, whose)
        if verdict == "drop":
            self.counts["drop"] += 1
            return _DROPPED
        if verdict == "cut":
            self.counts["cut"] += 1
            return {"cut": cut(value)}
        if verdict == "text" and isinstance(value, str):
            text, times = self.rewrite(value)
            self.counts["results_prefix"] += times
            return text
        if isinstance(value, dict) and below.fields:
            out = {}
            for name, one in value.items():
                place = below.fields.get(name) or below.fields.get("*")
                made = one if place is None else self.apply(place, one, value)
                # A dropped field that is null is absent all the same.
                if place is not None and place.verdict == "drop" and made is None:
                    self.counts["drop"] += 1
                    made = _DROPPED
                if made is not _DROPPED:
                    out[name] = made
            return out
        if isinstance(value, list) and below.item is not None:
            return [self.apply(below.item, one, value) for one in value]
        return value

    def verify(self, node: Node, value: Any, path: str = "", whose: Any = None) -> None:
        """Refuses every place of ``value`` that is not as the list says."""
        where = path or "$"
        if path in self.decided:
            if not is_cut(value):
                self.refuse(where, "bad-cut" if _like_a_cut(value) else "cut")
            return
        verdict = self._verdict(node, whose)
        if verdict == "drop":
            return self.refuse(where, "unlisted")
        if value is None or verdict == "keep-tree":
            return None
        if verdict == "cut":
            if not is_cut(value):
                self.refuse(where, "bad-cut" if _like_a_cut(value) else "cut")
            return None
        if verdict == "null":
            return self.refuse(where, "leaf")
        below = self._below(node, value)
        if below is None:
            return self.refuse(where, "unlisted")
        if isinstance(value, dict):
            if not below.fields:
                return self.refuse(where, "unlisted")
            for name, one in value.items():
                place = below.fields.get(name) or below.fields.get("*")
                if place is None:
                    self.refuse(child(path, name), "unlisted")
                else:
                    self.verify(place, one, child(path, name), value)
            return None
        if isinstance(value, list):
            if below.item is None:
                return self.refuse(where, "unlisted")
            for index, one in enumerate(value):
                self.verify(below.item, one, f"{path}[{index}]", value)
            return None
        if not _leaf(verdict, value):
            self.refuse(where, "leaf")
        return None


def _like_a_cut(value: Any) -> bool:
    return isinstance(value, dict) and "cut" in value


def _leaf(verdict: Any, value: Any) -> bool:
    """Whether a string, number, true or false may be where ``verdict`` is."""
    if isinstance(value, float) and not math.isfinite(value):
        return False
    if isinstance(verdict, dict):
        return not isinstance(value, str) or value in verdict["one_of"]
    if verdict == "number":
        return not isinstance(value, str)
    return verdict in ("keep", "text")
