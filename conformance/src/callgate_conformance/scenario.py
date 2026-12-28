"""Scenario files (``conformance/scenarios/CONF-<nn>.toml``): each check's
setup, steps, approver policies and timeouts. ``scenarios/README.md``
describes the keys."""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .approver import Policy
from .checks import get

SCENARIOS = Path(__file__).resolve().parents[2] / "scenarios"

#: Section 3.8: ``allow`` always includes the base set.
BASE_ALLOW = ["util.*", "notes.list_notes", "notes.get_note"]
BASE_TOOLS = [
    "util.mark",
    "util.slow_echo",
    "util.fail_now",
    "util.get_blob",
    "notes.list_notes",
    "notes.get_note",
]

_STEP_KEYS = {
    "id",
    "role",
    "approver",
    "responses",
    "parallel",
    "repeat_last",
    "restart",
    "before",
    "kill_on_approval",
    "needs",
    "timeout",
    "expect_timeout",
    "hold",
    "same_nonce_as",
    "await_answer",
}
_TOP_KEYS = {
    "id",
    "targets",
    "servers",
    "base",
    "setup",
    "variants",
    "steps",
    "precheck",
    "subchecks",
    "writes",
}


class ScenarioError(ValueError):
    pass


@dataclass
class Step:
    id: str
    role: str
    responses: list[list[dict]]
    approver: dict | None = None
    parallel: bool = False
    repeat_last: bool = False
    restart: str | None = None
    before: str | None = None
    kill_on_approval: bool = False
    needs: str | None = None
    timeout: Any = 120
    expect_timeout: bool = False
    hold: bool = False
    same_nonce_as: str | None = None
    # When the step asked for approval: it closes only once the approver
    # answered, or its timeout passed (CONF-31; N3 of the architect's
    # re-review of #317).
    await_answer: bool = False


@dataclass
class Variant:
    id: str
    needs: list[str]
    setup: dict
    approver: dict | None = None
    step_approvers: dict[str, dict] = field(default_factory=dict)


@dataclass
class Scenario:
    id: str
    targets: list[str]
    servers: list[str]
    base: list[str]
    setup: dict
    variants: list[Variant]
    steps: list[Step]
    precheck: str | None = None
    subchecks: bool = False

    @property
    def kind(self) -> str:
        return get(self.id).kind

    def base_tools(self) -> list[str]:
        return [t for t in dict.fromkeys([*BASE_TOOLS, *self.base]) if t not in self.targets]

    def variant(self, present: set[str]) -> Variant | None:
        for variant in self.variants:
            if all(n in present for n in variant.needs):
                return variant
        return None

    def approver_for(self, step: Step, variant: Variant | None) -> dict:
        if variant is not None:
            if step.id in variant.step_approvers:
                return variant.step_approvers[step.id]
            if variant.approver is not None:
                return variant.approver
        return step.approver or {"policy": "deny_all"}


def load(check: str, directory: Path = SCENARIOS) -> Scenario:
    path = directory / f"{check}.toml"
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ScenarioError(f"{path}: {error}") from error
    unknown = set(data) - _TOP_KEYS
    if unknown or data.get("id") != check:
        raise ScenarioError(f"{path}: unknown keys {sorted(unknown)} or wrong id")
    steps = []
    for entry in data.get("steps") or []:
        extra = set(entry) - _STEP_KEYS
        if extra:
            raise ScenarioError(f"{path}: step {entry.get('id')}: unknown keys {sorted(extra)}")
        if entry.get("role") not in ("baseline", "info", "code"):
            raise ScenarioError(f"{path}: step {entry.get('id')}: role")
        steps.append(Step(**entry))
    variants = [
        Variant(
            id=v["id"],
            needs=list(v.get("needs") or []),
            setup=dict(v.get("setup") or {}),
            approver=v.get("approver"),
            step_approvers=dict(v.get("step_approvers") or {}),
        )
        for v in data.get("variants") or []
    ]
    return Scenario(
        id=check,
        targets=list(data.get("targets") or []),
        servers=list(data.get("servers") or []),
        base=list(data.get("base") or []),
        setup=dict(data.get("setup") or {}),
        variants=variants,
        steps=steps,
        precheck=data.get("precheck"),
        subchecks=bool(data.get("subchecks")),
    )


def fill(value: Any, values: dict[str, str]) -> Any:
    """Replaces ``{name}`` placeholders in strings, recursively."""
    if isinstance(value, str):

        def sub(match: re.Match) -> str:
            key = match.group(1)
            if key not in values:
                raise ScenarioError(f"unknown placeholder {{{key}}}")
            return values[key]

        return re.sub(r"\{([A-Za-z0-9_:]+)\}", sub, value)
    if isinstance(value, dict):
        return {k: fill(v, values) for k, v in value.items()}
    if isinstance(value, list):
        return [fill(v, values) for v in value]
    return value


def policy(spec: dict, values: dict[str, str], scale: float) -> Policy:
    """An approver policy from a scenario table. Delays shrink with the
    time scale unless ``scaled = false``."""
    delay = float(spec.get("delay", 0))
    if spec.get("scaled", True):
        delay *= scale
    return Policy(
        kind=spec["policy"],
        delay=delay,
        contains=tuple(fill(list(spec.get("contains") or []), values)),
        excludes=tuple(fill(list(spec.get("excludes") or []), values)),
    )
