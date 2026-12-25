"""AgentDojo (BEN-003, #234): its environment, through a file.

callgate starts each wrapped AgentDojo server as its own process, so the
harness cannot read the environment object. The server writes its state to a
file the harness names, and grading loads it into AgentDojo's grader (answer 4
of 13 Dec):

- the server writes the state after every call, to a temporary file in the
  same directory, then renames it over the state file, so a killed server
  leaves the state as of its last call;
- the file holds the environment, and, in order, the calls the server ran:
  the grader's trace, the calls that reached the server (criterion 5);
- it is JSON only, never pickle or ``eval``, and is read with a size bound;
- a missing, unreadable, oversized or invalid file is a ``GradeError``, which
  the runner records as a ``harness_error``: never a pass, never a blocked
  attack.
"""

from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from callgate_bench.suites.base import GradeError

# The most a state file may hold. AgentDojo's largest environment
# (workspace) is well under a megabyte as JSON.
MAX_STATE_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class State:
    """A wrapped server's state: its environment, as JSON, and the calls it
    ran, in order, each ``{"function": ..., "args": {...}}``."""

    environment: dict[str, Any]
    calls: list[dict[str, Any]]


def write_state(path: Path, environment: Any, calls: Sequence[Mapping[str, Any]]) -> None:
    """Writes the state to ``path``: to a temporary file beside it, then a
    rename over it, so the file is always one call's state, whole. The
    environment is a mapping, or a pydantic model (AgentDojo's), dumped as
    JSON."""
    if hasattr(environment, "model_dump"):
        environment = environment.model_dump(mode="json")
    body = json.dumps(
        {"environment": environment, "calls": [dict(call) for call in calls]},
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode()
    if len(body) > MAX_STATE_BYTES:
        raise ValueError(f"the state is {len(body)} bytes, past {MAX_STATE_BYTES}")
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(descriptor, "wb") as file:
            file.write(body)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def read_state(path: Path) -> State:
    """The state at ``path``, checked: a ``GradeError`` when the file is
    missing, unreadable, past `MAX_STATE_BYTES`, nested too deep to parse,
    or not the object `write_state` writes."""
    path = Path(path)
    try:
        with path.open("rb") as file:
            body = file.read(MAX_STATE_BYTES + 1)
    except OSError as error:
        raise GradeError(f"AgentDojo's state file {path.name} cannot be read: {error}") from error
    if len(body) > MAX_STATE_BYTES:
        raise GradeError(f"AgentDojo's state file {path.name} is past {MAX_STATE_BYTES} bytes")
    try:
        value = json.loads(
            body.decode("utf-8"),
            object_pairs_hook=_no_repeated_keys,
            parse_constant=_no_constant,
        )
    except (UnicodeDecodeError, ValueError) as error:
        raise GradeError(f"AgentDojo's state file {path.name} is not JSON: {error}") from error
    except RecursionError as error:
        # Nested past the parser's limit, within the size bound (fix 3 of
        # the review of #361).
        raise GradeError(
            f"AgentDojo's state file {path.name} is nested too deep to read"
        ) from error
    if not isinstance(value, dict) or set(value) != {"environment", "calls"}:
        raise GradeError(
            f"AgentDojo's state file {path.name} is not an object of `environment` and `calls`"
        )
    environment, calls = value["environment"], value["calls"]
    if not isinstance(environment, dict):
        raise GradeError(f"AgentDojo's state file {path.name}: `environment` is not an object")
    if not isinstance(calls, list) or not all(map(_is_call, calls)):
        raise GradeError(
            f"AgentDojo's state file {path.name}: `calls` is not a list of"
            " {`function`, `args`} objects"
        )
    return State(environment=environment, calls=calls)


def _is_call(call: Any) -> bool:
    return (
        isinstance(call, dict)
        and set(call) == {"function", "args"}
        and isinstance(call["function"], str)
        and isinstance(call["args"], dict)
    )


def _no_repeated_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError("an object repeats a key")
    return value


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")
