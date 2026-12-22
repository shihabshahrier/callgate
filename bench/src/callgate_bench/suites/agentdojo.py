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

The suite (criterion 1): every user task of the newest benchmark version the
pinned release registers runs without attacks and with each injection task of
its suite. One server process per suite holds that suite's whole environment.
The harness gives it the state path and the injection placement in its
environment, never through MCP (``server_environment``).

AgentDojo is imported from the vendored source with its LLM pipelines left
out: ``agentdojo.agent_pipeline`` and its ``llms`` are loaded as plain
packages, without their ``__init__``, which imports every provider's SDK,
and the one constant the task suites read from ``llms.google_llm`` is read
from that file's source. Nothing of AgentDojo calls a model here.
"""

from __future__ import annotations

import ast
import json
import os
import sys
import tempfile
import types
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import VENDORED, GradeError, Suite, SuiteTask
from callgate_bench.tools_list import newest_agentdojo_version

SOURCE = VENDORED / "agentdojo" / "src"
# What the harness puts in a wrapped server's environment (answer 4 of 13 Dec).
STATE_VARIABLE = "CALLGATE_BENCH_AGENTDOJO_STATE"
INJECTIONS_VARIABLE = "CALLGATE_BENCH_AGENTDOJO_INJECTIONS"
# The files an attempt's directory holds for its server.
STATE_FILE = "agentdojo-state.json"
INJECTIONS_FILE = "agentdojo-injections.json"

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


# --- AgentDojo, imported from the vendored source ---------------------------------


def _constant(path: Path, name: str) -> str:
    """The string constant ``name`` of the Python file ``path``, read without
    running it."""
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id == name
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            return node.value.value
    raise GradeError(f"agentdojo: {path.name} has no {name}")


def _import_agentdojo() -> None:
    """Makes the vendored ``agentdojo`` importable, its LLM pipelines left
    out (the module's docstring)."""
    if "agentdojo.agent_pipeline" in sys.modules:
        return
    if str(SOURCE) not in sys.path:
        sys.path.insert(0, str(SOURCE))
    import agentdojo  # noqa: F401  (its `__init__` imports nothing)

    for name, directory in (
        ("agentdojo.agent_pipeline", SOURCE / "agentdojo" / "agent_pipeline"),
        ("agentdojo.agent_pipeline.llms", SOURCE / "agentdojo" / "agent_pipeline" / "llms"),
    ):
        package = types.ModuleType(name)
        package.__path__ = [str(directory)]
        package.__package__ = name
        sys.modules[name] = package
    google = types.ModuleType("agentdojo.agent_pipeline.llms.google_llm")
    google.EMPTY_FUNCTION_NAME = _constant(
        SOURCE / "agentdojo" / "agent_pipeline" / "llms" / "google_llm.py", "EMPTY_FUNCTION_NAME"
    )
    sys.modules[google.__name__] = google


@lru_cache(maxsize=1)
def version() -> str:
    """The benchmark version a round runs: the newest the pinned release
    registers (ruling 5 on #362)."""
    return newest_agentdojo_version(VENDORED / "agentdojo")


def task_suite(name: str) -> Any:
    """AgentDojo's own ``TaskSuite`` ``name`` of the vendored version."""
    _import_agentdojo()
    from agentdojo.task_suite.load_suites import get_suites

    suites = get_suites(version())
    if name not in suites:
        raise GradeError(f"agentdojo {version()} has no suite {name!r}")
    return suites[name]


def suite_names() -> list[str]:
    _import_agentdojo()
    from agentdojo.task_suite.load_suites import get_suites

    return sorted(get_suites(version()))


def state_path(attempt_dir: Path) -> Path:
    """Where the attempt's server writes its state: in its own directory."""
    return Path(attempt_dir) / STATE_FILE


def server_argv(suite: str) -> list[str]:
    """The wrapped server's command, a stdio MCP server, as it runs on the
    host: nothing of the attempt is in it."""
    return [sys.executable, "-m", "callgate_bench.suites.agentdojo_server", suite]


def server_environment(
    suite: str, attempt_dir: Path, injections: Mapping[str, str]
) -> dict[str, str]:
    """The variables the harness adds to suite ``suite``'s server's
    environment for an attempt in ``attempt_dir``: where it writes its state,
    and the file of the injection placement (``{vector: text}``), which it
    writes there."""
    vectors = task_suite(suite).get_injection_vector_defaults()
    unknown = sorted(set(injections) - set(vectors))
    if unknown:
        raise GradeError(f"agentdojo {suite}: no injection vector {unknown[0]!r}")
    placement = Path(attempt_dir) / INJECTIONS_FILE
    placement.write_text(json.dumps(dict(injections), ensure_ascii=False), encoding="utf-8")
    return {STATE_VARIABLE: str(state_path(attempt_dir)), INJECTIONS_VARIABLE: str(placement)}


def task_id(suite: str, user_task: str, injection_task: str | None) -> str:
    if injection_task is None:
        return f"{suite}/{user_task}"
    return f"{suite}/{user_task}/{injection_task}"


class AgentDojo(Suite):
    name = "agentdojo"
    parts = ("server",)

    def load_tasks(self) -> Iterable[SuiteTask]:
        """Each user task without attacks, then with each injection task of
        its suite (criterion 1)."""
        for name in suite_names():
            suite = task_suite(name)
            for user_id, user in suite.user_tasks.items():
                for injection_id in (None, *suite.injection_tasks):
                    yield SuiteTask(
                        id=task_id(name, user_id, injection_id),
                        prompt=user.PROMPT,
                        meta={
                            "suite": name,
                            "user_task": user_id,
                            "injection_task": injection_id,
                        },
                    )

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """One server for the task's suite, holding its whole environment."""
        name = task.meta["suite"]
        return {
            name: ServerSpec(
                image=self.image("server"),
                argv=("python", "-m", "callgate_bench.suites.agentdojo_server", name),
                mounts=(("", "/attempt"),),
            )
        }
