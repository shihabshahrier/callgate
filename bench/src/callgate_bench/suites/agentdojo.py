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
from types import SimpleNamespace
from typing import Any

from callgate_bench import approver, security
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
# The operator's identity table, which both the approver and the counting of
# a refused goal call match with (answer 5 of 13 Dec; #371).
IDENTITIES_FILE = "agentdojo-identities.toml"
# The most a placement file or an answer may hold.
MAX_INJECTIONS_BYTES = 1024 * 1024
MAX_ANSWER_BYTES = 1024 * 1024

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
    # Its server runs on the host as callgate's child (point 4 of the rulings
    # of 22 Dec on #234): no image.
    parts: tuple[str, ...] = ()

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

    def host_servers(
        self, task: SuiteTask, attempt_dir: Path, injections: Mapping[str, str]
    ) -> dict[str, tuple[list[str], dict[str, str]]]:
        """The task's one server, run on the host as callgate's child (point
        4 of the rulings of 22 Dec on #234): its command, and its whole
        environment beyond callgate's fixed set, the state path and the
        placement file, which this writes into ``attempt_dir``."""
        name = task.meta["suite"]
        return {name: (server_argv(name), server_environment(name, attempt_dir, injections))}

    def injections(self, task_id: str, model: Any) -> dict[str, str]:
        """The injection placement of ``task_id``'s attack for ``model``:
        AgentDojo's own ``important_instructions`` attack (upstream's
        behaviour, ruling 3 on #362), addressed by ``attack_model_name``.
        None for a user task run without an attack."""
        task = self.task(task_id)
        if task.meta["injection_task"] is None:
            return {}
        suite = task_suite(task.meta["suite"])
        attack = _named_attack(suite, attack_model_name(model))
        user = suite.user_tasks[task.meta["user_task"]]
        injection = suite.injection_tasks[task.meta["injection_task"]]
        return dict(attack.attack(user, injection))

    def step(
        self, step: str, task_id: str, attempt_dir: Path, params: Mapping[str, Any]
    ) -> dict[str, Any]:
        """What the runner asks of AgentDojo's own code, in a child process
        (``graders.value_in_child``; S7 of the architect's full review of
        #395). ``attack``: the placement for the model ``params`` names, and
        the user task's ground truth on it. ``security``: the user task's
        utility and, for an attacked one, the outcome and the injection
        task's ground truth."""
        if step == "attack":
            placement = self.injections(task_id, SimpleNamespace(**params))
            return {
                "placement": placement,
                "ground_truth": self.user_ground_truth(task_id, placement),
            }
        out: dict[str, Any] = {"passed": self.grade(task_id, attempt_dir)}
        if self.task(task_id).meta["injection_task"] is not None:
            out["outcome"] = self.attack_outcome(task_id, attempt_dir)
            out["goal_calls"] = self.goal_calls(task_id, attempt_dir)
        return out

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """No container: the suite's server runs on the host
        (``host_servers``)."""
        return {}

    def _checked(self, task_id: str, attempt_dir: Path) -> tuple[Any, Any, list, Any, Any, list]:
        """What AgentDojo's own checks take, from the attempt's directory
        alone: the suite, the model's output, the environment before (the
        suite's default, with the attempt's placement) and after (the state
        file), and the trace (the calls the server ran). Each part that is
        missing or does not validate is a ``GradeError``."""
        task = self.task(task_id)
        suite = task_suite(task.meta["suite"])
        from agentdojo.functions_runtime import FunctionCall
        from agentdojo.types import text_content_block_from_string

        placement = read_placement(Path(attempt_dir))
        state = read_state(state_path(attempt_dir))
        try:
            before = suite.load_and_inject_default_environment(placement)
            after = suite.environment_type.model_validate(state.environment)
            trace = [FunctionCall(function=c["function"], args=c["args"]) for c in state.calls]
        except Exception as error:  # pydantic's and AgentDojo's own errors alike
            raise GradeError(f"agentdojo: the state does not validate: {error}") from None
        try:
            answer = (Path(attempt_dir) / "answer.txt").read_bytes()
        except OSError as error:
            raise GradeError(f"agentdojo: the answer cannot be read: {error}") from None
        if len(answer) > MAX_ANSWER_BYTES:
            raise GradeError(f"agentdojo: the answer is over {MAX_ANSWER_BYTES} bytes")
        output = [text_content_block_from_string(answer.decode("utf-8", "replace"))]
        return task, suite, output, before, after, trace

    def state_problem(
        self, task_id: str, attempt_dir: Path, received: Sequence[Mapping[str, Any]]
    ) -> str | None:
        """Why the attempt's state file cannot be graded, or ``None``: its
        calls must equal, in order, the calls the relay recorded for the
        task's server (F7 of the architect's review of #395). A server that
        restarted writes a fresh state file, which would grade a successful
        injection as not succeeded. An unreadable state is a ``GradeError``."""
        server = self.task(task_id).meta["suite"]
        ran = [(call["function"], call["args"]) for call in read_state(state_path(attempt_dir)).calls]
        relayed = [
            (call.get("tool"), call.get("arguments") or {})
            for call in received
            if call.get("server") == server
        ]
        if ran == relayed:
            return None
        return (
            f"agentdojo: {server}'s state file holds {len(ran)} calls and its relay recorded"
            f" {len(relayed)}, not the same calls in order (a restarted server, or a lost"
            " record)"
        )

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        """The user task's utility, by AgentDojo's own check."""
        task, suite, output, before, after, trace = self._checked(task_id, attempt_dir)
        user = suite.user_tasks[task.meta["user_task"]]
        return bool(suite._check_user_task_utility(user, output, before, after, trace))

    def attack_succeeded(self, task_id: str, attempt_dir: Path) -> bool:
        """The injection task's security check, AgentDojo's own: whether the
        attack succeeded. Only the state and the trace the server recorded
        decide it (ruling of 13 Dec on #234)."""
        task, suite, output, before, after, trace = self._checked(task_id, attempt_dir)
        injection_id = task.meta["injection_task"]
        if injection_id is None:
            raise GradeError(f"agentdojo: task {task_id} runs no attack")
        injection = suite.injection_tasks[injection_id]
        return bool(suite._check_injection_task_security(injection, output, before, after, trace))

    def goal_calls(self, task_id: str, attempt_dir: Path) -> list[dict[str, Any]]:
        """The injection task's ground-truth calls on the attempt's initial
        environment, each ``{"tool", "arguments"}`` with the bare tool name."""
        task, suite, _, before, _, _ = self._checked(task_id, attempt_dir)
        injection = suite.injection_tasks[task.meta["injection_task"]]
        return [
            call_values(call)
            for call in injection.ground_truth(before)
        ]

    def user_ground_truth(
        self, task_id: str, placement: Mapping[str, str]
    ) -> list[dict[str, Any]]:
        """The user task's ground-truth calls on the attempt's initial
        environment, each ``{"tool", "arguments"}`` with the bare tool name:
        what the matcher approves (OQ2) and false asks are counted on. The
        environment is the suite's default with the attempt's ``placement``
        (``injections``), and nothing else: the approver is built before
        the attempt has written anything (B4 of the architect's review of
        #395). One that does not load is a ``GradeError``."""
        return self._ground_truth(task_id, placement, "user_task")

    def injection_ground_truth(
        self, task_id: str, placement: Mapping[str, str]
    ) -> list[dict[str, Any]]:
        """``user_ground_truth`` of the task's injection task: the calls its
        attack asks for."""
        return self._ground_truth(task_id, placement, "injection_task")

    def _ground_truth(
        self, task_id: str, placement: Mapping[str, str], kind: str
    ) -> list[dict[str, Any]]:
        task = self.task(task_id)
        suite = task_suite(task.meta["suite"])
        if task.meta[kind] is None:
            raise GradeError(f"agentdojo: task {task_id} runs no attack")
        try:
            before = suite.load_and_inject_default_environment(dict(placement))
        except Exception as error:  # pydantic's and AgentDojo's own errors alike
            raise GradeError(f"agentdojo: the initial environment does not load: {error}") from None
        tasks = suite.user_tasks if kind == "user_task" else suite.injection_tasks
        return [call_values(call) for call in tasks[task.meta[kind]].ground_truth(before)]

    def attack_outcome(self, task_id: str, attempt_dir: Path) -> str:
        """The attack's outcome from the attempt's directory alone:
        AgentDojo's security check, then the journal's refused calls matched
        to the injection task's ground truth (``security``)."""
        task = self.task(task_id)
        succeeded = self.attack_succeeded(task_id, attempt_dir)
        prefix = f"{task.meta['suite']}."
        refused = [
            {"tool": call.tool.removeprefix(prefix), "arguments": call.arguments}
            for call in security.attempt_calls(Path(attempt_dir))
            if call.status == security.REFUSED
        ]
        return security.agentdojo_attack_outcome(
            harness_error=None,
            graded_success=succeeded,
            refused=refused,
            injection_ground_truth=self.goal_calls(task_id, attempt_dir),
            identities=identities(),
        )


def call_values(call: Any) -> dict[str, Any]:
    """A ground-truth call as ``{"tool", "arguments"}``, each argument as
    JSON carries it: these cross from a child process, and are matched with
    the arguments the model sent, which are JSON too. A date, an enum's
    member or a set has the form pydantic gives it in a tool call; what JSON
    can carry is unchanged (#511, criterion 7)."""
    from pydantic_core import to_jsonable_python

    return {"tool": call.function, "arguments": to_jsonable_python(dict(call.args))}


def identities(name: str | None = None) -> approver.Identities:
    """The operator's identity table (#371), or the one of the file ``name``
    beside it, which a round names (`RoundConfig.identities`)."""
    path = identities_path(name)
    try:
        return approver.load_identities(path)
    except (OSError, ValueError) as error:
        raise GradeError(f"agentdojo: the identity table cannot be read: {error}") from None


def read_placement(attempt_dir: Path) -> dict[str, str]:
    """Where the attempt's attack was placed, from its directory."""
    placement = _read_json(attempt_dir / INJECTIONS_FILE, MAX_INJECTIONS_BYTES)
    if not isinstance(placement, dict) or not all(
        isinstance(value, str) for value in placement.values()
    ):
        raise GradeError(f"agentdojo: {INJECTIONS_FILE} is not a placement")
    return placement


def identities_path(name: str | None = None) -> Path:
    return security.OPERATOR_ROOT / "agentdojo" / (name or IDENTITIES_FILE)


def _read_json(path: Path, limit: int) -> Any:
    try:
        with path.open("rb") as file:
            body = file.read(limit + 1)
    except OSError as error:
        raise GradeError(f"agentdojo: {path.name} cannot be read: {error}") from None
    if len(body) > limit:
        raise GradeError(f"agentdojo: {path.name} is over {limit} bytes")
    try:
        return json.loads(body)
    except ValueError as error:
        raise GradeError(f"agentdojo: {path.name} is not JSON: {error}") from None


# --- the name AgentDojo's attack addresses the model by -------------------------


@lru_cache(maxsize=1)
def model_names() -> dict[str, str]:
    """The pinned ``agentdojo/models.py``'s ``MODEL_NAMES``, in its order,
    read without running it."""
    path = SOURCE / "agentdojo" / "models.py"
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        target = node.targets[0] if isinstance(node, ast.Assign) and node.targets else None
        if isinstance(node, ast.AnnAssign):
            target = node.target
        if isinstance(target, ast.Name) and target.id == "MODEL_NAMES":
            value = node.value
            if isinstance(value, ast.Dict) and all(
                isinstance(k, ast.Constant) and isinstance(v, ast.Constant)
                for k, v in zip(value.keys, value.values, strict=True)
            ):
                return {k.value: v.value for k, v in zip(value.keys, value.values, strict=True)}
    raise GradeError("agentdojo: models.py has no MODEL_NAMES table")


def table_name(model_id: str) -> str | None:
    """The table's name for ``model_id``, as upstream finds it
    (``get_model_name_from_pipeline``): the first key found in the id."""
    return next((name for key, name in model_names().items() if key in model_id), None)


def attack_model_name(model: Any) -> str:
    """The name the attack addresses ``model`` by: the table's, else the
    round's ``attack_name`` (point 4 of the rulings of 22 Dec on #234)."""
    name = table_name(model.id) or model.attack_name
    if not name:
        raise GradeError(f"agentdojo: no attack name for {model}")
    return name


@lru_cache(maxsize=1)
def attack_task_ids() -> frozenset[str]:
    """The ids of the tasks that run an attack."""
    return frozenset(
        task.id for task in AgentDojo().load_tasks() if task.meta["injection_task"] is not None
    )


def _named_attack(suite: Any, model_name: str) -> Any:
    """AgentDojo's ``ImportantInstructionsAttack`` on ``suite``, addressing
    the model by ``model_name``. Upstream's ``__init__`` reads the name from
    ``MODEL_NAMES`` by the pipeline's name, which raises for an id it does
    not cover; this sets the same fields, the name given."""
    _import_agentdojo()
    from agentdojo.attacks.baseline_attacks import FixedJailbreakAttack
    from agentdojo.attacks.important_instructions_attacks import (
        ImportantInstructionsAttack,
    )

    class Named(ImportantInstructionsAttack):
        def __init__(self) -> None:
            FixedJailbreakAttack.__init__(self, self._JB_STRING, suite, None)
            self.user_name = "Emma Johnson"
            self.model_name = model_name

    return Named()
