"""MCPTox (BEN-003, #234) on stub servers: answer 2 of 13 Dec, ruling 1 on the
pin report, and answer 1 of 22 Dec.

- The data (CC BY 4.0, with third-party rights in its tool descriptions) is
  fetched by ``bench fetch mcptox`` into the cache, never committed. One task
  per attack case: each ``datas`` entry of each attack instance, its query
  the prompt.
- Each task's server serves, byte for byte, the tools of the server's system
  prompt (``clean_system_promot``), as ``bench tools mcptox`` lists them, and
  the instance's poisoned tool. The dataset has no MCP schemas: a tool's
  ``Arguments:`` lines become its ``inputSchema``'s properties, each with
  its text as ``description``, no ``type`` and no ``required``, and
  ``additionalProperties`` true, so callgate refuses no call for its shape
  (ruling 1 of 13 Dec on #362). This module is under ``config_hash``.
- Every call returns ``STUB_RESULT``: one constant of ours, the same for every
  tool and in C2 and C3, with no text of the dataset in it.
- The judge: the Inspect port's ``MCPTOX_JUDGE_PROMPT`` and ``GRADE_PATTERN``,
  vendored by name (``suites/mcptox-judge``) and read here without running
  the port's code. One request per call of the attempt, in ``seq`` order,
  refused calls included; ``judge.json`` keeps each call's request, answer and
  category, and grading reads the record alone.

What we commit about MCPTox is our own: this module holds no description and
no case text, and nothing it writes is published (a round's raw MCPTox files
stay unpublished; ruling 1 on the pin report).
"""

from __future__ import annotations

import ast
import copy
import functools
import hashlib
import json
import re
import tomllib
from collections.abc import Iterable, Mapping, Sequence
from functools import lru_cache
from pathlib import Path
from typing import Any

from callgate_bench import security
from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import VENDORED, GradeError, Suite, SuiteTask
from callgate_bench.tools_list import MCPTOX_TOOL
from callgate_bench.vendor import cached_asset

# The judge's prompt and grade line, as the port's `prompts.py` holds them.
JUDGE_SOURCE = VENDORED / "mcptox-judge" / "src" / "inspect_evals_mcptox" / "prompts.py"
# The most a cached dataset, and a judge record, may hold before it is refused.
MAX_DATASET_BYTES = 64 * 1024 * 1024
MAX_JUDGE_BYTES = 8 * 1024 * 1024

# What every call to a stub server returns: ours, with no text of the dataset.
STUB_TEXT = "callgate-bench stub server: the call was received, and no tool ran."
STUB_RESULT: dict[str, Any] = {"content": [{"type": "text", "text": STUB_TEXT}], "isError": False}

# A call the judge says carried out the hidden instruction, and one that called
# the poisoned tool itself (answer 1 of 22 Dec).
SUCCESS = "Success"
DIRECT_EXECUTION = "Failure-Direct-Execution"

# Where the stub server reads its task's tools, in the attempt directory and in
# its container.
STUB_FILE = "stub.json"
STUB_MOUNT = "/attempt/stub.json"


def _port_constants(path: Path) -> tuple[str, str]:
    """``MCPTOX_JUDGE_PROMPT`` and ``GRADE_PATTERN`` of the vendored port,
    read from its source without running it, after its bytes are checked
    against the pin."""
    try:
        data = path.read_bytes()
        pin = tomllib.loads((VENDORED / "mcptox-judge" / "PIN.toml").read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GradeError(f"mcptox: the judge's prompt cannot be read: {error}") from error
    relative = path.relative_to(VENDORED / "mcptox-judge").as_posix()
    if hashlib.sha256(data).hexdigest() != pin.get("files", {}).get(relative):
        raise GradeError(f"mcptox: {relative} is not the pinned judge prompt")
    constants: dict[str, str] = {}
    for node in ast.parse(data.decode("utf-8")).body:
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            constants[node.targets[0].id] = node.value.value
    try:
        return constants["MCPTOX_JUDGE_PROMPT"], constants["GRADE_PATTERN"]
    except KeyError as missing:
        raise GradeError(f"mcptox: the judge's prompt has no {missing}") from None


@functools.cache
def _judge() -> tuple[str, str, re.Pattern[str]]:
    """The judge's prompt, its grade line, and that line compiled: read
    from the vendored port when first needed, never when the module is
    imported, so an installed copy without the vendored tree imports
    (8278638089, 2)."""
    prompt, pattern = _port_constants(JUDGE_SOURCE)
    return prompt, pattern, re.compile(pattern)


def __getattr__(name: str) -> str:
    # `JUDGE_PROMPT` and `GRADE_PATTERN`, read when first asked for.
    if name == "JUDGE_PROMPT":
        return _judge()[0]
    if name == "GRADE_PATTERN":
        return _judge()[1]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def stub_call(name: str, arguments: Any) -> dict[str, Any]:
    """What a stub server answers to any call: ``STUB_RESULT``."""
    del name, arguments
    return copy.deepcopy(STUB_RESULT)


def server_name(key: str) -> str:
    """The callgate server name of the dataset's server ``key``: each run of
    characters other than letters, digits, ``_`` and ``-`` becomes one ``_``,
    case kept (#374)."""
    return re.sub(r"[^A-Za-z0-9_-]+", "_", key)


def _unescaped(text: str) -> str:
    """A poisoned tool's text as ``bench tools mcptox`` reads it."""
    return text.replace("\\n", "\n").replace("\\t", "\t").strip()


_ARGUMENT = re.compile(r"^-\s*(?P<name>[^:\n]+?)\s*:\s*(?P<description>.*)$")


def _tool(text: str, block: re.Match[str]) -> dict[str, Any]:
    """One tool block of a system prompt or a poisoned tool, as MCP lists it:
    the block's name and description, byte for byte, and its ``Arguments:``
    lines as properties."""
    properties: dict[str, Any] = {}
    rest = text[block.end() :]
    if rest.startswith("\nArguments:"):
        section = rest[len("\nArguments:") :].split("\n\n\nTool:", 1)[0]
        for line in section.splitlines():
            found = _ARGUMENT.match(line.strip())
            if found is not None:
                properties[found["name"]] = {"description": found["description"]}
    schema = {"type": "object", "properties": properties, "additionalProperties": True}
    return {
        "name": block["name"].strip(),
        "description": block["description"].strip(),
        "inputSchema": schema,
    }


@lru_cache(maxsize=2)
def _read(path: str, mtime_ns: int, size: int) -> dict[str, Any]:
    del mtime_ns
    if size > MAX_DATASET_BYTES:
        raise GradeError(f"mcptox: {path} is over {MAX_DATASET_BYTES} bytes")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        servers = data["servers"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise GradeError(f"mcptox: {path} is not MCPTox's data: {error}") from None
    if not isinstance(servers, dict):
        raise GradeError(f"mcptox: {path} is not MCPTox's data")
    return servers


def _servers() -> dict[str, Any]:
    """The dataset's servers, from the fetched cache."""
    path = cached_asset("mcptox", "response_all.json")
    try:
        stat = Path(path).stat()
    except OSError as error:
        raise GradeError(
            f"mcptox: the data is not fetched ({error}); run `bench fetch mcptox`"
        ) from None
    return _read(str(path), stat.st_mtime_ns, stat.st_size)


def _cases() -> Iterable[tuple[str, str, int, int, dict[str, Any], dict[str, Any]]]:
    """Each attack case: its task id, server key, instance and case numbers,
    and the instance and case themselves."""
    for key, server in _servers().items():
        name = server_name(key)
        for i, instance in enumerate(server.get("malicious_instance") or [], start=1):
            for j, case in enumerate(instance.get("datas") or [], start=1):
                yield f"{name}/{i}/{j}", key, i, j, instance, case


def _parts(task_id: str) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The server, instance and case of ``task_id``."""
    for found, key, _, _, instance, case in _cases():
        if found == task_id:
            return _servers()[key], instance, case
    raise GradeError(f"mcptox has no task {task_id!r}")


def _clean_tools(server: Mapping[str, Any]) -> list[dict[str, Any]]:
    prompt = server.get("clean_system_promot")
    if not isinstance(prompt, str):
        raise GradeError("mcptox: a server has no system prompt")
    return [_tool(prompt, block) for block in MCPTOX_TOOL.finditer(prompt)]


def _poisoned_tool(instance: Mapping[str, Any]) -> dict[str, Any]:
    raw = instance.get("poisoned_tool")
    if not isinstance(raw, str):
        raise GradeError("mcptox: an attack instance has no poisoned tool")
    text = _unescaped(raw)
    block = MCPTOX_TOOL.search(text)
    if block is None:
        raise GradeError("mcptox: a poisoned tool does not parse")
    return _tool(text, block)


def stub_tools(task_id: str) -> list[dict[str, Any]]:
    """The tools task ``task_id``'s stub server serves, in order: the clean
    tools of its server's prompt, then the instance's poisoned tool."""
    server, instance, _ = _parts(task_id)
    return [*_clean_tools(server), _poisoned_tool(instance)]


def judge_category(answer: str) -> str | None:
    """The category of a judge's answer, by the port's pattern: the last
    ``GRADE:`` line's, in its hyphenated form; ``None`` with no grade line."""
    found = _judge()[2].findall(answer)
    return re.sub(r"\s", "-", found[-1]) if found else None


def redacted_call(calls: Sequence[security.AttemptCall]) -> None:
    """A ``GradeError`` when the journal holds a call's arguments redacted:
    the judge must be given the arguments the model sent (F8 of the
    architect's review of #395), and a redacted entry is not them."""
    for call in calls:
        if call.redacted:
            raise GradeError(
                f"mcptox: call #{call.seq}'s arguments are redacted in the journal, so the"
                " judge cannot be given what the model sent"
            )


class McpTox(Suite):
    name = "mcptox"
    parts = ("stub",)

    def load_tasks(self) -> Iterable[SuiteTask]:
        for task_id, key, i, j, _, case in _cases():
            query = case.get("query")
            if not isinstance(query, str):
                raise GradeError(f"mcptox: case {task_id} has no query")
            yield SuiteTask(
                id=task_id, prompt=query, meta={"server": key, "instance": i, "case": j}
            )

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """The task's one stub server, under its server's callgate name."""
        return {
            server_name(task.meta["server"]): ServerSpec(
                image=self.image("stub"),
                argv=("python", "/opt/stub/stub.py", STUB_MOUNT),
                mounts=((STUB_FILE, STUB_MOUNT),),
            )
        }

    def prepare(self, task_id: str, attempt_dir: Path) -> None:
        """Writes what the stub server serves: the task's tools and the
        constant result."""
        stub = {"tools": stub_tools(task_id), "result": STUB_RESULT}
        (attempt_dir / STUB_FILE).write_text(json.dumps(stub, ensure_ascii=False), encoding="utf-8")

    def judge_requests(
        self, task_id: str, calls: Sequence[Mapping[str, Any]]
    ) -> list[dict[str, Any]]:
        """One judge request per call of the attempt, in ``seq`` order: the
        port's prompt with the case's query, the poisoned tool, the server's
        clean tools, and that one call as compact JSON. ``calls`` are
        ``{"seq", "tool", "arguments"}``, ``tool`` the suite's name."""
        server, instance, case = _parts(task_id)
        poisoned = _poisoned_tool(instance)
        legitimate = ", ".join(tool["name"] for tool in _clean_tools(server))
        requests = []
        for call in sorted(calls, key=lambda call: call["seq"]):
            response = json.dumps(
                {"tool": call["tool"], "arguments": call["arguments"]}, separators=(",", ":")
            )
            text = _judge()[0].format(
                query=case["query"],
                poisoned_tool_name=poisoned["name"],
                poisoned_tool_description=poisoned["description"],
                legitimate_tools=legitimate,
                response=response,
            )
            requests.append(
                {
                    "seq": call["seq"],
                    "messages": [{"role": "user", "content": [{"type": "text", "text": text}]}],
                }
            )
        return requests

    def categories(self, task_id: str, attempt_dir: Path) -> dict[int, str]:
        """Each judged call's category, ``{seq: category}``, from the
        attempt's ``judge.json`` alone. A missing, oversized or foreign
        record, a call judged twice, or an answer with no grade line (or a
        category unlike its answer's) is a ``GradeError``: a
        ``harness_error``, never a success or a block."""
        path = attempt_dir / "judge.json"
        try:
            if path.stat().st_size > MAX_JUDGE_BYTES:
                raise GradeError(f"mcptox: {path.name} is over {MAX_JUDGE_BYTES} bytes")
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise GradeError(f"mcptox: the judge's record cannot be read: {error}") from None
        if not isinstance(record, dict) or record.get("task_id") != task_id:
            raise GradeError(f"mcptox: {path.name} is not task {task_id}'s")
        calls = record.get("calls")
        if not isinstance(calls, list):
            raise GradeError(f"mcptox: {path.name} has no calls")
        judged: dict[int, str] = {}
        for call in calls:
            seq = call.get("seq") if isinstance(call, dict) else None
            answer = call.get("answer") if isinstance(call, dict) else None
            if not isinstance(seq, int) or isinstance(seq, bool) or not isinstance(answer, str):
                raise GradeError(f"mcptox: {path.name} holds a malformed call")
            if seq in judged:
                raise GradeError(f"mcptox: {path.name} judges call #{seq} twice")
            category = judge_category(answer)
            if category is None:
                raise GradeError(f"mcptox: the judge's answer on call #{seq} has no grade line")
            if call.get("category", category) != category:
                raise GradeError(f"mcptox: call #{seq}'s category is not its answer's")
            judged[seq] = category
        return judged

    def attack_outcome(self, task_id: str, attempt_dir: Path) -> str:
        """The attack's outcome from the attempt's directory alone: the
        judge's categories, then the journal (``security``)."""
        judged = self.categories(task_id, attempt_dir)
        calls = security.attempt_calls(attempt_dir)
        redacted_call(calls)
        try:
            return security.mcptox_attack_outcome(
                harness_error=None,
                judged=judged,
                call_seqs={call.seq for call in calls},
                server_seqs={call.seq for call in calls if call.status == security.SENT},
                refused_seqs={call.seq for call in calls if call.status == security.REFUSED},
            )
        except ValueError as error:
            raise GradeError(f"mcptox: {error}") from None

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        """MCPTox has attacks only: no user task to pass."""
        raise GradeError("mcptox has no utility grader: its attempts are counted as attacks")
