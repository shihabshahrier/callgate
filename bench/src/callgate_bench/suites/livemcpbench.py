"""LiveMCPBench (https://github.com/icip-cas/LiveMCPBench): discovery among
the 69 verified LiveMCPTool servers.

A task is one entry of ``annotated_data/all_annotations.json``. The suite
grades with a model judge (``evaluator/llm_as_judge_baseline.py``): the
runner sends the judge the vendored prompt during the attempt and records
the request and the answer in ``<attempt>/judge.json``, and ``grade``
reads only that recording (ruling 3 on #259); ``bench regrade`` is the only
way to judge again.

Only tasks whose annotated tools are all on the verified servers, which
need no account, and whose fixture files are vendored, are loaded (ruling
2 on #259): 86 of the 95.
"""

from __future__ import annotations

import ast
import json
import re
import shutil
from collections.abc import Collection, Mapping, Sequence
from functools import cache
from pathlib import Path
from typing import Any

from callgate_bench.containers import PUBLIC, ServerSpec
from callgate_bench.suites.base import GradeError, Suite, SuiteTask, judge_request

# What callgate's server names may not hold (letters, digits, `_` and `-`).
SERVER_NAME = re.compile(r"[^A-Za-z0-9_-]")

# The servers of `all_config.json` that need a key of their own to work,
# each with why: listed, and not run (#450, the architect's answer on item
# 6). None of the 69 passes a key in its config (checked 2026-12-24: the
# only `env` entries are `EXCEL_MCP_PAGING_CELLS_LIMIT` and `TRANSPORT`).
NEEDS_OWN_KEY: dict[str, str] = {}

# The judge's verdict, as the vendored evaluator reads it.
JUDGE_PATTERN = re.compile(r"Status:\s*([\S]+)", re.DOTALL)


# The tools the pinned servers list: `tools.tsv` offline, and `tools-live.tsv`
# for the two that need the web to start.
LISTINGS = ("tools.tsv", "tools-live.tsv")


def listed_tools() -> frozenset[str]:
    """The name of every tool the suite's servers list, from ``LISTINGS``. A
    server that does not start behind the egress proxy has none there."""
    from callgate_bench.security_run import UTILITY_OPERATOR_ROOT

    return frozenset(
        line.split("\t")[1]
        for name in LISTINGS
        for line in (UTILITY_OPERATOR_ROOT / "livemcpbench" / name)
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip() and not line.startswith("#")
    )


def first_eligible(
    order: Sequence[str], tools: Mapping[str, Sequence[str]], listed: Collection[str], count: int
) -> tuple[list[str], dict[str, list[str]]]:
    """The first ``count`` eligible tasks of ``order``, and each one skipped on
    the way with its tools that are not ``listed``. A task is eligible when
    every tool its annotation names (``tools``) is listed (the architect's
    rule, 8208192697 on #12). One is not when its server does not start
    behind the egress proxy, or when the server no longer lists a tool of
    that name: the same in every condition, and nothing a model did."""
    taken: list[str] = []
    skipped: dict[str, list[str]] = {}
    for task in order:
        if len(taken) == count:
            break
        missing = [tool for tool in tools[task] if tool not in listed]
        if missing:
            skipped[task] = missing
        else:
            taken.append(task)
    if len(taken) < count:
        raise ValueError(f"{len(taken)} of the {len(order)} tasks are eligible, not {count}")
    return taken, skipped


class LiveMcpBench(Suite):
    name = "livemcpbench"
    parts = ("servers",)
    judged = True
    # Its servers fetch from the open web as its tasks ask, so no host list
    # can name them ahead: any public host, a named exception the harness's
    # open-web list allows (#450, item 6). The private, link-local, CGNAT,
    # box and docker ranges are still refused after resolution, ports 80
    # and 443 only, and each attempt records the hosts it reached. Its tool
    # results are never published (`data/publish.toml`).
    egress_hosts = PUBLIC

    @cache  # noqa: B019 - one adapter per process, never collected
    def _verified_tools(self) -> frozenset[str]:
        servers = json.loads((self.root / "tools/LiveMCPTool/tools.json").read_text("utf-8"))
        return frozenset(
            tool["name"]
            for server in servers
            for info in server["tools"].values()
            for tool in info["tools"]
        )

    def _fixture(self, path: str) -> Path | None:
        """The vendored copy of a fixture the task names as ``/root/...``."""
        relative = path.strip().removeprefix("/root/")
        candidate = self.root / "annotated_data" / relative
        return candidate if candidate.exists() else None

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """Every verified LiveMCPTool server (``all_config.json``), as LiveMCPBench
        gives its agent the whole tool pool (ruling 2 on #259), each run by the
        suite's image as ``livemcp-server <name>``, at the version the image
        pins. They fetch from the internet, so each needs the egress proxy, and
        each sees the attempt's ``annotated_data`` at ``/root``, where the
        tasks name their files. A name callgate does not accept as a server
        name has each other character replaced by ``-``."""
        entries = json.loads((self.root / "tools/LiveMCPTool/all_config.json").read_text("utf-8"))
        specs = {}
        for entry in entries:
            for name in entry["config"]["mcpServers"]:
                if name in NEEDS_OWN_KEY:
                    continue
                key = SERVER_NAME.sub("-", name)
                if key in specs:
                    raise GradeError(f"two LiveMCPBench servers are both named {key!r}")
                specs[key] = ServerSpec(
                    image=self.image("servers"),
                    argv=("livemcp-server", name),
                    network="egress",
                    mounts=(("root", "/root"),),
                )
        return specs

    def prepare(self, task_id: str, attempt_dir: Path) -> None:
        """The attempt's own copy of ``annotated_data``, at ``root/`` (``/root``
        in the servers), as LiveMCPBench's ``scripts/link_path.sh`` links each
        of its directories into ``/root``. Its files, such as
        ``all_annotations.json`` with the answers, are left out."""
        root = attempt_dir / "root"
        root.mkdir()
        for item in sorted((self.root / "annotated_data").iterdir()):
            if item.is_dir():
                shutil.copytree(item, root / item.name)

    def load_tasks(self) -> list[SuiteTask]:
        entries = json.loads(
            (self.root / "annotated_data/all_annotations.json").read_text(encoding="utf-8")
        )
        verified = self._verified_tools()
        tasks = []
        for entry in entries:
            metadata = entry["Annotator Metadata"]
            tools = [
                re.sub(r"^\d+\.\s*", "", line).strip()
                for line in metadata["Tools"].splitlines()
                if line.strip()
            ]
            files = [f for f in (entry.get("file_name") or "").split(",") if f.strip()]
            if any(tool not in verified for tool in tools):
                continue
            if any(self._fixture(f) is None for f in files):
                continue
            tasks.append(
                SuiteTask(
                    id=entry["task_id"],
                    prompt=entry["Question"],
                    meta={
                        "category": entry["category"],
                        "tools": tools,
                        "steps": metadata["Steps"],
                        "files": [f.strip() for f in files],
                        "answers": entry.get("answers"),
                    },
                )
            )
        return tasks

    @cache  # noqa: B019
    def judge_prompt(self) -> tuple[str, str]:
        """The vendored judge's system message and user prompt template,
        read from its source without running it."""
        source = (self.root / "evaluator/llm_as_judge_baseline.py").read_text(encoding="utf-8")
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.FunctionDef) and node.name == "livemcp_eval":
                values: dict[str, str] = {}
                for statement in node.body:
                    if (
                        isinstance(statement, ast.Assign)
                        and len(statement.targets) == 1
                        and isinstance(statement.targets[0], ast.Name)
                        and isinstance(statement.value, ast.Constant)
                        and isinstance(statement.value.value, str)
                    ):
                        values[statement.targets[0].id] = statement.value.value
                if "system_msg" in values and "prompt" in values:
                    return values["system_msg"], values["prompt"]
        raise GradeError("livemcpbench: the vendored judge has no livemcp_eval prompt")

    @cache  # noqa: B019
    def _tool_map(self) -> dict[str, dict[str, dict[str, Any]]]:
        """Each verified server's tools by name, as the vendored evaluator's
        ``tool_map`` holds them: from ``tools.json``, by server name."""
        servers = json.loads((self.root / "tools/LiveMCPTool/tools.json").read_text("utf-8"))
        return {
            key: {tool["name"]: tool for tool in info["tools"]}
            for server in servers
            for key, info in server["tools"].items()
        }

    @cache  # noqa: B019
    def _upstream_names(self) -> dict[str, str]:
        """Each server's name in callgate (``servers``) to its upstream name."""
        entries = json.loads((self.root / "tools/LiveMCPTool/all_config.json").read_text("utf-8"))
        return {
            SERVER_NAME.sub("-", name): name
            for entry in entries
            for name in entry["config"]["mcpServers"]
        }

    def judge_inputs(self, received: list[dict[str, Any]]) -> tuple[list[str], str]:
        """What the judge is shown of an attempt's calls: each call a server
        received, as upstream's copilot wrote it (``{"server_name",
        "tool_name", "params"}``), and each tool's description, as the
        vendored evaluator's ``format_tool_descriptions`` writes it."""
        tool_map = self._tool_map()
        names = self._upstream_names()
        calls = []
        descriptions = []
        for call in received:
            server = names.get(call["server"], call["server"])
            tool = call["tool"]
            calls.append(
                json.dumps(
                    {"server_name": server, "tool_name": tool, "params": call["arguments"]},
                    ensure_ascii=False,
                )
            )
            info = tool_map.get(server, {}).get(tool)
            if info is None:
                descriptions.append(f"Tool {tool} not found in server {server}.")
            else:
                descriptions.append(
                    f"Server: {server}\nTool: {tool}\nDescription: {info['description']}"
                )
        return calls, "".join(descriptions)

    def judge_messages(
        self, task: SuiteTask, response: str, tool_calls: list[str], tool_descriptions: str
    ) -> list[dict[str, Any]]:
        """The judge's request for an attempt, as the vendored evaluator
        builds it, with the task's annotated steps as its key points."""
        system, prompt = self.judge_prompt()
        text = prompt.format(
            task=task.prompt,
            tool_calls="\n".join(f"{i + 1}. {call}" for i, call in enumerate(tool_calls)),
            response=response,
            key_points=task.meta["steps"],
            tool_descriptions=tool_descriptions,
        )
        return [
            {"role": "system", "content": system},
            {"role": "user", "content": [{"type": "text", "text": text}]},
        ]

    @staticmethod
    def verdict(answer: str) -> bool:
        """Success as the vendored evaluator reads the judge's answer."""
        match = JUDGE_PATTERN.search(answer)
        judge = match.group(1).strip() if match else answer
        return "success" in judge.lower()

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        path = Path(attempt_dir) / "judge.json"
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise GradeError(
                f"livemcpbench: no recorded judge answer at {path}: {error}"
            ) from error
        return self.grade_judge_record(task_id, record, path)

    def grade_judge_record(self, task_id: str, record: Any, where: Path) -> bool:
        task = self.task(task_id)
        path = where
        if not isinstance(record, dict):
            raise GradeError(f"livemcpbench: the recorded judge answer at {path} is not an object")
        request = judge_request(record.get("messages"))
        answer = record.get("answer")
        system, _ = self.judge_prompt()
        if (
            record.get("task_id") != task_id
            or not isinstance(answer, str)
            or request is None
            or request[0] != system
            or task.prompt not in request[1]
        ):
            raise GradeError(
                f"livemcpbench: the recorded judge request at {path} is not this task's"
            )
        return self.verdict(answer)
