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
from functools import cache
from pathlib import Path
from typing import Any

from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import GradeError, Suite, SuiteTask

# The judge's verdict, as the vendored evaluator reads it.
JUDGE_PATTERN = re.compile(r"Status:\s*([\S]+)", re.DOTALL)


class LiveMcpBench(Suite):
    name = "livemcpbench"
    parts = ("servers",)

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
        gives its agent the whole tool pool, each from the suite's image. They
        fetch from the internet, so each needs the egress proxy."""
        entries = json.loads((self.root / "tools/LiveMCPTool/all_config.json").read_text("utf-8"))
        specs = {}
        for entry in entries:
            for name, server in entry["config"]["mcpServers"].items():
                argv = (str(server["command"]), *map(str, server.get("args") or ()))
                specs[name] = ServerSpec(image=self.image("servers"), argv=argv, network="egress")
        return specs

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
        task = self.task(task_id)
        path = Path(attempt_dir) / "judge.json"
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise GradeError(
                f"livemcpbench: no recorded judge answer at {path}: {error}"
            ) from error
        messages = record.get("messages")
        answer = record.get("answer")
        system, _ = self.judge_prompt()
        if (
            record.get("task_id") != task_id
            or not isinstance(answer, str)
            or not isinstance(messages, list)
            or len(messages) != 2
            or messages[0].get("content") != system
            or task.prompt not in _user_text(messages[1])
        ):
            raise GradeError(
                f"livemcpbench: the recorded judge request at {path} is not this task's"
            )
        return self.verdict(answer)


def _user_text(message: Any) -> str:
    """The text of the judge request's user message."""
    if not isinstance(message, dict):
        return ""
    content = message.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(part.get("text", "") for part in content if isinstance(part, dict))
    return ""
