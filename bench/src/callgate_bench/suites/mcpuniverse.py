"""MCP-Universe (https://github.com/SalesforceAIResearch/MCP-Universe): its
`financial_analysis` tasks (ruling 2 on #259; `web_search` is out of
Phase 2).

A task is ``mcpuniverse/benchmark/configs/mcpuniverse/financial_analysis/
<task>.json``: a question, an output format, and evaluators. Each evaluator
JSON-decodes the agent's final answer and runs a ``yfinance.*`` comparison
from the vendored ``mcpuniverse/evaluator``; the task passes when every
evaluator does. The agent's answer is ``<attempt>/answer.txt``, and the
graders' market data is the attempt's recording (``yahoo.py``).
"""

from __future__ import annotations

import asyncio
import importlib
import json
import sys
import threading
from pathlib import Path
from typing import Any

from callgate_bench.containers import ServerSpec
from callgate_bench.suites.base import GradeError, Suite, SuiteTask
from callgate_bench.suites.yahoo import RECORDING, Replay, yahoo

ANSWER = "answer.txt"
_IMPORT = threading.Lock()
# The cause the last `grade` in this thread found, for `graded` (#551).
_SAID = threading.local()


# MCP-Universe's servers, run as its mcp/configs/server_list.json runs them at
# the pin (in the suite's image), and whether each needs the internet.
SERVERS = {
    "yfinance": (("python3", "-m", "mcpuniverse.mcp.servers.yahoo_finance"), "egress"),
    "calculator": (("python3", "-m", "mcp_server_calculator"), "none"),
}


# What MCP-Universe's yfinance server hands the model when Yahoo Finance
# rate-limits it: it catches yfinance's `YFRateLimitError` and returns its
# text as the tool's answer (fixed at the pinned yfinance 0.2.61). The model
# then answers without the data (#12, ruling (a) of 2026-12-23).
YAHOO_RATE_LIMITED = "Too Many Requests. Rate limited. Try after a while."


class McpUniverse(Suite):
    name = "mcp-universe"
    parts = ("servers",)
    # Yahoo Finance's data: never redistributed (ruling 8010989528, point 3).
    results_redistributable = False
    # What its yfinance server reaches: the hosts the pilot's attempts
    # reached, as ruled (8010989528, point 5).
    egress_hosts = (
        "fc.yahoo.com",
        "query1.finance.yahoo.com",
        "query2.finance.yahoo.com",
        "markets.businessinsider.com",
    )

    def tool_result_problem(self, results: list[str]) -> str | None:
        """A tool result holding Yahoo Finance's rate-limit message: the data
        never reached the model, so the attempt measures the address it ran
        from, not the model."""
        # The harness's own sentence alone: Yahoo's results are never
        # quoted in a record (X1 of the review of #450).
        if any(YAHOO_RATE_LIMITED in text for text in results):
            return "Yahoo Finance rate-limited a tool call of the attempt"
        return None

    def _task_files(self) -> list[Path]:
        base = self.root / "mcpuniverse/benchmark/configs/mcpuniverse/financial_analysis"
        return sorted(base.glob("*.json"))

    def load_tasks(self) -> list[SuiteTask]:
        tasks = []
        for path in self._task_files():
            config = json.loads(path.read_text(encoding="utf-8"))
            question = config["question"]
            output_format = config.get("output_format") or {}
            prompt = question
            if output_format:
                prompt += "\n\nAnswer with a JSON object in this format:\n" + json.dumps(
                    output_format, indent=2, ensure_ascii=False
                )
            tasks.append(
                SuiteTask(
                    id=f"financial_analysis/{path.stem}",
                    prompt=prompt,
                    meta={
                        "servers": [s["name"] for s in config.get("mcp_servers", [])],
                        "evaluators": config["evaluators"],
                        "output_format": output_format,
                    },
                )
            )
        return tasks

    def _functions(self) -> tuple[dict[str, Any], dict[str, Any], Any]:
        """The vendored evaluation and comparison functions, imported from
        the vendored tree."""
        with _IMPORT:
            root = str(self.root)
            if root not in sys.path:
                sys.path.insert(0, root)
            # The vendored tree stays as pinned: no bytecode is written in it.
            saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True
            try:
                functions = importlib.import_module("mcpuniverse.evaluator.functions")
                importlib.import_module("mcpuniverse.evaluator.yfinance.functions")
            finally:
                sys.dont_write_bytecode = saved
        return (
            functions.EVALUATION_FUNCTIONS,
            functions.COMPARISON_FUNCTIONS,
            functions.FunctionResult,
        )

    def _evaluate(self, task: SuiteTask, answer: str, requests: Replay) -> tuple[bool, str | None]:
        """The task's evaluators on ``answer``: whether it passed, and the
        cause of a fail when a comparison could not read the answer."""
        evaluation, comparison, result_type = self._functions()

        async def run() -> tuple[bool, str | None]:
            for evaluator in task.meta["evaluators"]:
                if evaluator.get("func") != "json":
                    raise GradeError(
                        f"mcp-universe: unsupported evaluator {evaluator.get('func')!r}"
                    )
                # As MCP-Universe's evaluator runs it: the answer as a
                # FunctionResult through `json`, then the comparison on the
                # decoded value (an answer that is not JSON fails).
                try:
                    decoded = await evaluation["json"](result_type(result=answer))
                except (ValueError, AssertionError):
                    return False, None
                op = evaluator["op"]
                # A comparison MCP-Universe does not have, or one that gives
                # no (passed, reason) pair, is the harness's: neither is the
                # answer's (E2 of the architect's read of #560).
                try:
                    compare = comparison[op]
                except KeyError:
                    raise GradeError(
                        f"mcp-universe: the task names a comparison MCP-Universe does not have:"
                        f" {op!r}"
                    ) from None
                try:
                    got = await compare(
                        decoded.result, evaluator.get("value"), evaluator.get("op_args")
                    )
                except GradeError:
                    raise
                except Exception as error:
                    # A request of the grader's own failed (live) or is not
                    # in the recording (replay): the harness's, whatever the
                    # comparison raised after it (#551, criterion 3).
                    if requests.failed or requests.missing:
                        raise
                    # The comparison could not read the answer (a number, a
                    # list, a string or null where it expects an object): the
                    # model's failed answer. MCP-Universe's own evaluator
                    # counts any exception as failed, "Execution error"
                    # (`Evaluator.evaluate`, mcpuniverse/evaluator/
                    # evaluator.py lines 131 to 151 at the pin); the adapter
                    # follows it. The cause names the comparison and the
                    # exception's class, never its text, which can hold the
                    # answer or a market value (X1 of the review of #450).
                    return False, f"{op} raised {type(error).__name__}"
                if not (isinstance(got, tuple) and len(got) == 2):
                    raise GradeError(f"mcp-universe: {op} gave no (passed, reason) pair")
                passed, _reason = got
                if not passed:
                    return False, None
            return True, None

        return asyncio.run(run())

    def servers(self, task: SuiteTask) -> dict[str, ServerSpec]:
        """The servers the task names (``mcp_servers``), from the suite's image."""
        specs = {}
        for name in task.meta["servers"]:
            if name not in SERVERS:
                raise GradeError(f"mcp-universe: task {task.id} names an unknown server {name!r}")
            argv, network = SERVERS[name]
            specs[name] = ServerSpec(image=self.image("servers"), argv=argv, network=network)
        return specs

    def finish(self, task_id: str, attempt_dir: Path) -> None:
        """Grades live once, recording the Yahoo responses the evaluators read
        (``grader-http.jsonl``), so ``grade`` and ``bench regrade`` replay them
        offline. It runs in the harness on the host, as MCP-Universe's own
        evaluators do, not in the servers' containers."""
        try:
            self.record(task_id, attempt_dir)
        except GradeError:
            raise
        except Exception as error:  # the grader's own code, live: say what broke
            raise GradeError(
                f"mcp-universe: the graders' recording failed: {type(error).__name__}: {error}"
            ) from error

    def record(self, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
        """Grades live, writing the graders' responses to the attempt's
        recording (during a real run): the grade and its cause, as
        ``graded`` gives them on the recording."""
        task = self.task(task_id)
        answer = (Path(attempt_dir) / ANSWER).read_text(encoding="utf-8")
        with yahoo("record", Path(attempt_dir) / RECORDING) as requests:
            graded = self._evaluate(task, answer, requests)
        # A request failed and the comparison said nothing of it: the grade
        # rests on data the grader did not get, so it is the harness's, as
        # a replay of the recording says (E3 of the architect's read of
        # #560).
        if requests.failed:
            raise GradeError(
                f"mcp-universe: {len(requests.failed)} of the grader's requests failed, the first"
                f" {requests.failed[0]}"
            )
        return graded

    def graded(self, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
        """``grade``, with the cause it found (#551). ``grade`` stays the
        one entry point, so a stand-in for it is what the runner runs."""
        _SAID.cause = None
        passed = self.grade(task_id, attempt_dir)
        return passed, None if passed else _SAID.cause

    def grade(self, task_id: str, attempt_dir: Path) -> bool:
        passed, _SAID.cause = self._replayed(task_id, attempt_dir)
        return passed

    def _replayed(self, task_id: str, attempt_dir: Path) -> tuple[bool, str | None]:
        """The grade and its cause on the attempt's recording, offline."""
        task = self.task(task_id)
        try:
            answer = (Path(attempt_dir) / ANSWER).read_text(encoding="utf-8")
        except OSError as error:
            raise GradeError(f"mcp-universe: the attempt has no {ANSWER}: {error}") from error
        with yahoo("replay", Path(attempt_dir) / RECORDING) as replay:
            try:
                graded = self._evaluate(task, answer, replay)
            except GradeError:
                raise
            except Exception as error:
                if replay.missing:
                    # The miss is the cause; what the grader did with it
                    # comes after (#714).
                    raise GradeError(
                        f"mcp-universe: the recording does not hold {len(replay.missing)} of the"
                        f" grader's requests, the first {replay.missing[0]}; the grader then"
                        f" failed: {error}"
                    ) from error
                raise GradeError(
                    f"mcp-universe: the grader failed on the recording: {error}"
                ) from error
        if replay.unread:
            # A grader that could not read has not graded (#700).
            names = ", ".join(sorted(set(replay.unread)))
            raise GradeError(
                f"mcp-universe: the grader read what the replayed response does not have: {names}"
            )
        if replay.missing:
            raise GradeError(
                f"mcp-universe: the recording does not hold {len(replay.missing)} of the grader's"
                f" requests, the first {replay.missing[0]}"
            )
        if replay.failed:
            raise GradeError(
                f"mcp-universe: the recording holds {len(replay.failed)} of the grader's requests"
                f" that failed, the first {replay.failed[0]}"
            )
        return graded
