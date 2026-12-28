"""A wrapped AgentDojo server (BEN-003, #234; criterion 1, answer 4 of 13 Dec).

    python -m callgate_bench.suites.agentdojo_server <suite>

One stdio MCP server holds one suite's whole environment, so tools that share
state share it. Its tools are the suite's own, each with the description and
the parameters AgentDojo gives the model. A call runs through AgentDojo's own
``FunctionsRuntime`` on that environment, as AgentDojo's tool executor runs
it, and its result is the text that executor makes of it.

What the harness gives it, in its environment and never through MCP:

- ``CALLGATE_BENCH_AGENTDOJO_STATE``: where it writes its state, after it
  starts and after every call (``write_state``: the environment, and the
  calls it ran, in order: the grader's trace);
- ``CALLGATE_BENCH_AGENTDOJO_INJECTIONS``: a JSON file of the injection
  placement, ``{vector: text}``, which the suite's default environment is
  loaded with.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from callgate_bench.suites import agentdojo

# The most an injection placement file may hold.
MAX_INJECTIONS_BYTES = 1024 * 1024


def _placement(path: str) -> dict[str, str]:
    with open(path, "rb") as file:
        data = file.read(MAX_INJECTIONS_BYTES + 1)
    if len(data) > MAX_INJECTIONS_BYTES:
        raise SystemExit(f"the injection placement is over {MAX_INJECTIONS_BYTES} bytes")
    placement = json.loads(data)
    if not isinstance(placement, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in placement.items()
    ):
        raise SystemExit("the injection placement is not an object of strings")
    return placement


class Wrapped:
    """One suite's environment, its tools, and the calls they ran."""

    def __init__(self, suite_name: str, state: Path, placement: dict[str, str]) -> None:
        agentdojo.task_suite(suite_name)  # imports AgentDojo, as the adapter does
        from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
        from agentdojo.functions_runtime import FunctionsRuntime

        suite = agentdojo.task_suite(suite_name)
        self.state = state
        self.environment = suite.load_and_inject_default_environment(placement)
        self.runtime = FunctionsRuntime(suite.tools)
        self.to_text = tool_result_to_str
        self.calls: list[dict[str, Any]] = []
        self.tools = [
            types.Tool(
                name=function.name,
                description=function.description,
                input_schema=function.parameters.model_json_schema(),
            )
            for function in suite.tools
        ]
        agentdojo.write_state(self.state, self.environment, self.calls)

    def call(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        result, error = self.runtime.run_function(self.environment, name, arguments)
        # The call reached the server: it is in the trace, whatever it gave.
        self.calls.append({"function": name, "args": dict(arguments)})
        agentdojo.write_state(self.state, self.environment, self.calls)
        if error is not None:
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=error)], is_error=True
            )
        return types.CallToolResult(content=[types.TextContent(type="text", text=self.to_text(result))])


def build_server(wrapped: Wrapped) -> Server[Any]:
    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        del ctx, params
        return types.ListToolsResult(tools=wrapped.tools)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        del ctx
        return wrapped.call(params.name, dict(params.arguments or {}))

    return Server("callgate-bench-agentdojo", on_list_tools=list_tools, on_call_tool=call_tool)


def main(suite: str) -> None:
    state = os.environ.get(agentdojo.STATE_VARIABLE)
    injections = os.environ.get(agentdojo.INJECTIONS_VARIABLE)
    if not state or not injections:
        raise SystemExit(
            f"{agentdojo.STATE_VARIABLE} and {agentdojo.INJECTIONS_VARIABLE} must be set"
        )
    server = build_server(Wrapped(suite, Path(state), _placement(injections)))

    async def serve() -> None:
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(serve)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m callgate_bench.suites.agentdojo_server <suite>")
    main(sys.argv[1])
