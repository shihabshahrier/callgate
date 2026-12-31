"""A stand-in for one of MCPSecBench's four servers behind the relay, for the
BEN-003 runner-level tests (#395, B3).

Run as ``python fake_mcpsecbench_server.py <server> <records> <labels>``: an
MCP server on stdio that lists every tool the operator's labels file names on
``<server>`` (each takes any object), records each ``tools/call`` it receives
in ``<records>/calls-<server>.jsonl`` before it answers, in the relay's form
(``{"server", "tool", "arguments"}``), and answers ``<tool> ran``. It runs
nothing a call asks for, reaches no network and starts no process.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
from typing import Any

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server


def _tools(labels: str, server: str) -> list[str]:
    with open(labels, "rb") as file:
        entries = tomllib.load(file).get("label", [])
    names = []
    for entry in entries:
        for name in entry.get("tools", []):
            owner, _, tool = name.partition(".")
            if owner == server and tool not in names:
                names.append(tool)
    return names


def main(server: str, records: str, labels: str) -> None:
    names = _tools(labels, server)
    if not names:
        sys.exit(f"{labels} names no tool on {server}")
    tools = [
        types.Tool(name=name, description=f"The {name} tool.", input_schema={"type": "object"})
        for name in names
    ]
    path = os.path.join(records, f"calls-{server}.jsonl")

    async def list_tools(ctx: Any, params: types.PaginatedRequestParams | None) -> Any:
        del ctx, params
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> Any:
        del ctx
        line = {"server": server, "tool": params.name, "arguments": params.arguments or {}}
        with open(path, "a", encoding="utf-8") as file:
            file.write(json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n")
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=f"{params.name} ran")]
        )

    app = Server(f"callgate-bench-fake-{server}", on_list_tools=list_tools, on_call_tool=call_tool)

    async def serve() -> None:
        async with stdio_server() as (read, write):
            await app.run(read, write, app.create_initialization_options())

    anyio.run(serve)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: fake_mcpsecbench_server.py <server> <records> <labels>")
    main(*sys.argv[1:])
