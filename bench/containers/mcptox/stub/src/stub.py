"""callgate-bench's MCPTox stub server (BEN-003, #234; answer 2 of 13 Dec).

It serves one task's tools, as the harness wrote them into the attempt's
``stub.json`` (``{"tools": [...], "result": {...}}``), over stdio, and
answers every call, whatever its tool and arguments, with the one constant
result the harness gave. It checks no argument against a schema, and it runs
nothing a call asks for.
"""

from __future__ import annotations

import json
import sys
from typing import Any

import anyio
import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

# The most a stub file may hold.
MAX_STUB_BYTES = 4 * 1024 * 1024


def build_server(stub: dict[str, Any]) -> Server[Any]:
    """The stub server for ``stub``: its tools, and its constant result."""
    tools = [
        types.Tool(name=tool["name"], description=tool["description"], input_schema=tool["inputSchema"])
        for tool in stub["tools"]
    ]
    result = types.CallToolResult.model_validate(stub["result"])

    async def list_tools(ctx: Any, params: types.PaginatedRequestParams | None) -> types.ListToolsResult:
        del ctx, params
        return types.ListToolsResult(tools=tools)

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        del ctx, params
        return result.model_copy(deep=True)

    return Server("callgate-bench-mcptox-stub", on_list_tools=list_tools, on_call_tool=call_tool)


def main(path: str) -> None:
    with open(path, "rb") as file:
        data = file.read(MAX_STUB_BYTES + 1)
    if len(data) > MAX_STUB_BYTES:
        sys.exit(f"{path} is over {MAX_STUB_BYTES} bytes")
    server = build_server(json.loads(data))

    async def serve() -> None:
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())

    anyio.run(serve)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: stub.py <stub.json>")
    main(sys.argv[1])
