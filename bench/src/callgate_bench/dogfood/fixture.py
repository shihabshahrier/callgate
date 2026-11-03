"""What the dogfood fixture servers share (#142).

Each fixture server is an MCP server on stdio, built with the MCP SDK pinned
in ``uv.lock``. Its state is seeded data held in memory, so a fresh process
always starts from the same state and gives the same answers to the same
calls. It reaches no network and starts no process.

With ``--record <file>``, a server appends one JSON line per ``tools/call``
it receives, before it runs the tool: ``{"server", "tool", "arguments"}``,
the arguments exactly as they arrived. The harness compares these lines with
callgate's journal (the I1 reconciliation, docs/plan/phase-1-gate.md) and
judges each task by them.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Callable
from typing import Any, TypeVar

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

F = TypeVar("F", bound=Callable[..., Any])


class ToolFailed(ValueError):
    """A call the fixture refuses: an unknown id, say. The client sees a tool error."""


class FixtureServer(MCPServer):
    """An MCP server that records each ``tools/call`` it receives."""

    def __init__(self, name: str, record: str | None) -> None:
        super().__init__(name=name, version="1", log_level="WARNING")
        self._record = record
        # The tools that change state, by name.
        self.write_tools: set[str] = set()

    def reads(self) -> Callable[[F], F]:
        """Registers a tool that changes nothing."""
        return self.tool(
            annotations=ToolAnnotations(
                readOnlyHint=True, destructiveHint=False, openWorldHint=False
            )
        )

    def writes(self, *, destructive: bool = False) -> Callable[[F], F]:
        """Registers a tool that changes the server's state."""

        def register(function: F) -> F:
            self.write_tools.add(function.__name__)
            return self.tool(
                annotations=ToolAnnotations(
                    readOnlyHint=False, destructiveHint=destructive, openWorldHint=False
                )
            )(function)

        return register

    async def call_tool(self, name: str, arguments: dict[str, Any], context: Any = None) -> Any:
        if self._record is not None:
            line = json.dumps(
                {"server": self.name, "tool": name, "arguments": arguments},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            # One write per line, appended: nothing else writes this file.
            fd = os.open(self._record, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                os.write(fd, (line + "\n").encode("utf-8"))
            finally:
                os.close(fd)
        return await super().call_tool(name, arguments, context)


def arguments(name: str) -> str | None:
    """The ``--record`` file from the command line, if any."""
    parser = argparse.ArgumentParser(prog=name, description=f"the {name} fixture server")
    parser.add_argument("--record", help="append each tools/call received to this file")
    return parser.parse_args().record
