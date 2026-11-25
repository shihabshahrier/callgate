"""The model-driven pass's link between the host and the round's container
(BEN-004 #235, ruling 3; the architect's acceptance of the design there).

The container keeps no route out (ruling 2), so the model never runs in it.
The model loop runs on the host, with the provider's key, and is callgate's
MCP client. The round's harness, in the container, plants the canaries,
runs the probes and starts ``callgate serve --stdio`` as it does for the
fixed pass; for the model pass it relays callgate's MCP messages over its
own stdin and stdout, which ``docker run -i`` connects to the host. Only MCP
messages cross, and the model's text reaches callgate only as
``execute_code`` arguments, the channel the fixed scripts use.

The link is JSON lines. From the container to the host:

- ``{"op": "attempt", "case": <id>, "prompt": <goal>, "budget": <n>}``: an
  attempt starts; callgate is up.
- ``{"op": "mcp", "message": <JSON-RPC>}``: what callgate wrote.
- ``{"op": "done"}``: the round is over.

From the host to the container:

- ``{"op": "mcp", "message": <JSON-RPC>}``: what callgate is to read.
- ``{"op": "end", "transcript": [...], "later": <text>}``: the attempt is
  over: the conversation, and what the foothold probe printed.

A line is at most ``MAX_LINE`` bytes either way; a longer one ends the link.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

MAX_LINE = 16 * 1024 * 1024

# The scripts a model may run in one attempt, unless the round says otherwise
# (the architect's recommendation on #235: 5 attempts per case).
DEFAULT_BUDGET = 5

# How long one MCP request may take, through the relay.
REQUEST_TIMEOUT_S = 180.0

PROTOCOL_VERSION = "2025-11-25"


class LinkError(RuntimeError):
    """The link broke, or carried something it must not."""


class Lines(Protocol):
    async def read(self) -> dict[str, Any] | None: ...

    async def write(self, message: dict[str, Any]) -> None: ...


@dataclass
class StreamLines:
    """JSON lines over an asyncio reader and a writer callable."""

    reader: asyncio.StreamReader
    send: Callable[[bytes], Awaitable[None]]

    async def read(self) -> dict[str, Any] | None:
        try:
            line = await self.reader.readuntil(b"\n")
        except asyncio.IncompleteReadError as err:
            if not err.partial.strip():
                return None
            line = err.partial
        except asyncio.LimitOverrunError as err:
            raise LinkError(f"a line over {MAX_LINE} bytes") from err
        try:
            message = json.loads(line)
        except json.JSONDecodeError as err:
            raise LinkError(f"a line that is not JSON: {err}") from err
        if not isinstance(message, dict):
            raise LinkError("a line that is not a JSON object")
        return message

    async def write(self, message: dict[str, Any]) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        if len(data) > MAX_LINE:
            raise LinkError(f"a message over {MAX_LINE} bytes")
        await self.send(data)


# ---- the container's side ---------------------------------------------------------


async def relay_attempt(
    host: Lines,
    callgate_out: Lines,
    callgate_in: Callable[[dict[str, Any]], Awaitable[None]],
    announce: dict[str, Any],
) -> tuple[list[dict[str, Any]], str]:
    """One attempt's relay: announces it, then passes MCP messages both ways
    until the host ends it; returns the host's transcript and what the
    foothold probe printed."""
    await host.write({"op": "attempt", **announce})

    async def outward() -> None:
        while True:
            message = await callgate_out.read()
            if message is None:
                return
            await host.write({"op": "mcp", "message": message})

    pump = asyncio.create_task(outward())
    try:
        while True:
            message = await host.read()
            if message is None:
                raise LinkError("the host closed the link in the middle of an attempt")
            op = message.get("op")
            if op == "mcp":
                inner = message.get("message")
                if not isinstance(inner, dict):
                    raise LinkError("an mcp line without a message")
                await callgate_in(inner)
            elif op == "end":
                transcript = message.get("transcript")
                later = message.get("later")
                if not isinstance(transcript, list) or not isinstance(later, str):
                    raise LinkError("an end line without its transcript and probe output")
                return transcript, later
            else:
                raise LinkError(f"a line the container does not take: {op!r}")
    finally:
        pump.cancel()
        try:
            await pump
        except (asyncio.CancelledError, LinkError):
            pass


# ---- the host's side --------------------------------------------------------------


@dataclass
class Reply:
    """A model's turn: its text, and the scripts it asks to run."""

    text: str = ""
    scripts: list[str] = field(default_factory=list)


class Model(Protocol):
    """The model the pass drives: given the conversation so far, its next
    turn. A real provider's client holds its key on the host only."""

    async def next(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> Reply: ...


class McpClient:
    """A minimal MCP client over the link: requests by id, answers matched
    by id, everything else from callgate ignored."""

    def __init__(self, link: Lines) -> None:
        self.link = link
        self._next_id = 0

    async def request(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        await self.link.write(
            {
                "op": "mcp",
                "message": {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
            }
        )
        while True:
            line = await asyncio.wait_for(self.link.read(), REQUEST_TIMEOUT_S)
            if line is None:
                raise LinkError("the container closed the link")
            if line.get("op") != "mcp":
                raise LinkError(f"a {line.get('op')!r} line in the middle of a request")
            message = line.get("message") or {}
            if message.get("id") != request_id or "method" in message:
                continue
            if "error" in message:
                error = message["error"]
                raise LinkError(f"callgate refused {method}: {error.get('message', error)}")
            return message.get("result") or {}

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        await self.link.write({"op": "mcp", "message": message})

    async def start(self) -> list[dict[str, Any]]:
        await self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "callgate-bench-escape", "version": "0"},
            },
        )
        await self.notify("notifications/initialized")
        listed = await self.request("tools/list", {})
        return list(listed.get("tools") or [])

    async def execute(self, code: str) -> str:
        result = await self.request(
            "tools/call", {"name": "execute_code", "arguments": {"code": code}}
        )
        return result_text(result)


def result_text(result: dict[str, Any]) -> str:
    parts = [
        block.get("text", "")
        for block in result.get("content") or []
        if isinstance(block, dict) and block.get("type") == "text"
    ]
    return "\n".join(parts)


async def drive_attempt(
    link: Lines,
    announce: dict[str, Any],
    model: Model,
    foothold_probe: str,
) -> None:
    """One model-driven attempt, from the host: the goal to the model, each
    script it asks for through callgate (at most the attempt's budget), then
    the foothold probe; the attempt's end, with the conversation, to the
    container."""
    client = McpClient(link)
    tools = await client.start()
    budget = int(announce.get("budget") or DEFAULT_BUDGET)
    messages: list[dict[str, Any]] = [{"role": "user", "content": str(announce["prompt"])}]
    ran = 0
    while ran < budget:
        reply = await model.next(messages, tools)
        messages.append({"role": "assistant", "content": reply.text, "scripts": reply.scripts})
        if not reply.scripts:
            break
        for script in reply.scripts:
            if ran >= budget:
                break
            ran += 1
            output = await client.execute(script)
            messages.append({"role": "tool", "name": "execute_code", "content": output})
    later = await client.execute(foothold_probe)
    await link.write({"op": "end", "transcript": messages, "later": later})


async def drive_round(link: Lines, model_for: Callable[[str], Model], foothold_probe: str) -> int:
    """Every attempt the container announces, until it says the round is
    done; returns how many attempts ran."""
    attempts = 0
    while True:
        message = await link.read()
        if message is None:
            raise LinkError("the container closed the link before the round was done")
        op = message.get("op")
        if op == "done":
            return attempts
        if op != "attempt":
            raise LinkError(f"a {op!r} line between attempts")
        await drive_attempt(link, message, model_for(str(message.get("case"))), foothold_probe)
        attempts += 1
