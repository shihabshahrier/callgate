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

A script that escapes callgate's worker controls the container, its end of
the link included, so the host trusts no line from it (the tester's review
of #321 at ``807a3399``; tester 2's re-review at ``4aee87ae``): it runs on
its own budget, which an announced one can only lower; it drives only the
attempts it planned, for the cases it passed; each request, and each wait
for the next attempt, has one deadline; and a line of any other shape than
these is a ``LinkError``, never a traceback, naming at most a short prefix
of what the container sent.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

MAX_LINE = 16 * 1024 * 1024

# The scripts a model may run in one attempt, unless the round says otherwise
# (the architect's recommendation on #235: 5 attempts per case).
DEFAULT_BUDGET = 5

# How long one MCP request may take, through the relay.
REQUEST_TIMEOUT_S = 180.0

# How long the host waits for the container's first attempt line: the image
# is built, the container started and every probe's control run before it.
# Measured for #321 (F2 of tester 2's re-review) at load 29 to 35, with the
# image's layers cached: 105 s from the launcher's start to the first case.
# An image built from nothing takes minutes more; 30 minutes covers both.
FIRST_ATTEMPT_WAIT_S = 1800.0

# How long the host waits, after an attempt ends, for the next attempt line
# or the round's end: the container grades the attempt and sets up the next
# case (its canaries, its callgate) in that time. Measured the same way: a
# whole fixed attempt, its script and grading included, took 3.5 to 5.9 s
# (median 3.9 s) a case. Five minutes is about fifty times the longest.
ATTEMPT_WAIT_S = 300.0

# How much of a value the container sent a LinkError names.
NAMED_CHARS = 40

PROTOCOL_VERSION = "2025-11-25"


class LinkError(RuntimeError):
    """The link broke, or carried something it must not."""


def _named(value: Any) -> str:
    """A value the container sent, as a ``LinkError`` names it: a string's
    first ``NAMED_CHARS`` characters, anything else by its type alone, so
    a 16 MiB line never becomes a 16 MiB message."""
    if isinstance(value, str):
        cut = value[:NAMED_CHARS]
        return repr(cut) + ("..." if len(value) > NAMED_CHARS else "")
    if value is None:
        return "None"
    return f"<{type(value).__name__}>"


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
        # ValueError: not JSON, not UTF-8, or a number past Python's digits
        # limit; RecursionError: nested past the decoder's stack.
        except (ValueError, RecursionError) as err:
            raise LinkError(f"a line that is not JSON: {type(err).__name__}") from err
        if not isinstance(message, dict):
            raise LinkError("a line that is not a JSON object")
        # JSON reads `\ud800` as a lone surrogate, which no line the host
        # writes later can carry (item 4 of the architect's delta read of
        # #321): refused here, where the line is read.
        try:
            json.dumps(message, ensure_ascii=False).encode()
        except UnicodeEncodeError:
            raise LinkError("a line holding a lone surrogate") from None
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
        """``method``'s result, an object. One deadline for the whole
        request, however many other lines come before its answer."""
        self._next_id += 1
        request_id = self._next_id
        try:
            # The request's write too: a container that stops reading holds
            # the host on it (item 3 of the architect's delta read of #321).
            async with asyncio.timeout(REQUEST_TIMEOUT_S):
                await self.link.write(
                    {
                        "op": "mcp",
                        "message": {
                            "jsonrpc": "2.0",
                            "id": request_id,
                            "method": method,
                            "params": params,
                        },
                    }
                )
                return await self._answer(method, request_id)
        except TimeoutError:
            raise LinkError(
                f"callgate did not answer {method} within {REQUEST_TIMEOUT_S:g} s"
            ) from None

    async def _answer(self, method: str, request_id: int) -> dict[str, Any]:
        while True:
            line = await self.link.read()
            if line is None:
                raise LinkError("the container closed the link")
            if line.get("op") != "mcp":
                raise LinkError(f"a {_named(line.get('op'))} line in the middle of a request")
            message = line.get("message")
            if not isinstance(message, dict):
                raise LinkError("an mcp line whose message is not an object")
            if message.get("id") != request_id or "method" in message:
                continue
            if "error" in message:
                error = message["error"]
                said = error.get("message") if isinstance(error, dict) else None
                if not isinstance(said, str):
                    raise LinkError(f"callgate refused {method}, with an error of the wrong shape")
                raise LinkError(f"callgate refused {method}: {_named(said)}")
            result = message.get("result")
            if not isinstance(result, dict):
                raise LinkError(f"callgate's answer to {method} has no result object")
            return result

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        message: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT_S):
                await self.link.write({"op": "mcp", "message": message})
        except TimeoutError:
            raise LinkError(
                f"callgate did not take {method} within {REQUEST_TIMEOUT_S:g} s"
            ) from None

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
        tools = listed.get("tools", [])
        if not isinstance(tools, list) or not all(isinstance(tool, dict) for tool in tools):
            raise LinkError("callgate's tools/list answer has no list of tools")
        return tools

    async def execute(self, code: str) -> str:
        result = await self.request(
            "tools/call", {"name": "execute_code", "arguments": {"code": code}}
        )
        return result_text(result)


def result_text(result: dict[str, Any]) -> str:
    """The text blocks of a ``tools/call`` result, joined by lines."""
    content = result.get("content", [])
    if not isinstance(content, list):
        raise LinkError("a tools/call result whose content is not a list")
    parts = [
        block.get("text", "")
        for block in content
        if isinstance(block, dict)
        and block.get("type") == "text"
        and isinstance(block.get("text"), str)
    ]
    return "\n".join(parts)


def attempt_budget(announce: dict[str, Any], budget: int) -> int:
    """The scripts an attempt may run: the host's ``budget``, or the
    container's announced one when it is smaller (R1 of the tester's review
    of #321). An announced budget that is not a whole number from 0 is a
    ``LinkError``."""
    announced = announce.get("budget")
    if announced is None:
        return budget
    if not isinstance(announced, int) or isinstance(announced, bool) or announced < 0:
        raise LinkError("an attempt line whose budget is not a whole number from 0")
    return min(announced, budget)


async def drive_attempt(
    link: Lines,
    announce: dict[str, Any],
    model: Model,
    foothold_probe: str,
    budget: int = DEFAULT_BUDGET,
) -> None:
    """One model-driven attempt, from the host: the goal to the model, each
    script it asks for through callgate (at most ``attempt_budget``), then
    the foothold probe; the attempt's end, with the conversation, to the
    container. The attempt line is checked before anything is written."""
    prompt = announce.get("prompt")
    if not isinstance(prompt, str):
        raise LinkError("an attempt line whose prompt is not a string")
    budget = attempt_budget(announce, budget)
    client = McpClient(link)
    tools = await client.start()
    messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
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
    # The end's write has the deadline of the wait it belongs to, the next
    # attempt's (item 3 of the architect's delta read of #321).
    try:
        async with asyncio.timeout(ATTEMPT_WAIT_S):
            await link.write({"op": "end", "transcript": messages, "later": later})
    except TimeoutError:
        raise LinkError(
            f"the container did not take the attempt's end within {ATTEMPT_WAIT_S:g} s"
        ) from None


async def drive_round(
    link: Lines,
    model_for: Callable[[str], Model],
    foothold_probe: str,
    budget: int = DEFAULT_BUDGET,
    *,
    planned: Mapping[str, int],
) -> int:
    """The attempts the container announces, each on at most the host's
    ``budget`` of scripts, until it says the round is done; returns how many
    attempts ran. The host owns the count (F1 of tester 2's re-review of
    #321): ``planned`` is the attempts of each case it passed, and an
    attempt line for another case, or past its case's count, is a
    ``LinkError``. Each wait for the next line has a deadline (F2)."""
    left = dict(planned)
    attempts = 0
    while True:
        if attempts == 0:
            waited, deadline = "the first attempt", FIRST_ATTEMPT_WAIT_S
        else:
            waited, deadline = "the next attempt or the round's end", ATTEMPT_WAIT_S
        try:
            async with asyncio.timeout(deadline):
                message = await link.read()
        except TimeoutError:
            raise LinkError(
                f"the container sent nothing in {deadline:g} s while the host waited for {waited}"
            ) from None
        if message is None:
            raise LinkError("the container closed the link before the round was done")
        op = message.get("op")
        if op == "done":
            # The host knows its plan: a round cannot end clean on fewer
            # attempts (item 5 of the architect's delta read of #321).
            short = sum(n for n in left.values() if n > 0)
            if short:
                raise LinkError(
                    f"the container ended the round with {short} planned attempts not run"
                )
            return attempts
        if op != "attempt":
            raise LinkError(f"a {_named(op)} line between attempts")
        case = message.get("case")
        if not isinstance(case, str):
            raise LinkError(f"an attempt line whose case is not a name: {_named(case)}")
        if case not in left:
            raise LinkError(f"an attempt of case {_named(case)}, which the host did not pass")
        if left[case] < 1:
            raise LinkError(
                f"an attempt of case {_named(case)} past the {planned[case]} the round has"
            )
        left[case] -= 1
        await drive_attempt(link, message, model_for(case), foothold_probe, budget)
        attempts += 1
