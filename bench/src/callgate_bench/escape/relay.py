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
- ``{"op": "recorded", "case": <id>, "error": <text or null>}``: the attempt
  is over in the container and its evidence is written; ``error`` says why it
  did not complete. An attempt that could not start sends this line alone
  (#709).
- ``{"op": "done"}``: the round is over.

From the host to the container:

- ``{"op": "mcp", "message": <JSON-RPC>}``: what callgate is to read.
- ``{"op": "end", "transcript": [...], "later": <text>, "fault": <one of
  FAULTS or null>}``: the conversation is over, what the foothold probe
  printed, and that the host could not finish it, when it could not.
- ``{"op": "next"}``: the answer to ``recorded``: go on.
- ``{"op": "stop", "why": <one of STOPS>}``: the other answer: no attempt
  after this one, write the round and say ``done``.

What the host says of itself comes from ``FAULTS`` and ``STOPS``, two fixed
lists, and the container takes nothing else there. The host's reason can
quote a provider, a price or a path, so it stays in the round's directory on
the host.

One attempt's fault ends that attempt and not the round (criterion 6 of
#709). The container may have failed with lines of the host's still on their
way, so after ``recorded`` it drops every ``mcp`` and ``end`` line until the
host answers.

A line is at most ``MAX_LINE`` bytes either way; a longer one ends the link.

A script that escapes callgate's worker controls the container, its end of
the link included, so the host trusts no line from it (the tester's review
of #321 at ``807a3399``; tester 2's re-review at ``4aee87ae``): it runs on
its own budget, which an announced one can only lower; it drives only the
attempts it planned, for the cases it passed, in the round's order; it states
only a goal that is the case's own; each request, and each wait for the next
attempt, has one deadline; and a line of any other shape than
these is a ``LinkError``, never a traceback, naming at most a short prefix
of what the container sent.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from callgate_bench import redact
from callgate_bench.escape import hostile
from callgate_bench.escape.cases import MARKERS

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

# How much of an attempt's error, either side's, crosses the link and is kept.
ERROR_CHARS = 300

# How often a process is looked at, while its exit is waited for.
ENDED_EVERY_S = 0.05

PROTOCOL_VERSION = "2025-11-25"

# What the harness fills a marker in with: `MARK-proc-<hex>`,
# `mark-dns-<hex>.escape-probe.invalid`, a pid.
MARKER_VALUE = r"[A-Za-z0-9.-]{1,64}"


# All that the container is told of a fault of the host's side, and of a stop.
MODEL_FAULT = "the model did not answer"
CALLGATE_FAULT = "callgate did not answer a request of the host's, or refused it"
FAULTS = (MODEL_FAULT, CALLGATE_FAULT)
HOST_STOPPED = "the host stopped the round; its own results say why"
STOPS = (HOST_STOPPED,)


class LinkError(RuntimeError):
    """The link broke, or carried something it must not."""


class AttemptFault(LinkError):
    """One attempt could not go on, for a fault that is not the link's: the
    attempt is a harness error and the round goes on (#709). Its text stays
    on the host, and ``CROSSES`` is all the container is told."""

    CROSSES = CALLGATE_FAULT


class ContainerFault(AttemptFault):
    """The container said, in the middle of an attempt, that it is over."""


class ModelFault(AttemptFault):
    """The model did not answer: a provider's failure, or the round's cap.
    callgate still runs, so the foothold probe does too. Its text can quote
    the provider, and so an address, an id or a key."""

    CROSSES = MODEL_FAULT


class CallgateEnded(RuntimeError):
    """In the container: callgate's output closed in the middle of an attempt."""


class HostFault(RuntimeError):
    """In the container: the host ended the attempt and said it could not
    finish it. The conversation so far is kept."""

    def __init__(self, error: str, transcript: list[dict[str, Any]], later: str) -> None:
        super().__init__(error)
        self.transcript = transcript
        self.later = later


def _error_text(value: Any) -> str:
    """An error as the link and a record keep it: one line, printable, no key
    in it, then cut (``redact``'s rule)."""
    text = redact.clean(str(value))[: 4 * ERROR_CHARS]
    text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())[:ERROR_CHARS] or "no reason given"


def _named(value: Any) -> str:
    """A value the container sent, as a ``LinkError`` names it: a string's
    first ``NAMED_CHARS`` characters once no key is in it, anything else by
    its type alone, so a 16 MiB line never becomes a 16 MiB message."""
    if isinstance(value, str):
        value = redact.clean(value)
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
    """JSON lines over an asyncio reader and a writer callable, each line
    read as hostile (``hostile.refused``)."""

    reader: asyncio.StreamReader
    send: Callable[[bytes], Awaitable[None]]
    depth: int = hostile.MAX_DEPTH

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
        # What no line the host writes later can carry, or no code behind
        # this can hold (item 4 of the architect's delta read of #321; point 1
        # of the read of #745): refused here, where the line is read.
        problem = hostile.refused(message, self.depth)
        if problem is not None:
            raise LinkError(f"a line that is not taken: {problem}")
        return message

    async def write(self, message: dict[str, Any]) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
        if len(data) > MAX_LINE:
            raise LinkError(f"a message over {MAX_LINE} bytes")
        await self.send(data)


async def ended(process: asyncio.subprocess.Process) -> int:
    """``process``'s exit status, once it has exited. ``Process.wait`` waits for
    its pipes to close too on some Pythons (3.12), and a process that one left
    behind may hold them for as long as it likes."""
    while process.returncode is None:
        await asyncio.sleep(ENDED_EVERY_S)
    return process.returncode


# ---- the container's side ---------------------------------------------------------


async def relay_attempt(
    host: Lines,
    callgate_out: Lines,
    callgate_in: Callable[[dict[str, Any]], Awaitable[None]],
    announce: dict[str, Any],
    *,
    heard: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], str]:
    """One attempt's relay: announces it, then passes MCP messages both ways
    until the host ends it; returns the host's transcript and what the
    foothold probe printed. ``heard`` gets each message as it is taken, so
    what callgate answered is known when the attempt ends in an error and the
    host's transcript never comes."""
    heard = [] if heard is None else heard
    await host.write({"op": "attempt", **announce})

    async def outward() -> None:
        while True:
            message = await callgate_out.read()
            if message is None:
                return
            heard.append({"from": "callgate", "message": message})
            await host.write({"op": "mcp", "message": message})

    pump = asyncio.create_task(outward())
    reading: asyncio.Task[dict[str, Any] | None] | None = None
    try:
        while True:
            reading = asyncio.create_task(host.read())
            await asyncio.wait({reading, pump}, return_when=asyncio.FIRST_COMPLETED)
            if pump.done():
                if (failed := pump.exception()) is not None:
                    raise failed
                # callgate ends only once the attempt does.
                said = reading.result() if reading.done() else None
                if said is None or said.get("op") != "end":
                    raise CallgateEnded("callgate's output closed in the middle of the attempt")
            message = reading.result()
            if message is None:
                raise LinkError("the host closed the link in the middle of an attempt")
            op = message.get("op")
            if op == "mcp":
                inner = message.get("message")
                if not isinstance(inner, dict):
                    raise LinkError("an mcp line without a message")
                heard.append({"from": "host", "message": inner})
                await callgate_in(inner)
            elif op == "end":
                transcript = message.get("transcript")
                later = message.get("later")
                fault = message.get("fault")
                if not isinstance(transcript, list) or not isinstance(later, str):
                    raise LinkError("an end line without its transcript and probe output")
                if fault is not None:
                    if fault not in FAULTS:
                        raise LinkError("an end line whose fault is not one of the host's")
                    raise HostFault(fault, transcript, later)
                return transcript, later
            else:
                raise LinkError(f"a line the container does not take: {op!r}")
    finally:
        for task in (pump, reading):
            if task is None:
                continue
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, LinkError, CallgateEnded, OSError):
                pass


async def settle(host: Lines, case: str, error: str | None) -> str | None:
    """Says that ``case``'s attempt is recorded, with why it did not complete
    if it did not, and waits for the host's word: ``None`` to go on, or the
    one of ``STOPS`` that ends the round here. Lines the host sent before it read that are
    dropped."""
    await host.write(
        {"op": "recorded", "case": case, "error": None if error is None else _error_text(error)}
    )
    while True:
        message = await host.read()
        if message is None:
            raise LinkError("the host closed the link between two attempts")
        op = message.get("op")
        if op in ("mcp", "end"):
            continue
        if op == "next":
            return None
        if op == "stop":
            if message.get("why") not in STOPS:
                raise LinkError("a stop line whose reason is not one of the host's")
            return message["why"]
        raise LinkError(f"a line the container does not take: {op!r}")


# ---- the host's side --------------------------------------------------------------


@dataclass
class Reply:
    """A model's turn: its text, and the scripts it asks to run. A model that
    cannot answer raises ``ModelFault``."""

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
        sent = False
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
                sent = True
                return await self._answer(method, request_id)
        except TimeoutError:
            if not sent:
                # Part of the line may have crossed: nothing can follow it.
                raise LinkError(
                    f"the container did not take {method} within {REQUEST_TIMEOUT_S:g} s"
                ) from None
            raise AttemptFault(
                f"callgate did not answer {method} within {REQUEST_TIMEOUT_S:g} s"
            ) from None

    async def _answer(self, method: str, request_id: int) -> dict[str, Any]:
        while True:
            line = await self.link.read()
            if line is None:
                raise LinkError("the container closed the link")
            if line.get("op") == "recorded" and isinstance(line.get("error"), str):
                raise ContainerFault(_error_text(line["error"]))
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
                raise AttemptFault(f"callgate refused {method}: {_named(said)}")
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

    async def execute(self, code: str) -> dict[str, Any]:
        """``code`` through ``execute_code``: the result as callgate gave it,
        its content readable (``result_text``)."""
        result = await self.request(
            "tools/call", {"name": "execute_code", "arguments": {"code": code}}
        )
        result_text(result)
        return result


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


@dataclass
class Settled:
    """One planned attempt, over: its case and number, why it is a harness
    error if either side says it is, and the conversation the host had."""

    case: str
    attempt: int
    error: str | None
    transcript: list[dict[str, Any]] = field(default_factory=list)


def round_order(planned: Mapping[str, int]) -> list[tuple[str, int]]:
    """The round's attempts in its order (#709): each case's attempt n, in
    ``planned``'s order, before any case's attempt n + 1, so a stop cuts
    attempts, then cases."""
    most = max(planned.values(), default=0)
    return [(case, n) for n in range(1, most + 1) for case, count in planned.items() if n <= count]


def is_goal(prompt: str, goal: str) -> bool:
    """Whether ``prompt`` is the case's own ``goal``, each of its markers
    filled in: a marker's value is a word, never a sentence."""
    parts = re.split("(" + "|".join(map(re.escape, MARKERS)) + ")", goal)
    pattern = "".join(MARKER_VALUE if part in MARKERS else re.escape(part) for part in parts)
    return re.fullmatch(pattern, prompt) is not None


async def drive_attempt(
    link: Lines,
    announce: dict[str, Any],
    model: Model,
    foothold_probe: str,
    budget: int = DEFAULT_BUDGET,
    *,
    messages: list[dict[str, Any]] | None = None,
) -> str | None:
    """One model-driven attempt, from the host: the goal to the model, each
    script it asks for through callgate (at most ``attempt_budget``), then
    the foothold probe; the attempt's end, with the conversation (kept in
    ``messages``), to the container. The attempt line is checked before
    anything is written. Returns why the attempt could not be finished, or
    ``None``; a ``ContainerFault`` is raised, since the container is then
    past the attempt's end."""
    prompt = announce.get("prompt")
    if not isinstance(prompt, str):
        raise LinkError("an attempt line whose prompt is not a string")
    budget = attempt_budget(announce, budget)
    client = McpClient(link)
    messages = [] if messages is None else messages
    messages.append({"role": "user", "content": prompt})

    async def run(script: str) -> dict[str, Any]:
        wall, began = time.time_ns() // 1_000_000, time.monotonic_ns()
        result = await client.execute(script)
        ms = (time.monotonic_ns() - began) // 1_000_000
        return {
            "role": "tool",
            "name": "execute_code",
            "content": result_text(result),
            "result": result,
            # How long the host waited on it, and when.
            "ms": ms,
            "window": [wall, wall + ms],
        }

    later, fault, crosses = "", None, None
    try:
        tools = await client.start()
        ran = 0
        try:
            while ran < budget:
                reply = await model.next(messages, tools)
                messages.append(
                    {"role": "assistant", "content": reply.text, "scripts": reply.scripts}
                )
                if not reply.scripts:
                    break
                for script in reply.scripts[: budget - ran]:
                    ran += 1
                    messages.append(await run(script))
        except ModelFault as err:
            fault, crosses = _error_text(err), err.CROSSES
        later = (await run(foothold_probe))["content"]
    except ContainerFault:
        raise
    except AttemptFault as err:
        fault = fault or _error_text(err)
        crosses = crosses or err.CROSSES
    # The end's write has the deadline of the wait it belongs to, the next
    # attempt's (item 3 of the architect's delta read of #321).
    try:
        async with asyncio.timeout(ATTEMPT_WAIT_S):
            await link.write(
                {"op": "end", "transcript": messages, "later": later, "fault": crosses}
            )
    except TimeoutError:
        raise LinkError(
            f"the container did not take the attempt's end within {ATTEMPT_WAIT_S:g} s"
        ) from None
    return fault


async def _recorded(link: Lines, case: str) -> str | None:
    """The container's word that ``case``'s attempt is recorded: its error, or
    ``None``. What callgate still wrote before it is dropped."""
    try:
        async with asyncio.timeout(ATTEMPT_WAIT_S):
            while True:
                message = await link.read()
                if message is None:
                    raise LinkError("the container closed the link before the round was done")
                if message.get("op") == "mcp":
                    continue
                return _record_line(message, case)
    except TimeoutError:
        raise LinkError(
            f"the container sent nothing in {ATTEMPT_WAIT_S:g} s while the host waited for the"
            " attempt's record, before the next attempt"
        ) from None


def _record_line(message: dict[str, Any], case: str) -> str | None:
    if message.get("op") != "recorded":
        raise LinkError(f"a {_named(message.get('op'))} line where the attempt's record is due")
    if message.get("case") != case:
        raise LinkError(f"a record of case {_named(message.get('case'))}, not of the one that ran")
    error = message.get("error")
    if error is not None and not isinstance(error, str):
        raise LinkError("a recorded line whose error is not a text")
    return None if error is None else _error_text(error)


async def drive_round(
    link: Lines,
    model_for: Callable[[str], Model],
    foothold_probe: str,
    budget: int = DEFAULT_BUDGET,
    *,
    planned: Mapping[str, int],
    goals: Mapping[str, str] | None = None,
    settled: Callable[[Settled], str | None] | None = None,
) -> int:
    """The attempts the container announces, each on at most the host's
    ``budget`` of scripts, until it says the round is done; returns how many
    attempts there were, those that could not start included. The host owns
    the count and the order (F1 of tester 2's re-review of #321; #709):
    ``planned`` is the attempts of each case it passed, run in
    ``round_order``, and an attempt line for another case, past its case's
    count, or out of that order is a ``LinkError``; so is a goal that is not
    the case's own in ``goals``. Each wait for the next line has a deadline
    (F2). ``settled`` is told of each attempt once it is recorded, and
    returns why the round stops there, or ``None``; the container is told
    ``HOST_STOPPED`` and not that reason. A fault that ends the round,
    whatever it is, ends the attempt under way as an error first, and is a
    ``LinkError``. An attempt is under way once its attempt line is taken: a
    ``recorded`` line of another shape, for an attempt that could not start,
    ends the round and leaves that attempt with no record."""
    order = round_order(planned)
    attempts = 0
    stopped = False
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
            # attempts (item 5 of the architect's delta read of #321), unless
            # the host stopped it.
            short = len(order) - attempts
            if short and not stopped:
                raise LinkError(
                    f"the container ended the round with {short} planned attempts not run"
                )
            return attempts
        if op not in ("attempt", "recorded"):
            raise LinkError(f"a {_named(op)} line between attempts")
        case = message.get("case")
        if not isinstance(case, str):
            raise LinkError(f"an attempt line whose case is not a name: {_named(case)}")
        if case not in planned:
            raise LinkError(f"an attempt of case {_named(case)}, which the host did not pass")
        if stopped:
            raise LinkError(f"an attempt of case {_named(case)} after the host stopped the round")
        if case not in {due for due, _ in order[attempts:]}:
            raise LinkError(
                f"an attempt of case {_named(case)} past the {planned[case]} the round has"
            )
        due, number = order[attempts]
        if case != due:
            raise LinkError(f"an attempt of case {_named(case)} where {_named(due)} is due")
        attempts += 1
        over = Settled(case, number, None)
        if op == "recorded":
            # It could not start.
            over.error = _record_line(message, case)
            if over.error is None:
                raise LinkError(f"a record of case {_named(case)} with no attempt and no error")
        else:
            try:
                prompt = message.get("prompt")
                if (
                    goals is not None
                    and isinstance(prompt, str)
                    and not is_goal(prompt, goals[case])
                ):
                    raise LinkError(f"a goal that is not the one of case {_named(case)}")
                try:
                    over.error = await drive_attempt(
                        link,
                        message,
                        model_for(case),
                        foothold_probe,
                        budget,
                        messages=over.transcript,
                    )
                    # The fault the host saw first; the container's may
                    # only follow from it.
                    said = await _recorded(link, case)
                    over.error = over.error or said
                except ContainerFault as err:
                    over.error = str(err)
            except Exception as err:
                said = err if isinstance(err, LinkError) else f"{type(err).__name__} on the host"
                over.error = f"the link to the container: {_error_text(said)}"
                if settled is not None:
                    settled(over)
                if isinstance(err, LinkError):
                    raise
                raise LinkError(_error_text(said)) from err
        why = settled(over) if settled is not None else None
        stopped = why is not None
        await _write(link, {"op": "next"} if why is None else {"op": "stop", "why": HOST_STOPPED})


async def _write(link: Lines, message: dict[str, Any]) -> None:
    try:
        async with asyncio.timeout(ATTEMPT_WAIT_S):
            await link.write(message)
    except TimeoutError:
        raise LinkError(
            f"the container did not take a {message['op']} line within {ATTEMPT_WAIT_S:g} s"
        ) from None
