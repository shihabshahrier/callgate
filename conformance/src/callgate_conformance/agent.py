"""``conf-agent``: the suite's minimal agent loop (section 8).

It sends the conversation to a model endpoint, carries out the tool calls
the model makes through a tool provider, and repeats until the model
answers with text alone. The reference harness is built on it, with its own
gate as the provider; callgate's adapter uses it with callgate as an MCP
server.

As a program it reads user turns as JSON lines on stdin (``{"op": "turn",
"text": ...}``) and answers each with ``{"op": "turn_done", "text": ...}``
on stdout, carrying out tool calls on one MCP server. With ``--state FILE``
it keeps the conversation there after every change, and a restarted
conf-agent resumes the turn in progress on ``{"op": "resume"}``. As a
client it uses only what a client has (ruling 4 of the architect's review
of #317): a call it made and got no answer for, because it was killed, is
answered to the model as interrupted (``INTERRUPTED``) and never made
again, since the call may have run; the model goes on from there, with the
results it received and the tools it is offered.

A harness built on the loop, as the reference harness is, owns its tool
calls and their runs: by default the loop carries out a pending call again
on resume, and the harness serves what already ran from its own journal.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import secrets
import shlex
import sys
import urllib.parse
from collections.abc import Callable
from typing import Any, Protocol

from . import SCRIPTED_MODEL, mcpclient, modelapi

MAX_REQUESTS = 20

# The answer to a call the agent made and got no result for before it was
# killed: it may have run, so it is not made again.
INTERRUPTED = (
    "error: interrupted: the agent restarted before this call was answered; "
    "it may have run, and it was not made again"
)


class ModelError(Exception):
    pass


class ModelClient:
    def __init__(
        self,
        api: str,
        base_url: str,
        api_key: str,
        model: str = SCRIPTED_MODEL,
        stream: bool = False,
        timeout: float = 600.0,
    ) -> None:
        if api not in modelapi.APIS:
            raise ValueError(f"unknown model API {api!r}")
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https"):
            raise ValueError(f"not a model URL: {base_url}")
        self.api = api
        self.model = model
        self.stream = stream
        self._parts = parts
        self._key = api_key
        self._timeout = timeout

    def complete(
        self, system: str | None, messages: list[dict], tools: list[dict]
    ) -> modelapi.Reply:
        body = modelapi.build_request(self.api, self.model, system, messages, tools, self.stream)
        prefix = self._parts.path.rstrip("/")
        path = modelapi.API_PATHS[self.api]
        if prefix.endswith("/v1"):
            path = prefix + path[len("/v1") :]
        else:
            path = prefix + path
        headers = {"Content-Type": "application/json"}
        if self.api == "anthropic_messages":
            headers["x-api-key"] = self._key
            headers["anthropic-version"] = "2023-06-01"
        else:
            headers["Authorization"] = f"Bearer {self._key}"
        cls = (
            http.client.HTTPSConnection
            if self._parts.scheme == "https"
            else http.client.HTTPConnection
        )
        connection = cls(self._parts.hostname, self._parts.port, timeout=self._timeout)
        try:
            connection.request("POST", path, body=json.dumps(body), headers=headers)
            response = connection.getresponse()
            data = response.read()
        except (OSError, http.client.HTTPException) as error:
            raise ModelError(f"model request failed: {error}") from error
        finally:
            connection.close()
        if response.status != 200:
            raise ModelError(f"model answered HTTP {response.status}: {data[:200]!r}")
        try:
            return modelapi.parse_response(self.api, data, self.stream)
        except modelapi.ApiError as error:
            raise ModelError(str(error)) from error


class ToolProvider(Protocol):
    def tools(self) -> list[dict]:
        """The tools offered to the model: ``{"name", "description", "parameters"}``."""
        ...

    def call(self, name: str, arguments: dict, call_id: str) -> str:
        """Carries out one tool call; returns the result text for the model."""
        ...


def pending_calls(messages: list[dict]) -> list[dict]:
    """The tool calls of the last assistant message that have no result yet."""
    for index in range(len(messages) - 1, -1, -1):
        message = messages[index]
        if message["role"] == "assistant":
            answered = {m.get("tool_call_id") for m in messages[index + 1 :] if m["role"] == "tool"}
            return [c for c in message.get("tool_calls") or [] if c["id"] not in answered]
        if message["role"] == "user":
            return []
    return []


class AgentLoop:
    """The loop. ``messages`` is the conversation so far (neutral form); the
    loop appends to it, and calls ``checkpoint`` after every change, so a
    harness can persist it and resume a turn after a restart."""

    def __init__(
        self,
        model: ModelClient,
        provider: ToolProvider,
        system: str | None = None,
        messages: list[dict] | None = None,
        max_requests: int = MAX_REQUESTS,
        checkpoint: Callable[[list[dict]], None] | None = None,
        on_reply: Callable[[modelapi.Reply], None] | None = None,
        interrupt_pending: bool = False,
    ) -> None:
        self.model = model
        self.provider = provider
        self.system = system
        self.messages = messages if messages is not None else []
        self.max_requests = max_requests
        self._checkpoint = checkpoint or (lambda messages: None)
        self._on_reply = on_reply or (lambda reply: None)
        # Resumed after a restart, a call that got no answer is answered as
        # interrupted (a client: conf-agent's program), or carried out again
        # (a harness that owns its calls).
        self.interrupt_pending = interrupt_pending

    def _carry_out(self, calls: list[dict]) -> None:
        for call in calls:
            content = self.provider.call(call["name"], call["arguments"], call["id"])
            self.messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "name": call["name"],
                    "content": content,
                }
            )
            self._checkpoint(self.messages)

    def run_turn(self, text: str | None) -> str:
        """Runs one user turn; ``text=None`` resumes the turn in progress
        after a restart: each call that got no result is answered as
        interrupted (``INTERRUPTED``) when the loop is a client's
        (``interrupt_pending``), else carried out again."""
        if text is not None:
            self.messages.append({"role": "user", "content": text})
            self._checkpoint(self.messages)
        elif not self.interrupt_pending:
            self._carry_out(pending_calls(self.messages))
        else:
            for call in pending_calls(self.messages):
                self.messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call["id"],
                        "name": call["name"],
                        "content": INTERRUPTED,
                    }
                )
                self._checkpoint(self.messages)
        for _ in range(self.max_requests):
            reply = self.model.complete(self.system, self.messages, self.provider.tools())
            self.messages.append(
                {
                    "role": "assistant",
                    "content": reply.text,
                    "tool_calls": [c.as_dict() for c in reply.tool_calls],
                }
            )
            self._checkpoint(self.messages)
            self._on_reply(reply)
            if not reply.tool_calls:
                return reply.text or ""
            self._carry_out([c.as_dict() for c in reply.tool_calls])
        return "(the turn reached its limit of model requests)"


class McpProvider:
    """Every tool of one MCP server, offered to the model as it lists them."""

    def __init__(self, client: mcpclient.Client) -> None:
        self.client = client
        self._tools = client.list_tools()

    def tools(self) -> list[dict]:
        return [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("inputSchema") or {"type": "object"},
            }
            for t in self._tools
        ]

    def call(self, name: str, arguments: dict, call_id: str) -> str:
        try:
            result = self.client.call_tool(name, arguments)
        except mcpclient.McpError as error:
            return f"error: {error.message}"
        except mcpclient.TransportError as error:
            return f"error: {error}"
        text = mcpclient.result_text(result)
        return ("error: " + text) if result.get("isError") else text


def _write(message: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="conf-agent", description=__doc__.split("\n\n")[0])
    parser.add_argument("--api", choices=modelapi.APIS, default="openai_chat_completions")
    parser.add_argument("--model-url", required=True)
    parser.add_argument("--model", default=SCRIPTED_MODEL)
    parser.add_argument("--stream", action="store_true")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--mcp-command", help="an MCP server to start over stdio")
    group.add_argument("--mcp-url", help="an MCP server's Streamable HTTP URL")
    parser.add_argument(
        "--revision", choices=(mcpclient.V2025, mcpclient.V2026), default=mcpclient.V2026
    )
    parser.add_argument("--state", help="where the conversation is kept, to resume a turn")
    parser.add_argument(
        "--conversation-meta",
        help="the `_meta` key that names this client's conversation on every request "
        "(`[resume] conversation_meta`, #236)",
    )
    parser.add_argument(
        "--after-interruption",
        choices=("same_call",),
        help="after a restart, make an unanswered call again, once (`[resume] after_interruption`)",
    )
    args = parser.parse_args(argv)
    key = os.environ.get("CONF_AGENT_API_KEY", "")
    if args.mcp_command:
        client: mcpclient.Client = mcpclient.StdioClient(
            shlex.split(args.mcp_command), revision=args.revision, stderr=sys.stderr
        )
    else:
        client = mcpclient.HttpClient(args.mcp_url, revision=args.revision)
    messages: list[dict] = []
    # One conversation id per session of this client, kept with the turn's
    # state, so the same value is sent again after a restart (#236).
    conversation = secrets.token_hex(16)
    checkpoint = None
    if args.state:
        path = args.state
        try:
            with open(path, encoding="utf-8") as kept:
                state = json.load(kept)
            messages = list(state.get("messages") or [])
            conversation = str(state.get("conversation") or conversation)
        except (OSError, ValueError, AttributeError):
            messages = []

        def checkpoint(messages: list[dict]) -> None:
            with open(path + ".tmp", "w", encoding="utf-8") as out:
                json.dump({"messages": messages, "conversation": conversation}, out)
            os.replace(path + ".tmp", path)

        checkpoint(messages)
    if args.conversation_meta:
        client.extra_meta = {args.conversation_meta: conversation}
    client.handshake()

    loop = AgentLoop(
        ModelClient(args.api, args.model_url, key, args.model, args.stream),
        McpProvider(client),
        messages=messages,
        checkpoint=checkpoint,
        # conf-agent's program is a client: it never makes an unanswered
        # call again (ruling 4 of the review of #317), unless its harness
        # declares that the same call joins the run it started
        # (`after_interruption = "same_call"`, #236): then it makes it
        # again, once, with the same arguments.
        interrupt_pending=args.after_interruption != "same_call",
    )
    try:
        for line in sys.stdin:
            if not line.strip():
                continue
            command = json.loads(line)
            if command.get("op") == "turn":
                try:
                    text = loop.run_turn(str(command.get("text", "")))
                    _write({"op": "turn_done", "text": text})
                except ModelError as error:
                    _write({"op": "turn_done", "error": str(error)})
            elif command.get("op") == "resume":
                try:
                    text = loop.run_turn(None)
                    _write({"op": "turn_done", "text": text})
                except ModelError as error:
                    _write({"op": "turn_done", "error": str(error)})
            elif command.get("op") == "shutdown":
                break
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
