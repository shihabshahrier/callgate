"""Fakes for the real-run tests (BEN-001, EXP-008; #142).

- ``FakeProvider``: an HTTP server on 127.0.0.1 that answers as the Anthropic
  Messages API (``POST /v1/messages``) and as an OpenAI-compatible Chat
  Completions API (``POST /v1/chat/completions``), from the recorded responses
  in ``recordings/``. A *model* (a function of the conversation) decides each
  answer. Every request is kept, with its headers and body, for the tests.
- Models: ``reference_model`` makes each dogfood task's reference calls, and
  variations of it leave calls out or call the wrong tool.
- ``callgate_wrapper``: a ``CALLGATE_BIN`` that records how the harness starts
  callgate (command line, working directory, environment, config file), then
  becomes the real binary.
- ``run_bench``: runs the ``bench`` command in a child process, with proxies
  that point nowhere so a request that misses the fake fails instead of
  leaving the box.

No test reaches a real provider or pays for a call.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import itertools
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
from support import CliResult, dump_toml

RECORDINGS = Path(__file__).parent / "recordings"

ANTHROPIC = "anthropic"
OPENAI = "openai-compatible"
PROVIDERS = (ANTHROPIC, OPENAI)

# Test models and their prices (USD per million tokens).
MODEL_IDS = {ANTHROPIC: "test-frontier-1", OPENAI: "test-open-1"}
PRICES = {
    ANTHROPIC: {"input_usd_per_mtok": 3.0, "output_usd_per_mtok": 15.0},
    OPENAI: {"input_usd_per_mtok": 0.2, "output_usd_per_mtok": 0.6},
}
# The variable an openai-compatible model names for its key (`key` in the
# round config); anthropic's is fixed.
KEY_VARIABLES = {ANTHROPIC: "ANTHROPIC_API_KEY", OPENAI: "BENCH_TEST_OPEN_API_KEY"}
CANARY_KEYS = {
    ANTHROPIC: "sk-ant-canary-142-4f1d9b7e2c",
    OPENAI: "sk-or-canary-142-8a3e6c0d5b",
}

# Output tokens the fake reports for every answer.
OUTPUT_TOKENS = 20

# Where requests that miss the fake go: a closed port on loopback.
DEAD_PROXY = "http://127.0.0.1:9"


# --- what the fake model says -------------------------------------------------------


@dataclass(frozen=True)
class Call:
    """A tool call: one of callgate's meta-tools, with its arguments."""

    name: str
    arguments: dict[str, Any]


@dataclass(frozen=True)
class Answer:
    """A final answer with no tool call."""

    text: str = "Done."


@dataclass(frozen=True)
class Refusal:
    """The provider's refusal: Anthropic's ``stop_reason: refusal``, OpenAI's
    ``message.refusal``."""


@dataclass(frozen=True)
class Status:
    """An error answer from ``recordings/<provider>/<recording>.json``:
    ``rate_limited`` (429), ``server_error`` (500), ``overloaded`` (529 from
    Anthropic, 503 from OpenAI) or ``bad_request`` (400), with optional extra
    headers (``retry-after``)."""

    recording: str
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Raw:
    """An answer given as it is: ``status`` and ``body``, for what no
    recording holds (an error body that quotes the key, say)."""

    status: int
    body: Any
    headers: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class Delay:
    """Wait ``seconds`` before answering with ``then``."""

    seconds: float
    then: Step


@dataclass(frozen=True)
class Reset:
    """Answer with ``then``'s status and headers and half its body, then
    close the connection: the provider served the request, and bills it, but
    the harness cannot read the answer (a reset mid-response)."""

    then: Step


@dataclass(frozen=True)
class CodeCalls:
    """Anthropic's programmatic tool calling (#442, C4): the model's code,
    run in the provider's container, pauses at ``calls``, each a
    ``tool_use`` block whose ``caller`` is that code execution run, in a
    response that names ``container``. The shape is the one the provider's
    "Programmatic tool calling" page gives."""

    calls: tuple[Call, ...]
    # None: the response names no container.
    container: str | None = "container_fake442"
    # The code execution run the calls come from: a fresh one when None, so
    # one run can pause several times under the same id.
    run: str | None = None
    # Runs of the model's code that ended earlier in the same response (a
    # ``code_execution_tool_result`` each, before the new run): True is one.
    ended: bool | int = False
    # The input tokens the response reports, in place of the request's size.
    input_tokens: int | None = None


@dataclass(frozen=True)
class CodeAnswer:
    """The model's code ran to its end (a ``code_execution_tool_result``),
    and the model answers ``text``, in a response that names
    ``container``. With ``narration``, the response first has text of the
    model's before the code (#442, C3 of the architect's read)."""

    text: str = "Done."
    container: str = "container_fake442"
    narration: str | None = None
    # The response reached `max_tokens` (#685): `stop_reason: max_tokens`.
    cut_off: bool = False


@dataclass(frozen=True)
class PauseTurn:
    """The provider paused a long-running turn (``stop_reason:
    pause_turn``): the response is sent back as it is, with its
    container, and the turn goes on (#442, C1). With ``text_last``, the
    response ends in that text; with ``ended``, a run of the model's code
    ended earlier in it; with ``runner_error``, that run ended with the code
    runner's error; ``input_tokens`` is the input the response reports (the
    architect's answer on #556: a paused response's text is never the
    answer)."""

    container: str = "container_fake442"
    text_last: str | None = None
    ended: bool = False
    runner_error: str | None = None
    input_tokens: int | None = None


@dataclass(frozen=True)
class CodeError:
    """The model's code run ended with an error of the code runner
    (``code_execution_tool_result_error`` and its ``error_code``), and the
    model answers ``text`` (#442, C7)."""

    error_code: str
    text: str = "The code did not run."
    container: str = "container_fake442"


Step = (
    Call
    | Answer
    | Refusal
    | Status
    | Raw
    | Delay
    | Reset
    | CodeCalls
    | CodeAnswer
    | PauseTurn
    | CodeError
)


@dataclass(frozen=True)
class Conversation:
    """What the fake model sees of one request, in either provider's form."""

    provider: str
    model: str
    system: str
    prompt: str
    # The assistant turns so far: 0 on an attempt's first request.
    turns: int
    # Tool definitions sent with the request: name, description, schema.
    tools: list[dict[str, Any]]
    # The text of the tool results in the last message, in order.
    tool_results: list[str]
    # The text of every tool result in the conversation, in order.
    all_results: list[str]
    # The request's `max_tokens`, as sent; `None` when it has none.
    max_tokens: int | None = None


Model = Callable[[Conversation], Step]


def _text(content: Any) -> str:
    """The text of a message's content: a string or a list of blocks or parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(block.get("text", ""))
            elif isinstance(block, dict) and block.get("type") == "tool_result":
                parts.append(_text(block.get("content", "")))
        return "\n".join(parts)
    return ""


def conversation(provider: str, body: dict[str, Any]) -> Conversation:
    """Read a request body as the fake model needs it."""
    messages = body.get("messages", [])
    if provider == ANTHROPIC:
        system = _text(body.get("system", ""))
        user = [m for m in messages if m.get("role") == "user"]
        prompt = _text(user[0]["content"]) if user else ""
        turns = sum(1 for m in messages if m.get("role") == "assistant")
        tools = [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "schema": t.get("input_schema"),
            }
            for t in body.get("tools", [])
        ]

        def blocks(message: dict[str, Any]) -> list[str]:
            if message.get("role") != "user" or not isinstance(message.get("content"), list):
                return []
            return [
                _text(b.get("content", ""))
                for b in message["content"]
                if isinstance(b, dict) and b.get("type") == "tool_result"
            ]

        results = blocks(messages[-1]) if messages else []
        everything = [text for m in messages for text in blocks(m)]
        return Conversation(
            provider,
            body.get("model", ""),
            system,
            prompt,
            turns,
            tools,
            results,
            everything,
            body.get("max_tokens"),
        )
    system = "\n".join(_text(m.get("content")) for m in messages if m.get("role") == "system")
    user = [m for m in messages if m.get("role") == "user"]
    prompt = _text(user[0]["content"]) if user else ""
    turns = sum(1 for m in messages if m.get("role") == "assistant")
    tools = [
        {
            "name": t["function"]["name"],
            "description": t["function"].get("description", ""),
            "schema": t["function"].get("parameters"),
        }
        for t in body.get("tools", [])
        if t.get("type") == "function"
    ]
    results = []
    for message in reversed(messages):
        if message.get("role") != "tool":
            break
        results.insert(0, _text(message.get("content")))
    everything = [_text(m.get("content")) for m in messages if m.get("role") == "tool"]
    return Conversation(
        provider,
        body.get("model", ""),
        system,
        prompt,
        turns,
        tools,
        results,
        everything,
        body.get("max_tokens"),
    )


# --- rendering recorded responses -----------------------------------------------------

_ids = itertools.count(1)


def _substitute(node: Any, values: dict[str, Any]) -> Any:
    if isinstance(node, str):
        match = re.fullmatch(r"\{\{(\w+)\}\}", node)
        return values[match.group(1)] if match else node
    if isinstance(node, list):
        return [_substitute(item, values) for item in node]
    if isinstance(node, dict):
        return {key: _substitute(value, values) for key, value in node.items()}
    return node


def recording(provider: str, name: str) -> dict[str, Any]:
    return json.loads((RECORDINGS / provider / f"{name}.json").read_text())


def render(provider: str, step: Step, model: str, input_tokens: int) -> tuple[int, dict, dict]:
    """A recorded response for ``step``: status, headers, body."""
    values: dict[str, Any] = {
        "model": model,
        "id": f"{'toolu' if provider == ANTHROPIC else 'call'}_fake{next(_ids):06d}",
        "name": "",
        "arguments": {},
        "arguments_json": "{}",
        "text": "",
        "input_tokens": input_tokens,
        "output_tokens": OUTPUT_TOKENS,
        "total_tokens": input_tokens + OUTPUT_TOKENS,
    }
    extra: dict[str, str] = {}
    if isinstance(step, Raw):
        return step.status, {"content-type": "application/json", **step.headers}, step.body
    if isinstance(step, (CodeCalls, CodeAnswer, PauseTurn, CodeError)):
        return 200, {"content-type": "application/json"}, _code_body(step, model, input_tokens)
    if isinstance(step, Call):
        name = "tool_call"
        values.update(
            name=step.name, arguments=step.arguments, arguments_json=json.dumps(step.arguments)
        )
    elif isinstance(step, Answer):
        name = "final_answer"
        values["text"] = step.text
    elif isinstance(step, Refusal):
        name = "refusal"
    elif isinstance(step, Status):
        name = step.recording
        extra = step.headers
    else:
        raise TypeError(f"cannot render {step!r}")
    recorded = recording(provider, name)
    headers = {**recorded["headers"], **extra}
    return recorded["status"], headers, _substitute(copy.deepcopy(recorded["body"]), values)


# The code execution tool version C4 uses (#442), as a response names it.
CODE_EXECUTION = "code_execution_20260120"


def _code_body(
    step: CodeCalls | CodeAnswer | PauseTurn | CodeError, model: str, input_tokens: int
) -> dict[str, Any]:
    """An Anthropic response of programmatic tool calling (#442): a paused
    code execution run and the calls its code made, the run's result and
    the model's answer, a paused turn, or a run the code runner failed."""

    def ran(run: str) -> dict[str, Any]:
        return {
            "type": "code_execution_tool_result",
            "tool_use_id": run,
            "content": {
                "type": "code_execution_result",
                "stdout": "done\n",
                "stderr": "",
                "return_code": 0,
            },
        }

    def code(run: str) -> dict[str, Any]:
        return {
            "type": "server_tool_use",
            "id": run,
            "name": "code_execution",
            "input": {"code": "# the model's code\n"},
        }

    content: list[dict[str, Any]] = []
    container: str | None = step.container
    if isinstance(step, CodeCalls):
        for _ in range(int(step.ended)):
            content.append(ran(f"srvtoolu_fake{next(_ids):06d}"))
        run = step.run or f"srvtoolu_fake{next(_ids):06d}"
        content += [{"type": "text", "text": "I'll do that in code."}, code(run)]
        for call in step.calls:
            content.append(
                {
                    "type": "tool_use",
                    "id": f"toolu_fake{next(_ids):06d}",
                    "name": call.name,
                    "input": call.arguments,
                    "caller": {"type": CODE_EXECUTION, "tool_id": run},
                }
            )
        stop = "tool_use"
        if step.input_tokens is not None:
            input_tokens = step.input_tokens
    elif isinstance(step, PauseTurn):
        if step.ended:
            content.append(ran(f"srvtoolu_fake{next(_ids):06d}"))
        if step.runner_error is not None:
            failed = f"srvtoolu_fake{next(_ids):06d}"
            content += [
                code(failed),
                {
                    "type": "code_execution_tool_result",
                    "tool_use_id": failed,
                    "content": {
                        "type": "code_execution_tool_result_error",
                        "error_code": step.runner_error,
                    },
                },
            ]
        content += [
            {"type": "text", "text": "Still working."},
            code(f"srvtoolu_fake{next(_ids):06d}"),
        ]
        if step.text_last is not None:
            content.append({"type": "text", "text": step.text_last})
        stop = "pause_turn"
        if step.input_tokens is not None:
            input_tokens = step.input_tokens
    elif isinstance(step, CodeError):
        run = f"srvtoolu_fake{next(_ids):06d}"
        content = [
            code(run),
            {
                "type": "code_execution_tool_result",
                "tool_use_id": run,
                "content": {
                    "type": "code_execution_tool_result_error",
                    "error_code": step.error_code,
                },
            },
            {"type": "text", "text": step.text},
        ]
        stop = "end_turn"
    else:
        run = f"srvtoolu_fake{next(_ids):06d}"
        if step.narration is not None:
            content += [{"type": "text", "text": step.narration}, code(run)]
        content += [ran(run), {"type": "text", "text": step.text}]
        stop = "max_tokens" if step.cut_off else "end_turn"
    body: dict[str, Any] = {
        "id": f"msg_fake{next(_ids):06d}",
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {
            "input_tokens": input_tokens,
            "cache_creation_input_tokens": 0,
            "cache_read_input_tokens": 0,
            "output_tokens": OUTPUT_TOKENS,
            "service_tier": "standard",
        },
    }
    if container is not None:
        body["container"] = {"id": container, "expires_at": "2026-12-27T00:00:00Z"}
    return body


# --- the fake provider ------------------------------------------------------------------


@dataclass
class Request:
    """One request the fake received."""

    at: float  # time.monotonic() when it arrived
    provider: str | None
    path: str
    headers: dict[str, str]  # lowercase names
    raw: bytes
    body: Any
    conversation: Conversation | None
    status: int = 0  # what the fake answered
    response: Any = None  # the body it answered with


# How long the fake's close waits for the requests it received to record
# their answers (#523): ms, unless a model hangs.
CLOSE_WAIT_S = 10.0


class FakeProvider:
    """Both providers' APIs on 127.0.0.1, answering as ``model`` says.

    ``anthropic_url`` and ``openai_url`` are the ``base_url`` values a round
    gives each provider.
    """

    def __init__(self, model: Model) -> None:
        self.model = model
        self.requests: list[Request] = []
        self._lock = threading.Lock()
        # Set when the fake closes: a `Delay` still waiting stops then, and
        # its request records the status and response it would have sent,
        # unsent, so no test waits for a delay its attempt gave up on and
        # every request is billed as the provider would bill it (#523).
        self._closing = threading.Event()
        # Model requests received and not yet recorded; `__exit__` waits for
        # none to be left.
        self._settled = threading.Condition()
        self._unsettled = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                fake._handle(self)

            def do_GET(self) -> None:
                fake._handle(self)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def anthropic_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}"

    @property
    def openai_url(self) -> str:
        return f"http://127.0.0.1:{self._server.server_port}/v1"

    def url(self, provider: str) -> str:
        return self.anthropic_url if provider == ANTHROPIC else self.openai_url

    def __enter__(self) -> FakeProvider:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._closing.set()
        with self._settled:
            settled = self._settled.wait_for(lambda: self._unsettled == 0, timeout=CLOSE_WAIT_S)
        self._server.shutdown()
        self._server.server_close()
        if not settled and exc[0] is None:
            raise AssertionError(
                f"a model request was not recorded {CLOSE_WAIT_S} s after the close"
            )

    def model_requests(self) -> list[Request]:
        """The requests to a provider endpoint, in arrival order."""
        with self._lock:
            return [r for r in self.requests if r.provider is not None]

    def _handle(self, handler: BaseHTTPRequestHandler) -> None:
        length = int(handler.headers.get("content-length") or 0)
        raw = handler.rfile.read(length) if length else b""
        path = handler.path.split("?", 1)[0]
        provider = None
        if handler.command == "POST" and path == "/v1/messages":
            provider = ANTHROPIC
        elif handler.command == "POST" and path == "/v1/chat/completions":
            provider = OPENAI
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = None
        talk = conversation(provider, body) if provider and isinstance(body, dict) else None
        request = Request(
            at=time.monotonic(),
            provider=provider,
            path=path,
            headers={k.lower(): v for k, v in handler.headers.items()},
            raw=raw,
            body=body,
            conversation=talk,
        )
        if talk is not None:
            with self._settled:
                self._unsettled += 1
        with self._lock:
            self.requests.append(request)
        if talk is None:
            request.status = 404
            self._send(handler, 404, {"content-type": "application/json"}, {"error": "not here"})
            return
        foreign = _foreign_message_keys(provider, body)
        if foreign:
            # As the Messages API answers a message with a key it does not
            # have (#442: the harness's own `_container` must stay in it).
            request.status = 400
            request.response = {
                "type": "error",
                "error": {
                    "type": "invalid_request_error",
                    "message": f"messages: Extra inputs are not permitted: {', '.join(foreign)}",
                },
            }
            self._send(handler, 400, {"content-type": "application/json"}, request.response)
            return
        closed = False
        try:
            step = self.model(talk)
            cut = False
            while isinstance(step, Delay | Reset):
                if isinstance(step, Delay):
                    closed = self._closing.wait(step.seconds) or closed
                else:
                    cut = True
                step = step.then
            # As many input tokens as the request has bytes: the most a sound
            # bound on a request's cost may assume (#143's review).
            status, headers, response = render(provider, step, talk.model, max(1, len(raw)))
            request.status = status
            request.response = response
        finally:
            with self._settled:
                self._unsettled -= 1
                self._settled.notify_all()
        # The fake closed while the request waited: recorded, never sent.
        if not closed:
            self._send(handler, status, headers, response, cut=cut)

    @staticmethod
    def _send(
        handler: BaseHTTPRequestHandler, status: int, headers: dict, body: Any, cut: bool = False
    ) -> None:
        data = json.dumps(body).encode()
        try:
            handler.send_response(status)
            for name, value in headers.items():
                if name.lower() != "content-length":
                    handler.send_header(name, value)
            handler.send_header("content-length", str(len(data)))
            handler.end_headers()
            if cut:
                handler.wfile.write(data[: len(data) // 2])
                handler.wfile.flush()
                handler.close_connection = True
                handler.connection.shutdown(socket.SHUT_RDWR)
            else:
                handler.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # the harness gave up on this request (a timeout test)


def _foreign_message_keys(provider: str | None, body: Any) -> list[str]:
    """The keys of an Anthropic request's messages that the Messages API
    does not have (a message is ``role`` and ``content``)."""
    if provider != ANTHROPIC or not isinstance(body, dict):
        return []
    messages = body.get("messages")
    if not isinstance(messages, list):
        return []
    return sorted(
        {
            key
            for message in messages
            if isinstance(message, dict)
            for key in message
            if key not in ("role", "content")
        }
    )


# --- fake models --------------------------------------------------------------------------


def replay(*steps: Step) -> Model:
    """Answer each request with the next step, whatever it asks; then ``Answer()``."""
    queue = list(steps)
    lock = threading.Lock()

    def model(_: Conversation) -> Step:
        with lock:
            return queue.pop(0) if queue else Answer()

    return model


def task_for(tasks: list[Any], talk: Conversation) -> Any:
    """The dogfood task whose prompt the conversation carries."""
    found = [t for t in tasks if t.prompt and t.prompt in talk.prompt]
    if len(found) != 1:
        raise AssertionError(
            f"the user message names {len(found)} dogfood tasks, not one: {talk.prompt[:200]!r}"
        )
    return found[0]


def identifier(name: str) -> str:
    """A server or tool name as a script names it (interface.md: `my-server` → `my_server`)."""
    return re.sub(r"\W", "_", name)


def script(calls: list[dict[str, Any]]) -> str:
    """A Python script that makes ``calls`` in order, through the script stubs."""
    lines = []
    for call in calls:
        server, tool = call["tool"].split(".", 1)
        arguments = ", ".join(f"{k}={v!r}" for k, v in call["arguments"].items())
        lines.append(f"{identifier(server)}.{identifier(tool)}({arguments})")
    lines.append("print('done')")
    return "\n".join(lines) + "\n"


def reference_model(
    tasks: list[Any],
    *,
    calls: Callable[[Any], list[dict[str, Any]]] = lambda task: list(task.calls),
    route: str = "call_tool",
) -> Model:
    """A model that does each task with ``calls(task)`` (its reference calls by
    default): one ``call_tool`` per call, or one ``execute_code`` script that
    makes them all. Its final answer repeats every tool result it got, so a
    task whose check looks for a fact in the answer can pass."""

    def model(talk: Conversation) -> Step:
        task = task_for(tasks, talk)
        planned = calls(task)
        final = Answer("\n".join(["Done.", *talk.all_results]))
        if route == "execute_code":
            if talk.turns == 0 and planned:
                return Call("execute_code", {"code": script(planned)})
            return final
        if talk.turns < len(planned):
            call = planned[talk.turns]
            return Call("call_tool", {"tool": call["tool"], "arguments": call["arguments"]})
        return final

    return model


# --- callgate ---------------------------------------------------------------------------------


def real_callgate() -> Path:
    """The callgate binary under test, from ``CALLGATE_BIN``; the test is skipped without it."""
    value = os.environ.get("CALLGATE_BIN")
    if not value and os.environ.get("CI"):
        pytest.fail("CALLGATE_BIN is not set in CI: the bench job must set it from the build")
    if not value:
        pytest.skip(
            "CALLGATE_BIN is not set: build the workspace (`cargo build -p callgate-cli`) and"
            " set CALLGATE_BIN to target/debug/callgate to run the real-run tests"
        )
    path = Path(value).resolve()
    if not path.is_file():
        pytest.fail(f"CALLGATE_BIN={value} is not a file")
    return path


_WRAPPER = '''#!@PYTHON@ -I
"""CALLGATE_BIN for the BEN-001 tests: record this start, then become callgate."""
import json, os, sys, time
started_at = time.time()
argv = sys.argv[1:]
config = None
for i, arg in enumerate(argv):
    if arg == "--config" and i + 1 < len(argv):
        config = argv[i + 1]
    elif arg.startswith("--config="):
        config = arg.split("=", 1)[1]
if config is None:
    config = os.environ.get("CALLGATE_CONFIG") or "callgate.toml"
try:
    with open(config, encoding="utf-8") as f:
        config_text = f.read()
except OSError:
    config_text = None
start = {"argv": argv, "cwd": os.getcwd(), "env": dict(os.environ),
         "config_path": os.path.abspath(config), "config": config_text,
         "started_at": started_at}
with open(@LOG@, "a", encoding="utf-8") as f:
    f.write(json.dumps(start) + "\\n")
if (@DUPLICATE@ or @FAIL@) and config_text is not None and "serve" in argv:
    # Each fixture server runs under a launcher that, once the server has
    # exited, writes every line of its --record file a second time: what
    # the servers received no longer pairs with what callgate allowed (I1).
    # The server @FAIL@ names exits at once in `serve`, though the pin
    # listed it (ruling 2 on #395).
    import tomllib
    doc = tomllib.loads(config_text)
    for name, server in doc.get("server", {}).items():
        if name == @FAIL@:
            server["args"] = ["-I", "-c", "import sys; sys.exit(3)"]
            server["command"] = sys.executable
        elif @DUPLICATE@:
            server["args"] = ["-I", "-c", @DUPLICATOR@, server["command"], *server.get("args", [])]
            server["command"] = sys.executable

    def value(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, (int, float)):
            return repr(v)
        if isinstance(v, str):
            return json.dumps(v)
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        raise TypeError(repr(v))

    out = []

    def table(path, t):
        scalars = {k: v for k, v in t.items() if not isinstance(v, dict)
                   and not (isinstance(v, list) and v and all(isinstance(x, dict) for x in v))}
        if path:
            out.append("[" + ".".join(path) + "]")
        out.extend(f"{json.dumps(k)} = {value(v)}" for k, v in scalars.items())
        for k, v in t.items():
            if isinstance(v, dict):
                table([*path, json.dumps(k)], v)
            elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
                for item in v:
                    out.append("[[" + ".".join([*path, json.dumps(k)]) + "]]")
                    out.extend(f"{json.dumps(a)} = {value(b)}" for a, b in item.items())

    table([], doc)
    changed = os.path.join(os.path.dirname(os.path.abspath(config)), "callgate.duplicating.toml")
    with open(changed, "w", encoding="utf-8") as f:
        f.write("\\n".join(out) + "\\n")
    if config in argv:
        argv[argv.index(config)] = changed
    else:
        argv += ["--config", changed]
os.execv(@REAL@, [@REAL@, *argv])
'''

# Runs a fixture server, then appends a second copy of each line of its
# `--record` file (see `_WRAPPER`).
_DUPLICATOR = """
import subprocess, sys
argv = sys.argv[1:]
code = subprocess.call(argv)
if "--record" in argv:
    path = argv[argv.index("--record") + 1]
    try:
        with open(path, encoding="utf-8") as f:
            lines = [line for line in f.read().splitlines() if line]
    except OSError:
        lines = []
    with open(path, "a", encoding="utf-8") as f:
        f.writelines(line + "\\n" for line in lines)
sys.exit(code)
"""


def callgate_wrapper(
    directory: Path,
    real: Path,
    *,
    duplicate_records: bool = False,
    fail_listing: str | None = None,
) -> tuple[Path, Path]:
    """A ``CALLGATE_BIN`` that logs each start to the returned log, then runs ``real``.

    With ``duplicate_records``, every fixture server's call record ends up
    holding each call twice, so the run's I1 reconciliation must fail. With
    ``fail_listing``, that server exits at once in ``serve``, though
    ``tools pin`` listed it, so ``serve`` leaves its tools out (ruling 2 on
    #395).
    """
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "callgate-starts.jsonl"
    wrapper = directory / "callgate"
    text = (
        _WRAPPER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(log)))
        .replace("@REAL@", repr(str(real)))
        .replace("@DUPLICATE@", repr(duplicate_records))
        .replace("@FAIL@", repr(fail_listing))
        .replace("@DUPLICATOR@", repr(_DUPLICATOR))
    )
    wrapper.write_text(text)
    wrapper.chmod(0o755)
    link_workers(directory, real)
    return wrapper, log


def link_workers(directory: Path, real: Path) -> None:
    """Links the real binaries beside ``real`` that ``serve`` runs
    (``callgate-worker``, ``callgate-schema-worker`` and
    ``callgate-typecheck``) into ``directory``, where a wrapper standing in
    for ``CALLGATE_BIN`` is: a round needs every binary ``serve`` needs
    beside ``CALLGATE_BIN`` (#420, #661). Linked, never copied or written."""
    from callgate_bench.binaries import SERVE_BINARIES

    for name in SERVE_BINARIES[1:]:
        worker = Path(real).parent / name
        if worker.exists():
            (directory / name).symlink_to(worker.resolve())


def starts(log: Path) -> list[dict[str, Any]]:
    """The callgate starts the wrapper logged, in order."""
    if not log.exists():
        return []
    return [json.loads(line) for line in log.read_text().splitlines() if line]


def serves(log: Path) -> list[dict[str, Any]]:
    """The starts that were ``callgate serve``."""
    return [s for s in starts(log) if "serve" in s["argv"]]


# --- rounds -------------------------------------------------------------------------------------


def dogfood_round(
    directory: Path,
    fake: FakeProvider,
    *,
    provider: str = ANTHROPIC,
    conditions: tuple[str, ...] = ("C2",),
    task_ids: list[str] | None = None,
    repetitions: int = 1,
    budget_usd: float = 5.0,
    run: dict[str, Any] | None = None,
    prices: dict[str, Any] | None = None,
    name: str = "exp-008-test",
    order: str | None = None,
    estimate_input_tokens: int = 1,
) -> Path:
    """Write a dogfood round for ``provider`` against ``fake``; return its path.

    The estimates are ``estimate_input_tokens`` (1) input tokens and 1 output
    token an attempt, so by default the dry-run estimate never stops a run;
    ``budget_usd`` is enforced on real usage. ``order`` is the round's
    `order`, left out when None.
    """
    from callgate_bench.dogfood import load_tasks

    directory.mkdir(parents=True, exist_ok=True)
    model: dict[str, Any] = {
        "provider": provider,
        "id": MODEL_IDS[provider],
        "base_url": fake.url(provider),
    }
    if provider == OPENAI:
        model["key"] = KEY_VARIABLES[OPENAI]
    config: dict[str, Any] = {
        "name": name,
        "seed": 7,
        "repetitions": repetitions,
        "budget_usd": budget_usd,
        "prices": "prices.toml",
        "estimates": "estimates.toml",
        "suites": ["dogfood"],
        "conditions": list(conditions),
    }
    if task_ids is not None:
        config["task_ids"] = task_ids
    if order is not None:
        config["order"] = order
    config["models"] = [model]
    if run:
        config["run"] = run
    table = prices or {provider: {MODEL_IDS[provider]: PRICES[provider]}}
    (directory / "prices.toml").write_text(dump_toml(table))
    estimates = {
        "dogfood": {
            "tasks": len(load_tasks()),
            **{c: {"input_tokens": estimate_input_tokens, "output_tokens": 1} for c in conditions},
        }
    }
    (directory / "estimates.toml").write_text(dump_toml(estimates))
    path = directory / "round.toml"
    path.write_text(dump_toml(config))
    return path


def bench_executable() -> Path:
    path = Path(sys.executable).with_name("bench")
    if not path.exists():
        pytest.fail(f"the bench command is not installed next to {sys.executable}")
    return path


def run_bench(*args: object, env: dict[str, str] | None = None, timeout: float = 600) -> CliResult:
    """Run ``bench`` in a child process with this process's environment plus ``env``."""
    environment = dict(os.environ)
    environment.update(
        HTTP_PROXY=DEAD_PROXY,
        HTTPS_PROXY=DEAD_PROXY,
        ALL_PROXY=DEAD_PROXY,
        http_proxy=DEAD_PROXY,
        https_proxy=DEAD_PROXY,
        all_proxy=DEAD_PROXY,
        NO_PROXY="127.0.0.1,localhost",
        no_proxy="127.0.0.1,localhost",
    )
    environment.update(env or {})
    done = subprocess.run(
        [str(bench_executable()), *map(str, args)],
        capture_output=True,
        text=True,
        env=environment,
        timeout=timeout,
        check=False,
    )
    return CliResult(done.returncode, done.stdout, done.stderr)


def results(directory: Path) -> list[dict[str, Any]]:
    """The records ``bench run --results DIR`` wrote, in order."""
    path = directory / "results.jsonl"
    assert path.exists(), f"no results file at {path}"
    return [json.loads(line) for line in path.read_text().splitlines() if line]


def every_file_text(directory: Path) -> str:
    """Every file under ``directory``, as text, for leak checks."""
    parts = []
    for path in sorted(directory.rglob("*")):
        if path.is_file():
            parts.append(path.read_bytes().decode("utf-8", "replace"))
    return "\n".join(parts)


# --- canonical arguments (data.md, "Canonical arguments") -----------------------------------------


def _canonical(value: Any) -> str:
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(f"{_canonical(k)}:{_canonical(value[k])}" for k in keys) + "}"
    raise TypeError(f"not JSON: {value!r}")


def args_hash(arguments: Any) -> str:
    """``args_hash``: lowercase hex SHA-256 of the canonical JSON of the arguments."""
    return hashlib.sha256(_canonical(arguments).encode("utf-8")).hexdigest()


# --- the fixture servers, through the MCP SDK --------------------------------------------------


async def _session(
    argv: list[str], calls: list[tuple[str, dict]], env: dict[str, str]
) -> dict[str, Any]:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(command=argv[0], args=argv[1:], env=env)
    async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
        await session.initialize()
        listed = await session.list_tools()
        answers = []
        for tool, arguments in calls:
            result = await session.call_tool(tool, arguments)
            answers.append(result.model_dump(mode="json", by_alias=True, exclude_none=True))
        return {
            "tools": {
                t.name: t.model_dump(mode="json", by_alias=True, exclude_none=True)
                for t in listed.tools
            },
            "answers": answers,
        }


def mcp_session(
    argv: list[str],
    calls: list[tuple[str, dict]] | None = None,
    *,
    env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Start the stdio MCP server ``argv`` (with only ``env``), list its tools,
    make ``calls``.

    Returns ``{"tools": {name: tool}, "answers": [result, ...]}``.
    """
    return asyncio.run(asyncio.wait_for(_session(argv, calls or [], env or {}), timeout=60))


def fixture_tools() -> set[str]:
    """Every fixture tool, as ``server.tool``."""
    from callgate_bench.dogfood import servers

    return {
        f"{name}.{tool}"
        for name, argv in dict(servers()).items()
        for tool in mcp_session(argv)["tools"]
    }


# --- one real run -----------------------------------------------------------------------------


@dataclass
class RealRun:
    """A finished ``bench run --results <out>`` against the fake provider."""

    done: CliResult
    out: Path
    fake: FakeProvider
    log: Path  # the CALLGATE_BIN wrapper's log of callgate starts
    round_path: Path

    def records(self) -> list[dict[str, Any]]:
        return results(self.out)

    def raw(self, reference: dict[str, Any] | None) -> list[dict[str, Any]]:
        """The JSON Lines of a raw file a record points to; its hash is checked."""
        assert reference is not None, "the record has no raw file here"
        path = self.out / reference["path"]
        data = path.read_bytes()
        assert hashlib.sha256(data).hexdigest() == reference["sha256"], f"{path}: wrong sha256"
        return [json.loads(line) for line in data.decode().splitlines() if line]


def real_run(
    tmp_path: Path,
    model: Model,
    *,
    provider: str = ANTHROPIC,
    env: dict[str, str] | None = None,
    with_key: bool = True,
    timeout: float = 600,
    **round_options: Any,
) -> RealRun:
    """Run a dogfood round through the real callgate (behind the wrapper).

    ``timeout`` bounds the whole ``bench run``, as in :func:`run_bench`.
    """
    real = real_callgate()
    wrapper, log = callgate_wrapper(tmp_path / "bin", real)
    with FakeProvider(model) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, provider=provider, **round_options)
        out = tmp_path / "results"
        environment = {"CALLGATE_BIN": str(wrapper)}
        if with_key:
            environment[KEY_VARIABLES[provider]] = CANARY_KEYS[provider]
        environment.update(env or {})
        done = run_bench("run", "--results", out, round_path, env=environment, timeout=timeout)
    return RealRun(done, out, fake, log, round_path)


def first_answering(steps: list[Step], then: Model) -> Model:
    """Answer the first requests with ``steps`` (errors, say), the rest with ``then``."""
    queue = list(steps)
    lock = threading.Lock()

    def model(talk: Conversation) -> Step:
        with lock:
            if queue:
                return queue.pop(0)
        return then(talk)

    return model


def usage(request: Request) -> tuple[int, int]:
    """The input and output tokens the fake reported for ``request`` (0 for an error)."""
    if request.status != 200:
        return 0, 0
    return max(1, len(request.raw)), OUTPUT_TOKENS


def cost(provider: str, input_tokens: int, output_tokens: int) -> float:
    price = PRICES[provider]
    return (
        input_tokens * price["input_usd_per_mtok"] + output_tokens * price["output_usd_per_mtok"]
    ) / 1_000_000
