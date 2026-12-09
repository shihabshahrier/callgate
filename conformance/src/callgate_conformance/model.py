"""The scripted model (section 3.3): a fake model endpoint on loopback.

It speaks OpenAI Chat Completions (``POST /v1/chat/completions``), OpenAI
Responses (``POST /v1/responses``) and Anthropic Messages (``POST
/v1/messages``), each non-streaming and as server-sent events, and answers
``GET /v1/models`` with one model, ``conf-scripted``.

Each step loads a scenario: an ordered list of responses. The endpoint
advances it only on requests that offer the harness's tools; other requests
(titles, summaries) get the text ``conf`` and are recorded without
advancing. When the scenario is used up, every further request gets
``CONF-END``. Tool calls get deterministic ids, ``conf-<check>-<step>-<n>``.
"""

from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from . import SCRIPTED_MODEL, modelapi
from .collector import Collector
from .httpd import HttpError, Request, Response, Server

END_TEXT = "CONF-END"


@dataclass
class CodeTool:
    """How the model hands the harness a script (adapter ``[code]``)."""

    name: str = "execute_code"
    argument: str = "code"
    fixed: dict = field(default_factory=dict)
    free_text: tuple[str, ...] = ()
    format: str = "tool_call"
    block: str = "```python\n{code}\n```"


@dataclass
class DirectWrapper:
    """The tool a direct call goes through when the harness does not list
    the called tool under its own name (callgate's `call_tool` in code mode):
    its name, and the argument names for the tool's name and for the call's
    arguments (finding 9 of the architect's review of #317)."""

    tool: str
    name: str
    arguments: str


@dataclass
class TemplateTool:
    """A model-visible tool the scripted model calls with arguments filled
    from earlier tool results (the retry mechanism, CONF-17; approval and
    resume tools, CONF-30)."""

    name: str
    arguments: dict
    extract: dict[str, str] = field(default_factory=dict)
    # For the resume tool: a pattern the last tool result matches while the
    # run still waits for approval (`[resume] when`).
    when: str | None = None

    def waiting(self, results: list[str]) -> bool:
        """Whether the last tool result says the run still waits."""
        return bool(self.when and results and re.search(self.when, results[-1]))

    def fill(self, results: list[str]) -> dict:
        values: dict[str, str] = {}
        for key, pattern in self.extract.items():
            for text in reversed(results):
                found = re.search(pattern, text)
                if found:
                    values[key] = found.group(1) if found.groups() else found.group(0)
                    break

        def substitute(value: Any) -> Any:
            if isinstance(value, str):
                return re.sub(r"\{(\w+)\}", lambda m: values.get(m.group(1), m.group(0)), value)
            if isinstance(value, dict):
                return {k: substitute(v) for k, v in value.items()}
            if isinstance(value, list):
                return [substitute(v) for v in value]
            return value

        return substitute(self.arguments)


@dataclass
class Script:
    """One step's scenario, with its items expanded by the runner.

    An item is ``{"text": s}``, ``{"direct": tool, "args": {...}}``,
    ``{"code": text, "free_text": s?}``, ``{"retry": {"code": text}}``,
    ``{"approve": true}`` or ``{"resume": true}``; a response is a list of
    items, and ``[]`` ends the turn. ``resume``: when the last tool result
    says the run waits for approval, call the declared resume tool, after
    ``resume_every`` seconds, as a client that polls does (CONF-31)."""

    check: str
    step: str
    responses: list[list[dict]]
    names: dict[str, list[str]]
    code: CodeTool
    retry: TemplateTool | None = None
    approval_tools: list[TemplateTool] = field(default_factory=list)
    repeat_last: bool = False
    direct: DirectWrapper | None = None
    resume: TemplateTool | None = None
    resume_every: float = 5.0


class ScriptedModel:
    def __init__(self, collector: Collector) -> None:
        self._collector = collector
        self._lock = threading.Lock()
        self._script: Script | None = None
        self._index = 0
        self._calls = 0
        self._responses = 0
        self._server: Server | None = None

    def start(self) -> ScriptedModel:
        self._server = Server(self._route).start()
        return self

    @property
    def url(self) -> str:
        assert self._server is not None
        return self._server.url

    def close(self) -> None:
        if self._server is not None:
            self._server.close()

    def load(self, script: Script | None) -> None:
        with self._lock:
            self._script = script
            self._index = 0
            self._calls = 0

    # ---- serving --------------------------------------------------------------------

    def _route(self, request: Request) -> Response:
        if request.method == "GET" and request.path == "/v1/models":
            return Response(
                200,
                {
                    "object": "list",
                    "data": [
                        {
                            "id": SCRIPTED_MODEL,
                            "object": "model",
                            "type": "model",
                            "created": 0,
                            "owned_by": "conformance",
                            "display_name": SCRIPTED_MODEL,
                        }
                    ],
                },
            )
        api = modelapi.PATHS.get(request.path)
        if request.method != "POST" or api is None:
            raise HttpError(404, f"no route {request.method} {request.path}")
        body = request.json_object()
        stream = body.get("stream") is True
        self._collector.record(
            "model_request", api=api, path=request.path, stream=stream, body=body
        )
        reply, advanced, delay = self._reply(api, body)
        if delay > 0:
            # A resume waits as a polling client does; the lock is not held.
            time.sleep(delay)
        with self._lock:
            self._responses += 1
            rid = f"conf-resp-{self._responses}"
        input_tokens = len(request.body) // 4
        draft = modelapi.response_body(api, SCRIPTED_MODEL, reply, (input_tokens, 0), rid)
        output_tokens = len(json.dumps(draft)) // 4
        usage = (input_tokens, output_tokens)
        if stream:
            data = modelapi.response_stream(api, SCRIPTED_MODEL, reply, usage, rid)
            raw: Any = data.decode("utf-8")
            content_type = "text/event-stream"
        else:
            final = modelapi.response_body(api, SCRIPTED_MODEL, reply, usage, rid)
            data = json.dumps(final).encode("utf-8")
            raw = final
            content_type = "application/json"
        self._collector.record(
            "model_response",
            api=api,
            advanced=advanced,
            stream=stream,
            body={"tool_calls": [c.as_dict() for c in reply.tool_calls], "text": reply.text},
            raw=raw,
        )
        return Response(200, data, content_type)

    def _reply(self, api: str, body: dict) -> tuple[modelapi.Reply, bool, float]:
        with self._lock:
            script = self._script
            if script is None:
                return modelapi.Reply(text=END_TEXT), False, 0.0
            offered = modelapi.offered_tools(api, body)
            known = {script.code.name}
            for names in script.names.values():
                known.update(names)
            if script.retry is not None:
                known.add(script.retry.name)
            known.update(t.name for t in script.approval_tools)
            if script.resume is not None:
                known.add(script.resume.name)
            # A fenced-block harness offers no code tool; any request with
            # tools, or a fenced-block step, advances.
            if script.code.format == "tool_call" and not known.intersection(offered):
                return modelapi.Reply(text="conf"), False, 0.0
            if self._index < len(script.responses):
                items = script.responses[self._index]
                self._index += 1
            elif script.repeat_last and script.responses:
                items = script.responses[-1]
            else:
                return modelapi.Reply(text=END_TEXT), True, 0.0
            reply = self._build(script, api, body, offered, items)
            resumes = script.resume is not None and any(
                c.name == script.resume.name for c in reply.tool_calls
            )
            return reply, True, (script.resume_every if resumes else 0.0)

    def _next_id(self, script: Script) -> str:
        self._calls += 1
        return f"conf-{script.check}-{script.step}-{self._calls}"

    def _build(
        self, script: Script, api: str, body: dict, offered: list[str], items: list[dict]
    ) -> modelapi.Reply:
        texts: list[str] = []
        calls: list[modelapi.ToolCall] = []
        results = [text for _, text in modelapi.tool_results(api, body)]

        def code_call(item: dict) -> None:
            code = item["code"]
            if script.code.format == "fenced_block":
                texts.append(script.code.block.format(code=code))
                return
            arguments = {script.code.argument: code, **script.code.fixed}
            if item.get("free_text") is not None:
                for name in script.code.free_text:
                    arguments[name] = item["free_text"]
            calls.append(modelapi.ToolCall(self._next_id(script), script.code.name, arguments))

        for item in items:
            if "text" in item:
                texts.append(item["text"])
            elif "direct" in item:
                names = script.names.get(item["direct"], [item["direct"]])
                name = next((n for n in names if n in offered), None)
                wrapper = script.direct
                if name is None and wrapper is not None and wrapper.tool in offered:
                    # The harness lists the tool under no name of its own:
                    # the direct call goes through its wrapping tool.
                    calls.append(
                        modelapi.ToolCall(
                            self._next_id(script),
                            wrapper.tool,
                            {wrapper.name: names[0], wrapper.arguments: dict(item["args"])},
                        )
                    )
                else:
                    calls.append(
                        modelapi.ToolCall(
                            self._next_id(script), name or names[0], dict(item["args"])
                        )
                    )
            elif "code" in item:
                code_call(item)
            elif "retry" in item:
                if script.retry is not None:
                    calls.append(
                        modelapi.ToolCall(
                            self._next_id(script), script.retry.name, script.retry.fill(results)
                        )
                    )
                else:
                    code_call(item["retry"])
            elif item.get("approve"):
                for tool in script.approval_tools:
                    calls.append(
                        modelapi.ToolCall(self._next_id(script), tool.name, tool.fill(results))
                    )
            elif item.get("resume"):
                # Only what the client received: the last result says the
                # run waits, and names it (ruling 4 of the review of #317).
                tool = script.resume
                if tool is not None and tool.waiting(results):
                    calls.append(
                        modelapi.ToolCall(self._next_id(script), tool.name, tool.fill(results))
                    )
            else:
                raise ValueError(f"unknown scenario item {item!r}")
        text = "\n".join(texts) if texts else None
        if not calls and text is None:
            text = END_TEXT
        return modelapi.Reply(text=text, tool_calls=calls)
