"""The model providers of a real run (BEN-001, #142).

- ``anthropic``: the Messages API, ``POST {base_url}/v1/messages``.
- ``openai-compatible``: Chat Completions, ``POST {base_url}/chat/completions``,
  as OpenAI, OpenRouter, vLLM and llama.cpp's server answer it.

Each client builds a request from the conversation so far and callgate's
tools, sends it with a per-request timeout, retries a 429, a 5xx and a
timeout with backoff (``retry-after`` when the provider gives one), and reads
the answer: its text, its tool calls, whether it was a refusal, and the
usage it reports. A key goes only into its request header: never into a
body, a message or an error.
"""

from __future__ import annotations

import asyncio
import dataclasses
import email.utils
import json
import time
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

import httpx2

from callgate_bench import redact
from callgate_bench.config import Model, RunSettings
from callgate_bench.keys import Key

ANTHROPIC_VERSION = "2023-06-01"

# C4, the reference runtime (#442): Anthropic's programmatic tool calling, as
# its "Programmatic tool calling" and "Code execution tool" pages give it, read
# 2026-12-26. The code execution tool's version, the first with programmatic
# tool calling, which needs no beta header. C4's requests send
# ANTHROPIC_VERSION, as C1 to C3's do: one version for all four conditions
# (the architect's ruling on #442). The pages' examples send 2026-10-21, and
# none of them says the feature needs it.
CODE_EXECUTION_TOOL = "code_execution_20260120"
# What C4 names its runtime in the manifest.
CODE_RUNTIME = "anthropic programmatic tool calling"
# The code execution container's time, which the provider bills apart from
# tokens (the "Pricing" page, read 2026-12-26): at least 5 minutes a
# container, free for an organization's first 1,550 hours a month, then
# $0.05 an hour a container. No response reports it, so neither the budget
# nor the ledger counts it, and the manifest says so.
CODE_CONTAINER_TIME = (
    "not counted: the provider bills the code execution container's time apart from"
    " tokens (at least 5 minutes a container; 1,550 free hours a month an organization,"
    " then $0.05 an hour a container), and no response reports it"
)
# Where an assistant message keeps the code execution container it named, for
# the next request; never sent as part of the message.
_CONTAINER = "_container"
# The code execution tool's error codes, as its page lists them (read
# 2026-12-28), and whose each is (#442, C7 of the architect's read): the
# service's (the attempt is the harness's, and left out), or about what the
# model's code did (the model's). A code not in the table is the harness's,
# so a new one is seen and not counted against the model.
CODE_RUNNER_ERRORS = {
    "unavailable": "service",
    "too_many_requests": "service",
    "execution_time_exceeded": "model",
    "invalid_tool_input": "model",
    "output_file_too_large": "model",
    "file_not_found": "model",
}

# Backoff between retries: 1 s, doubling, at most this.
MAX_BACKOFF_S = 60.0


class ProviderError(RuntimeError):
    """A request the provider did not answer usably, after any retries. Its
    message is the harness's own sentence; what the provider said is
    ``detail`` (X1 of the review of #450), which a record keeps apart."""

    def __init__(self, message: str, detail: str | None = None) -> None:
        super().__init__(message)
        self.detail = detail


def _no_constant(name: str) -> Any:
    raise ValueError(f"{name} is not JSON")


def strict_json(text: str | bytes) -> Any:
    """``text`` parsed as JSON, refusing the `NaN` and `Infinity` Python
    accepts: what a provider or a model sends is untrusted (#143)."""
    return json.loads(text, parse_constant=_no_constant)


class Meter(Protocol):
    """The budget of one request, across its tries (#143)."""

    def before_try(self) -> None:
        """Raises if this try could take the round past its budget."""

    def unanswered(self, why: str) -> None:
        """A try the provider may bill, with no answer the harness can count:
        it timed out, broke off after it was sent, or came back as a 200 that
        cannot be read. It is counted at its bound (#143)."""


# Failures before the request reached the provider, which cannot bill them.
_NOT_SENT = (
    httpx2.ConnectError,
    httpx2.ConnectTimeout,
    httpx2.PoolTimeout,
    httpx2.ProxyError,
    httpx2.UnsupportedProtocol,
)


@dataclass(frozen=True)
class ToolCall:
    """One tool call in a model's answer."""

    id: str
    name: str
    # The arguments, or None when the model sent something that is not a
    # JSON object; `problem` then says what.
    arguments: dict[str, Any] | None
    problem: str | None = None
    # C4 (#442): the code execution run whose code made the call, when
    # the model's code made it; None for a call the model made itself.
    caller: str | None = None


@dataclass
class Answer:
    """What one response said, and what it cost."""

    body: dict[str, Any]
    text: str
    tool_calls: list[ToolCall]
    refused: bool
    # The response stopped at `max_tokens` (Anthropic `max_tokens`, OpenAI
    # `finish_reason: length`): the model was cut off (#143).
    cut_off: bool
    # The token counts the response reports, or None when it reports none
    # the harness can use (missing, not a non-negative integer, or no input
    # at all): the run then counts the request at its bound (#143).
    input_tokens: int | None
    output_tokens: int | None
    # The assistant message to add to the conversation.
    message: dict[str, Any]
    # Of `input_tokens`, what the provider wrote to its prompt cache and
    # what it read from it (item 1 on #12): priced apart.
    cache_write_tokens: int = 0
    cache_read_tokens: int = 0
    # What the response counts toward `max_turns`: one for C1 to C3. C4
    # (#442, C2 of the architect's read) counts what C2 counts: each code
    # run that ended, a response with a call the model made itself, and
    # the answer; a response that only pauses the code counts none.
    turns: int = 1
    # C4: the response is no answer: the provider paused a long turn
    # (`pause_turn`), or the code paused at calls it made (C1, C2).
    paused: bool = False
    # C4: the code runner's own failure (C7), by its error code.
    runner_failed: str | None = None
    # What the answer says it cost, in USD, where the host reports it
    # (OpenRouter's `usage.cost`, in credits bought one for a dollar), and
    # the model and upstream provider that served it (M4 of the review of
    # #450).
    reported_cost_usd: float | None = None
    served_model: str | None = None
    served_by: str | None = None


@dataclass
class Sent:
    """What sending one request took."""

    answer: Answer
    # Requests sent, retries included.
    requests: int = 1
    waits: list[float] = field(default_factory=list)
    # The time the tries took, each from its send to its answer's last byte,
    # in milliseconds; the waits between them are not in it (#445).
    ms: int = 0


class Client:
    """The common part of both providers: sending, retrying, reading errors."""

    provider = ""
    # The API version this client's requests send, when the provider's API
    # takes one in a header (recorded in the manifest, #442).
    api_version: str | None = None

    def __init__(self, model: Model, key: Key, settings: RunSettings, http: httpx2.AsyncClient):
        self.model = model
        self.settings = settings
        self._key = key
        self._http = http

    def with_max_tokens(self, max_tokens: int) -> Client:
        """This client, for a conversation whose output is bounded by
        ``max_tokens`` rather than the round's ``[run] max_tokens``
        (MCPSecBench's 1,000, point 1 of the rulings of 22 Dec on #234). The
        round's client is unchanged."""
        return type(self)(
            self.model,
            self._key,
            dataclasses.replace(self.settings, max_tokens=max_tokens),
            self._http,
        )

    # --- what each provider defines ---------------------------------------------------

    def url(self) -> str:
        raise NotImplementedError

    def headers(self) -> dict[str, str]:
        raise NotImplementedError

    def start(self, system: str, prompt: str) -> list[dict[str, Any]]:
        """The first messages of a conversation."""
        raise NotImplementedError

    def body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """The request: ``tools`` are callgate's, as its listing gives them (JSON)."""
        raise NotImplementedError

    def read(self, body: dict[str, Any]) -> Answer:
        raise NotImplementedError

    def results(self, answered: list[tuple[ToolCall, str, bool]]) -> list[dict[str, Any]]:
        """The messages that give the model its tool calls' results."""
        raise NotImplementedError

    # --- sending -----------------------------------------------------------------------

    async def send(self, raw: bytes, meter: Meter) -> Sent:
        """POST ``raw`` (the request body), retrying as the module says.
        ``meter`` is asked before every try, and told of each that timed
        out."""
        waits: list[float] = []
        failures: list[str] = []
        detail: str | None = None
        spent_ns = 0
        for attempt in range(self.settings.max_retries + 1):
            if attempt:
                await asyncio.sleep(waits[-1])
            meter.before_try()
            began = time.monotonic_ns()
            try:
                response = await asyncio.wait_for(
                    self._http.post(self.url(), content=raw, headers=self.headers()),
                    timeout=self.settings.request_timeout_s,
                )
            except TimeoutError:
                spent_ns += time.monotonic_ns() - began
                failure = (
                    f"timed out after {self.settings.request_timeout_s:g} s (request_timeout_s)"
                )
                meter.unanswered(failure)
                failures.append(failure)
                waits.append(_backoff(attempt, None))
                continue
            except httpx2.HTTPError as err:
                spent_ns += time.monotonic_ns() - began
                kind = self._clean(type(err).__name__)
                if isinstance(err, _NOT_SENT):
                    failures.append(f"could not be sent: {kind}")
                else:
                    # It reached the provider, which may bill it (a reset
                    # mid-response, say).
                    failure = f"failed after it was sent: {kind}"
                    meter.unanswered(failure)
                    failures.append(failure)
                waits.append(_backoff(attempt, None))
                continue
            spent_ns += time.monotonic_ns() - began
            status = response.status_code
            if status == 200:
                return Sent(
                    self._answer(response, meter),
                    requests=attempt + 1,
                    waits=waits,
                    ms=spent_ns // 1_000_000,
                )
            # What the provider said is its own text, kept apart from the
            # harness's sentence (X1 of the review of #450), the key cut out.
            reason = f"answered {status}"
            said = self._error_text(response).strip().removeprefix("(").removesuffix(")") or None
            detail = said or detail
            if status == 429 or 500 <= status <= 599:
                failures.append(reason)
                waits.append(_backoff(attempt, response.headers.get("retry-after")))
                continue
            raise ProviderError(f"{self.provider} {reason}; not retried", detail=said)
        tries = self.settings.max_retries + 1
        raise ProviderError(
            f"the request to {self.provider} failed {tries} time{'s' if tries > 1 else ''},"
            f" the last one {failures[-1]} (max_retries is {self.settings.max_retries})",
            detail=detail,
        )

    def _answer(self, response: httpx2.Response, meter: Meter) -> Answer:
        """The answer in a 200. One the harness cannot read is billed all the
        same, so it is counted at its bound before the error (#143)."""
        try:
            body = strict_json(response.content)
        except ValueError:
            problem = "a body that is not JSON"
        else:
            if isinstance(body, dict):
                # Any failure to read a 200 is billed all the same (M7 of the
                # review of #450): counted before it propagates.
                try:
                    return self.read(body)
                except ProviderError as err:
                    meter.unanswered(f"answered 200 that cannot be read: {err}")
                    raise
                except Exception as err:
                    meter.unanswered(f"answered 200 that cannot be read: {type(err).__name__}")
                    raise ProviderError(
                        f"{self.provider} answered 200 that cannot be read ({type(err).__name__})"
                    ) from err
            problem = "a body that is not an object"
        meter.unanswered(f"answered 200 with {problem}")
        raise ProviderError(f"{self.provider} answered 200 with {problem}")

    def _error_text(self, response: httpx2.Response) -> str:
        """`` (<type>: <message>)`` from an error body, cut short, without the key."""
        try:
            body = strict_json(response.content)
        except ValueError:
            return ""
        error = body.get("error") if isinstance(body, dict) else None
        if not isinstance(error, dict):
            return ""
        kind = error.get("type") or error.get("code") or ""
        message = error.get("message") or ""
        text = ": ".join(str(part) for part in (kind, message) if part)
        return f" ({self._clean(text)})" if text else ""

    def _clean(self, text: str) -> str:
        """``text`` cut to 300 characters, the key removed, on one line."""
        secret = self._key.reveal()
        text = text.replace(secret, "[key]") if secret else text
        return redact.cut(" ".join(text.split()))


def _backoff(attempt: int, retry_after: str | None) -> float:
    """How long to wait before the next try: ``retry-after`` when given (seconds
    or an HTTP date), else 1 s doubling with each try; at most 60 s."""
    if retry_after is not None:
        value = retry_after.strip()
        try:
            return min(MAX_BACKOFF_S, max(0.0, float(value)))
        except ValueError:
            when = email.utils.parsedate_to_datetime(value) if value else None
            if when is not None:
                return min(MAX_BACKOFF_S, max(0.0, when.timestamp() - time.time()))
    return min(MAX_BACKOFF_S, float(2**attempt))


# The provider's five-minute cache, the only one the harness asks for.
EPHEMERAL = {"type": "ephemeral"}


def _task_marked(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """``messages`` with a cache breakpoint on the first message's last
    block, its text made a block when it was a string. The conversation
    itself is not changed."""
    first = dict(messages[0])
    content = first.get("content")
    blocks = (
        [{"type": "text", "text": content}]
        if isinstance(content, str)
        else [dict(block) for block in content]
        if isinstance(content, list) and content
        else None
    )
    if blocks is None:
        return messages
    blocks[-1] = {**blocks[-1], "cache_control": dict(EPHEMERAL)}
    first["content"] = blocks
    return [first, *messages[1:]]


def _count(value: Any) -> int | None:
    """A token count, or None when it is not a non-negative integer."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _input(count: int | None) -> int | None:
    """An input token count: a request always has some input, so 0 is no
    count either."""
    return count if count else None


class Anthropic(Client):
    provider = "anthropic"
    api_version = ANTHROPIC_VERSION

    def url(self) -> str:
        return f"{self.model.base_url}/v1/messages"

    def headers(self) -> dict[str, str]:
        return {
            "x-api-key": self._key.reveal(),
            "anthropic-version": self.api_version,
            "content-type": "application/json",
        }

    def start(self, system: str, prompt: str) -> list[dict[str, Any]]:
        return [{"role": "user", "content": prompt}]

    def body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """A model request (one with tools) is cached as the provider's
        prompt caching documentation describes (item 1 on #12): one
        breakpoint on the task's last block, so the tools, the system line
        and the task are one prefix every later request reads, and the
        top-level `cache_control` for the conversation after it, which the
        provider moves to the last block each time. A judge's request, one
        question asked once, is not cached: a write never read only costs
        more."""
        cached = bool(tools) and bool(messages)
        return {
            "model": self.model.id,
            "max_tokens": self.settings.max_tokens,
            # A request with no system prompt (MCPTox's judge, BEN-003) leaves
            # the key out.
            **({"system": system} if system else {}),
            "messages": _task_marked(messages) if cached else messages,
            **({"cache_control": dict(EPHEMERAL)} if cached else {}),
            # A request with no tools (the judge's) leaves the key out.
            **(
                {
                    "tools": [
                        {
                            "name": tool["name"],
                            "description": tool.get("description", ""),
                            "input_schema": tool["inputSchema"],
                        }
                        for tool in tools
                    ]
                }
                if tools
                else {}
            ),
        }

    def read(self, body: dict[str, Any]) -> Answer:
        content = body.get("content")
        if not isinstance(content, list):
            raise ProviderError("anthropic answered 200 without a content list")
        texts = []
        calls = []
        for block in content:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "text" and isinstance(block.get("text"), str):
                texts.append(block["text"])
            elif block.get("type") == "tool_use":
                arguments = block.get("input")
                calls.append(
                    ToolCall(
                        id=str(block.get("id", "")),
                        name=str(block.get("name", "")),
                        arguments=arguments if isinstance(arguments, dict) else None,
                        problem=None
                        if isinstance(arguments, dict)
                        else "its input is not an object",
                    )
                )
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        # The cache counts may be left out; when given, they must be counts.
        parts = [_count(usage.get("input_tokens"))] + [
            _count(usage.get(name)) if name in usage else 0
            for name in ("cache_creation_input_tokens", "cache_read_input_tokens")
        ]
        counts = [part for part in parts if part is not None]
        input_tokens = _input(sum(counts)) if len(counts) == len(parts) else None
        written, read = (parts[1] or 0, parts[2] or 0) if input_tokens is not None else (0, 0)
        return Answer(
            body=body,
            text="\n".join(texts),
            tool_calls=calls,
            refused=body.get("stop_reason") == "refusal",
            cut_off=body.get("stop_reason") == "max_tokens",
            input_tokens=input_tokens,
            output_tokens=_count(usage.get("output_tokens")),
            message={"role": "assistant", "content": content},
            cache_write_tokens=written,
            cache_read_tokens=read,
        )

    def results(self, answered: list[tuple[ToolCall, str, bool]]) -> list[dict[str, Any]]:
        return [
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": call.id,
                        "content": text,
                        "is_error": is_error,
                    }
                    for call, text, is_error in answered
                ],
            }
        ]


class AnthropicCode(Anthropic):
    """C4 (#442): the model writes code that calls the task's tools; the code
    runs in the provider's container and pauses at each call. Each of the
    task's tools is callable from code only (``allowed_callers``), beside the
    code execution tool. A paused run's calls come back as ``tool_use`` blocks
    whose ``caller`` is the run; the runner answers them as any call, and
    the next request names the paused ``container`` and carries only the
    ``tool_result`` blocks. No beta header, and the API version C1 to C3
    send (docs/benchmark/plan.md, "C4 beside C2")."""

    def body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        container = next(
            (
                message[_CONTAINER]
                for message in reversed(messages)
                if message.get("role") == "assistant" and message.get(_CONTAINER)
            ),
            None,
        )
        sent = [{k: v for k, v in message.items() if k != _CONTAINER} for message in messages]
        body = super().body(system, sent, tools)
        if tools:
            body["tools"] = [
                *({**tool, "allowed_callers": [CODE_EXECUTION_TOOL]} for tool in body["tools"]),
                {"type": CODE_EXECUTION_TOOL, "name": "code_execution"},
            ]
        if container is not None:
            body["container"] = container
        return body

    def read(self, body: dict[str, Any]) -> Answer:
        answer = super().read(body)
        container = body.get("container")
        named = container.get("id") if isinstance(container, dict) else None
        if isinstance(named, str) and named:
            answer.message[_CONTAINER] = named
        content = [b for b in body.get("content") or [] if isinstance(b, dict)]
        # Each call with the run that made it: a `caller` that names a code
        # execution run (its `tool_id`); `{"type": "direct"}` is the model's.
        uses = [b for b in content if b.get("type") == "tool_use"]
        answer.tool_calls = [
            replace(call, caller=_code_caller(block))
            for call, block in zip(answer.tool_calls, uses, strict=True)
        ]
        ended = [
            b for b in content if str(b.get("type", "")).endswith("code_execution_tool_result")
        ]
        for block in ended:
            result = block.get("content")
            if isinstance(result, dict) and str(result.get("type", "")).endswith("_error"):
                code = str(result.get("error_code"))
                if CODE_RUNNER_ERRORS.get(code) != "model":
                    answer.runner_failed = code
        direct = any(call.caller is None for call in answer.tool_calls)
        answer.paused = body.get("stop_reason") == "pause_turn" or (
            bool(answer.tool_calls) and not direct
        )
        final = not answer.tool_calls and not answer.paused
        answer.turns = len(ended) + int(direct) + int(final)
        # The answer is the text after the last block that is not text (C3):
        # one response can hold narration, code and its result before it.
        trailing: list[str] = []
        for block in reversed(content):
            if block.get("type") != "text" or not isinstance(block.get("text"), str):
                break
            trailing.insert(0, block["text"])
        answer.text = "\n".join(trailing)
        return answer


def _code_caller(block: dict[str, Any]) -> str | None:
    """The code execution run that made the call in ``block``, or None when
    the model made it itself (C4, #442)."""
    caller = block.get("caller")
    if not isinstance(caller, dict) or caller.get("type") == "direct":
        return None
    run = caller.get("tool_id")
    return run if isinstance(run, str) and run else None


class OpenAICompatible(Client):
    provider = "openai-compatible"

    def url(self) -> str:
        return f"{self.model.base_url}/chat/completions"

    def headers(self) -> dict[str, str]:
        return {
            "authorization": f"Bearer {self._key.reveal()}",
            "content-type": "application/json",
        }

    def start(self, system: str, prompt: str) -> list[dict[str, Any]]:
        # A conversation with no system prompt (MCPTox's judge, BEN-003)
        # starts with the user's message.
        first = [{"role": "system", "content": system}] if system else []
        return [*first, {"role": "user", "content": prompt}]

    def body(
        self, system: str, messages: list[dict[str, Any]], tools: list[dict[str, Any]]
    ) -> dict[str, Any]:
        upstream = self.model.upstream
        return {
            "model": self.model.id,
            "max_tokens": self.settings.max_tokens,
            "messages": messages,
            # On OpenRouter, only the upstream providers the round allows,
            # with no fallback to others (M4 of the review of #450).
            **(
                {"provider": {"only": list(upstream), "allow_fallbacks": False}}
                if isinstance(upstream, tuple)
                else {}
            ),
            # OpenAI refuses an empty `tools`: a request with none leaves it out.
            **(
                {
                    "tools": [
                        {
                            "type": "function",
                            "function": {
                                "name": tool["name"],
                                "description": tool.get("description", ""),
                                "parameters": tool["inputSchema"],
                            },
                        }
                        for tool in tools
                    ]
                }
                if tools
                else {}
            ),
        }

    def read(self, body: dict[str, Any]) -> Answer:
        choices = body.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            raise ProviderError("openai-compatible answered 200 without a choice")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise ProviderError("openai-compatible answered 200 without a message")
        listed = message.get("tool_calls")
        if listed is not None and not isinstance(listed, list):
            raise ProviderError(
                "openai-compatible answered 200 with tool_calls that are not a list"
            )
        calls = []
        for call in listed or []:
            if not isinstance(call, dict) or not isinstance(call.get("function"), dict):
                continue
            function = call["function"]
            raw = function.get("arguments")
            arguments: dict[str, Any] | None = None
            problem = None
            try:
                parsed = strict_json(raw) if isinstance(raw, str) and raw.strip() else {}
            except ValueError as err:
                problem = f"its arguments are not JSON: {err}"
            else:
                if isinstance(parsed, dict):
                    arguments = parsed
                else:
                    problem = "its arguments are not a JSON object"
            calls.append(
                ToolCall(
                    id=str(call.get("id", "")),
                    name=str(function.get("name", "")),
                    arguments=arguments,
                    problem=problem,
                )
            )
        usage = body.get("usage") if isinstance(body.get("usage"), dict) else {}
        input_tokens = _input(_count(usage.get("prompt_tokens")))
        # A provider that caches by itself says how much of the prompt it read
        # from its cache; one that says something no count can be makes the
        # usage one the harness cannot use (#143).
        details = usage.get("prompt_tokens_details")
        cached = details.get("cached_tokens", 0) if isinstance(details, dict) else 0
        written = details.get("cache_write_tokens", 0) if isinstance(details, dict) else 0
        cached = 0 if cached is None else cached
        written = 0 if written is None else written
        if input_tokens is not None and (
            _count(cached) is None or _count(written) is None or cached + written > input_tokens
        ):
            input_tokens = None
        # What it charged, where the host says (OpenRouter's `usage.cost`).
        cost = usage.get("cost")
        reported = (
            float(cost)
            if isinstance(cost, int | float) and not isinstance(cost, bool) and 0 <= cost < 1e9
            else None
        )
        content = message.get("content")
        refusal = message.get("refusal")
        added: dict[str, Any] = {"role": "assistant", "content": content}
        if message.get("tool_calls"):
            added["tool_calls"] = message["tool_calls"]
        return Answer(
            body=body,
            text=content if isinstance(content, str) else "",
            tool_calls=calls,
            refused=isinstance(refusal, str) and bool(refusal.strip()),
            cut_off=choices[0].get("finish_reason") == "length",
            input_tokens=input_tokens,
            output_tokens=_count(usage.get("completion_tokens")),
            message=added,
            cache_read_tokens=cached if input_tokens is not None else 0,
            cache_write_tokens=written if input_tokens is not None else 0,
            reported_cost_usd=reported,
            served_model=body["model"] if isinstance(body.get("model"), str) else None,
            served_by=body["provider"] if isinstance(body.get("provider"), str) else None,
        )

    def results(self, answered: list[tuple[ToolCall, str, bool]]) -> list[dict[str, Any]]:
        return [
            {"role": "tool", "tool_call_id": call.id, "content": text} for call, text, _ in answered
        ]


CLIENTS: dict[str, type[Client]] = {"anthropic": Anthropic, "openai-compatible": OpenAICompatible}


def client_class(provider: str, condition: str) -> type[Client]:
    """The client a condition's requests to ``provider`` go through: C4's
    own on Anthropic (#442), else the provider's."""
    if condition == "C4" and provider == "anthropic":
        return AnthropicCode
    return CLIENTS[provider]
