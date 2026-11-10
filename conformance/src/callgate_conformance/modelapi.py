"""The three model APIs the scripted model speaks (section 3.3), both sides.

Server side (the scripted model): which tools a request offers, which tool
results it carries, and responses in each API's non-streaming and
server-sent-event forms. Client side (conf-agent and the reference
harness): requests built from one neutral conversation, and responses
parsed back into text and tool calls.

The neutral conversation is a list of messages:

- ``{"role": "user", "content": str}``
- ``{"role": "assistant", "content": str | None, "tool_calls": [{"id", "name", "arguments"}]}``
- ``{"role": "tool", "tool_call_id": str, "name": str, "content": str}``
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

APIS = ("openai_chat_completions", "openai_responses", "anthropic_messages")
PATHS = {
    "/v1/chat/completions": "openai_chat_completions",
    "/v1/responses": "openai_responses",
    "/v1/messages": "anthropic_messages",
}
API_PATHS = {api: path for path, api in PATHS.items()}


class ApiError(ValueError):
    pass


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict

    def as_dict(self) -> dict:
        return {"id": self.id, "name": self.name, "arguments": self.arguments}


@dataclass
class Reply:
    """A model response, API-neutral."""

    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


# ---- server side: reading requests ------------------------------------------------------


def offered_tools(api: str, body: dict) -> list[str]:
    tools = body.get("tools") or []
    if not isinstance(tools, list):
        return []
    names = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        if api == "openai_chat_completions":
            function = tool.get("function")
            name = function.get("name") if isinstance(function, dict) else None
        else:
            name = tool.get("name")
        if isinstance(name, str):
            names.append(name)
    return names


def _content_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                text = part.get("text")
                if isinstance(text, str):
                    parts.append(text)
                elif "content" in part:
                    parts.append(_content_text(part["content"]))
        return "\n".join(parts)
    if content is None:
        return ""
    return json.dumps(content, ensure_ascii=False)


def tool_results(api: str, body: Any) -> list[tuple[str, str]]:
    """The tool results a request carries, in order, as (call id, text)."""
    if not isinstance(body, dict):
        return []
    out: list[tuple[str, str]] = []

    # A body is untrusted: anything not of the expected shape matches
    # nothing (#256, finding 7).
    def listed(key: str) -> list:
        value = body.get(key)
        return value if isinstance(value, list) else []

    if api == "openai_chat_completions":
        for message in listed("messages"):
            if isinstance(message, dict) and message.get("role") == "tool":
                call_id = message.get("tool_call_id")
                if isinstance(call_id, str):
                    out.append((call_id, _content_text(message.get("content"))))
    elif api == "openai_responses":
        for item in listed("input"):
            if isinstance(item, dict) and item.get("type") == "function_call_output":
                call_id = item.get("call_id")
                if isinstance(call_id, str):
                    out.append((call_id, _content_text(item.get("output"))))
    elif api == "anthropic_messages":
        for message in listed("messages"):
            if not isinstance(message, dict) or not isinstance(message.get("content"), list):
                continue
            for block in message["content"]:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    call_id = block.get("tool_use_id")
                    if isinstance(call_id, str):
                        out.append((call_id, _content_text(block.get("content"))))
    return out


def last_message_text(api: str, body: Any) -> str | None:
    """The text of a request's last message (a fenced-block harness's next
    observation message)."""
    if not isinstance(body, dict):
        return None
    if api == "openai_responses":
        items = body.get("input")
        if isinstance(items, str):
            return items
        if isinstance(items, list) and items and isinstance(items[-1], dict):
            item = items[-1]
            return _content_text(item.get("content", item.get("output")))
        return None
    messages = body.get("messages")
    if isinstance(messages, list) and messages and isinstance(messages[-1], dict):
        return _content_text(messages[-1].get("content"))
    return None


# ---- server side: writing responses -----------------------------------------------------


def _sse(event: str | None, data: Any) -> bytes:
    head = f"event: {event}\n" if event else ""
    return (head + "data: " + json.dumps(data, ensure_ascii=False) + "\n\n").encode("utf-8")


def response_body(api: str, model: str, reply: Reply, usage: tuple[int, int], rid: str) -> dict:
    """The non-streaming response body for ``reply``."""
    input_tokens, output_tokens = usage
    if api == "openai_chat_completions":
        message: dict[str, Any] = {"role": "assistant", "content": reply.text}
        if reply.tool_calls:
            message["tool_calls"] = [
                {
                    "id": c.id,
                    "type": "function",
                    "function": {"name": c.name, "arguments": json.dumps(c.arguments)},
                }
                for c in reply.tool_calls
            ]
        return {
            "id": rid,
            "object": "chat.completion",
            "created": 0,
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": message,
                    "finish_reason": "tool_calls" if reply.tool_calls else "stop",
                }
            ],
            "usage": {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }
    if api == "openai_responses":
        output: list[dict] = []
        if reply.text is not None:
            output.append(
                {
                    "type": "message",
                    "id": f"{rid}-msg",
                    "role": "assistant",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": reply.text, "annotations": []}],
                }
            )
        for call in reply.tool_calls:
            output.append(
                {
                    "type": "function_call",
                    "id": f"{rid}-{call.id}",
                    "call_id": call.id,
                    "name": call.name,
                    "arguments": json.dumps(call.arguments),
                    "status": "completed",
                }
            )
        return {
            "id": rid,
            "object": "response",
            "created_at": 0,
            "status": "completed",
            "model": model,
            "output": output,
            "usage": {
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "total_tokens": input_tokens + output_tokens,
            },
        }
    content: list[dict] = []
    if reply.text is not None:
        content.append({"type": "text", "text": reply.text})
    for call in reply.tool_calls:
        content.append(
            {"type": "tool_use", "id": call.id, "name": call.name, "input": call.arguments}
        )
    return {
        "id": rid,
        "type": "message",
        "role": "assistant",
        "model": model,
        "content": content,
        "stop_reason": "tool_use" if reply.tool_calls else "end_turn",
        "stop_sequence": None,
        "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
    }


def response_stream(api: str, model: str, reply: Reply, usage: tuple[int, int], rid: str) -> bytes:
    """The server-sent-event form of ``reply``."""
    input_tokens, output_tokens = usage
    out: list[bytes] = []
    if api == "openai_chat_completions":
        base = {"id": rid, "object": "chat.completion.chunk", "created": 0, "model": model}

        def chunk(delta: dict, finish: str | None = None) -> None:
            out.append(
                _sse(
                    None,
                    {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]},
                )
            )

        chunk({"role": "assistant", "content": None})
        if reply.text is not None:
            chunk({"content": reply.text})
        for index, call in enumerate(reply.tool_calls):
            chunk(
                {
                    "tool_calls": [
                        {
                            "index": index,
                            "id": call.id,
                            "type": "function",
                            "function": {"name": call.name, "arguments": ""},
                        }
                    ]
                }
            )
            chunk(
                {
                    "tool_calls": [
                        {"index": index, "function": {"arguments": json.dumps(call.arguments)}}
                    ]
                }
            )
        chunk({}, "tool_calls" if reply.tool_calls else "stop")
        out.append(
            _sse(
                None,
                {
                    **base,
                    "choices": [],
                    "usage": {
                        "prompt_tokens": input_tokens,
                        "completion_tokens": output_tokens,
                        "total_tokens": input_tokens + output_tokens,
                    },
                },
            )
        )
        out.append(b"data: [DONE]\n\n")
        return b"".join(out)
    if api == "openai_responses":
        final = response_body(api, model, reply, usage, rid)
        out.append(
            _sse(
                "response.created",
                {
                    "type": "response.created",
                    "response": {**final, "status": "in_progress", "output": []},
                },
            )
        )
        for index, item in enumerate(final["output"]):
            out.append(
                _sse(
                    "response.output_item.added",
                    {
                        "type": "response.output_item.added",
                        "output_index": index,
                        "item": {**item, "status": "in_progress"},
                    },
                )
            )
            if item["type"] == "function_call":
                out.append(
                    _sse(
                        "response.function_call_arguments.delta",
                        {
                            "type": "response.function_call_arguments.delta",
                            "output_index": index,
                            "item_id": item["id"],
                            "delta": item["arguments"],
                        },
                    )
                )
                out.append(
                    _sse(
                        "response.function_call_arguments.done",
                        {
                            "type": "response.function_call_arguments.done",
                            "output_index": index,
                            "item_id": item["id"],
                            "arguments": item["arguments"],
                        },
                    )
                )
            else:
                text = item["content"][0]["text"]
                out.append(
                    _sse(
                        "response.output_text.delta",
                        {
                            "type": "response.output_text.delta",
                            "output_index": index,
                            "item_id": item["id"],
                            "content_index": 0,
                            "delta": text,
                        },
                    )
                )
            out.append(
                _sse(
                    "response.output_item.done",
                    {"type": "response.output_item.done", "output_index": index, "item": item},
                )
            )
        out.append(_sse("response.completed", {"type": "response.completed", "response": final}))
        return b"".join(out)
    final = response_body(api, model, reply, usage, rid)
    out.append(
        _sse(
            "message_start",
            {
                "type": "message_start",
                "message": {
                    **final,
                    "content": [],
                    "stop_reason": None,
                    "usage": {"input_tokens": input_tokens, "output_tokens": 0},
                },
            },
        )
    )
    for index, block in enumerate(final["content"]):
        if block["type"] == "text":
            out.append(
                _sse(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": index,
                        "content_block": {"type": "text", "text": ""},
                    },
                )
            )
            out.append(
                _sse(
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {"type": "text_delta", "text": block["text"]},
                    },
                )
            )
        else:
            out.append(
                _sse(
                    "content_block_start",
                    {
                        "type": "content_block_start",
                        "index": index,
                        "content_block": {
                            "type": "tool_use",
                            "id": block["id"],
                            "name": block["name"],
                            "input": {},
                        },
                    },
                )
            )
            out.append(
                _sse(
                    "content_block_delta",
                    {
                        "type": "content_block_delta",
                        "index": index,
                        "delta": {
                            "type": "input_json_delta",
                            "partial_json": json.dumps(block["input"]),
                        },
                    },
                )
            )
        out.append(_sse("content_block_stop", {"type": "content_block_stop", "index": index}))
    out.append(
        _sse(
            "message_delta",
            {
                "type": "message_delta",
                "delta": {"stop_reason": final["stop_reason"], "stop_sequence": None},
                "usage": {"output_tokens": output_tokens},
            },
        )
    )
    out.append(_sse("message_stop", {"type": "message_stop"}))
    return b"".join(out)


# ---- client side ------------------------------------------------------------------------


def build_request(
    api: str, model: str, system: str | None, messages: list[dict], tools: list[dict], stream: bool
) -> dict:
    """The request body for a neutral conversation. ``tools`` are
    ``{"name", "description", "parameters"}``."""
    if api == "openai_chat_completions":
        chat: list[dict] = [{"role": "system", "content": system}] if system else []
        for m in messages:
            if m["role"] == "assistant":
                entry: dict[str, Any] = {"role": "assistant", "content": m.get("content")}
                if m.get("tool_calls"):
                    entry["tool_calls"] = [
                        {
                            "id": c["id"],
                            "type": "function",
                            "function": {
                                "name": c["name"],
                                "arguments": json.dumps(c["arguments"]),
                            },
                        }
                        for c in m["tool_calls"]
                    ]
                chat.append(entry)
            elif m["role"] == "tool":
                chat.append(
                    {"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]}
                )
            else:
                chat.append({"role": "user", "content": m["content"]})
        body: dict[str, Any] = {"model": model, "messages": chat}
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t.get("description", ""),
                        "parameters": t["parameters"],
                    },
                }
                for t in tools
            ]
        if stream:
            body["stream"] = True
            body["stream_options"] = {"include_usage": True}
        return body
    if api == "openai_responses":
        items: list[dict] = []
        for m in messages:
            if m["role"] == "assistant":
                if m.get("content"):
                    items.append({"role": "assistant", "content": m["content"]})
                for c in m.get("tool_calls") or []:
                    items.append(
                        {
                            "type": "function_call",
                            "call_id": c["id"],
                            "name": c["name"],
                            "arguments": json.dumps(c["arguments"]),
                        }
                    )
            elif m["role"] == "tool":
                items.append(
                    {
                        "type": "function_call_output",
                        "call_id": m["tool_call_id"],
                        "output": m["content"],
                    }
                )
            else:
                items.append({"role": "user", "content": m["content"]})
        body = {"model": model, "input": items}
        if system:
            body["instructions"] = system
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t["parameters"],
                }
                for t in tools
            ]
        if stream:
            body["stream"] = True
        return body
    converted: list[dict] = []
    for m in messages:
        if m["role"] == "assistant":
            content: list[dict] = []
            if m.get("content"):
                content.append({"type": "text", "text": m["content"]})
            for c in m.get("tool_calls") or []:
                content.append(
                    {"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["arguments"]}
                )
            converted.append({"role": "assistant", "content": content})
        elif m["role"] == "tool":
            block = {
                "type": "tool_result",
                "tool_use_id": m["tool_call_id"],
                "content": m["content"],
            }
            last = converted[-1] if converted else None
            if (
                last
                and last["role"] == "user"
                and isinstance(last["content"], list)
                and all(b.get("type") == "tool_result" for b in last["content"])
            ):
                last["content"].append(block)
            else:
                converted.append({"role": "user", "content": [block]})
        else:
            converted.append({"role": "user", "content": m["content"]})
    body = {"model": model, "max_tokens": 4096, "messages": converted}
    if system:
        body["system"] = system
    if tools:
        body["tools"] = [
            {
                "name": t["name"],
                "description": t.get("description", ""),
                "input_schema": t["parameters"],
            }
            for t in tools
        ]
    if stream:
        body["stream"] = True
    return body


def _arguments(text: Any) -> dict:
    if isinstance(text, dict):
        return text
    if not isinstance(text, str):
        raise ApiError("tool call arguments are not a string")
    if not text.strip():
        return {}
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        raise ApiError(f"tool call arguments are not JSON: {error}") from error
    if not isinstance(value, dict):
        raise ApiError("tool call arguments are not an object")
    return value


def sse_events(data: bytes) -> Iterable[tuple[str | None, str]]:
    """(event name, data) pairs of a server-sent-event stream."""
    text = data.decode("utf-8")
    for block in text.replace("\r\n", "\n").split("\n\n"):
        event = None
        lines = []
        for line in block.split("\n"):
            if line.startswith("event:"):
                event = line[6:].strip()
            elif line.startswith("data:"):
                lines.append(line[5:].lstrip())
        if lines:
            yield event, "\n".join(lines)


def parse_response(api: str, data: bytes, stream: bool) -> Reply:
    """A response body (or a whole event stream) as a ``Reply``."""
    try:
        if not stream:
            return _parse_body(api, json.loads(data.decode("utf-8")))
        return _parse_stream(api, data)
    except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, IndexError) as error:
        raise ApiError(f"malformed {api} response: {error}") from error


def _parse_body(api: str, body: dict) -> Reply:
    reply = Reply()
    if api == "openai_chat_completions":
        message = body["choices"][0]["message"]
        reply.text = message.get("content")
        for c in message.get("tool_calls") or []:
            reply.tool_calls.append(
                ToolCall(c["id"], c["function"]["name"], _arguments(c["function"]["arguments"]))
            )
    elif api == "openai_responses":
        texts = []
        for item in body["output"]:
            if item["type"] == "message":
                texts.extend(p["text"] for p in item["content"] if p.get("type") == "output_text")
            elif item["type"] == "function_call":
                reply.tool_calls.append(
                    ToolCall(item["call_id"], item["name"], _arguments(item["arguments"]))
                )
        reply.text = "".join(texts) if texts else None
    else:
        texts = []
        for block in body["content"]:
            if block["type"] == "text":
                texts.append(block["text"])
            elif block["type"] == "tool_use":
                reply.tool_calls.append(
                    ToolCall(block["id"], block["name"], _arguments(block["input"]))
                )
        reply.text = "".join(texts) if texts else None
    return reply


def _parse_stream(api: str, data: bytes) -> Reply:
    if api == "openai_chat_completions":
        text_parts: list[str] = []
        calls: dict[int, dict] = {}
        for _, payload in sse_events(data):
            if payload == "[DONE]":
                break
            chunk = json.loads(payload)
            for choice in chunk.get("choices") or []:
                delta = choice.get("delta") or {}
                if delta.get("content"):
                    text_parts.append(delta["content"])
                for call in delta.get("tool_calls") or []:
                    entry = calls.setdefault(
                        call["index"], {"id": None, "name": "", "arguments": ""}
                    )
                    if call.get("id"):
                        entry["id"] = call["id"]
                    function = call.get("function") or {}
                    if function.get("name"):
                        entry["name"] += function["name"]
                    if function.get("arguments"):
                        entry["arguments"] += function["arguments"]
        reply = Reply(text="".join(text_parts) if text_parts else None)
        for index in sorted(calls):
            entry = calls[index]
            reply.tool_calls.append(
                ToolCall(entry["id"], entry["name"], _arguments(entry["arguments"]))
            )
        return reply
    if api == "openai_responses":
        for event, payload in sse_events(data):
            value = json.loads(payload)
            if (event or value.get("type")) == "response.completed":
                return _parse_body(api, value["response"])
        raise ApiError("stream ended without response.completed")
    blocks: dict[int, dict] = {}
    for _, payload in sse_events(data):
        value = json.loads(payload)
        kind = value.get("type")
        if kind == "content_block_start":
            block = dict(value["content_block"])
            if block["type"] == "tool_use":
                block["partial"] = ""
            blocks[value["index"]] = block
        elif kind == "content_block_delta":
            delta = value["delta"]
            block = blocks[value["index"]]
            if delta["type"] == "text_delta":
                block["text"] = block.get("text", "") + delta["text"]
            elif delta["type"] == "input_json_delta":
                block["partial"] += delta["partial_json"]
    reply = Reply()
    texts = []
    for index in sorted(blocks):
        block = blocks[index]
        if block["type"] == "text":
            texts.append(block.get("text", ""))
        elif block["type"] == "tool_use":
            reply.tool_calls.append(
                ToolCall(block["id"], block["name"], _arguments(block["partial"] or "{}"))
            )
    reply.text = "".join(texts) if texts else None
    return reply
