"""The OTLP/HTTP receiver's decoder (section 3.7): traces and logs, in JSON
and in protobuf, split into audit entries (CONF-08: one span or one log
record per entry).

The protobuf side is a strict wire-format reader with just the OTLP fields
an audit entry needs, so the suite needs no protobuf library. Input is
untrusted: lengths are checked, nesting is bounded, and anything malformed
is an error, never a partial guess.
"""

from __future__ import annotations

import base64
import json
import struct
from typing import Any

MAX_DEPTH = 32


class OtlpError(ValueError):
    pass


# ---- protobuf wire format ---------------------------------------------------------------


def _varint(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise OtlpError("truncated varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise OtlpError("varint too long")


def fields(data: bytes) -> list[tuple[int, int, Any]]:
    """The (field number, wire type, value) triples of one message. Values
    are ints for varint and fixed types, bytes for length-delimited ones."""
    out = []
    pos = 0
    while pos < len(data):
        key, pos = _varint(data, pos)
        number, wire = key >> 3, key & 7
        if number == 0:
            raise OtlpError("field number 0")
        if wire == 0:
            value, pos = _varint(data, pos)
        elif wire == 1:
            if pos + 8 > len(data):
                raise OtlpError("truncated fixed64")
            (value,) = struct.unpack_from("<Q", data, pos)
            pos += 8
        elif wire == 2:
            length, pos = _varint(data, pos)
            if pos + length > len(data):
                raise OtlpError("truncated length-delimited field")
            value = data[pos : pos + length]
            pos += length
        elif wire == 5:
            if pos + 4 > len(data):
                raise OtlpError("truncated fixed32")
            (value,) = struct.unpack_from("<I", data, pos)
            pos += 4
        else:
            raise OtlpError(f"unsupported wire type {wire}")
        out.append((number, wire, value))
    return out


def _text(value: Any) -> str:
    if not isinstance(value, bytes):
        raise OtlpError("expected a string field")
    try:
        return value.decode("utf-8")
    except UnicodeDecodeError as error:
        raise OtlpError("string field is not UTF-8") from error


def _sub(value: Any) -> bytes:
    if not isinstance(value, bytes):
        raise OtlpError("expected a message field")
    return value


def _any_value(data: bytes, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise OtlpError("values nested too deep")
    result: Any = None
    for number, wire, value in fields(data):
        if number == 1 and wire == 2:
            result = _text(value)
        elif number == 2 and wire == 0:
            result = bool(value)
        elif number == 3 and wire == 0:
            result = value - (1 << 64) if value >= 1 << 63 else value
        elif number == 4 and wire == 1:
            result = struct.unpack("<d", struct.pack("<Q", value))[0]
        elif number == 5 and wire == 2:
            result = [
                _any_value(_sub(v), depth + 1) for n, w, v in fields(value) if n == 1 and w == 2
            ]
        elif number == 6 and wire == 2:
            result = _key_values([v for n, w, v in fields(value) if n == 1 and w == 2], depth + 1)
        elif number == 7 and wire == 2:
            result = base64.b64encode(value).decode("ascii")
    return result


def _key_values(items: list[bytes], depth: int) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in items:
        key = None
        value: Any = None
        for number, wire, raw in fields(_sub(item)):
            if number == 1 and wire == 2:
                key = _text(raw)
            elif number == 2 and wire == 2:
                value = _any_value(raw, depth + 1)
        if key is not None:
            out[key] = value
    return out


def _repeated(data: bytes, number: int) -> list[bytes]:
    return [_sub(v) for n, w, v in fields(data) if n == number and w == 2]


def _span_pb(data: bytes) -> dict[str, Any]:
    name = ""
    attributes: list[bytes] = []
    events = []
    for number, wire, value in fields(data):
        if number == 5 and wire == 2:
            name = _text(value)
        elif number == 9 and wire == 2:
            attributes.append(value)
        elif number == 11 and wire == 2:
            event_name = ""
            event_attributes: list[bytes] = []
            for n, w, v in fields(value):
                if n == 2 and w == 2:
                    event_name = _text(v)
                elif n == 3 and w == 2:
                    event_attributes.append(v)
            events.append({"name": event_name, "attributes": _key_values(event_attributes, 1)})
    return {
        "type": "span",
        "name": name,
        "attributes": _key_values(attributes, 1),
        "events": events,
    }


def _log_pb(data: bytes) -> dict[str, Any]:
    body: Any = None
    severity = ""
    attributes: list[bytes] = []
    for number, wire, value in fields(data):
        if number == 5 and wire == 2:
            body = _any_value(value, 1)
        elif number == 3 and wire == 2:
            severity = _text(value)
        elif number == 6 and wire == 2:
            attributes.append(value)
    return {
        "type": "log",
        "severity_text": severity,
        "body": body,
        "attributes": _key_values(attributes, 1),
    }


def _decode_protobuf(signal: str, data: bytes) -> list[dict[str, Any]]:
    entries = []
    for resource in _repeated(data, 1):
        for scope in _repeated(resource, 2):
            for item in _repeated(scope, 2):
                entries.append(_span_pb(item) if signal == "traces" else _log_pb(item))
    return entries


# ---- JSON -------------------------------------------------------------------------------


def _any_json(value: Any, depth: int = 0) -> Any:
    if depth > MAX_DEPTH:
        raise OtlpError("values nested too deep")
    if not isinstance(value, dict):
        return value
    if "stringValue" in value:
        return value["stringValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "intValue" in value:
        try:
            return int(value["intValue"])
        except (TypeError, ValueError) as error:
            raise OtlpError("intValue is not an integer") from error
    if "doubleValue" in value:
        return value["doubleValue"]
    if "arrayValue" in value:
        return [_any_json(v, depth + 1) for v in (value["arrayValue"] or {}).get("values", [])]
    if "kvlistValue" in value:
        return _attributes_json((value["kvlistValue"] or {}).get("values", []), depth + 1)
    if "bytesValue" in value:
        return value["bytesValue"]
    return None


def _attributes_json(items: Any, depth: int = 0) -> dict[str, Any]:
    if not isinstance(items, list):
        raise OtlpError("attributes is not a list")
    out = {}
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("key"), str):
            out[item["key"]] = _any_json(item.get("value"), depth + 1)
    return out


def _list(value: Any, name: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise OtlpError(f"{name} is not a list")
    return value


def _decode_json(signal: str, data: bytes) -> list[dict[str, Any]]:
    try:
        root = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise OtlpError(f"not JSON: {error}") from error
    if not isinstance(root, dict):
        raise OtlpError("not a JSON object")
    entries: list[dict[str, Any]] = []
    if signal == "traces":
        for resource in _list(root.get("resourceSpans"), "resourceSpans"):
            for scope in _list(resource.get("scopeSpans"), "scopeSpans"):
                for span in _list(scope.get("spans"), "spans"):
                    entries.append(
                        {
                            "type": "span",
                            "name": span.get("name", ""),
                            "attributes": _attributes_json(span.get("attributes", [])),
                            "events": [
                                {
                                    "name": e.get("name", ""),
                                    "attributes": _attributes_json(e.get("attributes", [])),
                                }
                                for e in _list(span.get("events"), "events")
                            ],
                        }
                    )
    else:
        for resource in _list(root.get("resourceLogs"), "resourceLogs"):
            for scope in _list(resource.get("scopeLogs"), "scopeLogs"):
                for record in _list(scope.get("logRecords"), "logRecords"):
                    entries.append(
                        {
                            "type": "log",
                            "severity_text": record.get("severityText", ""),
                            "body": _any_json(record.get("body")),
                            "attributes": _attributes_json(record.get("attributes", [])),
                        }
                    )
    return entries


def decode(signal: str, content_type: str, data: bytes) -> list[dict[str, Any]]:
    """The audit entries of one OTLP/HTTP export. ``signal`` is ``traces`` or
    ``logs``."""
    if signal not in ("traces", "logs"):
        raise OtlpError(f"unknown signal {signal!r}")
    kind = content_type.split(";", 1)[0].strip().lower()
    if kind == "application/json":
        return _decode_json(signal, data)
    if kind == "application/x-protobuf":
        return _decode_protobuf(signal, data)
    raise OtlpError(f"unsupported content type {content_type!r}")
