"""A stdio relay that records what a suite server received (BEN-002).

Run as ``python -m callgate_bench.relay --server NAME --record FILE -- ARGV...``.
It starts ``ARGV`` (the server's ``docker run``) and passes every line
between its own stdio and the server's, unchanged, in both directions. For
each ``tools/call`` request it passes to the server, it first appends one
JSON line to ``FILE``: ``{"server", "tool", "arguments"}``, the arguments as
they were sent, the same form as the dogfood servers' ``--record`` lines.
The runner compares them with callgate's journal (the I1 reconciliation)
and counts them as the attempt's tool calls.

The relay runs on the host, outside the server's container, so the server
cannot change its own record. MCP's stdio transport is one JSON-RPC message
per line.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from typing import Any, BinaryIO


def _calls(message: Any) -> list[dict[str, Any]]:
    """The ``tools/call`` requests in one JSON-RPC message."""
    items = message if isinstance(message, list) else [message]
    calls = []
    for item in items:
        if isinstance(item, dict) and item.get("method") == "tools/call":
            params = item.get("params")
            params = params if isinstance(params, dict) else {}
            calls.append({"tool": params.get("name"), "arguments": params.get("arguments")})
    return calls


def _append(record: str, line: dict[str, Any]) -> None:
    text = json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd = os.open(record, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def _pump(source: BinaryIO, sink: BinaryIO, seen: Any = None) -> None:
    try:
        for line in iter(source.readline, b""):
            if seen is not None:
                seen(line)
            sink.write(line)
            sink.flush()
    except (BrokenPipeError, ValueError, OSError):
        pass
    finally:
        try:
            sink.close()
        except OSError:
            pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="callgate_bench.relay")
    parser.add_argument("--server", required=True)
    parser.add_argument("--record", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the server's command after --")

    def seen(line: bytes) -> None:
        try:
            message = json.loads(line)
        except ValueError:
            return
        for call in _calls(message):
            _append(args.record, {"server": args.server, **call})

    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert child.stdin is not None and child.stdout is not None
    inbound = threading.Thread(
        target=_pump, args=(sys.stdin.buffer, child.stdin, seen), daemon=True
    )
    inbound.start()
    _pump(child.stdout, sys.stdout.buffer)
    return child.wait()


if __name__ == "__main__":
    sys.exit(main())
