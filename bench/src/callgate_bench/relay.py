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

A line from callgate that is not JSON is not passed on, and so not
recorded: the relay appends ``{"server", "error", "bytes"}`` to ``--errors
FILE`` instead (the line itself is not kept; by default ``errors_path`` of
the record, beside it), and the runner makes any such line the attempt's
harness error (F2 of the architect's review of #395). A line too deeply
nested to parse is one of them, and the lines after it still pass (F5).

A line over ``--max-line-bytes`` (default ``MAX_LINE_BYTES``, callgate's own
limit on a stdio message), either way, is not passed on and is an error
line, and the relay ends: the rest of the line cannot be told from a
message (F5). One from callgate closes the server's stdin; one from the
server stops the server and closes callgate's side, and the relay exits 1.
Killing ``docker run`` leaves its container running, so with ``--docker`` and
``--label`` the relay then removes what carries that label: the attempt's
containers, since the attempt is a harness error by then.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any, BinaryIO

# callgate takes a stdio message of up to 16 MiB from a server; the relay
# cuts nothing callgate would take, either way.
MAX_LINE_BYTES = 16 * 1024 * 1024


def errors_path(record: Path) -> Path:
    """Where the relay that keeps ``record`` writes its error lines by
    default, beside it."""
    return record.with_name(record.stem + ".errors.jsonl")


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


def _pump(
    source: BinaryIO,
    sink: BinaryIO,
    seen: Any = None,
    *,
    bound: int = MAX_LINE_BYTES,
    over: Any = None,
) -> bool:
    """Passes ``source``'s lines to ``sink``; with ``seen``, only the lines
    it returns true for. A line over ``bound`` bytes is not passed on: the
    pump calls ``over`` and ends, and returns false."""
    try:
        while True:
            line = source.readline(bound + 1)
            if not line:
                return True
            if len(line) > bound:
                if over is not None:
                    over()
                return False
            if seen is not None and not seen(line):
                continue
            sink.write(line)
            sink.flush()
    except (BrokenPipeError, ValueError, OSError):
        return True
    finally:
        try:
            sink.close()
        except OSError:
            pass


def _remove(docker: str, label: str, server: str, errors: str) -> None:
    """Removes what carries the attempt's ``label``, with an error line for
    what it could not."""
    from callgate_bench.containers import Unrunnable, docker_runner, reap

    try:
        problems = reap(docker_runner(docker), label).problems
    except Unrunnable as error:
        problems = [str(error)]
    for problem in problems:
        _append(errors, {"server": server, "error": f"not removed: {problem}"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="callgate_bench.relay")
    parser.add_argument("--server", required=True)
    parser.add_argument("--record", required=True)
    parser.add_argument("--errors")
    parser.add_argument("--docker")
    parser.add_argument("--label")
    parser.add_argument("--max-line-bytes", type=int, default=MAX_LINE_BYTES)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args(argv)
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("give the server's command after --")
    errors = args.errors or str(errors_path(Path(args.record)))

    def seen(line: bytes) -> bool:
        """Records each call in ``line``; false, with an error line, when
        ``line`` is not JSON."""
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            _append(
                errors,
                {
                    "server": args.server,
                    "error": "a line from callgate that is not JSON, not passed on",
                    "bytes": len(line),
                },
            )
            return False
        for call in _calls(message):
            _append(args.record, {"server": args.server, **call})
        return True

    bound = args.max_line_bytes

    def over(side: str) -> Any:
        def say() -> None:
            _append(
                errors,
                {
                    "server": args.server,
                    "error": f"a line from {side} over {bound} bytes, not passed on",
                },
            )

        return say

    child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    assert child.stdin is not None and child.stdout is not None
    inbound = threading.Thread(
        target=_pump,
        args=(sys.stdin.buffer, child.stdin, seen),
        kwargs={"bound": bound, "over": over("callgate")},
        daemon=True,
    )
    inbound.start()
    if not _pump(child.stdout, sys.stdout.buffer, bound=bound, over=over("the server")):
        child.kill()
        child.wait()
        if args.docker and args.label:
            _remove(args.docker, args.label, args.server, errors)
        return 1
    return child.wait()


if __name__ == "__main__":
    sys.exit(main())
