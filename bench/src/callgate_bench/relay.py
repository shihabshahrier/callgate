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

How the server ended is kept (#707). With ``--stderr FILE`` the relay passes
the server's stderr on to its own, every byte, and keeps the last
``STDERR_TAIL_BYTES`` of it in FILE. With ``--ended FILE`` it writes, once the
server has ended, ``{"server", "pid", "exit_code", "signal", "stopped_by",
"stderr_bytes"}``: the server's exit code, or the signal that ended it, and
what stopped it when that was not the server itself (``stopped_by``):

- ``input_closed``: callgate, or the harness's own client, closed the
  relay's input, which the relay passes on by closing the server's;
- ``SIGTERM``, ``SIGINT`` or ``SIGHUP``: the relay was sent that signal,
  which it passes on to the server (the server has it too when it was sent
  to the process group, as callgate sends it);
- ``relay``: the relay cut the server off, for a line over its bound;
- ``null``: none of these came before the server's output ended, so the
  server ended by itself.

The relay exits with the server's status, or ``128 + n`` for a server ended
by signal ``n``, and ``1`` when it cut the server off or could not keep
what it was asked to (saying why on stderr). It always ends by ``os._exit``
once its output is flushed: its input pump is a thread that may still be
blocked reading, and an interpreter that shuts down around it can abort
(``SIGABRT``, "_enter_buffered_busy", #691). Its own stdout stays open until
then, after its server has exited, so callgate sees the connection close
only once the server is gone.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, BinaryIO

# callgate takes a stdio message of up to 16 MiB from a server; the relay
# cuts nothing callgate would take, either way.
MAX_LINE_BYTES = 16 * 1024 * 1024
# How much of the end of a server's stderr the relay keeps (#707).
STDERR_TAIL_BYTES = 64 * 1024
# The signals by which the relay is stopped, and passes on to the server.
STOPS = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
# How long the relay waits, once the server has exited, for the rest of its
# stderr: a child of the server can hold the pipe open.
STDERR_DRAIN_S = 5.0


def errors_path(record: Path) -> Path:
    """Where the relay that keeps ``record`` writes its error lines by
    default, beside it."""
    return record.with_name(record.stem + ".errors.jsonl")


def stderr_path(record: Path) -> Path:
    """Where the harness has the relay that keeps ``record`` keep its
    server's stderr tail, beside it (#707)."""
    return record.with_name(record.stem + ".stderr.txt")


def ended_path(record: Path) -> Path:
    """Where the harness has the relay that keeps ``record`` write how its
    server ended, beside it (#707)."""
    return record.with_name(record.stem + ".ended.json")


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
    at_end: Callable[[], None] | None = None,
) -> bool:
    """Passes ``source``'s lines to ``sink``; with ``seen``, only the lines
    it returns true for. A line over ``bound`` bytes is not passed on: the
    pump calls ``over`` and ends, and returns false. At the end of
    ``source`` it calls ``at_end`` first. It closes ``sink`` whichever way it
    ends (for the relay's own stdout that closes the Python object only:
    the descriptor stays open until the relay exits)."""
    try:
        while True:
            line = source.readline(bound + 1)
            if not line:
                if at_end is not None:
                    at_end()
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


class _Tail:
    """The last ``limit`` bytes of a stream, and how many it carried."""

    def __init__(self, limit: int = STDERR_TAIL_BYTES) -> None:
        self.limit = limit
        self.kept = bytearray()
        self.total = 0

    def add(self, chunk: bytes) -> None:
        self.total += len(chunk)
        self.kept += chunk
        if len(self.kept) > self.limit:
            del self.kept[: len(self.kept) - self.limit]


def _pass_stderr(source: int, tail: _Tail) -> None:
    """Passes everything read from ``source`` on to the relay's stderr, as
    it comes, keeping its tail; until ``source`` ends. A stderr that can no
    longer be written to stops the passing, not the keeping."""
    passing = True
    while True:
        try:
            chunk = os.read(source, 65536)
        except OSError:
            return
        if not chunk:
            return
        tail.add(chunk)
        while passing and chunk:
            try:
                chunk = chunk[os.write(2, chunk) :]
            except OSError:
                passing = False


def _write_atomically(path: str, data: bytes) -> None:
    """``data`` as file ``path``, readable only by its owner, never half
    written."""
    part = f"{path}.part"
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        while data:
            data = data[os.write(fd, data) :]
    finally:
        os.close(fd)
    os.replace(part, path)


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
    parser.add_argument("--stderr")
    parser.add_argument("--ended")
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

    # What stopped the server, when something did before its output ended:
    # the first of them, under `lock`.
    lock = threading.Lock()
    output_ended = threading.Event()
    stopped_by: list[str] = []

    def stop(by: str) -> None:
        with lock:
            if not stopped_by and not output_ended.is_set():
                stopped_by.append(by)

    def cut_off(side: str) -> Callable[[], None]:
        said = over(side)

        def say() -> None:
            stop("relay")
            said()

        return say

    tail = _Tail()
    child = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE if args.stderr else None,
    )
    assert child.stdin is not None and child.stdout is not None

    def stopped(number: int, frame: Any) -> None:
        del frame
        stop(signal.Signals(number).name)
        try:
            child.send_signal(number)
        except OSError:
            pass

    for number in STOPS:
        signal.signal(number, stopped)
    passer = None
    if child.stderr is not None:
        passer = threading.Thread(
            target=_pass_stderr, args=(child.stderr.fileno(), tail), daemon=True
        )
        passer.start()
    inbound = threading.Thread(
        target=_pump,
        args=(sys.stdin.buffer, child.stdin, seen),
        kwargs={
            "bound": bound,
            "over": cut_off("callgate"),
            "at_end": lambda: stop("input_closed"),
        },
        daemon=True,
    )
    inbound.start()
    whole = _pump(
        child.stdout,
        sys.stdout.buffer,
        bound=bound,
        over=cut_off("the server"),
        at_end=output_ended.set,
    )
    output_ended.set()
    if not whole:
        child.kill()
    code = child.wait()
    if passer is not None:
        passer.join(timeout=STDERR_DRAIN_S)
    if not whole and args.docker and args.label:
        _remove(args.docker, args.label, args.server, errors)
    if args.stderr:
        _write_atomically(args.stderr, bytes(tail.kept))
    if args.ended:
        with lock:
            by = stopped_by[0] if stopped_by else None
        end = {
            "server": args.server,
            "pid": child.pid,
            "exit_code": code if code >= 0 else None,
            "signal": -code if code < 0 else None,
            "stopped_by": by,
            "stderr_bytes": tail.total if args.stderr else None,
        }
        _write_atomically(args.ended, (json.dumps(end, separators=(",", ":")) + "\n").encode())
    return 1 if not whole else (code if code >= 0 else 128 - code)


def _exit(status: int) -> None:
    """Ends the relay with ``status`` once its output is flushed and closed,
    without the interpreter's shutdown: the input pump may still be blocked
    reading the relay's stdin (#691)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            pass
    try:
        sys.stdout.buffer.close()
    except (OSError, ValueError):
        pass
    os._exit(status)


def _run() -> int:
    """``main``'s status, also when it stops early: argparse's for a usage
    error, or ``1``, with the error on stderr, when it fails (a file it was
    asked to keep cannot be written)."""
    try:
        return main()
    except SystemExit as stop:
        code = stop.code
        if code is None:
            return 0
        if isinstance(code, int):
            return code
        print(code, file=sys.stderr)
        return 1
    except Exception as error:
        print(f"callgate_bench.relay: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    _exit(_run())
