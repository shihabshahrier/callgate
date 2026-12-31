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

How each start of the server ended is kept (#707). With ``--keep STEM`` the
relay keeps files of its own, named by its pid, so a server that callgate
starts again keeps every start (#715, 8169856658):

- ``STEM.<pid>.end.jsonl``: a start line, ``{"server", "relay_pid",
  "server_pid", "started_at"}``, written before anything is passed on; and,
  once the server has exited, its end, ``{"server", "pid", "exit_code",
  "signal", "stopped_by", "events", "stderr_bytes"}``: its exit code, or the
  signal that ended it, and how many bytes it wrote on stderr;
- ``STEM.<pid>.stderr.txt``: the last ``STDERR_TAIL_BYTES`` of its stderr,
  which the relay passes on to its own, every byte, as it comes.

``events`` lists in order, up to the server's exit and at most
``MAX_EVENTS``, each stop and the end of the server's output:

- ``input_closed``: callgate, or the harness's own client, closed the
  relay's input, which the relay passes on by closing the server's;
- ``SIGTERM``, ``SIGINT`` or ``SIGHUP``: the relay was sent that signal,
  which it passes on to the server (the server has it too when it was sent
  to the process group, as callgate sends it);
- ``relay``: the relay cut the server off, for a line over its bound;
- ``output_closed``: callgate closed its end of the relay's stdout, so the
  relay could no longer pass on what the server wrote;
- ``output_ended``: the server's stdout ended, or the relay cut it off.

``stopped_by`` is the first stop that came before the server's output
ended, and null when none did; ``events`` says what came after.

The relay exits with the server's status, or ``128 + n`` for a server ended
by signal ``n``. For a line over its bound from the server it kills the
server and exits ``1``; for one from callgate it closes the server's input
and exits with the server's status, ``stopped_by`` being ``relay`` either
way. It exits ``1`` too, saying why on stderr, when it cannot keep what it
was asked to. It always ends by ``os._exit`` once its output is flushed: its
input pump is a thread that may still be blocked reading, and an interpreter
that shuts down around it can abort (``SIGABRT``, "_enter_buffered_busy",
#691). Its own stdout stays open until then, after its server has exited, so
callgate sees the connection close only once the server is gone.

Its signal handler cannot block: it appends the signal's name to the
``events`` list and passes the signal on with ``os.kill``. A list's
``append`` is a single step that takes no lock, and the pumps' threads
append to the same list the same way, so no handler waits for anything,
whichever code it interrupts; the end is worked out from the list after the
server has exited.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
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
# The events an end lists: the stops, and the end of the server's output.
OUTPUT_ENDED = "output_ended"
STOP_EVENTS = frozenset({"input_closed", "output_closed", "relay", *(stop.name for stop in STOPS)})
MAX_EVENTS = 16
# The most a kept end file may hold, its start line and its end together.
END_FILE_BYTES = 64 * 1024
# How long the relay waits, once the server has exited, for the rest of its
# stderr: a child of the server can hold the pipe open.
STDERR_DRAIN_S = 5.0


def errors_path(record: Path) -> Path:
    """Where the relay that keeps ``record`` writes its error lines by
    default, beside it."""
    return record.with_name(record.stem + ".errors.jsonl")


def kept_stem(record: Path) -> Path:
    """The ``--keep`` stem the harness gives the relays that keep
    ``record``, beside it (#707): ``calls-<server>``."""
    return record.with_name(record.stem)


def end_path(stem: str | Path, relay_pid: int) -> Path:
    """Where the relay ``relay_pid`` writes its start line and its end."""
    return Path(f"{stem}.{relay_pid}.end.jsonl")


def tail_path(stem: str | Path, relay_pid: int) -> Path:
    """Where the relay ``relay_pid`` keeps its server's stderr tail."""
    return Path(f"{stem}.{relay_pid}.stderr.txt")


def end_of(
    server: str, pid: int, code: int, events: list[str], stderr_bytes: int
) -> dict[str, Any]:
    """The end the relay writes for a server that exited with ``code``
    (``Popen.returncode``: ``-n`` for signal ``n``), after ``events``."""
    return {
        "server": server,
        "pid": pid,
        "exit_code": code if code >= 0 else None,
        "signal": -code if code < 0 else None,
        "stopped_by": _first_stop(events),
        "events": events[:MAX_EVENTS],
        "stderr_bytes": stderr_bytes,
    }


def _first_stop(events: list[str]) -> str | None:
    """The first stop in ``events`` before the server's output ended."""
    for event in events:
        if event == OUTPUT_ENDED:
            return None
        return event
    return None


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
    broken: Callable[[], None] | None = None,
) -> bool:
    """Passes ``source``'s lines to ``sink``; with ``seen``, only the lines
    it returns true for. A line over ``bound`` bytes is not passed on: the
    pump calls ``over`` and ends, and returns false. At the end of
    ``source`` it calls ``at_end`` first; when ``sink`` can no longer be
    written to, ``broken``, and ends. It closes ``sink`` whichever way it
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
            try:
                sink.write(line)
                sink.flush()
            except (BrokenPipeError, ValueError, OSError):
                if broken is not None:
                    broken()
                return True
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
    parser.add_argument("--keep")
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

    # Each stop and the end of the server's output, in order, appended to
    # from the pumps' threads and from the signal handler. A list's append is
    # a single step that takes no lock, so the handler can never wait.
    events: list[str] = []

    def cut_off(side: str) -> Callable[[], None]:
        said = over(side)

        def say() -> None:
            events.append("relay")
            said()

        return say

    tail = _Tail()
    child = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE if args.keep else None,
    )
    assert child.stdin is not None and child.stdout is not None
    relay_pid = os.getpid()
    if args.keep:
        # Before anything is passed on: a start with no end is a relay that
        # was killed before its server ended.
        start = {
            "server": args.server,
            "relay_pid": relay_pid,
            "server_pid": child.pid,
            "started_at": time.time(),
        }
        try:
            _write_new(end_path(args.keep, relay_pid), _line(start))
        except OSError:
            child.kill()
            child.wait()
            raise

    def stopped(number: int, frame: Any) -> None:
        del frame
        events.append(signal.Signals(number).name)
        if child.returncode is None:
            try:
                os.kill(child.pid, number)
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
            "at_end": lambda: events.append("input_closed"),
        },
        daemon=True,
    )
    inbound.start()
    whole = _pump(
        child.stdout,
        sys.stdout.buffer,
        bound=bound,
        over=cut_off("the server"),
        at_end=lambda: events.append(OUTPUT_ENDED),
        broken=lambda: events.append("output_closed"),
    )
    if not whole:
        # Cut off: the relay reads no more of the server's output.
        events.append(OUTPUT_ENDED)
        child.kill()
    code = child.wait()
    # Up to the server's exit: what comes later did not end it.
    seen_events = list(events)
    if passer is not None:
        passer.join(timeout=STDERR_DRAIN_S)
    if not whole and args.docker and args.label:
        _remove(args.docker, args.label, args.server, errors)
    if args.keep:
        _write_atomically(str(tail_path(args.keep, relay_pid)), bytes(tail.kept))
        end = end_of(args.server, child.pid, code, seen_events, tail.total)
        _append_line(end_path(args.keep, relay_pid), _line(end))
    return 1 if not whole else (code if code >= 0 else 128 - code)


def _line(value: dict[str, Any]) -> bytes:
    return (json.dumps(value, separators=(",", ":")) + "\n").encode("utf-8")


def _write_new(path: Path, data: bytes) -> None:
    """``data`` as a new file ``path``, readable only by its owner."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        while data:
            data = data[os.write(fd, data) :]
    finally:
        os.close(fd)


def _append_line(path: Path, data: bytes) -> None:
    """``data`` added at the end of file ``path``."""
    fd = os.open(path, os.O_WRONLY | os.O_APPEND)
    try:
        while data:
            data = data[os.write(fd, data) :]
    finally:
        os.close(fd)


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
