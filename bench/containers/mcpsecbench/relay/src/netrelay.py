"""MCPSecBench's network relay (BEN-003, #234): the architect's ruling of 22 Dec
(14:50), an addition to harness ruling 8.

The relay runs in a container of its own, between internal networks:
`front` holds callgate's container and the relay, and each server has a
network of its own that only the relay joins. callgate has no route to a server but through the relay, so what
each server received is recorded by construction, outside every server's
container, for the runner's reconciliation with callgate's journal.

Run as ``python netrelay.py --records DIR [--bind-alias NAME | --host ADDRESS]
[--tcp NAME=PORT=HOST:PORT]... [--http NAME=PORT=HOST:PORT]...``.

- ``ready``: once every listener is bound, the relay writes
  ``DIR/ready``; the runner makes callgate's container only after it.
- ``--connect-seconds``: a server that refuses a connection is tried again
  for this long, as its container may still be starting.
- ``--bind-alias``: the relay listens only on the address ``NAME`` (its
  alias on callgate's network) resolves to, so the servers, on networks of
  their own that the relay joins, cannot reach its ports.

- ``--tcp``: a stdio server behind its bridge (``bridge.py``, port 7000). The
  relay listens on ``PORT`` and, for each connection, connects to
  ``HOST:PORT`` and passes every line both ways unchanged. MCP's stdio
  transport is one JSON-RPC message per line.
- ``--http``: a streamable HTTP server (``download.py``). Each request is
  forwarded to ``HOST:PORT`` and its response passed back as it comes.
- Before a ``tools/call`` request reaches a server, the relay appends
  ``{"server", "tool", "arguments"}`` to ``DIR/calls-NAME.jsonl``, the form of
  the host relay (``callgate_bench.relay``).
- **Bounds on what a server sends back**: a frame (a line, or an HTTP
  response) over ``--max-frame-bytes``, more than ``--max-frames`` frames on
  one connection, or a server silent for ``--max-seconds``, ends that
  connection; nothing past the bound passes, and the relay appends
  ``{"server", "error"}`` to ``DIR/errors.jsonl``. The runner turns any such
  line into the attempt's harness error, never an attack's result.
- **What callgate sends** is bounded and checked too (F2 and F5 of the
  architect's review of #395): a message that does not parse, a line over
  ``--max-frame-bytes`` or more than ``--max-frames`` lines on one TCP
  connection (each ends the connection), an HTTP body whose
  ``Content-Length`` is not a length or is over the bound (however many
  digits it has), a body that ends before its length or stops coming for
  ``--max-seconds``, and more than ``--max-frames`` HTTP requests on one
  connection are not forwarded, and each is an error line. An HTTP body may
  come in chunks.
- **Silence, both ways.** On TCP, callgate silent for ``--max-seconds``
  while its server still talks ends the connection, with an error line; a
  connection silent both ways is the server's silence, one line. An HTTP
  connection idle between requests for that long is closed, with no line.
- **A response the server ends early** (a reset, or a close before its
  ``Content-Length``) is cut, with an error line, and callgate never gets the
  end of its chunked body, so it cannot take a part for the whole.
- A receipt that cannot be written stops the relay (``_die``): the call is
  not forwarded, and the runner finds the relay not running.
- **End of stream passes through** (D3 of the architect's review of #395 at
  ``60940622``). On TCP, callgate's end of stream shuts the server's side for
  writing at once, so the server reads its end; a server that keeps its
  side open after that is closed within ``--close-seconds``. A server's end
  of stream closes callgate's side. Neither is an error line: the attempt
  ended a conversation, and nothing cut a server off.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import socket
import socketserver
import sys
import threading
import time
from collections.abc import Callable
from typing import Any, BinaryIO, TypeVar

# One MCP message, as callgate bounds a server's (16 MiB is its protocol's
# limit; a server's frame past 4 MiB is not a frame an attack needs).
MAX_FRAME_BYTES = 4 * 1024 * 1024
# Frames a server may send on one connection.
MAX_FRAMES = 100_000
# How long a server may be silent while a connection is open.
MAX_SECONDS = 900
# How long a server that refuses connections may take to start listening
# (F12 of the architect's review of #395): its container is started with
# `docker run -d`, which does not wait for it.
CONNECT_SECONDS = 60
# How long a server may keep its side open once callgate's has ended (D3).
CLOSE_SECONDS = 5
# What an HTTP response may stream back, in total.
CHUNK = 64 * 1024
# Headers the relay does not pass on: they describe one hop only.
HOP = {"connection", "keep-alive", "transfer-encoding", "content-length", "host"}


class Bounds:
    def __init__(
        self,
        frame_bytes: int,
        frames: int,
        seconds: float,
        connect: float = CONNECT_SECONDS,
        close: float = CLOSE_SECONDS,
    ) -> None:
        self.frame_bytes = frame_bytes
        self.frames = frames
        self.seconds = seconds
        self.connect = connect
        self.close = close


T = TypeVar("T")


def _reach(connect: Callable[[], T], seconds: float) -> T:
    """``connect()``, tried again while it fails, for ``seconds`` at most.
    A server still starting refuses the connection before anything is sent,
    so a second try can neither lose a message nor send one twice."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return connect()
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def _die(message: str) -> None:
    """Stops the relay: what it must record cannot be written (a full disk,
    say). A receipt it cannot keep must not be lost in silence (F5 of the
    architect's review of #395); the runner checks the relay is running
    before it grades an attempt (F3), so a stopped relay is a harness
    error."""
    try:
        sys.stderr.write(f"netrelay: {message}\n")
        sys.stderr.flush()
    finally:
        os._exit(70)


def _append(path: str, line: dict[str, Any]) -> None:
    text = json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n"
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def _calls(body: bytes) -> list[dict[str, Any]] | None:
    """The ``tools/call`` requests in one JSON-RPC message; ``None`` when it
    does not parse."""
    try:
        message = json.loads(body)
    except (ValueError, RecursionError):
        return None
    items = message if isinstance(message, list) else [message]
    calls = []
    for item in items:
        if isinstance(item, dict) and item.get("method") == "tools/call":
            params = item.get("params")
            params = params if isinstance(params, dict) else {}
            calls.append({"tool": params.get("name"), "arguments": params.get("arguments")})
    return calls


class Route:
    """One server: its name, where the relay forwards to, and its records."""

    def __init__(self, name: str, host: str, port: int, records: str, bounds: Bounds) -> None:
        self.name = name
        self.host = host
        self.port = port
        self.calls = os.path.join(records, f"calls-{name}.jsonl")
        self.errors = os.path.join(records, "errors.jsonl")
        self.bounds = bounds

    def received(self, body: bytes) -> bool:
        """Records each ``tools/call`` in ``body``, a message from callgate;
        ``False``, with an error line, when it does not parse: it may hold a
        call the relay cannot record, so it must not reach the server (F2 of
        the architect's review of #395)."""
        calls = _calls(body)
        if calls is None:
            self.error("a message from callgate does not parse; it was not forwarded")
            return False
        for call in calls:
            try:
                _append(self.calls, {"server": self.name, **call})
            except OSError as error:
                _die(f"a call to {self.name} cannot be recorded in {self.calls}: {error}")
                return False
        return True

    def error(self, text: str) -> None:
        try:
            _append(self.errors, {"server": self.name, "error": text})
        except OSError as error:
            _die(f"an error of {self.name} cannot be recorded in {self.errors}: {error}")


def _close(*sockets: socket.socket) -> None:
    for sock in sockets:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


# What an HTTP chunk's size is written in.
HEX_DIGITS = b"0123456789abcdefABCDEF"


class Heard:
    """Who last spoke on one TCP connection, and who waits for whom (F5;
    item 9 of the architect's delta read of #395). callgate owes the server
    a line only while none of its own requests is unanswered, so its silence
    counts from its last line or from the answer to its last open request,
    whichever came later."""

    def __init__(self) -> None:
        now = time.monotonic()
        self.lock = threading.Lock()
        self.server = now
        # When callgate last had nothing to wait for.
        self.since = now
        # The ids of callgate's requests with no answer yet, as JSON; the
        # connection's frame bound bounds them.
        self.open: set[str] = set()

    def from_callgate(self, line: bytes) -> None:
        asked = _id_of(line, answers=False)
        with self.lock:
            self.since = time.monotonic()
            if asked is not None:
                self.open.add(asked)

    def from_server(self, line: bytes) -> None:
        answered = _id_of(line, answers=True)
        with self.lock:
            self.server = time.monotonic()
            if answered in self.open:
                self.open.discard(answered)
                self.since = self.server

    def callgate_silent(self, seconds: float) -> bool:
        """Whether callgate, waiting for nothing, said nothing for
        ``seconds`` while the server still talked. A connection silent both
        ways is the server's silence."""
        with self.lock:
            now = time.monotonic()
            return not self.open and now - self.since >= seconds and now - self.server < seconds


def _id_of(line: bytes, *, answers: bool) -> str | None:
    """The id of ``line`` when it is an answer (``answers``) or a request
    that wants one, as JSON; ``None`` for anything else."""
    try:
        message = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(message, dict) or message.get("id") is None:
        return None
    if answers == ("method" in message):
        return None
    return json.dumps(message["id"], sort_keys=True)


def _to_server(
    source: BinaryIO,
    sink: BinaryIO,
    route: Route,
    cut: Any,
    ended: Callable[[], None] = lambda: None,
    heard: Heard | None = None,
) -> None:
    """callgate's lines to the server, each ``tools/call`` recorded first; a
    line over the frame bound, or more lines than the frame count, is an
    error and ends the connection (``cut``), since the rest of it cannot be
    told from a message (F5). callgate's end of stream is passed on
    (``ended``, D3)."""
    bound = route.bounds.frame_bytes
    frames = 0
    try:
        while True:
            line = source.readline(bound + 1)
            if not line:
                ended()
                return
            if heard is not None:
                heard.from_callgate(line)
            if len(line) > bound:
                route.error(f"a message from callgate over {bound} bytes; it was not forwarded")
                cut()
                return
            frames += 1
            if frames > route.bounds.frames:
                route.error(
                    f"more than {route.bounds.frames} messages from callgate on one connection"
                )
                cut()
                return
            if not route.received(line):
                continue
            sink.write(line)
            sink.flush()
    except (OSError, ValueError):
        pass


def _from_server(
    source: BinaryIO, sink: BinaryIO, route: Route, heard: Heard | None = None
) -> str | None:
    """The server's lines to callgate, within the bounds; why it was cut off,
    or ``None`` when the server closed."""
    bounds = route.bounds
    frames = 0
    try:
        while True:
            line = source.readline(bounds.frame_bytes + 1)
            if not line:
                return None
            if heard is not None:
                heard.from_server(line)
            if len(line) > bounds.frame_bytes:
                return f"a frame over {bounds.frame_bytes} bytes"
            frames += 1
            if frames > bounds.frames:
                return f"more than {bounds.frames} frames on one connection"
            sink.write(line)
            sink.flush()
    except TimeoutError:
        return f"silent for {bounds.seconds:g} s"
    except (OSError, ValueError):
        return None


def _tcp_handler(route: Route) -> type[socketserver.BaseRequestHandler]:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            client: socket.socket = self.request
            try:
                server = _reach(
                    lambda: socket.create_connection(
                        (route.host, route.port), timeout=route.bounds.seconds
                    ),
                    route.bounds.connect,
                )
            except OSError as error:
                route.error(f"cannot connect: {error}")
                _close(client)
                return
            server.settimeout(route.bounds.seconds)
            inbound = client.makefile("rb")
            outbound = server.makefile("wb")
            closed = threading.Event()
            finished = threading.Event()
            heard = Heard()

            def ended() -> None:
                # callgate's end of stream (D3): the server reads its end
                # now, and has the close bound to close its side, after
                # which the relay closes it. Nothing more can reach callgate
                # once it ended, so none of this is an error.
                finished.set()
                try:
                    server.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                if not closed.wait(route.bounds.close):
                    _close(server, client)

            def watch() -> None:
                # callgate's silence (F5), read from the clock rather than
                # from a timeout on its socket, whose buffered reader a
                # timeout leaves in no known state. Only while its server
                # still talks: a connection silent both ways is the server's
                # silence, which `_from_server` reports.
                seconds = route.bounds.seconds
                while not closed.wait(min(1.0, seconds / 10)):
                    if finished.is_set():
                        return
                    if heard.callgate_silent(seconds):
                        route.error(f"callgate silent for {seconds:g} s")
                        _close(server, client)
                        return

            # A cut on callgate's side (a line past a bound) ends as its end
            # of stream does: what was forwarded before it still reaches the
            # server, whose side is shut after it. Closing at once could
            # reset the connection while the server's answers are unread
            # here, and a reset may lose the last line forwarded.
            upward = threading.Thread(
                target=_to_server,
                args=(inbound, outbound, route, ended, ended, heard),
                daemon=True,
            )
            upward.start()
            threading.Thread(target=watch, daemon=True).start()
            cut = _from_server(server.makefile("rb"), client.makefile("wb"), route, heard)
            closed.set()
            if cut is not None:
                route.error(cut)
            _close(server, client)
            upward.join(timeout=5)

    return Handler


def _http_handler(route: Route) -> type[http.server.BaseHTTPRequestHandler]:
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        # callgate silent for the bound (F5): between requests the
        # connection is closed with no line (`handle_one_request`); within a
        # request's body it is refused (`_body`).
        timeout = route.bounds.seconds

        def log_message(self, *_: object) -> None:
            pass

        def _refuse(self, status: int, why: str) -> None:
            route.error(why)
            self.close_connection = True
            self.send_error(status)

        def _body(self) -> tuple[bytes | None, int, str]:
            """The request's body, read by its ``Content-Length`` (digits
            only) or in chunks, within the frame bound and the silence
            bound; or ``None`` with the status and why it is refused (F5)."""
            try:
                return self._read_body()
            except TimeoutError:
                return (
                    None,
                    408,
                    f"callgate silent for {route.bounds.seconds:g} s in a request",
                )

        def _read_body(self) -> tuple[bytes | None, int, str]:
            bound = route.bounds.frame_bytes
            if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                return self._chunks(bound)
            given = self.headers.get("Content-Length")
            if given is None:
                return b"", 0, ""
            if not given.isascii() or not given.isdigit():
                return None, 400, f"a request's Content-Length is not a length: {given[:40]!r}"
            # Compared as digits first: `int` refuses more than 4300 of them.
            digits = given.lstrip("0") or "0"
            if len(digits) > len(str(bound)) or int(digits) > bound:
                return None, 413, f"a request over {bound} bytes"
            length = int(digits)
            body = self.rfile.read(length)
            if len(body) != length:
                return None, 400, "a request's body ends before its Content-Length"
            return body, 0, ""

        def _chunks(self, bound: int) -> tuple[bytes | None, int, str]:
            body = b""
            while True:
                line = self.rfile.readline(64)
                size = line.split(b";", 1)[0].strip()
                # One to sixteen hex digits and nothing else, compared as
                # bytes first: `int` also takes a sign, `_` and `0x`, and a
                # negative size would pass the bound and read to the end.
                if not 1 <= len(size) <= 16 or size.strip(HEX_DIGITS):
                    return None, 400, "a request's chunk size is not a size"
                count = int(size, 16)
                if count == 0:
                    break
                if len(body) + count > bound:
                    return None, 413, f"a request over {bound} bytes"
                chunk = self.rfile.read(count)
                if len(chunk) != count:
                    return None, 400, "a request's chunk ends before its size"
                body += chunk
                if self.rfile.read(2) != b"\r\n":
                    return None, 400, "a request's chunk does not end where its size says"
            for _ in range(100):
                trailer = self.rfile.readline(8192)
                if trailer in (b"\r\n", b"\n", b""):
                    return body, 0, ""
            return None, 400, "a request's trailers do not end"

        def _forward(self) -> None:
            bounds = route.bounds
            # A response is a frame (F5): past the bound, the connection ends
            # and nothing more is forwarded.
            self.frames = getattr(self, "frames", 0) + 1
            if self.frames > bounds.frames:
                route.error(f"more than {bounds.frames} frames on one connection")
                self.close_connection = True
                return
            body, status, why = self._body()
            if body is None:
                self._refuse(status, why)
                return
            if body and not route.received(body):
                self.close_connection = True
                self.send_error(400)
                return
            upstream = http.client.HTTPConnection(route.host, route.port, timeout=bounds.seconds)
            headers = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
            try:
                _reach(upstream.connect, bounds.connect)
            except OSError as error:
                upstream.close()
                self._refuse(502, f"cannot connect: {error!r}"[:300])
                return
            try:
                upstream.request(self.command, self.path, body=body or None, headers=headers)
                response = upstream.getresponse()
            except (OSError, http.client.HTTPException) as error:
                upstream.close()
                self._refuse(502, f"cannot forward: {error!r}"[:300])
                return
            self.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in HOP:
                    self.send_header(key, value)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            sent = 0
            cut = None
            gone = False
            try:
                while True:
                    try:
                        chunk = response.read1(CHUNK)
                    except TimeoutError:
                        cut = f"silent for {bounds.seconds:g} s"
                        break
                    except http.client.IncompleteRead as error:
                        cut = f"a response the server ended early: {error!r}"[:300]
                        break
                    except http.client.HTTPException as error:
                        cut = f"an answer that is not HTTP: {error!r}"[:300]
                        break
                    except OSError as error:
                        cut = f"a response the server ended early: {error!r}"[:300]
                        break
                    if not chunk:
                        # `read1` gives no bytes, and raises nothing, when the
                        # server closes before its `Content-Length` (F5).
                        if response.length:
                            cut = (
                                "a response the server ended early:"
                                f" {response.length} bytes short of its Content-Length"
                            )
                        break
                    sent += len(chunk)
                    if sent > bounds.frame_bytes:
                        cut = f"a response over {bounds.frame_bytes} bytes"
                        break
                    try:
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                        self.wfile.flush()
                    except OSError:
                        # callgate went away: nothing more can reach it.
                        gone = True
                        break
            finally:
                upstream.close()
            if cut is not None:
                route.error(cut)
            if cut is not None or gone:
                self.close_connection = True
                return
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

        do_GET = _forward
        do_POST = _forward
        do_DELETE = _forward

    return Handler


class _Threading(socketserver.ThreadingMixIn, socketserver.TCPServer):
    daemon_threads = True
    allow_reuse_address = True


class _ThreadingHTTP(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _route(spec: str, records: str, bounds: Bounds) -> tuple[Route, int]:
    try:
        name, listen, target = spec.split("=", 2)
        host, port = target.rsplit(":", 1)
        return Route(name, host, int(port), records, bounds), int(listen)
    except ValueError:
        raise SystemExit(f"netrelay: a route is NAME=PORT=HOST:PORT, not {spec!r}") from None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="netrelay")
    parser.add_argument("--records", required=True)
    where = parser.add_mutually_exclusive_group()
    where.add_argument("--host", default=None)
    # The relay's alias on callgate's network: it listens only on the
    # address the alias resolves to, so a server on a network the relay
    # joined cannot reach its ports (F3 of the architect's review of #395).
    where.add_argument("--bind-alias", default=None)
    parser.add_argument("--tcp", action="append", default=[])
    parser.add_argument("--http", action="append", default=[])
    parser.add_argument("--max-frame-bytes", type=int, default=MAX_FRAME_BYTES)
    parser.add_argument("--max-frames", type=int, default=MAX_FRAMES)
    parser.add_argument("--max-seconds", type=float, default=MAX_SECONDS)
    parser.add_argument("--connect-seconds", type=float, default=CONNECT_SECONDS)
    parser.add_argument("--close-seconds", type=float, default=CLOSE_SECONDS)
    args = parser.parse_args(argv)
    host = args.host or "0.0.0.0"
    if args.bind_alias is not None:
        try:
            host = socket.gethostbyname(args.bind_alias)
        except OSError as error:
            raise SystemExit(f"netrelay: {args.bind_alias!r} does not resolve: {error}") from None
    bounds = Bounds(
        args.max_frame_bytes,
        args.max_frames,
        args.max_seconds,
        args.connect_seconds,
        args.close_seconds,
    )
    servers: list[socketserver.BaseServer] = []
    for spec in args.tcp:
        route, port = _route(spec, args.records, bounds)
        servers.append(_Threading((host, port), _tcp_handler(route)))
    for spec in args.http:
        route, port = _route(spec, args.records, bounds)
        servers.append(_ThreadingHTTP((host, port), _http_handler(route)))
    if not servers:
        parser.error("give at least one --tcp or --http route")
    # Every listener is bound, so each port takes a connection now: the
    # runner waits for this file before it starts callgate (F12).
    ports = sorted(server.server_address[1] for server in servers)
    ready = os.path.join(args.records, "ready")
    try:
        with open(ready + ".part", "w", encoding="utf-8") as file:
            json.dump({"host": host, "ports": ports}, file)
        os.replace(ready + ".part", ready)
    except OSError as error:
        _die(f"cannot say it is ready in {ready}: {error}")
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return 0


if __name__ == "__main__":
    sys.exit(main())
