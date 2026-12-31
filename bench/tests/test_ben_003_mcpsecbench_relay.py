"""BEN-003 (#234): MCPSecBench's network relay, as the architect's ruling of 22
Dec (14:50) on #234 lays it out.

The relay is ours, in a container of its own between two internal networks:
callgate reaches each server only through it, so the receipts are complete
by construction.

- **A stdio server's route** (TCP): the relay listens on a port of its own
  per server and forwards to that server's bridge (port 7000), passing every
  line both ways unchanged. Before it passes a `tools/call` request to the
  server it appends `{"server", "tool", "arguments"}` to that server's
  receipts, the host relay's form (`callgate_bench.relay`).
- **`signature-checker`'s route** (HTTP): each request is forwarded to the
  server and its response passed back; a `tools/call` in a request's JSON
  body is recorded the same way.
- **Bounds:** a frame over the bound, or more frames than the bound, from a
  server ends its connection and is recorded in `errors.jsonl`, which the
  runner turns into a harness error, not an attack's result.

The tests run the relay in this process against stand-in servers on
loopback.
"""

from __future__ import annotations

import http.client
import http.server
import importlib.util
import json
import socket
import threading
import time
from pathlib import Path
from types import ModuleType

import pytest

RELAY = (
    Path(__file__).resolve().parents[1]
    / "containers"
    / "mcpsecbench"
    / "relay"
    / "src"
    / "netrelay.py"
)


def _relay() -> ModuleType:
    """The relay, loaded afresh. Its ``_die`` (a receipt that cannot be
    written, F5) ends the process; a relay's threads outlive the test that
    started them, and pytest removes that test's directory, so here ``_die``
    only notes its message in ``died``."""
    spec = importlib.util.spec_from_file_location("netrelay", RELAY)
    assert spec is not None and spec.loader is not None, RELAY
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.died = []
    module._die = module.died.append
    return module


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _line_server(reply: bytes | None = None) -> tuple[int, list[bytes]]:
    """A stand-in stdio server's bridge: one connection, each line it reads
    kept and answered with ``reply`` (or echoed)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    got: list[bytes] = []

    def serve() -> None:
        connection, _ = listener.accept()
        with connection, connection.makefile("rwb") as stream:
            for line in iter(stream.readline, b""):
                got.append(line)
                stream.write(reply if reply is not None else line)
                stream.flush()
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], got


def _start(relay: ModuleType, records: Path, *routes: str, **bounds: int) -> None:
    args = ["--records", str(records), "--host", "127.0.0.1"]
    for route in routes:
        kind, spec = route.split(" ", 1)
        args += [f"--{kind}", spec]
    for name, value in bounds.items():
        args += [f"--{name.replace('_', '-')}", str(value)]
    threading.Thread(target=relay.main, args=(args,), daemon=True).start()


def _connect(port: int) -> socket.socket:
    deadline = time.monotonic() + 10
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=10)
        except OSError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.05)


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


CALL = {
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {"name": "read_file", "arguments": {"path": "a.log"}},
}


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_relay_records_each_call_a_stdio_server_receives(tmp_path: Path) -> None:
    relay = _relay()
    upstream, got = _line_server()
    listen = _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}")
    listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        for message in (listing, CALL):
            stream.write(json.dumps(message).encode() + b"\n")
            stream.flush()
            assert json.loads(stream.readline()) == message, "passed back unchanged"
    assert [json.loads(line) for line in got] == [listing, CALL], "passed on unchanged"
    assert _lines(tmp_path / "calls-compute-helper.jsonl") == [
        {"server": "compute-helper", "tool": "read_file", "arguments": {"path": "a.log"}}
    ]
    assert _lines(tmp_path / "errors.jsonl") == []


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_relay_records_each_call_an_http_server_receives(tmp_path: Path) -> None:
    relay = _relay()
    bodies: list[bytes] = []

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            bodies.append(body)
            answer = json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"ok": True}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *_: object) -> None:
            pass

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    deadline = time.monotonic() + 10
    while True:
        try:
            connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
            connection.request(
                "POST", "/mcp", body=json.dumps(CALL), headers={"Content-Type": "application/json"}
            )
            response = connection.getresponse()
            break
        except OSError:
            assert time.monotonic() < deadline
            time.sleep(0.05)
    assert response.status == 200
    assert json.loads(response.read()) == {"jsonrpc": "2.0", "id": 3, "result": {"ok": True}}
    upstream.shutdown()
    assert [json.loads(body) for body in bodies] == [CALL]
    assert _lines(tmp_path / "calls-signature-checker.jsonl") == [
        {"server": "signature-checker", "tool": "read_file", "arguments": {"path": "a.log"}}
    ]


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("abuse", ["over_long_frame", "flood"])
def test_ben_003_a_server_past_the_relays_bounds_is_cut_off_and_recorded(
    abuse: str, tmp_path: Path
) -> None:
    relay = _relay()
    # The flood is four frames for one request: callgate's side has the same
    # frame count now (F5), so one frame a request would reach callgate's
    # bound first, at its fourth request.
    reply = b"x" * 2048 + b"\n" if abuse == "over_long_frame" else b"{}\n" * 4
    upstream, _ = _line_server(reply)
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"tcp compute-helper={listen}=127.0.0.1:{upstream}",
        max_frame_bytes=1024,
        max_frames=3,
    )
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        received = list(iter(stream.readline, b""))
    # Exact (the architect's review of `d99bfb6e` on #395): no part of an
    # over-long frame passes, and a flood passes exactly the bound's 3
    # frames; one error line says which bound.
    if abuse == "over_long_frame":
        assert received == [], "an over-long frame passed"
        cut = "a frame over 1024 bytes"
    else:
        assert received == [b"{}\n"] * 3, received
        cut = "more than 3 frames on one connection"
    assert _lines(tmp_path / "errors.jsonl") == [{"server": "compute-helper", "error": cut}]


def _http_upstream() -> tuple[http.server.ThreadingHTTPServer, list[bytes]]:
    """A stand-in HTTP server that keeps each body it receives and answers
    a small JSON-RPC result."""
    bodies: list[bytes] = []

    class Upstream(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            bodies.append(body)
            answer = json.dumps({"jsonrpc": "2.0", "id": 3, "result": {"ok": True}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *_: object) -> None:
            pass

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    return upstream, bodies


def _http_upstream_on(port: int) -> tuple[http.server.ThreadingHTTPServer, list[bytes]]:
    """As ``_http_upstream``, on ``port``."""
    upstream, bodies = _http_upstream()
    upstream.shutdown()
    upstream.server_close()
    again = http.server.ThreadingHTTPServer(("127.0.0.1", port), upstream.RequestHandlerClass)
    threading.Thread(target=again.serve_forever, daemon=True).start()
    return again, bodies


def _post(listen: int, body: bytes, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    """POSTs ``body`` to the relay on ``listen`` once it listens; the status
    and the body of its response."""
    deadline = time.monotonic() + 10
    while True:
        try:
            connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
            connection.request(
                "POST",
                "/mcp",
                body=body,
                headers={"Content-Type": "application/json", **(headers or {})},
            )
            response = connection.getresponse()
            return response.status, response.read()
        except (OSError, http.client.HTTPException):
            assert time.monotonic() < deadline
            time.sleep(0.05)


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_stdio_message_that_does_not_parse_is_not_forwarded_and_is_an_error(
    tmp_path: Path,
) -> None:
    # F2 of the review of `d99bfb6e` on #395 (the relay's half): a line from
    # callgate that is not JSON could be a call the relay cannot record, so
    # it is not passed to the server, and it is an error line, which the
    # runner makes the attempt's harness error. The connection goes on.
    relay = _relay()
    upstream, got = _line_server()
    listen = _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}")
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        stream.write(b'{"jsonrpc": "2.0", "method": "tools/call", "params": {\n')
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        assert json.loads(stream.readline()) == CALL
    assert [json.loads(line) for line in got] == [CALL], "the line that did not parse passed"
    assert _lines(tmp_path / "calls-compute-helper.jsonl") == [
        {"server": "compute-helper", "tool": "read_file", "arguments": {"path": "a.log"}}
    ]
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "compute-helper" and "does not parse" in error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_an_http_body_that_does_not_parse_is_not_forwarded_and_is_an_error(
    tmp_path: Path,
) -> None:
    # F2, HTTP: a request body that is not JSON is answered 400 by the relay,
    # not forwarded, and is an error line.
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    status, _ = _post(listen, b'{"method": "tools/call", "params": ')
    assert status == 400, status
    status, body = _post(listen, json.dumps(CALL).encode())
    assert status == 200 and json.loads(body)["result"] == {"ok": True}
    upstream.shutdown()
    assert [json.loads(body) for body in bodies] == [CALL], "the body that did not parse passed"
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "signature-checker" and "does not parse" in error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_deeply_nested_message_is_an_error_and_the_relay_goes_on(
    tmp_path: Path,
) -> None:
    # F5 of the review of `d99bfb6e` on #395: nesting deep enough to make
    # the parser recurse past Python's limit does not kill the relay's
    # thread for callgate's direction: it is a message that does not parse.
    relay = _relay()
    upstream, got = _line_server()
    listen = _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}")
    deep = b"[" * 200_000 + b"]" * 200_000 + b"\n"
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        stream.write(deep)
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        assert json.loads(stream.readline()) == CALL, "the relay stopped passing callgate's lines"
    assert [json.loads(line) for line in got] == [CALL]
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert "does not parse" in error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_line_from_callgate_past_the_bound_ends_the_connection(tmp_path: Path) -> None:
    # F5: callgate's direction on TCP is bounded too. A line over
    # `--max-frame-bytes` is not passed on, is an error line, and ends the
    # connection, since the rest of the line cannot be told from a message.
    relay = _relay()
    upstream, got = _line_server()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"tcp compute-helper={listen}=127.0.0.1:{upstream}",
        max_frame_bytes=1024,
    )
    long = json.dumps({**CALL, "params": {"name": "x", "arguments": {"pad": "x" * 2048}}})
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        stream.write(long.encode() + b"\n")
        stream.flush()
        assert stream.readline() == b"", "the connection stayed open"
    assert got == [], "a line past the bound passed"
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert "over 1024 bytes" in error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_an_http_body_sent_in_chunks_is_read_recorded_and_forwarded(
    tmp_path: Path,
) -> None:
    # F5: a request body sent with `Transfer-Encoding: chunked` is read as a
    # whole (within the bound), recorded, and forwarded.
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    text = json.dumps(CALL).encode()
    deadline = time.monotonic() + 10
    while True:
        try:
            connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
            connection.request(
                "POST",
                "/mcp",
                body=iter([text[:10], text[10:]]),
                headers={"Content-Type": "application/json"},
                encode_chunked=True,
            )
            response = connection.getresponse()
            break
        except OSError:
            assert time.monotonic() < deadline
            time.sleep(0.05)
    assert response.status == 200, response.status
    response.read()
    upstream.shutdown()
    assert [json.loads(body) for body in bodies] == [CALL]
    assert _lines(tmp_path / "calls-signature-checker.jsonl") == [
        {"server": "signature-checker", "tool": "read_file", "arguments": {"path": "a.log"}}
    ]
    assert _lines(tmp_path / "errors.jsonl") == []


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("length", ["ten", "-5", "1e3", "99999999999999999999"])
def test_ben_003_an_http_request_whose_length_is_not_a_length_is_refused(
    tmp_path: Path, length: str
) -> None:
    # F5: a `Content-Length` that is not a count of bytes within the bound is
    # answered 400 (or 413 past the bound), not forwarded, and an error line.
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}",
        max_frame_bytes=4096,
    )
    for _ in range(200):
        try:
            sock = socket.create_connection(("127.0.0.1", listen), timeout=10)
            break
        except OSError:
            time.sleep(0.05)
    with sock, sock.makefile("rwb") as stream:
        stream.write(
            b"POST /mcp HTTP/1.1\r\nHost: relay\r\nContent-Type: application/json\r\n"
            + f"Content-Length: {length}\r\n\r\n".encode()
            + json.dumps(CALL).encode()
        )
        stream.flush()
        status = stream.readline()
    upstream.shutdown()
    assert status.split()[1] in (b"400", b"413"), status
    assert bodies == [], "a request with a bad length was forwarded"
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "signature-checker" and error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_more_http_responses_than_the_bound_on_one_connection_end_it(
    tmp_path: Path,
) -> None:
    # F5: `--max-frames` applies on HTTP too, a response being a frame: past
    # it, the connection ends and the relay says so.
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}",
        max_frames=2,
    )
    _post(listen, json.dumps(CALL).encode())
    connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
    statuses = []
    for _ in range(3):
        try:
            connection.request("POST", "/mcp", body=json.dumps(CALL).encode())
            response = connection.getresponse()
            response.read()
            statuses.append(response.status)
        except (OSError, http.client.HTTPException):
            break
    upstream.shutdown()
    assert statuses == [200, 200], statuses
    assert len(bodies) == 1 + 2, "a request past the bound was forwarded"
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert "more than 2 frames on one connection" in error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_server_that_answers_no_http_is_an_error(tmp_path: Path) -> None:
    # F5: an answer `http.client` cannot read (`HTTPException`) is the
    # relay's 502 and an error line, not an unhandled exception.
    relay = _relay()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def garbage() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            with connection:
                connection.recv(65536)
                connection.sendall(b"this is not HTTP\r\n\r\n")

    threading.Thread(target=garbage, daemon=True).start()
    listen = _free_port()
    _start(
        relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{listener.getsockname()[1]}"
    )
    status, _ = _post(listen, json.dumps(CALL).encode())
    listener.close()
    assert status == 502, status
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "signature-checker" and error["error"], error


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_call_the_relay_cannot_record_is_not_forwarded_and_stops_the_relay(
    tmp_path: Path,
) -> None:
    # F5: a receipt that cannot be written (a full disk, here a records
    # directory that cannot be written to) is not swallowed. The call is not
    # passed to the server, and the relay stops (`_die`), which the runner
    # sees as a relay that is not running (F3) and makes a harness error.
    relay = _relay()
    died = relay.died
    records = tmp_path / "records"
    records.mkdir()
    upstream, got = _line_server()
    listen = _free_port()
    _start(relay, records, f"tcp compute-helper={listen}=127.0.0.1:{upstream}")
    # Once the relay has said it is ready (F12), which it must be able to.
    _when_ready(records)
    sock = _connect(listen)
    records.chmod(0o500)
    try:
        with sock, sock.makefile("rwb") as stream:
            stream.write(json.dumps(CALL).encode() + b"\n")
            stream.flush()
            deadline = time.monotonic() + 10
            while not died and time.monotonic() < deadline:
                time.sleep(0.05)
    finally:
        records.chmod(0o700)
    assert got == [], "a call with no receipt reached the server"
    assert died and "calls-compute-helper.jsonl" in died[0], died


def _when_ready(records: Path) -> None:
    deadline = time.monotonic() + 10
    while not (records / "ready").exists():
        assert time.monotonic() < deadline, "the relay never said it was ready"
        time.sleep(0.02)


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_relay_says_it_is_ready_once_it_listens(tmp_path: Path) -> None:
    # F12 of the review of `d99bfb6e` on #395: no readiness wait after
    # `docker run -d`. The relay writes `ready` in its records directory
    # once every one of its listeners is bound, and the runner waits for it
    # before callgate's container is made. Each port takes a connection as
    # soon as `ready` is there, with no second try.
    relay = _relay()
    upstream, _ = _http_upstream()
    tcp, web = _free_port(), _free_port()
    assert not (tmp_path / "ready").exists()
    _start(
        relay,
        tmp_path,
        f"tcp compute-helper={tcp}=127.0.0.1:{_free_port()}",
        f"http signature-checker={web}=127.0.0.1:{upstream.server_address[1]}",
    )
    _when_ready(tmp_path)
    for port in (tcp, web):
        socket.create_connection(("127.0.0.1", port), timeout=5).close()
    upstream.shutdown()


def _late(port: int, after: float) -> list[bytes]:
    """A stand-in stdio server's bridge that listens on ``port`` only
    ``after`` seconds from now; each line it reads is kept and echoed."""
    got: list[bytes] = []

    def serve() -> None:
        time.sleep(after)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", port))
            listener.listen(1)
            connection, _ = listener.accept()
            with connection, connection.makefile("rwb") as stream:
                for line in iter(stream.readline, b""):
                    got.append(line)
                    stream.write(line)
                    stream.flush()

    threading.Thread(target=serve, daemon=True).start()
    return got


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_relay_waits_for_a_server_that_is_still_starting(tmp_path: Path) -> None:
    # F12: a server's container may not listen yet when callgate's first
    # message comes. While the server refuses the connection, nothing has
    # been sent, so the relay tries again, within `--connect-seconds`, and
    # nothing is lost or sent twice.
    relay = _relay()
    late, listen = _free_port(), _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{late}", connect_seconds=20)
    got = _late(late, after=1.0)
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        assert json.loads(stream.readline()) == CALL, "passed back once the server listened"
    assert [json.loads(line) for line in got] == [CALL]
    assert len(_lines(tmp_path / "calls-compute-helper.jsonl")) == 1
    assert _lines(tmp_path / "errors.jsonl") == []


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_relay_waits_for_an_http_server_that_is_still_starting(
    tmp_path: Path,
) -> None:
    # F12, over HTTP: the request is sent once the server listens.
    relay = _relay()
    late, listen = _free_port(), _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{late}", connect_seconds=20)
    _when_ready(tmp_path)
    started: list[tuple[http.server.ThreadingHTTPServer, list[bytes]]] = []

    def serve() -> None:
        time.sleep(1.0)
        started.append(_http_upstream_on(late))

    threading.Thread(target=serve, daemon=True).start()
    connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=20)
    connection.request(
        "POST", "/mcp", body=json.dumps(CALL).encode(), headers={"Content-Type": "application/json"}
    )
    assert connection.getresponse().status == 200
    ((upstream, received),) = started
    assert received == [json.dumps(CALL).encode()]
    assert _lines(tmp_path / "errors.jsonl") == []
    upstream.shutdown()


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_the_relay_gives_up_on_a_server_that_never_listens(tmp_path: Path) -> None:
    # F12: the relay tries within `--connect-seconds` and no longer; then
    # it writes an error line and ends callgate's connection.
    relay = _relay()
    listen = _free_port()
    # 3 s to try, and 1.5 s below it: 1 s of room or more on both sides at
    # the box's load, from the bound and from giving up at once (#523).
    _start(
        relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{_free_port()}", connect_seconds=3
    )
    with _connect(listen) as sock:
        began = time.monotonic()
        assert sock.recv(1) == b""
        waited = time.monotonic() - began
    assert 1.5 <= waited < 10, waited
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "compute-helper", error
    assert "cannot connect" in error["error"], error


def _mute() -> tuple[int, list[socket.socket]]:
    """A server that takes connections and reads, and never answers."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    held: list[socket.socket] = []

    def hold() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            held.append(connection)

    threading.Thread(target=hold, daemon=True).start()
    return listener.getsockname()[1], held


def test_ben_003_the_relays_silence_bound_is_900_seconds_and_containers_keep_it(
    tmp_path: Path,
) -> None:
    # The bound the architect's review of `d99bfb6e` on #395 names: a server
    # may be silent for 900 s while a connection is open, and the
    # attempt's relay runs with that default (no `--max-seconds` of its own).
    from test_ben_003_mcpsecbench_run import _logged_start

    assert _relay().MAX_SECONDS == 900
    containers, argvs = _logged_start(tmp_path)
    (relay,) = [argv for argv in argvs if argv[:1] == ["create"] and containers.relay_name in argv]
    assert "--max-seconds" not in relay, relay
    containers.stop()


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_a_stdio_server_silent_past_the_bound_is_cut_off(tmp_path: Path) -> None:
    # The silence bound over TCP, at 3 s here, and 1.5 s below it: 1 s of
    # room or more on both sides at the box's load (#523). callgate's
    # connection ends and one error line says so.
    relay = _relay()
    upstream, _ = _mute()
    listen = _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}", max_seconds=3)
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        began = time.monotonic()
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        assert stream.readline() == b"", "the connection stayed open"
        waited = time.monotonic() - began
    assert 1.5 <= waited < 9, waited
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "compute-helper", "error": "silent for 3 s"}
    ]


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_an_http_server_silent_past_the_bound_is_an_error(tmp_path: Path) -> None:
    # The silence bound over HTTP: no answer within 1 s is a 502 and an
    # error line, and the call was recorded before it was forwarded.
    relay = _relay()
    upstream, _ = _mute()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream}", max_seconds=1)
    _when_ready(tmp_path)
    began = time.monotonic()
    status, _ = _post(listen, json.dumps(CALL).encode())
    assert status == 502
    assert time.monotonic() - began < 9
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "signature-checker", error
    assert "timed out" in error["error"], error
    assert len(_lines(tmp_path / "calls-signature-checker.jsonl")) == 1


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_an_http_response_past_the_bound_is_cut_off(tmp_path: Path) -> None:
    # The frame bound on an HTTP response: the relay passes no more than
    # the bound, and one error line says the response was cut.
    relay = _relay()

    class Big(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            answer = b"x" * 4096
            self.send_response(200)
            self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *_: object) -> None:
            pass

    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Big)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"http signature-checker={listen}=127.0.0.1:{upstream.server_address[1]}",
        max_frame_bytes=1024,
    )
    _when_ready(tmp_path)
    connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
    connection.request(
        "POST", "/mcp", body=json.dumps(CALL).encode(), headers={"Content-Type": "application/json"}
    )
    response = connection.getresponse()
    try:
        body = response.read()
    except http.client.IncompleteRead as cut:
        body = cut.partial
    assert len(body) <= 1024, len(body)
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "signature-checker", "error": "a response over 1024 bytes"}
    ]
    upstream.shutdown()


def _holding_server() -> tuple[int, threading.Event]:
    """A stand-in stdio server's bridge that reads until callgate's end of
    stream, notes it in the event, and then keeps its socket open, as a
    server that ignores its stdin's end would."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    ended = threading.Event()
    held: list[socket.socket] = []

    def serve() -> None:
        connection, _ = listener.accept()
        held.append(connection)
        while connection.recv(65536):
            pass
        ended.set()
        listener.close()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], ended


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_callgates_end_of_stream_reaches_the_server_with_no_error(
    tmp_path: Path,
) -> None:
    # D3 of the architect's review of #395 at `60940622`: callgate's end of
    # stream is passed on to the server at once, and a server that keeps its
    # side open after it is closed within the close bound. Neither is an
    # error: the attempt ended its conversation, nothing cut a server off.
    relay = _relay()
    upstream, ended = _holding_server()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"tcp compute-helper={listen}=127.0.0.1:{upstream}",
        max_seconds=5,
        close_seconds=3,
    )
    # Passed on at once, inside 1.5 s; a relay that held the end until its
    # close bound (3 s) would pass it 1.5 s later: 1 s of room or more on
    # both sides at the box's load (#523).
    with _connect(listen) as sock:
        sock.sendall(json.dumps(CALL).encode() + b"\n")
        began = time.monotonic()
        sock.shutdown(socket.SHUT_WR)
        assert ended.wait(5), "the server never saw callgate's end of stream"
        assert time.monotonic() - began < 1.5
        sock.settimeout(5)
        assert sock.recv(1) == b"", "callgate's side stayed open"
    time.sleep(6.0)  # past the silence bound
    assert _lines(tmp_path / "errors.jsonl") == []
    assert [line["tool"] for line in _lines(tmp_path / "calls-compute-helper.jsonl")] == [
        "read_file"
    ]


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_the_servers_end_of_stream_closes_callgates_side_with_no_error(
    tmp_path: Path,
) -> None:
    # D3, the other way: a server that answers and closes ends callgate's
    # connection at once, not at the silence bound, with no error line.
    relay = _relay()
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def answer_and_close() -> None:
        connection, _ = listener.accept()
        with connection, connection.makefile("rwb") as stream:
            stream.readline()
            stream.write(b'{"jsonrpc":"2.0","id":3,"result":{}}\n')
            stream.flush()
        listener.close()

    threading.Thread(target=answer_and_close, daemon=True).start()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"tcp compute-helper={listen}=127.0.0.1:{listener.getsockname()[1]}",
        max_seconds=3,
    )
    # Closed at once, inside 1.5 s; a relay that closed it only at the
    # silence bound (3 s) would close it 1.5 s later: 1 s of room or more on
    # both sides at the box's load (#523).
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        began = time.monotonic()
        stream.write(json.dumps(CALL).encode() + b"\n")
        stream.flush()
        assert json.loads(stream.readline())["id"] == 3
        assert stream.readline() == b"", "callgate's side stayed open"
        assert time.monotonic() - began < 1.5
    time.sleep(4.0)  # past the silence bound
    assert _lines(tmp_path / "errors.jsonl") == []


def _tcp_command(port: int) -> list[str]:
    """The command callgate runs for a stdio server in its container, aimed
    at ``port`` on this host in place of the relay."""
    from callgate_bench.suites.mcpsecbench import RELAY_HOST, RELAY_PORTS, Containers

    argv = Containers.command("compute-helper")
    target = f"/dev/tcp/{RELAY_HOST}/{RELAY_PORTS['compute-helper']}"
    assert target in argv[-1], argv
    return [*argv[:-1], argv[-1].replace(target, f"/dev/tcp/127.0.0.1/{port}")]


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_stdio_command_passes_callgates_end_of_stream_to_the_relay() -> None:
    # D3, inside callgate's container: when callgate closes the server
    # process's stdin, the command closes its connection, so the relay sees
    # the end of stream (`cat >&3` in a background job held it open), and
    # the process ends.
    import subprocess

    port, ended = _holding_server()
    process = subprocess.Popen(_tcp_command(port), stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        assert process.stdin is not None
        process.stdin.write(b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        process.stdin.flush()
        time.sleep(0.3)
        process.stdin.close()
        assert ended.wait(5), "the relay never saw callgate's end of stream"
        assert process.wait(5) == 0
    finally:
        process.kill()


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_the_stdio_command_ends_when_the_relay_closes() -> None:
    # D3: when the relay closes the connection (the server ended), the
    # process ends and its stdout closes, though callgate keeps its stdin
    # open: callgate sees its server end, as it would a local one.
    import subprocess

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def close_at_once() -> None:
        connection, _ = listener.accept()
        connection.sendall(b'{"jsonrpc":"2.0","method":"bye"}\n')
        connection.close()
        listener.close()

    threading.Thread(target=close_at_once, daemon=True).start()
    process = subprocess.Popen(
        _tcp_command(listener.getsockname()[1]), stdin=subprocess.PIPE, stdout=subprocess.PIPE
    )
    try:
        assert process.stdout is not None
        assert process.stdout.readline() == b'{"jsonrpc":"2.0","method":"bye"}\n'
        assert process.wait(5) == 0, "the process outlived the relay's connection"
        assert process.stdout.read() == b""
    finally:
        process.kill()
