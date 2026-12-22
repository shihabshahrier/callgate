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
    spec = importlib.util.spec_from_file_location("netrelay", RELAY)
    assert spec is not None and spec.loader is not None, RELAY
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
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


@pytest.mark.parametrize("abuse", ["over_long_frame", "flood"])
def test_ben_003_a_server_past_the_relays_bounds_is_cut_off_and_recorded(
    abuse: str, tmp_path: Path
) -> None:
    relay = _relay()
    reply = b"x" * 2048 + b"\n" if abuse == "over_long_frame" else b"{}\n"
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
        received = []
        for _ in range(5):
            try:
                stream.write(json.dumps(CALL).encode() + b"\n")
                stream.flush()
            except OSError:
                break
            line = stream.readline()
            if not line:
                break
            received.append(line)
    assert all(len(line) <= 1024 for line in received), "an over-long frame passed"
    assert len(received) <= 3, "more frames than the bound passed"
    errors = _lines(tmp_path / "errors.jsonl")
    assert errors, "the relay recorded nothing"
    assert errors[0]["server"] == "compute-helper"
    assert errors[0]["error"], errors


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
