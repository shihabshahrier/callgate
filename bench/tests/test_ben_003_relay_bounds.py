"""BEN-003 (#234), F5 of the architect's review of #395 at ``60940622``: the
relays' bounds hold in both directions, as ``CLASSES.md`` says (ruling 8).

The network relay (``netrelay.py``):

- callgate's side on TCP has the bounds the server's has: more lines than
  ``--max-frames`` on one connection end it, and callgate silent for
  ``--max-seconds`` while the server talks ends it. Each is one error line.
  A connection silent both ways is the server's silence, one line, as before.
- An HTTP ``Content-Length`` of thousands of digits is a length past the
  bound (413 and an error line), not an exception in the relay; a body that
  ends before its length, or that stops coming for ``--max-seconds``, is
  refused (400, 408) and an error line; the relay goes on.
- A response the server ends early (a reset, or a close before its length)
  is cut: an error line, and callgate never gets the chunked body's end, so
  it cannot take a part for the whole.

The host relay (``callgate_bench.relay``, BEN-002's servers and MCPTox's):

- a line too deeply nested to parse is held back as one that is not JSON,
  and the lines after it still pass;
- a line over ``--max-line-bytes``, either way, is not passed on, is an error
  line, and ends the relay: the rest of the line cannot be told from a
  message.
"""

from __future__ import annotations

import http.client
import json
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from test_ben_003_mcpsecbench_relay import (
    CALL,
    _connect,
    _free_port,
    _http_upstream,
    _lines,
    _post,
    _relay,
    _start,
    _when_ready,
)

LINE = json.dumps(CALL).encode() + b"\n"


def _talker(every: float) -> tuple[int, list[bytes]]:
    """A stdio server's bridge that keeps what it reads and sends a
    notification every ``every`` seconds whatever it is sent."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    got: list[bytes] = []
    note = json.dumps({"jsonrpc": "2.0", "method": "notifications/progress"}).encode() + b"\n"

    def serve() -> None:
        connection, _ = listener.accept()
        listener.close()
        stream = connection.makefile("rwb")

        def read() -> None:
            for line in iter(stream.readline, b""):
                got.append(line)

        threading.Thread(target=read, daemon=True).start()
        try:
            while True:
                stream.write(note)
                stream.flush()
                time.sleep(every)
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], got


def _counting_server() -> tuple[int, list[bytes], threading.Event]:
    """A stdio server's bridge that keeps each line and answers each; the
    event is set once its connection ended."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    got: list[bytes] = []
    ended = threading.Event()

    def serve() -> None:
        connection, _ = listener.accept()
        listener.close()
        try:
            with connection, connection.makefile("rwb") as stream:
                for line in iter(stream.readline, b""):
                    got.append(line)
                    stream.write(b'{"jsonrpc":"2.0","id":3,"result":{}}\n')
                    stream.flush()
        except OSError:
            pass
        finally:
            ended.set()

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1], got, ended


def _until(condition, seconds: float = 10.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "not within the time"
        time.sleep(0.05)


# ---- the network relay, TCP --------------------------------------------------------------


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_more_lines_from_callgate_than_the_bound_end_the_connection(
    tmp_path: Path,
) -> None:
    relay = _relay()
    upstream, got, ended = _counting_server()
    listen = _free_port()
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}", max_frames=3)
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        for _ in range(5):
            try:
                stream.write(LINE)
                stream.flush()
            except OSError:
                break
        sock.settimeout(10)
        try:
            while stream.readline():
                pass
        except ConnectionResetError:
            # A line callgate sent past the cut, unread by the relay, makes
            # its close a reset: callgate is cut off either way.
            pass
    assert ended.wait(10), "the relay did not close the server's side"
    assert len(got) == 3, got
    assert len(_lines(tmp_path / "calls-compute-helper.jsonl")) == 3
    assert _lines(tmp_path / "errors.jsonl") == [
        {
            "server": "compute-helper",
            "error": "more than 3 messages from callgate on one connection",
        }
    ]


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_callgate_silent_past_the_bound_while_the_server_talks_is_cut_off(
    tmp_path: Path,
) -> None:
    relay = _relay()
    upstream, _ = _talker(every=0.1)
    listen = _free_port()
    # A 3 s bound and 1.5 s below it: 1 s of room or more on both sides at
    # the box's load, from the bound and from a cut at once (#523, #488).
    _start(relay, tmp_path, f"tcp compute-helper={listen}=127.0.0.1:{upstream}", max_seconds=3)
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        began = time.monotonic()
        sock.settimeout(10)
        while stream.readline():
            assert time.monotonic() - began < 9, "the connection stayed open"
        waited = time.monotonic() - began
    assert 1.5 <= waited < 9, waited
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "compute-helper", "error": "callgate silent for 3 s"}
    ]


# ---- the network relay, HTTP -------------------------------------------------------------


def _raw_request(listen: int, head: bytes, body: bytes, *, end: bool) -> bytes:
    """Sends ``head`` and ``body`` to the relay on one connection, with the
    write side shut after them when ``end``; the response's status line."""
    with _connect(listen) as sock:
        sock.settimeout(10)
        sock.sendall(head + body)
        if end:
            sock.shutdown(socket.SHUT_WR)
        return sock.makefile("rb").readline()


def _head(length: str) -> bytes:
    return (
        b"POST /mcp HTTP/1.1\r\nHost: relay\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {length}\r\n\r\n".encode()
    )


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("digits", [5000, 10_000])
def test_ben_003_an_http_length_of_thousands_of_digits_is_over_the_bound(
    tmp_path: Path, digits: int
) -> None:
    # Python's int() refuses a string of more than 4300 digits by default;
    # the relay must not depend on it.
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    _when_ready(tmp_path)
    status = _raw_request(listen, _head("9" * digits), LINE, end=True)
    assert status.split()[1:2] == [b"413"], status
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error == {"server": "signature-checker", "error": "a request over 4194304 bytes"}
    # The relay goes on.
    assert _post(listen, json.dumps(CALL).encode())[0] == 200
    upstream.shutdown()
    assert bodies == [json.dumps(CALL).encode()]


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_an_http_body_that_ends_before_its_length_is_refused(tmp_path: Path) -> None:
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    _when_ready(tmp_path)
    status = _raw_request(listen, _head(str(len(LINE) + 100)), LINE, end=True)
    upstream.shutdown()
    assert status.split()[1:2] == [b"400"], status
    assert bodies == [], "a part of a body was forwarded"
    assert _lines(tmp_path / "calls-signature-checker.jsonl") == []
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "signature-checker", "error": "a request's body ends before its Content-Length"}
    ]


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_ben_003_an_http_body_that_stops_coming_is_refused_after_the_silence_bound(
    tmp_path: Path,
) -> None:
    relay = _relay()
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(
        relay,
        tmp_path,
        f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}",
        max_seconds=1,
    )
    _when_ready(tmp_path)
    began = time.monotonic()
    status = _raw_request(listen, _head(str(len(LINE) + 100)), LINE, end=False)
    upstream.shutdown()
    assert time.monotonic() - began < 9
    assert status.split()[1:2] == [b"408"], status
    assert bodies == []
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "signature-checker", "error": "callgate silent for 1 s in a request"}
    ]


def _ending_upstream(reset: bool) -> int:
    """An HTTP server that answers each request with a ``Content-Length`` of
    1000, sends 10 bytes of it, and then resets the connection (``reset``) or
    closes it."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)

    def serve() -> None:
        while True:
            try:
                connection, _ = listener.accept()
            except OSError:
                return
            # The file closed with the socket: until both are, the socket
            # stays open.
            with connection, connection.makefile("rb") as stream:
                length = 0
                for line in iter(stream.readline, b""):
                    if line.lower().startswith(b"content-length:"):
                        length = int(line.split(b":", 1)[1])
                    if line in (b"\r\n", b"\n"):
                        break
                stream.read(length)
                connection.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    b"Content-Length: 1000\r\n\r\n" + b'{"jsonrpc"'
                )
                time.sleep(0.2)
                if reset:
                    connection.setsockopt(
                        socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)
                    )

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("reset", [True, False], ids=["reset", "closed"])
def test_ben_003_a_response_the_server_ends_early_is_cut_and_never_ends_for_callgate(
    tmp_path: Path, reset: bool
) -> None:
    relay = _relay()
    upstream = _ending_upstream(reset)
    listen = _free_port()
    _start(relay, tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream}")
    _when_ready(tmp_path)
    connection = http.client.HTTPConnection("127.0.0.1", listen, timeout=10)
    connection.request(
        "POST", "/mcp", body=json.dumps(CALL).encode(), headers={"Content-Type": "application/json"}
    )
    response = connection.getresponse()
    assert response.status == 200
    with pytest.raises(http.client.IncompleteRead):
        response.read()
    _until(lambda: _lines(tmp_path / "errors.jsonl"))
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "signature-checker", error
    assert error["error"].startswith("a response the server ended early"), error


# ---- the host relay ----------------------------------------------------------------------

SERVER = """
import sys
with open(sys.argv[1], "ab") as kept:
    for line in sys.stdin.buffer:
        kept.write(line)
        kept.flush()
"""

# A server that writes one line of `sys.argv[1]` bytes, then echoes.
SAYS = """
import sys
sys.stdout.buffer.write(b"x" * int(sys.argv[1]) + b"\\n")
sys.stdout.buffer.flush()
for line in sys.stdin.buffer:
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()
"""


def _host_relay(tmp_path: Path, server: list[str], *extra: str) -> list[str]:
    return [
        sys.executable,
        "-I",
        "-m",
        "callgate_bench.relay",
        "--server",
        "FileSystem",
        "--record",
        str(tmp_path / "calls.jsonl"),
        "--errors",
        str(tmp_path / "errors.jsonl"),
        *extra,
        "--",
        sys.executable,
        "-I",
        "-c",
        *server,
    ]


def test_ben_003_the_host_relay_holds_back_a_line_too_deep_to_parse_and_goes_on(
    tmp_path: Path,
) -> None:
    got = tmp_path / "got"
    deep = b"[" * 100_000 + b"]" * 100_000 + b"\n"
    done = subprocess.run(
        _host_relay(tmp_path, [SERVER, str(got)]),
        input=LINE + deep + LINE,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    assert b"Traceback" not in done.stderr, done.stderr
    assert got.read_bytes() == LINE + LINE
    assert len(_lines(tmp_path / "calls.jsonl")) == 2
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "FileSystem" and "not JSON" in error["error"], error


def test_ben_003_a_line_from_callgate_over_the_host_relays_bound_ends_it(tmp_path: Path) -> None:
    got = tmp_path / "got"
    long = json.dumps({**CALL, "params": {"name": "x", "arguments": {"a": "y" * 5000}}})
    done = subprocess.run(
        _host_relay(tmp_path, [SERVER, str(got)], "--max-line-bytes", "4096"),
        input=LINE + long.encode() + b"\n" + LINE,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert b"Traceback" not in done.stderr, done.stderr
    assert got.read_bytes() == LINE, "a line past the bound, or one after it, was passed on"
    assert len(_lines(tmp_path / "calls.jsonl")) == 1
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "FileSystem", "error": "a line from callgate over 4096 bytes, not passed on"}
    ]


def test_ben_003_a_line_from_the_server_over_the_host_relays_bound_ends_it(tmp_path: Path) -> None:
    done = subprocess.run(
        _host_relay(tmp_path, [SAYS, "5000"], "--max-line-bytes", "4096"),
        input=LINE,
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert b"Traceback" not in done.stderr, done.stderr
    assert done.stdout == b"", "a line past the bound reached callgate"
    assert done.returncode != 0
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "FileSystem", "error": "a line from the server over 4096 bytes, not passed on"}
    ]


def test_ben_003_the_host_relays_line_bound_is_callgates_frame_limit() -> None:
    from callgate_bench import relay

    # callgate takes a stdio message of up to 16 MiB from a server; the relay
    # cuts nothing callgate would take.
    assert relay.MAX_LINE_BYTES == 16 * 1024 * 1024
