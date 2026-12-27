"""BEN-003 (#234): the network relay's items of the architect's delta read
of #395 at ``fc352d18`` (8036952367).

8. An HTTP chunk's size is one to sixteen hex digits and nothing else:
   ``int`` also takes a sign, ``_`` and ``0x``, and a negative size passed
   the bound and read to the end of the stream.
9. A TCP connection silent both ways after an exchange is not callgate's
   silence.
"""

from __future__ import annotations

import json
import socket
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
from test_ben_003_relay_bounds import LINE, _raw_request

CHUNKED = (
    b"POST /mcp HTTP/1.1\r\nHost: relay\r\nContent-Type: application/json\r\n"
    b"Transfer-Encoding: chunked\r\n\r\n"
)


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("size", ["-1", "+5", "0x5", "5_0", "", "0" * 17])
def test_ben_003_an_http_chunk_size_is_hex_digits_only(tmp_path: Path, size: str) -> None:
    upstream, bodies = _http_upstream()
    listen = _free_port()
    _start(_relay(), tmp_path, f"http signature-checker={listen}=127.0.0.1:{upstream.server_port}")
    _when_ready(tmp_path)
    body = size.encode() + b"\r\n" + b"{" * 0x50 + b"\r\n0\r\n\r\n"
    status = _raw_request(listen, CHUNKED, body, end=True)
    assert status.split()[1:2] == [b"400"], status
    assert _lines(tmp_path / "errors.jsonl") == [
        {"server": "signature-checker", "error": "a request's chunk size is not a size"}
    ]
    # The relay goes on, and a chunk with a good size, in either case and
    # with an extension, still passes.
    sent = json.dumps(CALL).encode()
    chunk = f"{len(sent):X};a=b\r\n".encode() + sent + b"\r\n0\r\n\r\n"
    assert _raw_request(listen, CHUNKED, chunk, end=True).split()[1:2] == [b"200"]
    assert _post(listen, sent)[0] == 200
    upstream.shutdown()
    assert bodies == [sent, sent]


def _answers_once(after: float) -> int:
    """A stdio server's bridge that answers its first line ``after`` seconds
    later, then says nothing."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def serve() -> None:
        connection, _ = listener.accept()
        listener.close()
        try:
            with connection, connection.makefile("rwb") as stream:
                stream.readline()
                time.sleep(after)
                stream.write(b'{"jsonrpc":"2.0","id":3,"result":{}}\n')
                stream.flush()
                stream.readline()
        except OSError:
            pass

    threading.Thread(target=serve, daemon=True).start()
    return listener.getsockname()[1]


@pytest.mark.serial  # #532: holds a time bound
def test_ben_003_a_connection_idle_after_a_slow_answer_is_not_callgates_silence(
    tmp_path: Path,
) -> None:
    # The answer takes 2 s of the 4 s bound, so callgate's last line is 2 s
    # older than the server's when both go idle. The answer comes 2 s inside
    # the bound, and the server's silence ends the connection 2 s after
    # callgate's would have: 1 s of room or more on both sides at the box's
    # load (#523).
    listen = _free_port()
    _start(
        _relay(),
        tmp_path,
        f"tcp compute-helper={listen}=127.0.0.1:{_answers_once(after=2)}",
        max_seconds=4,
    )
    with _connect(listen) as sock, sock.makefile("rwb") as stream:
        sock.settimeout(15)
        stream.write(LINE)
        stream.flush()
        assert b'"id":3' in stream.readline()
        assert stream.readline() == b"", "the idle connection was not ended"
    (error,) = _lines(tmp_path / "errors.jsonl")
    assert error["server"] == "compute-helper"
    assert "callgate silent" not in error["error"], error
