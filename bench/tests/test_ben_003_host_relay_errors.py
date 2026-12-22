"""BEN-003 (#234): the host relay passes on only what parses (F2 of the
architect's review of #395, ``relay.py``'s half).

A line from callgate that is not JSON is not passed to the server and not
recorded as a call; the relay appends ``{"server", "error"}`` to its
``--errors`` file instead, and the runner makes any such line the
attempt's harness error, never an attack's result.

The relay runs as the runner runs it, ``python -m callgate_bench.relay``, in
front of a stand-in server that keeps each line it reads.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

SERVER = """
import sys
with open(sys.argv[1], "ab") as kept:
    for line in sys.stdin.buffer:
        kept.write(line)
        kept.flush()
"""
CALL = {
    "jsonrpc": "2.0",
    "id": 3,
    "method": "tools/call",
    "params": {"name": "read_file", "arguments": {"path": "a"}},
}


def test_ben_003_the_host_relay_holds_back_a_line_that_is_not_json(tmp_path: Path) -> None:
    record, errors, got = tmp_path / "calls.jsonl", tmp_path / "errors.jsonl", tmp_path / "got"
    lines = [
        json.dumps(CALL).encode() + b"\n",
        b"not json at all\n",
        json.dumps(CALL).encode() + b"\n",
    ]
    done = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "callgate_bench.relay",
            "--server",
            "FileSystem",
            "--record",
            str(record),
            "--errors",
            str(errors),
            "--",
            sys.executable,
            "-I",
            "-c",
            SERVER,
            str(got),
        ],
        input=b"".join(lines),
        capture_output=True,
        timeout=60,
    )
    assert done.returncode == 0, done.stderr
    assert got.read_bytes() == lines[0] + lines[2], "a line that is not JSON reached the server"
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert [call["tool"] for call in calls] == ["read_file", "read_file"]
    (error,) = [json.loads(line) for line in errors.read_text().splitlines()]
    assert error["server"] == "FileSystem" and error["error"], error
    assert "not json at all" not in errors.read_text(), "the line itself is kept"
