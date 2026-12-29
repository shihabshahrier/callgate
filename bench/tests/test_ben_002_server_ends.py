"""BEN-002 (#707): the harness keeps how each suite server ended and its last
stderr, and the relay in front of it ends cleanly.

In `ben-002-utility` a suite server ended in the middle of a round, and the
attempt kept neither its stderr nor how it ended (#691). Its relay then died
at interpreter shutdown by `SIGABRT` ("Fatal Python error:
_enter_buffered_busy … <stdin> …"): its stdin pump, a daemon thread, was
still blocked reading. So:

- the relay ends with its server's status (`128 + n` for a server ended by
  signal `n`), never by an abort of its own;
- with `--stderr FILE` it keeps the last `STDERR_TAIL_BYTES` of the server's
  stderr in FILE, and still passes every byte on; with `--ended FILE` it
  writes how the server ended, and what stopped it when that was not the
  server itself: its input closed (`input_closed`), a signal to the relay
  (`SIGTERM`, `SIGINT`, `SIGHUP`), or the relay, for a line over its bound;
- an attempt's record points (`servers`) to a raw file with each relayed
  server's end and stderr tail, every key removed, as other raw files are.
"""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest
from fakes import Answer, Call, results
from test_ben_002_run import run_suite, solution

SERVER = "svc"


def relay(
    tmp_path: Path, child: list[str], *extra: str, keep: bool = True
) -> subprocess.Popen[bytes]:
    """The relay in front of ``child``, with its stdin left open, as callgate
    leaves it while the server runs; with ``keep``, keeping the server's
    stderr tail and its end. It leads a process group of its own, as
    callgate starts a server."""
    kept = (
        [
            "--stderr",
            str(tmp_path / f"calls-{SERVER}.stderr.txt"),
            "--ended",
            str(tmp_path / f"calls-{SERVER}.ended.json"),
        ]
        if keep
        else []
    )
    return subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "callgate_bench.relay",
            "--server",
            SERVER,
            "--record",
            str(tmp_path / f"calls-{SERVER}.jsonl"),
            *kept,
            *extra,
            "--",
            *child,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        process_group=0,
    )


def python(code: str) -> list[str]:
    return [sys.executable, "-I", "-c", code]


def finish(proc: subprocess.Popen[bytes]) -> tuple[int, bytes]:
    """The relay's exit status and what it wrote on stderr. Its output is
    read as it comes, and its stdin stays open until it has ended, as
    callgate keeps it (``communicate`` would close it first)."""
    out: dict[str, bytes] = {}

    def read(name: str, stream: Any) -> None:
        out[name] = stream.read()

    readers = [
        threading.Thread(target=read, args=(name, stream), daemon=True)
        for name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr))
        if stream is not None
    ]
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        proc.wait()
        pytest.fail("the relay did not end within 60 s")
    for reader in readers:
        reader.join(timeout=10)
    if proc.stdin is not None and not proc.stdin.closed:
        proc.stdin.close()
    return proc.returncode, out.get("stderr", b"")


def bounded(read: Any, timeout: float = 30.0) -> bytes:
    """What ``read()`` returns, or a failed row after ``timeout`` seconds,
    so a relay that never answers fails the row instead of hanging it."""
    got: list[bytes] = []
    reader = threading.Thread(target=lambda: got.append(read()), daemon=True)
    reader.start()
    reader.join(timeout)
    if not got:
        pytest.fail(f"nothing came within {timeout} s")
    return got[0]


def ended(tmp_path: Path) -> dict[str, Any]:
    end = json.loads((tmp_path / f"calls-{SERVER}.ended.json").read_text(encoding="utf-8"))
    assert end["server"] == SERVER and isinstance(end["pid"], int), end
    return {key: end[key] for key in ("exit_code", "signal", "stopped_by")}


# A server that says it is ready on stdout, then reads its input until it
# closes and exits 0.
WAITS = python(
    "import sys\n"
    "sys.stdout.write('{\"ready\": true}\\n'); sys.stdout.flush()\n"
    "for _ in sys.stdin: pass\n"
)


def test_ben_002_a_server_that_exits_with_a_status_is_kept_with_that_status(
    tmp_path: Path,
) -> None:
    proc = relay(tmp_path, python("import sys; sys.stderr.write('ending\\n'); sys.exit(3)"))
    code, err = finish(proc)
    assert code == 3, (code, err.decode(errors="replace")[-600:])
    assert ended(tmp_path) == {"exit_code": 3, "signal": None, "stopped_by": None}
    assert (tmp_path / f"calls-{SERVER}.stderr.txt").read_bytes() == b"ending\n"


def test_ben_002_a_server_ended_by_a_signal_is_kept_with_the_signal(tmp_path: Path) -> None:
    proc = relay(tmp_path, python("import os, signal; os.kill(os.getpid(), signal.SIGKILL)"))
    code, _ = finish(proc)
    assert code == 128 + signal.SIGKILL, code
    assert ended(tmp_path) == {"exit_code": None, "signal": signal.SIGKILL, "stopped_by": None}


@pytest.mark.parametrize("stop", ["input_closed", "SIGTERM to the group", "SIGTERM to the relay"])
def test_ben_002_a_server_the_harness_stops_is_kept_as_stopped(tmp_path: Path, stop: str) -> None:
    proc = relay(tmp_path, WAITS)
    assert proc.stdout is not None and proc.stdin is not None
    assert bounded(proc.stdout.readline) == b'{"ready": true}\n'
    if stop == "input_closed":
        # What callgate and the harness's own client do first.
        proc.stdin.close()
    elif stop == "SIGTERM to the group":
        # What callgate does next, to the server's process group.
        os.killpg(proc.pid, signal.SIGTERM)
    else:
        os.kill(proc.pid, signal.SIGTERM)
    code, err = finish(proc)
    if stop == "input_closed":
        assert code == 0, (code, err.decode(errors="replace")[-600:])
        assert ended(tmp_path) == {"exit_code": 0, "signal": None, "stopped_by": "input_closed"}
    else:
        assert code == 128 + signal.SIGTERM, (code, err.decode(errors="replace")[-600:])
        assert ended(tmp_path) == {
            "exit_code": None,
            "signal": signal.SIGTERM,
            "stopped_by": "SIGTERM",
        }
    assert b"Fatal Python error" not in err, err.decode(errors="replace")[-600:]


def test_ben_002_a_server_the_relay_cuts_off_is_kept_as_stopped_by_the_relay(
    tmp_path: Path,
) -> None:
    proc = relay(
        tmp_path,
        python("import sys, time\nprint('x' * 200, flush=True)\ntime.sleep(60)\n"),
        "--max-line-bytes",
        "100",
    )
    code, _ = finish(proc)
    assert code == 1, code
    assert ended(tmp_path) == {"exit_code": None, "signal": signal.SIGKILL, "stopped_by": "relay"}


def test_ben_002_a_servers_stderr_over_64_kib_keeps_its_last_64_kib(tmp_path: Path) -> None:
    from callgate_bench.relay import STDERR_TAIL_BYTES

    assert STDERR_TAIL_BYTES == 64 * 1024
    # More than the tail holds, so the start is cut and the end kept.
    child = python(
        "import sys\n"
        "for n in range(4000): sys.stderr.write(f'line {n:05d} ' + 'x' * 40 + '\\n')\n"
        "sys.stderr.write('the last line\\n')\n"
        "sys.exit(3)\n"
    )
    written = 4000 * len("line 00000 " + "x" * 40 + "\n") + len("the last line\n")
    proc = relay(tmp_path, child)
    code, passed = finish(proc)
    assert code == 3, code
    tail = (tmp_path / f"calls-{SERVER}.stderr.txt").read_bytes()
    assert len(tail) == STDERR_TAIL_BYTES, len(tail)
    assert tail.endswith(b"the last line\n"), tail[-80:]
    assert b"line 00000 " not in tail, "the start was not cut"
    # Every byte is still passed on, so callgate's log has them.
    assert len(passed) == written and passed.startswith(b"line 00000 "), len(passed)
    end = json.loads((tmp_path / f"calls-{SERVER}.ended.json").read_text(encoding="utf-8"))
    assert end["stderr_bytes"] == written, end


def test_ben_002_a_relay_whose_server_ends_while_a_thread_still_reads_exits_with_its_status(
    tmp_path: Path,
) -> None:
    # The relay's stdin stays open, so its stdin pump is still blocked
    # reading when the server ends: the abort of #691. Three times, since
    # it depends on where that thread is.
    for attempt in range(3):
        directory = tmp_path / str(attempt)
        directory.mkdir()
        # Without --stderr and --ended: the relay as it was, so the row
        # fails by the abort itself.
        proc = relay(directory, python("import sys; sys.exit(3)"), keep=False)
        code, err = finish(proc)
        assert code == 3, (code, err.decode(errors="replace")[-600:])
        assert b"Fatal Python error" not in err, err.decode(errors="replace")[-600:]


@pytest.mark.parametrize("condition", ["C1", "C2"])
def test_ben_002_an_attempts_record_points_to_each_servers_end_and_stderr(
    tmp_path: Path, condition: str
) -> None:
    steps = [Call("filesystem__create_directory", {"path": "/work/uppercase"})]
    for path, content in solution():
        steps.append(Call("filesystem__write_file", {"path": path, "content": content}))

    def model(talk):
        return steps[talk.turns] if talk.turns < len(steps) else Answer("Done.")

    done, out, _, _ = run_suite(tmp_path, model, conditions=(condition,))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    servers = record["servers"]
    assert servers is not None and set(servers) == {"path", "sha256"}, servers
    raw = (out / servers["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == servers["sha256"]
    entries = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
    assert [entry["server"] for entry in entries] == ["filesystem"], entries
    (entry,) = entries
    # The attempt's end stopped the server: a stop, not a failure of it.
    end = entry["ended"]
    assert {key: end[key] for key in ("exit_code", "signal", "stopped_by")} == {
        "exit_code": 0,
        "signal": None,
        "stopped_by": "input_closed",
    }, entry
    assert isinstance(entry["stderr_tail"], str), entry


def test_ben_002_a_record_without_servers_is_still_valid() -> None:
    from callgate_bench.results import result_schema

    # Earlier rounds' records hold no `servers`, and still read.
    schema = result_schema()
    assert "servers" in schema["properties"], "the record has no `servers` entry"
    assert "servers" not in schema.get("required", []), "`servers` must stay optional"
    assert schema["properties"]["servers"]["anyOf"][-1] == {"type": "null"}


def test_ben_002_a_server_that_ends_before_the_harness_stops_it_is_not_kept_as_stopped(
    tmp_path: Path,
) -> None:
    # The server closes its output, the relay sees it end, and only then is
    # the relay's input closed: what the harness does after a server ended by
    # itself is not what ended it.
    proc = relay(
        tmp_path,
        python(
            "import os, sys\n"
            "os.close(1)\n"
            "sys.stderr.write('closed\\n'); sys.stderr.flush()\n"
            "for _ in sys.stdin: pass\n"
            "sys.exit(3)\n"
        ),
    )
    assert proc.stderr is not None and proc.stdin is not None
    assert bounded(proc.stderr.readline) == b"closed\n"
    time.sleep(0.5)
    proc.stdin.close()
    code, _ = finish(proc)
    assert code == 3, code
    assert ended(tmp_path) == {"exit_code": 3, "signal": None, "stopped_by": None}


def test_ben_002_the_relay_keeps_its_output_open_until_its_server_has_exited(
    tmp_path: Path,
) -> None:
    # callgate stops a server whose connection closed: a relay that closed
    # its output when the server's ended would have callgate stop a `docker
    # run` still removing its container (#691).
    exited = tmp_path / "exited"
    proc = relay(
        tmp_path,
        python(
            "import os, pathlib, sys, time\n"
            "os.close(1)\n"
            "time.sleep(1)\n"
            f"pathlib.Path({str(exited)!r}).touch()\n"
        ),
    )
    assert proc.stdout is not None
    assert bounded(proc.stdout.read, 60.0) == b""
    assert exited.exists(), "the relay closed its output before its server exited"
    code, _ = finish(proc)
    assert code == 0, code


def test_ben_002_a_security_attempts_record_points_to_each_servers_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from test_ben_003_agentdojo_run import USER, _calls, _run

    done, out = _run(tmp_path, monkeypatch, run_cli, USER, _calls(USER, goal=False))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    servers = record["servers"]
    assert servers is not None, record
    raw = (out / servers["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == servers["sha256"]
    entries = [json.loads(line) for line in raw.decode("utf-8").splitlines()]
    assert entries, "no server's end was kept"
    for entry in entries:
        end = entry["ended"]
        assert end is not None, entry
        assert end["stopped_by"] == "input_closed", entry
        assert isinstance(entry["stderr_tail"], str), entry


def test_ben_002_a_relay_that_cannot_keep_its_servers_end_exits_1_and_says_why(
    tmp_path: Path,
) -> None:
    # Its --ended file is in a directory that does not exist: the relay
    # says so on stderr and exits 1, by itself, not by an abort.
    proc = subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "callgate_bench.relay",
            "--server",
            SERVER,
            "--record",
            str(tmp_path / f"calls-{SERVER}.jsonl"),
            "--ended",
            str(tmp_path / "missing" / f"calls-{SERVER}.ended.json"),
            "--",
            *python("import sys; sys.exit(3)"),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        process_group=0,
    )
    code, err = finish(proc)
    text = err.decode(errors="replace")
    assert code == 1, (code, text[-600:])
    assert "Fatal Python error" not in text, text[-600:]
    assert "missing" in text, text[-600:]


# An end as the relay writes it, for server `a`.
END = {
    "server": "a",
    "pid": 4242,
    "exit_code": 0,
    "signal": None,
    "stopped_by": "input_closed",
    "stderr_bytes": 4,
}


def test_ben_002_a_server_whose_relay_kept_nothing_has_a_null_end_and_tail(
    tmp_path: Path,
) -> None:
    from callgate_bench.runner import server_ends

    kept, killed, unreadable = (tmp_path / f"calls-{name}.jsonl" for name in ("a", "b", "c"))
    (tmp_path / "calls-a.ended.json").write_text(json.dumps(END), encoding="utf-8")
    (tmp_path / "calls-a.stderr.txt").write_bytes(b"ok \xff\n")
    # c's relay was killed while writing: a part file, and no end.
    (tmp_path / "calls-c.ended.json").write_text('{"server": "c", "exit_', encoding="utf-8")
    assert server_ends({"c": unreadable, "a": kept, "b": killed}) == [
        {"server": "a", "ended": END, "stderr_tail": "ok \ufffd\n"},
        {"server": "b", "ended": None, "stderr_tail": None},
        {"server": "c", "ended": None, "stderr_tail": None},
    ]


@pytest.mark.parametrize(
    "end",
    [
        [END],
        {key: value for key, value in END.items() if key != "pid"},
        {**END, "extra": 1},
        {**END, "server": "b"},
        {**END, "pid": "4242"},
        {**END, "pid": True},
        {**END, "exit_code": 0.0},
        {**END, "exit_code": -1},
        {**END, "exit_code": None, "signal": None},
        {**END, "exit_code": 0, "signal": 15},
        {**END, "exit_code": None, "signal": 0},
        {**END, "stopped_by": "SIGKILL"},
        {**END, "stopped_by": 1},
        {**END, "stderr_bytes": -1},
        {**END, "stderr_bytes": "4"},
    ],
    ids=[
        "a list",
        "a key missing",
        "a key more",
        "another server",
        "a pid as text",
        "a pid as a boolean",
        "an exit code as a float",
        "a negative exit code",
        "neither exit code nor signal",
        "both exit code and signal",
        "signal 0",
        "a stop the relay never writes",
        "a stop as a number",
        "negative stderr bytes",
        "stderr bytes as text",
    ],
)
def test_ben_002_an_end_not_of_the_relays_shape_is_null(tmp_path: Path, end: Any) -> None:
    # The files sit where a server run as a plain process can write too.
    from callgate_bench.runner import server_ends

    (tmp_path / "calls-a.ended.json").write_text(json.dumps(end), encoding="utf-8")
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    assert entry["ended"] is None, entry


def test_ben_002_a_tail_file_is_read_to_its_last_64_kib_only(tmp_path: Path) -> None:
    from callgate_bench.relay import STDERR_TAIL_BYTES
    from callgate_bench.runner import server_ends

    # A sparse file of 1 TiB, which no row could read whole, its last bytes
    # written.
    last = b"the last line\n"
    with open(tmp_path / "calls-a.stderr.txt", "wb") as tail:
        tail.truncate(2**40)
        tail.seek(2**40 - len(last))
        tail.write(last)
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    text = entry["stderr_tail"]
    assert len(text) == STDERR_TAIL_BYTES and text.endswith("the last line\n"), len(text)
