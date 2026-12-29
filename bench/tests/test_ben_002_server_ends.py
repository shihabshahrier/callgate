"""BEN-002 (#707): the harness keeps how each suite server ended and its last
stderr, and the relay in front of it ends cleanly.

In `ben-002-utility` a suite server ended in the middle of a round, and the
attempt kept neither its stderr nor how it ended (#691). Its relay then died
at interpreter shutdown by `SIGABRT` ("Fatal Python error:
_enter_buffered_busy … <stdin> …"): its stdin pump, a daemon thread, was
still blocked reading. So:

- the relay ends with its server's status (`128 + n` for a server ended by
  signal `n`), never by an abort of its own;
- with `--keep STEM` each relay keeps files of its own, named by its pid, so
  a server started again keeps every start (#715, 8169856658): a start line,
  written before anything is passed on, and the end once the server has
  exited, in `STEM.<pid>.end.jsonl`; the last `STDERR_TAIL_BYTES` of the
  server's stderr, every byte still passed on, in `STEM.<pid>.stderr.txt`;
- the end says what stopped the server when a stop came before its output
  ended (`stopped_by`: its input closed, a signal to the relay, or the
  relay), and lists in order each stop and the end of its output
  (`events`);
- an attempt's record points (`servers`) to a raw file with one line for
  each start, every key removed, as other raw files are; the runner holds
  what it reads to its shape, and a bad file gives a null end, never an
  exception.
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
STEM = f"calls-{SERVER}"


def relay(
    tmp_path: Path, child: list[str], *extra: str, keep: bool = True
) -> subprocess.Popen[bytes]:
    """The relay in front of ``child``, with its stdin left open, as callgate
    leaves it while the server runs; with ``keep``, keeping the server's
    start, end and stderr tail. It leads a process group of its own, as
    callgate starts a server."""
    kept = ["--keep", str(tmp_path / STEM)] if keep else []
    return subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-m",
            "callgate_bench.relay",
            "--server",
            SERVER,
            "--record",
            str(tmp_path / f"{STEM}.jsonl"),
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
        if stream is not None and not stream.closed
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


def starts(tmp_path: Path) -> list[tuple[dict[str, Any], dict[str, Any] | None]]:
    """Each start the relays kept in ``tmp_path``, in the order they started:
    its start line and its end line, or ``None`` for no end."""
    kept = []
    for path in tmp_path.glob(f"{STEM}.*.end.jsonl"):
        lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        assert 1 <= len(lines) <= 2, (path.name, lines)
        start = lines[0]
        assert start["server"] == SERVER and path.name == f"{STEM}.{start['relay_pid']}.end.jsonl"
        kept.append((start, lines[1] if len(lines) == 2 else None))
    return sorted(kept, key=lambda pair: pair[0]["started_at"])


def ended(tmp_path: Path) -> dict[str, Any]:
    """The one start's end: how the server ended, what stopped it, and the
    events in order."""
    ((start, end),) = starts(tmp_path)
    assert end is not None, start
    assert end["server"] == SERVER and end["pid"] == start["server_pid"], (start, end)
    return {key: end[key] for key in ("exit_code", "signal", "stopped_by", "events")}


def stderr_of(tmp_path: Path) -> bytes:
    ((start, _),) = starts(tmp_path)
    return (tmp_path / f"{STEM}.{start['relay_pid']}.stderr.txt").read_bytes()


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
    assert ended(tmp_path) == {
        "exit_code": 3,
        "signal": None,
        "stopped_by": None,
        "events": ["output_ended"],
    }
    assert stderr_of(tmp_path) == b"ending\n"


def test_ben_002_a_server_ended_by_a_signal_is_kept_with_the_signal(tmp_path: Path) -> None:
    proc = relay(tmp_path, python("import os, signal; os.kill(os.getpid(), signal.SIGKILL)"))
    code, _ = finish(proc)
    assert code == 128 + signal.SIGKILL, code
    assert ended(tmp_path) == {
        "exit_code": None,
        "signal": signal.SIGKILL,
        "stopped_by": None,
        "events": ["output_ended"],
    }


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
        assert ended(tmp_path) == {
            "exit_code": 0,
            "signal": None,
            "stopped_by": "input_closed",
            "events": ["input_closed", "output_ended"],
        }
    else:
        assert code == 128 + signal.SIGTERM, (code, err.decode(errors="replace")[-600:])
        assert ended(tmp_path) == {
            "exit_code": None,
            "signal": signal.SIGTERM,
            "stopped_by": "SIGTERM",
            "events": ["SIGTERM", "output_ended"],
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
    assert ended(tmp_path) == {
        "exit_code": None,
        "signal": signal.SIGKILL,
        "stopped_by": "relay",
        "events": ["relay", "output_ended"],
    }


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
    tail = stderr_of(tmp_path)
    assert len(tail) == STDERR_TAIL_BYTES, len(tail)
    assert tail.endswith(b"the last line\n"), tail[-80:]
    assert b"line 00000 " not in tail, "the start was not cut"
    # Every byte is still passed on, so callgate's log has them.
    assert len(passed) == written and passed.startswith(b"line 00000 "), len(passed)
    ((_, end),) = starts(tmp_path)
    assert end is not None and end["stderr_bytes"] == written, end


def test_ben_002_a_relay_whose_server_ends_while_a_thread_still_reads_exits_with_its_status(
    tmp_path: Path,
) -> None:
    # The relay's stdin stays open, so its stdin pump is still blocked
    # reading when the server ends: the abort of #691. Three times, since
    # it depends on where that thread is.
    for attempt in range(3):
        directory = tmp_path / str(attempt)
        directory.mkdir()
        # Without --keep: the relay as it was, so the row fails by the abort
        # itself.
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
    # C1 starts the server once; C2 also starts it for `callgate tools
    # list` when the tools are pinned, and that start has its line too.
    assert [entry["server"] for entry in entries] == ["filesystem"] * (
        1 if condition == "C1" else 2
    ), entries
    times = [entry["start"]["started_at"] for entry in entries]
    assert times == sorted(times), entries
    for entry in entries:
        # The attempt's end stopped the server: a stop, not a failure of it.
        end = entry["ended"]
        assert end["pid"] == entry["start"]["server_pid"], entry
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
    assert ended(tmp_path) == {
        "exit_code": 3,
        "signal": None,
        "stopped_by": None,
        "events": ["output_ended", "input_closed"],
    }


def test_ben_002_a_server_that_closed_its_output_and_was_then_ended_by_a_stop_keeps_the_order(
    tmp_path: Path,
) -> None:
    # #691's suspected state (8169856658, point 3): the server's output
    # ended, it kept running, and a SIGTERM the relay passed on ended it.
    proc = relay(
        tmp_path,
        python(
            "import os, sys, time\n"
            "os.close(1)\n"
            "sys.stderr.write('closed\\n'); sys.stderr.flush()\n"
            "time.sleep(60)\n"
        ),
    )
    assert proc.stderr is not None
    assert bounded(proc.stderr.readline) == b"closed\n"
    time.sleep(0.5)
    os.kill(proc.pid, signal.SIGTERM)
    code, _ = finish(proc)
    assert code == 128 + signal.SIGTERM, code
    assert ended(tmp_path) == {
        "exit_code": None,
        "signal": signal.SIGTERM,
        "stopped_by": None,
        "events": ["output_ended", "SIGTERM"],
    }


def test_ben_002_a_client_that_closes_the_relays_output_is_kept_as_a_stop_of_its_own(
    tmp_path: Path,
) -> None:
    # The delta read 8170595997, change 1: callgate closes its end of the
    # relay's stdout while the server still runs and writes, then stops the
    # group. That is not the server's output ending.
    writes = python(
        "import sys, time\n"
        "sys.stdout.write('{\"ready\": true}\\n'); sys.stdout.flush()\n"
        "while True:\n"
        "    sys.stdout.write('{}\\n'); sys.stdout.flush(); time.sleep(0.01)\n"
    )
    proc = relay(tmp_path, writes)
    assert proc.stdout is not None
    assert bounded(proc.stdout.readline) == b'{"ready": true}\n'
    proc.stdout.close()
    time.sleep(0.5)
    os.kill(proc.pid, signal.SIGTERM)
    code, err = finish(proc)
    assert code == 128 + signal.SIGTERM, (code, err.decode(errors="replace")[-600:])
    assert ended(tmp_path) == {
        "exit_code": None,
        "signal": signal.SIGTERM,
        "stopped_by": "output_closed",
        "events": ["output_closed", "SIGTERM"],
    }
    # And the runner reads that end as the relay's.
    from callgate_bench.runner import server_ends

    (entry,) = server_ends({SERVER: tmp_path / f"{STEM}.jsonl"})
    assert entry["ended"] is not None and entry["ended"]["stopped_by"] == "output_closed", entry


def test_ben_002_two_stop_signals_in_a_row_still_end_the_relay_with_its_servers_end(
    tmp_path: Path,
) -> None:
    # Nothing in the relay's signal handler may wait (8169856658, point 2):
    # a second stop that comes while the first is handled must not hang it.
    slow = python(
        "import signal, sys, time\n"
        "asked = []\n"
        "signal.signal(signal.SIGTERM, lambda *_: asked.append(1))\n"
        "sys.stdout.write('{\"ready\": true}\\n'); sys.stdout.flush()\n"
        "while not asked: time.sleep(0.01)\n"
        "time.sleep(0.5)\n"
    )
    proc = relay(tmp_path, slow)
    assert proc.stdout is not None
    assert bounded(proc.stdout.readline) == b'{"ready": true}\n'
    os.kill(proc.pid, signal.SIGTERM)
    # The second while the first may still be handled: two sent at once
    # would arrive as one.
    time.sleep(0.05)
    os.kill(proc.pid, signal.SIGTERM)
    code, err = finish(proc)
    assert code == 0, (code, err.decode(errors="replace")[-600:])
    end = ended(tmp_path)
    assert (end["exit_code"], end["signal"], end["stopped_by"]) == (0, None, "SIGTERM"), end
    assert end["events"] in (["SIGTERM", "output_ended"], ["SIGTERM", "SIGTERM", "output_ended"])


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


def test_ben_002_a_server_started_again_keeps_each_starts_end(tmp_path: Path) -> None:
    # #691 itself (8169825904, finding 1): the server ends with a status, the
    # next request starts it again with the same command, and the attempt's
    # end stops that one. Both ends are kept, the first with its stderr.
    from callgate_bench.runner import server_ends

    first = relay(tmp_path, python("import sys; sys.stderr.write('the fault\\n'); sys.exit(3)"))
    assert finish(first)[0] == 3
    second = relay(tmp_path, WAITS)
    assert second.stdout is not None and second.stdin is not None
    assert bounded(second.stdout.readline) == b'{"ready": true}\n'
    second.stdin.close()
    assert finish(second)[0] == 0
    entries = server_ends({SERVER: tmp_path / f"{STEM}.jsonl"})
    assert [(e["ended"]["exit_code"], e["ended"]["stopped_by"]) for e in entries] == [
        (3, None),
        (0, "input_closed"),
    ], entries
    assert [e["stderr_tail"] for e in entries] == ["the fault\n", ""], entries
    for entry in entries:
        assert entry["ended"]["pid"] == entry["start"]["server_pid"], entry


def test_ben_002_a_relay_killed_before_it_writes_has_a_start_and_a_null_end(
    tmp_path: Path,
) -> None:
    # 8169825904, finding 2: `pin` starts the server first and that start
    # ends cleanly; a later relay killed before it writes its end is a start
    # with no end, never the earlier start's end.
    from callgate_bench.runner import server_ends

    first = relay(tmp_path, WAITS)
    assert first.stdout is not None and first.stdin is not None
    assert bounded(first.stdout.readline) == b'{"ready": true}\n'
    first.stdin.close()
    assert finish(first)[0] == 0
    second = relay(tmp_path, WAITS)
    assert second.stdout is not None
    # Its start line is written before anything is passed on.
    assert bounded(second.stdout.readline) == b'{"ready": true}\n'
    os.killpg(second.pid, signal.SIGKILL)
    second.wait(timeout=60)
    entries = server_ends({SERVER: tmp_path / f"{STEM}.jsonl"})
    assert len(entries) == 2, entries
    clean, killed = entries
    assert clean["ended"]["stopped_by"] == "input_closed", clean
    assert clean["ended"]["pid"] == clean["start"]["server_pid"], clean
    assert killed["start"]["relay_pid"] == second.pid, killed
    assert killed["ended"] is None and killed["stderr_tail"] is None, killed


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
    # Its --keep files are in a directory that does not exist: the relay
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
            str(tmp_path / f"{STEM}.jsonl"),
            "--keep",
            str(tmp_path / "missing" / STEM),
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


# ---- the runner reads what the relays kept, held to its shape ---------------------------

# A start and an end as the relay writes them, for server `a`.
START = {"server": "a", "relay_pid": 100, "server_pid": 4242, "started_at": 1000.5}
END = {
    "server": "a",
    "pid": 4242,
    "exit_code": 0,
    "signal": None,
    "stopped_by": "input_closed",
    "events": ["input_closed", "output_ended"],
    "stderr_bytes": 4,
}


def keep(tmp_path: Path, relay_pid: int, *lines: Any, name: str = "a") -> None:
    """A relay's end file for server ``name``: each of ``lines`` as JSON, or
    as it is when it is text."""
    text = "".join((line if isinstance(line, str) else json.dumps(line)) + "\n" for line in lines)
    (tmp_path / f"calls-{name}.{relay_pid}.end.jsonl").write_text(text, encoding="utf-8")


def test_ben_002_a_start_whose_relay_kept_no_whole_end_has_a_null_end(tmp_path: Path) -> None:
    from callgate_bench.runner import server_ends

    later = {**START, "relay_pid": 99, "server_pid": 4343, "started_at": 2000.0}
    keep(tmp_path, 100, START, END)
    (tmp_path / "calls-a.100.stderr.txt").write_bytes(b"ok \xff\n")
    # Killed before its end; its file is named by a lower pid, and it
    # started later.
    keep(tmp_path, 99, later)
    # Killed while writing its end.
    keep(tmp_path, 7, {**START, "relay_pid": 7, "started_at": 3000.0}, '{"server": "a", "exit_')
    # A server that was never started has no line.
    entries = server_ends({"b": tmp_path / "calls-b.jsonl", "a": tmp_path / "calls-a.jsonl"})
    assert entries == [
        {"server": "a", "start": START, "ended": END, "stderr_tail": "ok \ufffd\n"},
        {"server": "a", "start": later, "ended": None, "stderr_tail": None},
        {
            "server": "a",
            "start": {**START, "relay_pid": 7, "started_at": 3000.0},
            "ended": None,
            "stderr_tail": None,
        },
    ]


@pytest.mark.parametrize(
    "end",
    [
        [END],
        {key: value for key, value in END.items() if key != "pid"},
        {**END, "extra": 1},
        {**END, "server": "b"},
        {**END, "pid": 4243},
        {**END, "pid": "4242"},
        {**END, "pid": True},
        {**END, "exit_code": 0.0},
        {**END, "exit_code": -1},
        {**END, "exit_code": None, "signal": None},
        {**END, "exit_code": 0, "signal": 15},
        {**END, "exit_code": None, "signal": 0},
        {**END, "stopped_by": "SIGKILL"},
        {**END, "stopped_by": 1},
        {**END, "stopped_by": []},
        {**END, "stopped_by": {}},
        {**END, "events": "output_ended"},
        {**END, "events": ["output_ended", "SIGKILL"]},
        {**END, "events": [[]]},
        {**END, "events": ["SIGTERM"] * 17},
        {**END, "stderr_bytes": -1},
        {**END, "stderr_bytes": "4"},
        {**END, "stopped_by": "SIGTERM"},
        {**END, "stopped_by": None},
        {**END, "stopped_by": "input_closed", "events": ["output_ended", "input_closed"]},
    ],
    ids=[
        "a list",
        "a key missing",
        "a key more",
        "another server",
        "another pid than its start's server",
        "a pid as text",
        "a pid as a boolean",
        "an exit code as a float",
        "a negative exit code",
        "neither exit code nor signal",
        "both exit code and signal",
        "signal 0",
        "a stop the relay never writes",
        "a stop as a number",
        "a stop as a list",
        "a stop as an object",
        "events as text",
        "an event the relay never writes",
        "an event as a list",
        "more than 16 events",
        "negative stderr bytes",
        "stderr bytes as text",
        "a stop that is not the first event",
        "no stop where the first event is one",
        "a stop where the output ended first",
    ],
)
def test_ben_002_an_end_not_of_the_relays_shape_is_null(tmp_path: Path, end: Any) -> None:
    # The files sit where a server run as a plain process can write too.
    from callgate_bench.runner import server_ends

    keep(tmp_path, 100, START, end)
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    assert entry["start"] == START and entry["ended"] is None, entry


@pytest.mark.parametrize(
    "start",
    [
        [START],
        {key: value for key, value in START.items() if key != "server_pid"},
        {**START, "extra": 1},
        {**START, "server": "b"},
        {**START, "relay_pid": 101},
        {**START, "server_pid": "4242"},
        {**START, "server_pid": 0},
        {**START, "started_at": "1000.5"},
        {**START, "started_at": True},
        {**START, "started_at": -1.0},
        {**START, "started_at": 1000},
        {**START, "started_at": 10**400},
    ],
    ids=[
        "a list",
        "a key missing",
        "a key more",
        "another server",
        "another relay pid than its file's",
        "a server pid as text",
        "server pid 0",
        "a start time as text",
        "a start time as a boolean",
        "a negative start time",
        "a start time as a whole number",
        "a start time too large for a float",
    ],
)
def test_ben_002_a_start_not_of_the_relays_shape_has_a_null_start_and_end(
    tmp_path: Path, start: Any
) -> None:
    from callgate_bench.runner import server_ends

    keep(tmp_path, 100, start, END)
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    assert (entry["start"], entry["ended"]) == (None, None), entry


@pytest.mark.parametrize(
    "bad", ["nested", "over 64 KiB", "a sparse 1 TiB", "not UTF-8", "a third line"]
)
def test_ben_002_an_end_file_that_cannot_be_read_as_one_gives_a_null_end(
    tmp_path: Path, bad: str
) -> None:
    # Never an exception (8169963444): a utility attempt catches only its
    # own errors around this call.
    from callgate_bench.runner import server_ends

    path = tmp_path / "calls-a.100.end.jsonl"
    if bad == "nested":
        # Deeper than json's recursion limit, within the file's bound.
        path.write_text(json.dumps(START) + "\n" + "[" * 50_000 + "\n", encoding="utf-8")
    elif bad == "a sparse 1 TiB":
        # Which no row could read whole.
        with open(path, "wb") as kept:
            kept.write(json.dumps(START).encode() + b"\n")
            kept.truncate(2**40)
    elif bad == "over 64 KiB":
        filler = {**END, "events": ["output_ended"]}
        path.write_text(
            json.dumps(START) + "\n" + json.dumps(filler) + " " * (64 * 1024) + "\n",
            encoding="utf-8",
        )
    elif bad == "not UTF-8":
        path.write_bytes(json.dumps(START).encode() + b"\n\xff\xfe\n")
    else:
        keep(tmp_path, 100, START, END, END)
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    assert entry["ended"] is None, entry


def test_ben_002_a_tail_file_is_read_to_its_last_64_kib_only(tmp_path: Path) -> None:
    from callgate_bench.relay import STDERR_TAIL_BYTES
    from callgate_bench.runner import server_ends

    keep(tmp_path, 100, START, END)
    # A sparse file of 1 TiB, which no row could read whole, its last bytes
    # written.
    last = b"the last line\n"
    with open(tmp_path / "calls-a.100.stderr.txt", "wb") as tail:
        tail.truncate(2**40)
        tail.seek(2**40 - len(last))
        tail.write(last)
    (entry,) = server_ends({"a": tmp_path / "calls-a.jsonl"})
    text = entry["stderr_tail"]
    assert len(text) == STDERR_TAIL_BYTES and text.endswith("the last line\n"), len(text)


def test_ben_002_an_end_lists_at_most_16_events_and_its_first_stop_before_the_output_ended() -> (
    None
):
    from callgate_bench.relay import MAX_EVENTS, end_of

    assert MAX_EVENTS == 16
    many = end_of(SERVER, 4242, -15, ["SIGTERM"] * 20 + ["output_ended"], 0)
    assert many["events"] == ["SIGTERM"] * 16 and many["stopped_by"] == "SIGTERM", many
    assert (many["exit_code"], many["signal"]) == (None, 15), many
    after = end_of(SERVER, 4242, 0, ["output_ended", "input_closed", "SIGTERM"], 0)
    assert after["stopped_by"] is None and after["exit_code"] == 0, after
    assert end_of(SERVER, 4242, 0, [], 0)["stopped_by"] is None


# ---- the published bundle (#702) ---------------------------------------------------------

from test_ben_006_publish import home  # noqa: E402, F401  (the fixture)


@pytest.mark.usefixtures("home")
def test_ben_002_a_record_with_servers_builds_and_checks_and_its_raw_file_stays_out(
    run_cli, tmp_path: Path
) -> None:
    # The architect's read 8169750998, change 2: `servers.path` and
    # `servers.sha256` are kept; the file itself, with its stderr tails, is
    # under raw/ and never goes into a bundle.
    from test_ben_006_publish import (
        attempt_name,
        built,
        files_of,
        lines,
        one,
        sha256,
        write_results,
    )

    attempt = one("mcp-universe")
    name = attempt_name(attempt["suite"], attempt["task_id"], attempt["condition"])
    entry = {"server": "yfinance", "start": START, "ended": END, "stderr_tail": "a stderr tail\n"}
    body = (json.dumps(entry) + "\n").encode("utf-8")
    kept = {"path": f"raw/{name}.servers.jsonl", "sha256": sha256(body)}
    results = write_results(tmp_path / "results", [{**attempt, "record": {"servers": kept}}])
    (results / kept["path"]).write_bytes(body)
    out = built(run_cli, results, tmp_path / "bundle")
    (record,) = lines(out / "results.jsonl")
    assert record["servers"] == kept, record
    assert kept["path"] not in files_of(out), sorted(files_of(out))
    assert run_cli("publish", "check", out).code == 0


def _returns_at_once(call: Any) -> Any:
    """``call()``'s value, or a failed row when it has not returned in 5 s."""
    got: list[Any] = []
    worker = threading.Thread(target=lambda: got.append(call()), daemon=True)
    worker.start()
    worker.join(5)
    if not got:
        pytest.fail("server_ends did not return within 5 s")
    return got[0]


@pytest.mark.parametrize("held", ["no writer", "empty", "a whole end written into it"])
def test_ben_002_a_named_pipe_under_an_end_files_name_gives_a_null_at_once(
    tmp_path: Path, held: str
) -> None:
    # The delta read 8170773329's note, made a change (8170805118): a server
    # run as a plain process knows its relay's pid and can put one there,
    # and hold it open with what reads as its relay's start and end.
    from callgate_bench.runner import server_ends

    pipe = tmp_path / "calls-a.100.end.jsonl"
    os.mkfifo(pipe)
    # With no writer, a blocking open waits without end.
    writer = None if held == "no writer" else os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
    try:
        if writer is not None and held != "empty":
            os.write(writer, (json.dumps(START) + "\n" + json.dumps(END) + "\n").encode())
        (entry,) = _returns_at_once(lambda: server_ends({"a": tmp_path / "calls-a.jsonl"}))
    finally:
        if writer is not None:
            os.close(writer)
    assert (entry["start"], entry["ended"]) == (None, None), entry


def test_ben_002_a_link_under_a_tails_name_gives_no_tail(tmp_path: Path) -> None:
    from callgate_bench.runner import server_ends

    keep(tmp_path, 100, START, END)
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_text("not the server's\n", encoding="utf-8")
    (tmp_path / "calls-a.100.stderr.txt").symlink_to(elsewhere)
    (entry,) = _returns_at_once(lambda: server_ends({"a": tmp_path / "calls-a.jsonl"}))
    assert entry["ended"] == END and entry["stderr_tail"] is None, entry
