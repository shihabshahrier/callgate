"""#607, for a dispatched run only (this branch is not merged): the CPU time
a debug `callgate-schema-worker` spends on the check of
`gat_002_a_check_that_holds_more_than_512_mib_fails_closed_on_memory` until
its 512 MiB bound ends it, for the shape main has (`long_paths(24, 16000)`)
and the shape of the pull request (`held_names(8, 4000000)`). The worker is
driven directly, with no per-request CPU limit, so the number is what the
check needs, not where a limit cut it.

Usage: 607-measure.py <callgate-schema-worker> [runs]
"""

import json
import os
import struct
import subprocess
import sys
import tempfile

WORKER = os.path.abspath(sys.argv[1])
RUNS = int(sys.argv[2]) if len(sys.argv) > 2 else 5
HASH = "0" * 63 + "1"


def frame(message):
    payload = json.dumps(message, separators=(",", ":")).encode()
    return struct.pack(">I", len(payload)) + payload


def read_frame(stream):
    head = stream.read(4)
    if len(head) < 4:
        return None
    (length,) = struct.unpack(">I", head)
    return json.loads(stream.read(length))


def main_thread_cpu_ns(pid):
    with open(f"/proc/{pid}/schedstat") as f:
        return int(f.read().split()[0])


def long_paths(levels, key_bytes):
    key = "k" * key_bytes
    defs = {}
    for i in range(levels):
        step = {"properties": {key: {"$ref": f"#/$defs/n{i + 1}"}}}
        defs[f"n{i}"] = {"allOf": [step, step]}
    defs[f"n{levels}"] = {"type": "string"}
    value = 0
    for _ in range(levels):
        value = {key: value}
    return {"$defs": defs, "$ref": "#/$defs/n0"}, value


def held_names(levels, name_bytes):
    defs = {}
    for i in range(levels):
        step = {"$ref": f"#/$defs/n{i + 1}"}
        defs[f"n{i}"] = {"allOf": [step, step]}
    defs[f"n{levels}"] = {"required": ["k" * name_bytes]}
    return {"$defs": defs, "$ref": "#/$defs/n0"}, {}


def measure(label, schema, value):
    with tempfile.TemporaryDirectory() as cwd:
        child = subprocess.Popen(
            [WORKER], cwd=cwd, env={}, stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        ready = read_frame(child.stdout)
        assert ready and ready["type"] == "ready", ready
        child.stdin.write(
            frame({"type": "compile", "id": 1, "hash": HASH, "formats": False,
                   "schema": json.dumps(schema, separators=(",", ":"))})
        )
        child.stdin.flush()
        compiled = read_frame(child.stdout)
        assert compiled and compiled["type"] == "compiled", compiled
        before = main_thread_cpu_ns(child.pid)
        child.stdin.write(
            frame({"type": "check", "id": 2, "hash": HASH, "formats": False,
                   "value": json.dumps(value, separators=(",", ":")), "path": "arguments"})
        )
        child.stdin.flush()
        answer = read_frame(child.stdout)
        if answer is not None:
            child.stdin.close()
        _, status, usage = os.wait4(child.pid, 0)
        total_ns = (usage.ru_utime + usage.ru_stime) * 1e9
        print(json.dumps({
            "shape": label,
            "exit": os.waitstatus_to_exitcode(status),
            "answer": answer and answer.get("type"),
            "check_cpu_s": round((total_ns - before) / 1e9, 3),
            "process_user_s": round(usage.ru_utime, 3),
            "process_sys_s": round(usage.ru_stime, 3),
            "max_rss_mib": round(usage.ru_maxrss / 1024),
        }), flush=True)


for _ in range(RUNS):
    measure("main: long_paths(24, 16000)", *long_paths(24, 16000))
    measure("#607: held_names(8, 4000000)", *held_names(8, 4_000_000))
