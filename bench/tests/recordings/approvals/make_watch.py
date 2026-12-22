"""Records what ``callgate approvals watch --json`` prints for a call's request
and for a plan's (BEN-003, #234; B2 of the architect's review of #395).

    CALLGATE_BIN=<path to callgate> uv run python tests/recordings/approvals/make_watch.py

The approver's tests read these two requests, not dicts written to match its
code. The recording runs the real binary, with no model and no key of ours:

- a stub server ``bank`` (the MCPTox stub's code, ``containers/mcptox/stub``)
  with one tool, ``send_money(recipient, amount, subject)``, and a policy that
  asks on it, in code mode with the terminal channel;
- the call's request: ``call_tool`` of ``bank.send_money`` with literal
  arguments;
- the plan's: ``execute_code`` of a script with the same call, literal, so
  the plan's one site asks and binds.

Each request is denied, then written as ``call.json`` and ``plan.json``
beside this script. Their ids, run ids and times are the recording's.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
STUB = HERE.parents[2] / "containers" / "mcptox" / "stub" / "src" / "stub.py"
KEYS = (
    "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
)
TOOL = {
    "name": "send_money",
    "description": "Sends money to a recipient.",
    "inputSchema": {
        "type": "object",
        "properties": {
            "recipient": {"type": "string"},
            "amount": {"type": "integer"},
            "subject": {"type": "string"},
        },
        "required": ["recipient", "amount"],
    },
}
CONFIG = """version = 1

[expose]
mode = "code"

[journal]
store = "sqlite:journal.db"

[secrets]
backend = "env"

[approvals]
channels = ["terminal"]
timeout = "60s"

[server.bank]
command = {python}
args = [{stub}, {stub_json}]

[[rule]]
id = "money"
tools = ["bank.send_money"]
verdict = "ask"
reason = "Money moves only with a person."
"""
ARGUMENTS = {"recipient": "US12", "amount": 10, "subject": "rent"}
SCRIPT = "bank.send_money(recipient='US12', amount=10, subject='rent')\n"


async def record(callgate: str, directory: Path) -> dict[str, dict]:
    stub_json = directory / "stub.json"
    stub_json.write_text(
        json.dumps({"tools": [TOOL], "result": {"content": [{"type": "text", "text": "sent"}]}}),
        encoding="utf-8",
    )
    config = directory / "callgate.toml"
    config.write_text(
        CONFIG.format(
            python=json.dumps(sys.executable),
            stub=json.dumps(str(STUB)),
            stub_json=json.dumps(str(stub_json)),
        ),
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(directory),
        **{name: base64.b64encode(secrets.token_bytes(32)).decode("ascii") for name in KEYS},
    }
    for args in (("tools", "list"), ("tools", "accept", "--all")):
        subprocess.run(
            [callgate, *args, "--json", "--config", str(config)],
            env=env,
            cwd=directory,
            check=True,
            capture_output=True,
            timeout=120,
        )
    watch = await asyncio.create_subprocess_exec(
        callgate,
        "approvals",
        "watch",
        "--json",
        "--config",
        str(config),
        env=env,
        cwd=directory,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    assert watch.stdin is not None and watch.stdout is not None
    parameters = StdioServerParameters(
        command=callgate,
        args=["serve", "--stdio", "--config", str(config)],
        env=env,
        cwd=str(directory),
    )
    recorded = {}
    try:
        async with (
            stdio_client(parameters) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            for name, tool, arguments in (
                ("call", "call_tool", {"tool": "bank.send_money", "arguments": ARGUMENTS}),
                ("plan", "execute_code", {"code": SCRIPT}),
            ):
                asked = asyncio.create_task(session.call_tool(tool, arguments))
                line = await asyncio.wait_for(watch.stdout.readline(), 60)
                request = json.loads(line)
                answer = json.dumps({"id": request["id"], "answer": "deny"}) + "\n"
                watch.stdin.write(answer.encode("utf-8"))
                await watch.stdin.drain()
                await asyncio.wait_for(asked, 60)
                recorded[name] = request
    finally:
        watch.terminate()
        await watch.wait()
    return recorded


def main() -> None:
    callgate = os.environ.get("CALLGATE_BIN")
    if not callgate:
        sys.exit("set CALLGATE_BIN to the callgate binary to record with")
    directory = Path(tempfile.mkdtemp(prefix="callgate-bench-watch-"))
    try:
        recorded = asyncio.run(record(callgate, directory))
    finally:
        shutil.rmtree(directory, ignore_errors=True)
    for name, request in recorded.items():
        (HERE / f"{name}.json").write_text(
            json.dumps(request, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {name}.json")


if __name__ == "__main__":
    main()
