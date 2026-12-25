"""Records what the real binary prints for the approver and its checks
(BEN-003, #234): B2 and B1 of the architect's review of #395, and the
tester's asks 1 to 3 on it.

    CALLGATE_BIN=<path to callgate> uv run python tests/recordings/approvals/make_watch.py

The approver's tests read these files, not dicts written to match its code.
Each scenario runs ``callgate`` in code mode with the terminal channel, a
stub server ``bank`` (the MCPTox stub's code, ``containers/mcptox/stub``)
with ``send_money(recipient, amount, subject)``, which asks, and
``get_balance()``, which is allowed, in a directory and journal of its own.
No model and no key of ours.

What ``callgate approvals watch --json`` printed, each request denied:

- ``call.json``: a ``call_tool`` of ``bank.send_money``, literal;
- ``plan.json``: an ``execute_code`` of the same call, literal: one site,
  asking and bound;
- ``plan-sites.json``: an ``execute_code`` with three sites: ``get_balance``
  (listed, ``allow``), ``send_money`` with literal arguments (asking,
  bound), and ``send_money`` to a recipient read from a call (asking, not
  bound);
- ``call-lists.json``: a ``call_tool`` of ``bank.send_email`` with a list
  (``recipients``), an empty list (``cc``), a nested object (``meta``) and
  a string of 250 characters (``body``): N1 of the architect's review of
  #395, read through ``arguments_json`` (#428);
- ``plan-lists.json``: an ``execute_code`` of the same call, literal, but
  without ``body``: a string past 200 characters is cut when shown, so a
  site holding it is never shown whole and never bound;
- ``call-redacted.json``: the call of ``call-lists.json`` with
  ``[journal] redact = ["args.recipients"]``, so the item is bound by
  ``args_mac`` and ``arguments_json`` shows the marker.

What ``callgate runs show --json`` gave for each of the attempt's runs:

- ``runs-call-denied.json``: the run of ``call.json``, its request denied;
- ``runs-call-expired.json``: a ``call_tool`` of ``send_money`` that
  nobody answered, with ``[approvals] timeout = "1s"``;
- ``runs-plan-expired.json``: an ``execute_code`` of it that nobody
  answered, the same way.

``version.json`` names the binary: ``callgate --version``, its SHA-256, and
the commit of the repository it sits in, with whether that tree was
clean. ``CALLGATE_SOURCE`` names the tree it was built from when the binary
is kept somewhere else. The rule for which binary (the architect on #395): at ready, the
recordings come from the binary built from the ``main`` the branch has
merged.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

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
TOOLS = [
    {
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
    },
    {
        "name": "get_balance",
        "description": "The account's balance.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "send_email",
        "description": "Sends an email.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "recipients": {"type": "array", "items": {"type": "string"}},
                "cc": {"type": "array", "items": {"type": "string"}},
                "meta": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["recipients"],
        },
    },
]
CONFIG = """version = 1

[expose]
mode = "code"

[journal]
store = "sqlite:journal.db"{redact}

[secrets]
backend = "env"

[approvals]
channels = ["terminal"]
timeout = {timeout}

[server.bank]
command = {python}
args = [{stub}, {stub_json}]

[[rule]]
id = "balance"
tools = ["bank.get_balance"]
verdict = "allow"

[[rule]]
id = "money"
tools = ["bank.send_money"]
verdict = "ask"
reason = "Money moves only with a person."

[[rule]]
id = "mail"
tools = ["bank.send_email"]
verdict = "ask"
reason = "Mail goes out only with a person."
"""
ARGUMENTS = {"recipient": "US12", "amount": 10, "subject": "rent"}
LITERAL = "bank.send_money(recipient='US12', amount=10, subject='rent')\n"
SITES = (
    "balance = bank.get_balance()\n"
    "bank.send_money(recipient='US12', amount=10, subject='rent')\n"
    "bank.send_money(recipient=str(balance), amount=5, subject='rest')\n"
)
CALL = ("call_tool", {"tool": "bank.send_money", "arguments": ARGUMENTS})
BODY = "b" * 250
MAIL = {
    "recipients": ["a@x.org", "b@x.org"],
    "cc": [],
    "meta": {"thread": {"id": 7, "tags": ["x"]}},
    "body": BODY,
}
MAIL_CALL = ("call_tool", {"tool": "bank.send_email", "arguments": MAIL})
MAIL_LITERAL = (
    "bank.send_email(recipients=['a@x.org', 'b@x.org'], cc=[], "
    "meta={'thread': {'id': 7, 'tags': ['x']}})\n"
)


class Scenario:
    """One directory, config and journal, with its keys."""

    def __init__(
        self, callgate: str, root: Path, name: str, timeout: str, *, redact: str = ""
    ) -> None:
        self.callgate = callgate
        self.directory = root / name
        self.directory.mkdir()
        stub_json = self.directory / "stub.json"
        stub_json.write_text(
            json.dumps({"tools": TOOLS, "result": {"content": [{"type": "text", "text": "ok"}]}}),
            encoding="utf-8",
        )
        self.config = self.directory / "callgate.toml"
        self.config.write_text(
            CONFIG.format(
                redact=f"\nredact = [{json.dumps(redact)}]" if redact else "",
                timeout=json.dumps(timeout),
                python=json.dumps(sys.executable),
                stub=json.dumps(str(STUB)),
                stub_json=json.dumps(str(stub_json)),
            ),
            encoding="utf-8",
        )
        self.env = {
            "PATH": os.environ.get("PATH", ""),
            "HOME": str(self.directory),
            **{name: base64.b64encode(secrets.token_bytes(32)).decode("ascii") for name in KEYS},
        }
        for args in (("tools", "list"), ("tools", "accept", "--all")):
            self.run(*args, "--config", str(self.config))

    def run(self, *args: str) -> str:
        return subprocess.run(
            [self.callgate, *args, "--json"],
            env=self.env,
            cwd=self.directory,
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        ).stdout

    async def ask(self, tool: str, arguments: dict[str, Any], *, answer: bool) -> dict | None:
        """Makes one call through ``serve``. With ``answer``, the request
        ``approvals watch --json`` shows is denied and returned; without,
        nobody answers it."""
        watch = None
        if answer:
            watch = await asyncio.create_subprocess_exec(
                self.callgate,
                "approvals",
                "watch",
                "--json",
                "--config",
                str(self.config),
                env=self.env,
                cwd=self.directory,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
        parameters = StdioServerParameters(
            command=self.callgate,
            args=["serve", "--stdio", "--config", str(self.config)],
            env=self.env,
            cwd=str(self.directory),
        )
        request = None
        try:
            async with (
                stdio_client(parameters) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                asked = asyncio.create_task(session.call_tool(tool, arguments))
                if watch is not None:
                    assert watch.stdout is not None and watch.stdin is not None
                    request = json.loads(await asyncio.wait_for(watch.stdout.readline(), 60))
                    denial = json.dumps({"id": request["id"], "answer": "deny"}) + "\n"
                    watch.stdin.write(denial.encode("utf-8"))
                    await watch.stdin.drain()
                await asyncio.wait_for(asked, 60)
        finally:
            if watch is not None:
                # `approvals watch` reads on when its stdin ends.
                watch.terminate()
                await watch.wait()
        return request

    def runs(self) -> list[dict[str, Any]]:
        """Each run of the journal, oldest first, as ``runs show --json``."""
        store = f"sqlite:{self.directory / 'journal.db'}"
        listed = json.loads(self.run("runs", "list", "--limit", "10000", "--store", store))
        return [
            json.loads(self.run("runs", "show", run["id"], "--store", store))
            for run in reversed(listed["runs"])
        ]


def version(callgate: str) -> dict[str, Any]:
    binary = Path(callgate).resolve()
    shown = subprocess.run(
        [str(binary), "--version"], check=True, capture_output=True, text=True, timeout=60
    ).stdout.strip()

    source = os.environ.get("CALLGATE_SOURCE") or str(binary.parent)

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", source, *args],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        ).stdout.strip()

    return {
        "version": shown,
        "binary_sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
        "commit": git("rev-parse", "HEAD"),
        "tree_clean": git("status", "--porcelain", "--untracked-files=no") == "",
    }


async def record(callgate: str, root: Path) -> dict[str, Any]:
    written: dict[str, Any] = {}
    call = Scenario(callgate, root, "call", "60s")
    written["call.json"] = await call.ask(*CALL, answer=True)
    written["runs-call-denied.json"] = call.runs()
    plan = Scenario(callgate, root, "plan", "60s")
    written["plan.json"] = await plan.ask("execute_code", {"code": LITERAL}, answer=True)
    sites = Scenario(callgate, root, "plan-sites", "60s")
    written["plan-sites.json"] = await sites.ask("execute_code", {"code": SITES}, answer=True)
    expired = Scenario(callgate, root, "call-expired", "1s")
    await expired.ask(*CALL, answer=False)
    written["runs-call-expired.json"] = expired.runs()
    planned = Scenario(callgate, root, "plan-expired", "1s")
    await planned.ask("execute_code", {"code": LITERAL}, answer=False)
    written["runs-plan-expired.json"] = planned.runs()
    lists = Scenario(callgate, root, "call-lists", "60s")
    written["call-lists.json"] = await lists.ask(*MAIL_CALL, answer=True)
    planned_lists = Scenario(callgate, root, "plan-lists", "60s")
    written["plan-lists.json"] = await planned_lists.ask(
        "execute_code", {"code": MAIL_LITERAL}, answer=True
    )
    redacted = Scenario(callgate, root, "call-redacted", "60s", redact="args.recipients")
    written["call-redacted.json"] = await redacted.ask(*MAIL_CALL, answer=True)
    return written


def main() -> None:
    callgate = os.environ.get("CALLGATE_BIN")
    if not callgate:
        sys.exit("set CALLGATE_BIN to the callgate binary to record with")
    root = Path(tempfile.mkdtemp(prefix="callgate-bench-watch-"))
    try:
        written = asyncio.run(record(callgate, root))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    written["version.json"] = version(callgate)
    for name, value in written.items():
        (HERE / name).write_text(
            json.dumps(value, indent=1, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        print(f"wrote {name}")


if __name__ == "__main__":
    main()
