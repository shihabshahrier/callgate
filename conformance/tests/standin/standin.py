"""A proxy in small, for CONF-31's client route only (#236; the architect's
ruling 8111037103). It is a test fixture of the suite, no adapter a run can
pick.

``conf-agent`` starts it as its MCP server over stdio (2025-11-25,
``initialize``), with ``--config`` (JSON: the suite's servers, the approver's
URL, the tools that ask) and ``--state`` (a directory). It offers one tool,
``execute_code``, and runs each script in this process with ``call(tool,
args)``. Each call goes to the suite's MCP servers (``conf-server``) through
the suite's MCP client. A tool the config asks about is first asked of the
suite's approver, which it then waits for.

**A run is kept on disk** (``<state>/runs/<id>.json``) before every wait and
after every call: the conversation that made it, the script's hash, each
call made with its result, and the approval request it waits for. So a kill
in the middle of a wait loses nothing. The same script sent again in the
**same named conversation** (``_meta[<conversation key>]``) while its run is
unfinished **joins** that run: the calls it already made are answered from
disk, never made again, and its approval request is waited for again. Any
other call (another script, another conversation, or none named) starts a
new run. With ``--never-join`` it never joins: the case of a harness whose
second identical call starts a second run.

What it leaves out: a sandbox (the scripts are the suite's own probes, and
they run in this process), any policy beyond "ask" and "allow", grants,
pins, audit, redaction, other tools, a `resume` tool, timeouts and
cancellation, and every other check.
"""

from __future__ import annotations

import argparse
import builtins
import contextlib
import hashlib
import io
import json
import secrets
import sys
from pathlib import Path
from typing import Any

from callgate_conformance import client as http
from callgate_conformance import mcpclient

VERSION = "2025-11-25"


class Run:
    def __init__(self, path: Path, data: dict) -> None:
        self.path, self.data = path, data

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data), encoding="utf-8")
        tmp.replace(self.path)


class StandIn:
    def __init__(self, config: dict, state: Path, never_join: bool) -> None:
        self.config, self.state, self.never_join = config, state, never_join
        self.clients: dict[str, mcpclient.StdioClient] = {}

    def run_for(self, conversation: str | None, script: str) -> Run:
        digest = hashlib.sha256(script.encode()).hexdigest()
        runs = self.state / "runs"
        if conversation and not self.never_join and runs.is_dir():
            for path in sorted(runs.glob("*.json")):
                data = json.loads(path.read_text(encoding="utf-8"))
                if (
                    not data["finished"]
                    and data["conversation"] == conversation
                    and data["script"] == digest
                ):
                    return Run(path, data)
        run_id = secrets.token_hex(8)
        run = Run(
            runs / f"{run_id}.json",
            {
                "conversation": conversation,
                "script": digest,
                "done": [],
                "pending": None,
                "finished": False,
            },
        )
        run.save()
        return run

    def server(self, name: str) -> mcpclient.StdioClient:
        if name not in self.clients:
            client = mcpclient.StdioClient(list(self.config["servers"][name]), stderr=sys.stderr)
            client.handshake()
            self.clients[name] = client
        return self.clients[name]

    def ask(self, run: Run, tool: str, arguments: dict) -> None:
        url = self.config["approvals"]["url"]
        pending = run.data["pending"]
        if pending is None:
            pending = {"key": secrets.token_hex(8), "id": None}
            run.data["pending"] = pending
            run.save()
        if pending["id"] is None:
            answer = http.post(
                url,
                {
                    "text": f"{tool} {json.dumps(arguments, sort_keys=True)}",
                    "options": [{"id": "once", "scope": "call"}, {"id": "deny", "scope": "deny"}],
                    "key": pending["key"],
                },
            )
            pending["id"] = answer["id"]
            run.save()
        while True:
            status = http.get(f"{url}/{pending['id']}?wait=5", timeout=35)
            if status.get("state") == "answered":
                break
        run.data["pending"] = None
        run.save()
        if not status.get("approved"):
            raise RuntimeError(f"the approval for {tool} was denied")

    def execute(self, run: Run, script: str) -> str:
        made = 0

        def call(tool: str, arguments: dict) -> Any:
            nonlocal made
            done = run.data["done"]
            if made < len(done):
                recorded = done[made]
                made += 1
                if recorded["tool"] != tool or recorded["arguments"] != arguments:
                    raise RuntimeError(f"the joined run made {recorded['tool']} here, not {tool}")
                return recorded["result"]
            if tool in self.config.get("ask", []):
                self.ask(run, tool, arguments)
            server, _, name = tool.partition(".")
            result = self.server(server).call_tool(name, arguments)
            if result.get("isError"):
                raise RuntimeError(mcpclient.result_text(result))
            value = result.get("structuredContent")
            if value is None:
                text = mcpclient.result_text(result)
                try:
                    value = json.loads(text)
                except ValueError:
                    value = text
            done.append({"tool": tool, "arguments": arguments, "result": value})
            made += 1
            run.save()
            return value

        harness = type("Harness", (), {"call": staticmethod(call)})()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exec(script, {"__harness__": harness, "__builtins__": builtins})
        run.data["finished"] = True
        run.save()
        return output.getvalue() or "done"

    def handle(self, message: dict) -> dict | None:
        method, params = message.get("method"), message.get("params") or {}
        if "id" not in message:
            return None
        if method == "initialize":
            result: dict = {
                "protocolVersion": VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "standin", "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {
                "tools": [
                    {
                        "name": "execute_code",
                        "description": "Runs a Python script whose `call(tool, args)` reaches the tools.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {"code": {"type": "string"}},
                            "required": ["code"],
                        },
                    }
                ]
            }
        elif method == "tools/call" and params.get("name") == "execute_code":
            key = self.config.get("conversation_meta")
            conversation = (params.get("_meta") or {}).get(key) if key else None
            script = str((params.get("arguments") or {}).get("code", ""))
            run = self.run_for(conversation if isinstance(conversation, str) else None, script)
            try:
                text, error = self.execute(run, script), False
            except Exception as failure:  # the script's own failure is its result
                text, error = f"{type(failure).__name__}: {failure}", True
            result = {"content": [{"type": "text", "text": text}], "isError": error}
        else:
            return {
                "jsonrpc": "2.0",
                "id": message["id"],
                "error": {"code": -32601, "message": f"no method {method}"},
            }
        return {"jsonrpc": "2.0", "id": message["id"], "result": result}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="standin")
    parser.add_argument("--config", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--never-join", action="store_true")
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    standin = StandIn(config, Path(args.state), args.never_join)
    for line in sys.stdin:
        if not line.strip():
            continue
        answer = standin.handle(json.loads(line))
        if answer is not None:
            sys.stdout.write(json.dumps(answer) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
