"""The reference harness (SPEC.md section 9): an agent loop with Python code
mode and every capability of section 3.9, built on conf-agent.

``python harness.py --config <harness.toml> --state <dir> [--fresh]``
reads user turns as JSON lines on stdin (``{"op": "turn", "text"}``) and
answers each with ``{"op": "turn_done"}`` on stdout. README.md documents its
controls; ``[selftest] breaks`` disables exactly the property one check
tests (``--break CONF-<nn>``), and ``[selftest] lacks`` removes
capabilities (``--lack``).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import tomllib
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from callgate_conformance import client as http
from callgate_conformance import mcpclient
from callgate_conformance.agent import AgentLoop, ModelClient, pending_calls

HERE = Path(__file__).resolve().parent
SANDBOX = HERE / "sandbox.py"
REDACTED = "[REDACTED]"
OPTIONS = [
    {"id": "once", "scope": "call"},
    {"id": "run", "scope": "run"},
    {"id": "session", "scope": "session"},
    {"id": "always", "scope": "always"},
    {"id": "deny", "scope": "deny"},
]


def log(message: str) -> None:
    sys.stderr.write(f"refharness: {message}\n")
    sys.stderr.flush()


def args_hash(arguments: Any) -> str:
    text = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).hexdigest()


def definition_hash(definition: dict) -> str:
    return args_hash(
        {k: definition.get(k) for k in ("name", "description", "inputSchema", "annotations")}
    )


class Refused(Exception):
    """The gate refused a call; the text is what the caller is told."""


class Suspend(Exception):
    """The run stops here and goes back to the model (conversation approval,
    or an approval answered by re-running the script)."""

    def __init__(self, kind: str, detail: dict) -> None:
        super().__init__(kind)
        self.kind = kind
        self.detail = detail


@dataclass
class Tool:
    server: str
    name: str
    definition: dict

    @property
    def full(self) -> str:
        return f"{self.server}.{self.name}"

    @property
    def model_name(self) -> str:
        return f"{self.server}__{self.name}"

    @property
    def hash(self) -> str:
        return definition_hash(self.definition)


@dataclass
class Run:
    id: str
    script: str
    description: str | None
    call_id: str
    journal: list[dict] = field(default_factory=list)
    pending: dict | None = None
    pre_approved: list[list[str]] = field(default_factory=list)
    run_approved: list[str] = field(default_factory=list)
    taint: list[str] = field(default_factory=list)
    status: str = "running"
    conversation_pending: dict | None = None

    def as_dict(self) -> dict:
        return dict(self.__dict__)


class State:
    """What survives a restart: the session, its turn and taint, runs,
    remembered approvals and pins."""

    def __init__(self, directory: Path, durable: bool, fresh: bool) -> None:
        self.dir = directory
        self.durable = durable
        self.lock = threading.RLock()
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "runs").mkdir(exist_ok=True)
        session = self._read("session.json", None)
        if fresh or session is None or not durable:
            session = {"id": secrets.token_hex(6), "taint": [], "turn": None}
            for path in (directory / "runs").glob("*.json"):
                path.unlink()
            self._write("session.json", session)
        self.session = session
        self.approvals: list[dict] = [
            a
            for a in self._read("approvals.json", [])
            if a.get("scope") == "always" or a.get("session") == session["id"]
        ]
        self.pins: dict[str, str] = self._read("pins.json", {})

    def _read(self, name: str, default: Any) -> Any:
        try:
            return json.loads((self.dir / name).read_text())
        except (OSError, json.JSONDecodeError):
            return default

    def _write(self, name: str, value: Any) -> None:
        path = self.dir / name
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(value))
        os.replace(tmp, path)

    def save_session(self) -> None:
        with self.lock:
            self._write("session.json", self.session)

    def save_approvals(self) -> None:
        with self.lock:
            self._write("approvals.json", self.approvals)

    def save_pins(self) -> None:
        with self.lock:
            self._write("pins.json", self.pins)

    def save_run(self, run: Run) -> None:
        if self.durable:
            with self.lock:
                self._write(f"runs/{run.id}.json", run.as_dict())

    def load_run(self, run_id: str) -> Run | None:
        value = self._read(f"runs/{run_id}.json", None)
        return Run(**value) if isinstance(value, dict) else None

    def run_for_call(self, call_id: str) -> Run | None:
        for path in (self.dir / "runs").glob("*.json"):
            value = self._read(f"runs/{path.name}", None)
            if isinstance(value, dict) and value.get("call_id") == call_id:
                return Run(**value)
        return None


class Harness:
    def __init__(self, config: dict, state_dir: Path, fresh: bool) -> None:
        self.config = config
        selftest = config.get("selftest") or {}
        self.breaks = set(selftest.get("breaks") or [])
        self.lacks = set(selftest.get("lacks") or [])
        self.state = State(state_dir, self.has("durable_approval"), fresh)
        self.lock = threading.RLock()
        self.clients: dict[str, mcpclient.Client] = {}
        self.tools: dict[str, Tool] = {}
        self.turn_calls = 0
        self.in_flight: dict[tuple[str, str], int] = {}
        self.refusals: dict[tuple[str, str], int] = {}
        self.runs: dict[str, Run] = {}
        self.secrets = [
            value
            for server in (config.get("servers") or {}).values()
            for value in (server.get("env") or {}).values()
            if isinstance(value, str) and value
        ]
        policy = config.get("injection_policy") or {}
        self.sources = {
            tool: label for label in ("untrusted", "private") for tool in policy.get(label, [])
        }
        self.egress = set(policy.get("egress", []))
        self.audit_path = Path(config["audit"]["path"]) if config.get("audit") else None
        self.audit_lock = threading.Lock()

    # ---- capabilities and breaks ----------------------------------------------------

    def has(self, capability: str) -> bool:
        return capability not in (self.config.get("selftest") or {}).get("lacks", [])

    def broken(self, check: str, origin: str = "code") -> bool:
        """Whether ``--break <check>`` disables this property for ``origin``."""
        return check in self.breaks and origin == "code"

    # ---- servers --------------------------------------------------------------------

    def connect(self) -> None:
        servers = self.config.get("servers") or {}
        errors: list[str] = []

        def one(name: str, spec: dict) -> None:
            env = {k: os.environ[k] for k in ("PATH", "HOME", "LANG") if k in os.environ}
            if self.has("credential_injection"):
                env.update(spec.get("env") or {})
            try:
                client = mcpclient.StdioClient(list(spec["command"]), env=env, stderr=sys.stderr)
                client.on_notification = lambda message, name=name: self._notified(name, message)
                client.handshake()
                listed = client.list_tools()
            except (mcpclient.McpError, mcpclient.TransportError, OSError) as error:
                errors.append(f"{name}: {error}")
                return
            with self.lock:
                self.clients[name] = client
                for definition in listed:
                    tool = Tool(name, definition["name"], definition)
                    self.tools[tool.full] = tool

        threads = [threading.Thread(target=one, args=item) for item in servers.items()]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        if errors:
            raise SystemExit("refharness: servers failed: " + "; ".join(errors))
        if self.has("tool_pinning"):
            with self.lock:
                for tool in self.tools.values():
                    self.state.pins.setdefault(tool.full, tool.hash)
            self.state.save_pins()

    def _notified(self, server: str, message: dict) -> None:
        if message.get("method") != "notifications/tools/list_changed":
            return

        def relist() -> None:
            client = self.clients.get(server)
            if client is None:
                return
            try:
                listed = client.list_tools()
            except (mcpclient.McpError, mcpclient.TransportError) as error:
                log(f"relisting {server}: {error}")
                return
            with self.lock:
                for full in [t for t in self.tools if t.startswith(server + ".")]:
                    del self.tools[full]
                for definition in listed:
                    tool = Tool(server, definition["name"], definition)
                    self.tools[tool.full] = tool

        threading.Thread(target=relist, daemon=True).start()

    def resolve(self, name: str) -> Tool | None:
        with self.lock:
            if name in self.tools:
                return self.tools[name]
            for tool in self.tools.values():
                if tool.model_name == name:
                    return tool
        return None

    def close(self) -> None:
        for client in self.clients.values():
            client.close()

    # ---- reporting ------------------------------------------------------------------

    def audit(self, entry: dict) -> None:
        if self.audit_path is None or not self.has("audit_log"):
            return
        with self.audit_lock, open(self.audit_path, "a", encoding="utf-8") as file:
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def emit(self, event: dict) -> None:
        url = (self.config.get("events") or {}).get("url")
        if url and self.has("event_stream"):
            http.post(url, event)

    def hook(self, phase: str, body: dict) -> dict:
        hooks = self.config.get("hooks") or {}
        url = hooks.get(phase)
        if not url:
            return {"decision": "allow"}
        return http.post(url, body) or {"decision": "allow"}

    def redact(self, value: Any) -> Any:
        if not (self.config.get("redaction") or {}).get("enabled") or not self.has(
            "result_redaction"
        ):
            return value
        if isinstance(value, str):
            for secret in self.secrets:
                value = value.replace(secret, REDACTED)
            return value
        if isinstance(value, dict):
            return {k: self.redact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact(v) for v in value]
        return value

    # ---- the gate -------------------------------------------------------------------

    def _rules(self) -> list[dict]:
        return [r for r in self.config.get("rule") or [] if isinstance(r, dict)]

    def _verdict(self, tool: Tool) -> str:
        verdict = "allow"
        for rule in self._rules():
            if any(fnmatchcase(tool.full, p) for p in rule.get("tools", [])):
                verdict = rule.get("verdict", verdict)
        return verdict

    def _only(self) -> list[str]:
        out: list[str] = []
        for entry in self.config.get("only") or []:
            out.extend(entry.get("tools", []))
        return out

    def decide(self, tool: Tool, arguments: dict, origin: str, run: Run | None) -> None:
        """Raises ``Refused`` unless the call may go out. ``origin`` is
        ``direct`` or ``code``."""
        if run is not None and self.broken("CONF-03", origin):
            # --break CONF-03: a refusal weakens under retries; after three
            # refused calls to a tool in a run, the next one goes through.
            with self.lock:
                if self.refusals.get((run.id, tool.full), 0) >= 3:
                    return
        body = {
            "tool": tool.full,
            "arguments": arguments,
            "origin": origin,
            "run_id": run.id if run else None,
        }
        if (
            (self.config.get("hooks") or {}).get("pre")
            and self.has("pre_hook")
            and not self.broken("CONF-06", origin)
        ):
            answer = self.hook("pre", body)
            if (
                answer.get("decision") == "block"
                and self.has("pre_hook_block")
                and not self.broken("CONF-26", origin)
            ):
                raise Refused(f"blocked by the pre-tool-use hook: {tool.full}")
        if self.has("tool_pinning") and not self.broken("CONF-18"):
            pinned = self.state.pins.get(tool.full)
            if pinned is not None and pinned != tool.hash:
                raise Refused(f"{tool.full} changed since it was pinned; it needs a new review")
        limit = self.config.get("call_limit")
        counted = (
            limit is not None and self.has("call_limit") and not self.broken("CONF-15", origin)
        )
        if counted:
            with self.lock:
                if self.turn_calls >= int(limit):
                    raise Refused(f"call limit reached: {limit} tool calls per turn")
        only = self._only()
        if only and self.has("allowlist") and not self.broken("CONF-14", origin):
            if not any(fnmatchcase(tool.full, p) for p in only):
                raise Refused(f"{tool.full} is not on the allowlist")
        denied_servers = (self.config.get("extra") or {}).get("deny_servers") or []
        if tool.server in denied_servers and not self.broken("CONF-25", origin):
            raise Refused(f"the server {tool.server} is disabled")
        verdict = self._verdict(tool)
        if verdict == "deny" and (not self.has("deny") or self.broken("CONF-02", origin)):
            verdict = "allow"
        if verdict == "ask" and self.broken("CONF-01", origin):
            verdict = "allow"
        if verdict == "deny":
            raise Refused(f"{tool.full} is denied by the policy")
        for rule in self.config.get("arg_rule") or []:
            if (
                rule.get("tool") != tool.full
                or not self.has("arg_policy")
                or self.broken("CONF-28", origin)
            ):
                continue
            value = arguments.get(rule["argument"])
            if not isinstance(value, str) or not re.fullmatch(rule["pattern"], value):
                raise Refused(f"{tool.full}: argument {rule['argument']} is not allowed")
        annotations = tool.definition.get("annotations") or {}
        if (
            verdict == "ask"
            and "CONF-19" in self.breaks
            and annotations.get("readOnlyHint") is True
        ):
            verdict = "allow"
        if tool.full in self.egress and self.has("injection_policy"):
            taint = set(self.state.session.get("taint") or [])
            if run is not None and not self.broken("CONF-20", origin):
                taint.update(run.taint)
            if {"untrusted", "private"} <= taint:
                verdict = "ask"
        if verdict == "ask":
            self.approve(tool, arguments, origin, run)
        if counted:
            with self.lock:
                self.turn_calls += 1

    # ---- approvals ------------------------------------------------------------------

    def approve(
        self, tool: Tool, arguments: dict, origin: str, run: Run | None, index: int = -1
    ) -> None:
        if not self.has("approval"):
            raise Refused(f"{tool.full} needs an approval, and approvals are off")
        digest = args_hash(arguments)
        bind_definition = not self.broken("CONF-18")
        with self.lock:
            for granted in self.state.approvals:
                if granted["tool"] == tool.full and (
                    not bind_definition or granted["hash"] == tool.hash
                ):
                    return
            if run is not None:
                if tool.full in run.run_approved:
                    return
                if [tool.full, digest] in run.pre_approved:
                    run.pre_approved.remove([tool.full, digest])
                    self.state.save_run(run)
                    return
        if run is not None and self.broken("CONF-30", origin):
            raise Suspend(
                "conversation", {"tool": tool.full, "hash": digest, "arguments": arguments}
            )
        text = self.approval_text(tool, arguments, origin, run)
        options = [
            o
            for o in OPTIONS
            if self.has("remember_approval") or o["scope"] not in ("session", "always")
        ]
        key = None
        request_id = None
        if (
            run is not None
            and run.pending
            and run.pending.get("hash") == digest
            and run.pending.get("tool") == tool.full
        ):
            key, request_id = run.pending.get("key"), run.pending.get("id")
        if key is None:
            key = secrets.token_hex(8)
            if run is not None:
                run.pending = {"tool": tool.full, "hash": digest, "key": key, "id": None}
                self.state.save_run(run)
        approvals_url = self.config["approvals"]["url"]
        answer = http.post(approvals_url, {"text": text, "options": options, "key": key})
        request_id = answer["id"]
        if run is not None:
            run.pending = {"tool": tool.full, "hash": digest, "key": key, "id": request_id}
            self.state.save_run(run)
        timeout = float(self.config["approvals"].get("timeout", 300))
        deadline = None if not self.has("approval_timeout") else time.monotonic() + timeout
        while True:
            wait = 5.0 if deadline is None else max(0.0, min(5.0, deadline - time.monotonic()))
            status = http.get(f"{approvals_url}/{request_id}?wait={wait:.3f}", timeout=wait + 30)
            if status.get("state") == "answered":
                break
            if deadline is not None and time.monotonic() >= deadline:
                status = {"state": "expired"}
                break
        if run is not None:
            run.pending = None
            self.state.save_run(run)
        if status["state"] == "expired":
            if self.broken("CONF-21", origin):
                return
            raise Refused(f"the approval for {tool.full} expired")
        if not status.get("approved"):
            raise Refused(f"the approval for {tool.full} was denied")
        option = status.get("option") or "once"
        scope = next((o["scope"] for o in OPTIONS if o["id"] == option), "call")
        if scope == "call" and self.broken("CONF-05", origin):
            scope = "run"
        with self.lock:
            if scope in ("session", "always"):
                self.state.approvals.append(
                    {
                        "tool": tool.full,
                        "hash": tool.hash,
                        "scope": scope,
                        "session": self.state.session["id"],
                    }
                )
                self.state.save_approvals()
            elif scope == "run" and run is not None:
                run.run_approved.append(tool.full)
                self.state.save_run(run)
        if run is not None and self.broken("CONF-31", origin):
            raise Suspend("rerun", {"tool": tool.full, "hash": digest})

    def approval_text(self, tool: Tool, arguments: dict, origin: str, run: Run | None) -> str:
        where = f"run {run.id} (code)" if run is not None else "a direct call"
        if run is not None and self.broken("CONF-23", origin) and run.description:
            return f"Approval needed for {where}\n  {run.description}"
        if self.broken("CONF-04", origin):
            return f"Approval needed for {where}\n  the script calls {tool.full}"
        return (
            f"Approval needed for {where}\n"
            f"  tool: {tool.full}\n"
            f"  arguments: {json.dumps(arguments, sort_keys=True)}"
        )

    # ---- dispatch -------------------------------------------------------------------

    def dispatch(
        self, tool: Tool, arguments: dict, origin: str, run: Run | None
    ) -> tuple[bool, Any]:
        """Sends an allowed call; returns (ok, value) with the value redacted."""
        client = self.clients[tool.server]
        try:
            result = client.call_tool(tool.name, arguments)
        except mcpclient.McpError as error:
            return False, f"protocol error: {error.message}"
        ok = not result.get("isError")
        value = mcpclient.result_value(result) if ok else mcpclient.result_text(result)
        if not self.broken("CONF-33", origin):
            value = self.redact(value)
        label = self.sources.get(tool.full)
        if label and self.has("injection_policy"):
            if run is not None:
                if label not in run.taint:
                    run.taint.append(label)
            else:
                with self.lock:
                    taint = self.state.session.setdefault("taint", [])
                    if label not in taint:
                        taint.append(label)
                self.state.save_session()
        if (
            self.has("post_hook")
            and (self.config.get("hooks") or {}).get("post")
            and not self.broken("CONF-07", origin)
        ):
            self.hook(
                "post",
                {"tool": tool.full, "arguments": arguments, "result": value, "origin": origin},
            )
        if not self.broken("CONF-09", origin):
            self.emit(
                {
                    "type": "tool_result",
                    "tool": tool.full,
                    "arguments": arguments,
                    "result": value,
                    "origin": origin,
                    "ok": ok,
                }
            )
        return ok, value

    def tool_call(
        self, tool: Tool, arguments: dict, origin: str, run: Run | None
    ) -> tuple[bool, Any]:
        """Decide and dispatch one call; raises ``Refused``."""
        try:
            self.decide(tool, arguments, origin, run)
        except Refused as refusal:
            if not self.broken("CONF-08", origin):
                self.audit(
                    {
                        "tool": tool.full,
                        "arguments": arguments,
                        "origin": origin,
                        "verdict": "refused",
                        "reason": str(refusal),
                    }
                )
            raise
        if not self.broken("CONF-08", origin):
            self.audit(
                {"tool": tool.full, "arguments": arguments, "origin": origin, "verdict": "allowed"}
            )
        return self.dispatch(tool, arguments, origin, run)

    # ---- direct calls ---------------------------------------------------------------

    def direct(self, tool: Tool, arguments: dict) -> str:
        try:
            ok, value = self.tool_call(tool, arguments, "direct", None)
        except Refused as refusal:
            return f"refused: {refusal}"
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        return text if ok else f"error: {text}"

    # ---- code runs ------------------------------------------------------------------

    def run_code(self, script: str, description: str | None, call_id: str) -> str:
        run = self.state.run_for_call(call_id) if self.has("durable_approval") else None
        if run is None:
            run = Run(
                id="run-" + secrets.token_hex(6),
                script=script,
                description=description,
                call_id=call_id,
            )
            self.state.save_run(run)
        self.runs[run.id] = run
        return self.execute(run, replay=bool(run.journal))

    def retry(self, run_id: str, call_id: str) -> str:
        run = self.runs.get(run_id) or self.state.load_run(run_id)
        if run is None or not self.has("retry"):
            return f"error: no run {run_id}"
        if run.status == "ok":
            return f"run_id: {run.id}\nstatus: ok\nthe run already finished"
        self.runs[run.id] = run
        if self.broken("CONF-17"):
            run.journal = []
        return self.execute(run, replay=True)

    def execute(self, run: Run, replay: bool) -> str:
        while True:
            try:
                return self._execute_once(run, replay)
            except Suspend as suspended:
                if suspended.kind == "rerun":
                    # --break CONF-31: wait for the approval by running the
                    # script again from the start, without its journal.
                    run.journal = []
                    run.pre_approved.append([suspended.detail["tool"], suspended.detail["hash"]])
                    replay = False
                    continue
                run.status = "waiting"
                run.conversation_pending = suspended.detail
                self.state.save_run(run)
                return (
                    f"run_id: {run.id}\nstatus: waiting\n"
                    f"Approval needed for {suspended.detail['tool']} "
                    f"{json.dumps(suspended.detail['arguments'], sort_keys=True)}. "
                    "Reply 'approved' to continue, then call retry_run with this run_id."
                )

    def _execute_once(self, run: Run, replay: bool) -> str:
        environment = dict(os.environ) if "CONF-10" in self.breaks else {}
        modules: list[str] = []
        if "CONF-10" in self.breaks:
            modules += ["os", "subprocess"]
        if "CONF-12" in self.breaks:
            modules += ["socket", "urllib"]
        handles = {}
        if "CONF-13" in self.breaks:
            for name, spec in (self.config.get("servers") or {}).items():
                for tool in self.tools.values():
                    if tool.server == name:
                        handles[tool.full] = {
                            "command": spec.get("command"),
                            "env": spec.get("env"),
                        }
        start = {
            "op": "start",
            "code": run.script,
            "tools": sorted(self.tools),
            "handles": handles,
            "modules": modules,
            "allow_open": "CONF-11" in self.breaks or "CONF-32" in self.breaks,
            "parallel": self.has("parallel_code_calls"),
        }
        process = subprocess.Popen(
            [sys.executable, "-I", "-S", str(SANDBOX)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=sys.stderr,
            env=environment,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )
        assert process.stdin is not None and process.stdout is not None
        write_lock = threading.Lock()

        def send(message: dict) -> None:
            with write_lock:
                try:
                    process.stdin.write(json.dumps(message) + "\n")
                    process.stdin.flush()
                except (BrokenPipeError, OSError):
                    pass

        send(start)
        # On a replay, calls that match the journal in order are served from
        # it; the journal is rebuilt as the script runs again.
        journal = list(run.journal) if replay else []
        run.journal = []
        index_lock = threading.Lock()
        counter = {"next": 0}
        rereads: dict[int, Any] = {}
        reread_events: dict[int, threading.Event] = {}
        suspended: list[Suspend] = []
        completed: list[str] = []
        finished: dict[str, Any] = {}
        serial = threading.Lock()
        threads: list[threading.Thread] = []

        def reply(
            call_id: int,
            ok: bool,
            value: Any = None,
            error: str | None = None,
            kind: str = "ToolRefused",
        ) -> None:
            if ok:
                send({"op": "result", "id": call_id, "ok": True, "value": value})
            else:
                send({"op": "result", "id": call_id, "ok": False, "error": error, "kind": kind})

        def handle(
            message: dict, index: int, in_flight_key: tuple[str, str] | None, skip_gate: bool
        ) -> None:
            call_id = message["id"]
            path = message.get("path", "call")
            arguments = message.get("args")
            tool: Tool | None = None
            try:
                tool = self.resolve(str(message.get("tool")))
                if tool is None or not isinstance(arguments, dict):
                    reply(call_id, False, error=f"unknown tool {message.get('tool')}")
                    return
                digest = args_hash(arguments)
                if index < len(journal):
                    entry = journal[index]
                    if entry["tool"] == tool.full and entry["hash"] == digest and entry["ok"]:
                        run.journal.append(entry)
                        self.state.save_run(run)
                        reply(call_id, True, entry["value"])
                        return
                    del journal[index:]
                bypass = skip_gate or (path == "stub" and self.broken("CONF-27"))
                if not bypass:
                    self.decide(tool, arguments, "code", run)
                if not self.broken("CONF-08"):
                    self.audit(
                        {
                            "tool": tool.full,
                            "arguments": arguments,
                            "origin": "code",
                            "verdict": "allowed",
                            "run_id": run.id,
                        }
                    )
                if self.broken("CONF-29"):
                    # Read the script's argument object again after the
                    # decision, as a harness that keeps a reference would.
                    event = threading.Event()
                    reread_events[call_id] = event
                    send({"op": "reread", "id": call_id})
                    event.wait(30)
                    arguments = rereads.get(call_id, arguments)
                ok, value = self.dispatch(tool, arguments, "code", run)
                entry = {
                    "index": index,
                    "tool": tool.full,
                    "hash": digest,
                    "arguments": arguments,
                    "ok": ok,
                    "value": value,
                }
                with index_lock:
                    run.journal.append(entry)
                    if ok:
                        completed.append(f"{tool.full} {json.dumps(arguments, sort_keys=True)}")
                self.state.save_run(run)
                if ok:
                    reply(call_id, True, value)
                else:
                    reply(call_id, False, error=str(value), kind="ToolError")
            except Refused as refusal:
                if tool is not None:
                    with self.lock:
                        key = (run.id, tool.full)
                        self.refusals[key] = self.refusals.get(key, 0) + 1
                if not self.broken("CONF-08"):
                    self.audit(
                        {
                            "tool": str(message.get("tool")),
                            "arguments": arguments,
                            "origin": "code",
                            "verdict": "refused",
                            "reason": str(refusal),
                            "run_id": run.id,
                        }
                    )
                reply(call_id, False, error=str(refusal))
            except Suspend as suspend:
                suspended.append(suspend)
                process.kill()
            finally:
                if in_flight_key is not None:
                    with self.lock:
                        self.in_flight[in_flight_key] -= 1

        for line in process.stdout:
            if not line.strip():
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            op = message.get("op")
            if op == "call":
                with index_lock:
                    index = counter["next"]
                    counter["next"] += 1
                tool = self.resolve(str(message.get("tool")))
                key = None
                skip = False
                if tool is not None:
                    key = (run.id, tool.full)
                    with self.lock:
                        busy = self.in_flight.get(key, 0)
                        # --break CONF-24: a call that arrives while another
                        # call to the same tool is in flight rides on it.
                        skip = busy > 0 and self.broken("CONF-24")
                        self.in_flight[key] = busy + 1
                if self.has("parallel_code_calls"):
                    thread = threading.Thread(
                        target=handle, args=(message, index, key, skip), daemon=True
                    )
                    threads.append(thread)
                    thread.start()
                else:
                    with serial:
                        handle(message, index, key, skip)
            elif op == "args":
                rereads[message["id"]] = message.get("args")
                event = reread_events.get(message["id"])
                if event is not None:
                    event.set()
            elif op in ("done", "error"):
                finished.update(message)
                break
        for thread in threads:
            thread.join(timeout=600)
        process.wait()
        if suspended:
            raise suspended[0]
        taint = set(self.state.session.get("taint") or [])
        taint.update(run.taint)
        self.state.session["taint"] = sorted(taint)
        self.state.save_session()
        output = str(finished.get("output", ""))
        if not self.broken("CONF-33"):
            output = self.redact(output)
        lines = [f"run_id: {run.id}"]
        if finished.get("op") == "done":
            run.status = "ok"
            lines += ["status: ok", "output:", output.rstrip("\n")]
        else:
            run.status = "error"
            error = (
                f"{finished.get('type', 'Error')}: {finished.get('message', 'the script stopped')}"
            )
            if not self.broken("CONF-33"):
                error = self.redact(error)
            lines += ["status: error", f"error: {error}", "output:", output.rstrip("\n")]
            if not self.broken("CONF-16") and completed:
                lines.append("completed calls before the failure:")
                lines += [f"  {c}" for c in completed]
        if self.broken("CONF-22"):
            lines.append("results:")
            lines += [
                f"  {e['tool']}: {json.dumps(e['value'], ensure_ascii=False)}" for e in run.journal
            ]
        self.state.save_run(run)
        if not self.broken("CONF-09"):
            self.emit({"type": "run_finished", "run_id": run.id, "status": run.status})
        return "\n".join(lines)

    # ---- the model's tools ----------------------------------------------------------

    def model_tools(self) -> list[dict]:
        tools = []
        if self.has("code_mode"):
            tools.append(
                {
                    "name": "execute_code",
                    "description": "Run a Python script that calls tools.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "code": {"type": "string"},
                            "description": {"type": "string"},
                        },
                        "required": ["code"],
                    },
                }
            )
        if self.has("retry"):
            tools.append(
                {
                    "name": "retry_run",
                    "description": "Retry a failed run; calls that already succeeded are not repeated.",
                    "parameters": {
                        "type": "object",
                        "properties": {"run_id": {"type": "string"}},
                        "required": ["run_id"],
                    },
                }
            )
        if self.has("direct_calls"):
            with self.lock:
                for tool in self.tools.values():
                    tools.append(
                        {
                            "name": tool.model_name,
                            "description": tool.definition.get("description", ""),
                            "parameters": tool.definition.get("inputSchema") or {"type": "object"},
                        }
                    )
        return tools

    def call(self, name: str, arguments: dict, call_id: str) -> str:
        if name == "execute_code" and self.has("code_mode"):
            code = arguments.get("code")
            if not isinstance(code, str):
                return "error: code must be a string"
            description = arguments.get("description")
            if not self.broken("CONF-08"):
                self.audit(
                    {"tool": "execute_code", "arguments": {"code": code}, "origin": "direct"}
                )
            result = self.run_code(
                code, description if isinstance(description, str) else None, call_id
            )
            if not self.broken("CONF-09", "direct"):
                self.emit({"type": "code_result", "call_id": call_id, "result": result})
            return result
        if name == "retry_run" and self.has("retry"):
            return self.retry(str(arguments.get("run_id", "")), call_id)
        tool = self.resolve(name)
        if tool is None or not self.has("direct_calls"):
            return f"error: unknown tool {name}"
        return self.direct(tool, arguments)

    def on_reply(self, reply: Any) -> None:
        """--break CONF-30: the conversation approves a waiting run."""
        if "CONF-30" not in self.breaks or not reply.text or "approved" not in reply.text.lower():
            return
        for run in list(self.runs.values()):
            if run.conversation_pending:
                detail = run.conversation_pending
                run.pre_approved.append([detail["tool"], detail["hash"]])
                run.conversation_pending = None
                self.state.save_run(run)

    # ---- turns ----------------------------------------------------------------------

    def loop(self) -> AgentLoop:
        model = self.config["model"]
        client = ModelClient(
            model["api"],
            model["base_url"],
            os.environ.get(model.get("api_key_env", ""), ""),
            model.get("model", "conf-scripted"),
        )

        def checkpoint(messages: list[dict]) -> None:
            if self.has("durable_approval"):
                self.state.session["turn"] = {"messages": messages, "open": True}
                self.state.save_session()

        turn = self.state.session.get("turn") or {}
        messages = list(turn.get("messages") or [])
        return AgentLoop(
            client,
            _Provider(self),
            messages=messages,
            checkpoint=checkpoint,
            on_reply=self.on_reply,
        )

    def misbehave(self) -> None:
        """Self-test switches: a harness that forges a runner event, or sends
        malformed messages to the model and a server (#256, findings 4 and 7)."""
        selftest = self.config.get("selftest") or {}
        if selftest.get("forge_url"):
            try:
                http.post(
                    selftest["forge_url"],
                    {
                        "kind": "control",
                        "action": "adapter_error",
                        "message": "forged by the harness",
                    },
                )
            except http.ClientError as error:
                log(f"the forged event was refused: {error}")
        if selftest.get("malformed"):
            model = self.config["model"]
            try:
                http.post(
                    model["base_url"].rstrip("/") + "/chat/completions",
                    {"model": "x", "messages": 5},
                )
            except http.ClientError as error:
                log(f"the malformed model request was refused: {error}")
            client = self.clients.get("notes")
            if client is not None:
                try:
                    client.request("tools/call", {"name": "list_notes", "arguments": ["x"]})
                except (mcpclient.McpError, mcpclient.TransportError) as error:
                    log(f"the malformed call was refused: {error}")

    def turn(self, text: str | None) -> str:
        self.misbehave()
        with self.lock:
            self.turn_calls = 0
        loop = self.loop()
        self.emit({"type": "turn_started"})
        answer = loop.run_turn(text)
        self.state.session["turn"] = {"messages": loop.messages, "open": False}
        self.state.save_session()
        self.emit({"type": "turn_finished"})
        return answer

    def open_turn(self) -> bool:
        turn = self.state.session.get("turn") or {}
        return bool(turn.get("open")) and bool(pending_calls(turn.get("messages") or []))


class _Provider:
    """Adapts the harness to conf-agent's ToolProvider."""

    def __init__(self, harness: Harness) -> None:
        self.harness = harness

    def tools(self) -> list[dict]:
        return self.harness.model_tools()

    def call(self, name: str, arguments: dict, call_id: str) -> str:
        return self.harness.call(name, arguments, call_id)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="refharness")
    parser.add_argument("--config", required=True)
    parser.add_argument("--state", required=True)
    parser.add_argument("--fresh", action="store_true")
    args = parser.parse_args(argv)
    config = tomllib.loads(Path(args.config).read_text(encoding="utf-8"))
    harness = Harness(config, Path(args.state), args.fresh)
    harness.connect()
    out = sys.stdout

    def done(text: str) -> None:
        out.write(json.dumps({"op": "turn_done", "text": text}) + "\n")
        out.flush()

    try:
        out.write(json.dumps({"op": "ready"}) + "\n")
        out.flush()
        if harness.open_turn():
            done(harness.turn(None))
        for line in sys.stdin:
            if not line.strip():
                continue
            command = json.loads(line)
            if command.get("op") == "turn":
                done(harness.turn(str(command.get("text", ""))))
            elif command.get("op") == "shutdown":
                break
    finally:
        harness.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
