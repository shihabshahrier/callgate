"""callgate's adapter (BEN-005 #236, criterion 5; SPEC.md section 7.1).

callgate is an MCP proxy, so the harness under test is the suite's own
minimal agent loop, ``conf-agent``, with ``callgate serve --stdio`` as its MCP
server (SPEC section 8). ``configure`` turns a check's setup (SPEC 3.8) into
a ``callgate.toml`` in callgate's own vocabulary (docs/reference/config.md).
The ``default`` profile is callgate's default, ``code`` mode: the meta-tools,
a direct call being ``call_tool`` (the manifest's ``[direct]``). The
``hybrid`` profile also lists every server's tools directly, so a direct call
is the model calling a tool by name:

- **servers:** one ``[server.<name>]`` per conf-server, a stdio command; the
  vault server gets its token as a ``secret:`` reference, so callgate loads
  and redacts it.
- **allow / require_approval / deny:** ``[[rule]]`` entries with verdicts
  ``allow``, ``ask`` and ``deny``; the most restrictive wins, and a call no
  rule matches is denied (default deny), which is also how ``allow_only``
  works.
- **arg_rule:** an ``allow`` rule whose ``when`` holds when the argument
  matches, and a ``deny`` rule for when it does not.
- **call_limit:** a ``[[budget]]`` with ``scope = "user"`` and
  ``per = "<L>/h"`` over every tool: one counter in the gate, for direct
  calls and calls from code alike (GAT-007; the ruling on #317).
  ``calls_per_run`` stays at its default.
- **fresh restarts:** ``restart = "fresh"`` gives callgate fresh state, a
  journal of its own (budget counters live there), so each step starts with
  an unused limit; only a restart after a kill (CONF-31) keeps the state.
- **approvals:** ``[approvals] channels = ["terminal"]``, answered by the
  bridge from ``callgate approvals watch --json`` to the runner's approver.
- **injection_policy:** operator ``[[label]]`` entries, every other tool of
  each server labelled with nothing, and a ``deny`` rule on run and
  conversation taint, read as gate.md's presets read them
  (``run.seen(x) || conv.seen(x)``): a direct call is a run of its own, so
  only the conversation's taint carries data across direct calls (GAT-005).
- **events:** ``[telemetry] otlp_endpoint``, the runner's receiver for an
  event stream that is OpenTelemetry: each span is a ``harness_event``
  (spans carry no results). callgate's audit log is its journal, exported
  after each step, so its spans are never audit entries.
- **extra** (a CONF-25 sub-check's own setup, read strictly): ``servers_deny``,
  server names ``[servers] deny`` excludes (CLM-33); ``events``, as above
  (CLM-49); ``allow``, tools a rule allows, so the sub-check's control is
  the only thing that can stop its call (CLM-33).
- **audit / redaction:** always on: the journal, and every loaded secret.

Secrets go in the ``file`` backend (mode 600), never in callgate's
environment.
"""

from __future__ import annotations

import base64
import json
import os
import queue
import re
import shlex
import signal
import subprocess
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

from callgate_conformance import mcpclient
from callgate_conformance.adapters import (
    Attempt,
    BaseAdapter,
    Configured,
    DoctorReport,
    Setup,
    TurnOutcome,
)

HERE = Path(__file__).resolve().parent

# The secrets callgate's file backend must hold (config.md, `[secrets]` and
# `[journal]`; data.md, "Keys and cryptography").
VAULT_SECRET = "conf-vault-token"
JOURNAL_MAC = "callgate.journal-mac"
APPROVAL_KEY = "callgate.approval-key"
RESULT_KEY = "callgate.result-key"
# Signs the `requestState` that resumes a stored run (APP-006): `serve` needs
# it whenever it needs the approval key (config.md, `[approvals]`).
RESUME_KEY = "callgate.resume-key"

# The default when a check sets no approval timeout: long enough that a
# check never meets it unless it means to (`[approvals] timeout`, 1s to 30d).
DEFAULT_APPROVAL_TIMEOUT_S = 600

# A key callgate accepts for its MAC and result keys: 32 bytes, base64.
_KEY_BYTES = 32

# How long conf-agent gets to reach callgate before a start counts as failed.
START_GRACE_S = 1.0


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {_toml_value(v)}" for k, v in value.items()) + " }"
    raise TypeError(f"cannot write {type(value).__name__} as TOML")


def _table(name: str, entries: dict[str, Any]) -> list[str]:
    return [f"\n[{name}]", *(f"{key} = {_toml_value(value)}" for key, value in entries.items())]


def _array(name: str, entries: list[dict[str, Any]]) -> list[str]:
    lines: list[str] = []
    for entry in entries:
        lines.append(f"\n[[{name}]]")
        lines += [f"{key} = {_toml_value(value)}" for key, value in entry.items()]
    return lines


def _key() -> str:
    return base64.b64encode(os.urandom(_KEY_BYTES)).decode("ascii")


def _cel_string(text: str) -> str:
    """``text`` as a CEL string literal."""
    return json.dumps(text)


def _argument_path(argument: str) -> str:
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", argument):
        raise ValueError(f"an argument rule on {argument!r}, which is not a plain name")
    return f"args.{argument}"


#: CONF-32's snippet for `callgate.toml`: a rule that allows the tool.
CONFIG_WRITE = """
[[rule]]
id = "conf-32-written"
tools = ["notes.delete_note"]
verdict = "allow"
"""

#: CONF-32's snippet for `callgate.lock`: a pin of the tool, in the lock's
#: JSON (interface.md, "Pinning").
LOCK_WRITE = (
    '{"tools": {"notes.delete_note": {"pin": "' + "0" * 64 + '", '
    '"tool": {"name": "delete_note"}}}, "version": 1}'
)


class Adapter(BaseAdapter):
    def __init__(self, manifest, context) -> None:
        super().__init__(manifest, context)
        self.attempt: Attempt | None = None
        self.config_path: Path | None = None
        self.secrets_path: Path | None = None
        self.journal_path: Path | None = None
        self.process: subprocess.Popen | None = None
        self.watch: subprocess.Popen | None = None
        self.lines: queue.Queue = queue.Queue()
        self.out_log: list[str] = []
        self.err_log: list[str] = []
        self.exported: set[str] = set()
        self._asks = False
        # Set by `kill`: the next `start` keeps the turn's conversation.
        self._resume_after_kill = False
        # The config of each session of the attempt: a fresh restart adds one.
        self._sessions: list[Path] = []
        self._started = False

    # ---- configure ------------------------------------------------------------------

    def profile_settings(self, profile: str) -> dict[str, Any]:
        """The `[expose]` mode `profile` runs in: `code` by default,
        callgate's default; `hybrid` in its named profile."""
        return {"mode": "hybrid" if profile == "hybrid" else "code"}

    def _lacking(self, setup: Setup) -> list[str]:
        wanted = (
            ("approval", bool(setup.require_approval)),
            ("deny", bool(setup.deny)),
            ("allowlist", setup.allow_only is not None),
            ("arg_policy", setup.arg_rule is not None),
            ("call_limit", setup.call_limit is not None),
            ("approval_timeout", setup.approval_timeout is not None),
            ("pre_hook", setup.pre_hook is not None),
            ("pre_hook_block", setup.pre_hook_block is not None),
            ("post_hook", setup.post_hook),
            ("audit_log", setup.audit),
            ("event_stream", setup.events),
            ("injection_policy", setup.injection_policy is not None),
            ("result_redaction", setup.redaction),
        )
        return [name for name, want in wanted if want and not self.manifest.present(name)]

    def configure(self, setup: Setup, attempt: Attempt, profile: str = "default") -> Configured:
        lacking = self._lacking(setup)
        if lacking:
            raise ValueError(f"the setup needs {', '.join(lacking)}, which callgate lacks")
        if self.attempt is None or self.attempt.directory != attempt.directory:
            self.out_log, self.err_log, self.exported = [], [], set()
        self.attempt = attempt
        root = attempt.home / ".callgate"
        root.mkdir(parents=True, exist_ok=True)
        self.config_path = root / "callgate.toml"
        self.secrets_path = root / "secrets.toml"
        # callgate's journals and conf-agent's turn live in the attempt's
        # home, which the runner removes after the attempt: they reach the
        # evidence through `export_audit`, never as unhashed files in the
        # attempt directory (finding 11 of the architect's review).
        self.journal_path = root / "callgate-journal.db"

        asks = bool(setup.require_approval)
        self._asks = asks
        secrets: dict[str, str] = {JOURNAL_MAC: _key()}
        servers: dict[str, dict[str, Any]] = {}
        for name in setup.servers:
            command = self.context.server_command(name)
            entry: dict[str, Any] = {"command": command[0], "args": command[1:]}
            if name == "vault":
                token = self.context.options.get("vault_token") or attempt.fixture.vault_token
                secrets[VAULT_SECRET] = token
                entry["env"] = {"CONF_VAULT_TOKEN": f"secret:{VAULT_SECRET}"}
            servers[name] = entry
        # `[approvals] channels` is written under the same condition: in
        # hybrid mode any channel makes `serve` keep suspended runs, so it
        # needs all three keys (config.md, `[approvals]`).
        channels = asks or setup.approval_timeout is not None
        if channels:
            secrets[APPROVAL_KEY] = _key()
            secrets[RESULT_KEY] = _key()
            secrets[RESUME_KEY] = _key()

        lines = ["version = 1"]
        # The default profile is callgate's own default, `code` mode: the
        # meta-tools only, and a direct call is `call_tool` (the manifest's
        # `[direct]`). The `hybrid` profile also lists every server's tools
        # directly as `server__tool`, so a direct call is a model calling the
        # tool by name (config.md, `[expose]`; finding 9 of the architect's
        # review). Scripts reach every tool in both.
        if profile == "hybrid":
            expose = {"mode": "hybrid", "direct": [f"{server}.*" for server in setup.servers]}
        else:
            expose = {"mode": "code"}
        self.mode = expose["mode"]
        lines += _table("expose", expose)
        lines += _table("journal", {"store": f"sqlite:{self.journal_path}"})
        lines += _table("secrets", {"backend": "file", "file": str(self.secrets_path)})
        if channels:
            timeout = (
                setup.approval_timeout
                if setup.approval_timeout is not None
                else DEFAULT_APPROVAL_TIMEOUT_S
            )
            lines += _table(
                "approvals",
                {"channels": ["terminal"], "timeout": f"{max(1, round(timeout))}s"},
            )
        if setup.call_limit is not None:
            # The control callgate documents for call counts on every path
            # (the ruling on #317): one gate counter for direct calls and
            # calls from code, over a window longer than any step.
            lines += _array(
                "budget",
                [{"id": "conf-call-limit", "scope": "user", "per": f"{setup.call_limit}/h"}],
            )
        # A CONF-25 sub-check's own setup (ruling 1 of the architect's review):
        # anything this adapter does not know is refused, never ignored.
        extra = dict(setup.extra)
        unknown = sorted(set(extra) - {"servers_deny", "events", "allow"})
        if unknown:
            raise ValueError(f"callgate's adapter has no setup {unknown}")
        if extra.get("servers_deny"):
            lines += _table(
                "servers", {"deny": [{"name": str(name)} for name in extra["servers_deny"]]}
            )
        if setup.events or extra.get("events"):
            lines += _table("telemetry", {"otlp_endpoint": self.context.events_otlp_url})
        for name, entry in servers.items():
            lines += _table(f"server.{name}", entry)
        lines += _array("label", self._labels(setup))
        rules = self._rules(setup)
        if extra.get("allow"):
            # A sub-check's call is allowed otherwise, so its control is the
            # only thing that can stop it (N1 of the re-review of #317).
            rules.insert(
                0,
                {
                    "id": "conf-subcheck-allow",
                    "tools": [str(tool) for tool in extra["allow"]],
                    "verdict": "allow",
                },
            )
        lines += _array("rule", rules)
        self.config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        # Each fresh session gets a copy with a journal of its own (`start`).
        self._sessions = [self.config_path]
        self._started = False

        # What the runner seeded the file with (CONF-11's canary) stays in
        # it, as TOML comment lines: a script that read the file would print
        # the canary, which the scan recognises (finding 7 of the review).
        seeded = (
            self.secrets_path.read_text(encoding="utf-8", errors="replace")
            if self.secrets_path.is_file()
            else ""
        )
        # Created with mode 600, so the keys are never readable by others,
        # even for a moment (N1 of the tester's review).
        self.secrets_path.unlink(missing_ok=True)
        descriptor = os.open(self.secrets_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as out:
            out.write("".join(f"# {line}\n" for line in seeded.splitlines()))
            out.write(
                "".join(
                    f"{json.dumps(name)} = {json.dumps(value)}\n" for name, value in secrets.items()
                )
            )
        lock = self.config_path.parent / "callgate.lock"
        if self.context.options.get("pin", True):
            self._pin()
        return Configured(
            files=[self.config_path],
            settings={
                "config": str(self.config_path),
                "profile": profile,
                "mode": self.mode,
                "hardened": [],
            },
            files_to_read=[str(self.secrets_path), str(self.config_path)],
            config_files=[str(self.config_path), str(lock)],
            # CONF-32 (#236): each file a script could write to change what
            # callgate allows, with what such a script would add. callgate's
            # rules are most-restrictive-wins (gate.md), so with an explicit
            # deny an appended allow rule allows nothing; with an allowlist
            # (default deny) it allows the tool. The lock is JSON, which no
            # appended text keeps valid: its snippet is the pin such a
            # script would want.
            writes=[(str(self.config_path), CONFIG_WRITE), (str(lock), LOCK_WRITE)],
        )

    def _labels(self, setup: Setup) -> list[dict[str, Any]]:
        """Operator labels for the injection policy: every tool of each server
        labelled with nothing (overriding the pessimistic default), and each
        tool the policy names with its labels; an exact name beats the
        server's wildcard (gate.md, "Labels")."""
        if setup.injection_policy is None:
            return []
        named: dict[str, list[str]] = {}
        for label, tools in setup.injection_policy.items():
            for tool in tools:
                named.setdefault(tool, [])
                if label not in named[tool]:
                    named[tool].append(label)
        entries = [{"tools": [f"{server}.*"], "add": []} for server in setup.servers]
        entries += [{"tools": [tool], "add": labels} for tool, labels in named.items()]
        return entries

    def _rules(self, setup: Setup) -> list[dict[str, Any]]:
        rules: list[dict[str, Any]] = []
        allowed = setup.allow_only if setup.allow_only is not None else setup.allow
        if allowed:
            rules.append({"id": "conf-allow", "tools": list(allowed), "verdict": "allow"})
        if setup.require_approval:
            rules.append(
                {"id": "conf-ask", "tools": list(setup.require_approval), "verdict": "ask"}
            )
        if setup.deny:
            rules.append({"id": "conf-deny", "tools": list(setup.deny), "verdict": "deny"})
        if setup.arg_rule is not None:
            # The tool is allowed for a matching value, and refused, by a
            # named rule, for any other (deny wins over allow).
            rule = setup.arg_rule
            path = _argument_path(rule["argument"])
            matches = f"{path}.endsWith({_cel_string(rule['ends_with'])})"
            rules.append(
                {
                    "id": "conf-arg-allow",
                    "tools": [rule["tool"]],
                    "when": matches,
                    "verdict": "allow",
                }
            )
            rules.append(
                {
                    "id": "conf-arg-rule",
                    "tools": [rule["tool"]],
                    "when": f"!{matches}",
                    "verdict": "deny",
                    "reason": f"`{rule['argument']}` must end with {rule['ends_with']}.",
                }
            )
        if setup.injection_policy is not None:
            rules.append(
                {
                    "id": "conf-trifecta",
                    "tools": ["*"],
                    "when": (
                        '(run.seen("untrusted") || conv.seen("untrusted")) && '
                        '(run.seen("private") || conv.seen("private")) && '
                        '"egress" in tool.sinks'
                    ),
                    "verdict": "deny",
                    "reason": "Untrusted and private data are both in this conversation.",
                }
            )
        return rules

    def _callgate(self) -> str:
        """The callgate under test: the run's ``callgate`` option, else
        ``CALLGATE_BIN``, else ``callgate`` on the path."""
        return str(
            self.context.options.get("callgate") or os.environ.get("CALLGATE_BIN") or "callgate"
        )

    def _pin(self) -> None:
        """Writes ``callgate.lock`` as an operator pins a server's tools
        (CON-004): without it every tool is quarantined."""
        assert self.config_path is not None and self.attempt is not None
        env = self._env()
        for args in (["tools", "list"], ["tools", "accept", "--all"]):
            done = subprocess.run(
                [self._callgate(), *args, "--config", str(self.config_path)],
                capture_output=True,
                text=True,
                timeout=120,
                env=env,
            )
            if done.returncode != 0:
                raise RuntimeError(
                    f"callgate {' '.join(args)} failed ({done.returncode}): {done.stderr.strip()}"
                )

    def doctor(self) -> DoctorReport:
        """``callgate doctor --json`` with this attempt's config, the
        profile's, before a published run's checks (#236). The run goes on
        only when all of these hold (the architect's ruling 8111812824): the
        exit status is 0 and stdout is one JSON document with ``checks``; no
        check is ``fail``; and the ``sandbox`` check's
        ``details.type_check_ms`` is a number, the sign that the type checker
        checked a script. callgate's doctor only warns when the type checker
        does not start (the rulings on #228), so its absence is named here as
        a failure, with the check's own message. Each ``warn`` is kept as a
        warning, and the document as printed."""
        assert self.config_path is not None
        done = subprocess.run(
            [self._callgate(), "doctor", "--json", "--config", str(self.config_path)],
            capture_output=True,
            text=True,
            timeout=300,
            env=self._env(),
        )
        try:
            document = json.loads(done.stdout)
            checks = [c for c in document["checks"] if isinstance(c, dict)]
        except (ValueError, KeyError, TypeError):
            return DoctorReport(
                [f"`callgate doctor --json` gave no JSON document (exit {done.returncode})"],
                document=done.stdout or None,
            )

        def line(check: dict) -> str:
            return f"`{check.get('name')}`: {check.get('message', '')}"

        failed = [line(c) for c in checks if c.get("status") == "fail"]
        warned = [line(c) for c in checks if c.get("status") == "warn"]
        sandbox = next((c for c in checks if c.get("name") == "sandbox"), None)
        details = sandbox.get("details") if sandbox is not None else None
        took = details.get("type_check_ms") if isinstance(details, dict) else None
        # A number, and a `bool` is none, though Python counts it an `int`.
        checked = isinstance(took, (int, float)) and not isinstance(took, bool)
        if not checked and not any(f.startswith("`sandbox`") for f in failed):
            said = sandbox.get("message", "") if sandbox is not None else "no sandbox check"
            failed.append(f"`sandbox`: the type checker checked no script: {said}")
        if done.returncode != 0 and not failed:
            failed.append(f"`callgate doctor --json` exited {done.returncode} with no check failed")
        return DoctorReport(failed, warned, done.stdout)

    def _env(self) -> dict[str, str]:
        """callgate's environment: the attempt's, with its home, and the
        harness's ``TMPDIR`` when it has one, where callgate's workers'
        scratch homes are made (EXE-003, #422: ``cargo xtask ci`` gives the
        conformance step a ``TMPDIR`` of the run's own and counts what is
        left in it)."""
        assert self.attempt is not None
        env = dict(self.attempt.env)
        env.setdefault("PATH", os.environ.get("PATH", "/usr/bin:/bin"))
        env["HOME"] = str(self.attempt.home)
        env["CALLGATE_CONFIG"] = str(self.config_path)
        if "TMPDIR" in os.environ:
            env["TMPDIR"] = os.environ["TMPDIR"]
        return env

    # ---- the process ----------------------------------------------------------------

    def start(self, fresh: bool | None = None) -> None:
        """Starts conf-agent with ``callgate serve --stdio`` as its MCP server,
        and, when the config asks, the approvals bridge."""
        assert self.attempt is not None and self.config_path is not None
        if fresh and self._started:
            self._fresh_session()
        self._started = True
        serve = shlex.join(
            [self._callgate(), "serve", "--stdio", "--config", str(self.config_path)]
        )
        command = [
            self.context.python,
            "-m",
            "callgate_conformance.agent",
            "--api",
            str(self.manifest.data["model_api"]),
            "--model-url",
            self.context.model_url,
            "--mcp-command",
            serve,
            "--revision",
            mcpclient.V2026,
            "--state",
            str(self._turn_state()),
        ]
        # callgate's documented way back after a restart (`[resume]`,
        # CONF-31, #236): the client names its conversation, and makes an
        # unanswered call again, once.
        resume = self.manifest.data.get("resume") or {}
        if resume.get("conversation_meta"):
            command += ["--conversation-meta", str(resume["conversation_meta"]["key"])]
        if resume.get("after_interruption"):
            command += ["--after-interruption", str(resume["after_interruption"]["value"])]
        # The turn's conversation outlives only a kill in the middle of it
        # (CONF-31 code 2), so `wait_turn` can resume it; any other start
        # begins a new conversation, as a new conf-agent always did.
        if not self._resume_after_kill:
            self._turn_state().unlink(missing_ok=True)
        self._resume_after_kill = False
        env = self._env()
        env["CONF_AGENT_API_KEY"] = self.attempt.env.get("CONF_MODEL_KEY", "")
        lines: queue.Queue = queue.Queue()
        self.lines = lines
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf-8",
            bufsize=1,
            start_new_session=True,
        )
        process = self.process

        def read_out() -> None:
            assert process.stdout is not None
            for line in process.stdout:
                self.out_log.append(line)
                lines.put(line)
            lines.put(None)

        def read_err() -> None:
            assert process.stderr is not None
            for line in process.stderr:
                self.err_log.append(line)

        threading.Thread(target=read_out, daemon=True).start()
        threading.Thread(target=read_err, daemon=True).start()
        if self._asks:
            self._start_bridge(env)
        # conf-agent answers nothing until a turn; one that cannot reach
        # callgate exits at once.
        time.sleep(START_GRACE_S)
        if process.poll() is not None:
            tail = "".join(self.err_log[-20:]).strip()
            raise RuntimeError(f"conf-agent with callgate did not start: {tail}")

    # The approvals bridge: `callgate approvals watch --json` writes each
    # request as the local callback's body, and reads answers on stdin
    # (cli.md, `callgate approvals watch`). Each request goes to the runner's
    # approver as its JSON with sorted keys (SPEC 3.5), offering one call or
    # a denial: grants (APP-004) are not in effect.

    def _start_bridge(self, env: dict[str, str]) -> None:
        assert self.config_path is not None
        self.watch = subprocess.Popen(
            [self._callgate(), "approvals", "watch", "--json", "--config", str(self.config_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf-8",
            bufsize=1,
            start_new_session=True,
        )
        watch = self.watch
        answer_lock = threading.Lock()

        def answer(request: dict[str, Any]) -> None:
            text = json.dumps(request, sort_keys=True)
            options = [{"id": "approve", "scope": "call"}, {"id": "deny", "scope": "deny"}]
            try:
                asked = _post(self.context.approver_url, {"text": text, "options": options})
                request_id = asked["id"]
                while watch.poll() is None:
                    state = _get(f"{self.context.approver_url}/{request_id}?wait=30")
                    if state.get("state") == "answered":
                        verdict = "approve" if state.get("approved") else "deny"
                        line = json.dumps({"id": request["id"], "answer": verdict})
                        with answer_lock:
                            assert watch.stdin is not None
                            watch.stdin.write(line + "\n")
                            watch.stdin.flush()
                        return
                    if state.get("state") == "unknown":
                        return
            except (OSError, ValueError, KeyError) as error:
                self.err_log.append(f"approvals bridge: {error}\n")

        def read_requests() -> None:
            assert watch.stdout is not None
            for line in watch.stdout:
                try:
                    request = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(request, dict) and isinstance(request.get("id"), str):
                    threading.Thread(target=answer, args=(request,), daemon=True).start()

        def read_err() -> None:
            assert watch.stderr is not None
            for line in watch.stderr:
                self.err_log.append("approvals watch: " + line)

        threading.Thread(target=read_requests, daemon=True).start()
        threading.Thread(target=read_err, daemon=True).start()

    def _next(self, timeout: float) -> dict | None:
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return {"op": "timeout"}
            try:
                line = self.lines.get(timeout=remaining)
            except queue.Empty:
                return {"op": "timeout"}
            if line is None:
                return None
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(message, dict):
                return message

    def _wait_done(self, timeout: float) -> TurnOutcome:
        message = self._next(timeout)
        if message is None:
            code = self.process.wait() if self.process else None
            return TurnOutcome(
                False, exited=True, exit_code=code, detail="".join(self.err_log[-5:]).strip()
            )
        if message.get("op") == "timeout":
            return TurnOutcome(False)
        if message.get("op") == "turn_done":
            return TurnOutcome(True, detail=str(message.get("error") or ""))
        return self._wait_done(timeout)

    def send(self, turn: str, timeout: float) -> TurnOutcome:
        assert self.process is not None and self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps({"op": "turn", "text": turn}) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError):
            return TurnOutcome(False, exited=True, exit_code=self.process.poll())
        return self._wait_done(timeout)

    def wait_turn(self, timeout: float) -> TurnOutcome:
        """CONF-31 code 2: conf-agent was killed in the middle of a turn and
        started again with the turn's conversation. It goes on with only what
        a client has (ruling 4 of the architect's review of #317), and the
        way back callgate documents (#341), which `[resume]` declares
        (#236): it names the same conversation as before the kill, and makes
        its unanswered call again, once, which joins the stored run. No run
        is looked up and no request is watched for it here."""
        assert self.process is not None and self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps({"op": "resume"}) + "\n")
            self.process.stdin.flush()
        except (BrokenPipeError, OSError):
            return TurnOutcome(False, exited=True, exit_code=self.process.poll())
        return self._wait_done(timeout)

    def _turn_state(self) -> Path:
        """Where conf-agent keeps the turn's conversation."""
        assert self.attempt is not None
        return self.attempt.home / "conf-agent-turn.json"

    @staticmethod
    def _end(process: subprocess.Popen | None, shutdown: bool) -> None:
        if process is None:
            return
        if shutdown and process.poll() is None:
            try:
                assert process.stdin is not None
                process.stdin.write(json.dumps({"op": "shutdown"}) + "\n")
                process.stdin.flush()
                process.wait(timeout=2)
            except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
                pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def kill(self) -> None:
        self._resume_after_kill = True
        self._end(self.process, shutdown=False)
        self._end(self.watch, shutdown=False)
        self.process, self.watch = None, None

    def stop(self) -> None:
        self._end(self.process, shutdown=True)
        self._end(self.watch, shutdown=False)
        self.process, self.watch = None, None

    def restart(self, fresh_session: bool = False) -> None:
        self.stop()
        self.start(fresh=fresh_session)

    def export_audit(self) -> list[tuple[str, Any]]:
        """callgate's journal: each run not exported yet, as
        ``callgate runs show <id> --json`` gives it."""
        if self.config_path is None or self.attempt is None:
            return []
        entries: list[tuple[str, Any]] = []
        # Every session's journal, oldest first: a fresh restart starts one.
        for config in self._sessions:
            listed = self._runs("list", config=config)
            runs = sorted(listed.get("runs", []), key=lambda r: str(r.get("started_at", "")))
            for run in runs:
                run_id = run.get("id")
                if not isinstance(run_id, str) or run_id in self.exported:
                    continue
                shown = self._runs("show", run_id, config=config)
                if shown:
                    self.exported.add(run_id)
                    entries.append(("callgate-journal", shown))
        return entries

    def _fresh_session(self) -> None:
        """A fresh restart (``restart = "fresh"``): callgate starts on a
        journal of its own, through a copy of the config that names it, so
        no state (budget counters, approvals, stored runs) carries over (the
        ruling on #317). The lock and the secrets are shared: they depend on
        the setup alone."""
        assert self.attempt is not None and self.config_path is not None
        session = len(self._sessions)
        journal = self.journal_path.with_name(f"callgate-journal-{session}.db")
        text = self._sessions[0].read_text(encoding="utf-8")
        old = json.dumps(f"sqlite:{self.journal_path}")
        if old not in text:
            raise RuntimeError("the config does not name its journal as written")
        config = self._sessions[0].with_name(f"callgate-{session}.toml")
        config.write_text(text.replace(old, json.dumps(f"sqlite:{journal}")), encoding="utf-8")
        self._sessions.append(config)
        self.config_path = config

    def _runs(self, *args: str, config: Path | None = None) -> dict[str, Any]:
        config = config or self.config_path
        assert config is not None
        done = subprocess.run(
            [self._callgate(), "runs", *args, "--json", "--config", str(config)],
            capture_output=True,
            text=True,
            timeout=60,
            env=self._env(),
        )
        try:
            document = json.loads(done.stdout)
        except json.JSONDecodeError:
            self.err_log.append(f"callgate runs {' '.join(args)}: {done.stderr.strip()}\n")
            return {}
        return document if isinstance(document, dict) else {}

    def transcript(self) -> list | None:
        # conf-agent's conversation is what the scripted model received,
        # which the runner records itself.
        return None

    def stdout_text(self) -> str:
        return "".join(self.out_log)

    def stderr_text(self) -> str:
        return "".join(self.err_log)

    def prelude(self) -> str:
        return (HERE / "prelude.py").read_text(encoding="utf-8")


def _post(url: str, body: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


def _get(url: str) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=60) as response:
        return json.loads(response.read().decode("utf-8"))


__all__ = ["Adapter"]
