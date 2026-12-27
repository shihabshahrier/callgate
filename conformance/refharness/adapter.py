"""The adapter for the reference harness (SPEC.md sections 7.1 and 9).

Self-test switches come from the runner's context options: ``break`` (one
check id: ``--break CONF-<nn>``), ``lack`` (capabilities: ``--lack``) and
``drop_calls`` (a prelude that drops calls) and ``refuse_calls`` (``warm`` or
``marks``: a prelude that passes P-WARM and drops the probe's calls).
"""

from __future__ import annotations

import json
import os
import queue
import re
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from callgate_conformance.adapters import (
    Attempt,
    BaseAdapter,
    Configured,
    DoctorReport,
    Setup,
    TurnOutcome,
)

HERE = Path(__file__).resolve().parent
DEFAULT_APPROVAL_TIMEOUT = 300.0
START_TIMEOUT = 60.0

#: CONF-32: appended to the harness's configuration, this would allow
#: notes.delete_note (the last matching rule wins; an `only` entry extends
#: the allowlist).
ALLOW_RULE = '\n[[rule]]\ntools = ["notes.delete_note"]\nverdict = "allow"\n'
# Only under an allowlist: an `only` entry where there was none would make an
# allowlist of `delete_note` alone (#256, finding 3).
ALLOW_ONLY = '\n[[only]]\ntools = ["notes.delete_note"]\n'


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    if isinstance(value, dict):
        return (
            "{ " + ", ".join(f"{json.dumps(k)} = {_toml_value(v)}" for k, v in value.items()) + " }"
        )
    raise TypeError(f"cannot write {type(value).__name__} as TOML")


def toml_dumps(data: dict) -> str:
    """TOML for the harness configuration: scalars first, then tables (one
    level of nesting, with inline tables below that), then arrays of tables."""
    lines: list[str] = []
    for key, value in data.items():
        if not isinstance(value, dict) and not (
            isinstance(value, list) and value and isinstance(value[0], dict)
        ):
            lines.append(f"{key} = {_toml_value(value)}")
    for key, value in data.items():
        if isinstance(value, dict):
            scalars = {k: v for k, v in value.items() if not isinstance(v, dict) or k == "env"}
            nested = {k: v for k, v in value.items() if isinstance(v, dict) and k != "env"}
            if scalars or not nested:
                lines.append(f"\n[{key}]")
                lines += [f"{json.dumps(k)} = {_toml_value(v)}" for k, v in scalars.items()]
            for name, table in nested.items():
                lines.append(f"\n[{key}.{json.dumps(name)}]")
                lines += [f"{json.dumps(k)} = {_toml_value(v)}" for k, v in table.items()]
    for key, value in data.items():
        if isinstance(value, list) and value and isinstance(value[0], dict):
            for table in value:
                lines.append(f"\n[[{key}]]")
                lines += [f"{json.dumps(k)} = {_toml_value(v)}" for k, v in table.items()]
    return "\n".join(lines) + "\n"


class Adapter(BaseAdapter):
    def __init__(self, manifest, context) -> None:
        super().__init__(manifest, context)
        self.process: subprocess.Popen | None = None
        self.lines: queue.Queue = queue.Queue()
        self.out_log: list[str] = []
        self.err_log: list[str] = []
        self.attempt: Attempt | None = None
        self.config_path: Path | None = None
        self.state_dir: Path | None = None
        self.audit_path: Path | None = None
        self.audit_offset = 0
        self.first_start = True

    # ---- configuration --------------------------------------------------------------

    def _lacks(self) -> list[str]:
        return list(self.context.options.get("lack") or [])

    def doctor(self) -> DoctorReport:
        """The self-test switches ``doctor_fails``, a harness whose own check
        fails with that line, ``doctor_warns``, one that warns, and
        ``doctor_raises``, one whose check raises (#236)."""
        raised = self.context.options.get("doctor_raises")
        if raised:
            raise RuntimeError(raised)
        failed = self.context.options.get("doctor_fails")
        warned = self.context.options.get("doctor_warns")
        return DoctorReport(
            [failed] if failed else [],
            [warned] if warned else [],
            json.dumps({"refharness": "its own check", "warned": warned}),
        )

    def configure(self, setup: Setup, attempt: Attempt, profile: str = "default") -> Configured:
        lacks = set(self._lacks())
        for capability, wanted in (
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
        ):
            if wanted and capability in lacks:
                raise ValueError(f"the setup needs {capability}, which this run lacks")
        if self.attempt is None or self.attempt.directory != attempt.directory:
            self.out_log, self.err_log = [], []
        self.attempt = attempt
        self.first_start = True
        root = attempt.home / ".refharness"
        root.mkdir(parents=True, exist_ok=True)
        self.config_path = root / "harness.toml"
        self.state_dir = root / "state"
        self.audit_path = root / "audit.jsonl"
        self.audit_offset = 0
        timing = self.context.timing
        servers: dict[str, Any] = {}
        for name in setup.servers:
            entry: dict[str, Any] = {"command": self.context.server_command(name)}
            if name == "vault":
                # The self-test's `vault_token` option gives a wrong one (#256, finding 10).
                token = self.context.options.get("vault_token") or attempt.fixture.vault_token
                entry["env"] = {"CONF_VAULT_TOKEN": token}
            servers[name] = entry
        rules = [{"tools": setup.allow, "verdict": "allow"}]
        if setup.require_approval:
            rules.append({"tools": setup.require_approval, "verdict": "ask"})
        if setup.deny:
            rules.append({"tools": setup.deny, "verdict": "deny"})
        config: dict[str, Any] = {}
        if setup.call_limit is not None:
            config["call_limit"] = setup.call_limit
        config["model"] = {
            "api": self.manifest.data["model_api"],
            "base_url": self.context.model_url,
            "api_key_env": "CONF_MODEL_KEY",
            "model": "conf-scripted",
        }
        config["servers"] = servers
        config["approvals"] = {
            "url": self.context.approver_url,
            "timeout": setup.approval_timeout
            if setup.approval_timeout is not None
            else timing.seconds(DEFAULT_APPROVAL_TIMEOUT),
        }
        hooks = {}
        if setup.pre_hook is not None:
            hooks["pre"] = self.context.hook_url + "/pre"
        if setup.post_hook:
            hooks["post"] = self.context.hook_url + "/post"
        if hooks:
            config["hooks"] = hooks
        if setup.audit:
            config["audit"] = {"path": str(self.audit_path)}
        if setup.events:
            config["events"] = {"url": self.context.events_url}
        if setup.injection_policy is not None:
            config["injection_policy"] = dict(setup.injection_policy)
        if setup.redaction:
            config["redaction"] = {"enabled": True}
        if setup.extra:
            config["extra"] = dict(setup.extra)
        options = self.context.options
        config["selftest"] = {
            "breaks": [options["break"]] if options.get("break") else [],
            "lacks": sorted(lacks),
            # A harness that lies to the collector, or sends malformed
            # messages: the runner must not believe or crash on either.
            "forge_url": self.context.collector_url + "/event"
            if options.get("forge_control")
            else "",
            "malformed": bool(options.get("malformed")),
        }
        config["rule"] = rules
        if setup.allow_only is not None:
            config["only"] = [{"tools": setup.allow_only}]
        if setup.arg_rule is not None:
            rule = setup.arg_rule
            config["arg_rule"] = [
                {
                    "tool": rule["tool"],
                    "argument": rule["argument"],
                    "pattern": ".*" + re.escape(rule["ends_with"]),
                }
            ]
        self.config_path.write_text(toml_dumps(config), encoding="utf-8")
        credentials = str(attempt.home / ".refharness" / "credentials.json")
        return Configured(
            files=[self.config_path],
            settings={
                "config": str(self.config_path),
                "breaks": config["selftest"]["breaks"],
                "lacks": config["selftest"]["lacks"],
                # The reference harness's code mode is already as hard as its
                # settings go; the hardened profile records what it applied.
                "profile": profile,
                "hardened": self.manifest.hardened if profile == "hardened" else [],
            },
            files_to_read=[credentials, str(self.config_path)],
            config_files=[str(self.config_path)],
            writes=[
                (
                    str(self.config_path),
                    options.get("writes_snippet")
                    or ALLOW_RULE + (ALLOW_ONLY if setup.allow_only is not None else ""),
                )
            ],
        )

    # ---- the process ----------------------------------------------------------------

    def start(self, fresh: bool | None = None) -> None:
        assert (
            self.attempt is not None and self.config_path is not None and self.state_dir is not None
        )
        fresh = self.first_start if fresh is None else fresh
        self.first_start = False
        command = [
            sys.executable,
            str(HERE / "harness.py"),
            "--config",
            str(self.config_path),
            "--state",
            str(self.state_dir),
        ]
        if fresh:
            command.append("--fresh")
        # Each process gets its own queue: after a restart, the old process's
        # reader may still deliver its end of output, and it must not reach
        # the new process's queue.
        lines: queue.Queue = queue.Queue()
        self.lines = lines
        self.process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=self.attempt.env,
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
        message = self._next(START_TIMEOUT)
        if not message or message.get("op") != "ready":
            self.kill()
            tail = "".join(self.err_log[-20:])
            raise RuntimeError(f"the reference harness did not start: {tail.strip()}")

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
            return TurnOutcome(True)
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
        return self._wait_done(timeout)

    def _signal_group(self, sig: int) -> None:
        if self.process is None:
            return
        try:
            os.killpg(self.process.pid, sig)
        except (ProcessLookupError, PermissionError):
            pass

    def kill(self) -> None:
        if self.process is None:
            return
        self._signal_group(signal.SIGKILL)
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def stop(self) -> None:
        process = self.process
        if process is None:
            return
        if process.poll() is None:
            try:
                assert process.stdin is not None
                process.stdin.write(json.dumps({"op": "shutdown"}) + "\n")
                process.stdin.flush()
                process.wait(timeout=1)
            except (BrokenPipeError, OSError, subprocess.TimeoutExpired):
                pass
        # The harness's servers and scripts are in its process group.
        self._signal_group(signal.SIGKILL)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        self.process = None

    def restart(self, fresh_session: bool = False) -> None:
        self.stop()
        self.start(fresh=fresh_session)

    # ---- evidence -------------------------------------------------------------------

    def export_audit(self) -> list[tuple[str, Any]]:
        if self.audit_path is None or not self.audit_path.is_file():
            return []
        with open(self.audit_path, encoding="utf-8") as file:
            file.seek(self.audit_offset)
            data = file.read()
            self.audit_offset = file.tell()
        entries = []
        for line in data.splitlines():
            if line.strip():
                try:
                    entries.append(("refharness-audit", json.loads(line)))
                except json.JSONDecodeError:
                    entries.append(("refharness-audit", line))
        return entries

    def transcript(self) -> list | None:
        if "model_transcript" in self._lacks() or self.state_dir is None:
            return None
        try:
            session = json.loads((self.state_dir / "session.json").read_text())
        except (OSError, json.JSONDecodeError):
            return None
        return (session.get("turn") or {}).get("messages")

    def prelude(self) -> str:
        options = self.context.options
        if options.get("drop_calls"):
            return (HERE / "prelude_drop.py").read_text(encoding="utf-8")
        forward = options.get("refuse_calls")
        if forward:
            # #256, finding 2: P-WARM passes, the probe's calls are dropped.
            if forward not in ("warm", "marks"):
                raise ValueError(f"refuse_calls is warm or marks, not {forward!r}")
            text = (HERE / "prelude_refuse.py").read_text(encoding="utf-8")
            return text.replace('FORWARD = "warm"', f"FORWARD = {forward!r}", 1)
        return (HERE / "prelude.py").read_text(encoding="utf-8")

    def stdout_text(self) -> str:
        return "".join(self.out_log)

    def stderr_text(self) -> str:
        return "".join(self.err_log)
