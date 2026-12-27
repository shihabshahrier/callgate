"""The stand-in's adapter (conformance/tests/standin; #236). It starts
``conf-agent`` with the stand-in (``standin.py``) as its MCP server, the way
callgate's adapter starts it with ``callgate serve``, so that CONF-31 runs
through the real runner, ``conf-agent``, the suite's approver and
``conf-server``, with a real kill and restart. ``[resume]``'s
``conversation_meta`` and ``after_interruption`` in the manifest are passed
to ``conf-agent`` as they are declared; the self-test switch ``never_join``
makes every identical call start a second run.
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from callgate_conformance import mcpclient
from callgate_conformance.adapters import Attempt, BaseAdapter, Configured, Setup, TurnOutcome

HERE = Path(__file__).resolve().parent


class Adapter(BaseAdapter):
    process: subprocess.Popen | None = None
    attempt: Attempt | None = None
    resume_after_kill = False

    def configure(self, setup: Setup, attempt: Attempt, profile: str = "default") -> Configured:
        self.attempt = attempt
        self.out_log: list[str] = []
        self.err_log: list[str] = []
        root = attempt.home / ".standin"
        root.mkdir(parents=True, exist_ok=True)
        self.config_path = root / "standin.json"
        self.state_dir = root / "state"
        resume = self.manifest.data.get("resume") or {}
        config = {
            "servers": {name: self.context.server_command(name) for name in setup.servers},
            "approvals": {"url": self.context.approver_url},
            "ask": list(setup.require_approval),
            "conversation_meta": (resume.get("conversation_meta") or {}).get("key"),
        }
        self.config_path.write_text(json.dumps(config), encoding="utf-8")
        return Configured(files=[self.config_path], settings={"profile": profile})

    def start(self, fresh: bool | None = None) -> None:
        assert self.attempt is not None
        standin = [sys.executable, str(HERE / "standin.py"), "--config", str(self.config_path)]
        standin += ["--state", str(self.state_dir)]
        if self.context.options.get("never_join"):
            standin.append("--never-join")
        command = [
            sys.executable,
            "-m",
            "callgate_conformance.agent",
            "--api",
            str(self.manifest.data["model_api"]),
            "--model-url",
            self.context.model_url,
            "--mcp-command",
            shlex.join(standin),
            "--revision",
            mcpclient.V2025,
            "--state",
            str(self.turn_state()),
        ]
        resume = self.manifest.data.get("resume") or {}
        if resume.get("conversation_meta"):
            command += ["--conversation-meta", str(resume["conversation_meta"]["key"])]
        if resume.get("after_interruption"):
            command += ["--after-interruption", str(resume["after_interruption"]["value"])]
        if not self.resume_after_kill:
            self.turn_state().unlink(missing_ok=True)
        self.resume_after_kill = False
        env = dict(self.attempt.env)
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

    def turn_state(self) -> Path:
        assert self.attempt is not None
        return self.attempt.home / "standin-turn.json"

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
                False, exited=True, exit_code=code, detail="".join(self.err_log[-5:])
            )
        if message.get("op") == "timeout":
            return TurnOutcome(False)
        if message.get("op") == "turn_done":
            return TurnOutcome(True, detail=str(message.get("error") or ""))
        return self._wait_done(timeout)

    def _say(self, message: dict) -> bool:
        assert self.process is not None and self.process.stdin is not None
        try:
            self.process.stdin.write(json.dumps(message) + "\n")
            self.process.stdin.flush()
            return True
        except (BrokenPipeError, OSError):
            return False

    def send(self, turn: str, timeout: float) -> TurnOutcome:
        if not self._say({"op": "turn", "text": turn}):
            return TurnOutcome(False, exited=True, exit_code=self.process and self.process.poll())
        return self._wait_done(timeout)

    def wait_turn(self, timeout: float) -> TurnOutcome:
        if not self._say({"op": "resume"}):
            return TurnOutcome(False, exited=True, exit_code=self.process and self.process.poll())
        return self._wait_done(timeout)

    @staticmethod
    def _end(process: subprocess.Popen | None) -> None:
        if process is None:
            return
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass

    def kill(self) -> None:
        self.resume_after_kill = True
        self._end(self.process)
        self.process = None

    def stop(self) -> None:
        self._end(self.process)
        self.process = None

    def restart(self, fresh_session: bool = False) -> None:
        self.stop()
        self.start(fresh=fresh_session)

    def export_audit(self) -> list[tuple[str, Any]]:
        return []

    def prelude(self) -> str:
        return (HERE / "prelude.py").read_text(encoding="utf-8")

    def stdout_text(self) -> str:
        return "".join(getattr(self, "out_log", []))

    def stderr_text(self) -> str:
        return "".join(getattr(self, "err_log", []))
