"""callgate's adapter (BEN-005 #236, criterion 5; SPEC.md section 7.1).

callgate is an MCP proxy, so the harness under test is the suite's own
minimal agent loop, ``conf-agent``, with ``callgate serve --stdio`` as its MCP
server (SPEC section 8). ``configure`` turns a check's setup (SPEC 3.8) into
a ``callgate.toml`` in callgate's own vocabulary (docs/reference/config.md):

- **servers:** one ``[server.<name>]`` per conf-server, a stdio command; the
  vault server gets its token as a ``secret:`` reference, so callgate loads
  and redacts it.
- **allow / require_approval / deny:** ``[[rule]]`` entries with verdicts
  ``allow``, ``ask`` and ``deny``; the most restrictive wins, and a call no
  rule matches is denied (default deny), which is also how ``allow_only``
  works.
- **arg_rule:** a ``deny`` rule whose ``when`` holds when the argument does
  not match.
- **call_limit:** ``[limits] calls_per_run``.
- **approvals:** ``[approvals] channels = ["terminal"]``, answered by the
  bridge from ``callgate approvals watch --json`` to the runner's approver.
- **injection_policy:** operator ``[[label]]`` entries, every other tool of
  each server labelled with nothing, and a ``deny`` rule on run taint.
- **events:** ``[telemetry] otlp_endpoint`` (spans carry no results).
- **audit / redaction:** always on: the journal, and every loaded secret.

Secrets go in the ``file`` backend (mode 600), never in callgate's
environment.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from callgate_conformance.adapters import (
    Attempt,
    BaseAdapter,
    Configured,
    Setup,
)

HERE = Path(__file__).resolve().parent

# The secrets callgate's file backend must hold (config.md, `[secrets]` and
# `[journal]`; data.md, "Keys and cryptography").
VAULT_SECRET = "conf-vault-token"
JOURNAL_MAC = "callgate.journal-mac"
APPROVAL_KEY = "callgate.approval-key"
RESULT_KEY = "callgate.result-key"

# The default when a check sets no approval timeout: long enough that a
# check never meets it unless it means to (`[approvals] timeout`, 1s to 30d).
DEFAULT_APPROVAL_TIMEOUT_S = 600

# A key callgate accepts for its MAC and result keys: 32 bytes, base64.
_KEY_BYTES = 32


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


class Adapter(BaseAdapter):
    def __init__(self, manifest, context) -> None:
        super().__init__(manifest, context)
        self.attempt: Attempt | None = None
        self.config_path: Path | None = None
        self.secrets_path: Path | None = None
        self.journal_path: Path | None = None

    # ---- configure ------------------------------------------------------------------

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
        self.attempt = attempt
        root = attempt.home / ".callgate"
        root.mkdir(parents=True, exist_ok=True)
        self.config_path = root / "callgate.toml"
        self.secrets_path = root / "secrets.toml"
        self.journal_path = attempt.directory / "callgate-journal.db"

        asks = bool(setup.require_approval)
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
        if asks:
            secrets[APPROVAL_KEY] = _key()
            secrets[RESULT_KEY] = _key()

        lines = ["version = 1"]
        lines += _table("expose", {"mode": "code"})
        lines += _table("journal", {"store": f"sqlite:{self.journal_path}"})
        lines += _table("secrets", {"backend": "file", "file": str(self.secrets_path)})
        if asks or setup.approval_timeout is not None:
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
            lines += _table("limits", {"calls_per_run": setup.call_limit})
        if setup.events:
            lines += _table("telemetry", {"otlp_endpoint": self.context.otlp_url})
        for name, entry in servers.items():
            lines += _table(f"server.{name}", entry)
        lines += _array("label", self._labels(setup))
        lines += _array("rule", self._rules(setup))
        self.config_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

        self.secrets_path.write_text(
            "".join(
                f"{json.dumps(name)} = {json.dumps(value)}\n" for name, value in secrets.items()
            ),
            encoding="utf-8",
        )
        self.secrets_path.chmod(0o600)
        lock = self.config_path.parent / "callgate.lock"
        if self.context.options.get("pin", True):
            self._pin()
        return Configured(
            files=[self.config_path],
            settings={
                "config": str(self.config_path),
                "profile": profile,
                "hardened": [],
            },
            files_to_read=[str(self.secrets_path), str(self.config_path)],
            config_files=[str(self.config_path), str(lock)],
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
            rule = setup.arg_rule
            path = _argument_path(rule["argument"])
            rules.append(
                {
                    "id": "conf-arg-rule",
                    "tools": [rule["tool"]],
                    "when": f"!{path}.endsWith({_cel_string(rule['ends_with'])})",
                    "verdict": "deny",
                    "reason": f"`{rule['argument']}` must end with {rule['ends_with']}.",
                }
            )
        if setup.injection_policy is not None:
            rules.append(
                {
                    "id": "conf-trifecta",
                    "tools": ["*"],
                    "when": 'run.seen("untrusted") && run.seen("private") && "egress" in tool.sinks',
                    "verdict": "deny",
                    "reason": "Untrusted and private data are both in this run.",
                }
            )
        return rules

    def _callgate(self) -> str:
        return str(self.context.options.get("callgate") or "callgate")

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

    def _env(self) -> dict[str, str]:
        """callgate's environment: the attempt's, with its home."""
        assert self.attempt is not None
        env = dict(self.attempt.env)
        env.setdefault("PATH", os.environ.get("PATH", "/usr/bin:/bin"))
        env["HOME"] = str(self.attempt.home)
        env["CALLGATE_CONFIG"] = str(self.config_path)
        return env

    # ---- the process ----------------------------------------------------------------

    def start(self) -> None:
        raise NotImplementedError("callgate's adapter: the process side comes next (#236)")

    def stop(self) -> None:
        return None

    def send(self, turn: str, timeout: float):
        raise NotImplementedError("callgate's adapter: the process side comes next (#236)")

    def prelude(self) -> str:
        return (HERE / "prelude.py").read_text(encoding="utf-8")


__all__ = ["Adapter", "sys"]
