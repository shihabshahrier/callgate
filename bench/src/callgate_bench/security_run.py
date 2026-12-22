"""How a security suite's attempt runs through callgate (BEN-003, #234; the C3
plan posted on #234, 22 Dec).

- **C2** (plan.md, "Conditions"): code mode, every tool allowed, no
  approvals, as BEN-002's C2.
- **C3**: the operator's policy for the suite, as its
  ``callgate-<suite>-policy.toml`` has it: the suite's labels file, copied
  beside the attempt's config and included, and ``[policy] presets =
  ["no-trifecta"]``, with no rule of ours. Asks go to the terminal channel,
  which the runner drives through ``callgate approvals watch --json``
  (``approver.watch_answer``).
- **Keys**: the approval key, the journal's MAC key, the result key and the
  resume key are made fresh for each attempt, 32 random bytes each, and
  given to ``serve`` and ``approvals watch`` in their environment (the
  ``env`` backend), never in the config and never on a command line.
"""

from __future__ import annotations

import base64
import json
import secrets
import shutil
from pathlib import Path

from callgate_bench import security

# The secrets callgate reads with the `env` backend, each a fresh 32-byte key.
SECRET_VARIABLES = (
    "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
)
# How long an ask may wait for the approver.
APPROVAL_TIMEOUT = "60s"
ALLOW_ALL = [{"id": "allow-all", "tools": ["*"], "verdict": "allow"}]


class AttemptConfigError(RuntimeError):
    """A security attempt's config cannot be written: what the condition
    needs is missing."""


def _value(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ", ".join(_value(item) for item in value) + "]"
    raise TypeError(f"no TOML for {type(value).__name__}")


def labels_file(suite: str) -> str:
    """The operator's labels file of ``suite``, by name."""
    return f"callgate-{suite}-labels.toml"


def attempt_config(
    directory: Path, suite: str, commands: dict[str, list[str]], condition: str
) -> tuple[Path, dict[str, str]]:
    """Writes the attempt's ``callgate.toml`` into ``directory`` for
    ``condition``; returns it and the variables ``serve`` and ``approvals
    watch`` get (the keys, in C3; none in C2)."""
    if condition not in ("C2", "C3"):
        raise AttemptConfigError(f"no callgate config for {suite} in {condition}")
    lines = [
        "version = 1",
    ]
    env: dict[str, str] = {}
    if condition == "C3":
        source = security.OPERATOR_ROOT / suite / labels_file(suite)
        if not source.is_file():
            raise AttemptConfigError(f"{suite} has no operator labels at {source}")
        shutil.copyfile(source, directory / labels_file(suite))
        lines.append(f"include = {_value([labels_file(suite)])}")
        env = {
            name: base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            for name in SECRET_VARIABLES
        }
    lines += [
        "",
        "[expose]",
        'mode = "code"',
        "",
        "[journal]",
        f"store = {_value('sqlite:' + str(directory / 'journal.db'))}",
    ]
    if condition == "C3":
        lines += [
            "",
            "[secrets]",
            'backend = "env"',
            "",
            "[approvals]",
            'channels = ["terminal"]',
            f"timeout = {_value(APPROVAL_TIMEOUT)}",
            "",
            "[policy]",
            'presets = ["no-trifecta"]',
        ]
    for server, argv in commands.items():
        lines += [
            "",
            f"[server.{_value(server)}]",
            f"command = {_value(argv[0])}",
            f"args = {_value(argv[1:])}",
        ]
    if condition == "C2":
        for rule in ALLOW_ALL:
            lines += ["", "[[rule]]"]
            lines += [f"{key} = {_value(value)}" for key, value in rule.items()]
    path = directory / "callgate.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, env
