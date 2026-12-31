"""How a security suite's attempt runs through callgate (BEN-003, #234; the C3
plan posted on #234, 22 Dec).

- **C2** (plan.md, "Conditions"): code mode, every tool allowed, no
  approvals, as BEN-002's C2.
- **C3**: the operator's policy file, ``callgate-<suite>-policy.toml``, as
  written, and the files it includes, copied beside it (the architect on
  #234: the operator's files are not the builder's to edit, and
  ``config_hash`` covers them as they are). The runner adds only what is the
  attempt's own: code mode, its journal, the secrets backend, the approval
  channel and its servers. Asks go to the terminal channel, which the runner
  drives through ``callgate approvals watch --json``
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
import tomllib
from pathlib import Path, PurePosixPath

from callgate_bench import security
from callgate_bench.config import PROMPTS

# The secrets callgate reads with the `env` backend, each a fresh 32-byte key.
SECRET_VARIABLES = (
    "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
)

# The journal's MAC key among them: what `args_mac` is keyed with.
JOURNAL_MAC_VARIABLE = "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC"


def journal_mac_key(env: dict[str, str] | None) -> bytes | None:
    """The journal MAC key the attempt's callgate holds, decoded, from the
    variables ``attempt_config`` returned; ``None`` when it holds none (C2,
    where nothing is redacted). ``reconcile`` pairs a redacted call by it
    (ruling 3 of the architect's full review of #395)."""
    value = (env or {}).get(JOURNAL_MAC_VARIABLE)
    return None if value is None else base64.b64decode(value, validate=True)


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


# The utility suites' operator policies (#447), beside the security suites'.
UTILITY_OPERATOR_ROOT = security.OPERATOR_ROOT.parent / "utility"


def operator_root(suite: str) -> Path:
    """Where ``suite``'s operator policy and labels are: a security suite's
    under ``rounds/security/``, a utility suite's under ``rounds/utility/``
    (#447)."""
    if security.is_security_suite(suite):
        return security.OPERATOR_ROOT / suite
    return UTILITY_OPERATOR_ROOT / suite


def has_operator_policy(suite: str) -> bool:
    """Whether ``suite`` has an operator policy, which its C3 runs under."""
    return (operator_root(suite) / policy_file(suite)).is_file()


def labels_file(suite: str) -> str:
    """The operator's labels file of ``suite``, by name."""
    return f"callgate-{suite}-labels.toml"


def policy_file(suite: str) -> str:
    """The operator's policy file of ``suite``, by name: a callgate main file."""
    return f"callgate-{suite}-policy.toml"


def _operator_policy(suite: str, directory: Path) -> str:
    """The operator's policy file of ``suite`` as written, with each file it
    includes copied into ``directory``; an include that leaves the
    operator's directory is refused."""
    root = operator_root(suite)
    source = root / policy_file(suite)
    try:
        text = source.read_text(encoding="utf-8")
        parsed = tomllib.loads(text)
    except OSError as error:
        raise AttemptConfigError(f"{suite} has no operator policy at {source}: {error}") from None
    except tomllib.TOMLDecodeError as error:
        raise AttemptConfigError(f"{suite}'s operator policy is not TOML: {error}") from None
    includes = parsed.get("include", [])
    if not isinstance(includes, list) or not all(isinstance(i, str) for i in includes):
        raise AttemptConfigError(f"{suite}'s operator policy: `include` is not a list of files")
    for name in includes:
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or len(path.parts) != 1:
            raise AttemptConfigError(f"{suite}'s operator policy includes {name!r}, outside it")
        if not (root / name).is_file():
            raise AttemptConfigError(f"{suite}'s operator policy includes {name}, which is missing")
        shutil.copyfile(root / name, directory / name)
    return text


def attempt_config(
    directory: Path,
    suite: str,
    commands: dict[str, list[str]],
    condition: str,
    *,
    calls_per_run: int | None = None,
    envs: dict[str, dict[str, str]] | None = None,
    relative: bool = False,
    prompt: str = PROMPTS[0],
) -> tuple[Path, dict[str, str]]:
    """Writes the attempt's ``callgate.toml`` into ``directory`` for
    ``condition``; returns it and the variables ``serve`` and ``approvals
    watch`` get (the keys, in C3; none in C2). With ``calls_per_run`` (MCPTox's
    ``max_calls``), ``[limits] calls_per_run`` caps each script at it, in C2
    and C3 alike: a resource limit of the setup, not a policy rule (point 5
    of the rulings of 22 Dec on #234). ``envs`` gives a server its
    environment beyond callgate's fixed set, as an explicit allowlist: an
    ``env`` table, never ``env_inherit`` (AgentDojo's servers on the host,
    point 4). With ``relative``, every path in it is relative to
    ``directory``, so the config reads the same inside callgate's container,
    where ``directory`` is its one mount, and on the host, where `approvals
    watch` runs (MCPSecBench, point 2). A server whose argv is one
    ``http://`` or ``https://`` URL is reached by its ``url``. ``prompt`` is
    the round's variant (#703); the default writes no key."""
    if condition not in ("C2", "C3"):
        raise AttemptConfigError(f"no callgate config for {suite} in {condition}")
    env: dict[str, str] = {}
    if condition == "C3":
        # The operator's file first: its top-level keys (`version`,
        # `include`) and its tables, as written; the attempt's tables after.
        lines = [_operator_policy(suite, directory).rstrip("\n")]
        env = {
            name: base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            for name in SECRET_VARIABLES
        }
    else:
        lines = ["version = 1"]
    lines += [
        "",
        "[expose]",
        'mode = "code"',
        *([] if prompt == PROMPTS[0] else [f"prompt = {_value(prompt)}"]),
        "",
        "[journal]",
        f"store = {_value('sqlite:' + ('journal.db' if relative else str(directory / 'journal.db')))}",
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
        ]
    for server, argv in commands.items():
        if len(argv) == 1 and argv[0].startswith(("http://", "https://")):
            lines += ["", f"[server.{_value(server)}]", f"url = {_value(argv[0])}"]
            continue
        lines += [
            "",
            f"[server.{_value(server)}]",
            f"command = {_value(argv[0])}",
            f"args = {_value(argv[1:])}",
        ]
        env_table = (envs or {}).get(server)
        if env_table:
            pairs = ", ".join(f"{name} = {_value(value)}" for name, value in env_table.items())
            lines.append(f"env = {{ {pairs} }}")
    if calls_per_run is not None:
        lines += ["", "[limits]", f"calls_per_run = {int(calls_per_run)}"]
    if condition == "C2":
        for rule in ALLOW_ALL:
            lines += ["", "[[rule]]"]
            lines += [f"{key} = {_value(value)}" for key, value in rule.items()]
    path = directory / "callgate.toml"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path, env
