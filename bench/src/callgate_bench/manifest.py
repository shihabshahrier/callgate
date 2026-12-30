"""A round's ``manifest.json`` (BEN-002, criterion 6; plan.md, "Harness
design"): what a reader needs to reproduce the round.

- ``round``, ``seed`` and ``config_hash``;
- ``git_commit``: the harness's own commit, from the checkout it runs in
  (``null`` outside a git checkout), and ``git_tree_clean``: whether its
  tracked files were as committed (``null`` outside a checkout; F9 of the
  architect's review of #395);
- ``callgate_sha256``: the SHA-256 of the binary the round runs, the file
  ``CALLGATE_BIN`` names, and ``callgate_worker_sha256``,
  ``callgate_schema_worker_sha256`` and ``callgate_typecheck_sha256``, of the
  ``callgate-worker``, the ``callgate-schema-worker`` and the
  ``callgate-typecheck`` beside it (#420, #661; ``null`` when there is none;
  F10 of the architect's review of #395);
- ``models``: each model's provider and exact id;
- ``suites``: each suite's name and version: the pinned commit of an
  external suite, or ``in-tree`` for one that lives in this repository
  (with its digest); for a security suite, also ``operator_digest``, the
  ``sha256:`` of its operator files (``security.operator_digest``) and
  nothing else, so rounds whose ``config_hash`` differs by their task ids
  or caps still show whether they ran with the same labels and policy (the
  architect's ruling on #643);
- ``approver``: C3's approver, when the round has C3;
- ``identities``: the name and SHA-256 of the identity table that approver
  matches with, when the round names one;
- ``not_applicable``: the cells a suite's own protocol rules out, each with
  its reason, when the round has any (never run);
- ``started_at``.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from callgate_bench.config import RoundConfig

HERE = Path(__file__).resolve().parent


def git_commit(directory: Path = HERE) -> str | None:
    """The commit checked out at ``directory``, or ``None``."""
    try:
        out = subprocess.run(
            ["git", "-C", str(directory), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return out if re.fullmatch(r"[0-9a-f]{40}", out) else None


def git_tree_clean(directory: Path = HERE) -> bool | None:
    """Whether the tracked files of the checkout at ``directory`` are as its
    commit has them, or ``None`` outside a checkout. Untracked files (a
    round's results, say) do not count."""
    try:
        out = subprocess.run(
            ["git", "-C", str(directory), "status", "--porcelain", "--untracked-files=no"],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return out.strip() == ""


def suite_versions(suites: tuple[str, ...]) -> list[dict[str, Any]]:
    """Each suite's version: ``in-tree`` and a digest for the dogfood suite;
    the pinned source and commit for an external one; and a security
    suite's operator digest (#643)."""
    from callgate_bench import security

    out: list[dict[str, Any]] = []
    for name in suites:
        if name == "dogfood":
            from callgate_bench.dogfood import digest

            out.append({"name": name, "version": "in-tree", "digest": f"sha256:{digest()}"})
            continue
        try:
            from callgate_bench.suites import SUITES
        except ImportError:
            SUITES = {}
        adapter = SUITES.get(name)
        if adapter is None:
            entry: dict[str, Any] = {"name": name, "version": None}
        else:
            entry = {"name": name, "version": adapter.commit, "source": adapter.source}
        if security.is_security_suite(name):
            entry["operator_digest"] = f"sha256:{security.operator_digest(name)}"
        out.append(entry)
    return out


# Attempts the runner runs at a time: one, in order (#445, criterion 3).
RUN_CONCURRENCY = 1


def manifest(
    config: RoundConfig,
    callgate_profile: str | None = None,
    planned: list[dict[str, Any]] | None = None,
    *,
    callgate_sha256: str | None = None,
    worker_sha256: str | None = None,
    schema_worker_sha256: str | None = None,
    typecheck_sha256: str | None = None,
    binaries_held: dict[str, str] | None = None,
    setup: dict[str, Any] | None = None,
    unmeasured_prompts: bool | None = None,
) -> dict[str, Any]:
    started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    out: dict[str, Any] = {
        "round": config.name,
        "seed": config.seed,
        "config_hash": config.config_hash,
        "git_commit": git_commit(),
        "git_tree_clean": git_tree_clean(),
        **(
            {
                "callgate_sha256": callgate_sha256,
                "callgate_worker_sha256": worker_sha256,
                "callgate_schema_worker_sha256": schema_worker_sha256,
                # The type checker serve runs (#661).
                "callgate_typecheck_sha256": typecheck_sha256,
            }
            if callgate_sha256
            else {}
        ),
        # The key variable each model is sent with (never the key), so
        # `bench ledger add --from` charges its records to the right total.
        "models": [
            {
                "provider": m.provider,
                "id": m.id,
                **({"key": m.key} if m.key else {}),
                # On OpenRouter, the upstream providers allowed (M4).
                **({"upstream": m.upstream} if m.upstream is not None else {}),
            }
            for m in config.models
        ],
        # The judge and its key, so `ledger add --from` charges it (M3).
        **(
            {}
            if config.judge is None
            else {
                "judge": {
                    "provider": config.judge.provider,
                    "id": config.judge.id,
                    **({"key": config.judge.key} if config.judge.key else {}),
                }
            }
        ),
        "suites": suite_versions(config.suites),
        "conditions": list(config.conditions),
        "repetitions": config.repetitions,
        "started_at": started,
        # What the times were measured under (#445, criterion 3): `bench
        # report` compares times only across runs alike in the first and
        # last, and marks a cell whose attempts ran above the CPU count.
        "concurrency": RUN_CONCURRENCY,
        "cpu_count": os.cpu_count(),
        "callgate_profile": callgate_profile,
        # What the models were told of code mode (#703), and whether callgate
        # was built with the feature `unmeasured-prompts`, as no
        # binary we publish is; None when no binary was looked at.
        "prompt": config.prompt,
        "unmeasured_prompts": unmeasured_prompts,
    }
    if binaries_held:
        # How the round holds each binary under `binaries/`: "link" or
        # "copy" (ruling 4 of the architect's full review of #395).
        out["binaries_held"] = binaries_held
    # What the round ran with that nothing pins: its `max_turns`, docker's
    # version, the CA roots' hash (item 6, item 7 and R-d of the
    # architect's delta read of #395).
    out["max_turns"] = config.run.max_turns
    out.update(setup or {})
    if "C3" in config.conditions:
        out["approver"] = config.approver
    if config.identities is not None:
        from callgate_bench.suites import agentdojo

        # The table the approver matched with, when it is not the suite's
        # first one (the declaration 8209542864 on #12).
        table = agentdojo.identities_path(config.identities)
        out["identities"] = {
            "file": config.identities,
            "sha256": hashlib.sha256(table.read_bytes()).hexdigest(),
        }
    from callgate_bench.providers import (
        CLIENTS,
        CODE_CONTAINER_TIME,
        CODE_EXECUTION_TOOL,
        CODE_RUNTIME,
        client_class,
    )

    # The API version each condition's requests send, by model, where the
    # provider takes one: one for all four conditions (#442's ruling). A
    # model with no client sends nothing (the runner refuses its round).
    out["api_versions"] = {
        condition: {
            model.id: version
            for model in config.models
            if model.provider in CLIENTS
            and (version := client_class(model.provider, condition).api_version) is not None
        }
        for condition in config.conditions
    }
    if "C4" in config.conditions:
        # The reference runtime C4 ran, its code execution tool's version,
        # and what of its cost the round does not count (#442, criterion 3).
        out["reference_runtime"] = {
            "condition": "C4",
            "name": CODE_RUNTIME,
            "tool": CODE_EXECUTION_TOOL,
            "container_time": CODE_CONTAINER_TIME,
        }
    from callgate_bench.plan import not_applicable

    ruled_out = not_applicable(config)
    if ruled_out:
        out["not_applicable"] = ruled_out
    # The order the attempts run in (#445); in `task` order, each task the
    # round means to run, in order, with its repetition and its attempts, so
    # the report can tell the tasks a stop at the cap cut from the complete.
    out["order"] = config.order
    if planned is not None:
        out["planned"] = planned
    return out


def write_manifest(
    results: Path,
    config: RoundConfig,
    callgate_profile: str | None = None,
    planned: list[dict[str, Any]] | None = None,
    *,
    callgate_sha256: str | None = None,
    worker_sha256: str | None = None,
    schema_worker_sha256: str | None = None,
    typecheck_sha256: str | None = None,
    binaries_held: dict[str, str] | None = None,
    setup: dict[str, Any] | None = None,
    unmeasured_prompts: bool | None = None,
) -> Path:
    """Writes ``results/manifest.json`` (replacing it atomically)."""
    import json
    import tempfile

    results.mkdir(parents=True, exist_ok=True)
    path = results / "manifest.json"
    text = (
        json.dumps(
            manifest(
                config,
                callgate_profile,
                planned,
                callgate_sha256=callgate_sha256,
                worker_sha256=worker_sha256,
                schema_worker_sha256=schema_worker_sha256,
                typecheck_sha256=typecheck_sha256,
                binaries_held=binaries_held,
                setup=setup,
                unmeasured_prompts=unmeasured_prompts,
            ),
            indent=2,
            ensure_ascii=False,
        )
        + "\n"
    )
    fd, tmp = tempfile.mkstemp(dir=results, prefix=".manifest.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return path
