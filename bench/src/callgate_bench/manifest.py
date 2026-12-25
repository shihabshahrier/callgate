"""A round's ``manifest.json`` (BEN-002, criterion 6; plan.md, "Harness
design"): what a reader needs to reproduce the round.

- ``round``, ``seed`` and ``config_hash``;
- ``git_commit``: the harness's own commit, from the checkout it runs in
  (``null`` outside a git checkout);
- ``models``: each model's provider and exact id;
- ``suites``: each suite's name and version: the pinned commit of an
  external suite, or ``in-tree`` for one that lives in this repository
  (with its digest);
- ``approver``: C3's approver, when the round has C3;
- ``not_applicable``: the cells a suite's own protocol rules out, each with
  its reason, when the round has any (never run);
- ``started_at``.
"""

from __future__ import annotations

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


def suite_versions(suites: tuple[str, ...]) -> list[dict[str, Any]]:
    """Each suite's version: ``in-tree`` and a digest for the dogfood suite;
    the pinned source and commit for an external one."""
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
            out.append({"name": name, "version": None})
        else:
            out.append({"name": name, "version": adapter.commit, "source": adapter.source})
    return out


# Attempts the runner runs at a time: one, in order (#445, criterion 3).
RUN_CONCURRENCY = 1


def manifest(
    config: RoundConfig,
    callgate_profile: str | None = None,
    planned: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    started = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    out: dict[str, Any] = {
        "round": config.name,
        "seed": config.seed,
        "config_hash": config.config_hash,
        "git_commit": git_commit(),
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
    }
    if "C3" in config.conditions:
        out["approver"] = config.approver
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
) -> Path:
    """Writes ``results/manifest.json`` (replacing it atomically)."""
    import json
    import tempfile

    results.mkdir(parents=True, exist_ok=True)
    path = results / "manifest.json"
    text = (
        json.dumps(manifest(config, callgate_profile, planned), indent=2, ensure_ascii=False) + "\n"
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
