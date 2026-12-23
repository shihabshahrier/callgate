"""The binaries ``callgate serve`` needs, in one place (#420).

``serve`` runs scripts in ``callgate-worker`` and, since #372, compiles and
checks every tool schema in ``callgate-schema-worker``; it does not start
without them. It finds each beside the ``callgate`` executable (or at
``CALLGATE_WORKER`` and ``CALLGATE_SCHEMA_WORKER``, which the harnesses never
pass on: they give ``serve`` an environment of their own). So a harness
that runs ``CALLGATE_BIN`` needs the other two beside it, and the runner,
the escape suite and the security suites' attempts take them from here.
"""

from __future__ import annotations

import os
from pathlib import Path

# `callgate` first: the one `CALLGATE_BIN` names.
SERVE_BINARIES = ("callgate", "callgate-worker", "callgate-schema-worker")

# What builds all three, from the repository's root.
BUILD_LINE = (
    "cargo build --release --locked -p callgate-cli -p callgate-schema"
    " --bin callgate --bin callgate-worker --bin callgate-schema-worker"
)


def beside(callgate: Path) -> dict[str, Path]:
    """Each binary ``serve`` needs, by name, where a harness takes it: the
    file ``callgate`` (``CALLGATE_BIN``) and the others in its directory,
    once its links are followed."""
    directory = Path(callgate).resolve().parent
    return {
        name: Path(callgate) if name == "callgate" else directory / name for name in SERVE_BINARIES
    }


def not_runnable(binaries: dict[str, Path]) -> list[str]:
    """Each of ``binaries`` that is not an executable file, one line each."""
    return [
        f"{path} is not an executable file"
        for path in binaries.values()
        if not path.is_file() or not os.access(path, os.X_OK)
    ]
