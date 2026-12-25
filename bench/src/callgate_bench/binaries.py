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

import hashlib
import os
import shutil
from dataclasses import dataclass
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


class HeldLink(OSError):
    """A held file that is a link: the round would run whatever it leads to."""


def not_runnable(binaries: dict[str, Path]) -> list[str]:
    """Each of ``binaries`` that is not an executable file, one line each."""
    return [
        f"{path} is not an executable file"
        for path in binaries.values()
        if not path.is_file() or not os.access(path, os.X_OK)
    ]


@dataclass(frozen=True)
class Held:
    """A binary the round holds (ruling 4 of the architect's full review of
    #395): where, its SHA-256 there, and ``"link"`` or ``"copy"``."""

    path: Path
    sha256: str
    how: str


def hold(callgate: Path, directory: Path) -> dict[str, Held]:
    """Each binary ``serve`` needs beside ``callgate``, held for a round in
    ``directory``, which must not exist: hard-linked, so that a rebuild,
    which replaces the original path with a new file, leaves the round the
    bytes it hashed; copied, read and execute only, only when a link cannot
    be made (another filesystem, ``EPERM``). ``directory`` is made 0555 once
    they are in. Each is hashed where it is held, and the round runs it from
    there. A binary named through a link is held as the file it leads to:
    callgate finds its workers beside its resolved executable, so a held
    link would run the originals (item 3 of the architect's second comment
    of the delta read of #395). ``HeldLink`` when one is a link all the
    same."""
    directory.mkdir(parents=True)
    held: dict[str, Held] = {}
    for name, source in beside(callgate).items():
        target = directory / name
        source = source.resolve()
        try:
            os.link(source, target)
            how = "link"
        except OSError:
            shutil.copyfile(source, target)
            target.chmod(0o555)
            how = "copy"
        if target.is_symlink():
            raise HeldLink(f"{name} is held as a link, at {target}: the round would not run it")
        held[name] = Held(target, hashlib.sha256(target.read_bytes()).hexdigest(), how)
    directory.chmod(0o555)
    return held
