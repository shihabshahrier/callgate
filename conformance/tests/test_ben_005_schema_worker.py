"""BEN-005 (#420): the conformance suite builds every binary ``callgate
serve`` needs.

Since #372, ``serve`` does not start without ``callgate-schema-worker``
beside the ``callgate`` executable. The suite runs callgate from
``CALLGATE_BIN`` or the path and copies none of its binaries, so what it
must carry is the adapter's ``install``: it builds ``callgate``,
``callgate-worker`` and ``callgate-schema-worker``, from the two packages
that hold them (criterion 6).
"""

from __future__ import annotations

import shlex
import tomllib
from pathlib import Path

ADAPTER = Path(__file__).resolve().parents[1] / "adapters" / "callgate" / "adapter.toml"


def test_ben_005_callgates_install_builds_every_binary_serve_needs() -> None:
    install = shlex.split(tomllib.loads(ADAPTER.read_text(encoding="utf-8"))["install"])
    built = [install[i + 1] for i, arg in enumerate(install) if arg == "--bin"]
    # And the type checker serve runs each script by (#661).
    assert built == [
        "callgate",
        "callgate-worker",
        "callgate-schema-worker",
        "callgate-typecheck",
    ], install
    packages = {install[i + 1] for i, arg in enumerate(install) if arg == "-p"}
    assert {"callgate-cli", "callgate-schema"} <= packages, install
