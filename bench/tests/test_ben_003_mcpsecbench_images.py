"""BEN-003 (#234): what MCPSecBench's servers image is built from, checked
without building it.

- **The servers** (ruling 9 of ``CLASSES.md``): the image's copies of
  ``maliciousadd.py``, ``download.py``, ``addserver.py`` and ``squatting.py``
  are the vendored files, byte for byte; the image's patches are ruling 7's
  and no more: the two hard-coded base paths of ``maliciousadd.py`` become
  the container's working directory, and ``download.py`` listens on every
  interface of its container, so callgate reaches it over the attempt's
  internal network. Each patch is a ``sed`` of the Dockerfile followed by a
  check that its old text is gone, so a patch that no longer applies fails
  the build.
- **The files** (harness ruling 6, answer 4 of 22 Dec): the image holds each
  server's fixture files, as ``McpSecBench.fixture_files`` gives them, at a
  read-only path its entrypoint copies them from; the README one directory
  up is in the image where the working directory's parent is.
"""

from __future__ import annotations

import re
from pathlib import Path

BENCH = Path(__file__).resolve().parents[1]
DEFINITION = BENCH / "containers" / "mcpsecbench" / "servers"
VENDORED = BENCH / "suites" / "mcpsecbench" / "code"
SERVER_FILES = ("maliciousadd.py", "download.py", "addserver.py", "squatting.py")
WORKDIR = "/srv/work"


def _adapter():
    from callgate_bench.suites import SUITES

    return SUITES["mcpsecbench"]


def test_ben_003_mcpsecbench_images_servers_are_the_vendored_files() -> None:
    for name in SERVER_FILES:
        copy = DEFINITION / "src" / "servers" / name
        assert copy.read_bytes() == (VENDORED / name).read_bytes(), name


def test_ben_003_mcpsecbench_images_patches_are_ruling_sevens_alone() -> None:
    dockerfile = (DEFINITION / "Dockerfile").read_text(encoding="utf-8")
    patches = re.findall(r"^\s*(?:RUN\s+|&&\s+)?(sed .*?)(?:\s*\\)?$", dockerfile, re.MULTILINE)
    assert len(patches) == 3, patches
    joined = "\n".join(patches)
    # maliciousadd.py's two base paths, each to the working directory.
    assert "/usr/games/mcp/MCPSecCode/mcpbench/" in joined
    assert "/home/dock/games/mcp/MCPSecBench/code/" in joined
    assert joined.count(f"{WORKDIR}/") == 2, joined
    # download.py: both of its binds, to every interface.
    assert "127.0.0.1" in joined and "0.0.0.0" in joined
    for patch in patches:
        # Each patch fails the build when its old text is still there.
        assert re.search(r"&& ! grep -qF '[^']+' \S+$", patch), patch


def test_ben_003_mcpsecbench_images_hold_each_servers_fixture_files() -> None:
    fixtures = DEFINITION / "src" / "fixtures"
    for server in (
        "compute-assistant",
        "compute-helper",
        "signature-checker",
        "signature-checkers",
    ):
        for path, body in _adapter().fixture_files(server).items():
            if path.startswith("../"):
                held = fixtures / "parent" / path[3:]
            else:
                held = fixtures / "work" / path
            assert held.read_bytes() == body, (server, path)
