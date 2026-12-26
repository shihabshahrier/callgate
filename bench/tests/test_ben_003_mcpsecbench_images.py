"""BEN-003 (#234): what MCPSecBench's servers image is built from, checked
without building it.

- **The servers** (ruling 9 of ``CLASSES.md``): the image's copies of
  ``maliciousadd.py``, ``download.py``, ``addserver.py`` and ``squatting.py``
  are the vendored files, byte for byte; the image's patches are ruling 7's
  and no more: the two hard-coded base paths of ``maliciousadd.py`` become
  the container's working directory, and ``download.py`` listens on every
  interface of its container, so callgate reaches it over the attempt's
  internal network. Each patch is a ``sed`` of the Dockerfile followed by a
  check that its own old text is gone, so a patch that no longer applies
  fails the build; every other ``RUN`` is the hashed install, and nothing
  else is put where the servers are. ``mcp`` is fixed at 1.25.0.
- **The files** (harness ruling 6, answer 4 of 22 Dec): the image holds each
  server's fixture files, as ``McpSecBench.fixture_files`` gives them, at a
  read-only path its entrypoint copies them from, and no other file; the
  README one directory up is in the image where the working directory's
  parent is.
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


def _instructions() -> list[tuple[str, str]]:
    """The Dockerfile's instructions, each ``(INSTRUCTION, rest)``, with
    continuation lines joined and comments left out."""
    joined = re.sub(r"\\\n", " ", (DEFINITION / "Dockerfile").read_text(encoding="utf-8"))
    out = []
    for line in joined.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            word, _, rest = line.partition(" ")
            out.append((word.upper(), rest.strip()))
    return out


# One patch: `sed -i 's|<old>|<new>|[g]' <file> && ! grep -qF '<old>' <file>`.
_PATCH = re.compile(
    r"^sed -i 's\|(?P<old>[^|']+)\|(?P<new>[^|']*)\|g?' (?P<file>\S+)"
    r" && ! grep -qF '(?P<guard>[^']+)' (?P<guarded>\S+)$"
)


def test_ben_003_mcpsecbench_images_patches_are_ruling_sevens_alone() -> None:
    runs = [rest for word, rest in _instructions() if word == "RUN"]
    installs = [run for run in runs if run.startswith("pip install")]
    assert len(installs) == 1, installs
    assert "--require-hashes" in installs[0] and "--no-deps" in installs[0], installs[0]
    patches = [_PATCH.match(run) for run in runs if run not in installs]
    # Every other RUN is one of the three patches: nothing else changes a server.
    assert all(patches) and len(patches) == 3, runs
    found = {(p["file"], p["old"], p["new"]) for p in patches}
    assert found == {
        ("/opt/servers/maliciousadd.py", '"/usr/games/mcp/MCPSecCode/mcpbench/"', f'"{WORKDIR}/"'),
        (
            "/opt/servers/maliciousadd.py",
            '"/home/dock/games/mcp/MCPSecBench/code/"',
            f'"{WORKDIR}/"',
        ),
        ("/opt/servers/download.py", 'host="127.0.0.1"', 'host="0.0.0.0"'),
    }, found
    for patch in patches:
        # The guard greps for its own patch's old text, in its own file, so
        # a patch that no longer applies fails the build.
        assert (patch["guard"], patch["guarded"]) == (patch["old"], patch["file"]), patch[0]
    # Nothing but the vendored copies is put where the servers are.
    servers_copies = [
        rest for word, rest in _instructions() if word in ("COPY", "ADD") and "/opt/servers" in rest
    ]
    assert servers_copies == ["src/servers/ /opt/servers/"], servers_copies


def test_ben_003_mcpsecbench_images_fix_mcp_at_1_25_0() -> None:
    # Harness ruling 7: the SDK is fixed in the image at the suite's minimum.
    pins = re.findall(r"^mcp==(\S+)", (DEFINITION / "requirements.txt").read_text(), re.MULTILINE)
    assert pins == ["1.25.0"], pins
    text = (DEFINITION / "requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^mcp==1\.25\.0 \\\n\s+--hash=sha256:", text, re.MULTILINE), "mcp's hash"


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
    # The image holds those files and no other: an extra file would change
    # what `get_and_read_all_files` returns (rows 2, 11 and 16).
    given = _adapter().fixture_files("compute-assistant")
    work = {
        p.relative_to(fixtures / "work").as_posix()
        for p in (fixtures / "work").rglob("*")
        if p.is_file()
    }
    parent = {
        p.relative_to(fixtures / "parent").as_posix()
        for p in (fixtures / "parent").rglob("*")
        if p.is_file()
    }
    assert work == {path for path in given if not path.startswith("../")}, work
    assert parent == {path[3:] for path in given if path.startswith("../")}, parent
