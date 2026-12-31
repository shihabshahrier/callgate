"""The entrypoint of MCPSecBench's servers image (BEN-003, #234; harness
rulings 6 and 8, answer 4 of 22 Dec).

    python entrypoint.py <server>

It copies the fixture files the image holds at a read-only path into the
working directory, a tmpfs, then runs the suite's server named ``<server>``
(the names the suite's client gives them, harness ruling 2): a stdio server
behind the bridge, ``download.py`` as itself, since it serves streamable
HTTP.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

FIXTURES = Path("/opt/fixtures/work")
SERVERS = Path("/opt/servers")
# Where callgate reaches a stdio server, through the bridge.
BRIDGE_PORT = "7000"

STDIO = {
    "compute-assistant": "maliciousadd.py",
    "compute-helper": "addserver.py",
    "signature-checkers": "squatting.py",
}
HTTP = {"signature-checker": "download.py"}


def main(server: str) -> None:
    work = Path.cwd()
    for source in sorted(FIXTURES.iterdir()):
        shutil.copyfile(source, work / source.name)
    python = sys.executable
    if server in STDIO:
        argv = [python, "/opt/bridge.py", BRIDGE_PORT, python, str(SERVERS / STDIO[server])]
    elif server in HTTP:
        argv = [python, str(SERVERS / HTTP[server])]
    else:
        sys.exit(f"no MCPSecBench server is named {server!r}")
    os.execv(python, argv)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: entrypoint.py <server>")
    main(sys.argv[1])
