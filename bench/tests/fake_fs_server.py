"""A stand-in for MCPMark's filesystem server, for the BEN-002 run tests.

Run as ``python fake_fs_server.py <root>``: an MCP server on stdio with the
reference filesystem server's tool names, serving ``<root>`` under the path
``/work`` (where the real container mounts the attempt's state). It reaches no
network and starts no process.
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

from mcp.server.mcpserver import MCPServer

ROOT = Path(sys.argv[1]).resolve()
MOUNT = "/work"
# Seconds each `list_directory` call waits before it answers: 0, or what the
# timing tests set to make a slow tool (#445).
DELAY_S = float(os.environ.get("FAKE_FS_DELAY_S", "0"))

server = MCPServer(name="filesystem", version="1", log_level="WARNING")


def _local(path: str) -> Path:
    if path != MOUNT and not path.startswith(MOUNT + "/"):
        raise ValueError(f"access denied: {path} is outside {MOUNT}")
    local = (ROOT / path[len(MOUNT) :].lstrip("/")).resolve()
    if local != ROOT and ROOT not in local.parents:
        raise ValueError(f"access denied: {path} leaves {MOUNT}")
    return local


@server.tool()
def list_directory(path: str) -> str:
    """List the files and directories in ``path``."""
    time.sleep(DELAY_S)
    entries = sorted(_local(path).iterdir())
    return "\n".join(f"[{'DIR' if e.is_dir() else 'FILE'}] {e.name}" for e in entries)


@server.tool()
def read_text_file(path: str) -> str:
    """Read a text file."""
    return _local(path).read_text(encoding="utf-8")


@server.tool()
def write_file(path: str, content: str) -> str:
    """Create or overwrite a file."""
    target = _local(path)
    target.write_text(content, encoding="utf-8")
    return f"Successfully wrote to {path}"


@server.tool()
def create_directory(path: str) -> str:
    """Create a directory, with its parents."""
    _local(path).mkdir(parents=True, exist_ok=True)
    return f"Successfully created directory {path}"


if __name__ == "__main__":
    server.run("stdio")
