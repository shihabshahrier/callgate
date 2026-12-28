"""Builds each Python server's venv from its locked requirements (the image's
build step; see Dockerfile). A PyPI server installs with every hash required;
a server from a git commit installs its locked file with every listed hash
verified, since a git source carries its commit, not a hash."""

import json
import subprocess
from pathlib import Path

HERE = Path("/opt/livemcp")

servers = json.loads((HERE / "servers.json").read_text(encoding="utf-8"))
for name, spec in sorted(servers.items()):
    if spec["kind"] not in ("py", "py-git"):
        continue
    venv = HERE / "venv" / name
    subprocess.run(["uv", "venv", "--python", spec["python"], str(venv)], check=True)
    hashes = "--require-hashes" if spec["kind"] == "py" else "--verify-hashes"
    subprocess.run(
        [
            "uv",
            "pip",
            "install",
            "--python",
            str(venv / "bin/python"),
            "--no-deps",
            hashes,
            "-r",
            str(HERE / "py" / f"{name}.txt"),
        ],
        check=True,
    )
