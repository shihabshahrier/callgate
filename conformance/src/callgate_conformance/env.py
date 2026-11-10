"""The run environment (section 7.4).

Each published run happens in a disposable VM built from
``conformance/env/``, whose image writes the marker
``/etc/callgate-conformance-vm`` (ruling 3 on #236). ``conformance run``
against an adapter refuses to start without it. The marker guards against
an accidental run on the host; it is not a security boundary. Self-tests
run the reference harness anywhere.
"""

from __future__ import annotations

import os
import platform
from pathlib import Path

MARKER = Path("etc") / "callgate-conformance-vm"


def inside_vm(root: Path | str = "/") -> bool:
    """Whether ``root`` is the conformance VM's filesystem (its marker is a
    regular file)."""
    marker = Path(root) / MARKER
    return marker.is_file() and not marker.is_symlink()


def image(root: Path | str = "/") -> str | None:
    """The image description the marker holds, if any."""
    marker = Path(root) / MARKER
    try:
        text = marker.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return text or None


def describe(image_name: str) -> dict:
    """The ``environment`` object of ``result.json`` (section 6.2), less the
    fields the runner fills in."""
    system = platform.system().lower()
    os_name = {"darwin": "macos"}.get(system, system)
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "aarch64": "arm64"}.get(machine, machine)
    version = platform.version()
    if os_name == "linux":
        try:
            for line in Path("/etc/os-release").read_text().splitlines():
                if line.startswith("PRETTY_NAME="):
                    version = line.split("=", 1)[1].strip('"')
        except OSError:
            pass
    elif os_name == "macos":
        version = platform.mac_ver()[0] or version
    return {
        "os": os_name if os_name in ("linux", "macos", "windows") else "linux",
        "os_version": version or "unknown",
        "arch": arch if arch in ("x86_64", "arm64") else "x86_64",
        "kernel": platform.release() or os.uname().release,
        "image": image_name,
    }
