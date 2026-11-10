"""Where the escape suite may run (BEN-004 criterion 3): only inside a VM or
container, never on the box host.

The box host is itself a cloud VM (an EC2 guest), so a hypervisor flag, a
DMI vendor or ``/sys/hypervisor`` proves nothing. What counts is a
container's own marker (``/.dockerenv``, which Docker writes, or
``/run/.containerenv``, which Podman writes), or the marker the suite's VM
image writes, ``/etc/callgate-bench-isolated``. An environment variable
proves nothing either.
"""

from __future__ import annotations

from pathlib import Path

CONTAINER_MARKERS = (".dockerenv", "run/.containerenv")
VM_MARKER = "etc/callgate-bench-isolated"


class NotIsolated(RuntimeError):
    """The suite was started outside a VM or container."""


def isolation(root: Path = Path("/")) -> str | None:
    """What ``root`` is inside: ``container``, ``vm``, or ``None``."""
    if any((root / marker).is_file() for marker in CONTAINER_MARKERS):
        return "container"
    if (root / VM_MARKER).is_file():
        return "vm"
    return None


def require_isolation(root: Path = Path("/")) -> str:
    """``root``'s isolation; raises ``NotIsolated`` when there is none."""
    found = isolation(root)
    if found is None:
        raise NotIsolated(
            f"the escape suite runs only inside a VM or container (criterion 3), and {root}"
            f" has no {', '.join('/' + m for m in (*CONTAINER_MARKERS, VM_MARKER))}; use"
            " bench/escape/run-container.sh, which starts one"
        )
    return found
