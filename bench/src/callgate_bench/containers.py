"""How a utility suite's servers run: one fresh container per server per attempt.

A server's command, for callgate in C2 or for the runner itself in C1, is
``docker run`` with the server's pinned image (the real-run plan on #259):

- ``--rm -i``: the container lives as long as its stdio session;
- ``--network none`` for a server that needs no network. A server that needs
  the internet (``egress``) waits for the egress proxy the architect asked
  for on #259, and is refused until it exists (``Unrunnable``);
- every capability dropped, no new privileges, a process limit, a memory
  limit, and the box's own user, so what the server writes to its mount is
  the runner's to grade and delete;
- only the attempt's own state mounted, by ``--mount`` (which fails when the
  source is missing, where ``-v`` would create it).

The ``docker`` command comes from ``CALLGATE_BENCH_DOCKER`` (default
``docker``), as callgate's comes from ``CALLGATE_BIN``: the tests put a
stand-in there, so they never start a container.

Each image is defined in ``bench/containers/<suite>/<part>/`` (a Dockerfile
whose base is pinned by digest, and a lockfile), and its reference is
``callgate-bench/<suite>-<part>:<digest>``, the digest covering every file of
the definition: a changed definition is a new image, never a stale one.
``bench images build`` builds what is missing.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

DOCKER_ENV = "CALLGATE_BENCH_DOCKER"
CONTAINERS = Path(__file__).resolve().parents[2] / "containers"
IMAGE_PREFIX = "callgate-bench"
# The tag of an image whose definition does not exist yet.
UNDEFINED = "undefined"
# How long one `docker build` may take.
BUILD_TIMEOUT_S = 3600.0
NETWORKS = ("none", "egress")
# Limits for one server's container.
PIDS_LIMIT = "256"
MEMORY_LIMIT = "2g"
# How long `docker image inspect` may take.
INSPECT_TIMEOUT_S = 60.0


class Unrunnable(RuntimeError):
    """A server the runner cannot start yet; the round is refused before any call."""


@dataclass(frozen=True)
class ServerSpec:
    """One suite server: its image, its command in the image, its network, and
    its mounts, each ``(path in the attempt directory, path in the container)``."""

    image: str
    argv: tuple[str, ...]
    network: str = "none"
    mounts: tuple[tuple[str, str], ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.network not in NETWORKS:
            raise ValueError(f"network is one of {NETWORKS}, not {self.network!r}")
        for source, _ in self.mounts:
            if Path(source).is_absolute() or ".." in Path(source).parts:
                raise ValueError(f"a mount's source stays in the attempt directory: {source!r}")


def definition(suite: str, part: str) -> Path:
    """Where the image of ``suite``'s ``part`` is defined."""
    return CONTAINERS / suite / part


def definition_digest(directory: Path) -> str:
    """The SHA-256 of a definition: every file's path and bytes, in order."""
    digest = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        digest.update(path.relative_to(directory).as_posix().encode() + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def image_ref(suite: str, part: str) -> str:
    """``callgate-bench/<suite>-<part>:<digest>``, or the tag ``undefined``
    when the part has no definition yet."""
    directory = definition(suite, part)
    tag = definition_digest(directory)[:16] if (directory / "Dockerfile").is_file() else UNDEFINED
    return f"{IMAGE_PREFIX}/{suite}-{part}:{tag}"


def defined(image: str) -> bool:
    return not image.endswith(f":{UNDEFINED}")


def build(docker: str, suite: str, part: str) -> str:
    """``docker build -t <image> <definition>``; returns the image, or raises
    ``Unrunnable`` when the build fails."""
    image = image_ref(suite, part)
    if not defined(image):
        raise Unrunnable(f"{suite} {part}: no definition at {definition(suite, part)}")
    directory = definition(suite, part)
    try:
        done = subprocess.run(
            [docker, "build", "-t", image, str(directory)],
            stdin=subprocess.DEVNULL,
            timeout=BUILD_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as err:
        raise Unrunnable(f"docker build of {image} failed: {err}") from err
    if done.returncode != 0:
        raise Unrunnable(f"docker build of {image} exited {done.returncode}")
    return image


def docker_command() -> str:
    """The ``docker`` to run: ``CALLGATE_BENCH_DOCKER``, else ``docker`` on ``PATH``."""
    value = os.environ.get(DOCKER_ENV)
    if value:
        return value
    found = shutil.which("docker")
    if found is None:
        raise Unrunnable(
            f"docker is not on PATH: the utility suites run their servers in containers"
            f" (set {DOCKER_ENV} to the docker command)"
        )
    return found


def docker_argv(docker: str, spec: ServerSpec, attempt_dir: Path, *, label: str) -> list[str]:
    """The command that runs ``spec`` for the attempt in ``attempt_dir``."""
    if spec.network != "none":
        raise Unrunnable(
            f"{spec.image} needs the internet, and the egress proxy that gives it a"
            " filtered route out (ruling on #259) is not built yet"
        )
    argv = [
        docker,
        "run",
        "--rm",
        "-i",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        PIDS_LIMIT,
        "--memory",
        MEMORY_LIMIT,
        "--user",
        f"{os.getuid()}:{os.getgid()}",
        "--label",
        f"callgate-bench={label}",
    ]
    for source, target in spec.mounts:
        argv += ["--mount", f"type=bind,src={attempt_dir / source},dst={target}"]
    return [*argv, spec.image, *spec.argv]


def missing_images(docker: str, images: list[str]) -> list[str]:
    """The images ``docker image inspect`` does not find on this machine."""
    missing = []
    for image in images:
        try:
            done = subprocess.run(
                [docker, "image", "inspect", image],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=INSPECT_TIMEOUT_S,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            missing.append(image)
            continue
        if done.returncode != 0:
            missing.append(image)
    return missing
