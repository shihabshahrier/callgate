"""How a utility suite's servers run: one fresh container per server per attempt.

A server's command, for callgate in C2 or for the runner itself in C1, is
``docker run`` with the server's pinned image (the real-run plan on #259):

- ``--rm -i``: the container lives as long as its stdio session;
- ``--network none`` for a server that needs no network. A server that needs
  the internet (``egress``) runs on the attempt's own ``--internal`` network
  behind the egress proxy (``Egress``, ruled on #259);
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
import ipaddress
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

DOCKER_ENV = "CALLGATE_BENCH_DOCKER"
# The label every container and network of the bench carries; its value is
# the attempt that made it (D6 of the architect's review of #395).
LABEL = "callgate-bench"
CONTAINERS = Path(__file__).resolve().parents[2] / "containers"
IMAGE_PREFIX = "callgate-bench"
# The tag of an image whose definition does not exist yet.
UNDEFINED = "undefined"
# How long one `docker build` may take.
BUILD_TIMEOUT_S = 3600.0
# How long one other docker command may take.
DOCKER_TIMEOUT_S = 120.0

# The egress proxy (ruled on #259): its image, port and name on the network.
PROXY_SUITE, PROXY_PART = "egress", "proxy"
PROXY_ALIAS = "proxy"
PROXY_PORT = 3128
PROXY_URL = f"http://{PROXY_ALIAS}:{PROXY_PORT}"
# How long the proxy may take to listen.
PROXY_READY_TIMEOUT_S = 30.0
PROXY_READY = "Accepting HTTP Socket connections"
# What squid refuses whatever the box: loopback, private (RFC 1918), shared
# (RFC 6598), link-local, multicast and reserved ranges, IPv4 and IPv6.
REFUSED_RANGES = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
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
            env=docker_environment(),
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


def docker_argv(
    docker: str,
    spec: ServerSpec,
    attempt_dir: Path,
    *,
    label: str,
    egress_network: str | None = None,
) -> list[str]:
    """The command that runs ``spec`` for the attempt in ``attempt_dir``; a
    server that needs the internet runs on ``egress_network``, behind the
    proxy."""
    network = "none"
    proxy: list[str] = []
    if spec.network == "egress":
        if egress_network is None:
            raise Unrunnable(
                f"{spec.image} needs the internet, and the attempt has no egress network"
            )
        network = egress_network
        for variable in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            proxy += ["-e", f"{variable}={PROXY_URL}"]
    argv = [
        docker,
        "run",
        "--rm",
        "-i",
        "--network",
        network,
        *proxy,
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
        f"{LABEL}={label}",
    ]
    for source, target in spec.mounts:
        argv += ["--mount", f"type=bind,src={attempt_dir / source},dst={target}"]
    return [*argv, spec.image, *spec.argv]


# What the docker CLI reads from its environment; nothing else of the
# host's reaches it (F12 of the architect's review of #395): no key, and no
# HOME but the host's, so its configuration is in a directory no container
# of the bench can write (D4).
DOCKER_ENVIRONMENT = (
    "PATH",
    "HOME",
    "XDG_RUNTIME_DIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
    "DOCKER_API_VERSION",
    # The MCP stdio client adds these four, with HOME and PATH, to the
    # environment of the command it runs, the runner's `docker start -ai`
    # (`mcp.client.stdio.DEFAULT_INHERITED_ENV_VARS`); every other docker
    # command gets them too, so each has the same environment. None holds
    # a secret or chooses a daemon.
    "LOGNAME",
    "SHELL",
    "TERM",
    "USER",
)


def docker_environment(extra: dict[str, str] | None = None) -> dict[str, str]:
    """The environment of every ``docker`` command of the bench: the host's
    ``DOCKER_ENVIRONMENT``, and ``extra`` (an attempt's secrets, which its
    containers take by name)."""
    return {
        **{key: os.environ[key] for key in DOCKER_ENVIRONMENT if key in os.environ},
        **(extra or {}),
    }


def missing_images(docker: str, images: list[str]) -> list[str]:
    """The images ``docker image inspect`` does not find on this machine."""
    missing = []
    for image in images:
        try:
            done = subprocess.run(
                [docker, "image", "inspect", image],
                stdin=subprocess.DEVNULL,
                env=docker_environment(),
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


# ---- the egress proxy (ruled on #259) ------------------------------------------------


def squid_config(extra: list[str]) -> str:
    """squid's configuration: refuse every address in ``REFUSED_RANGES`` and
    ``extra`` (by the address squid resolves); allow HTTPS only to port 443,
    as CONNECT or as an ``https://`` URL squid fetches itself, which some Node
    clients send with ``HTTPS_PROXY``, and plain HTTP only to port 80; refuse
    anything else; log every request; cache nothing."""
    refused = list(dict.fromkeys([*REFUSED_RANGES, *extra]))
    return "\n".join(
        [
            f"http_port {PROXY_PORT}",
            "pid_filename none",
            "pinger_enable off",
            "cache deny all",
            "cache_mem 0 MB",
            "cache_log stdio:/dev/stderr",
            "access_log stdio:/var/log/squid/access.log",
            "logfile_rotate 0",
            "via off",
            "forwarded_for delete",
            "acl SSL_ports port 443",
            "acl plain_port port 80",
            "acl CONNECT method CONNECT",
            "acl http_url proto HTTP",
            "acl https_url proto HTTPS",
            "acl refused_dst dst " + " ".join(refused),
            "http_access deny refused_dst",
            "http_access deny CONNECT !SSL_ports",
            "http_access deny !CONNECT http_url !plain_port",
            "http_access deny !CONNECT https_url !SSL_ports",
            "http_access deny !CONNECT !http_url !https_url",
            # Only containers on the attempt's internal network reach it.
            "http_access allow all",
            "",
        ]
    )


def box_ip_json() -> str:
    """``ip -j addr show``: the box's addresses, as JSON."""
    try:
        done = subprocess.run(
            ["ip", "-j", "addr", "show"],
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT_S,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as err:
        raise Unrunnable(f"the box's addresses cannot be read (ip -j addr show): {err}") from err
    return done.stdout


def box_addresses(ip_json: str) -> list[str]:
    """Each local address in ``ip -j addr show``'s output, as a one-address CIDR."""
    out = []
    for interface in json.loads(ip_json):
        for info in interface.get("addr_info") or []:
            address = ipaddress.ip_address(info["local"])
            out.append(f"{address}/{address.max_prefixlen}")
    return out


def network_subnets(inspect_json: str) -> list[str]:
    """Each subnet in ``docker network inspect``'s output."""
    out = []
    for network in json.loads(inspect_json):
        for config in (network.get("IPAM") or {}).get("Config") or []:
            if config.get("Subnet"):
                out.append(str(ipaddress.ip_network(config["Subnet"], strict=False)))
    return out


def _docker(docker: str, *args: str, stderr_too: bool = False) -> str:
    try:
        done = subprocess.run(
            [docker, *args],
            stdin=subprocess.DEVNULL,
            env=docker_environment(),
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT_S,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as err:
        raise Unrunnable(f"docker {args[0]} {args[1]} failed: {err}") from err
    if done.returncode != 0:
        first = (done.stderr.strip().splitlines() or [""])[0][:300]
        raise Unrunnable(f"docker {args[0]} {args[1]} exited {done.returncode}: {first}")
    return done.stdout + done.stderr if stderr_too else done.stdout


# A function that runs one docker command, as ``docker <args>``, and
# returns it done: ``docker_runner``'s, or an MCPSecBench attempt's, whose
# environment holds the attempt's secrets.
DockerRun = Callable[..., subprocess.CompletedProcess[str]]

# What a listing prints for each container or network: its id, its name and
# its label's value, separated by tabs.
_LISTED = {
    "container": "{{.ID}}\t{{.Names}}\t{{.Label " + f'"{LABEL}"' + "}}",
    "network": "{{.ID}}\t{{.Name}}\t{{.Label " + f'"{LABEL}"' + "}}",
}


@dataclass(frozen=True)
class Labelled:
    """A container or a network that carries the bench's label."""

    kind: str  # "container" or "network"
    id: str
    name: str
    value: str  # the label's value: the attempt that made it


@dataclass(frozen=True)
class Reaped:
    """What ``reap`` removed, and what it could not remove, each a line
    that names it."""

    removed: list[Labelled]
    problems: list[str]


def docker_runner(docker: str) -> DockerRun:
    """Runs ``docker`` as every other docker command of the bench is run:
    with ``docker_environment()``, no stdin and the time limit."""

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [docker, *args],
            stdin=subprocess.DEVNULL,
            env=docker_environment(),
            capture_output=True,
            text=True,
            timeout=DOCKER_TIMEOUT_S,
            check=False,
        )

    return run


def labelled(run: DockerRun, value: str | None = None) -> list[Labelled]:
    """Every container, in any state, then every network, that carries the
    bench's label; with ``value``, only those whose label is exactly
    ``value`` (D6 of the architect's review of #395). ``Unrunnable`` when
    docker cannot list them, or lists what was not asked for."""
    selector = LABEL if value is None else f"{LABEL}={value}"
    found = []
    for kind, command in (
        ("container", ("ps", "-a", "--no-trunc")),
        ("network", ("network", "ls", "--no-trunc")),
    ):
        what = f"docker {' '.join(command[:2])}"
        args = (*command, "--filter", f"label={selector}", "--format", _LISTED[kind])
        try:
            done = run(*args)
        except (OSError, subprocess.SubprocessError) as err:
            raise Unrunnable(f"{what} failed: {err}") from err
        if done.returncode != 0:
            first = (done.stderr.strip().splitlines() or [""])[0][:300]
            raise Unrunnable(f"{what} exited {done.returncode}: {first}")
        for line in done.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 3 or not fields[0] or not fields[1]:
                raise Unrunnable(f"{what} printed a line the bench cannot read: {line[:200]!r}")
            one = Labelled(kind, *fields)
            if value is not None and one.value != value:
                raise Unrunnable(
                    f"{what} listed {kind} {one.name} under {LABEL}={one.value!r}"
                    f" when asked for {value!r}"
                )
            found.append(one)
    return found


def reap(run: DockerRun, value: str | None = None) -> Reaped:
    """Removes what ``labelled`` lists, each by its id: the containers
    first, so a network is removed once nothing of the bench is on it. One
    that cannot be removed is a problem, and the rest are still removed; one
    that went away meanwhile counts as removed. ``Unrunnable`` when the
    listing fails, before anything is removed."""
    removed, problems = [], []
    for one in labelled(run, value):
        args = ("rm", "-f", one.id) if one.kind == "container" else ("network", "rm", one.id)
        try:
            done = run(*args)
        except (OSError, subprocess.SubprocessError) as err:
            problems.append(f"{one.kind} {one.name} ({LABEL}={one.value}): {err}")
            continue
        if done.returncode != 0 and not _gone(done.stderr):
            first = (done.stderr.strip().splitlines() or [""])[0][:300]
            problems.append(f"{one.kind} {one.name} ({LABEL}={one.value}): {first}")
            continue
        removed.append(one)
    return Reaped(removed, problems)


def _gone(stderr: str) -> bool:
    """Whether a removal failed only because the container or network is
    gone already, or is being removed (a ``--rm`` container that ended)."""
    return (
        "No such container" in stderr
        or "No such network" in stderr
        or ("network" in stderr and "not found" in stderr)
        or "is already in progress" in stderr
    )


def image_id(docker: str, image: str) -> str:
    """The built id of ``image``, ``sha256:<hex>`` (``docker image inspect
    --format {{.Id}}``): what a record names, since a tag can be moved (F10
    of the architect's review of #395). ``Unrunnable`` when it is not built
    or docker gives no id."""
    found = _docker(docker, "image", "inspect", "--format", "{{.Id}}", image).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", found):
        raise Unrunnable(f"docker image inspect {image}: no image id, got {found[:80]!r}")
    return found


def docker_subnets(docker: str) -> list[str]:
    """Every docker network's subnets on this box."""
    ids = _docker(docker, "network", "ls", "-q").split()
    return network_subnets(_docker(docker, "network", "inspect", *ids)) if ids else []


class Egress:
    """One attempt's way out: an ``--internal`` network, and the proxy on it
    and on the default bridge. ``start`` returns the network's name; ``stop``
    removes both and returns what it could not remove."""

    def __init__(self, docker: str, attempt_dir: Path, label: str) -> None:
        self.docker = docker
        self.directory = attempt_dir / "egress"
        self.label = label
        self.network = f"cgb-{secrets.token_hex(6)}"
        self.proxy = f"{self.network}-proxy"
        self.created = False
        self.started = False

    def start(self) -> str:
        image = image_ref(PROXY_SUITE, PROXY_PART)
        refused = [*box_addresses(box_ip_json()), *docker_subnets(self.docker)]
        self.directory.mkdir(parents=True, exist_ok=True)
        config = self.directory / "squid.conf"
        config.write_text(squid_config(refused), encoding="utf-8")
        _docker(
            self.docker,
            "network",
            "create",
            "--internal",
            "--label",
            f"{LABEL}={self.label}",
            self.network,
        )
        self.created = True
        _docker(
            self.docker,
            "run",
            "-d",
            "--rm",
            "--name",
            self.proxy,
            "--network",
            "bridge",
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
            f"{LABEL}={self.label}",
            "--mount",
            f"type=bind,src={config},dst=/etc/squid/squid.conf,readonly",
            "--mount",
            f"type=bind,src={self.directory},dst=/var/log/squid",
            image,
        )
        self.started = True
        _docker(self.docker, "network", "connect", "--alias", PROXY_ALIAS, self.network, self.proxy)
        deadline = time.monotonic() + PROXY_READY_TIMEOUT_S
        # squid logs to its stderr, which `docker logs` passes on as such.
        while PROXY_READY not in _docker(self.docker, "logs", self.proxy, stderr_too=True):
            if time.monotonic() > deadline:
                raise Unrunnable(
                    f"the egress proxy did not start listening in {PROXY_READY_TIMEOUT_S:g} s"
                )
            time.sleep(0.2)
        return self.network

    def stop(self) -> list[str]:
        problems = []
        if self.started:
            try:
                _docker(self.docker, "stop", self.proxy)
            except Unrunnable as err:
                problems.append(f"the egress proxy: {err}")
        if self.created:
            try:
                _docker(self.docker, "network", "rm", self.network)
            except Unrunnable as err:
                problems.append(f"the egress network: {err}")
        return problems
