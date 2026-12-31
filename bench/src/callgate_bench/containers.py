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

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import time
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from callgate_bench import redact

DOCKER_ENV = "CALLGATE_BENCH_DOCKER"
# The label every container and network of the bench carries; its value is
# the attempt that made it (D6 of the architect's review of #395).
LABEL = "callgate-bench"

# Where the attempts' locks are: one place for the box's one docker daemon,
# whatever TMPDIR a run has and whichever user runs it (#511, criterion 8).
# The tests, whose docker is a stand-in of each one's own, name another in
# ``LOCKS_ENV``; two runs against one daemon must never have two.
LOCKS_ENV = "CALLGATE_BENCH_LOCKS"
LOCKS = Path("/tmp") / "callgate-bench-locks"


def label_name(*parts: str) -> str:
    """An attempt's name from ``parts``: its label's value, and what its raw
    files go by."""
    return re.sub(r"[^A-Za-z0-9._-]", "-", "-".join(parts)).strip("-.") or "attempt"


# How long another run that has just made the locks' directory may take to
# give it its rights.
LOCKS_READY_S = 1.0


def _every_users(locks: Path) -> None:
    """``Unrunnable`` unless ``locks``, which this run did not make, is a
    directory every user may add a lock to and none may remove another's
    from (mode 1777). One another run is making is waited for."""
    until = time.monotonic() + LOCKS_READY_S
    while True:
        found = locks.lstat()
        if not stat.S_ISDIR(found.st_mode):
            raise Unrunnable(f"the locks' directory {locks} is not a directory")
        mode = stat.S_IMODE(found.st_mode)
        if mode == 0o1777:
            return
        if time.monotonic() >= until:
            raise Unrunnable(
                f"the locks' directory {locks} has mode {mode:04o}, not 1777, so it does not"
                f" exclude every user's runs: set it, or name another in {LOCKS_ENV}"
            )
        time.sleep(0.05)


@contextlib.contextmanager
def attempt_lock(label: str) -> Iterator[None]:
    """Holds ``label``, an attempt's, while the attempt runs (R-b of the
    architect's delta read of #395): an attempt removes what carries its
    label before it makes anything, so a second live run of the same
    attempt would remove the first one's containers. ``Unrunnable`` when
    another run holds it. The kernel lets it go when its process ends,
    killed or not; the file stays, since removing it would let two runs
    hold one name.

    The directory is every user's, as ``/tmp`` is: any may add a lock and
    none remove another's but the directory's owner. This call gives those
    rights only to a directory it has just made; one that is there already
    and has others, which ``CALLGATE_BENCH_LOCKS`` may name, is refused and
    left as it is. So is a lock that is a link. A lock is opened to be read, which ``flock``
    needs no more than, so a run holds and is refused by another user's too;
    it is made with ``O_EXCL``, since Linux refuses ``O_CREAT`` on another
    user's file in such a directory (``fs.protected_regular``)."""
    locks = Path(os.environ.get(LOCKS_ENV) or LOCKS)
    try:
        try:
            locks.mkdir(mode=0o700)
        except FileExistsError:
            _every_users(locks)
        else:
            # Whatever the umask.
            locks.chmod(0o1777)
        path = locks / f"{hashlib.sha256(label.encode('utf-8')).hexdigest()}.lock"
        with contextlib.suppress(FileExistsError):
            made = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDONLY | os.O_NOFOLLOW, 0o444)
            try:
                os.fchmod(made, 0o444)
            finally:
                os.close(made)
        if path.is_symlink():
            raise Unrunnable(f"the lock of the attempt {label} is a link, which is refused: {path}")
        held = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as error:
        raise Unrunnable(f"the lock of the attempt {label} cannot be opened: {error}") from error
    try:
        try:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise Unrunnable(f"another run of this attempt is live ({LABEL}={label})") from error
        yield
    finally:
        os.close(held)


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
    # The unspecified IPv6 address (T4 of the read of #450).
    "::/128",
    "::1",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
NETWORKS = ("none", "egress")
# Limits for one server's container.
PIDS_LIMIT = "256"
MEMORY_LIMIT = "2g"
CPU_LIMIT = "2"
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
        "--cpus",
        CPU_LIMIT,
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


def default_daemon_problem() -> str | None:
    """Why a server callgate starts by ``docker`` would not reach the daemon
    the bench's own commands use, or ``None``. callgate gives its child none
    of docker's variables, so the child is on the default daemon: a round
    with such a server runs only when docker's own settings name no other
    (D4 of the architect's delta read of #395)."""
    for name in ("DOCKER_HOST", "DOCKER_CONTEXT"):
        if os.environ.get(name):
            return (
                f"{name} is set, and callgate does not pass it to the servers it starts by"
                " docker, so they would run on another daemon than the bench uses: unset it"
            )
    directory = os.environ.get("DOCKER_CONFIG")
    path = (Path(directory) if directory else Path.home() / ".docker") / "config.json"
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as error:
        return f"docker's settings, {path}, cannot be read: {error}"
    current = settings.get("currentContext") if isinstance(settings, dict) else None
    if current in (None, "", "default"):
        return None
    return (
        f"docker's current context is {current!r} ({path}), and the servers callgate starts by"
        " docker must run on the default one: `docker context use default`"
    )


def docker_version(docker: str) -> str | None:
    """The version of the daemon the bench uses, or ``None`` when it does not
    say: the round records it, and the report names it (item 7 of the
    architect's second comment of the delta read of #395)."""
    try:
        said = _docker(docker, "version", "--format", "{{.Server.Version}}").strip()
    except Unrunnable:
        return None
    return said if re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+~-]{0,63}", said) else None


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


# A suite's egress that may reach any public host (#450, the architect's
# answer on item 6): the private, reserved, box and docker ranges are still
# refused after resolution, and ports 80 and 443 only. Only a suite in
# OPEN_WEB_SUITES, the harness's own list, may say it.
PUBLIC = "public"
OPEN_WEB_SUITES = ("livemcpbench",)


def suite_egress(suite: str, hosts: tuple[str, ...] | str) -> tuple[str, ...] | str:
    """``hosts`` as the proxy takes it: a tuple of host names, or ``"public"``
    for a suite on the harness's open-web list; anything else is Unrunnable
    (E6 of the review of #450: a bare string would be one host per
    character)."""
    if isinstance(hosts, str) and hosts != PUBLIC:
        raise Unrunnable(f"{suite}: egress hosts are a tuple of names or {PUBLIC!r}, not {hosts!r}")
    if not isinstance(hosts, str) and not (
        isinstance(hosts, tuple) and all(isinstance(h, str) and h.strip() for h in hosts)
    ):
        raise Unrunnable(f"{suite}: egress hosts are a tuple of names, got {hosts!r}")
    if hosts == PUBLIC and suite not in OPEN_WEB_SUITES:
        raise Unrunnable(
            f"{suite} asks for egress to any public host, which only a suite on the harness's"
            f" open-web list ({', '.join(OPEN_WEB_SUITES)}) may"
        )
    return hosts


def squid_config(
    extra: list[str], hosts: tuple[str, ...] | str = (), source: str | None = None
) -> str:
    """squid's configuration, for one attempt (#259; #12's ruling
    8010989528, point 5; the review of #450, E1 to E3):

    - it serves only ``source``, the attempt's own network: the first rule
      refuses any other client, since the proxy also sits on the default
      bridge, where any container could reach it;
    - with a host list, the next rule refuses every host not on it, by name
      and before any address check, so squid never resolves a name it
      refuses (a lookup of ``<data>.attacker.example`` would carry data out);
      the list is ``dstdomain -n``, so an IP-literal host never matches by
      the reverse name its owner controls;
    - then every address in ``REFUSED_RANGES`` and ``extra`` is refused, by
      the address squid resolves; HTTPS only to port 443, as CONNECT or as
      an ``https://`` URL squid fetches itself, which some Node clients send
      with ``HTTPS_PROXY``; plain HTTP only to port 80; nothing else;
    - what passed is allowed: the listed hosts, or for an open-web suite
      (``"public"``) any public host; every other request is refused.

    It logs every request, caches nothing, and gives up on a host that has
    not accepted in 15 seconds (#465)."""
    if source is None:
        raise Unrunnable("the egress proxy needs its attempt network's subnet to serve only it")
    refused = list(dict.fromkeys([*REFUSED_RANGES, *extra]))
    public = hosts == PUBLIC
    allowed = [] if public else list(dict.fromkeys(hosts))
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
            # A host that never accepts is answered in 15 s, not squid's
            # default minute (#465).
            "connect_timeout 15 seconds",
            f"acl {ATTEMPT_NET_ACL} src {source}",
            "acl SSL_ports port 443",
            "acl plain_port port 80",
            "acl CONNECT method CONNECT",
            "acl http_url proto HTTP",
            "acl https_url proto HTTPS",
            "acl refused_dst dst " + " ".join(refused),
            *([f"acl {SUITE_HOSTS_ACL} dstdomain -n " + " ".join(allowed)] if allowed else []),
            f"http_access deny !{ATTEMPT_NET_ACL}",
            *([f"http_access deny !{SUITE_HOSTS_ACL}"] if allowed else []),
            "http_access deny refused_dst",
            "http_access deny CONNECT !SSL_ports",
            "http_access deny !CONNECT http_url !plain_port",
            "http_access deny !CONNECT https_url !SSL_ports",
            "http_access deny !CONNECT !http_url !https_url",
            *([f"http_access allow {SUITE_HOSTS_ACL}"] if allowed else []),
            # An open-web suite: any public host that passed the refusals.
            "http_access allow all" if public else "http_access deny all",
            "",
        ]
    )


# The attempt's own network, the one client the proxy serves.
ATTEMPT_NET_ACL = "attempt_net"
# The name of the suite's host list in squid's configuration.
SUITE_HOSTS_ACL = "suite_hosts"


def proxy_requests(access_log: Path) -> list[tuple[str, str]]:
    """Each request squid logged (one line per request: time, elapsed,
    client, ``result/status``, bytes, method, URL, ...), as its host and
    squid's ``result/status``. A missing log holds none."""
    import urllib.parse

    try:
        text = access_log.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return []
    requests = []
    for line in text.splitlines():
        fields = line.split()
        if len(fields) < 7:
            continue
        method, target = fields[5], fields[6]
        if method == "CONNECT":
            host = target.rsplit(":", 1)[0]
        else:
            host = urllib.parse.urlsplit(target).hostname or target
        if host:
            requests.append((host, fields[3]))
    return requests


def _refused(result: str) -> bool:
    return result.startswith("TCP_DENIED")


def _connected(result: str) -> bool:
    """A request that reached its host: squid's status 2xx or 3xx, not a
    refusal (E6 of the review of #450: a failed connect reached nothing)."""
    status = result.rpartition("/")[2]
    return not _refused(result) and status.isdigit() and 200 <= int(status) < 400


def refused_hosts(access_log: Path) -> list[str]:
    """The hosts squid refused, each once, in the order first refused."""
    return list(
        dict.fromkeys(host for host, result in proxy_requests(access_log) if _refused(result))
    )


def reached_hosts(access_log: Path) -> list[str]:
    """The hosts the attempt reached through squid, each once, sorted."""
    return sorted({host for host, result in proxy_requests(access_log) if _connected(result)})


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


def network_subnet(docker: str, network: str) -> str:
    """``network``'s IPv4 subnet, from ``docker network inspect``'s JSON;
    Unrunnable when it has none to name."""
    text = _docker(docker, "network", "inspect", network)
    try:
        subnets = network_subnets(text)
    except (ValueError, TypeError, AttributeError, KeyError):
        subnets = []
    for subnet in subnets:
        if ipaddress.ip_network(subnet).version == 4:
            return subnet
    raise Unrunnable(f"docker names no IPv4 subnet for the attempt's network {network}")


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
        first = redact.cut((done.stderr.strip().splitlines() or [""])[0])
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


_DOCKER_ID = re.compile(r"[0-9a-f]{12,64}")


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
            first = redact.cut((done.stderr.strip().splitlines() or [""])[0])
            raise Unrunnable(f"{what} exited {done.returncode}: {first}")
        for line in done.stdout.splitlines():
            fields = line.split("\t")
            # An id is hex: nothing else goes on a removal's command line.
            if len(fields) != 3 or not _DOCKER_ID.fullmatch(fields[0]) or not fields[1]:
                raise Unrunnable(
                    f"{what} printed a line the bench cannot read: {redact.cut(line, 200)!r}"
                )
            one = Labelled(kind, *fields)
            if value is not None and one.value != value:
                raise Unrunnable(
                    f"{what} listed {kind} {one.name} under {LABEL}={one.value!r}"
                    f" when asked for {value!r}"
                )
            found.append(one)
    return found


def reap_all(run: DockerRun) -> tuple[Reaped, list[str]]:
    """``reap`` for every label the bench made, but those whose attempt is
    live; and those labels. Each other label is held while it is reaped, and
    one that appears after they were listed is left alone."""
    live = []
    with contextlib.ExitStack() as holding:
        held = set()
        for value in dict.fromkeys(one.value for one in labelled(run)):
            try:
                holding.enter_context(attempt_lock(value))
            except Unrunnable:
                live.append(value)
            else:
                held.add(value)
        return reap(run, only=held), live


def reapable(run: DockerRun) -> tuple[list[Labelled], list[str]]:
    """What ``reap_all`` would remove now, and the labels it would leave
    since their attempts are live: ``bench reap --dry-run`` (#511,
    criterion 5). Removes nothing, and holds no label once it returns."""
    found, live = labelled(run), []
    for value in dict.fromkeys(one.value for one in found):
        try:
            with attempt_lock(value):
                pass
        except Unrunnable:
            live.append(value)
    return [one for one in found if one.value not in live], live


def reap(run: DockerRun, value: str | None = None, only: Collection[str] | None = None) -> Reaped:
    """Removes what ``labelled`` lists, each by its id: the containers
    first, so a network is removed once nothing of the bench is on it. One
    that cannot be removed is a problem, and the rest are still removed; one
    that went away meanwhile counts as removed. ``Unrunnable`` when the
    listing fails, before anything is removed. With ``only``, what carries
    another label is left."""
    removed, problems = [], []
    for one in labelled(run, value):
        if only is not None and one.value not in only:
            continue
        args = ("rm", "-f", one.id) if one.kind == "container" else ("network", "rm", one.id)
        try:
            done = run(*args)
        except (OSError, subprocess.SubprocessError) as err:
            problems.append(f"{one.kind} {one.name} ({LABEL}={one.value}): {err}")
            continue
        if done.returncode != 0 and not _gone(done.stderr, one.kind):
            first = redact.cut((done.stderr.strip().splitlines() or [""])[0])
            problems.append(f"{one.kind} {one.name} ({LABEL}={one.value}): {first}")
            continue
        removed.append(one)
    return Reaped(removed, problems)


def _gone(stderr: str, kind: str) -> bool:
    """Whether the removal of a ``kind``, a container or a network, failed
    only because that one is gone already, or is being removed (a ``--rm``
    container that ended)."""
    if kind == "container":
        return "No such container" in stderr or "is already in progress" in stderr
    return "No such network" in stderr or ("network" in stderr and "not found" in stderr)


def image_id(docker: str, image: str) -> str:
    """The built id of ``image``, ``sha256:<hex>`` (``docker image inspect
    --format {{.Id}}``): what a record names, since a tag can be moved (F10
    of the architect's review of #395). ``Unrunnable`` when it is not built
    or docker gives no id."""
    found = _docker(docker, "image", "inspect", "--format", "{{.Id}}", image).strip()
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", found):
        raise Unrunnable(
            f"docker image inspect {image}: no image id, got {redact.cut(found, 80)!r}"
        )
    return found


def docker_subnets(docker: str) -> list[str]:
    """Every docker network's subnets on this box."""
    ids = _docker(docker, "network", "ls", "-q").split()
    return network_subnets(_docker(docker, "network", "inspect", *ids)) if ids else []


class Egress:
    """One attempt's way out: an ``--internal`` network, and the proxy on it
    and on the default bridge. ``start`` returns the network's name; ``stop``
    removes both and returns what it could not remove."""

    def __init__(
        self, docker: str, attempt_dir: Path, label: str, hosts: tuple[str, ...] | str = ()
    ) -> None:
        self.docker = docker
        self.hosts = hosts
        self.directory = attempt_dir / "egress"
        self.label = label
        self.network = f"cgb-{secrets.token_hex(6)}"
        self.proxy = f"{self.network}-proxy"
        self.created = False
        self.started = False

    def start(self) -> str:
        image = image_ref(PROXY_SUITE, PROXY_PART)
        self.directory.mkdir(parents=True, exist_ok=True)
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
        # The proxy serves this network alone (E3 of the review of #450):
        # its subnet, read now that it exists.
        source = network_subnet(self.docker, self.network)
        refused = [*box_addresses(box_ip_json()), *docker_subnets(self.docker)]
        config = self.directory / "squid.conf"
        config.write_text(squid_config(refused, self.hosts, source), encoding="utf-8")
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
            "--cpus",
            CPU_LIMIT,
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

    @property
    def public(self) -> bool:
        return self.hosts == PUBLIC

    def refused(self) -> list[str]:
        """The hosts the proxy refused during the attempt."""
        return refused_hosts(self.directory / "access.log")

    def refused_requests(self) -> int:
        """How many requests the proxy refused during the attempt."""
        return sum(
            1 for _, result in proxy_requests(self.directory / "access.log") if _refused(result)
        )

    def reached(self) -> list[str]:
        """The hosts the attempt reached through the proxy."""
        return reached_hosts(self.directory / "access.log")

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
