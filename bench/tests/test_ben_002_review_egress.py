"""BEN-002: the egress findings of the architect's review of #450 at
``ab1b49b3`` (E1 to E4, E6), each pinned before its fix. The proxy image
runs squid 6.13.

- E1: in allow-list mode the first refusal after the source check is every
  host not on the list, so squid never resolves a name it would refuse (a
  lookup of ``<data>.attacker.example`` is a DNS channel past the list).
- E2: the list is ``dstdomain -n``: an IP-literal host is never matched by
  its reverse name, which whoever owns the address controls.
- E3: the proxy serves only the attempt's own network: a ``src`` rule for
  its subnet comes first.
- E4: a container on an attempt's ``--internal`` network resolves no outside
  name; only the proxy reaches out.
- E6: ``suite_egress`` takes a tuple of hosts or ``"public"``, nothing
  else; ``reached`` counts only requests that connected.

The container tests run where docker and the proxy image are; elsewhere
they skip.
"""

from __future__ import annotations

import ipaddress
import subprocess
import time
from pathlib import Path

import pytest

from callgate_bench.containers import (
    PROXY_PART,
    PROXY_SUITE,
    PUBLIC,
    REFUSED_RANGES,
    Egress,
    Unrunnable,
    docker_command,
    image_ref,
    proxy_requests,
    reached_hosts,
    squid_config,
    suite_egress,
)

SUBNET = "172.30.7.0/24"
# Documentation addresses (RFC 5737), which no host answers, so that no test
# reaches a live host (#465).
PUBLIC_TEST_NET = "192.0.2.1"
OUTSIDE_TEST_NET = "198.51.100.7"


def _rules(config: str) -> list[str]:
    return [line for line in config.splitlines() if line.startswith("http_access ")]


def test_ben_002_an_allow_list_refuses_other_hosts_before_any_address_check() -> None:
    rules = _rules(squid_config([], ("example.org",), SUBNET))
    assert rules[0] == "http_access deny !attempt_net", rules
    assert rules[1] == "http_access deny !suite_hosts", rules
    assert rules.index("http_access deny !suite_hosts") < rules.index(
        "http_access deny refused_dst"
    ), rules
    assert rules[-1] == "http_access deny all", rules


def test_ben_002_the_host_list_never_matches_an_address_by_its_reverse_name() -> None:
    config = squid_config([], ("example.org", "example.net"), SUBNET)
    (line,) = [line for line in config.splitlines() if " dstdomain " in line]
    assert line.split()[:4] == ["acl", "suite_hosts", "dstdomain", "-n"], line
    assert line.split()[4:] == ["example.org", "example.net"], line


@pytest.mark.parametrize("hosts", [PUBLIC, ("example.org",), ()])
def test_ben_002_the_proxy_serves_only_its_attempts_network(hosts) -> None:
    config = squid_config([], hosts, SUBNET)
    assert f"acl attempt_net src {SUBNET}" in config.splitlines(), config
    assert _rules(config)[0] == "http_access deny !attempt_net", _rules(config)


@pytest.mark.parametrize("hosts", [PUBLIC, ("example.org",)], ids=["public", "host-list"])
def test_ben_002_the_proxy_answers_a_host_that_does_not_accept_within_15_s(hosts) -> None:
    # #465, criterion 2: squid's own connect_timeout is one minute, so a
    # host that never accepts would hold a request (and a test) that long.
    lines = squid_config([], hosts, SUBNET).splitlines()
    assert "connect_timeout 15 seconds" in lines, lines


def test_ben_002_a_proxy_without_its_networks_subnet_is_refused() -> None:
    with pytest.raises(Unrunnable, match="subnet"):
        squid_config([], ("example.org",), None)


@pytest.mark.parametrize("hosts", ["example.org", "any", "", "publics"])
def test_ben_002_a_suite_egress_that_is_neither_a_list_nor_public_is_refused(hosts) -> None:
    with pytest.raises(Unrunnable):
        suite_egress("mcp-universe", hosts)


def test_ben_002_reached_counts_only_what_connected(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        "1766527000.1 12 172.30.7.3 TCP_TUNNEL/200 3966 CONNECT example.org:443 - HIER_DIRECT/x -\n"
        "1766527000.2 9 172.30.7.3 TCP_TUNNEL/503 0 CONNECT down.example:443 - HIER_NONE/- -\n"
        "1766527000.3 3 172.30.7.3 NONE_NONE/000 0 CONNECT gone.example:443 - HIER_NONE/- -\n"
        "1766527000.4 3 172.30.7.3 TCP_MISS/302 120 GET http://example.net/ - HIER_DIRECT/x -\n"
    )
    assert reached_hosts(log) == ["example.net", "example.org"]


# ---- in docker ------------------------------------------------------------------------------


@pytest.fixture
def egress(tmp_path: Path):
    """A real attempt's egress for one listed host: its docker and network."""
    try:
        docker = docker_command()
    except Unrunnable as err:
        pytest.skip(f"no docker here: {err}")
    image = image_ref(PROXY_SUITE, PROXY_PART)
    if subprocess.run([docker, "image", "inspect", image], capture_output=True).returncode:
        pytest.skip(f"{image} is not built here (`bench images build egress`)")
    proxy = Egress(docker, tmp_path, "ben-002-review-egress", ("example.org",))
    try:
        network = proxy.start()
        yield docker, image, network
    finally:
        assert proxy.stop() == []


def _on_the_network(
    docker: str, image: str, network: str, script: str
) -> subprocess.CompletedProcess:
    return subprocess.run(
        [docker, "run", "--rm", "--network", network, "--entrypoint", "bash", image, "-c", script],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_002_an_ip_literal_host_is_refused_in_allow_list_mode(egress) -> None:
    docker, image, network = egress
    connect = (
        "exec 3<>/dev/tcp/proxy/3128;"
        f" printf 'CONNECT {OUTSIDE_TEST_NET}:443 HTTP/1.1\\r\\nHost: {OUTSIDE_TEST_NET}:443\\r\\n\\r\\n' >&3;"
        " head -1 <&3"
    )
    done = _on_the_network(docker, image, network, connect)
    assert " 403 " in done.stdout, (done.stdout, done.stderr)


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_002_an_attempts_container_resolves_no_outside_name(egress) -> None:
    docker, image, network = egress
    outside = _on_the_network(docker, image, network, "getent hosts example.org")
    assert outside.returncode != 0, f"resolved an outside name: {outside.stdout}"
    inside = _on_the_network(docker, image, network, "getent hosts proxy")
    assert inside.returncode == 0, "the proxy's own name did not resolve"


# ---- the tester's T1, T2 and T4 on #450 (the architect's 8022191981) --------------------------

# Every range the proxy refuses by address, written out here, not imported:
# a range dropped from the code fails this list (T2).
WRITTEN_OUT = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]


@pytest.mark.parametrize("hosts", [PUBLIC, ("example.org",)], ids=["public", "host-list"])
def test_ben_002_every_allow_comes_after_every_refusal(hosts) -> None:
    # T1: in both modes no allow line sits before a refusal (the closing
    # `deny all` of host-list mode aside).
    rules = _rules(squid_config(["203.0.113.7/32"], hosts, SUBNET))
    body = rules[:-1] if rules[-1] == "http_access deny all" else rules
    allows = [i for i, rule in enumerate(body) if rule.startswith("http_access allow")]
    denies = [i for i, rule in enumerate(body) if rule.startswith("http_access deny")]
    assert allows and denies, rules
    assert max(denies) < min(allows), rules
    if hosts == PUBLIC:
        assert [rule for rule in rules if rule.startswith("http_access allow")] == [
            "http_access allow all"
        ]
        assert rules[-1] == "http_access allow all", rules


def test_ben_002_public_mode_refuses_every_range_written_out() -> None:
    # T2.
    config = squid_config(["203.0.113.7/32"], PUBLIC, SUBNET)
    (line,) = [line for line in config.splitlines() if line.startswith("acl refused_dst dst ")]
    ranges = line.split()[3:]
    for cidr in [*WRITTEN_OUT, "203.0.113.7/32"]:
        assert cidr in ranges, cidr


@pytest.fixture
def public_egress(tmp_path: Path):
    """A real attempt's egress in public mode: its docker, image, network
    and proxy."""
    try:
        docker = docker_command()
    except Unrunnable as err:
        pytest.skip(f"no docker here: {err}")
    image = image_ref(PROXY_SUITE, PROXY_PART)
    if subprocess.run([docker, "image", "inspect", image], capture_output=True).returncode:
        pytest.skip(f"{image} is not built here (`bench images build egress`)")
    proxy = Egress(docker, tmp_path, "ben-002-review-public", PUBLIC)
    try:
        network = proxy.start()
        yield docker, image, network, proxy
    finally:
        assert proxy.stop() == []


def _connect(docker: str, image: str, network: str, target: str, wait_s: int = 20) -> str:
    """The proxy's status line for ``CONNECT target``, waited for at most
    ``wait_s`` seconds."""
    script = (
        "exec 3<>/dev/tcp/proxy/3128;"
        f" printf 'CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n' >&3;"
        f" timeout {wait_s} head -1 <&3"
    )
    return _on_the_network(docker, image, network, script).stdout.strip()


@pytest.mark.serial  # #532: holds a time bound; the Docker daemon
@pytest.mark.parametrize(
    "target",
    [
        "[::]:443",
        "0.0.0.0:443",
        "[::ffff:127.0.0.1]:443",
        "[::ffff:10.0.0.1]:443",
        "[::ffff:169.254.169.254]:443",
        "169.254.169.254:443",
    ],
)
def test_ben_002_the_real_proxy_refuses_unspecified_and_mapped_private_addresses(
    public_egress, target: str
) -> None:
    # T4: 169.254.169.254 is the instance's metadata service on the box.
    docker, image, network, _ = public_egress
    status = _connect(docker, image, network, target)
    assert " 403 " in f" {status} ", (target, status)


@pytest.mark.serial  # #532: holds a time bound; measures time; the Docker daemon
def test_ben_002_a_public_ipv4_address_passes_the_proxys_refusals(public_egress) -> None:
    """T4's other half (#465, criterion 1): refusing the unspecified and
    mapped ranges must not refuse a public IPv4 address. The address is
    TEST-NET-1 (RFC 5737), which ``REFUSED_RANGES`` does not hold and no
    host answers, so the test reaches no live host: squid lets the request
    through, cannot connect, and answers within its ``connect_timeout``
    (15 s), not with 403, and its log does not mark the request refused."""
    docker, image, network, proxy = public_egress
    address = ipaddress.ip_address(PUBLIC_TEST_NET)
    assert not any(
        address in ipaddress.ip_network(r, strict=False)
        for r in REFUSED_RANGES
        if ipaddress.ip_network(r, strict=False).version == 4
    )
    started = time.monotonic()
    status = _connect(docker, image, network, f"{PUBLIC_TEST_NET}:443", wait_s=30)
    waited = time.monotonic() - started
    assert status.startswith("HTTP/"), (
        f"squid gave no answer within 30 s (its connect_timeout is above that): {status!r}"
    )
    assert " 403 " not in f" {status} ", status
    logged: list[str] = []
    deadline = time.monotonic() + 10
    while not logged and time.monotonic() < deadline:
        logged = [
            result
            for host, result in proxy_requests(proxy.directory / "access.log")
            if host == PUBLIC_TEST_NET
        ]
        if not logged:
            time.sleep(0.5)
    assert logged, f"squid logged no request for {PUBLIC_TEST_NET}"
    assert not any(result.startswith("TCP_DENIED") for result in logged), logged
    assert waited <= 45, waited
