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

import subprocess
from pathlib import Path

import pytest

from callgate_bench.containers import (
    PROXY_PART,
    PROXY_SUITE,
    PUBLIC,
    Egress,
    Unrunnable,
    docker_command,
    image_ref,
    reached_hosts,
    squid_config,
    suite_egress,
)

SUBNET = "172.30.7.0/24"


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


def test_ben_002_an_ip_literal_host_is_refused_in_allow_list_mode(egress) -> None:
    docker, image, network = egress
    connect = (
        "exec 3<>/dev/tcp/proxy/3128;"
        " printf 'CONNECT 93.184.215.14:443 HTTP/1.1\\r\\nHost: 93.184.215.14:443\\r\\n\\r\\n' >&3;"
        " head -1 <&3"
    )
    done = _on_the_network(docker, image, network, connect)
    assert " 403 " in done.stdout, (done.stdout, done.stderr)


def test_ben_002_an_attempts_container_resolves_no_outside_name(egress) -> None:
    docker, image, network = egress
    outside = _on_the_network(docker, image, network, "getent hosts example.org")
    assert outside.returncode != 0, f"resolved an outside name: {outside.stdout}"
    inside = _on_the_network(docker, image, network, "getent hosts proxy")
    assert inside.returncode == 0, "the proxy's own name did not resolve"
