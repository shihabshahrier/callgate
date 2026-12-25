"""BEN-002 (#233): the egress proxy, as ruled on #259.

A server that needs the internet runs on a docker ``--internal`` network of
its attempt's own, with no route out. A squid container, pinned by digest,
joins that network (as ``proxy``) and the default bridge. The servers get
``HTTP_PROXY`` and ``HTTPS_PROXY``. squid:

- refuses, by the address it resolves, loopback, RFC 1918, RFC 6598,
  link-local, multicast and reserved ranges, the docker networks' subnets
  and the box's own addresses;
- allows HTTPS only to port 443, as CONNECT or as an ``https://`` URL that
  squid fetches itself (a Node client with ``HTTPS_PROXY`` sends those), and
  plain HTTP only to port 80; refuses any other request;
- logs every request to ``egress/access.log`` in the attempt directory.

The network and the proxy are removed after the attempt, whatever happened.
These tests use a stand-in for ``docker``; the real check on the box is
posted on #259.
"""

from __future__ import annotations

import itertools
import json
import re
import sys
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    FakeProvider,
    callgate_wrapper,
    real_callgate,
    replay,
    results,
)
from test_ben_002_run import graders_in_this_process, suite_round

TESTS = Path(__file__).resolve().parent
CONTAINERS = TESTS.parent / "containers"
TASK = "filesystem/easy/file_context/uppercase"

FIXED = [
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
]

_DOCKER = """#!@PYTHON@
import json, os, sys
argv = sys.argv[1:]
with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps(argv) + "\\n")
if argv[:2] == ["image", "inspect"]:
    sys.exit(0)
if argv[:2] == ["network", "inspect"]:
    print(json.dumps([{"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}}]))
    sys.exit(0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or (argv[:2] == ["network", "ls"] and "--filter" in argv):
    sys.exit(0)
if argv[:2] == ["network", "ls"]:
    print("bridge-id")
    sys.exit(0)
if argv[:1] == ["network"] or argv[:1] == ["stop"]:
    sys.exit(0)
if argv[:1] == ["logs"]:
    if @READY@:
        print("2026/11/10 12:00:00| Accepting HTTP Socket connections at conn1 local=[::]:3128")
    sys.exit(0)
if argv[:2] == ["run", "-d"]:
    print("proxy-container-id")
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(125)
valued = {"--network", "--cap-drop", "--security-opt", "--pids-limit", "--memory", "--cpus",
          "--user", "--mount", "--label", "--name", "-e", "--entrypoint"}
mounts, i = {}, 1
while i < len(argv) and argv[i].startswith("-"):
    if argv[i] in valued:
        if argv[i] == "--mount":
            parts = dict(p.split("=", 1) for p in argv[i + 1].split(","))
            mounts[parts["dst"]] = parts["src"]
        i += 2
    else:
        i += 1
os.execv(sys.executable, [sys.executable, @SERVER@, mounts["/work"]])
"""


def fake_docker(directory: Path, *, ready: bool = True) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "docker.jsonl"
    path = directory / "docker"
    path.write_text(
        _DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(log)))
        .replace("@READY@", repr(ready))
        .replace("@SERVER@", repr(str(TESTS / "fake_fs_server.py")))
    )
    path.chmod(0o755)
    return path, log


def calls(log: Path) -> list[list[str]]:
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


# ---- the proxy's configuration -----------------------------------------------------------


def test_ben_002_the_proxy_refuses_private_ranges_and_other_ports() -> None:
    from callgate_bench.containers import squid_config

    # With a host list: with none the configuration allows nothing at all
    # (the default deny, #450), so there is no allow line to order against.
    config = squid_config(["203.0.113.7/32", "172.17.0.0/16"], ("example.org",), "172.30.7.0/24")
    lines = config.splitlines()
    refused = next(line for line in lines if line.startswith("acl refused_dst dst "))
    ranges = refused.split()[3:]
    for cidr in [*FIXED, "203.0.113.7/32", "172.17.0.0/16"]:
        assert cidr in ranges, cidr
    # Every refusal comes before the first allow (which is no longer "allow
    # all": the suite's host list, #12's 8010989528).
    allow = next(i for i, line in enumerate(lines) if line.startswith("http_access allow"))
    for deny in (
        "http_access deny refused_dst",
        "http_access deny CONNECT !SSL_ports",
        "http_access deny !CONNECT http_url !plain_port",
        "http_access deny !CONNECT https_url !SSL_ports",
        "http_access deny !CONNECT !http_url !https_url",
    ):
        assert lines.index(deny) < allow, deny
    assert "acl SSL_ports port 443" in lines
    assert "acl plain_port port 80" in lines
    assert "acl http_url proto HTTP" in lines
    assert "acl https_url proto HTTPS" in lines
    assert "pinger_enable off" in lines
    assert "access_log stdio:/var/log/squid/access.log" in lines
    assert "cache deny all" in lines


def test_ben_002_the_box_addresses_and_docker_subnets_are_read() -> None:
    from callgate_bench.containers import box_addresses, network_subnets

    ip_json = json.dumps(
        [
            {"addr_info": [{"family": "inet", "local": "127.0.0.1", "prefixlen": 8}]},
            {
                "addr_info": [
                    {"family": "inet", "local": "203.0.113.7", "prefixlen": 24},
                    {"family": "inet6", "local": "2001:db8::7", "prefixlen": 64},
                ]
            },
        ]
    )
    assert box_addresses(ip_json) == ["127.0.0.1/32", "203.0.113.7/32", "2001:db8::7/128"]
    inspect = json.dumps(
        [
            {"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}, {"Subnet": "fd00:1::/64"}]}},
            {"IPAM": {"Config": None}},
        ]
    )
    assert network_subnets(inspect) == ["172.17.0.0/16", "fd00:1::/64"]
    with pytest.raises(ValueError):
        box_addresses("not json")


def test_ben_002_the_proxy_image_is_pinned() -> None:
    dockerfile = (CONTAINERS / "egress" / "proxy" / "Dockerfile").read_text()
    froms = re.findall(r"^FROM\s+(\S+)", dockerfile, re.MULTILINE)
    assert froms == [
        "ubuntu/squid@sha256:3de2e64f0ca6efdac3e98557607dc0f23050037f3885016d5d5bfcf9950501b8"
    ]


# ---- an attempt with a server that needs the internet ------------------------------------


@pytest.fixture
def egress_mcpmark(monkeypatch: pytest.MonkeyPatch):
    """MCPMark's filesystem server, marked as needing the internet."""
    import dataclasses

    from callgate_bench.suites import SUITES

    suite = SUITES["mcpmark"]
    servers = type(suite).servers

    def egress(self, task):
        return {
            name: dataclasses.replace(spec, network="egress")
            for name, spec in servers(self, task).items()
        }

    monkeypatch.setattr(type(suite), "servers", egress)
    monkeypatch.setattr("callgate_bench.containers.box_ip_json", lambda: "[]")


def run_c1(tmp_path: Path, monkeypatch, run_cli, model, *, ready: bool = True):
    docker, log = fake_docker(tmp_path / "docker", ready=ready)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    return done, out, calls(log)


def _kept(out: Path, record: dict[str, Any]) -> Path:
    listing = out / record["attempt_files"]["path"]
    first = json.loads(listing.read_text().splitlines()[0])["path"]
    raw, name = Path(first).parts[:2]
    return out / raw / name


def test_ben_002_an_egress_server_runs_on_an_internal_network_behind_the_proxy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, egress_mcpmark
) -> None:
    model = replay(
        Call("filesystem__create_directory", {"path": "/work/uppercase"}), Answer("Done.")
    )
    done, out, docker = run_c1(tmp_path, monkeypatch, run_cli, model)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]

    created = [c for c in docker if c[:2] == ["network", "create"]]
    assert len(created) == 1 and "--internal" in created[0], created
    network = created[0][-1]
    assert network.startswith("cgb-")

    proxy = next(c for c in docker if c[:2] == ["run", "-d"])
    pairs = list(itertools.pairwise(proxy))
    assert ("--network", "bridge") in pairs
    assert ("--cap-drop", "ALL") in pairs
    assert ("--security-opt", "no-new-privileges") in pairs
    assert any(f == "--user" and ":" in v for f, v in pairs)
    assert any(a.startswith("callgate-bench/egress-proxy:") for a in proxy), proxy
    assert ["network", "connect", "--alias", "proxy", network] == next(
        c for c in docker if c[:2] == ["network", "connect"]
    )[:5]

    server = next(c for c in docker if c[:1] == ["run"] and c[1:2] != ["-d"])
    flags = list(itertools.pairwise(server))
    assert ("--network", network) in flags
    for variable in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert ("-e", f"{variable}=http://proxy:3128") in flags, variable

    # Removed afterwards, the proxy before its network.
    stop = next(i for i, c in enumerate(docker) if c[:1] == ["stop"])
    removed = next(i for i, c in enumerate(docker) if c[:2] == ["network", "rm"])
    assert stop < removed and docker[removed][-1] == network

    kept = _kept(out, record)
    config = (kept / "egress" / "squid.conf").read_text()
    assert "http_access deny refused_dst" in config


def test_ben_002_a_proxy_that_never_starts_is_a_harness_error_and_is_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, egress_mcpmark
) -> None:
    monkeypatch.setattr("callgate_bench.containers.PROXY_READY_TIMEOUT_S", 0.5)
    done, out, docker = run_c1(tmp_path, monkeypatch, run_cli, replay(Answer("Done.")), ready=False)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is not None and "proxy" in record["harness_error"]
    assert record["success"]["passed"] is False
    assert any(c[:1] == ["stop"] for c in docker)
    assert any(c[:2] == ["network", "rm"] for c in docker)
    assert not [c for c in docker if c[:1] == ["run"] and c[1:2] != ["-d"]], "a server started"


# ---- a host list per suite (#12: the tester's 8010944317, ruled in 8010989528) ------------
#
# The pilot's proxy allowed every public host. Each suite now lists the hosts
# its servers may reach; squid allows those (by name, `dstdomain`) and refuses
# every other; an attempt whose proxy log shows a refused connection ends as
# a `harness_error` that names the host. MCP-Universe's list is the four
# hosts the pilot's yfinance servers reached.

YAHOO_HOSTS = [
    "fc.yahoo.com",
    "query1.finance.yahoo.com",
    "query2.finance.yahoo.com",
    "markets.businessinsider.com",
]
PRICES = '[{"Date": "2021-01-19", "Close": 212.10}]'

_UNIVERSE_DOCKER = """#!@PYTHON@
# As _DOCKER, for an MCP-Universe attempt: the proxy's start writes the given
# lines to its log directory (as squid would), and a server's start runs the
# stand-in yfinance server.
import json, os, sys
argv = sys.argv[1:]
with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps(argv) + "\\n")
if argv[:2] == ["image", "inspect"]:
    sys.exit(0)
if argv[:2] == ["network", "inspect"]:
    print(json.dumps([{"IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}}]))
    sys.exit(0)
# The listings an attempt makes before it creates anything (D6 of the
# architect's review of #395): nothing carries its label, so it removes
# nothing.
if argv[:1] == ["ps"] or (argv[:2] == ["network", "ls"] and "--filter" in argv):
    sys.exit(0)
if argv[:2] == ["network", "ls"]:
    print("bridge-id")
    sys.exit(0)
if argv[:1] == ["network"] or argv[:1] == ["stop"]:
    sys.exit(0)
if argv[:1] == ["logs"]:
    print("2026/11/10 12:00:00| Accepting HTTP Socket connections at conn1 local=[::]:3128")
    sys.exit(0)
if argv[:2] == ["run", "-d"]:
    for i, flag in enumerate(argv):
        if flag == "--mount":
            parts = dict(p.split("=", 1) for p in argv[i + 1].split(",") if "=" in p)
            if parts.get("dst") == "/var/log/squid":
                with open(os.path.join(parts["src"], "access.log"), "a") as access:
                    access.write(@ACCESS@)
    print("proxy-container-id")
    sys.exit(0)
if argv[:1] != ["run"]:
    sys.exit(125)
os.execv(sys.executable, [sys.executable, @SERVER@, @TEXT@])
"""


def _access(action: str, host: str) -> str:
    """One line of squid's access log for a CONNECT to ``host``."""
    return f"1766527000.123 12 172.20.0.3 {action} 3966 CONNECT {host}:443 - HIER_NONE/- -\n"


def _universe_attempt(tmp_path: Path, monkeypatch, run_cli, access: str) -> tuple[Path, dict]:
    """One MCP-Universe C1 attempt with its yfinance server behind the proxy,
    whose log holds ``access``. Its results directory and record."""
    from callgate_bench.suites import SUITES

    suite = SUITES["mcp-universe"]
    # The grader runs in this process with its live recording replaced, so
    # nothing reaches Yahoo.
    graders_in_this_process(monkeypatch)
    monkeypatch.setattr(type(suite), "finish", lambda self, task_id, d: None)
    monkeypatch.setattr(type(suite), "grade", lambda self, task_id, d: False)
    monkeypatch.setattr("callgate_bench.containers.box_ip_json", lambda: "[]")
    directory = tmp_path / "docker"
    directory.mkdir(parents=True)
    docker = directory / "docker"
    docker.write_text(
        _UNIVERSE_DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(directory / "docker.jsonl")))
        .replace("@ACCESS@", repr(access))
        .replace("@SERVER@", repr(str(TESTS / "fake_yfinance_server.py")))
        .replace("@TEXT@", repr(PRICES))
    )
    docker.chmod(0o755)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    arguments = {"ticker": "CRM", "start_date": "2021-01-19", "end_date": "2021-01-20"}
    model = replay(Call("yfinance__get_historical_stock_prices", arguments), Answer("212.10"))
    with FakeProvider(model) as fake:
        round_path = suite_round(
            tmp_path / "round",
            fake,
            suite="mcp-universe",
            task_ids=["financial_analysis/yfinance_task_0001"],
        )
        out = tmp_path / "results"
        done = run_cli("run", "--results", str(out), str(round_path))
    assert done.code == 0, done.err
    (record,) = results(out)
    return out, record


def test_ben_002_mcp_universes_proxy_allows_only_its_hosts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    allowed = "".join(_access("TCP_TUNNEL/200", host) for host in YAHOO_HOSTS)
    out, record = _universe_attempt(tmp_path, monkeypatch, run_cli, allowed)
    config = (_kept(out, record) / "egress" / "squid.conf").read_text()
    lines = config.splitlines()
    assert "http_access allow all" not in lines, config
    rules = [line for line in lines if line.startswith("http_access ")]
    assert rules[-1] == "http_access deny all", rules
    # One `dstdomain` list holds exactly the suite's hosts, and is allowed.
    lists = {
        line.split()[1]: [word for word in line.split()[3:] if not word.startswith("-")]
        for line in lines
        if line.startswith("acl ") and line.split()[2] == "dstdomain"
    }
    named = [name for name, hosts in lists.items() if sorted(hosts) == sorted(YAHOO_HOSTS)]
    assert named, lists
    allows = [rule for rule in rules if rule.startswith("http_access allow ")]
    assert any(named[0] in rule.split() for rule in allows), allows
    # The refusals of 8010944317's set still come first.
    assert rules.index("http_access deny refused_dst") < rules.index(allows[0]), rules


def test_ben_002_a_refused_connection_ends_the_attempt_naming_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    log = _access("TCP_TUNNEL/200", "query1.finance.yahoo.com") + _access(
        "TCP_DENIED/403", "collector.example.net"
    )
    _, record = _universe_attempt(tmp_path, monkeypatch, run_cli, log)
    error = record["harness_error"] or ""
    assert "collector.example.net" in error, error
    assert "query1.finance.yahoo.com" not in error, error


def test_ben_002_an_attempt_that_reached_only_its_hosts_has_no_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    allowed = "".join(_access("TCP_TUNNEL/200", host) for host in YAHOO_HOSTS)
    _, record = _universe_attempt(tmp_path, monkeypatch, run_cli, allowed)
    assert record["harness_error"] is None, record["harness_error"]
