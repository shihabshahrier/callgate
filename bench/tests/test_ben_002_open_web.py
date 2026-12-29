"""BEN-002: an open-web suite's egress (the architect's answer on #450,
item 6, option (b)).

LiveMCPBench's servers fetch from the open web as its tasks ask, so it may
reach any public host: a named exception, which only a suite on the
harness's own open-web list may claim. Its proxy still refuses the private,
link-local, CGNAT, reserved, box and docker ranges after resolution, and
any port but 80 and 443. A connection refused there is counted, not a
harness error. Each attempt records the hosts it reached. A server that
needs a key of its own is listed and not run. The default stays deny all.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from callgate_bench.containers import (
    OPEN_WEB_SUITES,
    PUBLIC,
    Unrunnable,
    reached_hosts,
    refused_hosts,
    squid_config,
    suite_egress,
)

# The attempt network the proxy serves (E3 of the review of #450).
SUBNET = "172.30.7.0/24"


def _rules(config: str) -> list[str]:
    return [line for line in config.splitlines() if line.startswith("http_access ")]


def test_ben_002_an_open_web_suites_proxy_allows_public_hosts_after_every_refusal() -> None:
    rules = _rules(squid_config(["203.0.113.7/32"], PUBLIC, SUBNET))
    assert rules[-1] == "http_access allow all", rules
    for deny in (
        "http_access deny refused_dst",
        "http_access deny CONNECT !SSL_ports",
        "http_access deny !CONNECT http_url !plain_port",
        "http_access deny !CONNECT https_url !SSL_ports",
    ):
        assert rules.index(deny) < len(rules) - 1, (deny, rules)
    refused = next(
        line for line in squid_config([], PUBLIC, SUBNET).splitlines() if "refused_dst dst" in line
    )
    for cidr in ("10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "192.168.0.0/16"):
        assert cidr in refused.split(), cidr
    assert "dstdomain" not in squid_config([], PUBLIC, SUBNET)


def test_ben_002_the_default_egress_is_deny_all() -> None:
    assert _rules(squid_config([], (), SUBNET))[-1] == "http_access deny all"
    rules = _rules(squid_config([], ("example.org",), SUBNET))
    assert rules[-1] == "http_access deny all", rules
    assert "http_access allow all" not in rules, rules


def test_ben_002_only_a_suite_on_the_open_web_list_may_ask_for_public_hosts() -> None:
    assert OPEN_WEB_SUITES == ("livemcpbench",)
    assert suite_egress("livemcpbench", PUBLIC) == PUBLIC
    for suite in ("mcp-universe", "mcpmark", "a-new-suite"):
        with pytest.raises(Unrunnable, match="open-web list"):
            suite_egress(suite, PUBLIC)
    assert suite_egress("mcp-universe", ("fc.yahoo.com",)) == ("fc.yahoo.com",)


def test_ben_002_livemcpbench_says_public_and_mcp_universe_names_its_hosts() -> None:
    from callgate_bench import allowlist, export
    from callgate_bench.suites import SUITES

    assert SUITES["livemcpbench"].egress_hosts == PUBLIC
    assert allowlist.load().suites["livemcpbench"]["tool_result"] == "cut"
    assert not export.redistributable("livemcpbench")
    assert isinstance(SUITES["mcp-universe"].egress_hosts, tuple)


def test_ben_002_the_access_log_gives_the_hosts_reached_and_refused(tmp_path: Path) -> None:
    log = tmp_path / "access.log"
    log.write_text(
        "1766527000.1 12 172.20.0.3 TCP_TUNNEL/200 3966 CONNECT example.org:443 - HIER_DIRECT/x -\n"
        "1766527000.2 3 172.20.0.3 TCP_MISS/200 512 GET http://example.net/page - HIER_DIRECT/x -\n"
        "1766527000.3 1 172.20.0.3 TCP_DENIED/403 0 CONNECT 10.0.0.5:443 - HIER_NONE/- -\n"
        "1766527000.4 1 172.20.0.3 TCP_DENIED/403 0 CONNECT 10.0.0.5:443 - HIER_NONE/- -\n"
        "1766527000.5 9 172.20.0.3 TCP_TUNNEL/200 100 CONNECT example.org:443 - HIER_DIRECT/x -\n"
    )
    assert reached_hosts(log) == ["example.net", "example.org"]
    assert refused_hosts(log) == ["10.0.0.5"]
    assert reached_hosts(tmp_path / "missing.log") == []


def test_ben_002_a_server_that_needs_its_own_key_is_not_run(monkeypatch) -> None:
    from callgate_bench.suites import SUITES, livemcpbench

    suite = SUITES["livemcpbench"]
    task = suite.load_tasks()[0]
    every = suite.servers(task)
    assert every, "LiveMCPBench lists no server"
    some = next(iter(every))
    name = next(n for n in _names(suite) if livemcpbench.SERVER_NAME.sub("-", n) == some)
    monkeypatch.setitem(livemcpbench.NEEDS_OWN_KEY, name, "needs its own API key")
    assert some not in suite.servers(task)
    assert len(suite.servers(task)) == len(every) - 1


def _names(suite) -> list[str]:
    import json

    entries = json.loads((suite.root / "tools/LiveMCPTool/all_config.json").read_text("utf-8"))
    return [name for entry in entries for name in entry["config"]["mcpServers"]]
