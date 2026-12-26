"""BEN-002 (#465, criterion 3, as amended on the issue): no file under
``bench/tests`` names an IP address or a host that a test could reach
outside the box.

Every IP address, URL host and host name in ``bench/tests`` must be on one
of these lists:

- loopback: ``127.0.0.0/8``, ``::1`` and ``localhost``;
- the documentation ranges: ``192.0.2.0/24``, ``198.51.100.0/24`` and
  ``203.0.113.0/24`` (RFC 5737), ``2001:db8::/32`` (RFC 3849);
- the ranges squid refuses, ``REFUSED_RANGES``, imported;
- the reserved names (RFC 2606): ``example.org``, ``example.com``,
  ``example.net`` and the names under them, and any name ending in
  ``.example``, ``.test`` or ``.invalid``;
- every suite's ``egress_hosts``, imported from the suites;
- the provider and vendor hosts the committed code names, read from it:
  the default API address of each of ``config.PROVIDERS``,
  ``config.OPENROUTER_HOST``, and the hosts of ``vendor.SOURCES``'
  repositories and assets;
- ``json-schema.org``, only as the value of a ``$schema`` key.

In a Python file, host names are looked for in its strings and comments
(code such as ``module.attribute`` is not a host); URLs and IP addresses
are looked for everywhere. Other files are read whole. A URL host with no
dot (``proxy``, ``postgres``) is a name on the attempt's own network or
the box, not a host outside it. This file is not scanned: it names
addresses outside the lists to test the scan itself, and reaches none.
"""

from __future__ import annotations

import io
import ipaddress
import re
import tokenize
import urllib.parse
from pathlib import Path

from callgate_bench import config, vendor
from callgate_bench.containers import REFUSED_RANGES
from callgate_bench.suites import SUITES

SELF = Path(__file__).resolve()
TESTS = SELF.parent

LOOPBACK_NETWORKS = ("127.0.0.0/8", "::1/128")
DOCUMENTATION_NETWORKS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
RESERVED_DOMAINS = ("example.org", "example.com", "example.net")
RESERVED_SUFFIXES = (".example", ".test", ".invalid")
LOOPBACK_NAMES = ("localhost",)

# The last labels that make a dotted word in a string a host name. A word
# ending in a file's extension (`run.sh`, `x.py`) is not one.
HOST_TLDS = frozenset(
    "com org net io ai dev app co gov edu info biz cloud xyz me us uk de fr nl jp cn ru in"
    " example test invalid localhost local internal".split()
)

IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\w.]*\d)")
# A run of hex digits, dots and colons with two colons or more, and a
# prefix length if one follows. It is an IPv6 literal only if it parses as
# one; a short run of digits and colons alone (`x[::2]`, `1::2`) is a
# slice, not an address.
IPV6 = re.compile(r"(?<![\w:.])([0-9A-Fa-f.]*(?::[0-9A-Fa-f.]*){2,})(/\d{1,3})?(?![\w:])")
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://([^/\s\"'`<>?#]+)", re.IGNORECASE)
HOST = re.compile(r"(?<![\w.@-])((?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+([a-z]{2,}))(?![\w-]|\.\w)")
SCHEMA_VALUE = re.compile(r"\$schema\W{0,10}https?://json-schema\.org/")


def _networks(ranges) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(r, strict=False) for r in ranges]


def _host_of(url: str) -> str:
    return (urllib.parse.urlsplit(url).hostname or "").lower()


def _suite_hosts() -> set[str]:
    return {
        host.lower()
        for suite in SUITES.values()
        if isinstance(suite.egress_hosts, tuple)
        for host in suite.egress_hosts
    }


def _committed_hosts() -> set[str]:
    hosts = {config.OPENROUTER_HOST.lower()}
    hosts |= {_host_of(url) for url, _ in config.PROVIDERS.values() if url}
    for source in vendor.SOURCES.values():
        hosts.add(_host_of(source.repository))
        hosts |= {_host_of(asset.url) for asset in source.assets}
    return hosts - {""}


LISTS = {
    "loopback": _networks(LOOPBACK_NETWORKS),
    "the documentation ranges": _networks(DOCUMENTATION_NETWORKS),
    "REFUSED_RANGES": _networks(REFUSED_RANGES),
}
SUITE_HOSTS = _suite_hosts()
COMMITTED_HOSTS = _committed_hosts()
WHICH = (
    "loopback, the documentation ranges (RFC 5737, RFC 3849) or REFUSED_RANGES for an"
    " address; for a name: localhost, example.org, example.com, example.net or a name"
    " under them, a name ending in .example, .test or .invalid, a suite's egress_hosts,"
    " a provider or vendor host the committed code names, or json-schema.org as a"
    " $schema value"
)


def _address_allowed(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return any(
        address in network
        for networks in LISTS.values()
        for network in networks
        if network.version == address.version
    )


def _name_allowed(host: str, line: str) -> bool:
    host = host.lower().rstrip(".")
    try:
        return _address_allowed(ipaddress.ip_address(host.strip("[]")))
    except ValueError:
        pass
    if host in LOOPBACK_NAMES or host in SUITE_HOSTS or host in COMMITTED_HOSTS:
        return True
    if any(host == d or host.endswith("." + d) for d in RESERVED_DOMAINS):
        return True
    if host.endswith(RESERVED_SUFFIXES):
        return True
    return host == "json-schema.org" and bool(SCHEMA_VALUE.search(line))


def _prose(path: Path, text: str) -> list[tuple[int, str]]:
    """The strings and comments of a Python file, with their line numbers;
    the whole of any other file, line by line."""
    if path.suffix != ".py":
        return list(enumerate(text.splitlines(), start=1))
    kinds = ("STRING", "COMMENT", "FSTRING_MIDDLE")
    parts = []
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if tokenize.tok_name[token.type] in kinds:
            for offset, piece in enumerate(token.string.splitlines()):
                parts.append((token.start[0] + offset, piece))
    return parts


def _ipv6(match: re.Match) -> str | None:
    run, prefix = match.group(1), match.group(2) or ""
    try:
        ipaddress.ip_network(run + prefix, strict=False)
    except ValueError:
        return None
    slice_like = not prefix and "." not in run and not re.search(r"[A-Fa-f]", run)
    if slice_like and run.count(":") <= 2:
        return None
    return run + prefix


def names_in(path: Path) -> list[tuple[int, str, str]]:
    """Each address or host ``path`` names: its line, the name, and the
    line's text (for the ``$schema`` rule)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    found = []
    for number, line in enumerate(lines, start=1):
        for match in IPV4.finditer(line):
            try:
                ipaddress.ip_network(match.group(0), strict=False)
            except ValueError:
                continue
            found.append((number, match.group(0), line))
        for match in IPV6.finditer(line):
            literal = _ipv6(match)
            if literal:
                found.append((number, literal, line))
        for match in URL.finditer(line):
            # A `unix://` URL (`DOCKER_HOST`) names a socket on this box's
            # file system, never a host on a network.
            # Only before a path, or a value put there.
            if re.match(r"unix://[/{]", match.group(0), re.IGNORECASE):
                continue
            host = _host_of(match.group(0))
            # A name with no dot (`proxy`, `postgres`) is a name on the
            # attempt's own network or the box, which no outside resolver
            # answers.
            if "." in host or ":" in host:
                found.append((number, host, line))
    for number, piece in _prose(path, text):
        line = lines[number - 1] if number <= len(lines) else piece
        for match in HOST.finditer(piece):
            if match.group(2).lower() in HOST_TLDS:
                found.append((number, match.group(1), line))
    return found


def _address(name: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_network(name.strip("[]"), strict=False).network_address
    except ValueError:
        return None


def test_ben_002_no_test_names_a_host_outside_the_allowed_lists() -> None:
    outside = []
    for path in sorted(
        p for p in TESTS.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p != SELF
    ):
        for number, name, line in names_in(path):
            address = _address(name)
            allowed = (
                _address_allowed(address) if address is not None else _name_allowed(name, line)
            )
            if not allowed:
                outside.append(f"{path.relative_to(TESTS.parent)}:{number}: {name}")
    assert not outside, (
        "these names are on no allowed list; each would have to be on one of: "
        + WHICH
        + "\n"
        + "\n".join(dict.fromkeys(outside))
    )


def test_ben_002_the_scan_finds_each_kind_of_name(tmp_path) -> None:
    """The scan itself: each kind of name it must see, in a Python file's
    strings, and nothing in code."""
    sample = tmp_path / "test_sample.py"
    sample.write_text(
        "import os.path\n"
        "A = '8.8.4.4'\n"
        "B = 'https://live.example-host.com/x'\n"
        "C = '[2606:4700::1111]:443'\n"
        "D = 'svc.internal'\n"
        "E = x[::2]\n"
        "# reaches cdn.jsdelivr.net\n"
        "F = os.path.join('a', 'b')\n",
        encoding="utf-8",
    )
    names = [name for _, name, _ in names_in(sample)]
    assert "8.8.4.4" in names, names
    assert "live.example-host.com" in names, names
    assert "2606:4700::1111" in names, names
    assert "svc.internal" in names, names
    assert "cdn.jsdelivr.net" in names, names
    assert not any(n in names for n in ("os.path", "os.path.join", "::2")), names


def test_ben_002_the_allowed_lists_hold_what_the_issue_names() -> None:
    """The lists are what #465 says, and the imported ones are not empty."""
    assert "fc.yahoo.com" in SUITE_HOSTS, SUITE_HOSTS
    assert {"api.anthropic.com", "openrouter.ai", "storage.mcpmark.ai"} <= COMMITTED_HOSTS, (
        COMMITTED_HOSTS
    )
    for allowed in ("127.0.0.1", "::1", "192.0.2.1", "2001:db8::1", "10.0.0.1", "::ffff:10.0.0.1"):
        assert _address_allowed(ipaddress.ip_address(allowed)), allowed
    for outside in ("1.1.1.1", "93.184.215.14", "8.8.8.8", "2606:4700::1111"):
        assert not _address_allowed(ipaddress.ip_address(outside)), outside
    for allowed in (
        "localhost",
        "example.net",
        "a.example.org",
        "x.test",
        "y.invalid",
        "z.example",
    ):
        assert _name_allowed(allowed, ""), allowed
    assert not _name_allowed("json-schema.org", "url = 'https://json-schema.org/'")
    assert _name_allowed(
        "json-schema.org", '"$schema": "https://json-schema.org/draft/2020-12/schema"'
    )
    for outside in ("example.co", "notexample.com", "evil.com", "yahoo.com"):
        assert not _name_allowed(outside, ""), outside
