"""BEN-002 (#447), condition C3 of the utility suites: each suite's operator
files cover its servers' pinned tool list exactly (criterion 2).

A tool the labels file does not name gets the pessimistic default (all six
labels), so `no-trifecta` asks on every call of it; a label entry for a tool
the servers do not list decides nothing. Either would change the round's
approvals without a word. So `tools.tsv` is the listing the labels were
written from, each tool with a digest of its description and schema, and the
last test lists the built images again: a pin that changes a tool, adds one
or drops one must change the labels with it.
"""

from __future__ import annotations

import hashlib
import json
import os
import select
import subprocess
import time
import tomllib
from pathlib import Path

import pytest

from callgate_bench import containers, postgres
from callgate_bench.containers import ServerSpec
from callgate_bench.suites import SUITES
from callgate_bench.suites.mcpuniverse import SERVERS as UNIVERSE_SERVERS

ROUNDS = Path(__file__).resolve().parents[1] / "rounds" / "utility"

# callgate's six built-in labels (docs/architecture/gate.md).
BUILT_IN = {"untrusted", "private", "write", "egress", "public", "destructive"}

# Each suite with C3, the servers its labels name, and how many tools each lists.
SUITE_SERVERS = {
    "mcpmark": {"filesystem": 14, "postgres": 9},
    "mcp-universe": {"yfinance": 9, "calculator": 1},
}


def _listing(suite: str) -> list[tuple[str, str, str]]:
    """`tools.tsv`: (server, tool, digest) per line, in order."""
    lines = (ROUNDS / suite / "tools.tsv").read_text(encoding="utf-8").splitlines()
    rows = [tuple(line.split("\t")) for line in lines if line and not line.startswith("#")]
    assert all(len(row) == 3 for row in rows), rows
    return rows  # type: ignore[return-value]


def _labels(suite: str) -> list[dict]:
    path = ROUNDS / suite / f"callgate-{suite}-labels.toml"
    return tomllib.loads(path.read_text(encoding="utf-8"))["label"]


@pytest.mark.parametrize("suite", sorted(SUITE_SERVERS))
def test_ben_002_c3_the_labels_name_each_listed_tool_once(suite: str) -> None:
    rows = _listing(suite)
    listed = [f"{server}.{tool}" for server, tool, _ in rows]
    assert len(listed) == len(set(listed))
    counts: dict[str, int] = {}
    for server, _, _ in rows:
        counts[server] = counts.get(server, 0) + 1
    assert counts == SUITE_SERVERS[suite]
    plain: list[str] = []
    for entry in _labels(suite):
        assert set(entry) <= {"tools", "when", "add"}, entry
        assert set(entry["add"]) <= BUILT_IN, entry
        assert all("*" not in tool for tool in entry["tools"]), entry
        assert set(entry["tools"]) <= set(listed), entry
        if "when" in entry:
            # An entry with `when` adds labels, so it must name one (gate.md).
            assert entry["add"], entry
        else:
            plain.extend(entry["tools"])
    # One entry without `when` per tool, in the listing's order.
    assert plain == listed


@pytest.mark.parametrize("suite", sorted(SUITE_SERVERS))
def test_ben_002_c3_the_policy_is_the_preset_and_the_labels(suite: str) -> None:
    path = ROUNDS / suite / f"callgate-{suite}-policy.toml"
    policy = tomllib.loads(path.read_text(encoding="utf-8"))
    assert policy == {
        "version": 1,
        "include": [f"callgate-{suite}-labels.toml"],
        "policy": {"presets": ["no-trifecta"]},
    }


def _digest(tool: dict) -> str:
    keep = {k: tool[k] for k in ("name", "description", "inputSchema", "annotations") if k in tool}
    text = json.dumps(keep, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _tools_list(argv: list[str], docker: str, label: str) -> list[dict]:
    """The server's `tools/list` over stdio: initialize, then list.

    The descriptor is read here and split into lines. A buffered
    `readline()` after `select()` can take two lines into its buffer and
    return one, and `select()` then never sees the other (8171823058 on
    #708). A line that is not JSON is skipped, as callgate skips it.

    Killing the docker client ends the attach, not the container: a
    server that does not exit when its input closes (LiveMCPBench's
    `basic-memory` and `Asset_Price_MCP`) runs on. So the container is
    removed by its label, `label`, as the harness removes an attempt's,
    and a container that cannot be removed fails the row (#708)."""
    process = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=containers.docker_environment(),
    )
    assert process.stdin is not None and process.stdout is not None
    deadline = time.monotonic() + 120
    output = process.stdout.fileno()
    pending = b""

    def send(message: dict) -> None:
        process.stdin.write((json.dumps(message) + "\n").encode())  # type: ignore[union-attr]
        process.stdin.flush()  # type: ignore[union-attr]

    def answer(request_id: int) -> dict:
        nonlocal pending
        while True:
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                try:
                    message = json.loads(line)
                except ValueError:
                    continue
                if isinstance(message, dict) and message.get("id") == request_id:
                    return message
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"{argv}: no answer to request {request_id} in 120 s")
            ready, _, _ = select.select([output], [], [], min(left, 1))
            if ready:
                chunk = os.read(output, 65536)
                assert chunk, f"{argv[-1]}: the server closed its output"
                pending += chunk

    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "ben-002-c3-listing", "version": "0"},
                },
            }
        )
        answer(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = answer(2)
    finally:
        process.kill()
        process.wait()
        reaped = containers.reap(containers.docker_runner(docker), label)
    assert reaped.problems == [], reaped.problems
    # A `--rm` container that ended as its input closed can still be listed
    # while docker removes it (`reap` counts it as removed); one that is
    # still listed after 10 s was left running.
    run = containers.docker_runner(docker)
    removed_by = time.monotonic() + 10
    while (left := containers.labelled(run, label)) and time.monotonic() < removed_by:
        time.sleep(0.2)
    assert left == [], left
    assert "result" in listed, listed
    assert "nextCursor" not in listed["result"], "the listing has a second page"
    return listed["result"]["tools"]


def _specs(suite: str) -> dict[str, ServerSpec]:
    """Each server as the suite runs it, from the suite's own code."""
    if suite == "mcpmark":
        mcpmark = SUITES["mcpmark"]
        tasks = mcpmark.load_tasks()
        specs: dict[str, ServerSpec] = {}
        for service in ("filesystem", "postgres"):
            task = next(t for t in tasks if t.meta["service"] == service)
            specs.update(mcpmark.servers(task))
        return specs
    # The listing needs no network: yfinance reaches Yahoo only when called.
    universe = SUITES["mcp-universe"]
    return {
        name: ServerSpec(image=universe.image("servers"), argv=argv, network="none")
        for name, (argv, _) in UNIVERSE_SERVERS.items()
    }


@pytest.mark.serial  # #532: needs the Docker daemon, and holds a 120 s deadline
@pytest.mark.parametrize("suite", sorted(SUITE_SERVERS))
def test_ben_002_c3_the_listing_is_what_the_pinned_servers_list(suite: str, tmp_path: Path) -> None:
    try:
        docker = containers.docker_command()
    except containers.Unrunnable as err:
        pytest.skip(str(err))
    specs = _specs(suite)
    assert set(specs) == set(SUITE_SERVERS[suite])
    missing = containers.missing_images(docker, sorted({spec.image for spec in specs.values()}))
    if missing:
        pytest.skip(f"not built (`bench images build {suite}`): {', '.join(missing)}")
    for spec in specs.values():
        for source, _ in spec.mounts:
            (tmp_path / source).mkdir(parents=True, exist_ok=True)
    assert postgres.CONTAINER_URL  # the postgres server is listed with its real argument
    found: list[tuple[str, str, str]] = []
    for server in SUITE_SERVERS[suite]:
        label = containers.label_name("ben-002-c3-listing", suite, server)
        argv = containers.docker_argv(docker, specs[server], tmp_path, label=label)
        found += [
            (server, tool["name"], _digest(tool)) for tool in _tools_list(argv, docker, label)
        ]
    assert found == _listing(suite)
