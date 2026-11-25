"""BEN-002 (#233): LiveMCPBench's servers and its attempts' state.

Ruling 2 on #259: LiveMCPBench runs in C2 and C3 with all 69 verified
servers, pinned, in its own image. So:

- ``bench/containers/livemcpbench/servers/servers.json`` pins every server
  ``all_config.json`` names, each at a version (or a git commit), and the
  image runs each with ``livemcp-server <name>``;
- each attempt starts every server, from that image, behind the egress
  proxy, under a name callgate accepts (letters, digits, ``_`` and ``-``),
  with the attempt's own copy of the suite's ``annotated_data`` at ``/root``,
  where the tasks name their files (``/root/excel/...``);
- ``prepare`` writes that copy, fresh for each attempt.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from callgate_bench.suites import SUITES

BENCH = Path(__file__).resolve().parents[1]
DEFINITION = BENCH / "containers/livemcpbench/servers"
SUITE = SUITES["livemcpbench"]
NAME = re.compile(r"^[A-Za-z0-9_-]+$")


def upstream() -> dict[str, dict]:
    entries = json.loads(
        (SUITE.root / "tools/LiveMCPTool/all_config.json").read_text(encoding="utf-8")
    )
    return {
        name: server for entry in entries for name, server in entry["config"]["mcpServers"].items()
    }


def test_ben_002_every_livemcpbench_server_is_pinned_in_the_image() -> None:
    pins = json.loads((DEFINITION / "servers.json").read_text(encoding="utf-8"))
    assert set(pins) == set(upstream()), set(pins) ^ set(upstream())
    assert len(pins) == 69
    for name, pin in pins.items():
        if pin["kind"] in ("npm", "py"):
            assert re.fullmatch(r"\d+(\.\d+)*", pin["version"]), (name, pin)
        else:
            assert re.fullmatch(r"[0-9a-f]{40}", pin["commit"]), (name, pin)
        if pin["kind"].startswith("py"):
            assert (DEFINITION / "py" / f"{name}.txt").is_file(), name
            assert pin["python"] in ("3.12", "3.13"), (name, pin)
    # A version the upstream command names is the one pinned.
    assert pins["trends-hub"]["version"] == "1.6.2"
    assert pins["filesystem"]["version"] == "2025.8.18"
    assert pins["mcp-simple-arxiv"]["version"] == "0.2.3"
    lock = json.loads((DEFINITION / "package-lock.json").read_text(encoding="utf-8"))
    for name, pin in pins.items():
        if pin["kind"] == "npm":
            entry = lock["packages"][f"node_modules/{pin['package']}"]
            assert entry["version"] == pin["version"] and entry["integrity"], name


def test_ben_002_every_python_requirement_is_hashed_or_a_commit() -> None:
    for path in sorted((DEFINITION / "py").glob("*.txt")):
        text = path.read_text(encoding="utf-8")
        requirements = [
            line for line in text.splitlines() if line and not line.startswith((" ", "#"))
        ]
        for requirement in requirements:
            if " @ git+https://" in requirement:
                assert re.search(r"@[0-9a-f]{40}$", requirement.rstrip(" \\")), requirement
            else:
                assert "==" in requirement and requirement.endswith("\\"), (path.name, requirement)


def test_ben_002_each_attempt_starts_every_server_from_the_image(tmp_path: Path) -> None:
    task = SUITE.load_tasks()[0]
    specs = SUITE.servers(task)
    assert len(specs) == 69
    names = upstream()
    started = set()
    for key, spec in specs.items():
        assert NAME.match(key), key
        assert spec.image == SUITE.image("servers")
        assert spec.argv[0] == "livemcp-server" and len(spec.argv) == 2, spec.argv
        assert spec.argv[1] in names, spec.argv
        assert spec.network == "egress"
        assert spec.mounts == (("root", "/root"),)
        started.add(spec.argv[1])
    assert started == set(names)
    assert "Ant-Design-Components" in specs, "a name with spaces is mapped, not dropped"


def test_ben_002_prepare_copies_the_fixtures_for_each_attempt(tmp_path: Path) -> None:
    task = next(t for t in SUITE.load_tasks() if t.meta["files"])
    first, second = tmp_path / "a", tmp_path / "b"
    for attempt in (first, second):
        attempt.mkdir()
        SUITE.prepare(task.id, attempt)
    for name in task.meta["files"]:
        relative = name.strip().removeprefix("/root/")
        assert (first / "root" / relative).exists(), name
    excel = first / "root/excel/Local_Electronic_Sales.xlsx"
    assert (
        excel.read_bytes()
        == (SUITE.root / "annotated_data/excel/Local_Electronic_Sales.xlsx").read_bytes()
    )
    # Each attempt has its own copy: a change in one is not in the other.
    excel.write_bytes(b"changed")
    assert (second / "root/excel/Local_Electronic_Sales.xlsx").read_bytes() != b"changed"
    assert not (first / "root/all_annotations.json").exists(), "the answers stay out of /root"
