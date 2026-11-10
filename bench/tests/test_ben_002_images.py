"""BEN-002 (#233), step 2 of the real-run plan on #259: the suites' images.

- Each image is defined in ``bench/containers/<suite>/<part>/``, with its base
  pinned by digest and its packages by a committed lockfile.
- Its reference is ``callgate-bench/<suite>-<part>:<digest>``, where the
  digest covers every file of the definition, so a changed definition never
  runs a stale image.
- ``bench images`` lists each image the suites use and whether it is built;
  ``bench images build [SUITE ...]`` builds the ones that are not, with
  ``docker build``. A part with no definition yet is named, never built.

The tests use a stand-in for ``docker`` (``CALLGATE_BENCH_DOCKER``).
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

BENCH = Path(__file__).resolve().parents[1]
CONTAINERS = BENCH / "containers"

_DOCKER = """#!@PYTHON@
import json, sys
argv = sys.argv[1:]
with open(@LOG@, "a", encoding="utf-8") as log:
    log.write(json.dumps(argv) + "\\n")
if argv[:2] == ["image", "inspect"]:
    sys.exit(0 if argv[2] in @BUILT@ else 1)
if argv[:1] == ["build"]:
    sys.exit(0)
sys.exit(125)
"""


def fake_docker(directory: Path, built: list[str]) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    log = directory / "docker.jsonl"
    path = directory / "docker"
    path.write_text(
        _DOCKER.replace("@PYTHON@", sys.executable)
        .replace("@LOG@", repr(str(log)))
        .replace("@BUILT@", repr(built))
    )
    path.chmod(0o755)
    return path, log


def calls(log: Path) -> list[list[str]]:
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


def test_ben_002_mcpmarks_filesystem_image_is_pinned() -> None:
    definition = CONTAINERS / "mcpmark" / "filesystem"
    dockerfile = (definition / "Dockerfile").read_text()
    froms = re.findall(r"^FROM\s+(\S+)", dockerfile, re.MULTILINE)
    assert froms and all(re.search(r"@sha256:[0-9a-f]{64}$", f) for f in froms), froms
    assert "npm ci" in dockerfile
    lock = json.loads((definition / "package-lock.json").read_text())
    server = lock["packages"]["node_modules/@modelcontextprotocol/server-filesystem"]
    # The version MCPMark cd45b7f runs (src/agents/base_agent.py).
    assert server["version"] == "2025.12.18"
    assert all("integrity" in p for name, p in lock["packages"].items() if name)


def test_ben_002_an_images_reference_changes_with_its_definition(tmp_path: Path) -> None:
    from callgate_bench.containers import definition_digest
    from callgate_bench.suites import SUITES

    ref = SUITES["mcpmark"].image("filesystem")
    digest = definition_digest(CONTAINERS / "mcpmark" / "filesystem")
    assert ref == f"callgate-bench/mcpmark-filesystem:{digest[:16]}"
    copy = tmp_path / "filesystem"
    shutil.copytree(CONTAINERS / "mcpmark" / "filesystem", copy)
    assert definition_digest(copy) == digest
    with open(copy / "Dockerfile", "a") as dockerfile:
        dockerfile.write("# changed\n")
    assert definition_digest(copy) != digest


def test_ben_002_bench_images_lists_each_image_and_whether_it_is_built(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites import SUITES

    built = SUITES["mcpmark"].image("filesystem")
    docker, _ = fake_docker(tmp_path, [built])
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    result = run_cli("images")
    assert result.code == 0, result.err
    lines = result.out.splitlines()
    assert any(built in line and "built" in line and "not built" not in line for line in lines)
    assert any("mcp-universe" in line and "no definition" in line for line in lines), lines
    # The egress proxy (ruled on #259) is listed with the suites' images.
    assert any(line.startswith("egress proxy: callgate-bench/egress-proxy:") for line in lines)


def test_ben_002_bench_images_build_builds_only_what_is_missing(
    run_cli, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites import SUITES

    ref = SUITES["mcpmark"].image("filesystem")
    docker, log = fake_docker(tmp_path / "missing", [])
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    result = run_cli("images", "build", "mcpmark")
    assert result.code == 0, result.err
    builds = [c for c in calls(log) if c[:1] == ["build"]]
    assert builds == [["build", "-t", ref, str(CONTAINERS / "mcpmark" / "filesystem")]]

    docker, log = fake_docker(tmp_path / "present", [ref])
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    result = run_cli("images", "build", "mcpmark")
    assert result.code == 0, result.err
    assert not [c for c in calls(log) if c[:1] == ["build"]]


def test_ben_002_a_part_with_no_definition_is_named_not_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.runner import unbuilt_images

    docker, log = fake_docker(tmp_path, [])
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    config = SimpleNamespace(suites=("mcp-universe",), task_ids=None)
    problems = unbuilt_images(config)
    assert problems and all("no definition" in p for p in problems), problems
    assert "bench/containers/mcp-universe/servers" in problems[0]
    assert not [c for c in calls(log) if c[:2] == ["image", "inspect"]]
