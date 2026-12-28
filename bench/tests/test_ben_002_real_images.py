"""BEN-002 (#233): the utility suites' real server images, through callgate.

These start real containers, so they run only where ``docker`` works and the
image is built (``bench images build mcp-universe``); elsewhere they skip,
saying why. They need ``CALLGATE_BIN``, as the real-run tests do, and no key
and no network: the servers run with ``--network none``.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path

import pytest
from fakes import real_callgate

from callgate_bench.containers import (
    ServerSpec,
    Unrunnable,
    docker_argv,
    docker_command,
    image_ref,
)
from callgate_bench.runner import relayed
from callgate_bench.security_run import attempt_config
from callgate_bench.suites.mcpuniverse import SERVERS


def _image_or_skip(suite: str, part: str) -> tuple[str, str]:
    """``docker`` and the built image ``suite``-``part``, or a skip."""
    try:
        docker = docker_command()
    except Unrunnable as err:
        pytest.skip(f"no docker here: {err}")
    image = image_ref(suite, part)
    inspected = subprocess.run(
        [docker, "image", "inspect", image], capture_output=True, text=True, check=False
    )
    if inspected.returncode != 0:
        pytest.skip(f"{image} is not built here (`bench images build {suite}`)")
    return docker, image


def _callgate(callgate: Path, directory: Path, *args: str) -> dict:
    done = subprocess.run(
        [str(callgate), *args, "--json", "--config", str(directory / "callgate.toml")],
        cwd=directory,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(directory)},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


async def _call_through_serve(callgate: Path, directory: Path, tool: str, arguments: dict) -> str:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    parameters = StdioServerParameters(
        command=str(callgate),
        args=["serve", "--stdio", "--config", str(directory / "callgate.toml")],
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(directory)},
        cwd=str(directory),
    )
    with (directory / "callgate.log").open("w", encoding="utf-8") as log:
        async with stdio_client(parameters, errlog=log) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await session.call_tool(
                    "call_tool", {"tool": tool, "arguments": arguments}
                )
    assert not result.is_error, result
    return "".join(block.text for block in result.content if block.type == "text")


@pytest.mark.serial  # #532: the Docker daemon
def test_ben_002_mcp_universe_server_answers_through_callgate_in_c2(tmp_path: Path) -> None:
    """The ruling on #259 after #270: MCP-Universe's image keeps the suite's own
    ``mcp`` 1.13.1, and callgate, which now accepts that SDK's 2025-era
    protocol downstream, pins its tool, offers it and calls it in C2."""
    docker, image = _image_or_skip("mcp-universe", "servers")
    callgate = real_callgate()
    argv, network = SERVERS["calculator"]
    assert network == "none"
    spec = ServerSpec(image=image, argv=argv, network=network)
    record = tmp_path / "calls-calculator.jsonl"
    commands = {
        "calculator": relayed(
            "calculator", record, docker_argv(docker, spec, tmp_path, label="ben-002-test")
        )
    }
    attempt_config(tmp_path, "mcp-universe", commands, "C2")

    listed = _callgate(callgate, tmp_path, "tools", "list")
    assert listed["servers"] == [{"name": "calculator", "status": "ok", "tools": 0}], listed
    accepted = _callgate(callgate, tmp_path, "tools", "accept", "--all")
    assert [a["tool"] for a in accepted["accepted"]] == ["calculator.calculate"], accepted

    answer = asyncio.run(
        _call_through_serve(callgate, tmp_path, "calculator.calculate", {"expression": "6*7"})
    )
    # The tool declares an output schema, so its structured content is the
    # result, normalized as JSON (TYP-003).
    assert json.loads(answer) == {"result": "42"}, answer
    calls = [json.loads(line) for line in record.read_text().splitlines() if line]
    assert [(c["tool"], c["arguments"]) for c in calls] == [("calculate", {"expression": "6*7"})], (
        calls
    )
