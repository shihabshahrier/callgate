"""catalog_ms before and after CON-001 (#485; 8250096962 there).

The bench's own catalog call (`CATALOG_CALL`, #482), timed as the harness
times it in `_load_catalog`, with no model behind it. Each run is one
dogfood attempt's start, as the runner makes it:
- a fresh directory;
- the round's config (`callgate_config`, condition C2, the default prompt)
  with `[servers] load` set;
- the lock pinned once, as `Runner.dogfood_lock` pins it;
- `callgate serve --stdio` in the bench's environment;
- the MCP SDK's client: `_handshake` (`initialize`, then `tools/list`);
- a wait, then `CATALOG_CALL` timed by the monotonic clock.

Four cells: `load` is `first_use` (before: today's behaviour,
requirement 5) or `start` (after); the wait is the median time a model took
before its first request in `phase1-routing`'s results, or none. Runs are
interleaved, the cells' order turning each round, after one run that is not
counted.

This script is not part of the bench: it lives on the branch
`ci/485-catalog-ms`, which is never merged.

Run from `bench/`: `uv run --locked python -I <this file> --callgate <path>`.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from callgate_bench.runner import (
    CATALOG_CALL,
    _handshake,
    callgate_config,
    callgate_environment,
)
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

LOADS = ("first_use", "start")
# How long one run may take, start to stop.
RUN_TIMEOUT_S = 300.0


def pin(callgate: Path) -> bytes:
    """The lock every run starts with, pinned once as the runner pins it:
    `callgate tools list`, then `callgate tools accept --all`."""
    directory = Path(tempfile.mkdtemp(prefix="catalog-ms-pin-"))
    try:
        config, _ = callgate_config(directory, "C2")
        for args in (("tools", "list"), ("tools", "accept", "--all")):
            subprocess.run(
                [str(callgate), *args, "--json", "--config", str(config)],
                cwd=directory,
                env=callgate_environment(directory),
                check=True,
                capture_output=True,
                timeout=RUN_TIMEOUT_S,
            )
        return (directory / "callgate.lock").read_bytes()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


async def one(callgate: Path, lock: bytes, load: str, wait_ms: int) -> int:
    """One run: the catalog call's time in milliseconds, as `catalog_ms`."""
    directory = Path(tempfile.mkdtemp(prefix="catalog-ms-"))
    try:
        config, _ = callgate_config(directory, "C2")
        with config.open("a", encoding="utf-8") as text:
            text.write(f'\n[servers]\nload = "{load}"\n')
        (directory / "callgate.lock").write_bytes(lock)
        parameters = StdioServerParameters(
            command=str(callgate),
            args=["serve", "--stdio", "--config", str(config)],
            env=callgate_environment(directory),
            cwd=str(directory),
        )
        with (directory / "callgate.log").open("w", encoding="utf-8") as log:
            async with (
                stdio_client(parameters, errlog=log) as (read, write),
                ClientSession(read, write) as session,
            ):
                await _handshake(session)
                if wait_ms:
                    await asyncio.sleep(wait_ms / 1000)
                name, arguments = CATALOG_CALL
                began = time.monotonic_ns()
                result = await session.call_tool(name, arguments)
                ms = (time.monotonic_ns() - began) // 1_000_000
        if result.is_error:
            raise RuntimeError(f"the catalog call failed: {result.model_dump_json()[:300]}")
        return ms
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def runner_kind() -> dict[str, str]:
    """What ran it: the hosted runner's image when there is one, the CPUs."""
    cpu = ""
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "image": f"{os.environ.get('ImageOS', '-')} {os.environ.get('ImageVersion', '-')}",
        "runner": os.environ.get("RUNNER_ENVIRONMENT", "-"),
        "platform": platform.platform(),
        "cpus": str(os.cpu_count()),
        "cpu": cpu or "-",
    }


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--callgate", type=Path, required=True)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--wait-ms", type=int, required=True)
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    callgate = options.callgate.resolve()
    lock = pin(callgate)
    cells = [(load, wait) for wait in (options.wait_ms, 0) for load in LOADS]
    times: dict[tuple[str, int], list[int]] = {cell: [] for cell in cells}
    # One run not counted: the first start pays the machine's cold caches.
    await asyncio.wait_for(one(callgate, lock, "first_use", 0), RUN_TIMEOUT_S)
    for round_ in range(options.runs):
        turned = cells[round_ % len(cells) :] + cells[: round_ % len(cells)]
        for load, wait in turned:
            ms = await asyncio.wait_for(one(callgate, lock, load, wait), RUN_TIMEOUT_S)
            times[(load, wait)].append(ms)
            print(f"run {round_ + 1}: load={load} wait={wait} ms: catalog_ms {ms}", flush=True)
    report = {
        "commit": os.environ.get("GITHUB_SHA", "-"),
        "runner": runner_kind(),
        "runs": options.runs,
        "cells": [
            {
                "load": load,
                "wait_ms": wait,
                "median": statistics.median(times[(load, wait)]),
                "min": min(times[(load, wait)]),
                "max": max(times[(load, wait)]),
                "ms": times[(load, wait)],
            }
            for load, wait in cells
        ],
    }
    options.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    lines = [
        f"catalog_ms, {options.runs} runs a cell; `first_use` is before (today's behaviour), "
        "`start` after; wait after `initialize` and `tools/list`",
        "",
        "| load | wait (ms) | median | min | max |",
        "|---|---|---|---|---|",
    ]
    for cell in report["cells"]:
        lines.append(
            f"| `{cell['load']}` | {cell['wait_ms']} | {cell['median']:g} | "
            f"{cell['min']} | {cell['max']} |"
        )
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as out:
            out.write(text)


if __name__ == "__main__":
    asyncio.run(main())
