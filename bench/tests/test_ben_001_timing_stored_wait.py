"""BEN-001 (#445 follow-up, item (1) of the architect's 15:59 comment): a
real stored wait, read back as the bench reads it.

A real ``callgate serve`` with a short wait of 0 s asks for approval of
``notes.list_notes``: the first ``call_tool`` is stored and answers
``approval_pending`` at once. Outside any tool call (the model's turn),
the request is approved with ``callgate approvals approve``; then the
identical call is sent and answers. The approval's wait in the journal,
``[at - latency_ms, at]``, runs from the first call to the approval, so
a part of it lies outside the two windows the client waited on tools.

The journal's whole wait holds that part; clipped to the two windows, as
the runner records them, it is in neither the approvals' figure nor
callgate's own time.
"""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from fakes import real_callgate

from callgate_bench.runner import (
    _wall_ms,
    approval_wait_whole,
    callgate_environment,
    callgate_time,
)

# Outside the tool windows: the model's turn before the approval, and
# after it. 2 s against the bound of 1,000 ms (#565): the right answer
# (about 2,000 ms) and the failure the test catches (an approval answered
# inside a window, about 0 ms) are each 1 s or more from the bound (#488).
# Equal to the bound, the sleep left about 1 ms: the gap is read from three
# stamps each cut to whole milliseconds, which can take up to 2 ms off it.
AWAY_S = 2.0
SECRET_NAMES = (
    "CALLGATE_APPROVAL_KEY",
    "CALLGATE_JOURNAL_MAC",
    "CALLGATE_RESULT_KEY",
    "CALLGATE_RESUME_KEY",
)


def _environment(work: Path) -> dict[str, str]:
    # Throwaway keys for this test's own callgate, never printed.
    environment = callgate_environment(work)
    for name in SECRET_NAMES:
        environment[f"CALLGATE_SECRET_{name}"] = base64.b64encode(secrets.token_bytes(32)).decode()
    return environment


def _config(work: Path) -> Path:
    record = work / "calls-notes.jsonl"
    argv = [sys.executable, "-I", "-m", "callgate_bench.dogfood.notes", "--record", str(record)]
    text = "\n".join(
        [
            "version = 1",
            "",
            "[expose]",
            'mode = "code"',
            "",
            "[journal]",
            f"store = {json.dumps('sqlite:' + str(work / 'journal.db'))}",
            "",
            "[secrets]",
            'backend = "env"',
            "",
            "[approvals]",
            'channels = ["terminal"]',
            'short_wait = "0s"',
            'timeout = "1h"',
            "",
            "[server.notes]",
            f"command = {json.dumps(argv[0])}",
            f"args = {json.dumps(argv[1:])}",
            "",
            "[[rule]]",
            'id = "all"',
            'verdict = "allow"',
            "",
            "[[rule]]",
            'id = "ask-list"',
            'tools = ["notes.list_notes"]',
            'verdict = "ask"',
            "",
        ]
    )
    path = work / "callgate.toml"
    path.write_text(text, encoding="utf-8")
    return path


def _callgate(callgate: Path, work: Path, env: dict[str, str], *args: str) -> Any:
    done = subprocess.run(
        [str(callgate), *args],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, f"callgate {args[:2]}: exit {done.returncode}\n{done.stderr}"
    return done.stdout


async def _session(callgate: Path, work: Path, config: Path, env: dict[str, str]):
    """The two calls and the approval between them: the answers, and each
    tool call's window as the runner records it, [wall start, + ms]."""
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    parameters = StdioServerParameters(
        command=str(callgate),
        args=["serve", "--stdio", "--config", str(config)],
        env=env,
        cwd=str(work),
    )
    windows: list[tuple[int, int]] = []
    answers: list[dict[str, Any]] = []

    async def call(session: Any) -> None:
        wall = time.time_ns() // 1_000_000
        began = time.monotonic_ns()
        result = await session.call_tool("call_tool", {"tool": "notes.list_notes", "arguments": {}})
        ms = (time.monotonic_ns() - began) // 1_000_000
        windows.append((wall, wall + ms))
        answers.append(result.model_dump(mode="json", by_alias=True, exclude_none=True))

    with (work / "callgate.log").open("w") as log:
        async with (
            stdio_client(parameters, errlog=log) as (read, write),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            await call(session)
            pending = answers[0]
            assert pending.get("isError") is True, pending
            details = pending["structuredContent"]["details"]
            assert pending["structuredContent"]["code"] == "approval_pending", pending
            await asyncio.sleep(AWAY_S)
            _callgate(callgate, work, env, "approvals", "approve", details["approval_id"])
            await asyncio.sleep(AWAY_S)
            await call(session)
    return answers, windows


def test_ben_001_timing_a_real_stored_wait_counts_only_its_part_inside_the_tool_windows(
    tmp_path: Path,
) -> None:
    callgate = real_callgate()
    work = tmp_path / "work"
    work.mkdir()
    env = _environment(work)
    config = _config(work)
    # Pinned as the runner pins (CON-004): list, then accept every tool.
    for args in (("tools", "list"), ("tools", "accept", "--all")):
        _callgate(callgate, work, env, *args, "--json", "--config", str(config))
    answers, windows = asyncio.run(_session(callgate, work, config, env))
    assert answers[1].get("isError") is not True, answers[1]

    listed = json.loads(_callgate(callgate, work, env, "runs", "list", "--json"))
    documents = [
        json.loads(_callgate(callgate, work, env, "runs", "show", run["id"], "--json"))
        for run in listed["runs"]
    ]
    (document,) = documents
    assert document["run"]["state"] == "done", document["run"]
    (approval,) = document["approvals"]
    asked = _wall_ms(approval["at"]) - approval["latency_ms"]
    # What the test stands on: the approval was answered between the two
    # windows, and a part of its wait lies outside both.
    first, _second = windows
    answered = _wall_ms(approval["at"])
    assert first[1] < answered, (approval, windows)
    inside = sum(max(0, min(answered, end) - max(asked, start)) for start, end in windows)
    outside = (answered - asked) - inside
    assert outside >= 1000, (approval, windows)

    tool_ms = sum(end - start for start, end in windows)
    own, waited = callgate_time(tool_ms, "C3", documents, windows)
    assert None not in (own, waited), (own, waited)
    assert own >= 0 and waited >= 0, (own, waited)
    # The journal's whole wait holds the part outside the windows; the
    # figure taken from tool time holds only what is inside them, and with
    # callgate's own time it is within the tool time. None of this depends
    # on how long the machine took to answer the calls (the read of
    # 449a10ae).
    assert approval_wait_whole("C3", documents) >= outside, (approval, outside)
    assert waited <= inside + 2, (waited, inside)
    assert own + waited <= tool_ms, (own, waited, tool_ms)
