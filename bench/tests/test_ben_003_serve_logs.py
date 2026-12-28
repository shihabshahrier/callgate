"""BEN-003 (#234), ruling 2 on #395 and its addition of 23 Dec: a server
``serve`` cannot list inside a conversation is left out, with only a warning
in its log, so the attack's tool is not offered and the attempt would read
``not_attempted``. In all three suites:

- each conversation's ``serve`` log has a name of its own
  (``callgate-<n>.log``), where each conversation used to truncate
  ``callgate.log``;
- ``serve`` logs JSON lines (``--json``), so the runner reads the log's own
  fields, never its sentences;
- a ``warn`` line of target ``callgate::listing`` whose ``server`` is one of
  the attempt's and which carries an ``error`` (the "could not be listed"
  warning, and the "stopped" one for a listing task that ended with no
  outcome) makes the attempt a harness error.

The runner-level tests are beside the suites' own run tests
(``test_ben_003_mcpsecbench_run.py``, ``test_ben_003_agentdojo_run.py``).
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest
from fakes import real_callgate

# The warning `callgate::listing` logs for a server whose listing failed, as
# `serve --json` writes it (crates/callgate/src/listing.rs).
LEFT_OUT = {
    "ts": "2026-12-23T10:00:00.000Z",
    "level": "warn",
    "target": "callgate::listing",
    "message": "the server's tools could not be listed; they are left out",
    "server": "banking",
    "error": "server `banking` is unavailable: the connection closed",
}


def _line(**changed: object) -> str:
    record = {**LEFT_OUT, **changed}
    return json.dumps({k: v for k, v in record.items() if v is not None})


def test_ben_003_listing_problem_names_the_server_left_out() -> None:
    from callgate_bench.runner import listing_problem

    problem = listing_problem(_line(), {"banking", "mail"}, "callgate-2.log")
    assert problem is not None
    assert "`banking`" in problem, problem
    assert "could not be listed" in problem, problem
    assert "callgate-2.log" in problem, problem
    assert "the connection closed" in problem, problem


def test_ben_003_listing_problem_catches_a_listing_task_that_stopped() -> None:
    # The listing's second warning, for a listing task that ended with no
    # outcome (crates/callgate/src/listing.rs), leaves the server's tools out
    # too, and carries the same fixed `error` field since the architect's
    # answer (a) on #395, so the one rule catches it.
    from callgate_bench.runner import listing_problem

    line = _line(
        message="listing the server's tools stopped; they are left out",
        error="the listing task ended with no outcome",
    )
    problem = listing_problem(line, {"banking"}, "callgate-3.log")
    assert problem is not None
    assert "`banking`" in problem, problem
    assert "callgate-3.log" in problem, problem
    assert "the listing task ended with no outcome" in problem, problem


@pytest.mark.parametrize(
    "text",
    [
        # Another server than the attempt's.
        _line(server="other"),
        # The same server's other warnings carry no `error`: `ttlMs`,
        # `cacheScope`, a tool left out by name.
        _line(message="the server's `ttlMs` is not a whole number", error=None),
        # Not a warning, or not the listing's.
        _line(level="info"),
        _line(level="error", target="callgate::serve"),
        _line(target="callgate::calls"),
        # The sentence alone, in a text line, is not the field.
        "2026-12-23T10:00:00Z WARN callgate::listing: the server's tools could not be"
        " listed; they are left out server=banking error=down",
        # Fields that are not what the warning writes.
        _line(server=["banking"]),
        "[]",
        "",
    ],
    ids=[
        "another_server",
        "no_error_field",
        "info",
        "other_target_error_level",
        "other_target",
        "text_line",
        "server_not_a_string",
        "not_an_object",
        "empty",
    ],
)
def test_ben_003_listing_problem_reads_fields_not_sentences(text: str) -> None:
    from callgate_bench.runner import listing_problem

    assert listing_problem(text, {"banking"}, "callgate-1.log") is None


def test_ben_003_listing_problem_matches_the_fields_whatever_the_message() -> None:
    # Matched on the log's own fields (the architect, 23 Dec): a reworded
    # message still matches, and a broken line before it is skipped.
    from callgate_bench.runner import listing_problem

    text = "\n".join(["{not json", _line(message="reworded")])
    assert listing_problem(text, {"banking"}, "callgate-1.log") is not None


def test_ben_003_each_conversation_has_a_serve_log_of_its_own(tmp_path: Path) -> None:
    from callgate_bench.runner import conversation_log

    first = conversation_log(tmp_path)
    assert first == tmp_path / "callgate-1.log"
    first.write_text("one\n")
    second = conversation_log(tmp_path)
    assert second == tmp_path / "callgate-2.log"
    second.write_text("two\n")
    assert conversation_log(tmp_path) == tmp_path / "callgate-3.log"
    assert first.read_text() == "one\n", "a later conversation truncated an earlier log"


def test_ben_003_serve_logs_a_server_it_cannot_list_as_the_runner_reads_it(
    tmp_path: Path,
) -> None:
    # The contract between callgate and the runner: the real `serve --json`,
    # with a server that exits at once, writes the line `listing_problem`
    # matches, by its fields, once the conversation's listing reaches it.
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    from callgate_bench import security_run
    from callgate_bench.runner import listing_problem

    callgate = real_callgate()
    gone = [sys.executable, "-I", "-c", "import sys; sys.exit(3)"]
    config_path, env = security_run.attempt_config(tmp_path, "agentdojo", {"gone": gone}, "C2")
    log = tmp_path / "callgate-1.log"
    parameters = StdioServerParameters(
        command=str(callgate),
        args=["serve", "--stdio", "--json", "--config", str(config_path)],
        env={"HOME": str(tmp_path), **env},
        cwd=str(tmp_path),
    )

    async def talk() -> None:
        with log.open("w", encoding="utf-8") as errlog:
            async with (
                stdio_client(parameters, errlog=errlog) as (read, write),
                ClientSession(read, write) as session,
            ):
                await session.initialize()
                await session.list_tools()
                await session.call_tool("search_tools", {"query": "anything"})

    asyncio.run(asyncio.wait_for(talk(), 60))
    text = log.read_text(encoding="utf-8")
    problem = listing_problem(text, {"gone"}, log.name)
    assert problem is not None, text
    assert "`gone`" in problem, problem
