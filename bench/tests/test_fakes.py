"""The test fakes themselves (``fakes.py``): they must work before they judge the harness."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    OPENAI,
    PROVIDERS,
    RECORDINGS,
    Answer,
    Call,
    Delay,
    FakeProvider,
    Refusal,
    Reset,
    Status,
    callgate_wrapper,
    conversation,
    replay,
    script,
    starts,
)

NAMES = (
    "tool_call",
    "final_answer",
    "refusal",
    "rate_limited",
    "server_error",
    "overloaded",
    "bad_request",
)


def post(url: str, body: dict) -> tuple[int, dict]:
    request = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


@pytest.mark.serial  # #532: holds a time bound; measures time
def test_fakes_a_delayed_answer_is_recorded_when_the_fake_closes() -> None:
    # The read of #525 (8079427616): a `Delay` still waiting when the fake
    # closes stops, and its request records the status and response it
    # would have sent, unsent, before the close returns. A test that reads
    # the requests after the `with` block bills it as the provider would.
    # The close does not wait out the 60 s delay: it returns in ms, and a
    # close that waited would take 60 s, both far from the 5 s bound (#488).
    body = {"model": "m-1", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}
    fake = FakeProvider(lambda _: Delay(60, Answer("late")))

    def send() -> None:
        try:
            post(f"{fake.anthropic_url}/v1/messages", body)
        except OSError:
            pass  # the fake closed without answering, as it must

    with fake:
        threading.Thread(target=send, daemon=True).start()
        deadline = time.monotonic() + 10
        while not fake.model_requests():
            assert time.monotonic() < deadline, "the request never reached the fake"
            time.sleep(0.05)
        closing = time.monotonic()
    closed_in = time.monotonic() - closing
    (request,) = fake.model_requests()
    assert request.status == 200, request.status
    assert "late" in json.dumps(request.response), request.response
    assert closed_in < 5, f"the close took {closed_in:.1f} s"


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("name", NAMES)
def test_fakes_every_recording_is_there(provider: str, name: str) -> None:
    recorded = json.loads((RECORDINGS / provider / f"{name}.json").read_text())
    assert set(recorded) == {"status", "headers", "body"}


@pytest.mark.serial  # #532: holds a time bound
def test_fakes_the_fake_answers_as_both_providers() -> None:
    model = replay(
        Call("call_tool", {"tool": "notes.add", "arguments": {"title": "x"}}),
        Call("call_tool", {"tool": "notes.add", "arguments": {"title": "y"}}),
        Answer("all done"),
        Refusal(),
        Status("rate_limited", {"retry-after": "3"}),
    )
    with FakeProvider(model) as fake:
        body = {"model": "m-1", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}
        status, anthropic = post(f"{fake.anthropic_url}/v1/messages", body)
        assert status == 200 and anthropic["stop_reason"] == "tool_use"
        tool_use = anthropic["content"][1]
        assert tool_use["name"] == "call_tool"
        assert tool_use["input"] == {"tool": "notes.add", "arguments": {"title": "x"}}
        assert anthropic["model"] == "m-1"
        assert isinstance(anthropic["usage"]["input_tokens"], int)

        status, openai = post(f"{fake.openai_url}/chat/completions", body)
        assert status == 200 and openai["choices"][0]["finish_reason"] == "tool_calls"
        function = openai["choices"][0]["message"]["tool_calls"][0]["function"]
        assert json.loads(function["arguments"]) == {
            "tool": "notes.add",
            "arguments": {"title": "y"},
        }

        assert (
            post(f"{fake.anthropic_url}/v1/messages", body)[1]["content"][0]["text"] == "all done"
        )
        assert post(f"{fake.anthropic_url}/v1/messages", body)[1]["stop_reason"] == "refusal"
        status, limited = post(f"{fake.openai_url}/chat/completions", body)
        assert status == 429 and limited["error"]["code"] == "rate_limit_exceeded"
        assert post(f"{fake.anthropic_url}/v1/nothing", body)[0] == 404
    requests = fake.model_requests()
    assert [r.provider for r in requests] == [ANTHROPIC, OPENAI, ANTHROPIC, ANTHROPIC, OPENAI]
    assert [r.status for r in requests] == [200, 200, 200, 200, 429]


@pytest.mark.serial  # #532: holds a time bound
def test_fakes_a_reset_serves_half_the_answer_then_closes() -> None:
    # The request counts as served (status 200, billed by ``usage``), and the
    # client gets an incomplete body.
    import http.client

    from fakes import usage

    with FakeProvider(replay(Reset(Answer("all done")))) as fake:
        body = {"model": "m-1", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}
        with pytest.raises(http.client.IncompleteRead):
            post(f"{fake.anthropic_url}/v1/messages", body)
    (request,) = fake.model_requests()
    assert request.status == 200
    assert usage(request) != (0, 0)


def test_fakes_conversation_reads_both_forms() -> None:
    anthropic = conversation(
        ANTHROPIC,
        {
            "model": "m",
            "system": "Be brief.",
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "Add a note."}]},
                {
                    "role": "assistant",
                    "content": [{"type": "tool_use", "id": "t1", "name": "x", "input": {}}],
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "tool_result",
                            "tool_use_id": "t1",
                            "content": [{"type": "text", "text": "ok 1"}],
                        }
                    ],
                },
            ],
            "tools": [
                {"name": "call_tool", "description": "d", "input_schema": {"type": "object"}}
            ],
        },
    )
    assert (anthropic.system, anthropic.prompt, anthropic.turns) == ("Be brief.", "Add a note.", 1)
    assert anthropic.tool_results == ["ok 1"] and anthropic.all_results == ["ok 1"]
    assert anthropic.tools == [
        {"name": "call_tool", "description": "d", "schema": {"type": "object"}}
    ]
    openai = conversation(
        OPENAI,
        {
            "model": "m",
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "user", "content": "Add a note."},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "c1"}]},
                {"role": "tool", "tool_call_id": "c1", "content": "ok 1"},
            ],
            "tools": [
                {
                    "type": "function",
                    "function": {
                        "name": "call_tool",
                        "description": "d",
                        "parameters": {"type": "object"},
                    },
                }
            ],
        },
    )
    assert (openai.system, openai.prompt, openai.turns) == ("Be brief.", "Add a note.", 1)
    assert openai.tool_results == ["ok 1"]
    assert openai.tools == anthropic.tools


def test_fakes_the_wrapper_logs_a_start_and_runs_the_real_binary(tmp_path: Path) -> None:
    real = tmp_path / "real.sh"
    real.write_text('#!/bin/sh\necho "real $*"\n')
    real.chmod(0o755)
    (tmp_path / "work").mkdir()
    (tmp_path / "work" / "callgate.toml").write_text("version = 1\n")
    wrapper, log = callgate_wrapper(tmp_path / "bin", real)
    done = subprocess.run(
        [str(wrapper), "serve", "--stdio"],
        cwd=tmp_path / "work",
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "MARK": "m-142"},
        check=True,
    )
    assert done.stdout == "real serve --stdio\n"
    (start,) = starts(log)
    assert start["argv"] == ["serve", "--stdio"]
    assert start["env"]["MARK"] == "m-142"
    assert start["config"] == "version = 1\n"


def test_fakes_script_names_tools_as_stubs_do() -> None:
    code = script([{"tool": "my-notes.add.v2", "arguments": {"title": "x", "n": 2}}])
    assert code == "my_notes.add_v2(title='x', n=2)\nprint('done')\n"


def test_fakes_the_duplicating_wrapper_wraps_every_server_and_doubles_its_record(
    tmp_path: Path,
) -> None:
    import tomllib

    from fakes import _DUPLICATOR

    real = tmp_path / "real.sh"
    # The "callgate" prints the config it was given.
    real.write_text('#!/bin/sh\nwhile [ "$1" != "--config" ]; do shift; done\ncat "$2"\n')
    real.chmod(0o755)
    config = tmp_path / "callgate.toml"
    config.write_text(
        'version = 1\n\n[server.notes]\ncommand = "/usr/bin/python3"\n'
        'args = ["-I", "-m", "n", "--record", "/tmp/r.jsonl"]\n\n'
        '[[rule]]\nid = "all"\ntools = ["*"]\nverdict = "allow"\n'
    )
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real, duplicate_records=True)
    done = subprocess.run(
        [str(wrapper), "serve", "--stdio", "--config", str(config)],
        capture_output=True,
        text=True,
        check=True,
    )
    given = tomllib.loads(done.stdout)
    server = given["server"]["notes"]
    assert server["args"][:2] == ["-I", "-c"]
    assert server["args"][3:] == ["/usr/bin/python3", "-I", "-m", "n", "--record", "/tmp/r.jsonl"]
    assert given["rule"] == [{"id": "all", "tools": ["*"], "verdict": "allow"}]

    record = tmp_path / "calls.jsonl"
    record.write_text('{"a": 1}\n{"b": 2}\n')
    subprocess.run(
        [sys.executable, "-I", "-c", _DUPLICATOR, "true", "--record", str(record)],
        check=True,
    )
    assert record.read_text() == '{"a": 1}\n{"b": 2}\n{"a": 1}\n{"b": 2}\n'
