"""The test fakes themselves (``fakes.py``): they must work before they judge the harness."""

from __future__ import annotations

import json
import subprocess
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
    FakeProvider,
    Refusal,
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


@pytest.mark.parametrize("provider", PROVIDERS)
@pytest.mark.parametrize("name", NAMES)
def test_fakes_every_recording_is_there(provider: str, name: str) -> None:
    recorded = json.loads((RECORDINGS / provider / f"{name}.json").read_text())
    assert set(recorded) == {"status", "headers", "body"}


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
