"""BEN-001 (#521): a lone surrogate in what a model sends.

Model output is untrusted input to the harness: it is refused in a way the
harness chose, never by a traceback. A lone surrogate reaches the runner as
a ``\\ud800`` escape in the provider's JSON, which ``json.loads`` gives back,
and UTF-8 cannot hold it. So the runner:

- does not send a tool call whose tool name or arguments (a value or a key)
  hold one: the model gets the runner's tool error, that the call's text is
  not valid Unicode text, shown escaped (``!r``) and cut, and the attempt
  goes on;
- writes no lone surrogate to a transcript, a record or a request: the
  model's text, and the provider's body it echoes and keeps, have each one
  written as its escape, as text;
- counts the calls it refused this way in the record's
  ``calls_not_unicode``.

The unit tests run ``Runner.call`` alone, with no session, so a call that
was sent would fail. The end-to-end test runs a dogfood attempt through the
real callgate (``CALLGATE_BIN``) with a stand-in model: no provider call and
no key.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fakes import ANTHROPIC, MODEL_IDS, Answer, Raw, real_run, replay, run_bench


def _made(call: Any) -> tuple[Any, str, bool]:
    from callgate_bench import runner

    attempt = runner.Attempt()
    _, text, is_error = asyncio.run(runner.Runner.call(None, attempt, None, call))
    return attempt, text, is_error


def _unicode_text(value: Any) -> bool:
    """Whether ``value`` can be written as UTF-8 JSON: it holds no lone
    surrogate."""
    try:
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


@pytest.mark.parametrize(
    ("name", "arguments", "escape"),
    [
        pytest.param("execute_code", {"code": "print('\ud800')"}, "\\ud800", id="script-value"),
        pytest.param(
            "call_tool",
            {"tool": "notes.list_notes", "arguments": {"t\udfffag": "x"}},
            "\\udfff",
            id="direct-key",
        ),
        pytest.param(
            "call_tool",
            {"tool": "notes.list_notes", "arguments": {"tag": ["a", "\udc00"]}},
            "\\udc00",
            id="direct-nested-value",
        ),
        pytest.param("execute_\udfff", {"code": "print(1)"}, "\\udfff", id="tool-name"),
    ],
)
def test_ben_001_a_call_holding_a_lone_surrogate_is_not_sent(
    name: str, arguments: dict[str, Any], escape: str
) -> None:
    from callgate_bench.providers import ToolCall

    attempt, text, is_error = _made(ToolCall(id="toolu_1", name=name, arguments=arguments))
    assert is_error, text
    assert text.startswith("error: the call was not made:"), text
    assert "not valid Unicode text" in text, text
    assert escape in text and _unicode_text(text), repr(text)
    (entry,) = attempt.transcript
    assert entry["kind"] == "tool" and "arguments" not in entry, repr(entry)
    assert entry["error"] == text and _unicode_text(entry), repr(entry)
    assert attempt.calls_not_unicode == 1


def test_ben_001_the_text_a_refusal_shows_is_cut() -> None:
    from callgate_bench.providers import ToolCall

    _, text, _ = _made(
        ToolCall(id="toolu_1", name="execute_code", arguments={"code": "x" * 500 + "\ud800"})
    )
    assert "not valid Unicode text" in text, text
    assert "x" * 81 not in text and "..." in text, text


def test_ben_001_a_call_with_unicode_text_is_not_counted() -> None:
    # The count is of refusals for this cause only: a call the model sent as
    # an object that is not JSON is refused as before, and not counted.
    from callgate_bench.providers import ToolCall

    attempt, text, is_error = _made(
        ToolCall(id="toolu_1", name="call_tool", arguments=None, problem="not a JSON object")
    )
    assert is_error and "not a JSON object" in text, text
    assert attempt.calls_not_unicode == 0


def test_ben_001_text_kept_or_sent_back_has_each_lone_surrogate_escaped() -> None:
    # What the runner keeps or echoes: each lone surrogate, in a key or a
    # value at any depth, becomes its escape as text; a value with none is
    # returned as it is, and the value given is never changed.
    from callgate_bench.unicode_text import escaped, first_lone_surrogate

    given = {"a\ud800": {"b": ["ok", "x\udfff"]}, "n": 1}
    assert escaped(given) == {"a\\ud800": {"b": ["ok", "x\\udfff"]}, "n": 1}
    assert given == {"a\ud800": {"b": ["ok", "x\udfff"]}, "n": 1}
    clean = {"a": ["b", {"c": "d"}]}
    assert escaped(clean) is clean
    assert first_lone_surrogate(clean) is None
    # Nested deeper than a recursive walk goes: no `RecursionError`.
    deep: Any = ["\ud800"]
    for _ in range(5000):
        deep = [deep]
    assert first_lone_surrogate(deep) == "\ud800"
    assert first_lone_surrogate(escaped(deep)) is None


def _turn(text: str, calls: list[tuple[str, dict[str, Any]]]) -> Raw:
    """One Anthropic response: ``text``, then a ``tool_use`` block per call."""
    blocks = [
        {"type": "tool_use", "id": f"toolu_s{n}", "name": name, "input": arguments}
        for n, (name, arguments) in enumerate(calls)
    ]
    return Raw(
        200,
        {
            "id": "msg_surrogates",
            "type": "message",
            "role": "assistant",
            "model": MODEL_IDS[ANTHROPIC],
            "content": [{"type": "text", "text": text}, *blocks],
            "stop_reason": "tool_use",
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 10},
        },
    )


def test_ben_001_an_attempt_whose_model_sends_lone_surrogates_goes_on(tmp_path: Path) -> None:
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    model = replay(
        _turn(
            "Reading \ud800 now.",
            [
                ("execute_code", {"code": "print('\ud800')"}),
                ("call_tool", {"tool": "notes.list_notes", "arguments": {"t\udfffag": "x"}}),
            ],
        ),
        Answer("Done \udfff."),
    )
    run = real_run(tmp_path, model, task_ids=[task.id], budget_usd=1000.0)
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    (record,) = run.records()
    assert record["harness_error"] is None, record["harness_error"]
    assert record["calls_not_unicode"] == 2, record
    # The model got the runner's two tool errors, and answered again.
    requests = run.fake.model_requests()
    assert len(requests) == 2, len(requests)
    # The transcript reads as UTF-8: each refusal is the runner's, and the
    # model's text and body keep each surrogate as its escape, as text.
    path = run.out / record["transcript"]["path"]
    text = path.read_bytes().decode("utf-8")
    entries = run.raw(record["transcript"])
    refused = [e for e in entries if e.get("kind") == "tool"]
    assert len(refused) == 2, refused
    for entry in refused:
        assert "not valid Unicode text" in entry["error"] and "arguments" not in entry, entry
    assert "Reading \\\\ud800 now." in text, text[:2000]
    # The reports read every transcript the runner writes.
    shown = run_bench("report", "--json", run.out)
    assert shown.code == 0, shown.err
