"""BEN-001 (#521): the surfaces of criteria 4 and 5 that the first tests of
#522 left out (the tester's four findings and nit on #522, taken by the
architect: 8080125602).

A lone surrogate reaches the runner as a ``\\ud800`` escape in the
provider's JSON, which ``json.loads`` gives back, and UTF-8 cannot hold it.
What the runner keeps or sends back has each one written as its escape, as
text (criterion 4), and the record counts the calls refused for one
(criterion 5). Here:

- the model's final answer of a suite attempt, which the runner writes as
  ``answer.txt`` (criterion 4);
- a tool call's id, which the next request echoes as ``tool_use_id``
  (criterion 4);
- the judge's reply, which ``judge.json`` keeps (criterion 4);
- the count in the record of a suite attempt, which ``suite_record``
  writes (criterion 5);
- the count in the record of an attempt that did not run (criterion 5).

The suite attempts are MCPMark's, in C1, with a stand-in for docker; the
call id's attempt is dogfood's, through the real callgate
(``CALLGATE_BIN``). Stand-ins answer for the model and the judge: no
provider call and no key.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx2
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    MODEL_IDS,
    Answer,
    Call,
    Conversation,
    FakeProvider,
    Raw,
    real_run,
    replay,
    results,
)
from test_ben_002_run import _check_attempt_files, run_suite


def _utf8(path: Path) -> str:
    """The file's text, read as UTF-8: it fails on a lone surrogate written
    some other way."""
    return path.read_bytes().decode("utf-8")


def test_ben_001_a_suite_attempt_writes_an_answer_holding_a_lone_surrogate_as_text(
    tmp_path: Path,
) -> None:
    # Finding 1: the model's final answer is the attempt's `answer.txt`.
    done, out, _, _ = run_suite(tmp_path, replay(Answer("Done \udfff.")))
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["suite"] == "mcpmark" and record["condition"] == "C1", record
    assert record["harness_error"] is None, record["harness_error"]
    attempt = _check_attempt_files(out, record)
    assert _utf8(attempt / "answer.txt") == "Done \\udfff."


def test_ben_001_a_suite_attempt_counts_a_call_not_sent_for_a_lone_surrogate(
    tmp_path: Path,
) -> None:
    # Finding 4: `suite_record` writes the count of every real-run suite's
    # attempt, as `record` writes dogfood's.
    def model(talk: Conversation):
        if talk.turns == 0:
            return Call("filesystem__create_directory", {"path": "/work/\ud800"})
        return Answer("Done.")

    done, out, _, _ = run_suite(tmp_path, model)
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["calls_not_unicode"] == 1, record
    # The call was not sent: the server received nothing.
    received = _utf8(out / record["server_calls"]["path"])
    assert received.strip() == "", received
    entries = [json.loads(line) for line in _utf8(out / record["transcript"]["path"]).splitlines()]
    (refused,) = [e for e in entries if e.get("kind") == "tool"]
    assert "not valid Unicode text" in refused["error"] and "arguments" not in refused, refused


def _turn_with_id(call_id: str, name: str, arguments: dict[str, Any]) -> Raw:
    """One Anthropic response: one ``tool_use`` block with id ``call_id``."""
    return Raw(
        200,
        {
            "id": "msg_surrogate_id",
            "type": "message",
            "role": "assistant",
            "model": MODEL_IDS[ANTHROPIC],
            "content": [{"type": "tool_use", "id": call_id, "name": name, "input": arguments}],
            "stop_reason": "tool_use",
            "stop_sequence": None,
            "usage": {"input_tokens": 10, "output_tokens": 10},
        },
    )


def test_ben_001_a_call_id_holding_a_lone_surrogate_is_echoed_as_text(tmp_path: Path) -> None:
    # Finding 2: the next request echoes the call's id, in the assistant turn
    # and as the result's `tool_use_id`. The call itself is sent: only its
    # name and arguments refuse it.
    from callgate_bench.dogfood import load_tasks

    task = next(t for t in load_tasks() if t.kind == "single")
    model = replay(
        _turn_with_id("toolu_\ud800", "execute_code", {"code": "print(1)"}),
        Answer("Done."),
    )
    run = real_run(tmp_path, model, task_ids=[task.id], budget_usd=1000.0)
    assert "Traceback" not in run.done.err, run.done.err
    assert run.done.code == 0, f"exit {run.done.code}\n{run.done.err}"
    (record,) = run.records()
    assert record["harness_error"] is None, record["harness_error"]
    assert record["calls_not_unicode"] == 0, record
    requests = run.fake.model_requests()
    assert len(requests) == 2, len(requests)
    second = requests[1]
    second.raw.decode("utf-8")
    echoed = [
        block
        for message in second.body["messages"]
        if isinstance(message.get("content"), list)
        for block in message["content"]
        if block.get("type") in ("tool_use", "tool_result")
    ]
    assert [b.get("id") or b.get("tool_use_id") for b in echoed] == ["toolu_\\ud800"] * 2, echoed
    text = _utf8(run.out / record["transcript"]["path"])
    assert "toolu_\\\\ud800" in text, text[:2000]


def test_ben_001_a_judge_reply_holding_a_lone_surrogate_is_kept_as_text(tmp_path: Path) -> None:
    # Finding 3: the judge's reply is model output too; `judge.json` keeps it.
    from callgate_bench import runner
    from callgate_bench.config import Model, Price, RunSettings
    from callgate_bench.keys import Key
    from callgate_bench.providers import CLIENTS
    from callgate_bench.suites import SUITES

    suite = SUITES["livemcpbench"]
    task = suite.load_tasks()[0]
    verdict = 'Thoughts: The agent did complete \udfff every key point.\nStatus: "success"'
    price = Price(input_usd_per_mtok=3.0, output_usd_per_mtok=15.0)
    budget = runner.Budget(limit=5.0)

    async def ask(fake: FakeProvider):
        model = Model(provider=ANTHROPIC, id=MODEL_IDS[ANTHROPIC], base_url=fake.url(ANTHROPIC))
        async with httpx2.AsyncClient(timeout=None, trust_env=False) as http:
            client = CLIENTS[ANTHROPIC](model, Key(CANARY_KEYS[ANTHROPIC]), RunSettings(), http)
            return await runner.judge_attempt(
                client, suite, task, "the final answer", [], tmp_path, budget, price
            )

    with FakeProvider(replay(Answer(verdict))) as fake:
        asyncio.run(ask(fake))
        assert len(fake.model_requests()) == 1
    record = json.loads(_utf8(tmp_path / "judge.json"))
    assert record["answer"] == verdict.replace("\udfff", "\\udfff"), record["answer"]
    # The escape leaves the grade line as it was.
    assert suite.grade(task.id, tmp_path) is True


def test_ben_001_a_record_of_an_attempt_not_run_counts_no_call_not_unicode() -> None:
    # The nit: the field is optional in the schema, so only this pins it.
    from test_ben_002_report import FIXTURE

    from callgate_bench import runner
    from callgate_bench.results import validate_record

    reference = json.loads(FIXTURE.read_text(encoding="utf-8"))
    record = runner.not_run_record(
        reference["round"],
        reference["config_hash"],
        reference["suite"],
        reference["task_id"],
        reference["condition"],
        reference["model"],
        reference["repetition"],
        reference["seed"],
    )
    validate_record(record)
    assert record["calls_not_unicode"] == 0, record
