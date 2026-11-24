"""BEN-002 (#233), ruling 3 on #259: the tester's review of ``bench regrade``.

Gaps in ``test_ben_002_regrade.py`` this file covers:

- the judge receives the recorded request unchanged: its system prompt and
  its text, as ``judge.json`` holds them (not only the record's copy);
- a regrade stops before a request that could pass the budget (exit 5): no
  request, no record moved, no line written;
- a record whose request has the wrong shape is refused before any request
  (exit 1), naming the file, as an unreadable one is;
- the key never reaches the output, ``regrade.jsonl`` or a judge record.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fakes import ANTHROPIC, CANARY_KEYS, KEY_VARIABLES, Answer, FakeProvider, replay
from test_ben_002_regrade import SUCCESS, judged_results, of_round, regrade_round


def strings(value: Any) -> list[str]:
    """Every string in a JSON value, at any depth."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for item in value.values() for s in strings(item)]
    if isinstance(value, list):
        return [s for item in value for s in strings(item)]
    return []


def records(results: Path) -> dict[str, dict[str, Any]]:
    """Each attempt's ``judge.json``, by attempt."""
    return {
        path.parent.name: json.loads(path.read_text(encoding="utf-8"))
        for path in sorted((results / "raw").glob("*/judge.json"))
    }


def test_ben_002_regrade_sends_the_judge_the_recorded_request_unchanged(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    results = judged_results(tmp_path)
    before = records(results)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        done = run_cli(
            "regrade", "--results", results, of_round(results, regrade_round(tmp_path, fake))
        )
        requests = fake.model_requests()
    assert done.code == 0, done.err
    sent = [strings(request.body) for request in requests]
    for attempt, record in before.items():
        system = record["messages"][0]["content"]
        text = record["messages"][1]["content"][0]["text"]
        assert any(system in found and text in found for found in sent), (
            f"{attempt}: no request carried its recorded system prompt and text"
        )


def test_ben_002_a_regrade_stops_before_a_request_that_could_pass_the_budget(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # The estimate (4,000 input and 300 output tokens per attempt, at $3 and
    # $15 per million: $0.0165, so $0.033 for two) fits a $0.034 budget, but
    # one request's worst case (its bytes, and `max_tokens` of output) does
    # not: the regrade stops before it, with exit 5, and changes nothing.
    results = judged_results(tmp_path)
    before = records(results)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        done = run_cli(
            "regrade",
            "--results",
            results,
            of_round(results, regrade_round(tmp_path, fake, budget_usd=0.034)),
        )
        requests = fake.model_requests()
    assert "within budget" in done.out, done.out
    assert done.code == 5, (done.code, done.err)
    assert requests == []
    assert records(results) == before
    assert not list(results.rglob("judge.1.json"))
    regraded = results / "regrade.jsonl"
    assert not regraded.exists() or regraded.read_text(encoding="utf-8") == ""


def test_ben_002_a_judge_record_of_the_wrong_shape_is_refused_before_any_request(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # Two messages, but neither is a message: refused like an unreadable
    # record (exit 1, naming the file), with nothing sent or moved.
    results = judged_results(tmp_path)
    broken = results / "raw" / "livemcpbench-attempt-1" / "judge.json"
    record = json.loads(broken.read_text(encoding="utf-8"))
    record["messages"] = [1, "two"]
    broken.write_text(json.dumps(record), encoding="utf-8")
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        done = run_cli(
            "regrade", "--results", results, of_round(results, regrade_round(tmp_path, fake))
        )
        requests = fake.model_requests()
    assert done.code == 1, (done.code, done.err)
    assert "livemcpbench-attempt-1" in done.err, done.err
    assert requests == []
    assert not list(results.rglob("judge.1.json"))
    assert not (results / "regrade.jsonl").exists()


def test_ben_002_a_regrade_never_shows_or_records_the_key(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    results = judged_results(tmp_path)
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        done = run_cli(
            "regrade", "--results", results, of_round(results, regrade_round(tmp_path, fake))
        )
    assert done.code == 0, done.err
    key = CANARY_KEYS[ANTHROPIC]
    assert key not in done.out and key not in done.err
    for path in results.rglob("*"):
        if path.is_file():
            assert key not in path.read_text(encoding="utf-8", errors="replace"), path
