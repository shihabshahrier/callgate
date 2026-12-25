"""BEN-001: a results directory's transcripts export for the repository with
the tool results that may not be redistributed cut to their size and hash
(#12, the architect's ruling 8010989528, point 3).

Each suite's file says which of its tool results are redistributable.
MCP-Universe's (Yahoo Finance's data) never are; MCPMark's (derived from its
state assets) are not for now. The cut is a harness step, not a hand edit, so
every round gets the same treatment. Prompts and the models' own turns are
kept byte for byte.

The entry point these tests call, ``bench export RESULTS OUT``, is the
tester's choice; the ruling allowed ``bench export`` or a flag of
``bench report``, and a ``test-change:`` commit may move it. The hash is over
the tool result as canonical JSON (keys sorted, no spaces, UTF-8): the same
choice applies.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Answer,
    Call,
    Conversation,
    FakeProvider,
    callgate_wrapper,
    every_file_text,
    real_callgate,
    results,
    run_bench,
)
from test_ben_002_run import fake_docker, solution, suite_round

#: Files kept on the box only (8010989528, point 3).
BOX_ONLY = {"squid.conf", "access.log", "postgres.json", "stderr.log"}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def _texts(result: Any) -> list[str]:
    """The text parts of an MCP tool result."""
    if not isinstance(result, dict):
        return [str(result)]
    return [
        part["text"]
        for part in result.get("content") or []
        if isinstance(part, dict) and part.get("type") == "text" and part.get("text")
    ]


def _mcpmark_attempt(tmp_path: Path) -> Path:
    """One MCPMark C1 attempt that lists its state and solves the task; its
    results directory."""
    steps = [
        Call("filesystem__list_directory", {"path": "/work"}),
        Call("filesystem__create_directory", {"path": "/work/uppercase"}),
    ]
    for path, content in solution():
        steps.append(Call("filesystem__write_file", {"path": path, "content": content}))

    def model(talk: Conversation):
        return steps[talk.turns] if talk.turns < len(steps) else Answer("Done.")

    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    out = tmp_path / "results"
    with FakeProvider(model) as fake:
        round_path = suite_round(tmp_path / "round", fake)
        env = {
            "CALLGATE_BIN": str(wrapper),
            "CALLGATE_BENCH_DOCKER": str(docker),
            KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
        }
        done = run_bench("run", "--results", out, round_path, env=env)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    return out


def test_ben_001_an_export_cuts_tool_results_that_may_not_be_redistributed(
    tmp_path: Path,
) -> None:
    out = _mcpmark_attempt(tmp_path)
    (record,) = results(out)
    source = out / record["transcript"]["path"]
    lines = source.read_text(encoding="utf-8").splitlines()
    tools = [json.loads(line) for line in lines if json.loads(line)["kind"] == "tool"]
    assert len(tools) >= 3, "the attempt made no tool calls to cut"

    exported = tmp_path / "export"
    done = run_bench("export", out, exported)
    assert done.code == 0, done.err

    copy = exported / record["transcript"]["path"]
    assert copy.exists(), sorted(p.relative_to(exported) for p in exported.rglob("*"))
    copied = copy.read_text(encoding="utf-8").splitlines()
    assert len(copied) == len(lines)
    for original, kept in zip(lines, copied, strict=True):
        event = json.loads(original)
        if event["kind"] != "tool":
            # Prompts, the models' turns and the end: byte for byte.
            assert kept == original, event["kind"]
            continue
        cut = json.loads(kept)
        assert cut["kind"] == "tool"
        assert cut["name"] == event["name"]
        assert cut["arguments"] == event["arguments"]
        body = _canonical(event["result"])
        values = json.dumps(cut)
        assert str(len(body)) in values, (len(body), cut)
        assert hashlib.sha256(body).hexdigest() in values, cut
        for text in _texts(event["result"]):
            assert text not in kept, (text, kept)


def test_ben_001_an_export_holds_no_cut_text_and_no_box_only_file(tmp_path: Path) -> None:
    out = _mcpmark_attempt(tmp_path)
    (record,) = results(out)
    events = [
        json.loads(line) for line in (out / record["transcript"]["path"]).read_text().splitlines()
    ]
    cut = [t for e in events if e["kind"] == "tool" for t in _texts(e["result"]) if len(t) > 8]
    assert cut, "the attempt's tool results hold no text"

    exported = tmp_path / "export"
    done = run_bench("export", out, exported)
    assert done.code == 0, done.err

    # Not in the transcript, and not in any other file the export writes
    # (the server-call log, the journal, the suite's state).
    everything = every_file_text(exported)
    for text in cut:
        assert text not in everything, text
    names = {p.name for p in exported.rglob("*") if p.is_file()}
    assert not names & BOX_ONLY, names & BOX_ONLY
    # The records themselves go with it, unchanged.
    assert (exported / "results.jsonl").read_bytes() == (out / "results.jsonl").read_bytes()
