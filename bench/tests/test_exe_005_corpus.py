"""EXE-005, criterion 1 and 4 of #471: ``bench corpus RESULTS OUT`` takes
every ``execute_code`` script of a round's C2 and C3 dogfood attempts from
the round's raw transcripts, with the task, the attempt and how its run
ended, for the type checker's corpus.

A transcript is model output: the command reads it as text, strictly and
within bounds, takes no path from it, and runs nothing it holds (the
architect's answer on #471, 8076031570). The rounds here are made by hand
in the format the runner writes (``results.write_raw``, the entries of
``runner.Runner.call``); the last test runs a real round through the real
runner and callgate, and reads it back, so the writer and the reader
cannot drift apart.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from fakes import real_run, reference_model, run_bench, script

from callgate_bench import corpus
from callgate_bench.cli import CONFIG_ERROR
from callgate_bench.results import validate_record, write_raw

FIXTURE = Path(__file__).parent / "fixtures" / "result-record.json"
ROUND = "corpus-test"

START = {
    "kind": "start",
    "system": "You can use tools.",
    "prompt": "Do the task.",
    "tools": ["search_tools", "call_tool", "execute_code"],
}
RESPONSE = {"kind": "response", "turn": 1, "requests": 1, "waits_s": [], "ms": 12}
END = {"kind": "end", "harness_error": None}
DONE = {
    "content": [{"type": "text", "text": "done"}],
    "isError": False,
    "structuredContent": {"output": "done\n", "calls": []},
}


def failed(code: str) -> dict[str, Any]:
    """An error answer as callgate gives one (DX-002, `error_result`)."""
    return {
        "content": [{"type": "text", "text": f"{code}: The script failed."}],
        "isError": True,
        "structuredContent": {
            "code": code,
            "message": "The script failed.",
            "reason": "It raised.",
            "next": "Fix it.",
        },
    }


def tool(name: str, arguments: Any, **end: Any) -> dict[str, Any]:
    """A `tool` entry as `Runner.call` writes one: `result`, or `error`
    (and `cut`) when the call got no answer."""
    entry: dict[str, Any] = {"kind": "tool", "name": name, "arguments": arguments}
    entry.update(end)
    entry.update(ms=5, window=[1_700_000_000_000, 1_700_000_000_005])
    return entry


def ran(code: str, result: dict[str, Any] = DONE) -> dict[str, Any]:
    return tool("execute_code", {"code": code}, result=result)


def record(
    results: Path,
    task_id: str,
    entries: list[Any] | None,
    *,
    condition: str = "C2",
    repetition: int = 0,
    suite: str = "dogfood",
) -> dict[str, Any]:
    """A valid record of `task_id`, its transcript `entries` written by the
    runner's own writer."""
    made = copy.deepcopy(json.loads(FIXTURE.read_text()))
    made.update(
        round=ROUND, suite=suite, task_id=task_id, condition=condition, repetition=repetition
    )
    if condition not in ("C2", "C3"):
        made["efficiency"]["callgate_ms"] = None
    # As the runner names a raw file: no `/` from a task id.
    name = f"{suite}-{task_id}-{condition}-r{repetition}".replace("/", "-")
    made["transcript"] = write_raw(results, name, entries) if entries is not None else None
    validate_record(made)
    return made


def write_round(results: Path, records: list[dict[str, Any]]) -> None:
    results.mkdir(parents=True, exist_ok=True)
    (results / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))


def raw_text(results: Path, made: dict[str, Any], text: bytes) -> None:
    """Replaces `made`'s transcript with `text`, and names its new SHA-256
    in the record, as a writer that wrote it would."""
    path = results / made["transcript"]["path"]
    path.write_bytes(text)
    made["transcript"]["sha256"] = hashlib.sha256(text).hexdigest()


def one_round(results: Path, entries: list[Any]) -> dict[str, Any]:
    made = record(results, "single-001", entries)
    write_round(results, [made])
    return made


A = "x = repo.list_issues(owner='acme', repo='docs')\nprint(len(x))\n"
B = "repo.count(limit='ten')\n"
C = "while True:\n    pass\n"
D = "print('C1 has no execute_code')\n"
E = "print('another suite')\n"


def test_exe_005_the_corpus_holds_every_c2_and_c3_script_with_its_attempt_and_end(
    tmp_path: Path,
) -> None:
    results = tmp_path / "results"
    write_round(
        results,
        [
            record(
                results,
                "single-001",
                [
                    START,
                    RESPONSE,
                    tool("call_tool", {"tool": "repo.list_issues", "arguments": {}}, result=DONE),
                    ran(A),
                    RESPONSE,
                    ran(B, failed("script_error")),
                    END,
                ],
            ),
            record(
                results,
                "multi-002",
                [
                    START,
                    # The runner stopped waiting: no answer, so no end is known.
                    tool("execute_code", {"code": C}, error="timed out", cut=True),
                    # No script to check: callgate refused the arguments.
                    tool("execute_code", {"code": 5}, result=failed("invalid_arguments")),
                    tool("execute_code", {"script": A}, result=failed("invalid_arguments")),
                    {"kind": "max_turns", "max_turns": 30},
                    END,
                ],
                condition="C3",
                repetition=1,
            ),
            record(results, "single-003", [START, ran(D), END], condition="C1"),
            record(results, "github/create-release-notes", [START, ran(E), END], suite="mcpmark"),
        ],
    )
    got = corpus.extract(results)
    assert got.scripts == [
        {
            "round": ROUND,
            "task_id": "multi-002",
            "condition": "C3",
            "model": "anthropic/test-frontier-1",
            "repetition": 1,
            "call": 1,
            "ended": "no_answer",
            "code": None,
            "script": C,
        },
        {
            "round": ROUND,
            "task_id": "single-001",
            "condition": "C2",
            "model": "anthropic/test-frontier-1",
            "repetition": 0,
            "call": 1,
            "ended": "completed",
            "code": None,
            "script": A,
        },
        {
            "round": ROUND,
            "task_id": "single-001",
            "condition": "C2",
            "model": "anthropic/test-frontier-1",
            "repetition": 0,
            "call": 2,
            "ended": "error",
            "code": "script_error",
            "script": B,
        },
    ]
    assert got.without_script == 2
    assert got.attempts == 2


def test_exe_005_bench_corpus_writes_one_line_per_script_to_a_new_file(tmp_path: Path) -> None:
    results = tmp_path / "results"
    one_round(results, [START, ran(A), ran(B, failed("script_error")), END])
    out = tmp_path / "corpus.jsonl"
    done = run_bench("corpus", results, out)
    assert done.code == 0, done.err
    lines = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert lines == corpus.extract(results).scripts
    assert [line["script"] for line in lines] == [A, B]
    assert "2 scripts" in done.err, done.err
    written = out.read_bytes()
    again = run_bench("corpus", results, out)
    assert again.code == CONFIG_ERROR and "exists" in again.err, (again.code, again.err)
    assert out.read_bytes() == written, "a second run changed the file it refused"


@pytest.mark.parametrize("fault", ["sha256", "kind"])
def test_exe_005_bench_corpus_on_a_refused_round_exits_config_error_and_writes_nothing(
    tmp_path: Path, fault: str
) -> None:
    # The command's side of criterion 4: a round refused by any bound exits
    # CONFIG_ERROR, says why on stderr, and leaves no OUT. The round's first
    # attempt reads without fault, so its scripts are gathered before the
    # second one is refused, and none of them is written.
    results = tmp_path / "results"
    good = record(results, "single-001", [START, ran(A), END])
    if fault == "sha256":
        bad = record(results, "single-002", [START, ran(B), END])
        path = results / bad["transcript"]["path"]
        path.write_text(path.read_text() + "\n")
        match = "SHA-256"
    else:
        bad = record(results, "single-002", [START, {"kind": "thought", "text": "hm"}, END])
        match = "unknown kind 'thought'"
    write_round(results, [good, bad])
    out = tmp_path / "corpus.jsonl"
    done = run_bench("corpus", results, out)
    assert done.code == CONFIG_ERROR, (done.code, done.err)
    assert match in done.err, done.err
    assert not out.exists(), "a refused round wrote OUT"


# --- strict and bounded (criterion 4) ---------------------------------------------------------


def refused(results: Path, match: str) -> None:
    with pytest.raises(corpus.CorpusError, match=match):
        corpus.extract(results)


def test_exe_005_a_transcript_its_record_does_not_name_is_refused(tmp_path: Path) -> None:
    results = tmp_path / "results"
    made = one_round(results, [START, ran(A), END])
    path = results / made["transcript"]["path"]
    path.write_text(path.read_text() + "\n")
    refused(results, "SHA-256")


@pytest.mark.parametrize(
    ("entry", "match"),
    [
        ({**ran(A), "extra": 1}, "unknown field 'extra'"),
        ({"kind": "thought", "text": "hm"}, "unknown kind 'thought'"),
        ({"name": "execute_code"}, "no kind"),
        (["kind", "tool"], "not an object"),
        ({**ran(A), "error": "x"}, "one of `result` and `error`"),
        (tool("execute_code", {"code": A}), "one of `result` and `error`"),
        (tool("execute_code", "x = 1", result=DONE), "arguments are not an object"),
        ({**ran(A), "name": 7}, "name is not a string"),
        (tool("execute_code", {"code": A}, result=["done"]), "result is not an object"),
    ],
)
def test_exe_005_an_entry_outside_the_writers_format_is_refused(
    tmp_path: Path, entry: Any, match: str
) -> None:
    results = tmp_path / "results"
    one_round(results, [START, entry, END])
    refused(results, match)


@pytest.mark.parametrize(
    ("text", "match"),
    [
        (b'{"kind": "start"\n', "line 1 is not JSON"),
        (b'{"kind": "end", "harness_error": NaN}\n', "line 1 is not JSON"),
        (b'{"kind": "end", "kind": "start", "harness_error": null}\n', "'kind' twice"),
        (b'{"kind": "end", "harness_error": "\xff"}\n', "UTF-8"),
        (
            b'{"kind": "end", "harness_error": ' + b"[" * 100_000 + b"]" * 100_000 + b"}\n",
            "nested",
        ),
    ],
)
def test_exe_005_a_transcript_that_is_not_strict_json_is_refused(
    tmp_path: Path, text: bytes, match: str
) -> None:
    results = tmp_path / "results"
    made = one_round(results, [START, END])
    raw_text(results, made, text)
    write_round(results, [made])
    refused(results, match)


@pytest.mark.parametrize(
    ("entry", "what"),
    [
        (ran("\ud800"), "script"),
        ({**ran(A), "name": "execute_\udfff"}, "tool's name"),
    ],
)
def test_exe_005_a_tool_entry_string_that_is_not_unicode_text_is_refused(
    tmp_path: Path, entry: dict[str, Any], what: str
) -> None:
    # Item 1 of the architect's read of #520: a transcript line can hold a
    # lone surrogate as a `\ud800` escape, and `json.loads` gives it back.
    # The runner's writer would refuse to write one (it writes UTF-8), so
    # the line is written as another writer would, with `ensure_ascii`. The
    # round is refused, naming the file and the line, never a traceback.
    results = tmp_path / "results"
    made = one_round(results, [START, END])
    lines = [json.dumps(line, separators=(",", ":")) for line in (START, entry, END)]
    raw_text(results, made, "".join(f"{line}\n" for line in lines).encode("ascii"))
    write_round(results, [made])
    assert "\\ud" in (results / made["transcript"]["path"]).read_text()
    with pytest.raises(corpus.CorpusError) as refusal:
        corpus.extract(results)
    message = str(refusal.value)
    assert f"{what} is not valid Unicode text" in message, message
    assert made["transcript"]["path"] in message and "line 2" in message, message


@pytest.mark.parametrize(
    "build",
    [
        lambda text: {"kind": text},
        lambda text: {**ran(A), text: 1},
    ],
    ids=["kind", "field"],
)
def test_exe_005_transcript_text_in_a_refusal_is_escaped_and_cut(
    tmp_path: Path, build: Any
) -> None:
    # Item 2 of the architect's read of #520: the text is model output, and
    # the refusal is printed on the terminal.
    for text, shown in [
        ("\x1b]0;x\x07", "'\\x1b]0;x\\x07'"),
        ("k" * 500, "'" + "k" * 79),
    ]:
        results = tmp_path / f"results-{len(text)}"
        one_round(results, [START, build(text), END])
        with pytest.raises(corpus.CorpusError) as refusal:
            corpus.extract(results)
        message = str(refusal.value)
        assert "\x1b" not in message and "\x07" not in message, repr(message)
        assert shown in message, repr(message)
        assert "k" * 81 not in message, repr(message)


def test_exe_005_a_kind_that_is_no_string_shows_its_type_name_only(tmp_path: Path) -> None:
    # The architect's delta read of #520 (8077463462): `repr` of a value
    # nested deep can raise `RecursionError` where `json.loads` did not, and
    # a refusal shows no value that is not a string, only its type's name.
    results = tmp_path / "results"
    made = one_round(results, [START, END])
    deep = "[" * 900 + "]" * 900
    lines = [json.dumps(START), f'{{"kind": {deep}}}', json.dumps(END)]
    raw_text(results, made, "".join(f"{line}\n" for line in lines).encode())
    write_round(results, [made])
    with pytest.raises(corpus.CorpusError) as refusal:
        corpus.extract(results)
    message = str(refusal.value)
    assert "a list" in message and "line 2" in message, message[:200]
    assert "[[" not in message, message[:200]


def test_exe_005_a_key_given_twice_is_escaped_in_its_refusal(tmp_path: Path) -> None:
    results = tmp_path / "results"
    made = one_round(results, [START, END])
    raw_text(results, made, b'{"kind": "end", "\\u001b[2J": 1, "\\u001b[2J": 2}\n')
    write_round(results, [made])
    with pytest.raises(corpus.CorpusError) as refusal:
        corpus.extract(results)
    message = str(refusal.value)
    assert "\x1b" not in message, repr(message)
    assert "'\\x1b[2J' twice" in message, repr(message)


def test_exe_005_a_transcript_past_its_size_is_refused_before_it_is_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = tmp_path / "results"
    one_round(results, [START, ran(A * 20), END])
    monkeypatch.setattr(corpus, "MAX_TRANSCRIPT_BYTES", 1024)
    refused(results, "more than 1024 bytes")


def test_exe_005_a_script_past_its_size_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = tmp_path / "results"
    one_round(results, [START, ran("é" * 40), END])
    monkeypatch.setattr(corpus, "MAX_SCRIPT_BYTES", 64)
    # 80 bytes of UTF-8 in 40 characters: the cap is on bytes.
    refused(results, "script of 80 bytes, more than 64")


def test_exe_005_a_script_callgate_refused_as_too_long_is_read(tmp_path: Path) -> None:
    # The reviewer's note on #580 (8118924121), taken in 8118970469: the cap
    # bounds what the harness reads of a transcript, not what callgate runs.
    # callgate refuses a script past its 64 KiB with `limit_exceeded`, and the
    # call's record shows it; one such script must not stop a round's corpus.
    results = tmp_path / "results"
    long = "x = 1\n" * 10_000 + "#" * 10_000
    assert len(long.encode("utf-8")) == 70_000
    one_round(results, [START, ran(long, failed("limit_exceeded")), ran(A), END])
    got = corpus.extract(results)
    assert [(s["call"], s["ended"], s["code"], s["script"]) for s in got.scripts] == [
        (1, "error", "limit_exceeded", long),
        (2, "completed", None, A),
    ]


def test_exe_005_a_round_past_its_count_of_scripts_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = tmp_path / "results"
    one_round(results, [START, ran(A), ran(B), ran(C), END])
    monkeypatch.setattr(corpus, "MAX_SCRIPTS", 2)
    refused(results, "more than 2 scripts")


def test_exe_005_a_results_file_past_its_size_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    results = tmp_path / "results"
    one_round(results, [START, ran(A), END])
    monkeypatch.setattr(corpus, "MAX_RESULTS_BYTES", 256)
    refused(results, "results.jsonl")


def test_exe_005_a_transcript_outside_the_results_directory_is_refused(tmp_path: Path) -> None:
    results = tmp_path / "results"
    made = one_round(results, [START, ran(A), END])
    path = results / made["transcript"]["path"]
    outside = tmp_path / "elsewhere.jsonl"
    outside.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(outside)
    refused(results, "outside")


# --- nothing it holds is run (criterion 4) ----------------------------------------------------


def test_exe_005_a_script_in_the_corpus_is_never_run(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    hostile = [
        f"import os\nos.system('touch {marker}')\n",
        f"open({str(marker)!r}, 'w').write('x')\n",
        f"__import__('pathlib').Path({str(marker)!r}).touch()\n",
    ]
    results = tmp_path / "results"
    one_round(results, [START, *(ran(code) for code in hostile), END])
    assert [s["script"] for s in corpus.extract(results).scripts] == hostile
    done = run_bench("corpus", results, tmp_path / "corpus.jsonl")
    assert done.code == 0, done.err
    assert not marker.exists(), "a script of the corpus ran"


def test_exe_005_the_corpus_command_has_no_way_to_run_what_it_reads() -> None:
    tree = ast.parse(Path(corpus.__file__).read_text(encoding="utf-8"))
    imported = {
        alias.name.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for alias in node.names
    } | {
        node.module.split(".")[0]
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module
    }
    assert not imported & {"subprocess", "os", "runpy", "importlib", "code", "shutil"}, imported
    called = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert not called & {"exec", "eval", "compile", "__import__"}, called


# --- the writer and the reader (the architect's answer on #471) -------------------------------


def test_exe_005_the_corpus_reads_what_a_real_round_writes(tmp_path: Path) -> None:
    from callgate_bench.dogfood import load_tasks

    chosen = [t for t in load_tasks() if t.kind == "single"][:2]
    model = reference_model(chosen, route="execute_code")
    run = real_run(
        tmp_path, model, conditions=("C2", "C3"), task_ids=[t.id for t in chosen], name=ROUND
    )
    assert run.done.code == 0, run.done.err
    got = corpus.extract(run.out)
    expected = sorted(
        (task.id, condition, script(list(task.calls)))
        for task in chosen
        for condition in ("C2", "C3")
    )
    assert sorted((s["task_id"], s["condition"], s["script"]) for s in got.scripts) == expected
    for entry in got.scripts:
        assert entry["round"] == ROUND, entry
        assert (entry["repetition"], entry["call"]) == (0, 1), entry
        assert (entry["ended"], entry["code"]) == ("completed", None), entry
    assert got.attempts == 4
