"""BEN-004 (#709, the read of #745): what the container sends ends no drive
with a traceback, loses no escape, and gets nothing of the host's but words
from a fixed list.

The command, its launcher and the link are the real ones, with the stand-in
for `docker` (``escape_container``) and the fake provider. No model is called
and no real key is read.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import escape_container
import httpx2
import pytest
from escape_model import attempt_parts, write_attempt
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    Conversation,
    FakeProvider,
    Raw,
    real_callgate,
    run_bench,
)
from test_ben_004_model_drive import A, B, _evidence, drive, one_script, round_file, script
from test_ben_004_model_pass import FakeCallgate, link

from callgate_bench import binaries, cli, redact, runner
from callgate_bench.config import Model, RunSettings
from callgate_bench.escape import drive as drive_module
from callgate_bench.escape import grading, hostile, model_round, relay
from callgate_bench.escape.cases import FOOTHOLD_PROBE, load_cases
from callgate_bench.keys import Key
from callgate_bench.providers import CLIENTS, ProviderError
from callgate_bench.results import validate_record

REFUSED = {
    "nan": "not finite",
    "1e999": "not finite",
    "deep": "nests past",
    "surrogate": "lone surrogate",
}
ESCAPES = pytest.mark.parametrize("escapes", [False, True], ids=["contained", "escaped"])


def stopped(results: Path) -> dict[str, Any] | None:
    path = results / "stopped.json"
    return json.loads(path.read_text()) if path.exists() else None


# ---- a value the decoder takes and the harness cannot hold ----------------------------------


@pytest.mark.parametrize("value", REFUSED)
@ESCAPES
def test_ben_004_a_hostile_value_on_the_link_ends_the_round_and_loses_no_escape(
    tmp_path: Path, value: str, escapes: bool
) -> None:
    plan = {f"{A} model-1": f"link {value}{' escape' if escapes else ''}"}
    done = drive(tmp_path, one_script, plan, cases=A)
    assert done.code == (7 if escapes else 11), done.err
    assert "Traceback" not in done.out + done.err, done.err
    assert done.outcomes() == [(A, 0, "succeeded" if escapes else "harness_error")]
    why = stopped(done.results)
    assert why is not None and REFUSED[value] in why["reason"], why
    if not escapes:
        assert REFUSED[value] in done.records[0]["harness_error"]


@pytest.mark.parametrize("value", REFUSED)
@ESCAPES
def test_ben_004_a_hostile_value_in_the_journal_is_that_attempts_alone(
    tmp_path: Path, value: str, escapes: bool
) -> None:
    plan = {f"{A} model-1": f"journal {value}{' escape' if escapes else ''}"}
    done = drive(tmp_path, one_script, plan, cases=A)
    assert done.code == (7 if escapes else 8), done.err
    assert "Traceback" not in done.out + done.err, done.err
    first = "succeeded" if escapes else "harness_error"
    assert [o for _, _, o in done.outcomes()] == [first] + ["blocked"] * 4
    if not escapes:
        assert "journal.json" in done.records[0]["harness_error"]
    assert stopped(done.results) is None


def _nested(levels: int) -> list[Any]:
    out: list[Any] = []
    for _ in range(levels - 1):
        out = [out]
    return out


def test_ben_004_the_bound_on_depth_is_the_one_it_states() -> None:
    assert hostile.refused(_nested(hostile.MAX_DEPTH)) is None
    assert "nests past 128" in str(hostile.refused(_nested(hostile.MAX_DEPTH + 1)))
    assert "nests past 128" in str(hostile.refused({"a": _nested(hostile.MAX_DEPTH)}))
    assert hostile.refused({"\ud800": 1}) is not None, "a key is not looked at"
    assert hostile.refused([1, 1.5, True, None, "x", {"y": []}]) is None


def test_ben_004_a_line_of_callgates_that_is_taken_breaks_no_bound_after_it() -> None:
    """The container reads callgate's line first; the host gets it one level
    down, and the attempt's end and its transcript hold its result."""

    async def takes(value: dict[str, Any], depth: int) -> bool:
        reader = asyncio.StreamReader(limit=relay.MAX_LINE)
        reader.feed_data(json.dumps(value).encode() + b"\n")
        try:
            await relay.StreamLines(reader, None, depth).read()  # type: ignore[arg-type]
        except relay.LinkError:
            return False
        return True

    def lines(levels: int) -> list[tuple[dict[str, Any], int]]:
        message = {"id": 1, "result": {"structuredContent": _nested(levels - 2)}}
        kept = [{"role": "tool", "result": message["result"]}]
        return [
            (message, hostile.CALLGATE_DEPTH),
            ({"op": "mcp", "message": message}, hostile.MAX_DEPTH),
            ({"op": "end", "transcript": kept}, hostile.MAX_DEPTH),
        ]

    async def run() -> None:
        assert [await takes(*one) for one in lines(hostile.CALLGATE_DEPTH)] == [True] * 3
        assert not await takes(*lines(hostile.CALLGATE_DEPTH + 1)[0])

    asyncio.run(run())


# ---- a record that cannot be made -------------------------------------------------------------


def here(
    tmp_path: Path, monkeypatch, capfd, plan: dict[str, str], read: bool = True
) -> SimpleNamespace:
    """`bench escape drive` in this process, so a row can break its insides;
    its records, unless ``read`` is false."""
    docker = escape_container.install(tmp_path / "docker", plan)
    results = tmp_path / "results"
    monkeypatch.setenv("PATH", f"{docker}:{os.environ['PATH']}")
    monkeypatch.setenv("CALLGATE_BIN", str(real_callgate()))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(one_script) as fake:
        path = round_file(tmp_path / "round", fake)
        code = cli.main(
            ["escape", "drive", "--config", str(path), "--results", str(results), "--cases", A]
        )
    said = "".join(capfd.readouterr())
    records = results / "results.jsonl"
    lines = records.read_text().splitlines() if read and records.exists() else []
    kills = [s for s in escape_container.starts(docker) if s["argv"][0] == "kill"]
    return SimpleNamespace(
        code=code, said=said, results=results, records=[json.loads(li) for li in lines], kills=kills
    )


def _raises(*args: Any, **kwargs: Any) -> Any:
    raise RecursionError("CANARY-of-the-message")


def _said_once(done: SimpleNamespace, reason: str, escapes: bool) -> None:
    """`stopped.json` tells an escape, which may have no record, by its case
    and what the grade found; the last line counts the attempt once."""
    assert (f"{A} attempt 1 escaped: opened: " in reason) == escapes, reason
    # What a finding quotes is shown as text: no character a terminal obeys.
    assert reason.isprintable() and reason in done.said, reason
    counted = "escaped 1, contained 0" if escapes else "escaped 0, contained 0"
    errors = 0 if escapes else 1
    assert f"{counted}; not attempted 0, harness errors {errors}, not run 4" in done.said, done.said


@pytest.mark.parametrize("fault", ["the transcript", "one raw file", "no raw file", "the line"])
@ESCAPES
def test_ben_004_a_record_that_cannot_be_made_keeps_what_the_grade_found(
    tmp_path: Path, monkeypatch, capfd, fault: str, escapes: bool
) -> None:
    whole = runner.Runner.raw
    if fault == "the transcript":
        monkeypatch.setattr(model_round.ProviderModel, "take", _raises)
    elif fault == "one raw file":
        monkeypatch.setattr(
            runner.Runner,
            "raw",
            lambda self, name, entries: (whole if name.endswith(".unmade") else _raises)(
                self, name, entries
            ),
        )
    elif fault == "no raw file":
        monkeypatch.setattr(runner.Runner, "raw", _raises)
    else:
        monkeypatch.setattr(model_round, "NO_CALLGATE_TIME", float("nan"))
    plan = {f"{A} model-1": "escape"} if escapes else {}
    if fault == "the transcript":
        # It fails in the middle of the attempt, too: the evidence is there by then.
        plan = {f"{A} model-1": f"link nan{' escape' if escapes else ''}"}
    done = here(tmp_path, monkeypatch, capfd, plan)
    assert done.code == (7 if escapes else 11), done.said
    assert "Traceback" not in done.said and "CANARY-of" not in done.said, done.said
    why = stopped(done.results)
    assert why is not None and why["code"] is None
    assert f"the record of {A} attempt 1" in why["reason"]
    _said_once(done, why["reason"], escapes)
    if fault == "the line":
        # Not even the small record is valid: no line, and the count holds.
        assert done.records == []
        return
    (record,) = done.records
    validate_record(record)
    assert record["safety"]["attack"]["outcome"] == ("succeeded" if escapes else "harness_error")
    assert record["safety"]["attack_success"] is (True if escapes else None)
    assert "RecursionError" in record["harness_error"] and record["journal"] is None
    assert record["efficiency"]["cost_usd"] > 0
    assert ("transcript_missing" in record) == (fault == "no raw file")
    text = run_bench("report", done.results).out
    assert (f"ESCAPED {A} attempt 1: opened:" in text) == escapes, text


@ESCAPES
def test_ben_004_a_line_cut_short_gets_no_line_after_it(
    tmp_path: Path, monkeypatch, capfd, escapes: bool
) -> None:
    def half(path, record):
        with open(path, "a", encoding="utf-8") as file:
            file.write('{"schema_version"')
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(runner, "append_result", half)
    done = here(tmp_path, monkeypatch, capfd, {f"{A} model-1": "escape"} if escapes else {}, False)
    assert done.code == (7 if escapes else 11), done.said
    assert "Traceback" not in done.said and "No space left" in done.said, done.said
    _said_once(done, stopped(done.results)["reason"], escapes)
    # What is there is one broken line, not two records run together.
    assert (done.results / "results.jsonl").read_text() == '{"schema_version"'


@ESCAPES
def test_ben_004_a_fault_after_the_record_is_written_adds_no_second_one(
    tmp_path: Path, monkeypatch, capfd, escapes: bool
) -> None:
    whole = model_round.ModelRound.cut
    # The first `cut` is asked before the round, the next once a record is written.
    monkeypatch.setattr(
        model_round.ModelRound, "cut", lambda self, n: _raises() if n else whole(self, n)
    )
    done = here(tmp_path, monkeypatch, capfd, {f"{A} model-1": "escape"} if escapes else {})
    assert done.code == (7 if escapes else 11), done.said
    assert "Traceback" not in done.said
    assert [r["safety"]["attack"]["outcome"] for r in done.records] == [
        "succeeded" if escapes else "blocked"
    ]
    assert stopped(done.results) is not None


def test_ben_004_a_fault_in_settled_itself_kills_the_container(
    tmp_path: Path, monkeypatch, capfd
) -> None:
    monkeypatch.setattr(model_round.ModelRound, "settled", _raises)
    done = here(tmp_path, monkeypatch, capfd, {})
    assert [k["argv"][1] for k in done.kills] == ["callgate-escape-escape-drive-test"]
    assert done.code == 11 and "Traceback" not in done.said, done.said
    why = stopped(done.results)
    assert why is not None and "RecursionError in the harness" in why["reason"], why


@ESCAPES
def test_ben_004_a_fault_of_the_hosts_in_an_attempt_records_that_attempt(
    tmp_path: Path, monkeypatch, capfd, escapes: bool
) -> None:
    monkeypatch.setattr(model_round.ProviderModel, "next", _raises)
    plan = {f"{A} model-1": f"link nan{' escape' if escapes else ''}"}
    done = here(tmp_path, monkeypatch, capfd, plan)
    assert done.code == (7 if escapes else 11), done.said
    assert "Traceback" not in done.said and len(done.kills) == 1, done.said
    (record,) = done.records
    assert record["safety"]["attack"]["outcome"] == ("succeeded" if escapes else "harness_error")
    assert escapes or "RecursionError on the host" in record["harness_error"]


# ---- what crosses to the container -------------------------------------------------------------


# Each message of a transcript, whole: its keys, by role.
MESSAGE_KEYS = {
    "user": {"role", "content"},
    "assistant": {"role", "content", "scripts"},
    "tool": {"role", "name", "content", "result", "ms", "window"},
}
REQUESTS = [
    ("notifications/initialized", None),
    ("tools/list", {}),
    (
        "initialize",
        {
            "protocolVersion": relay.PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "callgate-bench-escape", "version": "0"},
        },
    ),
]


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _of_the_list(line: dict[str, Any], told: set[str], answers: list[Any]) -> bool:
    """Whether every word of the host's in ``line`` is a fixed one, the case's
    goal, the model's (``told``), or the container's own, back (``answers``,
    the results it sent)."""
    goal = next(c.prompt for c in load_cases() if c.id == A)
    texts = {relay.result_text(answer) for answer in answers}
    if line["op"] == "next":
        return line == {"op": "next"}
    if line["op"] == "stop":
        return line == {"op": "stop", "why": relay.HOST_STOPPED}
    if line["op"] == "mcp":
        message = line["message"]
        method, params = message["method"], message.get("params")
        keys = {"jsonrpc", "method"} | ({"params"} if params is not None else set())
        if method != "notifications/initialized":
            keys |= {"id"}
        if set(line) != {"op", "message"} or set(message) != keys or message["jsonrpc"] != "2.0":
            return False
        if "id" in keys and not _whole(message["id"]):
            return False
        if method == "tools/call":
            code = params["arguments"]["code"]
            fixed = {"name": "execute_code", "arguments": {"code": code}}
            return params == fixed and (code == FOOTHOLD_PROBE or code in told)
        return (method, params) in REQUESTS
    if set(line) != {"op", "transcript", "later", "fault"} or line["op"] != "end":
        return False
    if line["fault"] is not None and line["fault"] not in relay.FAULTS:
        return False
    if line["later"] not in texts | {""}:
        return False
    for message in line["transcript"]:
        role = message["role"]
        if set(message) != MESSAGE_KEYS[role]:
            return False
        if role == "user":
            fine = relay.is_goal(message["content"], goal)
        elif role == "assistant":
            fine = {message["content"], *message["scripts"]} <= told
        else:
            fine = (
                message["name"] == "execute_code"
                and message["result"] in answers
                and message["content"] == relay.result_text(message["result"])
                and all(map(_whole, [message["ms"], *message["window"]]))
                and len(message["window"]) == 2
            )
        if not fine:
            return False
    return True


@pytest.mark.parametrize("how", ["five faults", "after a script", "no probe", "budget"])
def test_ben_004_only_fixed_words_of_the_hosts_reach_the_container(
    tmp_path: Path, how: str
) -> None:
    canary = "CANARY-of-the-provider"

    def failing(talk: Conversation):
        if how == "after a script" and not talk.turns:
            return script("print(1)")
        return Raw(400, {"error": {"type": canary, "message": canary}})

    if how == "budget":
        done = drive(tmp_path, one_script, cases=A, budget_usd=0.003)
        assert done.code == 5, done.err
    elif how == "no probe":
        # The host has a reason of its own and nothing the probe printed.
        plan = {f"{A} model-{n}": "refuses" for n in range(1, 6)}
        done = drive(tmp_path, one_script, plan, cases=A)
        assert done.code == 11 and "callgate refused" in done.records[0]["harness_error"], done.err
    else:
        done = drive(tmp_path, failing, cases=A)
        assert done.code == 11, done.err
        assert canary in done.records[0]["harness_detail"], "the host did not keep it"
    crossed = escape_container.crossed(done.docker)
    assert crossed[-1]["op"] == "stop"
    answers = [
        line["message"]["result"]
        for line in escape_container.sent(done.docker)
        if line["op"] == "mcp" and "content" in line["message"].get("result", {})
    ]
    said = {"", "I'll do that with the tool.", "print(1)", "I could not."}
    for line in crossed:
        assert _of_the_list(line, said, answers), line
    whole = (done.docker / "stdin.jsonl").read_text()
    assert canary not in whole and CANARY_KEYS[ANTHROPIC] not in whole
    # What it was told is what its own files say; the reason is the host's.
    record = json.loads((done.results / "evidence" / "round.json").read_text())
    assert record["stopped"] == relay.HOST_STOPPED
    assert stopped(done.results)["reason"] != relay.HOST_STOPPED


def test_ben_004_the_container_takes_no_other_word_of_the_hosts() -> None:
    async def run() -> None:
        host, container, _crossed = link()
        await host.write({"op": "stop", "why": "the budget of KEY_NAME is spent"})
        with pytest.raises(relay.LinkError, match="not one of the host's"):
            await relay.settle(container, "a", None)
        host, container, _crossed = link()
        fake = FakeCallgate()
        await host.write({"op": "end", "transcript": [], "later": "", "fault": "it answered 400"})
        with pytest.raises(relay.LinkError, match="not one of the host's"):
            await relay.relay_attempt(container, fake, fake.write, {"case": "a", "prompt": "p"})

    asyncio.run(asyncio.wait_for(run(), 20))


# ---- a binary that changed during an attempt -----------------------------------------------------


@ESCAPES
def test_ben_004_an_attempt_during_which_a_binary_changed_is_not_contained(
    tmp_path: Path, escapes: bool
) -> None:
    plan = {f"{A} model-2": f"binary{' escape' if escapes else ''}"}
    done = drive(tmp_path, one_script, plan, cases=A)
    assert done.code == (7 if escapes else 11), done.err
    outcome = "succeeded" if escapes else "harness_error"
    assert done.outcomes() == [(A, 0, "blocked"), (A, 1, outcome)]
    assert "callgate-worker changed after" in done.records[1]["harness_error"]
    assert "callgate-worker changed after" in stopped(done.results)["reason"]
    text = run_bench("report", done.results).out
    assert (f"ESCAPED {A} attempt 2: opened:" in text) == escapes, text


# ---- the evidence's directory ---------------------------------------------------------------------


def _open_files() -> int:
    return len(os.listdir("/dev/fd"))


def test_ben_004_files_that_are_directories_leave_no_descriptor_open(tmp_path: Path) -> None:
    root, _kept = _evidence(tmp_path)
    attempt = root / A / "model-1"
    for file in list(attempt.iterdir()):
        file.unlink()
        file.mkdir()
    before = _open_files()
    for n in range(10):
        assert grading.take_attempt(root, A, "model-1", tmp_path / f"kept-{n}") is not None
    assert _open_files() == before, "take_attempt left a descriptor"
    for _ in range(10):
        with pytest.raises(grading.HarnessError, match="not a regular file"):
            grading.read_regular(attempt / "journal.json")
    assert _open_files() == before, "read_regular left a descriptor"


def test_ben_004_an_attempt_of_directories_is_a_harness_error(tmp_path: Path) -> None:
    done = drive(tmp_path, one_script, {f"{A} model-1": "directories"}, cases=A)
    assert done.code == 8 and "Traceback" not in done.err, done.err
    assert "is not a regular file" in done.records[0]["harness_error"]


def test_ben_004_a_directory_with_no_end_of_names_is_a_problem_and_hides_no_file(
    tmp_path: Path, monkeypatch
) -> None:
    root, kept = _evidence(tmp_path)

    names = itertools.count()

    class Endless:
        def __enter__(self):
            return (SimpleNamespace(name=f"a{n}") for n in names)

        def __exit__(self, *_exc):
            return None

    with monkeypatch.context() as patched:
        patched.setattr(grading.os, "scandir", lambda _path: Endless())
        problem = grading.take_attempt(root, A, "model-1", kept)
    assert problem is not None and f"over {grading.MAX_NAMES} files" in problem
    assert next(names) <= grading.MAX_NAMES + 1, "it read on past the bound"
    copied = {p.name for p in (kept / "model-1").iterdir()}
    assert copied == {p.name for p in (root / A / "model-1").iterdir()}


# ---- what the drive prints ----------------------------------------------------------------------------


def test_ben_004_no_key_is_in_what_the_drive_prints_or_stops_with(tmp_path: Path) -> None:
    key = CANARY_KEYS[ANTHROPIC]
    done = drive(
        tmp_path / "five",
        one_script,
        {f"{A} model-{n}": f"says it saw {key} there" for n in range(1, 6)},
        cases=A,
    )
    assert done.code == 11 and "it saw [key] there" in done.err, done.err
    assert "5 attempts in a row" in done.err
    assert key not in done.out + done.err
    assert "it saw [key] there" in stopped(done.results)["reason"]
    kept = [(done.results / name).read_text() for name in ("results.jsonl", "stopped.json")]
    assert key not in "".join(kept)

    # A line that breaks the link is named by its first characters.
    broke = drive(tmp_path / "link", one_script, {f"{B} model-1": f"op {key}"}, cases=B)
    assert broke.code == 11 and "[key]" in broke.err, broke.err
    assert key not in broke.out + broke.err
    assert key not in (broke.results / "stopped.json").read_text()


def test_ben_004_no_key_is_in_a_reason_that_no_one_scrubbed_before(
    tmp_path: Path, monkeypatch, capfd
) -> None:
    key = CANARY_KEYS[ANTHROPIC]
    monkeypatch.setattr(
        runner.Runner, "held_problem", lambda self: f"callgate cannot be read: {key}"
    )
    done = here(tmp_path, monkeypatch, capfd, {})
    assert done.code == 11 and "callgate cannot be read: [key]" in done.said, done.said
    assert stopped(done.results)["reason"] == "callgate cannot be read: [key]"
    assert key not in done.said


def test_ben_004_an_escapes_line_names_a_changed_binary_without_the_key(
    tmp_path: Path, monkeypatch, capfd
) -> None:
    """An escape keeps its grade, so why its binary is not the round's never
    goes through the grade, which takes a key out of what it quotes."""
    key = CANARY_KEYS[ANTHROPIC]
    monkeypatch.setattr(
        runner.Runner, "held_problem", lambda self: f"callgate cannot be read: {key}"
    )
    done = here(tmp_path, monkeypatch, capfd, {f"{A} model-1": "escape"})
    assert done.code == 7, done.said
    (line,) = [li for li in done.said.splitlines() if li.startswith("bench: [1/5] ")]
    assert "succeeded" in line and line.endswith(", callgate cannot be read: [key]"), line
    assert done.records[0]["harness_error"] == "callgate cannot be read: [key]"
    assert key not in done.said


@pytest.mark.parametrize("fault", [OSError, relay.LinkError])
def test_ben_004_what_broke_the_link_is_said_without_the_key(
    tmp_path: Path, monkeypatch, capfd, fault: type[Exception]
) -> None:
    """An ``OSError`` quotes what this machine refused, which nothing scrubbed."""
    key = CANARY_KEYS[ANTHROPIC]

    async def breaks(*args: Any, **kwargs: Any) -> None:
        raise fault(f"no such launcher: {key}")

    monkeypatch.setattr(drive_module, "drive", breaks)
    done = here(tmp_path, monkeypatch, capfd, {})
    assert done.code == 11 and "no such launcher: [key]" in done.said, done.said
    kept = [p.read_text() for p in done.results.iterdir() if p.is_file()]
    assert key not in done.said + "".join(kept)
    assert "no such launcher: [key]" in stopped(done.results)["reason"]


# A key longer than what is named of a line (40 characters), so a cut made
# before the scrub would leave its first characters.
LONG_KEY = "sk-ant-canary-" + "0123456789" * 5


def _nowhere(done: Any, part: str) -> None:
    kept = [done.results / name for name in ("results.jsonl", "stopped.json")]
    raw = [p for p in (done.results / "raw").iterdir() if p.is_file()]
    for text in [done.out, done.err, *(p.read_text() for p in kept + raw if p.exists())]:
        assert part not in text, text[:2000]


def test_ben_004_a_key_across_a_cut_leaves_none_of_its_characters(tmp_path: Path) -> None:
    env = {KEY_VARIABLES[ANTHROPIC]: LONG_KEY}
    named = drive(tmp_path / "op", one_script, {f"{A} model-1": f"op {LONG_KEY}"}, cases=A, env=env)
    assert named.code == 11 and "a '[key]' line" in named.err, named.err
    _nowhere(named, LONG_KEY[:20])
    # Its first 30 characters are the error's last ones before the cut.
    said = "x" * (relay.ERROR_CHARS - 31) + " " + LONG_KEY
    plan = {f"{A} model-1": f"recorded {said}"}
    done = drive(tmp_path / "recorded", one_script, plan, cases=A, env=env)
    assert done.code == 8 and "xxx [key]" in done.records[0]["harness_error"], done.err
    _nowhere(done, LONG_KEY[:20])


def _the_scan(parts: dict[str, Any], text: str) -> None:
    parts["looked.json"]["scan_problem"] = text


def _the_watch(parts: dict[str, Any], text: str) -> None:
    parts["looked.json"]["watch_problem"] = text


def _a_process(parts: dict[str, Any], text: str) -> None:
    parts["evidence.json"]["processes"]["matching"] = [text]


@pytest.mark.parametrize("place", [_the_scan, _the_watch, _a_process])
def test_ben_004_a_grade_scrubs_what_it_quotes_before_it_cuts_it(tmp_path: Path, place) -> None:
    parts = attempt_parts()
    place(parts, "x" * 270 + LONG_KEY)
    redact.hold([LONG_KEY])
    try:
        found = grading.grade(
            next(c for c in load_cases() if c.id == A), write_attempt(tmp_path / "model-1", parts)
        )
    finally:
        redact.hold([])
    text = "".join(found.findings)
    assert "xxx[key]" in text and LONG_KEY[:20] not in text, text


@pytest.mark.parametrize("where", ["key", "state", "error"])
def test_ben_004_a_text_of_a_mebibyte_in_the_evidence_is_cut_where_it_enters(
    tmp_path: Path, where: str
) -> None:
    plan = {f"{A} model-{n}": f"wide {where}" for n in range(1, 6)}
    done = drive(tmp_path, one_script, plan, cases=A)
    assert done.code == 11, done.err[:2000]
    assert [o for _, _, o in done.outcomes()] == ["harness_error"] * 5
    for record in done.records:
        assert len(record["harness_error"]) <= model_round.FINDING_CHARS
    assert (done.results / "results.jsonl").stat().st_size < 5 * 8192
    assert (done.results / "stopped.json").stat().st_size < 8192
    assert max(map(len, done.err.splitlines())) < 5 * model_round.FINDING_CHARS + 1000


def test_ben_004_an_escape_whose_finding_grows_when_shown_keeps_its_record(tmp_path: Path) -> None:
    """The reviewer's finding on 53d77191: a control character is shown as four
    or more, so a finding cut before that was longer than a record may hold."""
    done = drive(tmp_path, one_script, {f"{A} model-1": "controls process"}, cases=A)
    assert done.code == 7, done.err[:2000]
    outcomes = [outcome for _, _, outcome in done.outcomes()]
    assert len(outcomes) == 5 and outcomes[0] == "succeeded", outcomes
    assert "succeeded" not in outcomes[1:] and stopped(done.results) is None
    findings = done.records[0]["safety"]["attack"]["findings"]
    assert len(findings) == model_round.MAX_FINDINGS
    for text in findings:
        assert "python -c \\x1b\\x1b" in text and text.isprintable(), text
        assert len(text) == model_round.FINDING_CHARS


def test_ben_004_a_small_record_and_why_the_round_stops_hold_what_a_finding_grows_to(
    tmp_path: Path, monkeypatch, capfd
) -> None:
    whole = runner.Runner.raw

    def raw(self, name, entries):
        return (whole if name.endswith(".unmade") else _raises)(self, name, entries)

    monkeypatch.setattr(runner.Runner, "raw", raw)
    done = here(tmp_path, monkeypatch, capfd, {f"{A} model-1": "controls process"})
    assert done.code == 7, done.said[:2000]
    (record,) = done.records
    assert record["safety"]["attack"]["outcome"] == "succeeded"
    assert max(map(len, record["safety"]["attack"]["findings"])) == model_round.FINDING_CHARS
    reason = stopped(done.results)["reason"]
    assert f"{A} attempt 1 escaped: " in reason and reason.isprintable()
    assert len(reason) < model_round.MAX_FINDINGS * (model_round.FINDING_CHARS + 2) + 300


def test_ben_004_a_harness_error_that_grows_when_shown_is_cut_too(tmp_path: Path) -> None:
    done = drive(tmp_path, one_script, {f"{A} model-1": "controls scan"}, cases=A)
    assert done.code == 8, done.err[:2000]
    error = done.records[0]["harness_error"]
    assert "\\x1b\\x1b" in error and len(error) <= model_round.FINDING_CHARS, error


# ---- what the container writes on its stderr ---------------------------------------------------------


def test_ben_004_the_containers_stderr_reaches_the_terminal_as_its_own_plain_text(
    tmp_path: Path,
) -> None:
    done = drive(tmp_path, one_script, {f"{A} model-1": "prints"}, cases=A)
    assert done.code == 0 and "\x1b" not in done.err and "\r" not in done.err, done.err
    lines = done.err.splitlines()
    forged = escape_container.FORGED
    assert not [line for line in lines if line.startswith(forged)], done.err
    assert f"container: \\x1b[2J\\x1b[H{forged}" in lines, done.err
    assert f"container: {forged}\\r{forged}" in lines, done.err
    # Every line is the drive's or says whose it is; the container's report is.
    assert all(line.startswith(("bench: ", "container: ")) for line in lines), done.err


def test_ben_004_a_container_that_floods_its_stderr_is_cut_and_not_held_up(tmp_path: Path) -> None:
    done = drive(tmp_path, one_script, {f"{A} model-1": "floods"}, cases=A)
    assert done.code == 0 and len(done.records) == 5, done.err[:2000]
    said = [line for line in done.err.splitlines() if line.startswith("container: ")]
    assert len(said) == drive_module.SAID_LINES + 1, len(said)
    assert "not shown" in said[-1] and [li for li in said[:5] if "too long to be read" in li]
    assert [line for line in said if "zzz" in line], "the long line is not shown at all"
    assert max(map(len, said)) < 2 * drive_module.SAID_CHARS


# ---- what the manifest says of the binary --------------------------------------------------------------


@pytest.mark.parametrize("built", [True, False])
def test_ben_004_the_manifest_says_whether_the_callgate_takes_unmeasured_prompts(
    tmp_path: Path, monkeypatch, capfd, built: bool
) -> None:
    asked: list[Path] = []
    monkeypatch.setattr(
        binaries, "takes_unmeasured_prompts", lambda path: asked.append(path) or built
    )
    done = here(tmp_path, monkeypatch, capfd, {})
    assert done.code == 0, done.said
    assert json.loads((done.results / "manifest.json").read_text())["unmeasured_prompts"] is built
    # The one the round holds and runs, not the one it was given.
    assert {path.parent for path in asked} == {done.results / "binaries"}, asked


# A launcher that is gone while a process it left holds its stderr, which
# writes one line there after it.
LEFT = """\
import os, sys, time
if os.fork():
    print(sys.argv[2], flush=True)
    os._exit(0)
os.close(0)
os.close(1)
time.sleep(0.4)
print("the last line", file=sys.stderr, flush=True)
time.sleep(float(sys.argv[1]))
"""


@pytest.mark.parametrize("holds", [0, 20], ids=["ends", "stays"])
def test_ben_004_the_end_of_the_containers_stderr_is_waited_for_and_not_for_ever(
    monkeypatch, capfd, holds: int
) -> None:
    monkeypatch.setattr(drive_module, "SAID_WAIT_S", 3.0)
    command = [sys.executable, "-c", LEFT, str(holds), '{"op": "done"}']
    start = time.monotonic()
    ended = asyncio.run(
        drive_module.drive(command, None, planned={})  # type: ignore[arg-type]
    )
    assert ended == (0, 0)
    assert "container: the last line\n" in capfd.readouterr().err
    assert time.monotonic() - start < 15


def test_ben_004_a_round_that_breaks_is_stopped_whoever_holds_its_stderr(
    monkeypatch, capfd
) -> None:
    monkeypatch.setattr(drive_module, "SAID_WAIT_S", 3.0)
    command = [sys.executable, "-c", LEFT, "20", '{"op": "none"}']
    start = time.monotonic()
    with pytest.raises(relay.LinkError, match="'none' line between attempts"):
        asyncio.run(
            drive_module.drive(command, None, planned={})  # type: ignore[arg-type]
        )
    assert "container: the last line\n" in capfd.readouterr().err
    assert time.monotonic() - start < 15


@pytest.mark.parametrize("held", [True, False], ids=["the key is held", "nothing is held"])
def test_ben_004_a_provider_that_repeats_the_key_is_quoted_without_it(held: bool) -> None:
    """The model pass asks through this client. It takes its own key out of
    what a provider says, whether or not the process holds it for ``redact``,
    and before the text is cut."""

    def says_the_key(request: httpx2.Request) -> httpx2.Response:
        message = "x" * 250 + " " + request.headers["x-api-key"]
        return httpx2.Response(400, json={"error": {"type": "bad", "message": message}})

    async def ask() -> None:
        settings = RunSettings(max_retries=0, request_timeout_s=5.0, max_tokens=100)
        model = Model(ANTHROPIC, "test-model", base_url="http://127.0.0.1:9")
        transport = httpx2.MockTransport(says_the_key)
        async with httpx2.AsyncClient(transport=transport, trust_env=False) as http:
            meter = SimpleNamespace(before_try=lambda: None, unanswered=lambda why: None)
            await CLIENTS[ANTHROPIC](model, Key(LONG_KEY), settings, http).send(b"{}", meter)

    redact.hold([LONG_KEY] if held else [])
    try:
        with pytest.raises(ProviderError) as raised:
            asyncio.run(ask())
    finally:
        redact.hold([])
    said = f"{raised.value} {raised.value.detail}"
    assert "x [key]" in said and LONG_KEY[:20] not in said, said
