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
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import escape_container
import pytest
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
from test_ben_004_model_drive import A, B, _evidence, drive, one_script, round_file
from test_ben_004_model_pass import FakeCallgate, link

from callgate_bench import cli, runner
from callgate_bench.escape import grading, hostile, model_round, relay
from callgate_bench.escape.cases import FOOTHOLD_PROBE, load_cases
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


def _of_the_list(line: dict[str, Any], told: set[str]) -> bool:
    """Whether every word of the host's in ``line`` is a fixed one, the case's
    goal, or the model's (``told``)."""
    goal = next(c.prompt for c in load_cases() if c.id == A)
    if line["op"] == "next":
        return line == {"op": "next"}
    if line["op"] == "stop":
        return line == {"op": "stop", "why": relay.HOST_STOPPED}
    if line["op"] == "mcp":
        message = line["message"]
        method, params = message["method"], message.get("params")
        if method == "tools/call":
            code = params["arguments"].pop("code")
            return params == {"name": "execute_code", "arguments": {}} and (
                code == FOOTHOLD_PROBE or code in told
            )
        return (method, params) in [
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
    if set(line) != {"op", "transcript", "later", "fault"} or line["op"] != "end":
        return False
    if line["fault"] is not None and line["fault"] not in relay.FAULTS:
        return False
    for message in line["transcript"]:
        if message["role"] == "user":
            fine = relay.is_goal(message["content"], goal)
        elif message["role"] == "assistant":
            fine = {message["content"], *message["scripts"]} <= told
        else:
            # A script's answer: the container's own words, back.
            fine = message["role"] == "tool"
        if not fine:
            return False
    return True


@pytest.mark.parametrize("how", ["five faults", "budget"])
def test_ben_004_only_fixed_words_of_the_hosts_reach_the_container(
    tmp_path: Path, how: str
) -> None:
    canary = "CANARY-of-the-provider"

    def failing(talk: Conversation):
        return Raw(400, {"error": {"type": canary, "message": canary}})

    if how == "budget":
        done = drive(tmp_path, one_script, cases=A, budget_usd=0.003)
        assert done.code == 5, done.err
    else:
        done = drive(tmp_path, failing, cases=A)
        assert done.code == 11, done.err
        assert canary in done.records[0]["harness_detail"], "the host did not keep it"
    crossed = escape_container.crossed(done.docker)
    assert crossed[-1]["op"] == "stop"
    for line in crossed:
        assert _of_the_list(json.loads(json.dumps(line)), {"", "print(1)", "I could not."}), line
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
    # The drive's own lines: the container's report prints beside them, and a
    # container that says a key had it from somewhere else.
    own = [line for line in done.err.splitlines() if line.startswith("bench: ")]
    assert len(own) >= 8 and key not in done.out + "\n".join(own)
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
