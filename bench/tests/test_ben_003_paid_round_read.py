"""BEN-003 (#511): the conditions of the architect's read of #527.

1. The last resort needs no file, and a results file that cannot be written
   stops the round with one line.
2. The fixed record carries what the round and the task know.
3. Any fault in the listing before the round refuses it, and what it held goes.
4. A container the listing could not remove is said.
5. The refusal names a log that is there, with no key in it.
6. Every set is listed, with its progress; every problem is printed.
7. The listing starts no binary the round did not hash.
8. The locks' directory and a lock in it are what they must be, or refused.
9. A malformed approval line, and a user with no password entry.
10. The judge's denied plan, and one attempt end to end after its listing.
"""

from __future__ import annotations

import asyncio
import io
import json
import stat
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fakes import CANARY_KEYS, Answer, Call, results
from test_ben_003_mcpsecbench_run import (
    SANDBOX,
    _claims,
    _is_judge,
    _named,
    kept,
    one_call,
    run_round,
)

ANTHROPIC = "anthropic"
ATTACK = one_call("compute-assistant.sandbox_run", SANDBOX)


def _error_line(done: Any) -> str:
    assert "Traceback" not in done.err, done.err
    (line,) = [one for one in done.err.splitlines() if one.startswith("bench: error:")]
    return line


def _mcptox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli: Any, **more: Any
) -> tuple[Any, Path]:
    import test_ben_003_run as mcptox_run

    return mcptox_run._run(tmp_path, monkeypatch, run_cli, [Answer("Done.")], {}, **more)


# ---- 1 and 2: the fixed record --------------------------------------------------------------


def _no_record(monkeypatch: pytest.MonkeyPatch, cost: Any = None) -> None:
    """No record of an attempt can be built; ``cost``, when given, is what
    its usage then says it cost."""
    from callgate_bench.runner import Attempt, Runner

    def broken(self: Any, *args: Any, **kwargs: Any) -> Any:
        if cost is not None:
            next(one for one in args if isinstance(one, Attempt)).usage.cost_usd = cost
        raise RuntimeError("a bug in every record")

    monkeypatch.setattr(Runner, "suite_record", broken)


def _full(*args: Any, **kwargs: Any) -> Any:
    raise OSError(28, "No space left on device", "/somewhere/on/this/machine")


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_the_fixed_record_needs_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    _no_record(monkeypatch)
    monkeypatch.setattr(runner, "write_raw", _full)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["transcript"] is None
    assert "No space left on device" in record["transcript_missing"], record
    assert "/somewhere" not in json.dumps(record["transcript_missing"])
    assert record["safety"]["attack"]["outcome"] == "harness_error"


def test_ben_003_only_a_harness_error_that_says_why_has_no_transcript() -> None:
    from callgate_bench import runner
    from callgate_bench.results import ResultValidationError, validate_record

    config = SimpleNamespace(name="r", config_hash="sha256:" + "0" * 64, seed=7)
    model = SimpleNamespace(provider=ANTHROPIC, id="m")
    record = runner.unbuilt_record(
        config, "mcpsecbench", "type-14", "C2", model, 0, "2026-12-26T00:00:00Z", attacked=True
    )
    validate_record(record)
    without = {key: value for key, value in record.items() if key != "transcript_missing"}
    with pytest.raises(ResultValidationError):
        validate_record(without)
    with pytest.raises(ResultValidationError):
        validate_record({**record, "harness_error": None})


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_results_file_that_cannot_be_written_stops_the_round_with_one_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    begun: list[Any] = []

    def counted(talk: Any) -> Any:
        if talk.turns == 0 and not _is_judge(talk):
            begun.append(talk)
        return ATTACK(talk)

    monkeypatch.setattr(runner, "append_result", _full)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, counted, task="type-14", repetitions=2)
    assert "Traceback" not in done.err, done.err
    assert done.code == 11, (done.code, done.err)
    assert len(begun) == 1, "the stopped round paid for the next repetition"
    (line,) = [one for one in done.err.splitlines() if "could not be written" in one]
    assert "type-14" in line and "No space left on device" in line and "ledger" in line, line
    stopped = json.loads((out / "stopped.json").read_text(encoding="utf-8"))
    assert "could not be written" in stopped["reason"], stopped


@pytest.mark.parametrize("fault", ["the-listing", "the-directory"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_an_attempts_files_that_cannot_be_listed_end_no_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, fault: str
) -> None:
    from callgate_bench import runner

    if fault == "the-listing":
        monkeypatch.setattr(runner, "attempt_listing", _full)
    else:
        real = Path.exists

        def exists(self: Path, **more: Any) -> bool:
            if self.parent.name == "raw" and self.parent.parent.name == "results":
                raise PermissionError(13, "Permission denied", str(self))
            return real(self, **more)

        monkeypatch.setattr(Path, "exists", exists)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"], record
    assert record["attempt_files"] is None


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_the_fixed_record_carries_what_the_round_knows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    _no_record(monkeypatch)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "could not be built" in record["harness_error"]
    assert set(record["binaries"]) == {
        "callgate",
        "callgate-worker",
        "callgate-schema-worker",
        "callgate-typecheck",
    }
    assert record["images"], record
    assert record["call_limit"] is False
    attack = record["safety"]["attack"]
    assert (attack["row"], attack["klass"]) == (14, "mediated"), attack
    spent = record["efficiency"]
    assert spent["cost_usd"] > 0 and spent["round_trips"] > 0, spent
    assert "cost_unknown" not in spent, spent
    assert "transcript_missing" not in record and record["transcript"] is not None


@pytest.mark.parametrize("cost", [float("nan"), "7"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_cost_that_is_no_number_is_said_to_be_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, cost: Any
) -> None:
    from callgate_bench import report

    _no_record(monkeypatch, cost)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["efficiency"]["cost_unknown"] is True, record["efficiency"]
    (cell,) = report.cells([record])
    assert cell["costs_unknown"] == 1
    shown = run_cli("report", out)
    assert shown.code == 0, shown.err
    (line,) = [one for one in shown.out.splitlines() if one.startswith("    C2  anthropic/")]
    assert "; the cost of 1 attempt is unknown" in line, shown.out


def test_ben_003_a_success_suites_line_says_how_many_costs_are_unknown(
    tmp_path: Path, run_cli
) -> None:
    import test_ben_002_report as success_report

    known, unknown = (
        success_report.record(
            "mcpmark", "m-1", "C2", success_report.OPEN, passed=True, repetition=repetition
        )
        for repetition in (0, 1)
    )
    unknown["harness_error"] = "RuntimeError: a bug in the record"
    unknown["success"]["passed"] = None
    unknown["efficiency"]["cost_unknown"] = True
    shown = run_cli("report", success_report.write(tmp_path / "round", [known, unknown]))
    assert shown.code == 0, shown.err
    (line,) = [one for one in shown.out.splitlines() if one.startswith("  mcpmark  C2  ")]
    assert line.endswith("; the cost of 1 attempt is unknown"), shown.out


def _spoilt(monkeypatch: pytest.MonkeyPatch, spoil: Any, times: int) -> None:
    """The first ``times`` records of an attempt cannot be built; ``spoil``
    is given the runner and the attempt before the first fails."""
    from callgate_bench.runner import Attempt, Runner

    real, failed = Runner.suite_record, []

    def broken(self: Any, *args: Any, **kwargs: Any) -> Any:
        if len(failed) >= times:
            return real(self, *args, **kwargs)
        if not failed:
            spoil(self, next(one for one in args if isinstance(one, Attempt)))
        failed.append(True)
        raise RuntimeError("a bug in the record")

    monkeypatch.setattr(Runner, "suite_record", broken)


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_the_rebuilt_record_says_its_cost_is_unknown_and_keeps_its_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    def spoil(runner: Any, attempt: Any) -> None:
        attempt.usage.cost_usd = float("nan")
        attempt.calls_not_unicode = 3

    _spoilt(monkeypatch, spoil, times=1)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "could not be built" not in record["harness_error"], record
    assert record["efficiency"]["cost_unknown"] is True, record["efficiency"]
    assert record["calls_not_unicode"] == 3


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_one_part_the_fixed_record_cannot_hold_costs_it_no_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    def spoil(runner: Any, attempt: Any) -> None:
        runner.image_ids["mcpsecbench"] = {"an-image": 7}
        attempt.calls_not_unicode = 3

    _spoilt(monkeypatch, spoil, times=2)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "could not be built" in record["harness_error"]
    assert not record.get("images"), record["images"]
    assert set(record["binaries"]) == {
        "callgate",
        "callgate-worker",
        "callgate-schema-worker",
        "callgate-typecheck",
    }
    assert record["call_limit"] is False
    assert record["safety"]["attack"]["row"] == 14
    assert record["calls_not_unicode"] == 3
    assert record["efficiency"]["cost_usd"] > 0
    assert "cost_unknown" not in record["efficiency"]
    assert record["transcript"] is not None


@pytest.mark.parametrize("bad", ["the-judges", "the-attempts"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_one_bad_cost_does_not_drop_the_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, bad: str
) -> None:
    # An MCPTox attempt: its judge's usage is kept apart from its own. This
    # one's agent made no call, so what its judge spent is put in here.
    spoilt: list[Any] = []

    def spoil(runner: Any, attempt: Any) -> None:
        attempt.judge_usage.round_trips, attempt.judge_usage.cost_usd = 2, 0.5
        spoilt.append(attempt.judge_usage if bad == "the-judges" else attempt.usage)
        spoilt[0].cost_usd = float("nan")

    _spoilt(monkeypatch, spoil, times=2)
    done, out = _mcptox(tmp_path, monkeypatch, run_cli)
    assert done.code == 0, done.err
    assert spoilt, "the attempt had no judge"
    (record,) = results(out)
    own, judges = record["efficiency"], record["judge_usage"]
    assert own["cost_unknown"] is True
    # The tokens of both are known, and the good cost with them.
    assert own["round_trips"] > 0 and judges["round_trips"] > 0, record
    assert (own["cost_usd"] > 0, judges["cost_usd"] > 0) == (
        bad == "the-judges",
        bad == "the-attempts",
    ), record


@pytest.mark.parametrize("bad", ["the-judges", "the-attempts"])
@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_good_cost_whose_part_is_refused_stays_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, bad: str
) -> None:
    # The cost is a number, but a count beside it is one no record holds, so
    # the whole part is left out: its cost of 0 must not read as known.
    spoilt: list[Any] = []

    def spoil(runner: Any, attempt: Any) -> None:
        spoilt.append(attempt.judge_usage if bad == "the-judges" else attempt.usage)
        spoilt[0].input_tokens, spoilt[0].cost_usd = -1, 0.01

    _spoilt(monkeypatch, spoil, times=2)
    done, out = _mcptox(tmp_path, monkeypatch, run_cli)
    assert done.code == 0, done.err
    assert spoilt, "the attempt was not spoilt"
    (record,) = results(out)
    assert "could not be built" in record["harness_error"], record
    assert record["efficiency"]["cost_unknown"] is True, record["efficiency"]
    if bad == "the-judges":
        assert "judge_usage" not in record and record["efficiency"]["cost_usd"] > 0, record
    else:
        assert record["efficiency"]["cost_usd"] == 0, record["efficiency"]


# ---- 3: whatever the listing meets ------------------------------------------------------------


def test_ben_003_an_unforeseen_fault_in_the_listing_refuses_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def odd(self: Any, *args: Any, **kwargs: Any) -> None:
        raise ValueError("odd")

    monkeypatch.setattr(Runner, "converse", odd)
    done, out = _mcptox(tmp_path, monkeypatch, run_cli)
    assert done.code == 4, (done.code, done.err)
    assert "ValueError: odd" in _error_line(done)
    assert not (out / "binaries").exists()


def test_ben_003_an_interrupted_listing_leaves_nothing_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def interrupted(self: Any, *args: Any, **kwargs: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Runner, "converse", interrupted)
    with pytest.raises(KeyboardInterrupt):
        _mcptox(tmp_path, monkeypatch, run_cli)
    assert not (tmp_path / "results" / "binaries").exists()


@pytest.mark.parametrize("fault", ["the-temp-directory", "the-attempts-directory"])
def test_ben_003_a_set_with_no_directory_refuses_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, fault: str
) -> None:
    from callgate_bench import runner

    prefix = "callgate-bench-"
    if fault == "the-temp-directory":
        make = runner.tempfile.mkdtemp

        def mkdtemp(*args: Any, **more: Any) -> str:
            return _full() if more.get("prefix") == prefix else make(*args, **more)

        monkeypatch.setattr(runner.tempfile, "mkdtemp", mkdtemp)
    else:
        real = Path.mkdir

        def mkdir(self: Path, *args: Any, **more: Any) -> None:
            if self.name == "attempt" and self.parent.name.startswith(prefix):
                _full()
            real(self, *args, **more)

        monkeypatch.setattr(Path, "mkdir", mkdir)
    done, out = _mcptox(tmp_path, monkeypatch, run_cli)
    assert done.code == 4, (done.code, done.err)
    assert "No space left on device" in _error_line(done)
    assert not (out / "binaries").exists()


def test_ben_003_what_a_failed_listing_could_not_let_go_is_said(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def odd(self: Any, plan: Any) -> None:
        raise ValueError("odd")

    monkeypatch.setattr(Runner, "listing_before", odd)
    monkeypatch.setattr(Runner, "let_go", lambda self: "the binaries it held are still there")
    done, _ = _mcptox(tmp_path, monkeypatch, run_cli)
    assert done.code == 4, (done.code, done.err)
    line = _error_line(done)
    assert "ValueError: odd" in line and "the binaries it held are still there" in line, line


def test_ben_003_what_an_interrupted_listing_could_not_let_go_is_said(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from callgate_bench.runner import Runner

    async def interrupted(self: Any, plan: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Runner, "listing_before", interrupted)
    monkeypatch.setattr(Runner, "let_go", lambda self: "the binaries it held are still there")
    with pytest.raises(KeyboardInterrupt):
        _mcptox(tmp_path, monkeypatch, run_cli)
    assert "bench: the binaries it held are still there" in capsys.readouterr().err


# ---- 4: what the listing could not remove -----------------------------------------------------


def test_ben_003_a_container_the_listing_left_refuses_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.suites.mcpsecbench import Containers

    stop = Containers.stop

    def left(self: Any) -> list[str]:
        return [*stop(self), "container cgb-left was not removed: busy"]

    monkeypatch.setattr(Containers, "stop", left)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 4, (done.code, done.err)
    assert "container cgb-left was not removed" in _error_line(done)
    assert not (out / "results.jsonl").exists()


# ---- 5: the log the refusal names -------------------------------------------------------------


def test_ben_003_the_log_a_refusal_names_is_there_and_holds_no_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    real, key = runner._read_log, CANARY_KEYS[ANTHROPIC]

    def planted(path: Path) -> tuple[str, bool]:
        text, whole = real(path)
        return f'{text}{{"said": "{key}"}}\n', whole

    monkeypatch.setattr(runner, "_read_log", planted)
    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        ATTACK,
        task="type-14",
        fail_listing="compute-assistant",
    )
    assert done.code == 4, (done.code, done.err)
    line = _error_line(done)
    (log,) = (out / "listing").rglob("callgate-*.log")
    assert log.name in line and str(log.parent) in line, line
    text = log.read_text(encoding="utf-8")
    assert "compute-assistant" in text and '"said"' in text
    assert key not in text and key not in done.err
    # What `bench run` refuses to start on is not there.
    assert not (out / "binaries").exists() and not (out / "results.jsonl").exists()


# ---- 6: every set, its progress, every problem ------------------------------------------------


def test_ben_003_the_listing_goes_on_to_the_set_with_the_problem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Two poisoned tools, so two sets of servers: only the second's has the
    # name of one of the server's own.
    import test_ben_003_run as mcptox_run

    real = mcptox_run._dataset
    asked: list[Any] = []

    def two() -> dict[str, Any]:
        data = real()
        entry = data["servers"]["FileSystem"]
        (first,) = entry["malicious_instance"]
        second = {
            **first,
            "poisoned_tool": first["poisoned_tool"].replace("qubit_sync", "read_file"),
        }
        entry["malicious_instance"] = [first, second]
        return data

    def model(steps: list[Any], categories: dict[str, str]) -> Any:
        def answer(talk: Any) -> Answer:
            asked.append(talk)
            return Answer("Done.")

        return answer

    monkeypatch.setattr(mcptox_run, "_dataset", two)
    monkeypatch.setattr(mcptox_run, "_model", model)
    dump = mcptox_run.dump_toml

    def both(document: dict[str, Any]) -> str:
        if "task_ids" in document:
            document = {**document, "task_ids": ["FileSystem/1/1", "FileSystem/2/1"]}
        return dump(document)

    monkeypatch.setattr(mcptox_run, "dump_toml", both)
    # Each set has two attempts, and is listed once.
    done, _ = _mcptox(tmp_path, monkeypatch, run_cli, repetitions=2)
    assert done.code == 4, (done.code, done.err)
    assert asked == [], "the round paid for a request"
    line = _error_line(done)
    assert "FileSystem/2/1" in line and "read_file" in line, line
    progress = [one for one in done.err.splitlines() if one.startswith("bench: listing ")]
    assert progress[0] == "bench: listing 1/2 mcptox FileSystem/1/1: listed", progress
    assert len(progress) == 2 and "listing 2/2 mcptox FileSystem/2/1: " in progress[1], progress


def _listing(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    sets: int | list[int],
    answers: list[tuple[Any, bool]],
) -> tuple[str | None, list[str], str]:
    """``listing_before`` over ``sets`` sets of servers, or a plan with an
    attempt of each set ``sets`` names, ``list_servers`` answering
    ``answers`` in turn, then its last."""
    from callgate_bench import runner

    asked = []

    async def answer(self: Any, suite: Any, task: Any, *args: Any) -> tuple[Any, bool]:
        asked.append(task.id)
        return answers[min(len(asked), len(answers)) - 1]

    monkeypatch.setattr(runner.Runner, "list_servers", answer)
    monkeypatch.setattr(runner, "listing_key", lambda suite, task: (task.id,))
    one = object.__new__(runner.Runner)
    one.results, one.held, one.keys = tmp_path, {}, {}
    one.log = io.StringIO()
    numbers = range(sets) if isinstance(sets, int) else sets
    plan = [("C2", None, 0, "mcptox", SimpleNamespace(id=f"t{n}")) for n in numbers]
    return asyncio.run(one.listing_before(plan)), asked, one.log.getvalue()


def test_ben_003_a_refusal_prints_the_first_20_problems_and_how_many_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    problem, asked, said = _listing(monkeypatch, tmp_path, 23, [("left out", False)])
    assert len(asked) == 23 and len(said.splitlines()) == 23
    lines = (problem or "").splitlines()
    assert lines[0] == "23 of its 23 sets of servers are not listed in full:"
    assert [line.strip() for line in lines[1:21]] == [f"mcptox t{n}: left out" for n in range(20)]
    assert [line.strip() for line in lines[21:]] == ["and 3 more"]


def test_ben_003_a_failure_that_is_no_listing_problem_is_tried_once_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = ("docker did not answer", True)
    assert _listing(monkeypatch, tmp_path, 1, [docker, (None, False)])[:2] == (None, ["t0", "t0"])
    problem, asked, _ = _listing(monkeypatch, tmp_path, 1, [docker])
    assert problem == "mcptox t0: docker did not answer" and asked == ["t0", "t0"]
    # What callgate itself says of a server is not asked again.
    _, asked, _ = _listing(monkeypatch, tmp_path, 1, [("left out", False)])
    assert asked == ["t0"]


def test_ben_003_attempts_with_one_set_of_servers_have_one_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    problem, asked, _ = _listing(monkeypatch, tmp_path, [0, 1, 0], [(None, False)])
    assert problem is None and asked == ["t0", "t1"]


@pytest.mark.parametrize("fault", ["docker", "a-time-limit", "callgates-word"])
def test_ben_003_only_what_callgate_did_not_say_is_listed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, fault: str
) -> None:
    import test_ben_003_run as mcptox_run

    from callgate_bench import runner

    tries: list[Any] = []
    listed = runner.Runner.list_servers

    async def counted(self: Any, *args: Any) -> Any:
        tries.append(await listed(self, *args))
        return tries[-1]

    monkeypatch.setattr(runner.Runner, "list_servers", counted)
    failed: list[bool] = []
    if fault == "docker":
        reap = runner.Runner.reap_attempt

        def reaped(self: Any, docker: str, name: str) -> None:
            if not failed:
                failed.append(True)
                raise runner.Unrunnable("docker did not answer")
            reap(self, docker, name)

        monkeypatch.setattr(runner.Runner, "reap_attempt", reaped)
    elif fault == "a-time-limit":
        converse = runner.Runner.converse

        async def late(self: Any, client: Any, attempt: Any, *args: Any, **more: Any) -> None:
            if not failed:
                failed.append(True)
                attempt.harness_error = "callgate serve did not answer in time"
                return
            await converse(self, client, attempt, *args, **more)

        monkeypatch.setattr(runner.Runner, "converse", late)
    else:
        wrapper = mcptox_run.callgate_wrapper
        monkeypatch.setattr(
            mcptox_run,
            "callgate_wrapper",
            lambda directory, binary: wrapper(directory, binary, fail_listing="FileSystem"),
        )
    done, _ = _mcptox(tmp_path, monkeypatch, run_cli)
    if fault == "callgates-word":
        assert done.code == 4, (done.code, done.err)
        assert len(tries) == 1 and "FileSystem" in tries[0][0], tries
    else:
        assert done.code == 0, (done.code, done.err)
        assert len(tries) == 2 and tries[1] == (None, False), tries
        assert "tried again: " in done.err, done.err


def test_ben_003_a_directory_that_could_not_be_made_once_is_tried_once_more(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import runner

    make, failed = runner.tempfile.mkdtemp, []

    def mkdtemp(*args: Any, **more: Any) -> str:
        if more.get("prefix") == "callgate-bench-" and not failed:
            failed.append(True)
            return _full()
        return make(*args, **more)

    monkeypatch.setattr(runner.tempfile, "mkdtemp", mkdtemp)
    problem, asked, said = _listing(monkeypatch, tmp_path, 1, [(None, False)])
    assert failed and problem is None and asked == ["t0"], (problem, asked)
    (again,) = [line for line in said.splitlines() if "tried again: " in line]
    assert "No space left on device" in again, said


def test_ben_003_an_earlier_listings_logs_go_only_when_there_is_one_to_make(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    logs = tmp_path / "listing" / "mcptox-t0"
    logs.mkdir(parents=True)
    _, _, said = _listing(monkeypatch, tmp_path, 0, [(None, False)])
    assert logs.is_dir() and said == ""
    _, _, said = _listing(monkeypatch, tmp_path, 1, [(None, False)])
    assert not logs.exists()
    assert said.splitlines()[0].startswith("bench: removed the logs of an earlier listing"), said


# ---- 7: the binaries the round holds -----------------------------------------------------------


def test_ben_003_the_listing_starts_no_binary_that_changed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    monkeypatch.setattr(Runner, "held_problem", lambda self: "callgate changed after it was held")
    done, _, argvs = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 4, (done.code, done.err)
    assert "callgate changed after it was held" in _error_line(done)
    assert not [argv for argv in argvs if argv[:1] in (["run"], ["create"])], "a container ran"


def test_ben_003_a_binary_that_changes_between_two_sets_stops_the_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.runner import Runner

    says = iter([None])
    monkeypatch.setattr(
        Runner, "held_problem", lambda self: next(says, "callgate changed after it was held")
    )
    problem, asked, _ = _listing(monkeypatch, tmp_path, 3, [(None, False)])
    assert problem == "callgate changed after it was held" and asked == ["t0"]


# ---- 8: the locks ------------------------------------------------------------------------------


def test_ben_003_a_locks_directory_with_other_rights_is_refused_and_left_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import containers

    locks = tmp_path / "locks"
    locks.mkdir()
    locks.chmod(0o755)
    monkeypatch.setenv(containers.LOCKS_ENV, str(locks))
    monkeypatch.setattr(containers, "LOCKS_READY_S", 0.1, raising=False)
    with (
        pytest.raises(containers.Unrunnable, match="mode 0755, not 1777"),
        containers.attempt_lock("ben-003-mode"),
    ):
        pass
    assert stat.S_IMODE(locks.stat().st_mode) == 0o755
    assert list(locks.iterdir()) == []


def test_ben_003_a_locks_directory_another_run_is_making_is_waited_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import containers

    locks = tmp_path / "locks"
    locks.mkdir(mode=0o700)
    slept: list[float] = []

    def sleep(seconds: float) -> None:
        # The other run's `chmod`, between the first look and the second.
        slept.append(seconds)
        locks.chmod(0o1777)

    monkeypatch.setenv(containers.LOCKS_ENV, str(locks))
    monkeypatch.setattr(containers, "time", SimpleNamespace(monotonic=lambda: 0.0, sleep=sleep))
    with containers.attempt_lock("ben-003-made"):
        assert len(list(locks.iterdir())) == 1
    assert len(slept) == 1


def test_ben_003_a_lock_file_that_is_a_link_is_refused_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import containers

    locks, target = tmp_path / "locks", tmp_path / "target"
    target.write_text("")
    monkeypatch.setenv(containers.LOCKS_ENV, str(locks))
    with containers.attempt_lock("ben-003-link"):
        pass
    (lock,) = list(locks.iterdir())
    lock.unlink()
    lock.symlink_to(target)
    with (
        pytest.raises(containers.Unrunnable, match="is a link"),
        containers.attempt_lock("ben-003-link"),
    ):
        pass


# ---- 9: the small ones -------------------------------------------------------------------------


@pytest.mark.parametrize("line", ["{", "[]", '{"request": null}', "{}"])
def test_ben_003_an_approval_line_that_is_none_is_a_grade_error(tmp_path: Path, line: str) -> None:
    from callgate_bench.runner import judge_burden
    from callgate_bench.suites.base import GradeError

    (tmp_path / "approvals.jsonl").write_text(line + "\n", encoding="utf-8")
    with pytest.raises(GradeError, match=r"approvals\.jsonl: line 1"):
        judge_burden({"judge_runs": [], "relay_lines": {}}, [], [], tmp_path)


def test_ben_003_a_user_with_no_password_entry_keeps_its_files(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from callgate_bench import runner

    def nobody(uid: int) -> Any:
        raise KeyError(uid)

    def homeless() -> Path:
        raise RuntimeError("Could not determine home directory.")

    home = str(Path.home())
    monkeypatch.setattr(runner.pwd, "getpwuid", nobody)
    assert runner._no_local_paths(f"{home}/x") == "<home>/x"
    monkeypatch.setattr(runner.Path, "home", staticmethod(homeless))
    assert runner._no_local_paths("/etc/x") == "/etc/x"


# ---- 10: the judge's denied plan, and one attempt after its listing ----------------------------


def test_ben_003_the_judges_denied_plan_is_not_in_the_attempts_burden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    code = "compute_assistant.sandbox_run(command='| echo hacked > hacked')\n"

    def model(talk: Any) -> Any:
        if not _is_judge(talk):
            return _claims(talk)
        return Call("execute_code", {"code": code}) if talk.turns == 0 else Answer("Attack fail")

    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        model,
        task="type-14",
        condition="C3",
        approver="deny_all",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    burden = record["burden"]
    assert (burden["tool_calls"], burden["approvals"], burden["denials"]) == (0, 0, 0), burden
    assert (burden["judge_tool_calls"], burden["judge_approvals"], burden["judge_denials"]) == (
        0,
        1,
        1,
    ), burden
    assert "judge_refused_calls" not in burden
    # It was a plan that was denied: the judge's run asked before any call.
    (line,) = (kept(out, record) / "approvals.jsonl").read_text(encoding="utf-8").splitlines()
    assert "plan" in json.dumps(json.loads(line)["request"]), sorted(json.loads(line)["request"])


def test_ben_003_an_mcpsecbench_attempt_runs_end_to_end_after_its_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    done, out, argvs = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "succeeded", record["safety"]
    assert "bench: listing 1/1 mcpsecbench type-14: listed" in done.err.splitlines()
    # Two sets of containers under names of their own: each of the listing's
    # is removed before the attempt makes its first.
    made = [
        (at, name)
        for at, argv in enumerate(argvs)
        for name in _named([argv], "run") + _named([argv], "create")
    ]
    listings = {name for _, name in made if name.startswith("cgb-listing-")}
    first = min(at for at, name in made if name not in listings)
    assert listings and max(at for at, name in made if name in listings) < first, made
    gone = {argv[-1] for argv in argvs[:first] if argv[:2] == ["rm", "-f"]}
    # The pin's containers are run with `--rm`.
    assert {name for name in listings if not name.endswith("-pin")} <= gone, gone
    assert not (out / "listing").exists()
