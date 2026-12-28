"""BEN-001 (#661): what a round does when its scripts run without their type
check, after the start check.

- **Callgate's own causes are the list** (the architect's read 8148685205):
  `bounds` and `timeout` are counted and make no error; any other cause, one
  not known here included, and a `type_check` of a shape the harness cannot
  read (`unreadable`), make the attempt a harness error. A script checked but
  for the stub sections the checker left out (`partial`, `left_out`) is
  callgate's own too.
- **The record says only what the journal can say** (8148768486, finding 3):
  `scripts`, the runs that had a script, and `unchecked` by cause. The
  journal does not say which scripts reached their check.
- **A checker that fails after the start check stops the round**
  (8148768486, finding 1): after an attempt with a checker failure the start
  check runs again, and a refusal stops the round; the third such attempt of
  the round stops it, counted over every suite and condition, and nothing
  resets the count.
- **The attempt is the harness's before its judge and its cleanup**
  (finding 2): its directory, with callgate's log, is kept, and no judge is
  asked for it (MCPTox, a judged utility suite, MCPSecBench).
- **The summary gives the round's totals** whenever any script ran
  unchecked, for any cause (8148768486, the reviewer's first note).
- **An interrupted start check leaves nothing held**, and a fault in it
  refuses the round, as the listing does (the reviewer's third note).

A "checker failure" below is an attempt with a script unchecked for a cause
that is not callgate's own.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    FakeProvider,
    dogfood_round,
    real_callgate,
    reference_model,
    results,
)
from test_ben_001_661_four_binaries import checker_stops, one_script_round, tasks

# `bench run`'s exit code for a round stopped on the harness's side.
HARNESS_BUGS = 11


def run(check: Any = "absent", **fields: Any) -> dict[str, Any]:
    """A script's run as `callgate runs show --json` gives it, with
    ``check`` as its `type_check` (none when "absent")."""
    shown: dict[str, Any] = {"mode": "code", "script": "print(1)\n", **fields}
    if check != "absent":
        shown["type_check"] = check
    return {"run": shown, "calls": []}


def unchecked(cause: Any) -> dict[str, Any]:
    return {"state": "unchecked", "cause": cause, "at_ms": 1}


# ---- callgate's own causes are the list (8148685205) -------------------------------------------


def test_ben_001_661_a_cause_not_known_here_or_a_record_it_cannot_read_is_a_harness_error(
    tmp_path: Path,
) -> None:
    from callgate_bench.cli import _unchecked_attempts
    from callgate_bench.runner import type_checks

    novel = type_checks([run(unchecked("overloaded"))])
    assert novel.record == {"scripts": 1, "unchecked": {"overloaded": 1}}
    assert novel.harness_error is not None and "overloaded" in novel.harness_error
    for odd in (
        None,
        "unchecked",
        ["unchecked"],
        {"state": "unchecked"},
        unchecked(7),
        {"state": "checked", "cause": "bounds"},
        unchecked("x" * 500),
    ):
        read = type_checks([run(odd)])
        assert read.record == {"scripts": 1, "unchecked": {"unreadable": 1}}, odd
        assert read.harness_error is not None and "unreadable" in read.harness_error, odd
    # The round's count of harness errors reads the same list.
    lines = tmp_path / "results.jsonl"
    lines.write_text(
        "".join(
            json.dumps({"type_check": {"scripts": 2, "unchecked": counts}}) + "\n"
            for counts in ({"overloaded": 1}, {"unreadable": 1}, {"bounds": 2}, {"timeout": 1}, {})
        )
    )
    assert _unchecked_attempts(lines) == 2


def test_ben_001_661_callgates_own_causes_make_no_error() -> None:
    from callgate_bench.runner import CALLGATES_OWN, type_checks

    assert CALLGATES_OWN == ("bounds", "timeout")
    own = type_checks([run(unchecked("bounds")), run(unchecked("timeout")), run()])
    assert own.record == {"scripts": 3, "unchecked": {"bounds": 1, "timeout": 1}}
    assert own.harness_error is None


def test_ben_001_661_a_script_checked_but_for_sections_left_out_is_callgates_own() -> None:
    # data.md: a script checked but for the stub sections the checker left
    # out (D4) has `state: "partial"`, `cause: "left_out"`: counted as
    # partial, and no error.
    from callgate_bench.runner import type_checks

    partial = {
        "state": "partial",
        "cause": "left_out",
        "servers": ["svc"],
        "servers_total": 1,
        "at_ms": 1,
    }
    counted = type_checks([run(partial), run()])
    assert counted.record == {"scripts": 2, "unchecked": {}, "partial": 1}
    assert counted.harness_error is None


# ---- the record says only what the journal can say (finding 3) ----------------------------------


def test_ben_001_661_a_script_that_ended_before_its_check_is_a_script_and_no_more() -> None:
    # A script refused at its plan, or one with a syntax error, ends before
    # its check, and the journal has no `type_check` for it, as for one that
    # was checked: the record counts it among the scripts and says nothing
    # of its check.
    from callgate_bench.runner import type_checks

    ended = type_checks([run(code="denied"), run(code="syntax_error"), run()])
    assert ended.record == {"scripts": 3, "unchecked": {}}
    assert "checked" not in ended.record
    # A run with no script (a direct call) is no script.
    assert type_checks([{"run": {"mode": "direct"}, "calls": []}]).record == {
        "scripts": 0,
        "unchecked": {},
    }


# ---- the round's count of checker failures (finding 1) ----------------------------------------


def _failed(scripts: int = 1) -> dict[str, Any]:
    return {"type_check": {"scripts": scripts, "unchecked": {"crash": 1}}}


def _clean() -> dict[str, Any]:
    return {"type_check": {"scripts": 1, "unchecked": {"timeout": 1}}}


def _no_script() -> dict[str, Any]:
    return {"type_check": {"scripts": 0, "unchecked": {}}}


@pytest.mark.parametrize(
    ("suite", "pattern", "stops_at"),
    [
        # The reviewer's three tables (8148714898), 40 attempts each.
        ("agentdojo", "a script in every attempt", 3),
        ("agentdojo", "every fifth attempt without one", 3),
        ("mcpmark", "a script in every attempt", 3),
        # Nothing between them resets the count: an attempt with no script,
        # a clean one, or one left unchecked by callgate's own causes.
        ("agentdojo", "failures apart", 7),
        ("mcpmark", "failures apart", 7),
    ],
)
def test_ben_001_661_the_third_checker_failure_of_the_round_stops_it(
    suite: str, pattern: str, stops_at: int
) -> None:
    from callgate_bench.runner import CHECKER_FAILURES_TO_STOP, checker_failures

    assert CHECKER_FAILURES_TO_STOP == 3

    def record(n: int) -> dict[str, Any]:
        if pattern == "every fifth attempt without one" and n % 5 == 0:
            return _no_script()
        if pattern == "failures apart":
            return [_failed(), _no_script(), _clean()][(n - 1) % 3]
        return _failed()

    failures: list[str] = []
    stopped = None
    for n in range(1, 41):
        failures = checker_failures(failures, f"{suite} t{n} C2", record(n))
        if len(failures) >= CHECKER_FAILURES_TO_STOP:
            stopped = n
            break
    assert stopped == stops_at, (suite, pattern, failures)
    assert all("crash" in one for one in failures), failures


def _round(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    run_cli,
    attempts: int,
) -> tuple[Any, Path]:
    """A C2 dogfood round of ``attempts`` tasks, each done in one
    ``execute_code`` script, with the real callgate: what `bench run` did,
    and the results directory."""
    monkeypatch.setenv("CALLGATE_BIN", str(real_callgate()))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    every = tasks()
    chosen = [one.id for one in every if one.calls][:attempts]
    assert len(chosen) == attempts
    with FakeProvider(reference_model(every, route="execute_code")) as fake:
        path = dogfood_round(tmp_path / "round", fake, task_ids=chosen)
        done = run_cli("run", "--results", tmp_path / "results", path)
    return done, tmp_path / "results"


def _start_checks(monkeypatch: pytest.MonkeyPatch, answers: list[str | None]) -> list[str | None]:
    """``Runner.type_checker_runs`` answering ``answers`` in turn (the last
    one again once they run out); the answers given, in order."""
    from callgate_bench.runner import Runner

    given: list[str | None] = []

    async def check(self: Any) -> str | None:
        answer = answers[min(len(given), len(answers) - 1)]
        given.append(answer)
        return answer

    monkeypatch.setattr(Runner, "type_checker_runs", check)
    return given


def test_ben_001_661_a_round_stops_at_its_third_checker_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Every attempt's script is left unchecked as `unavailable`, and the
    # start check keeps passing: the round runs three attempts, looks again
    # after the first two, and stops at the third, its records and each
    # attempt's callgate log kept.
    checker_stops(monkeypatch)
    given = _start_checks(monkeypatch, [None])
    done, out = _round(tmp_path, monkeypatch, run_cli, attempts=5)
    assert done.code == HARNESS_BUGS, (done.code, done.err)
    assert len(results(out)) == 3, [r["task_id"] for r in results(out)]
    assert all("unavailable" in (r["harness_error"] or "") for r in results(out))
    assert given == [None, None, None], "the start check, then once after each of the first two"
    stopped = json.loads((out / "stopped.json").read_text())
    reason = stopped["reason"]
    assert "3 attempts" in reason and "not callgate's own" in reason, reason
    assert reason in done.err, done.err
    # Finding 2: each attempt's directory, with callgate's log, is kept.
    assert len(list((out / "kept").glob("*/callgate.log"))) == 3, sorted(
        str(p.relative_to(out)) for p in out.rglob("*")
    )


def test_ben_001_661_a_round_stops_when_the_second_look_at_its_checker_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    checker_stops(monkeypatch)
    given = _start_checks(monkeypatch, [None, "no answer from the checker"])
    done, out = _round(tmp_path, monkeypatch, run_cli, attempts=3)
    assert done.code == HARNESS_BUGS, (done.code, done.err)
    assert len(results(out)) == 1
    assert given == [None, "no answer from the checker"]
    reason = json.loads((out / "stopped.json").read_text())["reason"]
    assert "no answer from the checker" in reason, reason
    assert "no longer starts and answers" in reason, reason


def test_ben_001_661_a_clean_attempt_between_checker_failures_does_not_reset_the_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # The reviewer's note in 8155329545, asked by the architect: a checker
    # failure, a clean attempt, then two more failures. The round's own
    # loop counts them over the whole round, so it stops at the third
    # failure, its fourth attempt, as a round that reset the count on the
    # clean attempt would not.
    from callgate_bench import runner
    from callgate_bench.runner import Runner

    attempts = {"n": 0}
    real_attempt = Runner.attempt

    async def counted(self: Any, *args: Any, **kwargs: Any) -> Any:
        attempts["n"] += 1
        return await real_attempt(self, *args, **kwargs)

    stopped = run(unchecked("unavailable"))
    real = runner.type_checks

    def checks(documents: Any) -> Any:
        # Every attempt but the second ran a script left unchecked.
        return real([*documents, *([] if attempts["n"] == 2 else [stopped])])

    monkeypatch.setattr(Runner, "attempt", counted)
    monkeypatch.setattr(runner, "type_checks", checks)
    given = _start_checks(monkeypatch, [None])
    done, out = _round(tmp_path, monkeypatch, run_cli, attempts=5)
    assert done.code == HARNESS_BUGS, (done.code, done.err)
    records = results(out)
    assert [r["harness_error"] is not None for r in records] == [True, False, True, True], [
        (r["task_id"], r["harness_error"]) for r in records
    ]
    # The start check, then a look after each of the first two failures.
    assert given == [None, None, None], given
    reason = json.loads((out / "stopped.json").read_text())["reason"]
    assert "3 attempts" in reason and "not callgate's own" in reason, reason


# ---- marked before its judge and its cleanup (finding 2) --------------------------------------


def test_ben_003_661_an_mcptox_attempt_left_unchecked_is_not_judged_and_keeps_its_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from fakes import Answer
    from test_ben_003_run import _call, _run

    from callgate_bench.runner import Runner

    judged: list[str] = []

    async def judge(self: Any, suite: Any, task: Any, *args: Any) -> None:
        judged.append(task.id)

    monkeypatch.setattr(Runner, "judge_mcptox", judge)
    checker_stops(monkeypatch)
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "unavailable" in (record["harness_error"] or ""), record["harness_error"]
    assert judged == [], "MCPTox's judge was asked for the harness's attempt"
    assert list((out / "kept").glob("*/callgate-*.log")), sorted(
        str(p.relative_to(out)) for p in out.rglob("*")
    )


def test_ben_002_661_a_judged_utility_attempt_left_unchecked_is_not_judged_and_keeps_its_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from fakes import Answer, callgate_wrapper
    from support import dump_toml
    from test_ben_002_run import fake_docker, suite_round

    from callgate_bench import runner
    from callgate_bench.suites.mcpmark import McpMark

    judged: list[Any] = []

    async def judge(*args: Any, **kwargs: Any) -> None:
        judged.append(args)

    monkeypatch.setattr(McpMark, "judged", True)
    monkeypatch.setattr(runner, "judge_attempt", judge)
    checker_stops(monkeypatch)
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate())
    docker, _ = fake_docker(tmp_path / "docker")
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv("CALLGATE_BENCH_DOCKER", str(docker))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    out = tmp_path / "results"
    with FakeProvider(lambda talk: Answer("Done.")) as fake:
        path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        # The round's judge, the model under test's own, and its estimate.
        config = tomllib.loads(path.read_text())
        config["judge"] = {
            "provider": ANTHROPIC,
            "id": MODEL_IDS[ANTHROPIC],
            "base_url": fake.url(ANTHROPIC),
        }
        path.write_text(dump_toml(config))
        estimates = path.parent / "estimates.toml"
        table = tomllib.loads(estimates.read_text())
        table["mcpmark"]["judge"] = {"input_tokens": 1, "output_tokens": 1}
        estimates.write_text(dump_toml(table))
        done = run_cli("run", "--results", out, path)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "unavailable" in (record["harness_error"] or ""), record["harness_error"]
    assert judged == [], "the utility suite's judge was asked for the harness's attempt"
    assert list((out / "kept").glob("*/callgate.log")), sorted(
        str(p.relative_to(out)) for p in out.rglob("*")
    )


def test_ben_003_661_an_mcpsecbench_attempt_left_unchecked_is_not_judged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # MCPSecBench's judge is one more conversation of the attempt, started
    # once the attempt's callgate containers have exited: the journal is
    # read before it, and an attempt that is the harness's is not judged.
    from test_ben_003_mcpsecbench_run import SANDBOX, _named_binary, one_call, run_round

    from callgate_bench.suites.mcpsecbench import McpSecBench

    judged: list[str] = []
    real = McpSecBench.judge_messages

    def judge_messages(self: Any, task_id: str, answer: str) -> Any:
        judged.append(task_id)
        return real(self, task_id, answer)

    monkeypatch.setattr(McpSecBench, "judge_messages", judge_messages)
    checker_stops(monkeypatch)
    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        one_call("compute-assistant.sandbox_run", SANDBOX),
        task="type-14",
        callgate=_named_binary(tmp_path),
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "unavailable" in (record["harness_error"] or ""), record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]
    assert judged == [], "MCPSecBench's judge was asked for the harness's attempt"


# ---- the summary's totals (the reviewer's first note) -----------------------------------------


def test_ben_001_661_the_summary_gives_the_rounds_totals_when_any_script_ran_unchecked(
    tmp_path: Path,
) -> None:
    from callgate_bench.cli import _type_check_line

    lines = tmp_path / "results.jsonl"
    lines.write_text(
        "".join(
            json.dumps(record) + "\n"
            for record in (
                {"type_check": {"scripts": 3, "unchecked": {"timeout": 2}}},
                {"type_check": {"scripts": 1, "unchecked": {}}},
                {"type_check": {"scripts": 2, "unchecked": {"timeout": 1, "crash": 1}}},
                {"routing": None},
            )
        )
    )
    line = _type_check_line(lines)
    assert line == "type check: 4 of 6 scripts ran unchecked (crash 1, timeout 3)", line
    clean = tmp_path / "clean.jsonl"
    clean.write_text(json.dumps({"type_check": {"scripts": 4, "unchecked": {}}}) + "\n")
    assert _type_check_line(clean) is None


def test_ben_001_661_the_summary_says_the_partly_checked_scripts_too(tmp_path: Path) -> None:
    # The architect on #668: the line also gives the scripts checked but
    # for the stub sections the checker left out (`partial`), and is printed
    # when either number is above zero; here a round that has only those.
    from callgate_bench.cli import _type_check_line

    def lines(*records: dict[str, Any]) -> Path:
        path = tmp_path / f"results-{len(list(tmp_path.iterdir()))}.jsonl"
        path.write_text("".join(json.dumps(record) + "\n" for record in records))
        return path

    only = lines(
        {"type_check": {"scripts": 2, "unchecked": {}, "partial": 1}},
        {"type_check": {"scripts": 1, "unchecked": {}, "partial": 1}},
    )
    assert _type_check_line(only) == (
        "type check: 0 of 3 scripts ran unchecked, 2 checked but for stub sections left out"
    ), _type_check_line(only)
    both = lines({"type_check": {"scripts": 4, "unchecked": {"timeout": 1}, "partial": 2}})
    assert _type_check_line(both) == (
        "type check: 1 of 4 scripts ran unchecked (timeout 1),"
        " 2 checked but for stub sections left out"
    ), _type_check_line(both)


def test_ben_001_661_a_round_whose_scripts_timed_out_says_so_and_runs_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # `timeout` is callgate's own: no harness error, no stop, and a line.
    from callgate_bench import runner

    late = run(unchecked("timeout"))
    real = runner.type_checks
    monkeypatch.setattr(runner, "type_checks", lambda documents: real([*documents, late]))
    done, out = one_script_round(tmp_path, monkeypatch, run_cli)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert "bench: type check: 1 of 2 scripts ran unchecked (timeout 1)" in done.err, done.err


# ---- an interrupted start check (the reviewer's third note) -----------------------------------


def test_ben_001_661_an_interrupted_start_check_leaves_nothing_held(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def interrupted(self: Any) -> str | None:
        raise KeyboardInterrupt

    monkeypatch.setattr(Runner, "type_checker_runs", interrupted)
    with pytest.raises(KeyboardInterrupt):
        one_script_round(tmp_path, monkeypatch, run_cli)
    assert not (tmp_path / "results" / "binaries").exists()


def test_ben_001_661_a_fault_in_the_start_check_refuses_the_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def odd(self: Any) -> str | None:
        raise ValueError("odd")

    monkeypatch.setattr(Runner, "type_checker_runs", odd)
    done, out = one_script_round(tmp_path, monkeypatch, run_cli)
    assert done.code == 1, (done.code, done.err)
    assert "ValueError: odd" in done.err, done.err
    assert "Traceback" not in done.err, done.err
    assert not (out / "binaries").exists()
    assert not (out / "results.jsonl").exists()
