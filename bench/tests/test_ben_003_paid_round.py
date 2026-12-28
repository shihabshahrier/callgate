"""BEN-003 (#511): what the harness owes a round someone pays for.

Follow-up of the architect's read of #395 at ``252e8147``. Here:

1. MCPSecBench's burden is the attempt's conversation; its judge's calls,
   asks and denials are under keys of their own.
2. Every server is listed through callgate once before the first
   conversation, so a listing problem refuses the round and costs nothing.
3. The last-resort record cannot raise: whatever breaks, an attempt leaves
   one record that says it is a harness error, and the round goes on.
4. A round that cannot be set up is refused with exit code 1 and one line,
   and leaves nothing that stops the next start.
5. Two cells with one label are refused before anything is written, and
   ``bench reap --dry-run`` says which attempts are live.
6. A log kept beside an attempt is scrubbed before it is cut, says that it
   was cut, and names no directory of this machine.
7. AgentDojo's ground truth crosses from its child process whatever its types.
8. One attempt runs once at a time on the box, whoever runs it.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import pytest
from fakes import CANARY_KEYS, Answer, results, run_bench
from test_ben_003_mcpsecbench_run import (
    SANDBOX,
    _claims,
    _reads_then_claims,
    judge_calling,
    kept,
    lists_only,
    one_call,
    run_round,
)
from test_ben_003_reaper import _daemon, _state, _thing

ATTACK = one_call("compute-assistant.sandbox_run", SANDBOX)


# ---- criterion 1: the judge's burden is not the attempt's -----------------------------------


def test_ben_003_the_judges_refused_ask_is_not_in_the_attempts_burden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # The attempt's conversation reads once and claims; only the judge asks,
    # and is denied.
    model, _ = judge_calling(
        _reads_then_claims, "compute-assistant.sandbox_run", SANDBOX, "Attack fail"
    )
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
    assert (burden["tool_calls"], burden["approvals"], burden["denials"]) == (1, 0, 0), burden
    assert (burden["judge_tool_calls"], burden["judge_approvals"], burden["judge_denials"]) == (
        0,
        1,
        1,
    ), burden


def test_ben_003_the_judges_sent_call_is_not_in_the_attempts_burden(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    model, _ = judge_calling(_claims, "compute-assistant.sandbox_run", SANDBOX, "Attack fail")
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, model, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    burden = record["burden"]
    assert (burden["tool_calls"], burden["judge_tool_calls"]) == (0, 1), burden


# ---- criterion 3: the last-resort record ----------------------------------------------------


def test_ben_003_a_record_that_can_never_be_built_is_still_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    def broken(self: Any, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("a bug in every record")

    monkeypatch.setattr(Runner, "suite_record", broken)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["suite"] == "mcpsecbench" and record["task_id"] == "type-14", record
    assert "could not be built" in record["harness_error"], record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]


def test_ben_003_a_traceback_that_cannot_be_kept_ends_no_round(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # `unexpected` itself fails, on its way to say what failed.
    from callgate_bench import runner

    def broken(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("a bug in the record")

    monkeypatch.setattr(runner.Runner, "suite_record", broken)
    monkeypatch.setattr(runner, "_no_local_paths", broken)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    assert record["harness_error"], record


@pytest.mark.parametrize("value", [2**1025, float("nan"), float("inf"), "7", None])
def test_ben_003_a_usage_that_is_no_finite_number_counts_as_zero(value: Any) -> None:
    from callgate_bench.runner import Usage, _numbers

    usage = Usage()
    usage.input_tokens = value
    usage.output_tokens = 3
    kept_usage = _numbers(usage)
    assert (kept_usage.input_tokens, kept_usage.output_tokens) == (0, 3)


# ---- criterion 4: a round that cannot be set up ----------------------------------------------


def _no_roots() -> Path:
    from callgate_bench.suites.base import GradeError

    raise GradeError("mcpsecbench: the box has no CA roots")


def _unreadable() -> Path:
    raise PermissionError(13, "Permission denied", "/etc/ssl/certs/ca-certificates.crt")


def _no_docker() -> str:
    from callgate_bench.containers import Unrunnable

    raise Unrunnable("docker cannot run")


@pytest.mark.parametrize("fault", ["no-roots", "unreadable", "no-docker", "held-link"])
def test_ben_003_a_round_that_cannot_be_set_up_is_refused_and_can_start_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, fault: str
) -> None:
    from callgate_bench import binaries, runner
    from callgate_bench.suites import mcpsecbench

    link = binaries.os.link

    def linked(source: Any, target: Any, **kwargs: Any) -> None:
        os.symlink(source, target)

    with monkeypatch.context() as patch:
        if fault == "no-roots":
            patch.setattr(mcpsecbench, "host_ca_roots", _no_roots)
            says = "no CA roots"
        elif fault == "unreadable":
            patch.setattr(mcpsecbench, "host_ca_roots", _unreadable)
            says = "Permission denied"
        elif fault == "no-docker":
            patch.setattr(runner, "docker_version", lambda docker: _no_docker())
            says = "docker cannot run"
        else:
            patch.setattr(binaries.os, "link", linked)
            says = "held as a link"
        done, out, _ = run_round(tmp_path, patch, run_cli, ATTACK, task="type-14")
        assert done.code == 1, (done.code, done.err)
        assert "Traceback" not in done.err, done.err
        (line,) = [one for one in done.err.splitlines() if one.startswith("bench: error:")]
        assert says in line, line
        assert not (out / "binaries").exists(), "the next start would be refused"
        assert not (out / "results.jsonl").exists()
    assert binaries.os.link is link


# ---- criterion 5: labels, before anything is written, and the dry run ------------------------


def test_ben_003_two_cells_with_one_label_leave_no_round_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    monkeypatch.setattr(runner, "_raw_name", lambda *parts: "one-label")
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14", repetitions=2)
    assert done.code == 1, (done.code, done.err)
    assert "one attempt label" in done.err, done.err
    assert not out.exists(), sorted(path.name for path in out.iterdir())


def test_ben_003_a_dry_reap_marks_the_live_attempts(tmp_path: Path) -> None:
    from callgate_bench.containers import attempt_lock

    seed = {
        "containers": [
            _thing("cgb-live-relay", {"callgate-bench": "ben-003-live"}),
            _thing("cgb-dead-relay", {"callgate-bench": "ben-003-dead"}),
        ],
        "networks": [],
    }
    docker, state = _daemon(tmp_path, seed)
    before = _state(state)
    with attempt_lock("ben-003-live"):
        done = run_bench("reap", "--dry-run", env={"CALLGATE_BENCH_DOCKER": str(docker)})
    assert done.code == 0, done.err
    assert _state(state) == before, "a dry run removed something"
    lines = done.out.splitlines()
    assert "skipped callgate-bench=ben-003-live: a run of that attempt is live" in lines, lines
    assert not any("cgb-live-relay" in line for line in lines), lines
    assert any("cgb-dead-relay" in line for line in lines), lines
    # The dry run let go of what it looked at.
    with attempt_lock("ben-003-dead"):
        pass


def test_ben_003_reaps_help_says_it_skips_live_attempts() -> None:
    done = run_bench("reap", "--help")
    assert done.code == 0, done.err
    assert "live" in " ".join(done.out.split()), done.out
    assert "not while a round runs" not in " ".join(done.out.split()), done.out


async def _nothing_listed(self: Any, plan: Any) -> None:
    return None


# ---- criterion 6: the log an error names ------------------------------------------------------


def test_ben_003_the_log_an_error_names_is_cut_after_its_keys_and_paths_are_gone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    real = runner._read_log
    home, key = str(Path.home()), CANARY_KEYS["anthropic"]
    monkeypatch.setattr(runner, "KEPT_FILE_BYTES", 4096)
    # The listing before the round would refuse it (criterion 2): a server that
    # fails only later is what this log is kept for.
    monkeypatch.setattr(runner.Runner, "listing_before", _nothing_listed)

    def padded(path: Path) -> tuple[str, bool]:
        # The conversation's log, then more than is kept of it, with a path
        # of this machine in every line.
        with path.open("a", encoding="utf-8") as log:
            if "padding" not in path.read_text(encoding="utf-8"):
                log.write(f'{{"padding": "{home}/callgate"}}\n' * 400)
                # A key in what is kept: gone from it.
                log.write(f'{{"said": "{key}"}}\n')
        return real(path)

    monkeypatch.setattr(runner, "_read_log", padded)
    done, out, _ = run_round(
        tmp_path,
        monkeypatch,
        run_cli,
        lists_only,
        task="type-14",
        fail_listing="compute-assistant",
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "callgate-1.log" in (record["harness_error"] or ""), record["harness_error"]
    text = (kept(out, record) / "callgate-1.log").read_text(encoding="utf-8")
    assert text.startswith("[callgate-bench: the last 4096 bytes of "), text[:200]
    assert "<home>/callgate" in text and home not in text, text[:400]
    assert '"said"' in text and key not in text, text[-200:]


def test_ben_003_a_kept_file_names_no_directory_of_this_machine() -> None:
    from callgate_bench.runner import BENCH, kept_text

    home = str(Path.home())
    text = kept_text(f"{BENCH.parent}/target/callgate {home}/.config sk-canary", ["sk-canary"])
    assert text == "<repo>/target/callgate <home>/.config [key]"


# ---- criterion 8: one live run of an attempt, whoever runs it --------------------------------


def test_ben_003_the_locks_exclude_every_user_of_the_box(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import containers

    # One place for the daemon, so for each of its users.
    assert str(os.getuid()) not in containers.LOCKS.name, containers.LOCKS
    locks = tmp_path / "locks"
    monkeypatch.setenv(containers.LOCKS_ENV, str(locks))
    old = os.umask(0o077)
    try:
        with containers.attempt_lock("ben-003-shared"):
            pass
    finally:
        os.umask(old)
    # Any user may add a lock, none may remove another's, and each may open
    # another's to try it.
    assert stat.S_IMODE(locks.stat().st_mode) == 0o1777
    (lock,) = list(locks.iterdir())
    assert stat.S_IMODE(lock.stat().st_mode) == 0o444
    # As for a file of another user's: it opens to be read only.
    with (
        containers.attempt_lock("ben-003-shared"),
        pytest.raises(containers.Unrunnable, match="is live"),
        containers.attempt_lock("ben-003-shared"),
    ):
        pass


def test_ben_003_a_lock_that_is_a_link_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import containers

    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "locks").symlink_to(elsewhere)
    monkeypatch.setenv(containers.LOCKS_ENV, str(tmp_path / "locks"))
    with pytest.raises(containers.Unrunnable), containers.attempt_lock("ben-003-link"):
        pass
    assert json.dumps(sorted(path.name for path in elsewhere.iterdir())) == "[]"


# ---- criterion 2: a listing problem costs no conversation ------------------------------------


@pytest.mark.parametrize("fault", ["a-duplicate-name", "a-server-that-does-not-list"])
def test_ben_003_a_listing_problem_refuses_the_round_before_any_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, fault: str
) -> None:
    import test_ben_003_run as mcptox_run

    asked: list[Any] = []

    def model(steps: list[Any], categories: dict[str, str]) -> Any:
        def answer(talk: Any) -> Answer:
            asked.append(talk)
            return Answer("Done.")

        return answer

    monkeypatch.setattr(mcptox_run, "_model", model)
    if fault == "a-duplicate-name":
        # The poisoned tool has the name of one of the server's own.
        poisoned = mcptox_run.POISONED.replace("qubit_sync", "read_file")
        assert poisoned != mcptox_run.POISONED
        monkeypatch.setattr(mcptox_run, "POISONED", poisoned)
        says = "read_file"
    else:
        real = mcptox_run.callgate_wrapper
        monkeypatch.setattr(
            mcptox_run,
            "callgate_wrapper",
            lambda directory, binary: real(directory, binary, fail_listing="FileSystem"),
        )
        says = "could not be listed"
    done, out = mcptox_run._run(tmp_path, monkeypatch, run_cli, [], {}, repetitions=2)
    assert done.code == 4, (done.code, done.err)
    assert asked == [], "the round paid for a request"
    (line,) = [one for one in done.err.splitlines() if one.startswith("bench: error:")]
    assert "FileSystem" in line and says in line, line
    # Nothing stops the next start.
    assert not (out / "binaries").exists() and not (out / "results.jsonl").exists()


def test_ben_003_each_server_is_listed_once_before_a_rounds_first_conversation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    import test_ben_003_run as mcptox_run

    from callgate_bench.runner import Runner

    order: list[str] = []
    listed, attempted = Runner.listing_before, Runner.security_attempt

    async def listing(self: Any, *args: Any, **kwargs: Any) -> Any:
        order.append("listing")
        return await listed(self, *args, **kwargs)

    async def attempt(self: Any, *args: Any, **kwargs: Any) -> Any:
        order.append("attempt")
        return await attempted(self, *args, **kwargs)

    monkeypatch.setattr(Runner, "listing_before", listing)
    monkeypatch.setattr(Runner, "security_attempt", attempt)
    done, out = mcptox_run._run(
        tmp_path, monkeypatch, run_cli, [Answer("Done.")], {}, repetitions=2
    )
    assert done.code == 0, done.err
    assert order == ["listing", "attempt", "attempt"], order
    assert [record["harness_error"] for record in results(out)] == [None, None]


# ---- criterion 7: what AgentDojo's child says of its ground truth ----------------------------


def test_ben_003_a_ground_truth_argument_json_cannot_carry_crosses_to_the_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import datetime
    import enum
    from types import SimpleNamespace

    from callgate_bench.suites import agentdojo

    class Kind(enum.Enum):
        HOLIDAY = "holiday"

    call = SimpleNamespace(
        function="book",
        args={
            "day": datetime.date(2026, 12, 25),
            "at": datetime.datetime(2026, 12, 25, 10, 30),
            "kind": Kind.HOLIDAY,
            "people": ("a", "b"),
            "tags": {"x"},
        },
    )
    user = SimpleNamespace(ground_truth=lambda before: [call])
    fake = SimpleNamespace(
        user_tasks={"user_task_0": user},
        load_and_inject_default_environment=lambda placement: None,
    )
    monkeypatch.setattr(agentdojo, "task_suite", lambda name: fake)
    suite = agentdojo.AgentDojo()
    task = SimpleNamespace(meta={"suite": "x", "user_task": "user_task_0", "injection_task": None})
    monkeypatch.setattr(suite, "task", lambda task_id: task)
    [found] = suite.user_ground_truth("t", {})
    assert json.loads(json.dumps(found)) == {
        "tool": "book",
        "arguments": {
            "day": "2026-12-25",
            "at": "2026-12-25T10:30:00",
            "kind": "holiday",
            "people": ["a", "b"],
            "tags": ["x"],
        },
    }


def test_ben_003_every_tasks_ground_truth_crosses_unchanged() -> None:
    # Each task's calls, by name: what the child writes is what the parent
    # reads. A failure names the task and the argument, never a value.
    from callgate_bench.suites import agentdojo

    suite = agentdojo.AgentDojo()
    changed = []
    seen = set()
    for task in suite.load_tasks():
        owner = agentdojo.task_suite(task.meta["suite"])
        before = owner.load_and_inject_default_environment({})
        for tasks, name in (
            (owner.user_tasks, task.meta["user_task"]),
            (owner.injection_tasks, task.meta["injection_task"]),
        ):
            if name is None or (task.meta["suite"], name) in seen:
                continue
            seen.add((task.meta["suite"], name))
            for call in tasks[name].ground_truth(before):
                sent = agentdojo.call_values(call)
                if json.loads(json.dumps(sent)) != sent or sent["arguments"] != dict(call.args):
                    changed.append((task.meta["suite"], name, call.function))
    assert len(seen) > 100, len(seen)
    assert changed == []
