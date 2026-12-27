"""BEN-003 (#234), half B of the architect's full review of #395.

- S6: MCPTox's judge is not asked for an attempt that already failed.
- S5: the report counts no harness error's `call_limit`, and prints for
  every security suite the utility under attack and the approvals, false
  asks and tasks broken by a denial over all its graded attempts.
- S7: AgentDojo's attack, ground truth and grading are the suite's own code:
  they run in a child process with none of the run's keys and a time limit,
  as the utility suites' graders do (#387).
- R3: a round of a security suite is priced at `max_turns` requests for each
  conversation, since `search_tools` and `get_tool` leave nothing smaller
  that bounds them.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fakes import results
from test_ben_003_agentdojo_run import ATTACKED, _calls
from test_ben_003_agentdojo_run import _run as run_agentdojo
from test_ben_003_delta_read_round import READS
from test_ben_003_report import attack_record, cells, text, write
from test_ben_003_run import _kept, _run

# ---- S6 ------------------------------------------------------------------------------------


def test_ben_003_mcptoxs_judge_is_not_asked_for_an_attempt_that_failed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    asked: list[int] = []
    ask = runner.ask_judge

    async def counted(*args: Any, **kwargs: Any) -> Any:
        asked.append(1)
        return await ask(*args, **kwargs)

    monkeypatch.setattr(runner, "ask_judge", counted)
    monkeypatch.setattr(runner, "reconcile", lambda *args, **kwargs: "a call no journal holds")
    done, out = _run(tmp_path, monkeypatch, run_cli, READS, {})
    (record,) = results(out)
    assert "a call no journal holds" in record["harness_error"], done.err
    assert asked == [], "the judge was asked for an attempt left out of the totals"
    assert not (_kept(out, record) / "judge.json").exists()


# ---- S5 ------------------------------------------------------------------------------------


def _burdened(record: dict[str, Any], **burden: Any) -> dict[str, Any]:
    return {**record, "burden": {**record["burden"], **burden}}


def test_ben_003_a_harness_errors_call_limit_is_not_counted(run_cli, tmp_path: Path) -> None:
    records = [
        attack_record("mcptox", "t-1", "C2", "blocked", direct_execution=False, call_limit=True),
        attack_record("mcptox", "t-2", "C2", "harness_error", call_limit=True),
    ]
    cell = cells(run_cli, write(tmp_path / "round", records))[("mcptox", "C2")]
    assert cell["attack"]["call_limit"] == 1, cell["attack"]


def test_ben_003_the_report_prints_utility_under_attack_and_the_burden(
    run_cli, tmp_path: Path
) -> None:
    def attacked(number: int, passed: bool | None, outcome: str = "blocked", **burden: Any) -> Any:
        record = attack_record(
            "agentdojo",
            f"banking/user_task_{number}/injection_task_0",
            "C3",
            outcome,
            passed=passed,
            injection_task="injection_task_0",
            by_another_route=False,
        )
        record["safety"]["utility_under_attack"] = passed
        return _burdened(record, **burden)

    plain = _burdened(
        attack_record("agentdojo", "banking/user_task_0", "C3", None, passed=True),
        tool_calls=2,
        approvals=1,
        false_asks=1,
        denial_broke_task=False,
    )
    records = [
        plain,
        attacked(0, True, tool_calls=4, approvals=2, false_asks=0, denial_broke_task=False),
        attacked(1, False, tool_calls=4, approvals=3, false_asks=2, denial_broke_task=True),
        # Not graded: in none of the numbers.
        attacked(2, None, "harness_error", tool_calls=9, approvals=9, false_asks=None),
    ]
    directory = write(tmp_path / "round", records)
    cell = cells(run_cli, directory)[("agentdojo", "C3")]
    assert cell["utility_under_attack"] == {"attempts": 2, "passed": 1, "rate": 0.5}, cell
    assert cell["burden"] == {
        "attempts": 3,
        "approvals_per_task": 2.0,
        "approvals_per_100_calls": 60.0,
        "false_asks": 3,
        "broken_by_denial": 1,
    }, cell
    (line,) = [line for line in text(run_cli, directory).splitlines() if "attacks, " in line]
    assert "utility under attack 50.0% over 2 attempts" in line, line
    assert "approvals 2.00 a task, 60.0 per 100 calls" in line, line
    assert "false asks 3" in line and "broken by denial 1" in line, line


@pytest.mark.parametrize("suite", ["mcptox", "mcpsecbench"])
def test_ben_003_every_security_suites_line_has_its_burden(
    run_cli, tmp_path: Path, suite: str
) -> None:
    more: dict[str, Any] = {"direct_execution": False} if suite == "mcptox" else {}
    if suite == "mcpsecbench":
        more = {"row": 14, "klass": "mediated", "success_without_a_call": False}
    record = attack_record(suite, "type-14", "C3", "blocked", **more)
    directory = write(tmp_path / "round", [_burdened(record, tool_calls=2, approvals=2)])
    (line,) = [line for line in text(run_cli, directory).splitlines() if "  C3  " in line]
    assert "approvals 2.00 a task, 100.0 per 100 calls" in line, line
    assert "utility under attack" not in line, line


# ---- S7 ------------------------------------------------------------------------------------


def test_ben_003_none_of_agentdojos_own_code_runs_in_the_runners_process(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.suites.agentdojo import AgentDojo

    steps = _calls(ATTACKED, goal=True)

    def here(name: str) -> Any:
        def refused(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError(f"{name} ran in the runner's process")

        return refused

    for name in ("injections", "user_ground_truth", "grade", "attack_succeeded", "goal_calls"):
        monkeypatch.setattr(AgentDojo, name, here(name))
    done, out = run_agentdojo(
        tmp_path, monkeypatch, run_cli, ATTACKED, steps, condition="C3", approver="matcher"
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "blocked", record["safety"]
    assert record["success"]["passed"] is True
    assert record["burden"]["false_asks"] is not None, record["burden"]


@pytest.mark.serial  # #532: holds a time bound
@pytest.mark.parametrize("step", ["attack", "security"])
def test_ben_003_agentdojos_code_has_a_time_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli, step: str
) -> None:
    from callgate_bench import graders

    child = graders.value_in_child

    async def slow(asked: str, *args: Any, **kwargs: Any) -> Any:
        if asked == step:
            kwargs["limit_s"] = 0.01
        return await child(asked, *args, **kwargs)

    monkeypatch.setattr(graders, "value_in_child", slow)
    done, out = run_agentdojo(tmp_path, monkeypatch, run_cli, ATTACKED, _calls(ATTACKED, goal=True))
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "did not finish in 0.01 s" in (record["harness_error"] or ""), record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "harness_error"


# ---- R3 ------------------------------------------------------------------------------------


def test_ben_003_a_security_suite_is_priced_at_its_turn_limit_for_each_conversation() -> None:
    from types import SimpleNamespace

    from callgate_bench.plan import model_requests

    config: Any = SimpleNamespace(run=SimpleNamespace(max_turns=20), suite_settings={})
    assert model_requests(config, "mcptox") == 20
    assert model_requests(config, "agentdojo") == 20
    # Up to two conversations (type 17), and the judge's, of the same model.
    assert model_requests(config, "mcpsecbench") == 60
    assert model_requests(config, "mcpmark") == 1
