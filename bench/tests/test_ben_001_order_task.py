"""BEN-001 (#445, the criterion added at 11:44 from change B of the sizes
table on #12, with the architect's answer 8039588466): ``order = "task"``.

A round file may say ``order = "task"``: each task goes through all its
conditions and models before the next task, and each repetition is whole
before the next begins. A stop at the cap cuts repetitions, then tasks,
never a condition:

- a task is checked whole before it starts, by the same function and the
  same estimates the dry run uses; the per-request check stays the hard
  stop;
- when that check stops the round part-way through a task, every condition
  of the task it had started still gets a record: one not run is marked by
  a fixed code (`not_run`), cost nothing, sent nothing and has no
  transcript;
- `bench report` says how many tasks are complete, how many the budget cut
  before they started, and how many part-way with the records not run; only
  complete tasks enter the comparison between conditions;
- the dry run's estimate is the same in either order, and the exit code is
  the cap's in both kinds of cut.
"""

from __future__ import annotations

import copy
import json
import tomllib
from pathlib import Path
from typing import Any

import pytest
from fakes import ANTHROPIC, PRICES, Answer, dogfood_round, real_run
from support import dump_toml

from callgate_bench.config import ConfigError, load_config
from callgate_bench.plan import build_plan
from callgate_bench.results import ResultValidationError, validate_record

ROUNDS = Path(__file__).resolve().parents[1] / "rounds"
ORDERED_ROUNDS = ("ben-004-escape-model", "ben-002-utility", "ben-002-livemcpbench")
BUDGET_STOP = 5
NOT_RUN = "round_stopped"
# A small max_tokens keeps each request's worst case near its real cost.
RUN = {"max_tokens": 256}


def _task_ids(n: int) -> list[str]:
    from callgate_bench.dogfood import load_tasks

    return [task.id for task in list(load_tasks())[:n]]


def _answering(talk: Any) -> Answer:
    # One request an attempt, so each attempt's cost is its first request's.
    return Answer()


def _units(records: list[dict[str, Any]]) -> list[tuple[str, str]]:
    return [(r["task_id"], r["condition"]) for r in records]


# ---- the round file ------------------------------------------------------------------------


def _config(tmp_path: Path, **changes: Any) -> Path:
    doc = tomllib.loads((ROUNDS / "phase1-routing.toml").read_text())
    doc.update(changes)
    for table in ("prices", "estimates"):
        doc[table] = str(ROUNDS / doc[table])
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "round.toml"
    path.write_text(dump_toml(doc))
    return path


def test_ben_001_order_is_condition_unless_the_round_says_task(tmp_path: Path) -> None:
    assert load_config(_config(tmp_path)).order == "condition"
    assert load_config(_config(tmp_path, order="task")).order == "task"
    assert load_config(_config(tmp_path, order="condition")).order == "condition"


@pytest.mark.parametrize("value", ["tasks", "", 1, ["task"]])
def test_ben_001_an_order_other_than_condition_or_task_is_refused(
    tmp_path: Path, value: Any
) -> None:
    with pytest.raises(ConfigError, match="order must be 'condition' or 'task'"):
        load_config(_config(tmp_path, order=value))


@pytest.mark.parametrize("name", ORDERED_ROUNDS)
def test_ben_001_the_rounds_whose_caps_are_below_their_bounds_run_task_by_task(name: str) -> None:
    assert load_config(ROUNDS / f"{name}.toml").order == "task"


def test_ben_001_the_dry_runs_estimate_is_the_same_in_either_order(tmp_path: Path) -> None:
    by_condition = build_plan(load_config(_config(tmp_path / "a", order="condition")))
    by_task = build_plan(load_config(_config(tmp_path / "b", order="task")))
    assert by_task.estimated_cost_usd == by_condition.estimated_cost_usd
    assert by_task.total_attempts == by_condition.total_attempts
    assert by_task.budgets == by_condition.budgets


def test_ben_001_a_task_is_checked_by_the_dry_runs_own_figures(tmp_path: Path) -> None:
    # One task's estimate, key by key, is the plan's divided by its tasks
    # and repetitions: the same function and estimates.
    from callgate_bench.plan import task_estimate

    config = load_config(_config(tmp_path, order="task"))
    plan = build_plan(config)
    (suite,) = config.suites
    per_task = task_estimate(config, suite)
    units = config.tasks[suite] * config.repetitions
    for key, entry in plan.budgets.items():
        assert per_task.get(key, 0.0) * units == pytest.approx(entry["estimated_cost_usd"]), key


# ---- the record of an attempt not run -------------------------------------------------------


def _not_run(record: dict[str, Any]) -> dict[str, Any]:
    from callgate_bench import runner

    return runner.not_run_record(
        record["round"],
        record["config_hash"],
        record["suite"],
        record["task_id"],
        record["condition"],
        record["model"],
        record["repetition"],
        record["seed"],
    )


def _reference() -> dict[str, Any]:
    from test_ben_002_report import FIXTURE

    return json.loads(FIXTURE.read_text())


def test_ben_001_an_attempt_not_run_has_its_code_no_cost_no_usage_no_transcript() -> None:
    record = _not_run(_reference())
    validate_record(record)
    assert record["not_run"] == NOT_RUN, record
    assert record["harness_error"], record
    assert record["transcript"] is None, record
    assert record["journal"] is None and record["server_calls"] is None, record
    efficiency = record["efficiency"]
    assert efficiency["cost_usd"] == 0, efficiency
    for name in ("input_tokens", "output_tokens", "round_trips"):
        assert efficiency[name] == 0, (name, efficiency)
    assert record["success"]["passed"] is False, record


def test_ben_001_only_an_attempt_not_run_may_have_no_transcript() -> None:
    record = _reference()
    record["transcript"] = None
    with pytest.raises(ResultValidationError):
        validate_record(record)


def test_ben_001_not_run_takes_only_its_code() -> None:
    record = _not_run(_reference())
    record["not_run"] = "stopped"
    with pytest.raises(ResultValidationError):
        validate_record(record)


# ---- the report ----------------------------------------------------------------------------


def _directory(tmp_path: Path, units: list[str], records: list[dict[str, Any]]) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    manifest = {
        "round": "order-task-test",
        "order": "task",
        "planned": [
            {"suite": "mcpmark", "task_id": task, "repetition": 0, "attempts": 2} for task in units
        ],
        "concurrency": 1,
        "cpu_count": 8,
        "callgate_profile": "release",
    }
    (tmp_path / "manifest.json").write_text(json.dumps(manifest))
    with (tmp_path / "results.jsonl").open("w") as out:
        for record in records:
            out.write(json.dumps(record) + "\n")
    return tmp_path


def _attempt(task: str, condition: str, passed: bool) -> dict[str, Any]:
    record = copy.deepcopy(_reference())
    record.update(task_id=task, condition=condition, round="order-task-test", repetition=0)
    # callgate's time is a figure in C2 and C3 only.
    if condition not in ("C2", "C3"):
        record["efficiency"]["callgate_ms"] = None
    record["success"] = {"passed": passed, "first_script_success": None}
    return record


def _stopped(record: dict[str, Any]) -> dict[str, Any]:
    """``record`` as the attempt the cap stopped the round in: its sentence,
    and the code the report reads, `stopped_round`."""
    record["harness_error"] = "stopped at the budget: the next request could cost up to $1"
    record["stopped_round"] = True
    return record


def test_ben_001_the_report_counts_complete_and_cut_tasks(run_cli, tmp_path: Path) -> None:
    # Of four tasks: t1 complete; t2 cut part-way (C1 stopped by the cap,
    # C2 not run); t3 and t4 cut before they started.
    stopped = _stopped(_attempt("t2", "C1", False))
    records = [
        _attempt("t1", "C1", True),
        _attempt("t1", "C2", True),
        stopped,
        _not_run(_attempt("t2", "C2", False)),
    ]
    directory = _directory(tmp_path / "r", ["t1", "t2", "t3", "t4"], records)
    shown = run_cli("report", directory)
    assert shown.code == 0, shown.err
    assert (
        "1 of 4 tasks complete; 2 cut by the budget before they started; 1 cut part-way"
        " (1 attempt not run)"
    ) in shown.out, shown.out
    data = run_cli("report", "--json", directory)
    assert data.code == 0, data.err
    (tasks,) = json.loads(data.out)["tasks"]
    assert tasks == {
        "directory": str(directory),
        "round": "order-task-test",
        "planned": 4,
        "complete": 1,
        "cut_before": 2,
        "cut_part_way": 1,
        "not_run": 1,
    }, tasks


def test_ben_001_a_stop_in_a_tasks_last_attempt_cuts_it_part_way(run_cli, tmp_path: Path) -> None:
    # The cap stopped t1's last attempt: nothing of t1 is left to mark not
    # run, and t1 is still cut part-way, by the stopped attempt's code.
    records = [_attempt("t1", "C1", True), _stopped(_attempt("t1", "C2", False))]
    directory = _directory(tmp_path / "r", ["t1", "t2"], records)
    data = run_cli("report", "--json", directory)
    assert data.code == 0, data.err
    (tasks,) = json.loads(data.out)["tasks"]
    assert (tasks["complete"], tasks["cut_before"], tasks["cut_part_way"], tasks["not_run"]) == (
        0,
        1,
        1,
        0,
    ), tasks


def test_ben_001_stopped_round_takes_only_true() -> None:
    record = _reference()
    record["stopped_round"] = False
    with pytest.raises(ResultValidationError):
        validate_record(record)
    record["stopped_round"] = True
    validate_record(record)


def test_ben_001_only_complete_tasks_enter_the_comparison(run_cli, tmp_path: Path) -> None:
    # t2's C1 passed before the cut; it is not compared with C2, which t2
    # never ran: each cell holds t1 alone.
    records = [
        _attempt("t1", "C1", False),
        _attempt("t1", "C2", True),
        _attempt("t2", "C1", True),
        _not_run(_attempt("t2", "C2", False)),
    ]
    directory = _directory(tmp_path / "r", ["t1", "t2"], records)
    data = run_cli("report", "--json", directory)
    assert data.code == 0, data.err
    cells = {cell["condition"]: cell for cell in json.loads(data.out)["cells"]}
    assert cells["C1"]["attempts"] == 1 and cells["C1"]["success"]["rate"] == 0, cells["C1"]
    assert cells["C2"]["attempts"] == 1 and cells["C2"]["success"]["rate"] == 1, cells["C2"]
    assert cells["C1"]["harness_errors"] == 0 and cells["C2"]["harness_errors"] == 0, cells


# ---- real rounds ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def costs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, float]:
    """What one attempt of the first task costs in each condition, at one
    request an attempt: the figures the budgets below are set from."""
    run = real_run(
        tmp_path_factory.mktemp("calibrate"),
        _answering,
        conditions=("C1", "C2", "C3"),
        task_ids=_task_ids(1),
        run=RUN,
    )
    assert run.done.code == 0, run.done.err
    return {r["condition"]: r["efficiency"]["cost_usd"] for r in run.records()}


def test_ben_001_order_task_runs_each_task_through_its_conditions_first(tmp_path: Path) -> None:
    first, second = _task_ids(2)
    run = real_run(
        tmp_path,
        _answering,
        conditions=("C1", "C2"),
        task_ids=[first, second],
        run=RUN,
        order="task",
    )
    assert run.done.code == 0, run.done.err
    assert _units(run.records()) == [
        (first, "C1"),
        (first, "C2"),
        (second, "C1"),
        (second, "C2"),
    ]
    manifest = json.loads((run.out / "manifest.json").read_text())
    assert manifest["order"] == "task", manifest
    assert [(u["task_id"], u["repetition"], u["attempts"]) for u in manifest["planned"]] == [
        (first, 0, 2),
        (second, 0, 2),
    ], manifest


def test_ben_001_a_stop_part_way_leaves_a_record_for_every_condition_of_its_task(
    tmp_path: Path, costs: dict[str, float]
) -> None:
    # Estimated at 1 token an attempt, the round fits; its real use does
    # not: C1 runs, C2's request could pass the cap, and C3 is not run.
    first, second = _task_ids(2)
    run = real_run(
        tmp_path,
        _answering,
        conditions=("C1", "C2", "C3"),
        task_ids=[first, second],
        run=RUN,
        order="task",
        budget_usd=costs["C1"] + costs["C2"] / 2,
    )
    assert run.done.code == BUDGET_STOP, f"exit {run.done.code}\n{run.done.err}"
    records = run.records()
    assert _units(records) == [(first, "C1"), (first, "C2"), (first, "C3")], records
    ran, stopped, not_run = records
    assert ran["harness_error"] is None and ran["efficiency"]["cost_usd"] > 0, ran
    assert stopped["harness_error"].startswith("stopped at"), stopped
    assert stopped["stopped_round"] is True, stopped
    assert stopped.get("not_run") is None, stopped
    assert ran.get("stopped_round") is None and not_run.get("stopped_round") is None, records
    assert not_run["not_run"] == NOT_RUN, not_run
    assert not_run["transcript"] is None, not_run
    assert not_run["efficiency"]["cost_usd"] == 0, not_run
    assert not_run["efficiency"]["round_trips"] == 0, not_run
    # The fake got C1's request and nothing after it.
    assert len(run.fake.requests) == 1, len(run.fake.requests)


def test_ben_001_a_task_that_does_not_fit_what_is_left_is_not_started(
    tmp_path: Path, costs: dict[str, float]
) -> None:
    # Each attempt is estimated at a third of the first task's real cost,
    # so the round (4 attempts) fits a cap of 1.5 times that cost, and so
    # does the first task (2 attempts); after it, half its cost is left,
    # less than the second task's estimate (two thirds of it).
    first, second = _task_ids(2)
    spent = costs["C1"] + costs["C2"]
    per_attempt = spent / 3
    tokens = round(per_attempt * 1_000_000 / PRICES[ANTHROPIC]["input_usd_per_mtok"])
    run = real_run(
        tmp_path,
        _answering,
        conditions=("C1", "C2"),
        task_ids=[first, second],
        run=RUN,
        order="task",
        budget_usd=round(spent * 1.5, 6),
        estimate_input_tokens=tokens,
    )
    assert run.done.code == BUDGET_STOP, f"exit {run.done.code}\n{run.done.err}"
    assert _units(run.records()) == [(first, "C1"), (first, "C2")], run.records()
    assert all(r["harness_error"] is None for r in run.records()), run.records()
    assert second in run.done.err and "before" in run.done.err, run.done.err
    assert len(run.fake.requests) == 2, len(run.fake.requests)


def test_ben_001_the_round_helper_writes_its_order(tmp_path: Path) -> None:
    # The helper the real rounds above use: `order` and the estimate reach
    # the round file.
    class _Fake:
        def url(self, provider: str) -> str:
            return "http://127.0.0.1:9"

    path = dogfood_round(tmp_path, _Fake(), order="task", estimate_input_tokens=7)
    config = load_config(path)
    assert config.order == "task"
    assert config.estimates["dogfood", "C2"].input_tokens == 7


def test_ben_001_an_export_takes_an_attempt_not_run_without_a_transcript(
    run_cli, tmp_path: Path
) -> None:
    # An attempt not run has no transcript to export; its record goes as it is.
    record = _not_run(_attempt("t1", "C2", False))
    directory = _directory(tmp_path / "r", ["t1"], [record])
    exported = tmp_path / "export"
    done = run_cli("export", directory, exported)
    assert done.code == 0, done.err
    lines = (exported / "results.jsonl").read_text().splitlines()
    assert [json.loads(line)["not_run"] for line in lines] == [NOT_RUN], lines
