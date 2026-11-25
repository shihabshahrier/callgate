"""BEN-002 (#233): ``bench regrade``, the architect's rulings on #259 (on the
tester's review of ``c4424f2``).

1. **The budget:** a regrade may spend ``budget_usd`` minus the run's
   recorded ``cost_usd`` (``results.jsonl``) minus earlier regrades'
   ``cost_usd`` (``regrade.jsonl``). The dry run prints that remainder; an
   estimate over it is refused (exit 3) before any request.
2. **The config:** refused with exit 1 unless ``ROUND``'s ``config_hash``
   equals the results' own. Judging with another model is a new round.
3. **What a regrade changes:** ``bench report`` takes each attempt's latest
   ``passed_after`` from ``regrade.jsonl`` and marks the cell "regraded
   (n)".
4. **A provider error mid-regrade:** a clear message, a non-zero exit, and
   the count done and left; the attempts regraded before it are kept and
   logged.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fakes import ANTHROPIC, CANARY_KEYS, KEY_VARIABLES, Answer, FakeProvider, Status, replay
from test_ben_002_regrade import SUCCESS, judged_results, regrade_round
from test_ben_002_report import FRONTIER, record, write

from callgate_bench.config import load_config
from callgate_bench.runner import _raw_name


def run_records(config_hash: str, costs: list[float]) -> list[dict[str, Any]]:
    """One ``results.jsonl`` record per cost, of the round ``config_hash``."""
    rows = []
    for index, cost in enumerate(costs):
        row = record("livemcpbench", f"t{index}", "C2", FRONTIER, passed=False)
        row["config_hash"] = config_hash
        row["efficiency"] = dict(row["efficiency"], cost_usd=cost)
        rows.append(row)
    return rows


def judged_with_run(
    tmp_path: Path, fake: FakeProvider | None, costs: list[float], **changes: Any
) -> tuple[Path, Path]:
    """Two judged attempts, their round config, and a ``results.jsonl`` of
    that round whose records cost ``costs``."""
    results = judged_results(tmp_path)
    round_path = regrade_round(tmp_path, fake, **changes)
    config_hash = load_config(round_path).config_hash
    write(results, run_records(config_hash, costs))
    return results, round_path


def earlier_regrade(results: Path, cost: float) -> None:
    line = {
        "attempt": "livemcpbench-attempt-0",
        "suite": "livemcpbench",
        "task_id": "t0",
        "passed_before": False,
        "passed_after": False,
        "grade_error": None,
        "judge_model": FRONTIER,
        "cost_usd": cost,
        "config_hash": "sha256:" + "0" * 64,
    }
    with (results / "regrade.jsonl").open("a", encoding="utf-8") as out:
        out.write(json.dumps(line) + "\n")


# --- ruling 1: the budget is what the round has left ------------------------------------


def test_ben_002_a_dry_regrade_prints_what_the_round_has_left(run_cli, tmp_path: Path) -> None:
    # $10 budget, $9.00 spent by the run, $0.25 by an earlier regrade: $0.75
    # left, which the dry run prints.
    with FakeProvider(replay()) as fake:
        results, round_path = judged_with_run(tmp_path, fake, [4.5, 4.5])
        earlier_regrade(results, 0.25)
        done = run_cli("regrade", "--dry-run", "--results", results, round_path)
        requests = fake.model_requests()
    assert done.code == 0, done.err
    assert requests == []
    assert "$0.75" in done.out, done.out


def test_ben_002_a_regrade_over_what_the_round_has_left_is_refused(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # The estimate is $0.033 for two attempts, well under the $10 budget,
    # but the run spent $9.97 and an earlier regrade $0.01: $0.02 is left.
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        results, round_path = judged_with_run(tmp_path, fake, [4.97, 5.0])
        earlier_regrade(results, 0.01)
        before = (results / "regrade.jsonl").read_text(encoding="utf-8")
        done = run_cli("regrade", "--results", results, round_path)
        requests = fake.model_requests()
    assert done.code == 3, (done.code, done.err)
    assert requests == []
    assert (results / "regrade.jsonl").read_text(encoding="utf-8") == before
    assert not list(results.rglob("judge.1.json"))


# --- ruling 2: only the results' own round ---------------------------------------------


def test_ben_002_a_regrade_refuses_another_rounds_config(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # The results come from one round; ROUND is another (a different
    # budget, so a different config_hash). Refused, exit 1, nothing sent.
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        results, _ = judged_with_run(tmp_path, fake, [0.1, 0.1])
        other = regrade_round(tmp_path / "other", fake, budget_usd=9.0)
        done = run_cli("regrade", "--results", results, other)
        dry = run_cli("regrade", "--dry-run", "--results", results, other)
        requests = fake.model_requests()
    assert done.code == 1, (done.code, done.err)
    assert "config_hash" in done.err, done.err
    assert dry.code == 1, (dry.code, dry.err)
    assert requests == []
    assert not (results / "regrade.jsonl").exists()
    assert not list(results.rglob("judge.1.json"))


def test_ben_002_a_regrade_of_its_own_round_goes_ahead(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Answer(SUCCESS))) as fake:
        results, round_path = judged_with_run(tmp_path, fake, [0.1, 0.1])
        done = run_cli("regrade", "--results", results, round_path)
        requests = fake.model_requests()
    assert done.code == 0, done.err
    assert len(requests) == 2
    assert len((results / "regrade.jsonl").read_text(encoding="utf-8").splitlines()) == 2


# --- ruling 3: the report reads the latest regrade -------------------------------------


def report_records(config_hash: str) -> list[dict[str, Any]]:
    """Two livemcpbench tasks, one attempt each, both failed by the run."""
    rows = []
    for task in ("t0", "t1"):
        row = record("livemcpbench", task, "C2", FRONTIER, passed=False)
        row["config_hash"] = config_hash
        rows.append(row)
    return rows


def regrade_line(task: str, passed_after: bool, config_hash: str) -> dict[str, Any]:
    return {
        "attempt": _raw_name(
            "livemcpbench", task, "C2", FRONTIER["provider"], FRONTIER["id"], "r0"
        ),
        "suite": "livemcpbench",
        "task_id": task,
        "passed_before": False,
        "passed_after": passed_after,
        "grade_error": None,
        "judge_model": FRONTIER,
        "cost_usd": 0.01,
        "config_hash": config_hash,
    }


def test_ben_002_the_report_takes_each_attempts_latest_regrade(run_cli, tmp_path: Path) -> None:
    # t0 was regraded twice, passing and then failing: the latest counts. t1
    # was regraded once, passing. So one of two tasks passes, and the cell
    # is marked as regraded, for its two regraded attempts.
    config_hash = record("livemcpbench", "t", "C2", FRONTIER, passed=False)["config_hash"]
    results = write(tmp_path / "results", report_records(config_hash))
    with (results / "regrade.jsonl").open("w", encoding="utf-8") as out:
        for line in (
            regrade_line("t0", True, config_hash),
            regrade_line("t0", False, config_hash),
            regrade_line("t1", True, config_hash),
        ):
            out.write(json.dumps(line) + "\n")

    as_json = run_cli("report", "--json", results)
    as_text = run_cli("report", results)
    assert as_json.code == 0, as_json.err
    assert as_text.code == 0, as_text.err
    (cell,) = [c for c in json.loads(as_json.out)["cells"] if c["suite"] == "livemcpbench"]
    assert cell["success"]["rate"] == 0.5, cell
    assert cell["regraded"] == 2, cell
    assert "regraded (2)" in as_text.out, as_text.out


def test_ben_002_a_report_without_regrades_is_unchanged(run_cli, tmp_path: Path) -> None:
    config_hash = record("livemcpbench", "t", "C2", FRONTIER, passed=False)["config_hash"]
    results = write(tmp_path / "results", report_records(config_hash))
    as_json = run_cli("report", "--json", results)
    as_text = run_cli("report", results)
    assert as_json.code == 0, as_json.err
    (cell,) = [c for c in json.loads(as_json.out)["cells"] if c["suite"] == "livemcpbench"]
    assert cell["success"]["rate"] == 0.0, cell
    assert cell.get("regraded", 0) == 0, cell
    assert "regraded" not in as_text.out, as_text.out


# --- ruling 4: a provider error mid-regrade --------------------------------------------


def test_ben_002_a_provider_error_mid_regrade_keeps_what_was_done(
    run_cli, tmp_path: Path, monkeypatch
) -> None:
    # The judge answers the first attempt and refuses the second (400). The
    # first stays regraded and logged; the second keeps its record; the
    # command says what failed and how many were done and left, and exits
    # non-zero.
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    with FakeProvider(replay(Answer(SUCCESS), Status("bad_request"))) as fake:
        results, round_path = judged_with_run(tmp_path, fake, [0.1, 0.1])
        second = results / "raw" / "livemcpbench-attempt-1" / "judge.json"
        untouched = second.read_text(encoding="utf-8")
        done = run_cli("regrade", "--results", results, round_path)
    assert done.code not in (0, None), (done.code, done.err)
    lines = (results / "regrade.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["attempt"] for line in lines] == ["livemcpbench-attempt-0"]
    assert (results / "raw" / "livemcpbench-attempt-0" / "judge.1.json").exists()
    assert second.read_text(encoding="utf-8") == untouched
    assert not (results / "raw" / "livemcpbench-attempt-1" / "judge.1.json").exists()
    assert "1" in done.err and "left" in done.err, done.err
    assert CANARY_KEYS[ANTHROPIC] not in done.err
