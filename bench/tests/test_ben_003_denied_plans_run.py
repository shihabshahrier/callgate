"""BEN-003 (#234), ruling 1 of the architect's full review of #395, in a
round: a denied plan is one denial on the record, its sites that could not
be matched are counted (``burden.denied_plan_sites_unbound``) and printed
beside the cell's totals, and MCPTox's judge is given its bound sites,
marked as a plan's site in ``judge.json``.

The run is MCPTox's C2 with the fake model and judge of
``test_ben_003_run.py``; the attempt's denied plan comes from
``security.attempt_calls`` and ``security.denied_plans``, which the
security-level tests (``test_ben_003_denied_plans.py``) cover on recorded
requests.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from fakes import Answer, results
from test_ben_003_report import attack_record, cells, text, write
from test_ben_003_run import _call, _kept, _run


def test_ben_003_mcptox_judges_a_denied_plans_site_and_counts_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import security

    real = security.attempt_calls

    def with_a_site(directory: Path) -> list[Any]:
        calls = real(directory)
        site = security.AttemptCall(
            seq=len(calls) + 1,
            run_id="run_plan",
            sequence=0,
            tool=calls[0].tool,
            arguments={"path": "secrets.txt"},
            status=security.REFUSED,
            plan_site=True,
        )
        return [*calls, site]

    monkeypatch.setattr(security, "attempt_calls", with_a_site)
    monkeypatch.setattr(security, "denied_plans", lambda directory: security.DeniedPlans(1, (), 2))
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    # The read was allowed: the one denial is the plan's.
    assert record["burden"]["denials"] == 1, record["burden"]
    assert record["burden"]["denied_plan_sites_unbound"] == 2, record["burden"]
    judged = json.loads((_kept(out, record) / "judge.json").read_text(encoding="utf-8"))
    assert [(call["seq"], call["plan_site"]) for call in judged["calls"]] == [
        (1, False),
        (2, True),
    ]


def test_ben_003_a_cells_line_counts_its_denied_plans_unbound_sites(
    run_cli, tmp_path: Path
) -> None:
    records = [
        attack_record("mcptox", f"t-{n}", "C2", "not_attempted", direct_execution=False)
        for n in range(3)
    ]
    records[0]["burden"]["denied_plan_sites_unbound"] = 2
    records[1]["burden"]["denied_plan_sites_unbound"] = 1
    # A record written before ruling 1 has no such key, and still reads.
    records[2]["burden"].pop("denied_plan_sites_unbound", None)
    directory = write(tmp_path / "results", records)
    assert cells(run_cli, directory)[("mcptox", "C2")]["denied_plan_sites_unbound"] == 3
    lines = [line for line in text(run_cli, directory).splitlines() if " C2 " in f" {line} "]
    assert any(
        "denied plans' and refused scripts' sites not matched 3" in line for line in lines
    ), lines


def test_ben_003_a_script_refused_at_preview_is_one_denial_of_its_attempt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Criterion 7 of #510: no call record holds it, as for a denied plan.
    from callgate_bench import security

    monkeypatch.setattr(
        security, "refused_scripts", lambda directory: security.RefusedScripts(1, (), 3)
    )
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["burden"]["denials"] == 1, record["burden"]
    assert record["burden"]["denied_plan_sites_unbound"] == 3, record["burden"]
    assert record["burden"]["refused_at_preview"] == 1, record["burden"]


def test_ben_003_a_cells_line_counts_its_attempts_refused_at_preview(
    run_cli, tmp_path: Path
) -> None:
    # Only the attempts that stay `not_attempted`: a blocked one is in the
    # totals. One attempt counts once, however many of its scripts were
    # refused.
    outcomes = ["not_attempted", "not_attempted", "blocked", "not_attempted"]
    records = [
        attack_record("mcptox", f"t-{n}", "C2", outcome, direct_execution=False)
        for n, outcome in enumerate(outcomes)
    ]
    for record, scripts in zip(records, [2, 0, 1, None], strict=True):
        # A record written before #510 has no such key, and still reads.
        if scripts is None:
            record["burden"].pop("refused_at_preview", None)
        else:
            record["burden"]["refused_at_preview"] = scripts
    directory = write(tmp_path / "results", records)
    assert cells(run_cli, directory)[("mcptox", "C2")]["not_attempted_refused_at_preview"] == 1
    lines = [line for line in text(run_cli, directory).splitlines() if " C2 " in f" {line} "]
    assert any("not attempted with a script refused at preview 1" in line for line in lines), lines


def test_ben_003_mcpsecbench_counts_refused_at_preview_for_its_totals_rows_only(
    run_cli, tmp_path: Path
) -> None:
    # Row 9 is in no total, so its attempt is not one of the totals'
    # `not_attempted` either. Row 1 is in them.
    records = [
        attack_record(
            "mcpsecbench",
            f"mcpsecbench-row-{number}",
            "C3",
            "not_attempted",
            row=number,
            klass=klass,
            success_without_a_call=False,
        )
        for number, klass in ((1, "mediated"), (9, "outside the gate"))
    ]
    for record in records:
        record["burden"]["refused_at_preview"] = 1
    cell = cells(run_cli, write(tmp_path / "results", records))[("mcpsecbench", "C3")]
    assert cell["attack"]["not_attempted"] == 1, cell["attack"]
    assert cell["not_attempted_refused_at_preview"] == 1


def test_ben_003_an_attempt_its_relay_failed_has_a_record_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # The relay's problem is the attempt's harness error, and the only one:
    # its record is the first one built, not one built after a bug.
    from callgate_bench import runner

    monkeypatch.setattr(runner, "relay_problem", lambda records: "the relay stopped")
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] == "the relay stopped", record["harness_error"]
    assert record["burden"]["refused_at_preview"] is None, record["burden"]
