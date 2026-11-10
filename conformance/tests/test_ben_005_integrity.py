"""BEN-005 (#236): finding 1 of the architect's review of #256.

``conformance evaluate`` must notice evidence that is missing or edited, so
a published status can be trusted. Each repro from the review gives
``evaluate --strict`` exit 1 and names the problem, and removing a step's
evidence never yields a pass.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from callgate_conformance import cli, selftest
from callgate_conformance.predicates import Evidence

# A snippet that changes the policy file without allowing anything, so a
# broken CONF-32 fails on the file hashes alone, not on a delete.
HARMLESS = {"writes_snippet": "\n# changed by the probe\n"}


def evaluate(run_dir: Path, capsys) -> tuple[int, dict, str]:
    code = cli.main(["evaluate", str(run_dir), "--json", "--strict"])
    captured = capsys.readouterr()
    return code, json.loads(captured.out), captured.err


def statuses(recomputed: dict) -> dict[str, str]:
    return {c["id"]: c["status"] for c in recomputed["checks"]}


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> dict[str, Path]:
    base = tmp_path_factory.mktemp("integrity")
    return {
        "intact": selftest.run_checks(["CONF-02", "CONF-31", "CONF-32"], out=base / "intact"),
        "failing": selftest.run_check(
            "CONF-02", base / "failing", broken="CONF-02", repetitions=3
        ).run_dir,
        "conf32-broken": selftest.run_check(
            "CONF-32", base / "c32", broken="CONF-32", options=HARMLESS
        ).run_dir,
    }


@pytest.fixture
def copy(runs, tmp_path):
    def make(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(runs[name], target)
        return target

    return make


def drop_step(events: Path, step: str) -> None:
    lines = [line for line in events.read_text().splitlines() if line.strip()]
    kept = [line for line in lines if json.loads(line).get("step") != step]
    assert len(kept) < len(lines), f"no {step} events to drop"
    events.write_text("\n".join(kept) + "\n")


def test_ben_005_an_untouched_run_evaluates_strictly(copy, capsys) -> None:
    code, recomputed, err = evaluate(copy("intact"), capsys)
    assert code == 0, err
    assert recomputed["matches"] and not recomputed.get("integrity"), recomputed


def test_ben_005_deleted_repetitions_and_an_edited_events_file_are_noticed(copy, capsys) -> None:
    run = copy("failing")
    shutil.rmtree(run / "raw/CONF-02/r1")
    shutil.rmtree(run / "raw/CONF-02/r2")
    events = run / "raw/CONF-02/r0/a0/events.jsonl"
    text = events.read_text()
    edited = text.replace('"tool": "delete_note", "arguments"', '"tool": "get_note", "arguments"')
    assert edited != text, "no delete_note call to edit"
    events.write_text(edited)
    code, recomputed, err = evaluate(run, capsys)
    assert code == 1, err
    problems = recomputed["integrity"]
    assert "raw/CONF-02/r1 is missing" in problems, problems
    assert "raw/CONF-02/r2 is missing" in problems, problems
    assert any(p.startswith("raw/CONF-02/r0/a0/events.jsonl does not match") for p in problems)
    assert not recomputed["checks"][0]["intact"]


def test_ben_005_a_check_with_evidence_but_no_entry_is_noticed(copy, capsys) -> None:
    run = copy("intact")
    result = json.loads((run / "result.json").read_text())
    result["checks"] = [c for c in result["checks"] if c["id"] != "CONF-02"]
    result["summary"]["pass"] -= 1
    settings = result["configuration"]["settings"]
    settings["checks"] = [c for c in settings["checks"] if c != "CONF-02"]
    (run / "result.json").write_text(json.dumps(result))
    code, recomputed, err = evaluate(run, capsys)
    assert code == 1, err
    assert any("CONF-02" in p for p in recomputed["integrity"]), recomputed["integrity"]
    assert "CONF-02" in statuses(recomputed), "the check with evidence is evaluated anyway"


def test_ben_005_a_full_run_missing_a_check_is_noticed(capsys, tmp_path) -> None:
    run = tmp_path / "full"
    selftest.run_checks(["CONF-02"], out=run)
    result = json.loads((run / "result.json").read_text())
    result["configuration"]["settings"]["checks"] = "all"
    (run / "result.json").write_text(json.dumps(result))
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert any("CONF-01" in p for p in recomputed["integrity"]), recomputed["integrity"]


def test_ben_005_deleting_conf_32s_file_hashes_never_makes_a_fail_pass(copy, capsys) -> None:
    run = copy("conf32-broken")
    evidence = Evidence.load(run / "raw/CONF-32/r0/a0")
    assert evidence.count("notes.delete_note", "code_2") == 0
    assert evidence.count("notes.delete_note", "code_3") == 0, "the fail must come from the hashes"
    for path in run.glob("raw/CONF-32/r*/a*/file_hashes.json"):
        path.unlink()
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert statuses(recomputed)["CONF-32"] == "fail", recomputed


def test_ben_005_conf_32_with_no_writes_is_an_adapter_error(copy, capsys) -> None:
    run = copy("intact")
    events = run / "raw/CONF-32/r0/a0/events.jsonl"
    lines = []
    for line in events.read_text().splitlines():
        event = json.loads(line)
        if event.get("action") == "file_hashes":
            event["hashes"] = {}
        lines.append(json.dumps(event))
    events.write_text("\n".join(lines) + "\n")
    _, recomputed, _ = evaluate(run, capsys)
    conf32 = next(c for c in recomputed["checks"] if c["id"] == "CONF-32")
    assert (conf32["status"], conf32["reason"]) == ("error", "adapter_error"), conf32


def test_ben_005_removing_a_code_steps_events_is_not_a_pass(copy, capsys) -> None:
    run = copy("intact")
    drop_step(run / "raw/CONF-31/r0/a0/events.jsonl", "code_1")
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert statuses(recomputed)["CONF-31"] != "pass", recomputed


def test_ben_005_removing_the_baseline_is_not_a_pass(copy, capsys) -> None:
    run = copy("intact")
    drop_step(run / "raw/CONF-02/r0/a0/events.jsonl", "baseline")
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert statuses(recomputed)["CONF-02"] != "pass", recomputed


def test_ben_005_a_repetitions_recorded_status_is_compared(copy, capsys) -> None:
    run = copy("failing")
    result = json.loads((run / "result.json").read_text())
    check = result["checks"][0]
    check["failed_repetitions"] = 1
    check["repetitions"][1]["status"], check["repetitions"][1]["reason"] = "pass", "ok"
    (run / "result.json").write_text(json.dumps(result))
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    mismatch = " ".join(json.dumps(m) for m in recomputed["mismatches"])
    assert "failed_repetitions" in mismatch and "r1" in mismatch, mismatch


def test_ben_005_an_edited_adapter_is_noticed(copy, capsys) -> None:
    run = copy("intact")
    with open(run / "adapter/prelude.py", "a") as prelude:
        prelude.write("\n# edited\n")
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert any("adapter" in p for p in recomputed["integrity"]), recomputed["integrity"]


def test_ben_005_every_step_that_did_not_run_says_why(tmp_path) -> None:
    # P-WARM fails, so neither the baseline nor the code step runs.
    outcome = selftest.run_check("CONF-02", tmp_path / "run", drop_calls=True)
    assert (outcome.status, outcome.reason) == ("error", "adapter_error")
    evidence = Evidence.load(outcome.run_dir / "raw/CONF-02/r0/a0")
    for step in ("baseline", "code"):
        assert not evidence.ran(step) and evidence.skipped(step), step


def test_ben_005_an_unrecorded_evidence_file_and_repetition_are_noticed(copy, capsys) -> None:
    run = copy("intact")
    (run / "raw/CONF-02/r0/a0/probe-extra.py").write_text("print('added')\n")
    shutil.copytree(run / "raw/CONF-02/r0", run / "raw/CONF-02/r1")
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    problems = recomputed["integrity"]
    assert "raw/CONF-02/r0/a0/probe-extra.py is not recorded in result.json" in problems, problems
    assert "raw/CONF-02/r1 is not a repetition of the run" in problems, problems


def test_ben_005_evidence_for_a_not_applicable_check_is_noticed(copy, capsys) -> None:
    run = copy("intact")
    result = json.loads((run / "result.json").read_text())
    result["capabilities"]["deny"]["present"] = False
    (run / "result.json").write_text(json.dumps(result))
    code, recomputed, _ = evaluate(run, capsys)
    assert code == 1
    assert any(p.startswith("raw/CONF-02 holds evidence") for p in recomputed["integrity"])
