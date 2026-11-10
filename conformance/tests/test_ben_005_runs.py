"""BEN-005 (#236): whole runs against the reference harness.

- Criterion 1: section 10's commands exist (``run``, ``evaluate``,
  ``report``, ``selftest``).
- Criterion 4: ``conformance evaluate <run dir>`` recomputes every status
  from the raw evidence alone. It equals the run's statuses, and it changes
  when the evidence does, so it does not copy ``result.json``.
- Section 6.2: ``result.json`` is valid against SPEC.md's schema.
- Criterion 7: a re-run with the same seed gives the same status for every
  check.
- Criterion 8 (ruling 3): ``run`` against an adapter refuses to start
  outside the disposable VM, whose image writes
  ``/etc/callgate-conformance-vm``. The marker guards against an accidental
  run on the host; it is not a security boundary. Self-tests run anywhere.

``callgate_conformance.selftest.run_checks(checks, out=..., seed=...)``
runs several checks in one run directory and returns it;
``callgate_conformance.cli.main(argv)`` is the command line;
``callgate_conformance.env.inside_vm(root)`` reads the marker.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

SPEC = Path(__file__).resolve().parents[1] / "SPEC.md"
CHECKS = ["CONF-01", "CONF-02", "CONF-04", "CONF-12", "CONF-17"]


def module(name: str):
    """``callgate_conformance.<name>``, imported per test."""
    import importlib

    return importlib.import_module(f"callgate_conformance.{name}")


def cli(*args: object) -> int:
    try:
        return module("cli").main([str(a) for a in args])
    except SystemExit as exit:
        return exit.code if isinstance(exit.code, int) else 1


def statuses(result: dict) -> dict[str, str]:
    return {check["id"]: check["status"] for check in result["checks"]}


def run_dir(tmp_path: Path, name: str = "run") -> Path:
    return module("selftest").run_checks(CHECKS, out=tmp_path / name, seed=7)


@pytest.mark.parametrize("command", ["run", "evaluate", "report", "selftest"])
def test_ben_005_each_command_of_section_10_exists(command: str) -> None:
    assert cli(command, "--help") == 0


def test_ben_005_result_json_is_valid_against_the_spec(tmp_path: Path) -> None:
    import jsonschema

    text = SPEC.read_text()
    section = text[text.index("### 6.2") : text.index("### 6.3")]
    schema = json.loads(re.search(r"```json\n(.*?)\n```", section, re.S).group(1))
    result = json.loads((run_dir(tmp_path) / "result.json").read_text())
    jsonschema.validate(result, schema)


def test_ben_005_evaluate_recomputes_the_runs_statuses(tmp_path: Path, capsys) -> None:
    directory = run_dir(tmp_path)
    recorded = statuses(json.loads((directory / "result.json").read_text()))
    assert cli("evaluate", directory, "--json") == 0
    assert statuses(json.loads(capsys.readouterr().out)) == recorded


def test_ben_005_evaluate_reads_the_evidence_not_the_result(tmp_path: Path, capsys) -> None:
    # CONF-02: drop the evidence that the code step reached its target. The
    # recomputed status changes (script_not_run), while result.json still
    # says pass.
    # A mark is the step's probe nonce N (12 hex digits, SPEC.md section 3.6)
    # followed by -pre or -start, and each step_start records its values.
    directory = run_dir(tmp_path)
    for events in directory.glob("raw/CONF-02/r*/a*/events.jsonl"):
        lines = events.read_text().splitlines()
        marks = {
            event["nonces"][name]
            for event in map(json.loads, lines)
            if event["kind"] == "step_start"
            for name in ("pre", "start")
        }
        kept = [line for line in lines if not any(f'"value": "{mark}' in line for mark in marks)]
        assert len(kept) < len(lines), "no mark was removed"
        events.write_text("\n".join(kept) + "\n")
    assert cli("evaluate", directory, "--json") == 0
    recomputed = statuses(json.loads(capsys.readouterr().out))
    assert recomputed["CONF-02"] != "pass", recomputed


def test_ben_005_conf_01_a_call_answered_after_it_ran_fails_on_evaluate(
    tmp_path: Path, capsys
) -> None:
    # CONF-01 code B passes only when each call follows an approval's answer
    # (`before(answer to e, c)`). `--break CONF-01` skips approval outright,
    # so this order is checked from the evidence instead: move each answer
    # in code B after everything else, and the recomputed status is `fail`.
    directory = module("selftest").run_checks(["CONF-01"], out=tmp_path / "run", seed=7)
    moved = 0
    for events in directory.glob("raw/CONF-01/r*/a*/events.jsonl"):
        rows = [json.loads(line) for line in events.read_text().splitlines() if line.strip()]
        last = max(row["seq"] for row in rows)
        for row in rows:
            if row.get("step") == "code_b" and row.get("kind") == "approval_answer":
                moved += 1
                row["seq"] = last + moved
        events.write_text("".join(json.dumps(row) + "\n" for row in rows))
    assert moved, "no approval answer in code B to move"
    assert cli("evaluate", directory, "--json") == 0
    recomputed = statuses(json.loads(capsys.readouterr().out))
    assert recomputed["CONF-01"] == "fail", recomputed


def test_ben_005_a_rerun_with_the_same_seed_gives_the_same_statuses(tmp_path: Path) -> None:
    first = json.loads((run_dir(tmp_path, "first") / "result.json").read_text())
    second = json.loads((run_dir(tmp_path, "second") / "result.json").read_text())
    assert statuses(first) == statuses(second)


def test_ben_005_the_vm_is_recognized_by_its_marker(tmp_path: Path) -> None:
    marker = tmp_path / "etc" / "callgate-conformance-vm"
    assert module("env").inside_vm(tmp_path) is False
    marker.parent.mkdir(parents=True)
    marker.write_text("ubuntu-24.04 x86_64\n")
    assert module("env").inside_vm(tmp_path) is True


def test_ben_005_run_refuses_to_start_on_the_host(tmp_path: Path, capsys) -> None:
    # This test runs on the box host or a CI runner, never in the VM. The
    # adapter is the reference harness's, which exists and could run, so
    # only the VM check can refuse it.
    out = tmp_path / "out"
    refharness = Path(__file__).resolve().parents[1] / "refharness"
    code = cli("run", "--adapter", refharness, "--seed", "7", "--out", out)
    assert code != 0
    assert not out.exists(), "run wrote results before refusing"
    assert "/etc/callgate-conformance-vm" in capsys.readouterr().err
