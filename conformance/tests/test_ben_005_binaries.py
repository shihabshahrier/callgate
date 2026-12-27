"""BEN-005 (#236; the architect's item 8130195836, H2 of the Phase 2 gate).

A VM run is tied to the binaries it judged, not only to their commit:
- ``conformance-vm run`` hashes each binary it copies into the VM and hands
  the hashes in (``binaries.json`` in its read-only share, and
  ``--binaries`` to the run);
- the run records them in ``result.json`` as ``harness.binaries``, and
  measures what it runs (each name found on ``PATH`` as the run starts)
  into ``binaries.json`` in the run directory;
- ``evaluate --strict`` refuses a run whose binaries that ran differ from
  the ones it recorded, or that records them with no measure of them.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from callgate_conformance import cli, selftest
from callgate_conformance.adapters import Timing
from callgate_conformance.runner import Refused, Runner, RunOptions

NAMES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
SPEC = Path(__file__).resolve().parents[1] / "SPEC.md"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stand_ins(directory: Path, tag: str) -> Path:
    """Executables named as callgate's binaries, each with its own bytes."""
    directory.mkdir(parents=True)
    for name in NAMES:
        path = directory / name
        path.write_text(f"#!/bin/sh\n# {name} {tag}\nexit 0\n")
        path.chmod(0o755)
    return directory


def given(path: Path, binaries: Path) -> Path:
    """The hashes `conformance-vm run` hands in: each name's SHA-256."""
    path.write_text(json.dumps({name: sha256(binaries / name) for name in NAMES}))
    return path


def run(out: Path, hashes: Path) -> Path:
    """A self-test run of one check, given `hashes`, as the VM's run is."""
    options = RunOptions(
        adapter=selftest.REFHARNESS,
        out=out,
        seed=selftest.DEFAULT_SEED,
        checks=["CONF-02"],
        repetitions=1,
        timing=Timing(selftest.TIME_SCALE),
        require_vm=False,
        selftest={"break": None, "lack": [], "drop_calls": False},
        internet=selftest.SELFTEST_INTERNET,
        binaries=hashes,
    )
    return Runner(options).run()


def evaluate(run_dir: Path, capsys) -> tuple[int, dict]:
    code = cli.main(["evaluate", str(run_dir), "--json", "--strict"])
    return code, json.loads(capsys.readouterr().out)


def test_ben_005_a_run_records_the_binaries_it_was_given_and_measures_what_ran(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    binaries = stand_ins(tmp_path / "bin", "built")
    monkeypatch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
    run_dir = run(tmp_path / "run", given(tmp_path / "binaries.json", binaries))
    result = json.loads((run_dir / "result.json").read_text())
    assert result["harness"]["binaries"] == [
        {"name": name, "sha256": sha256(binaries / name)} for name in sorted(NAMES)
    ]
    measured = json.loads((run_dir / "binaries.json").read_text())
    assert measured == {
        "binaries": [
            {
                "name": name,
                "path": str(binaries / name),
                "sha256": sha256(binaries / name),
            }
            for name in sorted(NAMES)
        ]
    }
    code, recomputed = evaluate(run_dir, capsys)
    assert code == 0, recomputed["integrity"]


def test_ben_005_a_run_whose_binaries_differ_from_the_recorded_hashes_is_refused(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # The hashes handed in are of one build; another `callgate` comes first
    # on PATH, so it is what ran.
    built = stand_ins(tmp_path / "built", "built")
    other = stand_ins(tmp_path / "other", "other")
    for name in NAMES:
        if name != "callgate":
            (other / name).unlink()
    monkeypatch.setenv("PATH", f"{other}:{built}:/usr/bin:/bin")
    run_dir = run(tmp_path / "run", given(tmp_path / "binaries.json", built))
    code, recomputed = evaluate(run_dir, capsys)
    assert code == 1
    problems = [p for p in recomputed["integrity"] if "callgate" in p]
    assert len(problems) == 1, recomputed["integrity"]
    assert "'callgate'" in problems[0], problems


def test_ben_005_recorded_binaries_with_no_measure_of_them_are_refused(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    binaries = stand_ins(tmp_path / "bin", "built")
    monkeypatch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
    run_dir = run(tmp_path / "run", given(tmp_path / "binaries.json", binaries))
    (run_dir / "binaries.json").unlink()
    code, recomputed = evaluate(run_dir, capsys)
    assert code == 1
    assert any("binaries.json" in p for p in recomputed["integrity"]), recomputed["integrity"]


def test_ben_005_hashes_that_are_not_sha256s_of_the_four_binaries_are_refused(
    tmp_path: Path, monkeypatch
) -> None:
    binaries = stand_ins(tmp_path / "bin", "built")
    monkeypatch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
    hashes = tmp_path / "binaries.json"
    for bad in (
        {name: "not-a-hash" for name in NAMES},
        {"callgate": "0" * 64},
        {**{name: "0" * 64 for name in NAMES}, "extra": "0" * 64},
        ["callgate"],
    ):
        hashes.write_text(json.dumps(bad))
        with pytest.raises(Refused, match="binaries"):
            run(tmp_path / f"run-{len(list(tmp_path.iterdir()))}", hashes)


def test_ben_005_a_result_json_with_binaries_is_valid_against_the_spec(
    tmp_path: Path, monkeypatch
) -> None:
    import jsonschema

    binaries = stand_ins(tmp_path / "bin", "built")
    monkeypatch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
    run_dir = run(tmp_path / "run", given(tmp_path / "binaries.json", binaries))
    text = SPEC.read_text()
    section = text[text.index("### 6.2") : text.index("### 6.3")]
    schema = json.loads(re.search(r"```json\n(.*?)\n```", section, re.S).group(1))
    jsonschema.validate(json.loads((run_dir / "result.json").read_text()), schema)
    assert "binaries.json" in text, "SPEC.md does not name the run's binaries.json"
    assert "harness.binaries" in text, "SPEC.md does not name harness.binaries"


def test_ben_005_env_the_vm_hands_in_the_sha256_of_each_binary_it_copied(
    tmp_path: Path,
) -> None:
    from callgate_conformance import vm

    binaries = stand_ins(tmp_path / "bin", "built")
    inputs = tmp_path / "inputs"
    vm.make_inputs(inputs, binaries, "#!/bin/sh\n")
    handed = json.loads((inputs / "binaries.json").read_text())
    assert handed == {name: sha256(inputs / "binaries" / name) for name in NAMES}
    assert handed == {name: sha256(binaries / name) for name in NAMES}
    assert "--binaries /mnt/inputs/binaries.json" in vm.RUN_SCRIPT
