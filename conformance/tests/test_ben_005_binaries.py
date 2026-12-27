"""BEN-005 (#236; the architect's item 8130195836, H2 of the Phase 2 gate).

A VM run is tied to the binaries it judged, not only to their commit:
- ``conformance-vm run`` hashes each binary it copies into the VM and hands
  the hashes in (``binaries.json`` in its read-only share, and
  ``--binaries`` to the run);
- the run records them in ``result.json`` as ``harness.binaries``, and,
  before it writes anything, measures what it will run, found as it finds
  it (the adapter's ``callgate``, by its option, else ``CALLGATE_BIN``,
  else ``PATH``; the other three beside it), into ``binaries.json`` in the
  run directory; it is refused when a worker variable is set or one of
  the four is missing;
- ``evaluate --strict`` refuses a run whose ``harness.binaries`` is not
  exactly the four, once each, each with a digest, or has no measure, or
  whose binaries that ran differ from the ones it recorded.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from callgate_conformance import cli, selftest
from callgate_conformance.adapters import Timing
from callgate_conformance.runner import Refused, Runner, RunOptions

NAMES = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
#: The variables that name a binary the run would run (the adapter's
#: `CALLGATE_BIN`; callgate's own for its workers and type checker).
VARIABLES = ("CALLGATE_BIN", "CALLGATE_WORKER", "CALLGATE_SCHEMA_WORKER", "CALLGATE_TYPECHECK")


@pytest.fixture(autouse=True)
def no_named_binaries(monkeypatch) -> None:
    """Each test starts with none of the variables that name a binary set,
    whatever the shell that runs the suite has (#236, finding 1 of the
    architect's 8132524124)."""
    for variable in VARIABLES:
        monkeypatch.delenv(variable, raising=False)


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
    # The hashes handed in are of one build; another build, the same but
    # for its `callgate`, comes first on PATH, so it is what runs: callgate
    # starts the other three from its own directory.
    built = stand_ins(tmp_path / "built", "built")
    other = stand_ins(tmp_path / "other", "other")
    for name in NAMES:
        if name != "callgate":
            shutil.copy2(built / name, other / name)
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


# --- finding 1 of the architect's 8132524124: what the run runs, found as it finds it ----------


def test_ben_005_callgate_bin_names_another_build_than_the_one_first_on_path(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    # The adapter runs the `callgate` that CALLGATE_BIN names, before any on
    # PATH, and callgate starts the other three from its own directory. So
    # that build is what the run measures, and it is not the one recorded.
    built = stand_ins(tmp_path / "built", "built")
    other = stand_ins(tmp_path / "other", "other")
    monkeypatch.setenv("PATH", f"{built}:/usr/bin:/bin")
    monkeypatch.setenv("CALLGATE_BIN", str(other / "callgate"))
    run_dir = run(tmp_path / "run", given(tmp_path / "binaries.json", built))
    measured = json.loads((run_dir / "binaries.json").read_text())["binaries"]
    assert {entry["path"] for entry in measured} == {str(other / name) for name in NAMES}
    code, recomputed = evaluate(run_dir, capsys)
    assert code == 1
    assert any("'callgate'" in p for p in recomputed["integrity"]), recomputed["integrity"]


@pytest.mark.parametrize(
    ("variable", "name"),
    [
        ("CALLGATE_WORKER", "callgate-worker"),
        ("CALLGATE_SCHEMA_WORKER", "callgate-schema-worker"),
        ("CALLGATE_TYPECHECK", "callgate-typecheck"),
    ],
)
def test_ben_005_a_binary_named_by_its_variable_is_refused(
    tmp_path: Path, monkeypatch, variable: str, name: str
) -> None:
    # With one of these set, callgate runs the file it names, not the one
    # beside it that would be measured: the run is refused before it writes
    # anything.
    built = stand_ins(tmp_path / "built", "built")
    other = stand_ins(tmp_path / "other", "other")
    monkeypatch.setenv("PATH", f"{built}:/usr/bin:/bin")
    monkeypatch.setenv(variable, str(other / name))
    with pytest.raises(Refused, match=variable):
        run(tmp_path / "run", given(tmp_path / "binaries.json", built))
    assert not (tmp_path / "run").exists()


def test_ben_005_a_callgate_without_its_three_beside_it_is_refused(
    tmp_path: Path, monkeypatch
) -> None:
    # callgate starts the other three from its own directory: a run whose
    # callgate has not all three beside it cannot say what will run.
    built = stand_ins(tmp_path / "built", "built")
    (built / "callgate-typecheck").unlink()
    monkeypatch.setenv("PATH", f"{built}:/usr/bin:/bin")
    hashes = tmp_path / "binaries.json"
    hashes.write_text(json.dumps({name: "0" * 64 for name in NAMES}))
    with pytest.raises(Refused, match="callgate-typecheck"):
        run(tmp_path / "run", hashes)
    assert not (tmp_path / "run").exists()


# --- finding 2: evaluate --strict holds harness.binaries to exactly the four ---------------------


@pytest.fixture(scope="module")
def intact(tmp_path_factory) -> Path:
    """One run given the hashes of the binaries it ran, which evaluates
    strictly."""
    base = tmp_path_factory.mktemp("binaries")
    binaries = stand_ins(base / "bin", "built")
    with pytest.MonkeyPatch.context() as patch:
        for variable in VARIABLES:
            patch.delenv(variable, raising=False)
        patch.setenv("PATH", f"{binaries}:/usr/bin:/bin")
        return run(base / "run", given(base / "binaries.json", binaries))


def edit(run_dir: Path, name: str, change) -> None:
    path = run_dir / name
    value = json.loads(path.read_text())
    change(value)
    path.write_text(json.dumps(value))


def drop_digest(result: dict) -> None:
    del result["harness"]["binaries"][0]["sha256"]


def same_non_digest(result: dict) -> None:
    result["harness"]["binaries"][0]["sha256"] = "not-a-digest"


def same_non_digest_measured(measured: dict) -> None:
    measured["binaries"][0]["sha256"] = "not-a-digest"


def null_measure(measured: dict) -> None:
    measured["binaries"][0]["path"] = None
    measured["binaries"][0]["sha256"] = None


@pytest.mark.parametrize(
    ("case", "result_change", "measure_change"),
    [
        ("an empty list", lambda r: r["harness"].update(binaries=[]), None),
        ("three names", lambda r: r["harness"]["binaries"].pop(), None),
        (
            "a name twice",
            lambda r: r["harness"]["binaries"].append(dict(r["harness"]["binaries"][0])),
            None,
        ),
        ("an entry with no digest, for a binary not found", drop_digest, null_measure),
        ("a binary the run did not find", None, null_measure),
        (
            "a value that is no digest, the same in both files",
            same_non_digest,
            same_non_digest_measured,
        ),
    ],
)
def test_ben_005_strict_evaluation_holds_harness_binaries_to_exactly_the_four(
    intact: Path, tmp_path: Path, capsys, case: str, result_change, measure_change
) -> None:
    run_dir = tmp_path / "run"
    shutil.copytree(intact, run_dir)
    if result_change:
        edit(run_dir, "result.json", result_change)
    if measure_change:
        edit(run_dir, "binaries.json", measure_change)
    code, recomputed = evaluate(run_dir, capsys)
    assert code == 1, case
    assert any("binar" in p for p in recomputed["integrity"]), (case, recomputed["integrity"])
