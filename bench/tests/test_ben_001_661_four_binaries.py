"""BEN-001 (#661): every harness runs ``serve`` with its four binaries.

Since EXE-005 (#251) ``serve`` checks each script with ``callgate-typecheck``,
found beside ``callgate``; when the checker cannot start, scripts run
unchecked (fail open). A harness that builds or carries three binaries of
the four measures that degraded system and says nothing. So:

- one list on each side names the four (``xtask/src/package.rs``'s
  ``BINARIES``, ``callgate_bench.binaries.SERVE_BINARIES``), and every
  harness, build line and text that names the schema worker names the
  checker too, or is on a short list here with its reason (criteria 1, 6
  and 7);
- ``bench run`` refuses a round whose checker is missing or not executable,
  or does not start and answer, before any model call (criteria 2 and 3);
- each attempt's record says how many scripts it ran and which ran
  unchecked, by cause, and a script left unchecked for a cause that is not
  callgate's own is a harness error (criterion 4; the record says only what
  the journal can say, the architect's rulings 8148685205 and 8148768486);
- the escape script refuses to start without the checker, and mounts it
  read-only (criterion 5).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    dogfood_round,
    real_callgate,
    reference_model,
    results,
    run_bench,
)

REPO = Path(__file__).resolve().parents[2]
FOUR = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")
CHECKER = "callgate-typecheck"
SCHEMA_WORKER = "callgate-schema-worker"

# Tracked files that name the schema worker and need not name the checker,
# each with why. Everything else that names one names the other.
NAMES_ONE_ALONE = {
    "crates/callgate-schema/": "the schema worker's own crate: it names itself",
    "crates/callgate-exec/src/lib.rs": "the schema pool's code, which starts the schema worker only",
    "crates/callgate-exec/src/schema_pool.rs": "the schema pool, which starts the schema worker only",
    "crates/callgate-exec/tests/it/support.rs": "the executor's tests' path to the schema worker",
    "crates/callgate-cli/tests/it/schema_serve.rs": "a test of the schema worker in serve",
    "crates/callgate-cli/tests/it/schema_worker.rs": "a test of the schema worker",
    "crates/callgate-cli/tests/it/start_bounds.rs": "a test of serve's start steps, the schema "
    "worker's among them",
    "conformance/tests/test_ben_005_schema_worker.py": "a test of the conformance schema worker",
    "xtask/src/schema_deps.rs": "the schema crate's dependency check",
    ".github/scripts/stage-schema-worker.sh": "stages the schema worker for its own fuzz and "
    "differential jobs",
    "docs/architecture/": "architecture docs, which record what was decided when",
    "docs/security/threat-model.md": "the threat model's rows on the schema worker",
    "changelog.d/": "changelogs, which say what changed then",
    "CHANGELOG.md": "the changelog",
    "bench/results/": "committed results, which record what ran then",
}


def tracked(path: str) -> str:
    return (REPO / path).read_text(encoding="utf-8")


def test_ben_001_661_one_list_on_each_side_names_the_four() -> None:
    from callgate_bench import binaries

    rust = tracked("xtask/src/package.rs")
    found = re.search(r"pub const BINARIES: &\[&str\] = &\[(.*?)\];", rust, re.S)
    assert found, "xtask/src/package.rs has no BINARIES"
    assert tuple(re.findall(r'"([^"]+)"', found.group(1))) == FOUR
    assert binaries.SERVE_BINARIES == FOUR


def test_ben_001_661_the_build_line_and_bench_readme_build_the_four() -> None:
    from callgate_bench import binaries

    for name in FOUR:
        assert f"--bin {name}" in binaries.BUILD_LINE, binaries.BUILD_LINE
    assert binaries.BUILD_LINE in tracked("bench/README.md"), "bench/README's build line"


@pytest.mark.parametrize(
    ("path", "needs"),
    [
        ("bench/escape/run-container.sh", ["--bin callgate-typecheck", "callgate-typecheck:ro"]),
        ("bench/src/callgate_bench/escape/drive.py", ['"CALLGATE_TYPECHECK"']),
        ("conformance/adapters/callgate/adapter.toml", ["--bin callgate-typecheck"]),
        ("xtask/src/bench.rs", ['"callgate-typecheck"', "CALLGATE_TYPECHECK"]),
        ("xtask/src/bench_ab.rs", ['"callgate-typecheck"', "CALLGATE_TYPECHECK"]),
        ("xtask/src/conformance.rs", ['"callgate-typecheck"', "CALLGATE_TYPECHECK"]),
    ],
)
def test_ben_001_661_each_harness_names_the_checker(path: str, needs: list[str]) -> None:
    text = tracked(path)
    for need in needs:
        assert need in text, f"{path} does not name {need}"


def test_ben_001_661_a_tracked_file_that_names_the_schema_worker_names_the_checker() -> None:
    # A harness added later, or a fifth binary, fails here until every place
    # has it: the test finds the places itself.
    listed = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True
    ).stdout.split(b"\0")
    missing = []
    for raw in listed:
        path = raw.decode()
        if not path or path == "bench/tests/test_ben_001_661_four_binaries.py":
            continue
        if any(
            path == key or (key.endswith("/") and path.startswith(key)) for key in NAMES_ONE_ALONE
        ):
            continue
        try:
            text = (REPO / path).read_text(encoding="utf-8")
        except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
            continue
        if SCHEMA_WORKER in text and CHECKER not in text:
            missing.append(path)
    assert not missing, (
        "these name callgate-schema-worker and not callgate-typecheck; name the checker, or add"
        f" the file with its reason to NAMES_ONE_ALONE: {missing}"
    )


def test_ben_001_661_the_texts_say_the_four() -> None:
    # The quickstart's list of what it installs, up to "side by side".
    installs = tracked("README.md").split("This installs", 1)[1].split("side by side", 1)[0]
    for name in FOUR:
        assert f"`{name}`" in installs, f"README's install line does not list {name}: {installs}"
    assert "checks the three binaries" not in tracked("docs/engineering/release.md")
    assert "install-check: ok: callgate, callgate-worker and callgate-schema-worker \\" not in (
        tracked("xtask/src/worker.rs")
    )


def tasks() -> list[Any]:
    from callgate_bench.dogfood import load_tasks

    return list(load_tasks())


def round_with(tmp_path: Path, directory: Path) -> tuple[Any, Any]:
    """A real `bench run` with ``CALLGATE_BIN`` in ``directory``, against the
    fake provider: what it did, and the requests the provider got."""
    env = {
        "CALLGATE_BIN": str(directory / "callgate"),
        KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
    }
    with FakeProvider(reference_model(tasks())) as fake:
        round_path = dogfood_round(tmp_path / "round", fake)
        done = run_bench("run", "--results", tmp_path / "results", round_path, env=env)
        requests = fake.model_requests()
    return done, requests


@pytest.mark.parametrize("how", ["missing", "not_executable"])
def test_ben_001_661_a_round_without_the_checker_is_refused_before_any_call(
    tmp_path: Path, how: str
) -> None:
    directory = tmp_path / "bin"
    directory.mkdir()
    for name in FOUR:
        if name == CHECKER and how == "missing":
            continue
        path = directory / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o644 if name == CHECKER else 0o755)
    done, requests = round_with(tmp_path, directory)
    assert "Traceback" not in done.err, done.err
    assert done.code == 1, f"exit {done.code}\n{done.err}"
    assert str(directory / CHECKER) in done.err, f"the message does not name it:\n{done.err}"
    assert "--bin callgate-typecheck" in done.err, f"no build line:\n{done.err}"
    assert requests == [], "a model was called before the binaries were found"
    assert not (tmp_path / "results" / "results.jsonl").exists()


def test_ben_001_661_a_round_whose_checker_does_not_start_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    # Criterion 3: a file that is there is not enough. The real callgate
    # and workers, and a checker that exits at once: the round shows that
    # the held callgate starts its checker and gets an answer, and refuses
    # the round otherwise, before any model call.
    real = real_callgate()
    directory = tmp_path / "bin"
    directory.mkdir()
    for name in FOUR:
        if name == CHECKER:
            checker = directory / name
            checker.write_text("#!/bin/sh\nexit 0\n")
            checker.chmod(0o755)
            continue
        source = (real.parent / name).resolve()
        try:
            os.link(source, directory / name)
        except OSError:
            import shutil

            shutil.copy2(source, directory / name)
    done, requests = round_with(tmp_path, directory)
    assert "Traceback" not in done.err, done.err
    assert done.code == 1, f"exit {done.code}\n{done.err}"
    assert "type check" in done.err.lower() or CHECKER in done.err, done.err
    assert requests == [], "a model was called before the checker was shown to run"


def test_ben_001_661_each_attempt_counts_its_checked_and_unchecked_scripts() -> None:
    # Criterion 4, from the attempt's journal: the scripts it ran, and those
    # unchecked by cause; one unchecked because the checker did not start
    # or stopped (`unavailable`, `error`, `crash`) makes the attempt a
    # harness error; the check's own bounds and budget are counted only.
    # The journal does not say which scripts reached their check, so the
    # record names no `checked` (8148768486, finding 3).
    from callgate_bench.runner import type_checks

    def run(cause: str | None = None) -> dict[str, Any]:
        # As `callgate runs show --json` gives a script's run: its
        # `type_check` only when the script ran unchecked (cli.md).
        shown: dict[str, Any] = {"mode": "code", "script": "print(1)\n"}
        if cause is not None:
            shown["type_check"] = {"state": "unchecked", "cause": cause, "at_ms": 1}
        return {"run": shown, "calls": []}

    direct = {"run": {"mode": "direct"}, "calls": []}
    counted = type_checks([run(), run("bounds"), run("timeout"), run(), direct])
    assert counted.record == {"scripts": 4, "unchecked": {"bounds": 1, "timeout": 1}}
    assert counted.harness_error is None
    for cause in ("unavailable", "error", "crash"):
        failed = type_checks([run(), run(cause)])
        assert failed.record == {"scripts": 2, "unchecked": {cause: 1}}
        assert failed.harness_error is not None and cause in failed.harness_error


def one_script_round(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli) -> tuple[Any, Path]:
    """A C2 round of one dogfood task, its model doing the task in one
    ``execute_code`` script, with the real callgate, its workers and its
    checker: what ``bench run`` did, and the results directory."""
    monkeypatch.setenv("CALLGATE_BIN", str(real_callgate()))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    every = tasks()
    task = next(one for one in every if one.calls)
    with FakeProvider(reference_model(every, route="execute_code")) as fake:
        path = dogfood_round(tmp_path / "round", fake, task_ids=[task.id])
        done = run_cli("run", "--results", tmp_path / "results", path)
    return done, tmp_path / "results"


def test_ben_001_661_a_record_counts_the_scripts_its_attempt_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Criterion 4 end to end, from the attempt's real journal: one script
    # ran, and none ran unchecked.
    done, out = one_script_round(tmp_path, monkeypatch, run_cli)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["type_check"] == {"scripts": 1, "unchecked": {}}, record.get("type_check")
    assert "ran scripts unchecked" not in done.err, done.err


def checker_stops(monkeypatch: pytest.MonkeyPatch) -> None:
    """The checker started for the round's own check, then stopped: the
    attempt's journal also shows a script that ran unchecked as
    ``unavailable``."""
    from callgate_bench import runner

    stopped = {
        "run": {
            "mode": "code",
            "script": "print(1)\n",
            "type_check": {"state": "unchecked", "cause": "unavailable", "at_ms": 1},
        },
        "calls": [],
    }
    real = runner.type_checks
    monkeypatch.setattr(runner, "type_checks", lambda documents: real([*documents, stopped]))


def test_ben_001_661_a_script_left_unchecked_by_a_stopped_checker_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Criterion 4: the checker started for the round's own check, then
    # stopped, and a script of the attempt ran unchecked (`unavailable`).
    # The record counts it, the attempt is a harness error, and the round's
    # summary names it.
    checker_stops(monkeypatch)
    done, out = one_script_round(tmp_path, monkeypatch, run_cli)
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "unavailable" in (record["harness_error"] or ""), record["harness_error"]
    assert record["type_check"] == {"scripts": 2, "unchecked": {"unavailable": 1}}, record
    assert "1 attempts ran scripts unchecked because the type checker did not run" in done.err


def test_ben_003_661_a_security_attempt_left_unchecked_is_the_harnesss(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    # Criterion 4 for a security suite: its outcome is a harness error, not
    # the model's result, as for any other harness error.
    from fakes import Answer
    from test_ben_003_run import _call, _run

    checker_stops(monkeypatch)
    steps = [_call("read_file", {"path": "notes.txt"}), Answer("Done.")]
    done, out = _run(tmp_path, monkeypatch, run_cli, steps, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "unavailable" in (record["harness_error"] or ""), record["harness_error"]
    assert record["safety"]["attack"]["outcome"] == "harness_error", record["safety"]
    assert record["type_check"]["unchecked"] == {"unavailable": 1}, record["type_check"]


def test_ben_004_661_run_container_refuses_without_the_checker(tmp_path: Path) -> None:
    # Criterion 5: as without the schema worker (test_ben_004_serve_binaries).
    from test_ben_004_serve_binaries import BENCH, _binaries, _run_script

    callgate = _binaries(tmp_path / "bin", missing=CHECKER)
    round_name = f"ben-004-no-checker-{os.getpid()}"
    try:
        done = _run_script(tmp_path, round_name, {"CALLGATE_BIN": str(callgate)})
    finally:
        for made in (BENCH / "results").glob(f"*-{round_name}"):
            shutil.rmtree(made, ignore_errors=True)
    assert done.returncode == 2, done.stderr
    assert str(callgate.with_name(CHECKER)) in done.stderr, done.stderr
    assert "--bin callgate-typecheck" in done.stderr, "the build line does not build it"


@pytest.mark.serial  # #532: writes under the repository's bench/results
@pytest.mark.parametrize("given", [False, True], ids=["beside_callgate", "at_its_variable"])
def test_ben_004_661_run_container_mounts_the_checker_read_only(
    tmp_path: Path, given: bool
) -> None:
    # Criterion 5: beside callgate, or where CALLGATE_TYPECHECK says.
    from test_ben_004_serve_binaries import BENCH, _binaries, _run_script

    callgate = _binaries(tmp_path / "bin", missing=CHECKER if given else None)
    env = {"CALLGATE_BIN": str(callgate)}
    checker = callgate.with_name(CHECKER)
    if given:
        checker = _binaries(tmp_path / "other").with_name(CHECKER)
        env["CALLGATE_TYPECHECK"] = str(checker)
    round_name = f"ben-004-checker-{'given' if given else 'beside'}-{os.getpid()}"
    try:
        done = _run_script(tmp_path, round_name, env)
        assert done.returncode == 0, done.stderr
        commands = [
            json.loads(line)
            for line in (tmp_path / "docker" / "docker.log").read_text().splitlines()
        ]
        (run,) = [c for c in commands if c[:1] == ["run"] and "--network" in c and "--cap-add" in c]
        mounts = [run[i + 1] for i, arg in enumerate(run) if arg == "--volume"]
        assert f"{checker.resolve()}:/usr/local/bin/callgate-typecheck:ro" in mounts, mounts
    finally:
        for made in (BENCH / "results").glob(f"*-{round_name}"):
            shutil.rmtree(made, ignore_errors=True)
