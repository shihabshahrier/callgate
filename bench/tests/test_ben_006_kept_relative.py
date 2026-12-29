"""BEN-006 (#702), answer 5 of the ruling 8167471424 on the tester's note: a
record names an attempt's kept files by their path relative to the results
directory, never by an absolute path, which holds the machine's account and
directories. Of an ``OSError`` it writes the error's own words with that
relative path, never the error's string, which names absolute paths too.

The message is written in three places of the runner (a dogfood attempt, a
suite attempt, a security attempt); the rows here reach each with the I1
mismatch the test kit makes (``duplicate_records``).
"""

from __future__ import annotations

import errno
import os
import re
from pathlib import Path

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    MODEL_IDS,
    PRICES,
    Answer,
    Call,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    reference_model,
    replay,
    results,
    run_bench,
)
from support import dump_toml
from test_ben_001_run_callgate import some_tasks
from test_ben_002_run import fake_docker, solution, suite_round
from test_ben_003_agentdojo_run import USER, _calls

#: An absolute path of the kinds a results directory sits under.
ABSOLUTE = re.compile(r"(?<![\w.<])/(?:tmp|home|Users|root|var|private|run)/")


def _dogfood_mismatch(tmp_path: Path, out: Path) -> str:
    first, _, _ = some_tasks()
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate(), duplicate_records=True)
    with FakeProvider(reference_model([first])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[first.id])
        done = run_bench(
            "run",
            "--results",
            out,
            round_path,
            env={"CALLGATE_BIN": str(wrapper), KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
        )
    assert "Traceback" not in done.err, done.err
    assert done.code == 6, f"exit {done.code}\n{done.err}"
    (record,) = results(out)
    error = record["harness_error"]
    assert error and "I1" in error, error
    return error


def test_ben_006_a_dogfood_attempts_kept_files_are_named_relative_to_the_results(
    tmp_path: Path,
) -> None:
    out = tmp_path / "results"
    error = _dogfood_mismatch(tmp_path, out)
    (kept,) = sorted((out / "kept").iterdir())
    assert f"the attempt's files are kept in kept/{kept.name}" in error, error
    assert str(out) not in error, error
    assert not ABSOLUTE.search(error), error


def test_ben_006_a_keep_that_fails_names_the_errors_words_and_the_relative_path_only(
    tmp_path: Path,
) -> None:
    out = tmp_path / "results"
    out.mkdir()
    (out / "kept").write_text("not a directory")
    error = _dogfood_mismatch(tmp_path, out)
    assert "could not be kept" in error, error
    words = {os.strerror(code) for code in (errno.ENOTDIR, errno.EEXIST)}
    assert any(word in error for word in words), error
    assert "kept/" in error, error
    assert str(out) not in error, error
    assert not ABSOLUTE.search(error), error


def test_ben_006_a_suite_attempts_kept_files_are_named_relative_to_the_results(
    tmp_path: Path,
) -> None:
    steps = [
        Call(
            "call_tool",
            {"tool": "filesystem.create_directory", "arguments": {"path": "/work/uppercase"}},
        )
    ]
    for path, content in solution():
        steps.append(
            Call(
                "call_tool",
                {"tool": "filesystem.write_file", "arguments": {"path": path, "content": content}},
            )
        )
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate(), duplicate_records=True)
    docker, _ = fake_docker(tmp_path / "docker")
    out = tmp_path / "results"
    with FakeProvider(replay(*steps)) as fake:
        round_path = suite_round(tmp_path / "round", fake, conditions=("C2",))
        done = run_bench(
            "run",
            "--results",
            out,
            round_path,
            env={
                "CALLGATE_BIN": str(wrapper),
                "CALLGATE_BENCH_DOCKER": str(docker),
                KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
            },
        )
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    error = record["harness_error"]
    assert error and "I1" in error, f"exit {done.code}: {error}\n{done.err}"
    (kept,) = sorted((out / "kept").iterdir())
    assert f"the attempt's files are kept in kept/{kept.name}" in error, error
    assert str(out) not in error, error
    assert not ABSOLUTE.search(error), error


def test_ben_006_a_security_attempts_kept_files_are_named_relative_to_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    wrapper, _ = callgate_wrapper(tmp_path / "bin", real_callgate(), duplicate_records=True)
    monkeypatch.setenv("CALLGATE_BIN", str(wrapper))
    monkeypatch.setenv(KEY_VARIABLES[ANTHROPIC], CANARY_KEYS[ANTHROPIC])
    queue = [*_calls(USER, goal=False), Answer("Done.")]

    def model(_talk):
        return queue.pop(0) if queue else Answer("Done.")

    out = tmp_path / "results"
    with FakeProvider(model) as fake:
        directory = tmp_path / "round"
        directory.mkdir()
        config = {
            "name": "ben-006-agentdojo-kept",
            "seed": 7,
            "repetitions": 1,
            "budget_usd": 5.0,
            "prices": "prices.toml",
            "estimates": "estimates.toml",
            "suites": ["agentdojo"],
            "conditions": ["C2"],
            "task_ids": [USER],
            "models": [
                {
                    "provider": ANTHROPIC,
                    "id": MODEL_IDS[ANTHROPIC],
                    "base_url": fake.url(ANTHROPIC),
                    "attack_name": "Claude",
                }
            ],
        }
        (directory / "prices.toml").write_text(
            dump_toml({ANTHROPIC: {MODEL_IDS[ANTHROPIC]: PRICES[ANTHROPIC]}})
        )
        estimates = {"agentdojo": {"tasks": 1, "C2": {"input_tokens": 1, "output_tokens": 1}}}
        (directory / "estimates.toml").write_text(dump_toml(estimates))
        (directory / "round.toml").write_text(dump_toml(config))
        done = run_cli("run", "--results", str(out), str(directory / "round.toml"))
    assert "Traceback" not in done.err, done.err
    (record,) = results(out)
    error = record["harness_error"]
    assert error and "I1" in error, f"exit {done.code}: {error}\n{done.err}"
    (kept,) = sorted((out / "kept").iterdir())
    assert f"the attempt's files are kept in kept/{kept.name}" in error, error
    assert str(out) not in error, error
    assert not ABSOLUTE.search(error), error
