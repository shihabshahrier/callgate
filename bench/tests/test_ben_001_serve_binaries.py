"""BEN-001 (#420): the binaries ``callgate serve`` needs, in one place.

Since #372, ``serve`` does not start without ``callgate-schema-worker``
beside the ``callgate`` executable (or at ``CALLGATE_SCHEMA_WORKER``;
cli.md). The bench:

- names the binaries ``serve`` needs in one list,
  ``callgate_bench.binaries.SERVE_BINARIES``: ``callgate``,
  ``callgate-worker`` and ``callgate-schema-worker``, with one build line
  that builds all three (criterion 1);
- refuses a real ``bench run`` whose ``CALLGATE_BIN`` has one of them
  missing beside it, or not executable, before any model call, naming the
  file and the build line (criterion 2);
- starts ``serve`` with an environment of its own, so
  ``CALLGATE_SCHEMA_WORKER`` from the caller never reaches it, and the file
  beside ``CALLGATE_BIN`` is the one that runs (criterion 2).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    reference_model,
    run_bench,
    starts,
)

# The four `serve` runs, the type checker since #661.
SERVE = ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck")


def tasks() -> list[Any]:
    from callgate_bench.dogfood import load_tasks

    return list(load_tasks())


def test_ben_001_the_bench_names_the_binaries_serve_needs_in_one_list() -> None:
    from callgate_bench import binaries

    assert binaries.SERVE_BINARIES == SERVE
    for name in SERVE:
        assert f"--bin {name}" in binaries.BUILD_LINE, binaries.BUILD_LINE
    assert "-p callgate-schema" in binaries.BUILD_LINE, binaries.BUILD_LINE


@pytest.mark.parametrize("binary", ["callgate-worker", "callgate-schema-worker"])
@pytest.mark.parametrize("how", ["missing", "not_executable"])
def test_ben_001_a_round_without_a_binary_serve_needs_is_refused_before_any_call(
    tmp_path: Path, binary: str, how: str
) -> None:
    directory = tmp_path / "bin"
    directory.mkdir()
    for name in SERVE:
        if name == binary and how == "missing":
            continue
        path = directory / name
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o644 if name == binary else 0o755)
    env = {
        "CALLGATE_BIN": str(directory / "callgate"),
        KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
    }
    with FakeProvider(reference_model(tasks())) as fake:
        round_path = dogfood_round(tmp_path / "round", fake)
        done = run_bench("run", "--results", tmp_path / "results", round_path, env=env)
    assert "Traceback" not in done.err, done.err
    assert done.code == 1, f"exit {done.code}\n{done.err}"
    assert str(directory / binary) in done.err, f"the message does not name it:\n{done.err}"
    assert "--bin callgate-schema-worker" in done.err, f"no build line:\n{done.err}"
    assert fake.model_requests() == [], "a model was called before the binaries were found"
    assert not (tmp_path / "results" / "results.jsonl").exists()


def test_ben_001_callgate_schema_worker_from_the_caller_never_reaches_serve(
    tmp_path: Path,
) -> None:
    # The file beside `CALLGATE_BIN` is the one that runs: `serve` gets an
    # environment of the harness's own, without the caller's
    # `CALLGATE_SCHEMA_WORKER`.
    wrapper, log = callgate_wrapper(tmp_path / "bin", real_callgate())
    env = {
        "CALLGATE_BIN": str(wrapper),
        "CALLGATE_SCHEMA_WORKER": "/nonexistent/callgate-schema-worker",
        KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC],
    }
    with FakeProvider(reference_model(tasks()[:1])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[tasks()[0].id])
        done = run_bench("run", "--results", tmp_path / "results", round_path, env=env)
    assert done.code == 0, done.err
    started = starts(log)
    assert any("serve" in start["argv"] for start in started), started
    leaked = [start["argv"] for start in started if "CALLGATE_SCHEMA_WORKER" in start["env"]]
    assert leaked == [], f"the caller's CALLGATE_SCHEMA_WORKER reached callgate: {leaked}"
