"""EXE-005, criterion 5 (#251; the architect's ruling 8032422003 on it): the
dogfood corpus passes the type check.

Each task of ``tasks.toml`` becomes one script, made by ``corpus_script`` when
the test runs, which makes the task's reference calls in order. The scripts
run through a real ``callgate serve`` from ``CALLGATE_BIN`` against the
dogfood fixture servers as they are served, every call allowed, so each is
checked against the servers' real schemas, not a copy. None may be a
``type_error``, each must run without an error, and the journal must show
that every one was checked: a script the check skipped (no
``callgate-typecheck`` beside the binary, a crash, a timeout) would
otherwise pass without being read.

The model-written scripts of the next paid routing round join the corpus in
#471. The Phase 1 end-to-end scripts are checked in the Rust suite
(``crates/callgate-cli/tests/it/corpus.rs``).
"""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from fakes import _session, identifier, real_callgate

from callgate_bench import runner
from callgate_bench.dogfood import load_tasks

TASKS_TOML = Path(runner.__file__).resolve().parent / "dogfood" / "tasks.toml"

# In a multi task, a later call takes a string argument from what an earlier
# call returned, when one holds it, as a model's script does.
HELD = '''def held(result, value):
    """The leaf of `result` equal to `value`, or None."""
    if result == value:
        return result
    if isinstance(result, dict):
        result = list(result.values())
    if isinstance(result, list):
        for item in result:
            found = held(item, value)
            if found is not None:
                return found
    return None

'''


def corpus_script(task: Any) -> str:
    """The corpus script of ``task``: its reference calls in order, through
    the script stubs, each result bound to ``r1``, ``r2``, ...

    A single task's call takes its arguments as written. In a multi task, each
    string argument of a later call is taken from the earlier results with
    ``held``, falling back to the reference value, so the script passes
    values that are not literals, as model-written scripts do (A1 of the
    architect's review of #251). The same task always gives the same script.
    """
    multi = task.kind == "multi"
    lines = [HELD] if multi else []
    for n, call in enumerate(task.calls, 1):
        server, tool = call["tool"].split(".", 1)
        earlier = ", ".join(f"r{m}" for m in range(1, n))
        parts = []
        for key, value in call["arguments"].items():
            if multi and n > 1 and isinstance(value, str):
                parts.append(f"{key}=held([{earlier}], {value!r}) or {value!r}")
            else:
                parts.append(f"{key}={value!r}")
        lines.append(f"r{n} = {identifier(server)}.{identifier(tool)}({', '.join(parts)})")
    lines.append("print('done')")
    return "\n".join(lines) + "\n"


def callgate(binary: Path, directory: Path, *args: str) -> str:
    """``callgate <args>`` in ``directory``, as the bench starts it; its stdout."""
    done = subprocess.run(
        [str(binary), *args],
        cwd=directory,
        env=runner.callgate_environment(directory),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, f"callgate {' '.join(args)}: {done.stderr}"
    return done.stdout


@pytest.mark.serial  # #532: holds a time bound
def test_exe_005_every_dogfood_task_script_passes_the_type_check(tmp_path: Path) -> None:
    binary = real_callgate()
    tasks = load_tasks()
    # Counted from the file itself: an empty or shorter corpus fails.
    in_file = TASKS_TOML.read_text(encoding="utf-8").splitlines().count("[[task]]")
    scripts = [(task.id, corpus_script(task)) for task in tasks]
    assert len(scripts) == len(tasks) == in_file > 0, (len(scripts), len(tasks), in_file)

    config, _ = runner.callgate_config(tmp_path, "C2")
    for args in (("tools", "list"), ("tools", "accept", "--all")):
        callgate(binary, tmp_path, *args, "--json", "--config", str(config))
    session = _session(
        [str(binary), "serve", "--stdio", "--config", str(config)],
        [("execute_code", {"code": script}) for _, script in scripts],
        runner.callgate_environment(tmp_path),
    )
    answers = asyncio.run(asyncio.wait_for(session, timeout=600))["answers"]
    assert len(answers) == len(scripts)

    refused = []
    for (task_id, script), answer in zip(scripts, answers, strict=True):
        if (answer.get("structuredContent") or {}).get("code") == "type_error":
            text = "".join(block.get("text", "") for block in answer.get("content", []))
            refused.append(f"{task_id}:\n{script}=> {text}")
    assert not refused, "false refusals:\n\n" + "\n\n".join(refused)

    # Each script ran to its end without an error (`isError` false): one
    # that failed for any other reason is no `type_error` either (the delta
    # read of #251).
    failed = []
    for (task_id, script), answer in zip(scripts, answers, strict=True):
        if answer.get("isError"):
            text = "".join(block.get("text", "") for block in answer.get("content", []))
            failed.append(f"{task_id}:\n{script}=> {text}")
    assert not failed, "scripts that failed:\n\n" + "\n\n".join(failed)

    # Every script was read by the checker: a run left unchecked has a
    # `type_check` record with its cause (`runs show --json`).
    store = f"sqlite:{tmp_path / 'journal.db'}"
    listed = json.loads(
        callgate(binary, tmp_path, "runs", "list", "--json", "--limit", "10000", "--store", store)
    )
    runs = [run["id"] for run in listed["runs"]]
    assert len(runs) == len(scripts), listed
    unchecked = []
    for run_id in runs:
        shown = json.loads(
            callgate(binary, tmp_path, "runs", "show", run_id, "--json", "--store", store)
        )
        if "type_check" in shown["run"]:
            unchecked.append(f"{run_id}: {shown['run']['type_check']}")
    assert not unchecked, "scripts the type check skipped:\n" + "\n".join(unchecked)
