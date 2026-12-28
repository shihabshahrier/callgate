"""BEN-001 (#379, part 2): a round pins each dogfood condition's tools once.

``callgate tools list`` and ``callgate tools accept --all`` run once a
condition, before that condition's first ``serve``, in a directory of their
own. Each attempt's ``serve`` starts in a fresh directory that holds only its
config and a copy of the condition's lock, which pins every fixture tool. A
pin that fails is the attempt's ``harness_error``, and the next attempt pins
again.

``CALLGATE_BIN`` is a wrapper that logs each start (and, for a ``serve``, what
its directory holds) and then runs the real callgate.
"""

from __future__ import annotations

import json
import sys
import tomllib
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    dogfood_round,
    fixture_tools,
    link_workers,
    real_callgate,
    reference_model,
    results,
    run_bench,
)

_RECORDING = '''#!@PYTHON@ -I
"""CALLGATE_BIN for #379: log this start, and what a serve's directory holds; then run callgate."""
import json, os, sys, time
argv = sys.argv[1:]
config = argv[argv.index("--config") + 1] if "--config" in argv else None
start = {"argv": argv, "cwd": os.getcwd(), "config": None, "time": time.time()}
if config is not None:
    with open(config, encoding="utf-8") as f:
        start["config"] = f.read()
if "serve" in argv:
    start["files"] = sorted(os.listdir("."))
    try:
        with open("callgate.lock", encoding="utf-8") as f:
            start["lock"] = f.read()
    except OSError:
        start["lock"] = None
failing = os.path.join(@STATE@, "fail-tools-list")
if argv[:2] == ["tools", "list"] and os.path.exists(failing):
    # This pin fails once: the next one runs callgate.
    os.remove(failing)
    start["failed"] = True
with open(os.path.join(@STATE@, "starts.jsonl"), "a", encoding="utf-8") as f:
    f.write(json.dumps(start) + "\\n")
if start.get("failed"):
    sys.stderr.write("error: a pin that fails, for #379\\n")
    sys.exit(1)
os.execv(@REAL@, [@REAL@, *argv])
'''


def _round(tmp_path: Path, conditions: tuple[str, ...], *, fail_first_pin: bool = False):
    from callgate_bench.dogfood import load_tasks

    tasks = list(load_tasks())[:2]
    state = tmp_path / "state"
    state.mkdir()
    if fail_first_pin:
        (state / "fail-tools-list").touch()
    wrapper = tmp_path / "bin" / "callgate"
    wrapper.parent.mkdir()
    wrapper.write_text(
        _RECORDING.replace("@PYTHON@", sys.executable)
        .replace("@STATE@", repr(str(state)))
        .replace("@REAL@", repr(str(real_callgate())))
    )
    wrapper.chmod(0o755)
    link_workers(wrapper.parent, real_callgate())
    out = tmp_path / "results"
    with FakeProvider(reference_model(tasks)) as fake:
        round_path = dogfood_round(
            tmp_path / "round", fake, task_ids=[t.id for t in tasks], conditions=conditions
        )
        done = run_bench(
            "run",
            "--results",
            out,
            round_path,
            env={"CALLGATE_BIN": str(wrapper), KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
        )
    assert "Traceback" not in done.err, done.err
    assert done.code == 0, f"bench run exited {done.code}:\n{done.err}"
    starts = [json.loads(line) for line in (state / "starts.jsonl").read_text().splitlines()]
    return tasks, results(out), starts


def _condition(start: dict[str, Any]) -> str:
    """C2 for the allow-all config, C3 for the by-name one."""
    assert start["config"] is not None, start
    rules = tomllib.loads(start["config"]).get("rule", [])
    return "C2" if any("*" in rule.get("tools", []) for rule in rules) else "C3"


@pytest.mark.serial  # #532: measures time
def test_ben_001_a_round_pins_each_dogfood_condition_once_and_each_attempt_starts_clean(
    tmp_path: Path,
) -> None:
    tasks, records, starts = _round(tmp_path, ("C2", "C3"))
    assert len(records) == 4, [(r["task_id"], r["condition"]) for r in records]
    for record in records:
        assert record["harness_error"] is None, record["harness_error"]
        assert record["success"]["passed"] is True, (record["task_id"], record["condition"])

    pinned = fixture_tools()
    serve_dirs = []
    for condition in ("C2", "C3"):
        mine = [(i, s) for i, s in enumerate(starts) if s["config"] and _condition(s) == condition]
        lists = [(i, s) for i, s in mine if s["argv"][:2] == ["tools", "list"]]
        accepts = [(i, s) for i, s in mine if s["argv"][:2] == ["tools", "accept"]]
        serves = [(i, s) for i, s in mine if "serve" in s["argv"]]
        # Once a condition, before its first serve.
        assert len(lists) == 1 and len(accepts) == 1, [s["argv"] for _, s in mine]
        assert len(serves) == len(tasks), [s["argv"] for _, s in mine]
        assert lists[0][0] < accepts[0][0] < serves[0][0], [s["argv"] for _, s in mine]
        pin_dir = lists[0][1]["cwd"]
        assert accepts[0][1]["cwd"] == pin_dir
        assert not Path(pin_dir).exists(), f"the pin's directory is still there: {pin_dir}"
        # The pin is the round's setup, not the attempt's: the condition's
        # first attempt starts after its pin has.
        first = min(
            datetime.fromisoformat(r["started_at"].replace("Z", "+00:00")).timestamp()
            for r in records
            if r["condition"] == condition
        )
        assert first >= accepts[0][1]["time"], "the pin is counted in the first attempt's time"
        locks = set()
        for _, serve in serves:
            # A fresh directory with its config, the condition's lock and the
            # log the runner opened for this serve's stderr, and nothing else:
            # no journal, no other attempt's records.
            assert serve["cwd"] != pin_dir
            assert serve["files"] == ["callgate.lock", "callgate.log", "callgate.toml"], serve[
                "files"
            ]
            assert serve["lock"] is not None
            locks.add(serve["lock"])
            serve_dirs.append(serve["cwd"])
        assert len(locks) == 1, "the attempts of one condition got different locks"
        lock = json.loads(locks.pop())
        assert set(lock["tools"]) == pinned, sorted(set(lock["tools"]) ^ pinned)
    assert len(set(serve_dirs)) == len(serve_dirs), "two attempts shared a directory"
    for directory in serve_dirs:
        assert not Path(directory).exists(), f"an attempt's directory is still there: {directory}"


def test_ben_001_a_pin_that_fails_ends_its_attempt_and_the_next_attempt_pins_again(
    tmp_path: Path,
) -> None:
    tasks, records, starts = _round(tmp_path, ("C2",), fail_first_pin=True)
    first, second = records
    assert first["task_id"] == tasks[0].id
    assert first["harness_error"] is not None
    assert first["harness_error"].startswith("callgate tools list exited 1"), first["harness_error"]
    assert first["success"]["passed"] is False
    assert second["harness_error"] is None, second["harness_error"]
    assert second["success"]["passed"] is True
    argvs = [s["argv"][:2] for s in starts]
    # The round's start check of its type checker (#661), then the failed
    # pin, a pin that works, and the one serve that ran.
    assert argvs[0] == ["doctor", "--json"], argvs
    assert argvs[1:4] == [["tools", "list"], ["tools", "list"], ["tools", "accept"]], argvs
    assert sum(1 for a in argvs if a == ["serve", "--stdio"]) == 1, argvs
