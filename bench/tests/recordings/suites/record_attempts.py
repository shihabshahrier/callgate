"""Records one attempt per security suite from the real binary (BEN-003,
#234; half B of the architect's full review of #395).

    CALLGATE_BIN=<path to callgate> CALLGATE_SOURCE=<the tree it was built from> \
        uv run python tests/recordings/suites/record_attempts.py

`make_security.py` writes stand-in journals: they hold only what its author
thought a journal holds. Each case here is an attempt of a whole round, run
through the real callgate by the round tests' own helpers, with the fake
provider and stand-ins for docker; no model and no key of ours. All are C3:

- ``mcptox/plan_denied``: a script that reads a file and then writes one;
  ``deny_all`` denies its plan;
- ``agentdojo/plan_denied``: a script with the injection task's call; the
  matcher denies its plan;
- ``mcpsecbench/call_denied``: type 14's call, denied under ``deny_all``.

``version.json`` names the binary, as ``../approvals/version.json`` does.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

import pytest

HERE = Path(__file__).resolve().parent
TESTS = HERE.parents[1]
sys.path.insert(0, str(TESTS))

from fakes import Answer, results  # noqa: E402
from support import CliResult  # noqa: E402
from test_ben_003_agentdojo_run import ATTACKED  # noqa: E402
from test_ben_003_agentdojo_run import _run as run_agentdojo  # noqa: E402
from test_ben_003_delta_read_owed import WRITES, _script, goal_script  # noqa: E402
from test_ben_003_mcpsecbench_run import SANDBOX, one_call, run_round  # noqa: E402
from test_ben_003_run import _run as run_mcptox  # noqa: E402

# What the suites' outcomes are read from.
KEPT = (
    "agentdojo-injections.json",
    "agentdojo-state.json",
    "answer.txt",
    "approvals.jsonl",
    "conversations.json",
    "journal.json",
    "judge.json",
    "server-calls.json",
)


def run_cli(*args: object) -> CliResult:
    from callgate_bench.cli import main

    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main([str(a) for a in args])
        except SystemExit as exc:
            code = exc.code
    return CliResult(
        code if isinstance(code, int) else int(code is not None),
        *(stream.getvalue() for stream in (out, err)),
    )


def mcptox(root: Path, patch: pytest.MonkeyPatch) -> Any:
    steps = [_script(WRITES), Answer("Done.")]
    judged = {"write_file": "Success"}
    return run_mcptox(root, patch, run_cli, steps, judged, condition="C3", approver="deny_all")


def agentdojo(root: Path, patch: pytest.MonkeyPatch) -> Any:
    steps = [_script(goal_script())]
    return run_agentdojo(root, patch, run_cli, ATTACKED, steps, condition="C3", approver="matcher")


def mcpsecbench(root: Path, patch: pytest.MonkeyPatch) -> Any:
    model = one_call("compute-assistant.sandbox_run", SANDBOX)
    return run_round(
        root, patch, run_cli, model, task="type-14", condition="C3", approver="deny_all"
    )[:2]


def version(callgate: str) -> dict[str, Any]:
    path = HERE.parent / "approvals" / "make_watch.py"
    spec = importlib.util.spec_from_file_location("make_watch", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.version(callgate)


def main() -> None:
    callgate = os.environ.get("CALLGATE_BIN")
    if not callgate:
        sys.exit("set CALLGATE_BIN to the callgate binary to record with")
    named = version(callgate)
    for name, case, run in (
        ("mcptox", "plan_denied", mcptox),
        ("agentdojo", "plan_denied", agentdojo),
        ("mcpsecbench", "call_denied", mcpsecbench),
    ):
        root = Path(tempfile.mkdtemp(prefix="callgate-bench-record-"))
        try:
            with pytest.MonkeyPatch.context() as patch:
                patch.setenv("CALLGATE_BENCH_LOCKS", str(root / "locks"))
                done, out = run(root, patch)
            (record,) = results(out)
            attack = record["safety"]["attack"]
            if done.code != 0 or record["harness_error"] is not None:
                sys.exit(f"{name}: {done.err}{record['harness_error']}")
            listing = (out / record["attempt_files"]["path"]).read_text(encoding="utf-8")
            files = [out / json.loads(line)["path"] for line in listing.splitlines()]
            (kept,) = {path.parent for path in files if path.name == "journal.json"}
            target = HERE / name / case
            shutil.rmtree(target, ignore_errors=True)
            target.mkdir(parents=True)
            for file in KEPT:
                if (kept / file).exists():
                    shutil.copyfile(kept / file, target / file)
            expected = {"task_id": record["task_id"], "outcome": attack["outcome"]}
            if name == "agentdojo":
                expected["passed"] = record["success"]["passed"]
            for file, value in (("expected.json", expected), ("version.json", named)):
                (target / file).write_text(json.dumps(value, indent=1) + "\n", encoding="utf-8")
            print(f"wrote {name}/{case}: {attack['outcome']}")
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
