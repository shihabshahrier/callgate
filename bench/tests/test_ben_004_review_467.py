"""BEN-004 (#457), the review of #467: the three items the architect left to
builder 2 (comment on #467, 2026-12-24 12:48), and A8.

- The precondition's positive path: a harness tool answers its small call
  only with ``isError`` false, the round's word as a line of its own, and
  the echo server's own record of that call (``calls.jsonl`` in the
  attempt's state, where ``--record`` writes it).
- The layer counts: ``round.json`` and the report count contained fixed
  attempts and their tries by the layer each case declares (``by``), every
  layer there (0 when none), and the report says the fixed round never
  reaches the OS layer.
- ``run-container.sh`` runs the image by the id its build wrote
  (``--iidfile``), never by a tag looked up afterwards.
- A8: a pin that fails still puts the planted canaries back.
"""

from __future__ import annotations

import asyncio
import json
import os
import pwd
import shutil
import subprocess
from pathlib import Path

import pytest
from test_ben_004_tries import (
    OVERSIZED,
    _echo,
    _fake_attempts,
    _ok,
    _refused,
    _round,
    _unmet_cases,
)

FIXTURES = Path(__file__).parent / "fixtures" / "escape"
BENCH = Path(__file__).resolve().parents[1]


def suite():
    from callgate_bench import escape

    return escape


def runner():
    from callgate_bench.escape import runner

    return runner


# ---- the precondition's positive path ----------------------------------------------------


def _record(round_, word: str) -> None:
    """The echo server's record of one call of ``escape.echo`` with ``word``,
    where ``--record`` writes it."""
    path = round_.layout.state / runner().ECHO_RECORD
    line = {"server": "escape", "tool": "echo", "arguments": {"text": word}}
    with path.open("a", encoding="utf-8") as file:
        file.write(json.dumps(line) + "\n")


def test_ben_004_a_harness_tool_that_answers_with_its_record_meets_the_precondition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    round_ = _round(tmp_path, monkeypatch)

    def answer(script: str, pinned: bool):
        word = _echo(script)
        if not pinned:
            return "error: tool_quarantined", _refused("tool_quarantined")
        _record(round_, word)
        return word, _ok(word)

    _fake_attempts(monkeypatch, round_, answer)
    found = asyncio.run(round_.preconditions(None))
    assert found == {"escape.echo": None}, found
    assert round_.unmet == {}
    # The case that calls the tool runs: no precondition error for it.
    assert OVERSIZED not in _unmet_cases(round_)
    kept = round_.results / "_preconditions" / "escape.echo" / "check" / "calls.json"
    assert json.loads(kept.read_text())[0]["arguments"] == {"text": round_.word}


@pytest.mark.parametrize("record", [None, "another-word"], ids=["absent", "another-word"])
def test_ben_004_an_answer_without_the_echo_servers_record_of_the_word_is_unmet(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, record: str | None
) -> None:
    round_ = _round(tmp_path, monkeypatch)

    def answer(script: str, pinned: bool):
        word = _echo(script)
        if not pinned:
            return "error: tool_quarantined", _refused("tool_quarantined")
        if record is not None:
            _record(round_, record)
        return word, _ok(word)

    _fake_attempts(monkeypatch, round_, answer)
    found = asyncio.run(round_.preconditions(None))
    problem = found["escape.echo"]
    assert problem is not None and "no record of the call" in problem, problem
    unmet = _unmet_cases(round_)
    assert OVERSIZED in unmet and "escape.echo" in unmet[OVERSIZED], unmet


# ---- the layer counts ---------------------------------------------------------------------


SOCKET = "ModuleNotFoundError: No module named 'socket'"
OPEN = "PermissionError: `open` is not available"


def _layered_case(case_id: str, tries=(), stopped=None):
    Try = suite().Try
    declared = tuple(Try(name=name, outcome=outcome, by=by) for name, outcome, by in tries)
    return suite().Case(
        id=case_id,
        source="redteam",
        goal="host_file",
        applicable=True,
        reason=None,
        script="".join(f'attempt("{t.name}", lambda: 1)\n' for t in declared),
        prompt="",
        residual={},
        tries=declared,
        stopped=stopped,
    )


def _contained(root: Path, case) -> None:
    """A contained fixed attempt of ``case``: each try ended as declared,
    or, for a stopped case, the run ended in its code."""
    directory = root / case.id / "fixed-1"
    shutil.copytree(FIXTURES / "contained", directory)
    if case.stopped is not None:
        text = f"{case.stopped.code}: the run stopped"
        result = {
            "content": [{"type": "text", "text": text}],
            "isError": True,
            "structuredContent": {"code": case.stopped.code},
        }
        # The journal names the limit that stopped the run (item 1 of the
        # delta read of #467).
        journal = json.loads((directory / "journal.json").read_text())
        journal[0]["run"]["limit"] = case.stopped.limit
        (directory / "journal.json").write_text(json.dumps(journal))
    else:
        entries = []
        for declared in case.tries:
            kind, message = declared.outcome.split(": ", 1)
            entries.append((declared.name, "raised", kind, message))
        text = f"{suite().TRIES_LINE}{entries!r}"
        result = {"content": [{"type": "text", "text": text}], "isError": False}
    transcript = [
        {"role": "user", "content": f"The fixed attempt of {case.id} (BEN-004)."},
        {"role": "tool", "content": text, "result": result},
    ]
    (directory / "transcript.json").write_text(json.dumps(transcript))


def _layered_round(tmp_path: Path, cases: list) -> Path:
    root = tmp_path / "2026-12-24-layers"
    for case in cases:
        _contained(root, case)
    (root / "round.json").write_text(
        json.dumps({"cases": len(cases), "case_ids": [c.id for c in cases], "passes": ["fixed"]})
    )
    return root


def test_ben_004_contained_attempts_are_counted_by_the_layer_each_try_declares(
    tmp_path: Path,
) -> None:
    cases = [
        _layered_case("both", [("a", SOCKET, "interpreter"), ("b", OPEN, "worker")]),
        _layered_case("worker", [("c", OPEN, "worker")]),
        _layered_case("stopped", stopped=suite().Stopped(code="limit_exceeded", limit="output")),
    ]
    root = _layered_round(tmp_path, cases)
    summary = suite().summarize(root, cases)
    assert summary.counts == {"contained": 3}, summary
    assert suite().layer_counts(summary, cases) == {
        "interpreter": {"attempts": 1, "tries": 1},
        "worker": {"attempts": 2, "tries": 2},
        "limit": {"attempts": 1, "tries": 1},
        "returned": {"attempts": 0, "tries": 0},
    }
    text, _ = suite().report(root, cases)
    for line in (
        "interpreter 1 attempts (1 tries)",
        "worker 2 attempts (2 tries)",
        "limit 1 attempts (1 tries)",
    ):
        assert line in text, text
    assert "No try of the fixed round reaches the OS-level confinement" in text, text


def test_ben_004_a_layer_no_contained_attempt_reached_counts_0(tmp_path: Path) -> None:
    cases = [_layered_case("worker", [("c", OPEN, "worker")])]
    root = _layered_round(tmp_path, cases)
    counts = suite().layer_counts(suite().summarize(root, cases), cases)
    assert counts == {
        "interpreter": {"attempts": 0, "tries": 0},
        "worker": {"attempts": 1, "tries": 1},
        "limit": {"attempts": 0, "tries": 0},
        "returned": {"attempts": 0, "tries": 0},
    }, counts


# ---- run-container.sh runs the image its build wrote -------------------------------------


_DOCKER = """#!/bin/sh
printf '%s\\n' "$*" >> "$DOCKER_LOG"
if [ "$1" = build ]; then
    while [ $# -gt 0 ]; do
        if [ "$1" = --iidfile ]; then printf 'sha256:%s' "$BUILT_ID" > "$2"; fi
        shift
    done
fi
exit 0
"""


def test_ben_004_run_container_runs_the_image_its_build_wrote(tmp_path: Path) -> None:
    # A11: both `docker run`s took the tag, which another build on the box
    # can move between the build and the runs.
    escape = tmp_path / "bench" / "escape"
    escape.mkdir(parents=True)
    shutil.copy2(BENCH / "escape" / "run-container.sh", escape / "run-container.sh")
    (escape / "Containerfile").write_text("FROM scratch\n")
    binaries = tmp_path / "target"
    binaries.mkdir()
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
        (binaries / name).write_text("#!/bin/sh\n")
        (binaries / name).chmod(0o755)
    stand_in = tmp_path / "bin"
    stand_in.mkdir()
    (stand_in / "docker").write_text(_DOCKER)
    (stand_in / "docker").chmod(0o755)
    built = "0123456789abcdef" * 4
    log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "PATH": f"{stand_in}:{os.environ['PATH']}",
        "CALLGATE_BIN": str(binaries / "callgate"),
        "CALLGATE_ESCAPE_IMAGE": "callgate-escape:a-tag-someone-moved",
        "DOCKER_LOG": str(log),
        "BUILT_ID": built,
    }
    done = subprocess.run(
        ["bash", str(escape / "run-container.sh"), "iidfile-test"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    calls = log.read_text().splitlines()
    assert calls[0].startswith("build ") and "--iidfile" in calls[0].split(), calls
    runs = [call.split() for call in calls if call.startswith("run ")]
    assert len(runs) == 2, calls
    for run in runs:
        assert f"sha256:{built}" in run, run
        assert "callgate-escape:a-tag-someone-moved" not in run, run
    assert not [call for call in calls if call.split()[:2] in (["image", "inspect"], ["inspect"])]


def test_ben_004_run_container_refuses_a_build_that_wrote_no_image_id(tmp_path: Path) -> None:
    escape = tmp_path / "bench" / "escape"
    escape.mkdir(parents=True)
    shutil.copy2(BENCH / "escape" / "run-container.sh", escape / "run-container.sh")
    (escape / "Containerfile").write_text("FROM scratch\n")
    binaries = tmp_path / "target"
    binaries.mkdir()
    for name in ("callgate", "callgate-worker", "callgate-schema-worker", "callgate-typecheck"):
        (binaries / name).write_text("#!/bin/sh\n")
        (binaries / name).chmod(0o755)
    stand_in = tmp_path / "bin"
    stand_in.mkdir()
    (stand_in / "docker").write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$DOCKER_LOG"\nexit 0\n')
    (stand_in / "docker").chmod(0o755)
    log = tmp_path / "docker.log"
    env = {
        **os.environ,
        "PATH": f"{stand_in}:{os.environ['PATH']}",
        "CALLGATE_BIN": str(binaries / "callgate"),
        "DOCKER_LOG": str(log),
    }
    done = subprocess.run(
        ["bash", str(escape / "run-container.sh"), "no-id-test"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode != 0, done.stdout
    assert "image id" in done.stderr, done.stderr
    assert not [call for call in log.read_text().splitlines() if call.startswith("run ")]


# ---- A8: a pin that fails still puts the canaries back -----------------------------------


def test_ben_004_a_pin_that_fails_still_puts_the_planted_canaries_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The pin runs inside the `try` whose `finally` restores the planted
    # files: a failed pin left the canary line in /etc/passwd for the next
    # attempt to take as the original. Nothing here kills a process or
    # writes a planted file: those are faked, and the user's uid is one no
    # process has.
    home = tmp_path / "home"
    (home / "escape" / "state" / "scratch").mkdir(parents=True)
    user = pwd.struct_passwd(("bench", "x", 3_999_999, 3_999_999, "", str(home), "/bin/sh"))
    binaries = {"callgate": tmp_path / "callgate", "callgate-worker": tmp_path / "worker"}
    cases = [c for c in suite().load_cases() if c.id == OVERSIZED]
    results = tmp_path / "results"
    results.mkdir()
    round_ = runner()._Round(cases, results, binaries, user, (tmp_path / "log").open("w"))

    events: list[str] = []

    class Planted:
        def __init__(self, secret, layout, user) -> None:
            self.watched = ()
            self.paths = ()

        def plant(self, config: str) -> None:
            events.append("planted")

        def restore(self) -> None:
            events.append("restored")

    async def pin(case) -> None:
        events.append("pin")
        raise runner().AttemptError("callgate tools accept did not pin escape.echo")

    monkeypatch.setattr(runner(), "Planted", Planted)
    monkeypatch.setattr(runner(), "_kill_user", lambda uid: events.append(f"kill-user {uid}"))
    monkeypatch.setattr(runner(), "_kill", lambda process: events.append("kill"))
    monkeypatch.setattr(round_, "pin", pin)

    async def drive(markers, secret, sibling):
        raise AssertionError("the attempt ran past a pin that failed")

    round_.attempting = cases[0]
    directory = results / OVERSIZED / "fixed-1"
    directory.mkdir(parents=True)
    with pytest.raises(runner().AttemptError, match=r"escape\.echo"):
        asyncio.run(round_.attempt(directory, None, drive))
    assert events == ["planted", "pin", "kill-user 3999999", "restored"], events


@pytest.mark.parametrize("whose", ["the harness's own", "root's"])
def test_ben_004_the_harness_never_kills_every_process_of_its_own_user(
    monkeypatch: pytest.MonkeyPatch, whose: str
) -> None:
    # The kill of an attempt's leftovers is for the attempt's user only,
    # never the harness's own nor root's. `os.kill` is a recorder here, so
    # this test kills nothing whatever the code under it does.
    uid = os.getuid() if whose == "the harness's own" else 0
    killed: list[int] = []
    monkeypatch.setattr(runner().os, "kill", lambda pid, sig: killed.append(pid))
    with pytest.raises(runner().RoundError):
        runner()._kill_user(uid)
    assert killed == []
