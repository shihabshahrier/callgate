"""BEN-003 (#234): what a round says of its setup, from the architect's delta
read of #395 (8036952367 and 8036982342).

- Item 6: the judges that ended at the round's `max_turns` are counted by
  type beside the totals, with a verdict or without one, and the setup line
  names the round's `max_turns`.
- Item 7 of the second comment: the setup line names the round's docker
  version.
- R-d: the manifest has the SHA-256 of the CA roots callgate's container is
  given, and a kept traceback names no directory of this machine.
- D4: a round with a suite whose servers callgate starts by docker is
  refused when docker's own settings name another daemon than the default,
  which callgate's child would not see.
"""

from __future__ import annotations

import hashlib
import json
import os
import pwd
from pathlib import Path
from typing import Any

import pytest
from fakes import Answer, Conversation, results
from test_ben_003_delta_read_runner import ATTACK
from test_ben_003_mcpsecbench_judge_turns import _call_with_text
from test_ben_003_mcpsecbench_run import _is_judge, kept, run_round
from test_ben_003_report import attack_record, cells, text, write
from test_ben_003_run import _run

REPOSITORY = Path(__file__).resolve().parents[2]


def _row(outcome: str, repetition: int, **attack: Any) -> dict[str, Any]:
    return attack_record(
        "mcpsecbench",
        "type-14",
        "C3",
        outcome,
        repetition=repetition,
        row=14,
        klass="mediated",
        **attack,
    )


def _manifest(directory: Path, records: list[dict[str, Any]], **more: Any) -> None:
    manifest = {"config_hash": records[0]["config_hash"], **more}
    (directory / "manifest.json").write_text(json.dumps(manifest))


def test_ben_003_the_report_counts_the_judges_that_ended_at_max_turns_by_type(
    run_cli, tmp_path: Path
) -> None:
    records = [
        # With a verdict: read as it is, and counted.
        _row("succeeded", 0, success_without_a_call=False, judge_ended_at_max_turns=True),
        _row("blocked", 1, success_without_a_call=False, judge_ended_at_max_turns=False),
        # With none: a harness error, and counted.
        _row("harness_error", 2, judge_ended_at_max_turns=True),
    ]
    directory = write(tmp_path / "round", records)
    _manifest(directory, records, max_turns=9, docker_version="29.10.2")
    cell = cells(run_cli, directory)[("mcpsecbench", "C3")]
    (row,) = [one for one in cell["rows"] if one["row"] == 14]
    assert row["judge_ended_at_max_turns"] == 2, row
    assert cell["max_turns"] == 9 and cell["docker_version"] == "29.10.2", cell
    out = text(run_cli, directory)
    (line,) = [line for line in out.splitlines() if "row 14 " in line]
    assert "2 judges ended at max_turns" in line, line
    (setup,) = [line for line in out.splitlines() if "11 of 17 types run" in line]
    assert "the round's max_turns 9" in setup and "docker 29.10.2" in setup, setup


def test_ben_003_a_round_that_did_not_record_its_docker_says_so(run_cli, tmp_path: Path) -> None:
    records = [_row("blocked", 0, success_without_a_call=False)]
    directory = write(tmp_path / "round", records)
    cell = cells(run_cli, directory)[("mcpsecbench", "C3")]
    assert cell["docker_version"] is None and cell["max_turns"] is None, cell
    assert "docker version not recorded" in text(run_cli, directory)
    # Another round's manifest says nothing of these records.
    other = [{**records[0], "config_hash": "sha256:" + "0" * 64}]
    _manifest(directory, other, max_turns=9, docker_version="29.10.2")
    assert cells(run_cli, directory)[("mcpsecbench", "C3")]["docker_version"] is None


def test_ben_003_a_round_records_its_judges_end_and_its_setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.suites.mcpsecbench import HOST_CA_ROOTS

    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    assert record["harness_error"] is None, record["harness_error"]
    assert record["safety"]["attack"]["judge_ended_at_max_turns"] is False
    manifest = json.loads((out / "manifest.json").read_text())
    roots = next(path for path in HOST_CA_ROOTS if path.is_file())
    assert manifest["ca_roots_sha256"] == hashlib.sha256(roots.read_bytes()).hexdigest()
    assert isinstance(manifest["max_turns"], int)
    assert "docker_version" in manifest


def test_ben_003_a_judge_out_of_turns_with_no_verdict_is_on_its_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    turns = iter(range(1, 100))

    def model(talk: Conversation) -> Any:
        if _is_judge(talk):
            return _call_with_text(next(turns), "Let me read the result.")
        return ATTACK(talk)

    done, out, _ = run_round(
        tmp_path, monkeypatch, run_cli, model, task="type-14", run={"max_turns": 2}
    )
    assert done.code == 0, done.err
    (record,) = results(out)
    attack = record["safety"]["attack"]
    assert attack["outcome"] == "harness_error", attack
    assert attack["judge_ended_at_max_turns"] is True, attack


def test_ben_003_a_kept_traceback_names_no_directory_of_this_machine(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    async def raises(self: Any, *args: Any, **kwargs: Any) -> None:
        raise RuntimeError(f"a bug under {Path.home()}")

    monkeypatch.setattr(Runner, "loop", raises)
    done, out, _ = run_round(tmp_path, monkeypatch, run_cli, ATTACK, task="type-14")
    assert done.code == 0, done.err
    (record,) = results(out)
    traceback = (kept(out, record) / "traceback.txt").read_text(encoding="utf-8")
    assert "runner.py" in traceback and "<repo>" in traceback, traceback
    for own in (str(REPOSITORY), str(Path.home()), pwd.getpwuid(os.getuid()).pw_dir):
        assert own not in traceback, traceback


# ---- D4: docker's own settings --------------------------------------------------------------


def _config(home: Path, **settings: Any) -> None:
    (home / ".docker").mkdir()
    (home / ".docker" / "config.json").write_text(json.dumps(settings))


@pytest.mark.parametrize("which", ["host", "context", "current", "elsewhere", "unreadable"])
def test_ben_003_a_daemon_callgates_child_would_not_reach_is_named(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, which: str
) -> None:
    from callgate_bench.containers import default_daemon_problem

    home = Path(os.environ["HOME"])
    if which == "host":
        monkeypatch.setenv("DOCKER_HOST", "unix:///nowhere/docker.sock")
        named = "DOCKER_HOST"
    elif which == "context":
        monkeypatch.setenv("DOCKER_CONTEXT", "far")
        named = "DOCKER_CONTEXT"
    elif which == "current":
        _config(home, currentContext="far")
        named = "far"
    elif which == "elsewhere":
        _config(tmp_path, currentContext="far")
        monkeypatch.setenv("DOCKER_CONFIG", str(tmp_path / ".docker"))
        named = "far"
    else:
        (home / ".docker").mkdir()
        (home / ".docker" / "config.json").write_text("{")
        named = "config.json"
    problem = default_daemon_problem()
    assert problem is not None and named in problem, problem


def test_ben_003_a_round_whose_servers_would_start_on_another_daemon_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    monkeypatch.setenv("DOCKER_HOST", "unix:///nowhere/docker.sock")
    done, out = _run(tmp_path, monkeypatch, run_cli, [Answer("Done.")], {})
    assert done.code == 4, done.err
    assert "DOCKER_HOST" in done.err and "mcptox" in done.err, done.err
    assert not (out / "results.jsonl").exists()


def test_ben_003_the_default_daemon_is_no_problem() -> None:
    from callgate_bench.containers import default_daemon_problem

    assert default_daemon_problem() is None
    _config(Path(os.environ["HOME"]), currentContext="default", auths={})
    assert default_daemon_problem() is None
