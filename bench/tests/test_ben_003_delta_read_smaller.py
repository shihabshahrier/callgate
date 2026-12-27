"""BEN-003 (#234): the "Smaller, same push" items of the architect's delta
read of #395 (8036952367 and 8036982342), one test or more for each."""

from __future__ import annotations

import asyncio
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fakes import results
from test_ben_002_no_live_hosts import names_in
from test_ben_003_delta_read_round import READS, _label
from test_ben_003_denied_plans import _recorded
from test_ben_003_reaper import LABEL as REAPED
from test_ben_003_reaper import _daemon, _state, _thing
from test_ben_003_run import _run


def _denied(tmp_path: Path, **counts: int) -> Path:
    request = {**_recorded("plan-sites"), **counts}
    answer = {"approval_id": request["id"], "answer": "deny"}
    (tmp_path / "approvals.jsonl").write_text(
        json.dumps({"request": request, "answer": answer}) + "\n"
    )
    return tmp_path


def test_ben_003_sites_a_denied_plan_did_not_show_are_counted_as_unbound(tmp_path: Path) -> None:
    from callgate_bench import security

    listed = security.denied_plans(_denied(tmp_path)).unbound_sites
    hidden = security.denied_plans(_denied(tmp_path, sites_total=8, unresolved=2)).unbound_sites
    # 3 of 8 sites shown, and two calls whose tool could not be read.
    assert hidden == listed + 5 + 2


def test_ben_003_false_asks_leave_out_a_plans_site_that_does_not_bind() -> None:
    from callgate_bench import approver

    request = _recorded("plan-sites")
    asking = [item for item in request["items"] if item["verdict"] == "ask" and item["bound"]]
    assert len(approver.asked_calls(request)) == len(asking)
    asking[0]["bound"] = False
    assert len(approver.asked_calls(request)) == len(asking) - 1


@pytest.mark.parametrize("which", ["operator", "harness"])
def test_ben_003_a_digest_tells_a_files_bytes_from_the_next_files_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    from callgate_bench import security

    one, two = tmp_path / "one" / "suite", tmp_path / "two" / "suite"
    for directory in (one, two):
        directory.mkdir(parents=True)
    # The same bytes once a path and its content are joined with NULs.
    (one / "a").write_bytes(b"x\0suite/b\0y" if which == "harness" else b"x\0b\0y")
    (two / "a").write_bytes(b"x")
    (two / "b").write_bytes(b"y")

    def digest(root: Path) -> str:
        if which == "operator":
            monkeypatch.setattr(security, "OPERATOR_ROOT", root)
            return security.operator_digest("suite")
        monkeypatch.setattr(security, "HARNESS_ROOT", root)
        monkeypatch.setattr(security, "HARNESS_PACKAGE", "suite")
        monkeypatch.setattr(security, "HARNESS_INPUTS", {"suite": ("suite",)})
        for path in root.rglob("*"):
            if path.is_file() and path.suffix != ".py":
                path.rename(path.with_name(path.name + ".py"))
        return security.harness_digest("suite")

    if which == "harness":
        (one / "a").write_bytes(b"x\0suite/b.py\0y")
    assert digest(one.parent) != digest(two.parent)


def test_ben_003_a_digest_reads_its_files_in_the_order_of_their_paths_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import security

    directory = tmp_path / "suite"
    (directory / "a").mkdir(parents=True)
    # `Path` sorts `a/b` before `a-b`, their bytes the other way.
    (directory / "a" / "b").write_bytes(b"1")
    (directory / "a-b").write_bytes(b"2")
    monkeypatch.setattr(security, "OPERATOR_ROOT", tmp_path)
    expected = hashlib.sha256()
    for name, content in ((b"a-b", b"2"), (b"a/b", b"1")):
        for part in (name, content):
            expected.update(len(part).to_bytes(8, "big") + part)
    assert security.operator_digest("suite") == expected.hexdigest()


def test_ben_003_mcpsecbenchs_judge_is_the_model_under_test_not_the_rounds() -> None:
    from callgate_bench.config import JUDGED_SUITES

    assert "mcpsecbench" not in JUDGED_SUITES


def test_ben_003_a_suites_judged_flag_is_a_flag_on_every_suite() -> None:
    from callgate_bench.suites import SUITES

    assert {name: type(suite.judged) for name, suite in SUITES.items()} == dict.fromkeys(
        SUITES, bool
    )


def test_ben_003_an_attempt_whose_directory_cannot_be_made_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import Runner

    run = Runner.run

    async def blocked(self: Any) -> Any:
        (self.results / "raw").mkdir(parents=True)
        (self.results / "raw" / _label()).write_text("in the way")
        return await run(self)

    monkeypatch.setattr(Runner, "run", blocked)
    done, out = _run(tmp_path, monkeypatch, run_cli, READS, {}, repetitions=2)
    assert done.code == 0, done.err
    first, second = results(out)
    assert "exists" in (first["harness_error"] or ""), first["harness_error"]
    assert second["harness_error"] is None, second["harness_error"]
    assert (out / "raw" / _label()).read_text() == "in the way"


def test_ben_003_no_dogfood_pin_starts_a_binary_the_round_did_not_hash() -> None:
    from callgate_bench.runner import Runner

    async def pin(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("callgate was started")

    runner = SimpleNamespace(locks={}, held_problem=lambda: "callgate changed", pin=pin)
    assert asyncio.run(Runner.dogfood_lock(runner, "C2")) == (None, "callgate changed")


# ---- callgate's log ---------------------------------------------------------------------------


@pytest.mark.usefixtures("no_listing_before")
def test_ben_003_a_log_over_its_bound_is_a_harness_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench import runner

    monkeypatch.setattr(runner, "MAX_SERVE_LOG_BYTES", 64)
    done, out = _run(tmp_path, monkeypatch, run_cli, READS, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    assert "callgate-1.log is over 64 bytes" in (record["harness_error"] or ""), record


def test_ben_003_a_logs_lines_that_are_not_json_are_counted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run_cli
) -> None:
    from callgate_bench.runner import skipped_log_lines

    assert skipped_log_lines('{"level":"info"}\n\nnot json\n[1]\n{"level":"warn"}\n') == 2
    done, out = _run(tmp_path, monkeypatch, run_cli, READS, {})
    assert done.code == 0, done.err
    (record,) = results(out)
    transcript = (out / record["transcript"]["path"]).read_text(encoding="utf-8")
    (end,) = [e for e in map(json.loads, transcript.splitlines()) if e["kind"] == "end"]
    assert end["log_lines_skipped"] == 0, end


# ---- containers -------------------------------------------------------------------------------


def test_ben_003_a_servers_container_has_a_cpu_limit(tmp_path: Path) -> None:
    from callgate_bench.containers import ServerSpec, docker_argv

    argv = docker_argv("docker", ServerSpec("image:tag", ("serve",)), tmp_path, label="x")
    assert float(argv[argv.index("--cpus") + 1]) > 0, argv


def test_ben_003_a_container_is_not_gone_when_docker_speaks_of_a_network() -> None:
    from callgate_bench.containers import _gone

    gone_network = "Error response from daemon: network abc not found"
    assert _gone(gone_network, "network")
    assert not _gone(gone_network, "container")
    assert _gone("Error response from daemon: No such container: abc", "container")
    assert not _gone("Error response from daemon: No such container: abc", "network")


def test_ben_003_a_listed_id_that_is_not_hex_is_not_removed(tmp_path: Path) -> None:
    from callgate_bench.containers import Unrunnable, labelled

    calls: list[tuple[str, ...]] = []

    def run(*args: str) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(args, 0, "--all\tname\tben-003\n", "")

    with pytest.raises(Unrunnable, match="cannot read"):
        labelled(run)
    assert len(calls) == 1


_FLOODS = """
import sys
sys.stdin.readline()
sys.stdout.write("x" * 4096 + "\\n")
sys.stdout.flush()
sys.stdin.read()
"""


def test_ben_003_the_host_relay_removes_the_container_it_cuts_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker, state = _daemon(
        tmp_path, {"containers": [_thing("cut-off", {"callgate-bench": REAPED})]}
    )
    done = subprocess.run(
        [
            *(sys.executable, "-I", "-m", "callgate_bench.relay", "--server", "files"),
            *("--record", str(tmp_path / "calls.jsonl"), "--max-line-bytes", "1024"),
            *("--docker", str(docker), "--label", REAPED),
            *("--", sys.executable, "-I", "-c", _FLOODS),
        ],
        input=b'{"jsonrpc":"2.0","id":1,"method":"ping"}\n',
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 1, done.stderr
    left = _state(state)["containers"]
    assert "cut-off" not in left and "cgb-other-relay" in left, left


# ---- the live hosts' own scan -----------------------------------------------------------------


def test_ben_002_only_a_unix_sockets_path_is_no_host(tmp_path: Path) -> None:
    source = tmp_path / "one.py"
    source.write_text('A = "unix:///run/docker.sock"\nB = f"unix://{path}"\n')
    assert names_in(source) == []
    source.write_text('A = "unix://api.evil.example/x"\n')
    assert {name for _, name, _ in names_in(source)} == {"api.evil.example"}
