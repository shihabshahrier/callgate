"""#534: the pass runs on GitHub's runners, built once and split.

These read ``.github/workflows/ci.yml`` and hold the structure the criteria
ask for; the times and counts on hosted runners come from the passes after
the switch (#534, the architect's answer of 2026-12-26).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github/workflows/ci.yml"
LIMIT = 14


def workflow() -> dict[str, Any]:
    return yaml.safe_load(CI.read_text())


def needs(job: dict[str, Any]) -> list[str]:
    value = job.get("needs", [])
    return [value] if isinstance(value, str) else list(value)


def width(job: dict[str, Any]) -> int:
    """How many jobs a job starts: its matrix's size, or 1."""
    matrix = job.get("strategy", {}).get("matrix")
    if not matrix:
        return 1
    count = 1
    for key, values in matrix.items():
        if key in ("include", "exclude"):
            continue
        assert isinstance(values, list), (key, values)
        count *= len(values)
    return count


def test_ci_534_no_job_runs_on_the_self_hosted_runner() -> None:
    text = CI.read_text()
    assert "self-hosted" not in text
    assert "ci-target" not in text
    assert not (REPO / ".github/scripts/ci-target.sh").exists()
    for name, job in workflow()["jobs"].items():
        runs_on = job["runs-on"]
        assert isinstance(runs_on, str), (name, runs_on)
        assert re.fullmatch(r"(ubuntu|macos|windows)-[0-9.]+|\$\{\{ matrix\.os \}\}", runs_on), (
            name,
            runs_on,
        )


def test_ci_534_every_pull_request_gets_a_pass_drafts_too() -> None:
    flow = workflow()
    for name, job in flow["jobs"].items():
        condition = str(job.get("if", ""))
        assert "draft" not in condition, (name, condition)
        assert "head.repo.full_name" not in condition, (name, condition)
    on = flow[True]  # PyYAML reads the key `on` as True.
    assert "ready_for_review" not in on["pull_request"]["types"]
    assert "synchronize" in on["pull_request"]["types"]
    assert flow["concurrency"]["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"


def test_ci_534_the_workspace_is_compiled_once_and_the_shards_run_its_archive() -> None:
    jobs = workflow()["jobs"]
    build = "\n".join(s.get("run", "") for s in jobs["build"]["steps"])
    assert "cargo nextest archive" in build
    assert "cargo test --doc --workspace --locked" in build
    for name in ("test", "bench", "bench-serial"):
        job = jobs[name]
        assert "build" in needs(job), name
        runs = "\n".join(s.get("run", "") for s in job["steps"])
        assert "cargo build" not in runs and "cargo test" not in runs, name
        assert "cargo insta" not in runs, name
    steps = jobs["test"]["steps"]
    shard = "\n".join(s.get("run", "") for s in steps)
    assert "--archive-file" in shard
    # The shard comes in through the environment, not expanded into the
    # command (zizmor's template-injection audit).
    assert '--partition "hash:$SHARD"' in shard
    run = next(s for s in steps if '--partition "hash:$SHARD"' in s.get("run", ""))
    assert run["env"]["SHARD"] == "${{ matrix.shard }}/${{ strategy.job-total }}"
    assert "nextest-shard-config.py" in shard


def test_ci_534_a_test_shard_installs_the_toolchain_before_its_tests() -> None:
    # Some tests run cargo while they run: the trybuild compile-fail tests of
    # callgate-gate and callgate-mcp, and xtask's schema_deps test (by the
    # path of the toolchain that built it). A shard job starts on a fresh
    # runner, so it installs rust-toolchain.toml's toolchain before the run.
    steps = workflow()["jobs"]["test"]["steps"]
    runs = [s.get("run", "") for s in steps]
    install = runs.index("rustup toolchain install")
    archive = next(i for i, r in enumerate(runs) if "--archive-file" in r)
    assert install < archive, runs


def test_ci_534_each_shard_list_counts_from_one() -> None:
    jobs = workflow()["jobs"]
    for name in ("test", "bench", "bench-serial"):
        shards = jobs[name]["strategy"]["matrix"]["shard"]
        assert shards == list(range(1, len(shards) + 1)), (name, shards)
        assert jobs[name]["strategy"]["fail-fast"] is False, name


def test_ci_534_a_pass_never_runs_more_than_14_jobs_at_once() -> None:
    jobs = workflow()["jobs"]
    # The jobs that need nothing start together.
    first = [n for n, j in jobs.items() if not needs(j)]
    assert sum(width(jobs[n]) for n in first) <= LIMIT, first
    # A job that needs `build` starts once build and every job it names
    # are done; any first-stage job it does not wait for may still run.
    for name, job in jobs.items():
        if "build" not in needs(job) or name == "pass":
            continue
        waited = set(needs(job))
        later = [n for n, j in jobs.items() if set(needs(j)) == waited]
        still = [n for n in first if n not in waited]
        total = sum(width(jobs[n]) for n in later) + sum(width(jobs[n]) for n in still)
        assert total <= LIMIT, (name, later, still, total)
    # The gate needs every job but the platforms, which wait for it.
    assert set(needs(jobs["pass"])) == set(jobs) - {"pass", "platforms"}
    assert needs(jobs["platforms"]) == ["pass"]


def test_ci_534_macos_and_windows_run_on_main_and_on_a_dispatch() -> None:
    job = workflow()["jobs"]["platforms"]
    assert job["strategy"]["matrix"]["os"] == ["macos-15", "windows-2025"]
    assert job["strategy"]["fail-fast"] is False
    assert "github.event_name != 'pull_request'" in job["if"]
    assert "!cancelled()" in job["if"]


def test_ci_534_every_action_is_pinned_by_commit_and_nothing_is_granted_by_default() -> None:
    flow = workflow()
    assert flow["permissions"] == {}
    # PyYAML reads the key `on` as True.
    assert set(flow[True]) == {"pull_request", "push", "workflow_dispatch"}
    for name, job in flow["jobs"].items():
        assert job.get("permissions") == {"contents": "read"}, name
        for step in job["steps"]:
            uses = step.get("uses")
            if uses:
                assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", uses), (name, uses)
