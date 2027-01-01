"""#534: the pass runs on GitHub's runners, built once and split.

These read ``.github/workflows/ci.yml`` and hold the structure the criteria
ask for; the times and counts on hosted runners come from the passes after
the switch (#534, the architect's answer of 2026-12-26).
"""

from __future__ import annotations

import fnmatch
import json
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any

import yaml

REPO = Path(__file__).resolve().parents[2]
CI = REPO / ".github/workflows/ci.yml"
CLOSED = REPO / ".github/workflows/ci-closed.yml"
# `pass`'s last step (the architect's ruling 8105233225): every need must
# succeed, and only `dco` may be skipped (its own condition skips it on a
# Dependabot pull request).
PASS_LINE = (
    "jq -e 'to_entries | all(.[]; .value.result == \"success\" or "
    """(.key == "dco" and .value.result == "skipped"))' <<< "$NEEDS\""""
)
LIMIT = 14
# The workflow's list of the compile-fail tests (the architect's ruling
# 8117526282): the build job runs exactly these, and the shards leave them out.
COMPILE_FAIL = "COMPILE_FAIL_TESTS"
COMPILE_FAIL_TERM = re.compile(r"\(binary_id\(([\w-]+::[\w-]+)\) & test\(=([\w:]+)\)\)")
# #842: macOS runs the suite in the pass's own cut, after `pass`: a build,
# shards of its archive, and the check of snapshots across them.
MACOS = ("macos-build", "macos-test", "macos-snapshots")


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
    # Some tests run cargo while they run: xtask's schema_deps test (by the
    # path of the toolchain that built it) does in a shard; the compile-fail
    # tests do too, and run in the build job (the next test). A shard job
    # starts on a fresh runner, so it installs rust-toolchain.toml's
    # toolchain before the run.
    steps = workflow()["jobs"]["test"]["steps"]
    runs = [s.get("run", "") for s in steps]
    install = runs.index("rustup toolchain install")
    archive = next(i for i, r in enumerate(runs) if "--archive-file" in r)
    assert install < archive, runs


def compile_fail_tests() -> set[tuple[str, str]]:
    """Each test that calls ``TestCases::new`` in a crate that depends on
    trybuild, as nextest names it: (binary id, test name)."""
    found: set[tuple[str, str]] = set()
    for manifest in sorted((REPO / "crates").glob("*/Cargo.toml")):
        data = tomllib.loads(manifest.read_text())
        tables = [data.get(k, {}) for k in ("dependencies", "dev-dependencies")]
        if not any("trybuild" in table for table in tables):
            continue
        crate = manifest.parent
        package = data["package"]["name"]
        for path in sorted(crate.rglob("*.rs")):
            text = path.read_text()
            calls = [m.start() for m in re.finditer(r"\bTestCases::new\(", text)]
            if not calls:
                continue
            parts = path.relative_to(crate).parts
            # An integration test: tests/<name>.rs, or a file of tests/<name>/.
            assert parts[0] == "tests" and len(parts) >= 2, (
                f"{path}: a compile-fail test outside tests/ has no rule here yet"
            )
            if len(parts) == 2:
                binary, modules = parts[1].removesuffix(".rs"), []
            else:
                binary, modules = parts[1], list(parts[2:])
                last = modules.pop().removesuffix(".rs")
                if last not in ("main", "mod"):
                    modules.append(last)
            for call in calls:
                names = re.findall(r"\bfn\s+(\w+)", text[:call])
                assert names, f"{path}: TestCases::new outside a function"
                found.add((f"{package}::{binary}", "::".join([*modules, names[-1]])))
    return found


def test_ci_534_compile_fail_tests_run_in_the_build_job_and_no_shard() -> None:
    # The first hosted run (52090558926) and the architect's ruling
    # 8117526282: a trybuild test compiles a crate while it runs, with cargo
    # `--offline`, so it needs the dependencies' sources and a target
    # directory, which only the build job has. These tests hold the "one
    # choke point" rule at compile time, so each runs exactly once: in the
    # build job, after the archive, and in no shard, by one list in the
    # workflow's env. Every compile-fail test of the sources is on the list,
    # so a new one fails here until it is added.
    data = workflow()
    value = " ".join(data["env"][COMPILE_FAIL].split())
    listed = COMPILE_FAIL_TERM.findall(value)
    assert value == " | ".join(f"(binary_id({b}) & test(={t}))" for b, t in listed), value
    assert len(listed) == len(set(listed)), listed
    assert set(listed) == compile_fail_tests(), (sorted(listed), sorted(compile_fail_tests()))
    jobs = data["jobs"]
    # One list: no job or step sets its own.
    for name, job in jobs.items():
        assert COMPILE_FAIL not in job.get("env", {}), name
        for step in job["steps"]:
            assert COMPILE_FAIL not in step.get("env", {}), (name, step)
    # The build job runs the list, after the archive is made, on the copy of
    # the nextest config without setup scripts (theirs build the binaries
    # again).
    build = [s.get("run", "") for s in jobs["build"]["steps"]]
    archive = next(i for i, r in enumerate(build) if r.startswith("cargo nextest archive "))
    config = build.index(
        "python3 -I .github/scripts/nextest-shard-config.py .config/nextest.toml "
        '"$RUNNER_TEMP/nextest-shard.toml"'
    )
    run = build.index(
        'cargo nextest run --workspace --locked --config-file "$RUNNER_TEMP/nextest-shard.toml" '
        '--profile ci -E "$COMPILE_FAIL_TESTS"'
    )
    assert archive < config < run, build
    # Nothing skips the step or lets it fail green (the tester's mutants on
    # 94df6371, `if:` and `continue-on-error:`): it has a name and a run.
    step = jobs["build"]["steps"][run]
    assert set(step) == {"name", "run"}, step
    # Each shard leaves the same list out.
    shard = [s.get("run", "") for s in jobs["test"]["steps"]]
    partition = next(r for r in shard if '--partition "hash:$SHARD"' in r)
    assert partition.endswith(' --partition "hash:$SHARD" -E "not ($COMPILE_FAIL_TESTS)"'), (
        partition
    )
    # Nothing else names a compile-fail test.
    text = CI.read_text()
    for _, test in listed:
        assert text.count(test) == 1, test


def test_ci_534_no_job_of_the_pass_continues_on_error() -> None:
    # `pass` would read a job with `continue-on-error` as succeeded whatever
    # it did (the architect's ruling 8117985096), so no job it needs has one,
    # and neither has `pass`.
    jobs = workflow()["jobs"]
    for name in [*needs(jobs["pass"]), "pass"]:
        assert "continue-on-error" not in jobs[name], name


# Every `if` a step of a job of the pass may have (the architect's read
# 8118387656): an allow list, so a new one fails until it is added here on
# purpose. `always()` never skips a step and may sit on any. Each other value
# may sit only on the steps it guards today, named "job: step" (a step's name,
# or its action without the pin), since it skips its step on some events.
STEP_IFS: dict[str, set[str] | None] = {
    "always()": None,
    "github.ref == 'refs/heads/main'": {
        "build: Save the dependency cache",
        "clippy: Save the dependency cache",
        "fuzz-build: Save the dependency cache",
    },
    "github.event_name == 'pull_request'": {
        "dco: Every commit has a matching Signed-off-by",
        # On a pull request the checkout is the merge, and its first parent
        # is the base the two jobs compare with (#625).
        "advisories: The merge's first parent is the base",
        "changelog: The merge's first parent is the base",
    },
    (
        "github.event_name == 'pull_request' && "
        "github.event.pull_request.user.login != 'dependabot[bot]'"
    ): {
        "changelog: A change to crates/ adds a fragment",
    },
    "needs.test.result == 'success'": {
        "pass: actions/download-artifact",
        "pass: Every committed snapshot is asserted by a test",
    },
}


def test_ci_534_no_step_of_the_pass_continues_on_error_or_has_an_unlisted_if() -> None:
    # The same rule as the job's, one level down (8118387656): a step with
    # `continue-on-error` lets what it runs fail with the pass green, and an
    # `if` can skip it. No step of a job of the pass has the first, and each
    # `if` is on STEP_IFS, on a step it may guard.
    jobs = workflow()["jobs"]
    for name in [*needs(jobs["pass"]), "pass"]:
        for step in jobs[name]["steps"]:
            label = f"{name}: {step.get('name') or step.get('uses', '').split('@')[0]}"
            assert "continue-on-error" not in step, label
            if "if" not in step:
                continue
            condition = step["if"]
            assert condition in STEP_IFS, (label, condition)
            allowed = STEP_IFS[condition]
            assert allowed is None or label in allowed, (label, condition)


# Every `if` a job of the pass may have, exactly as written (the tester's
# finding 8118612140, taken in 8118630163). `dco` is the one job the pass rule
# lets be skipped, so its own condition decides whether the sign-off check
# runs at all. A job of the pass that is not named here has no `if`.
BUILT = "${{ !cancelled() && needs.build.result == 'success' }}"
JOB_IFS: dict[str, str] = {
    "dco": "github.event.pull_request.user.login != 'dependabot[bot]'",
    "test": BUILT,
    "bench": BUILT,
    "bench-serial": BUILT,
    "pass": "always()",
}


def test_ci_534_a_job_of_the_pass_has_an_if_only_as_written_here() -> None:
    jobs = workflow()["jobs"]
    for name in [*needs(jobs["pass"]), "pass"]:
        assert jobs[name].get("if") == JOB_IFS.get(name), (name, jobs[name].get("if"))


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
    # The gate needs every job but those that run after it on main and a
    # dispatch: release-depth (#567) and the macOS jobs (#842). Release-depth
    # and the macOS build wait for it; each later macOS job waits for the one
    # before (the next test).
    after = {"release-depth", *MACOS}
    assert set(needs(jobs["pass"])) == set(jobs) - {"pass"} - after
    for name in ("release-depth", "macos-build"):
        assert needs(jobs[name]) == ["pass"], name


def test_ci_842_the_macos_jobs_start_after_the_pass_on_main_and_on_a_dispatch() -> None:
    # #842, criterion 4: a pull request's run has no macOS job, and the macOS
    # jobs start after `pass`. The build needs `pass` and skips a pull
    # request; each later job needs the one before and runs only when it
    # succeeded, so a skipped or failed build skips the rest.
    jobs = workflow()["jobs"]
    build, test, snapshots = (jobs[name] for name in MACOS)
    assert needs(build) == ["pass"]
    assert "github.event_name != 'pull_request'" in build["if"], build["if"]
    assert "!cancelled()" in build["if"], build["if"]
    assert needs(test) == ["macos-build"]
    assert test["if"] == "${{ !cancelled() && needs.macos-build.result == 'success' }}"
    assert needs(snapshots) == ["macos-test"]
    assert snapshots["if"] == "${{ !cancelled() && needs.macos-test.result == 'success' }}"
    for name in MACOS:
        assert jobs[name]["runs-on"] == "macos-15", name
        assert "continue-on-error" not in jobs[name], name
    on_macos = [n for n, j in jobs.items() if "macos" in str(j["runs-on"])]
    assert on_macos == list(MACOS), on_macos


def test_ci_842_the_macos_build_runs_each_part_that_runs_once() -> None:
    # #842, criterion 2: the script tests under the system's own bash and
    # the real keychain step run once, and so do the compile-fail tests and
    # the doctests, which need the sources and a target directory: in the
    # macOS build, with the Linux build job's own commands, the script tests
    # first so a red build does not hide them. Nothing skips a step or lets
    # it fail green; the two macOS-only steps carry the `if:` that keeps
    # them out of the Linux checks `cargo xtask ci` mirrors.
    jobs = workflow()["jobs"]
    linux = [s.get("run", "") for s in jobs["build"]["steps"]]
    config = next(r for r in linux if "nextest-shard-config.py" in r)
    compile_fail = next(r for r in linux if r.endswith('-E "$COMPILE_FAIL_TESTS"'))
    archive = next(r for r in linux if r.startswith("cargo nextest archive "))
    doctests = "cargo test --doc --workspace --locked"
    keychain = "cargo nextest run -p callgate-secrets --run-ignored only -E 'test(real_keychain)'"
    steps = jobs["macos-build"]["steps"]
    runs = [s.get("run", "") for s in steps]
    scripts = next(i for i, r in enumerate(runs) if r.startswith('export PATH="/bin:$PATH"\n'))
    order = [
        scripts,
        runs.index(archive),
        runs.index(config),
        runs.index(compile_fail),
        runs.index(doctests),
        runs.index(keychain),
    ]
    assert order == sorted(order), runs
    for at in order:
        step = steps[at]
        if at in (scripts, runs.index(keychain)):
            assert set(step) == {"name", "if", "run"}, step
            assert step["if"] == "runner.os == 'macOS'", step
        else:
            assert set(step) == {"name", "run"}, step
    # Each runs once across the macOS jobs.
    every = [s.get("run", "") for name in MACOS for s in jobs[name]["steps"]]
    for once in (runs[scripts], compile_fail, doctests, keychain, archive):
        assert every.count(once) == 1, once
    # No `cargo build` of the binaries the archive carries (the architect's
    # 8276369568): the archive's own build links each of them again, and the
    # archive takes those (nextest.toml), so an earlier build would add
    # nothing it keeps and would hide a binary its build stopped making.
    # Every entry of [profile.ci.archive] fails the archive when its file is
    # missing.
    assert not [r for r in every if r.startswith("cargo build")], every
    nextest = tomllib.loads((REPO / ".config/nextest.toml").read_text())
    include = nextest["profile"]["ci"]["archive"]["include"]
    assert include, nextest["profile"]["ci"]["archive"]
    for entry in include:
        assert entry.get("on-missing") == "error", entry
    upload = next(
        s for s in steps if s.get("with", {}).get("path") == "nextest-archive.tar.zst"
    )
    assert upload["with"]["name"] == "nextest-archive-macos", upload
    assert upload["with"]["if-no-files-found"] == "error", upload
    assert runs.index(doctests) < steps.index(upload), runs


def test_ci_842_the_macos_shards_run_the_archive_as_the_linux_shards_do() -> None:
    # #842, criterion 2: every test that runs today runs. Together the
    # shards run the archive's tests but the compile-fail tests, each its
    # hash part, with the Linux shard's command and environment: a changed
    # or new snapshot fails (INSTA_UPDATE=no), and each shard records the
    # snapshots it asserted. The matrix is the shard list alone, so
    # `strategy.job-total` is the shard count and no part is left unrun; at
    # most 5 run at once, the plan's macOS jobs at once (testing.md).
    jobs = workflow()["jobs"]
    linux = next(s for s in jobs["test"]["steps"] if '--partition "hash:$SHARD"' in s.get("run", ""))
    job = jobs["macos-test"]
    matrix = job["strategy"]["matrix"]
    assert list(matrix) == ["shard"], matrix
    assert matrix["shard"] == list(range(1, len(matrix["shard"]) + 1)), matrix
    assert 2 <= len(matrix["shard"]) <= 5, matrix
    assert job["strategy"]["fail-fast"] is False
    steps = job["steps"]
    runs = [s.get("run", "") for s in steps]
    run = next(s for s in steps if '--partition "hash:$SHARD"' in s.get("run", ""))
    assert run == {**linux, "name": run["name"]}, run
    assert set(run) == {"name", "run", "env"}, run
    assert runs.index("rustup toolchain install") < runs.index(run["run"])
    config = next(s.get("run", "") for s in jobs["test"]["steps"] if "nextest-shard-config" in s.get("run", ""))
    assert runs.index(config) < runs.index(run["run"])
    download = next(s for s in steps if "actions/download-artifact@" in s.get("uses", ""))
    assert download["with"] == {"name": "nextest-archive-macos"}, download
    assert steps.index(download) < steps.index(run)
    # Each shard keeps its references, its tests failed or not.
    touch = runs.index('touch "$RUNNER_TEMP/insta-references"')
    assert steps[touch].get("if") == "always()", steps[touch]
    upload = next(
        s for s in steps if str(s.get("with", {}).get("name", "")).endswith("-references-${{ matrix.shard }}")
    )
    assert upload.get("if") == "always()", upload
    assert upload["with"] == {
        "name": "macos-insta-references-${{ matrix.shard }}",
        "path": "${{ runner.temp }}/insta-references",
        "if-no-files-found": "error",
        "retention-days": 1,
    }, upload


def test_ci_842_a_snapshot_no_macos_shard_asserted_fails_the_run() -> None:
    # #842, criterion 2: an unreferenced snapshot must not pass because its
    # test sat in another part. The last macOS job reads every macOS shard's
    # references, and only theirs, with the script `pass` runs on the Linux
    # shards'. It runs on macOS: the references are the shards' absolute
    # paths.
    jobs = workflow()["jobs"]
    steps = jobs["macos-snapshots"]["steps"]
    download = next(s for s in steps if "actions/download-artifact@" in s.get("uses", ""))
    assert download["with"] == {"pattern": "macos-insta-references-*", "path": "insta-references"}
    assert "if" not in download, download
    linux = next(s for s in jobs["pass"]["steps"] if "actions/download-artifact@" in s.get("uses", ""))
    # Neither pattern takes the other system's references.
    assert not fnmatch.fnmatchcase("macos-insta-references-1", linux["with"]["pattern"])
    assert not fnmatch.fnmatchcase("insta-references-1", download["with"]["pattern"])
    check = next(s for s in steps if "insta-unreferenced.py" in s.get("run", ""))
    same = next(s for s in jobs["pass"]["steps"] if "insta-unreferenced.py" in s.get("run", ""))
    assert check["run"] == same["run"], check
    assert set(check) == {"name", "run"}, check
    assert steps.index(download) < steps.index(check)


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


def evaluate(template: str, context: dict[str, Any]) -> str:
    """``template`` with each ``${{ … }}`` replaced by its value in
    ``context``, as GitHub evaluates the few forms ``ci.yml``'s concurrency
    group uses: context names, string literals, ``==``, and ``&&`` and ``||``,
    which give one of their operands."""

    def value(expression: str) -> Any:
        expression = expression.strip()
        assert "(" not in expression and "!" not in expression, expression
        if "||" in expression:
            result: Any = None
            for part in expression.split("||"):
                result = value(part)
                if result:
                    return result
            return result
        if "&&" in expression:
            result = None
            for part in expression.split("&&"):
                result = value(part)
                if not result:
                    return result
            return result
        if "==" in expression:
            left, right = expression.split("==", 1)
            return value(left) == value(right)
        if expression.startswith("'") and expression.endswith("'"):
            return expression[1:-1]
        assert expression in context, f"no {expression} in {context}"
        return context[expression]

    return re.sub(r"\$\{\{(.*?)\}\}", lambda match: str(value(match.group(1))), template)


def test_ci_534_pass_runs_always() -> None:
    # The reviewer's second read of `b73265bc`, finding 1, and the
    # architect's ruling 8105054694: a job its `if:` skips reports success to
    # a required check, so `pass` runs whatever came before it. Its last step
    # runs too, and fails unless every need succeeded or was skipped, so a
    # run cancelled by hand leaves a red `pass`.
    job = workflow()["jobs"]["pass"]
    assert job["if"] in ("always()", "${{ always() }}"), job["if"]
    last = job["steps"][-1]
    assert "if" not in last, last
    assert last["run"] == PASS_LINE, last["run"]
    # The rule itself, through the step's own line: with every other need a
    # success, `dco` is the only need that may be skipped, and no need may
    # fail or be cancelled. A need that was cancelled before it started
    # (`!cancelled()` in its own condition) reads `skipped`, so a run
    # cancelled after `build` leaves a red `pass`.
    jq = shutil.which("jq")
    assert jq, "jq is needed to read pass's last step"
    found = re.fullmatch(r"jq -e '(.*)' <<< \"\$NEEDS\"", last["run"])
    assert found, last["run"]
    names = needs(job)

    def green(results: dict[str, str]) -> bool:
        given = json.dumps({name: {"result": result} for name, result in results.items()})
        done = subprocess.run(
            [jq, "-e", found.group(1)], input=given, capture_output=True, text=True, timeout=30
        )
        return done.returncode == 0

    success = dict.fromkeys(names, "success")
    assert green(success)
    assert [name for name in names if green({**success, name: "skipped"})] == ["dco"]
    for result in ("failure", "cancelled"):
        assert not any(green({**success, name: result}) for name in names), result


def test_ci_534_no_job_named_pass_can_be_skipped_by_an_event() -> None:
    for name, job in workflow()["jobs"].items():
        if name == "pass" or job.get("name") == "pass":
            condition = str(job.get("if", ""))
            assert "github.event" not in condition, (name, condition)
            assert condition in ("always()", "${{ always() }}"), (name, condition)


def test_ci_534_ci_yml_has_no_closed_event() -> None:
    # `closed` moved to ci-closed.yml, with every condition that existed only
    # for it.
    flow = workflow()
    # PyYAML reads the key `on` as True.
    assert "closed" not in flow[True]["pull_request"]["types"]
    text = CI.read_text()
    assert "github.event.action" not in text
    for name, job in flow["jobs"].items():
        assert "closed" not in str(job.get("if", "")), name


def test_ci_534_a_closed_pull_request_cancels_its_run_from_a_workflow_of_its_own() -> None:
    # ci-closed.yml: run on a pull request's `closed`, with nothing granted,
    # no checkout, no action and no secret, one job that does nothing and is
    # not named `pass`. Its group is written out, since ci.yml's starts with
    # the workflow's name, and must be the string ci.yml's expression gives
    # for a pull request, so it cancels that pull request's run in progress.
    text = CLOSED.read_text()
    closed = yaml.safe_load(text)
    # PyYAML reads the key `on` as True.
    assert closed[True] == {"pull_request": {"types": ["closed"]}}
    assert closed["permissions"] == {}
    assert "secrets." not in text
    assert closed["concurrency"]["cancel-in-progress"] is True
    flow = workflow()
    for number in (1, 534, 99999):
        pull_request = {
            "github.workflow": flow["name"],
            "github.event_name": "pull_request",
            "github.event.pull_request.number": number,
            "github.ref": f"refs/pull/{number}/merge",
            "github.sha": "0" * 40,
        }
        expected = evaluate(flow["concurrency"]["group"], pull_request)
        assert expected == f"ci-pull_request-{number}"
        assert evaluate(closed["concurrency"]["group"], pull_request) == expected
    jobs = closed["jobs"]
    assert len(jobs) == 1, jobs
    for name, job in jobs.items():
        assert name != "pass" and job.get("name") != "pass", (name, job)
        assert job.get("permissions") == {}, name
        assert re.fullmatch(r"ubuntu-[0-9.]+", job["runs-on"]), job["runs-on"]
        for step in job["steps"]:
            assert "uses" not in step, step
            assert "${{" not in str(step), step
