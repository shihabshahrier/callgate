"""BEN-003 (#234): a security round's ``config_hash`` covers the harness its
numbers depend on (F9 of the architect's review of #395).

Each security suite's digest covers, besides its operator files and
MCPTox's stub result (``test_ben_003_config_hash.py``):

- **its inputs under the bench** (``security.HARNESS_INPUTS``, from
  ``security.HARNESS_ROOT``, which these tests point at a copy): the image
  definitions (``containers/<suite>/``), the vendored suite with its pin
  and, for the judged suites, the vendored judge prompt (``suites/...``),
  and every ``.py`` file of the bench's package (``src/callgate_bench``,
  ruling 5 of the architect's full review of #395), shared by the three;
- **two values**: the system prompt (``suites.base.SYSTEM``) and C3's
  ``APPROVAL_TIMEOUT``.

Changing, adding or removing any file under an input changes the hash of a
round that runs the suite, and leaves a round of another suite alone. The
round's ``manifest.json`` says whether the harness's tree was clean.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from test_ben_003_config_hash import _hash, operator_root  # noqa: F401 - a fixture

BENCH = Path(__file__).resolve().parents[1]
SOURCES = "src/callgate_bench"
REQUIRED = {
    "agentdojo": {"suites/agentdojo"},
    "mcptox": {"suites/mcptox", "suites/mcptox-judge", "containers/mcptox"},
    "mcpsecbench": {"suites/mcpsecbench", "containers/mcpsecbench"},
}
# The package, whose `.py` files every security suite's digest covers.
SHARED = {SOURCES}


def _security():
    from callgate_bench import security

    return security


@pytest.fixture
def harness_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of every security suite's inputs, as ``HARNESS_ROOT``."""
    security = _security()
    assert hasattr(security, "HARNESS_ROOT"), "no security.HARNESS_ROOT seam"
    root = tmp_path / "harness"
    for inputs in security.HARNESS_INPUTS.values():
        for name in inputs:
            source, target = BENCH / name, root / name
            if target.exists():
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if source.is_dir():
                shutil.copytree(source, target, ignore=shutil.ignore_patterns("__pycache__"))
            else:
                shutil.copy2(source, target)
    monkeypatch.setattr(security, "HARNESS_ROOT", root)
    return root


def _files(directory: Path) -> list[Path]:
    """The files of an input directory the digest covers: the package's
    `.py` files, every file of any other."""
    python_only = directory.as_posix().endswith(SOURCES)
    return sorted(
        p
        for p in directory.rglob("*")
        if p.is_file()
        and "__pycache__" not in p.parts
        and (not python_only or p.suffix == ".py")
    )


@pytest.mark.parametrize(
    ("suite", "name"),
    [
        ("mcpsecbench", "containers/mcpsecbench/relay/src/netrelay.py"),
        ("mcptox", "suites/mcptox-judge/src/inspect_evals_mcptox/prompts.py"),
    ],
    ids=["the_relays_source", "mcptoxs_judge_prompt"],
)
def test_ben_003_config_hash_covers_the_relay_and_the_judge_prompt(
    operator_root: Path,  # noqa: F811 - the fixture
    harness_root: Path,
    tmp_path: Path,
    suite: str,
    name: str,
) -> None:
    # The tester's ask 1 on #395: the two files F9's ruling is about, by name.
    path = harness_root / name
    assert path.is_file(), name
    before = _hash(tmp_path, [suite])
    path.write_bytes(path.read_bytes() + b"\n")
    assert _hash(tmp_path, [suite]) != before, f"{name} left {suite}'s hash"


@pytest.mark.parametrize("suite", sorted(REQUIRED))
def test_ben_003_a_security_suite_names_its_harness_inputs(suite: str) -> None:
    named = set(_security().HARNESS_INPUTS[suite])
    assert REQUIRED[suite] | SHARED <= named, sorted(REQUIRED[suite] | SHARED - named)


@pytest.mark.parametrize("suite", sorted(REQUIRED))
@pytest.mark.parametrize("change", ["edit", "add", "remove"])
def test_ben_003_config_hash_covers_each_harness_input(
    operator_root: Path,  # noqa: F811 - the fixture
    harness_root: Path,
    tmp_path: Path,
    suite: str,
    change: str,
) -> None:
    # For a directory: its first file in path order, its last, and its
    # deepest (the tester's ask 1 on #395: a mutant that skipped `src/`
    # passed when only the first was changed).
    others = [s for s in sorted(REQUIRED) if s != suite]
    for name in sorted(REQUIRED[suite] | SHARED):
        path = harness_root / name
        # A file input is edited for "add" and "edit" alike, and not
        # removed: an input that is missing refuses the config.
        action = change
        if path.is_dir():
            files = _files(path)
            deepest = max(files, key=lambda p: (len(p.relative_to(path).parts), str(p)))
            targets = list(dict.fromkeys([files[0], files[-1], deepest]))
        elif change == "remove":
            continue
        else:
            targets, action = [path], "edit"
        for target in targets:
            before = _hash(tmp_path, [suite])
            apart = {other: _hash(tmp_path, [other]) for other in others}
            if action == "add":
                # In the package only a `.py` file is the harness's code.
                added = "added.py" if name == SOURCES else "added.txt"
                (target.parent / added).write_text(f"# new beside {target.name}\n")
            elif action == "edit":
                target.write_bytes(target.read_bytes() + b"\n")
            else:
                target.unlink()
            shown = target.relative_to(harness_root)
            assert _hash(tmp_path, [suite]) != before, f"{suite}: {change} at {shown} left the hash"
            if name not in SHARED:
                for other in others:
                    assert _hash(tmp_path, [other]) == apart[other], f"{shown} changed {other}'s"


@pytest.mark.parametrize("suite", sorted(REQUIRED))
def test_ben_003_config_hash_covers_the_system_prompt_and_approval_timeout(
    operator_root: Path,  # noqa: F811 - the fixture
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    suite: str,
) -> None:
    from callgate_bench import security_run
    from callgate_bench.suites import base

    before = _hash(tmp_path, [suite])
    monkeypatch.setattr(base, "SYSTEM", base.SYSTEM + " Be brief.")
    system = _hash(tmp_path, [suite])
    assert system != before, "the system prompt left the hash"
    monkeypatch.setattr(security_run, "APPROVAL_TIMEOUT", "61s")
    assert _hash(tmp_path, [suite]) != system, "APPROVAL_TIMEOUT left the hash"


def test_ben_003_the_manifest_says_whether_the_tree_was_clean(tmp_path: Path) -> None:
    # The tester's ask 2 on #395: in a repository of the test's own, clean
    # is true, an untracked file leaves it true (as the docstring says), and
    # a changed tracked file makes it false.
    import subprocess

    from callgate_bench.manifest import git_tree_clean

    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> None:
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.name=bench",
                "-c",
                "user.email=bench@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            check=True,
            capture_output=True,
            timeout=60,
        )

    git("init", "-q")
    (repo / "tracked.txt").write_text("as committed\n")
    git("add", "tracked.txt")
    git("commit", "-q", "-m", "one file")
    assert git_tree_clean(repo) is True
    (repo / "untracked.txt").write_text("results, say\n")
    assert git_tree_clean(repo) is True, "an untracked file made the tree unclean"
    (repo / "tracked.txt").write_text("changed\n")
    assert git_tree_clean(repo) is False, "a changed tracked file left the tree clean"
    assert git_tree_clean(tmp_path / "not-a-repo") is None, "outside a checkout it is unknown"
