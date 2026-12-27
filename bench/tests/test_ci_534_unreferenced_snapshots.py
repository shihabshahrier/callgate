"""#534, criterion 3: an unreferenced snapshot still fails the pass when the tests are split.

``cargo insta test --unreferenced=reject`` knows every snapshot a run
asserted. Split over shards, each shard's insta appends the snapshots it
asserts to the file ``INSTA_SNAPSHOT_REFERENCES_FILE`` names; a later job
takes every shard's file and ``.github/scripts/insta-unreferenced.py``
fails when a committed ``.snap`` file is in none of them.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / ".github/scripts/insta-unreferenced.py"


def repository(root: Path, snapshots: list[str]) -> None:
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    for name in snapshots:
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("---\nsource: x\n---\nvalue\n")
    # A pending snapshot is no committed snapshot; the build job rejects those.
    (root / "crates/a/src/snapshots/a__three.snap.new").write_text("new\n")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)


def check(root: Path, *references: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), str(root), *map(str, references)],
        capture_output=True,
        text=True,
    )


def test_ci_534_a_committed_snapshot_no_shard_asserted_fails(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    names = [
        "crates/a/src/snapshots/a__one.snap",
        "crates/a/tests/it/snapshots/it__two.snap",
        "crates/b/src/snapshots/b__four.snap",
    ]
    repository(root, names)
    first, second = tmp_path / "refs-1", tmp_path / "refs-2"
    # insta writes absolute paths, one per assertion, so a path can repeat.
    first.write_text(f"{root / names[0]}\n{root / names[0]}\n")
    second.write_text(f"{root / names[2]}\n")
    run = check(root, first, second)
    assert run.returncode == 1, run.stdout + run.stderr
    assert "crates/a/tests/it/snapshots/it__two.snap" in run.stdout
    assert "a__one.snap" not in run.stdout and "b__four.snap" not in run.stdout
    assert "a__three" not in run.stdout


def test_ci_534_every_committed_snapshot_asserted_by_some_shard_passes(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    names = ["crates/a/src/snapshots/a__one.snap", "crates/b/src/snapshots/b__four.snap"]
    repository(root, names)
    first, second, empty = tmp_path / "refs-1", tmp_path / "refs-2", tmp_path / "refs-3"
    first.write_text(f"{root / names[0]}\n")
    second.write_text(f"{root / names[1]}\n")
    empty.write_text("")
    run = check(root, first, second, empty)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "2 committed snapshots, each asserted" in run.stdout


def test_ci_534_no_reference_file_is_an_error_not_a_pass(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    repository(root, ["crates/a/src/snapshots/a__one.snap"])
    run = check(root)
    assert run.returncode == 2, run.stdout + run.stderr
    missing = check(root, tmp_path / "absent")
    assert missing.returncode == 2, missing.stdout + missing.stderr
