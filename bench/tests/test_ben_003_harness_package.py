"""BEN-003 (#234), ruling 5 of the architect's full review of #395: a
security suite's harness digest covers the whole package, every ``.py`` file
under ``src/callgate_bench/``, not a list of its files, which drifts. The
review named five files the list left out: ``runner.py``, ``providers.py``,
``containers.py``, ``tools_list.py`` and ``canonical.py``. A file that is not
Python (the price and estimate tables) is not the harness's code and leaves
the digest alone.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

BENCH = Path(__file__).resolve().parents[1]
SOURCES = "src/callgate_bench"
SUITES = ("agentdojo", "mcptox", "mcpsecbench")
LEFT_OUT = ("runner.py", "providers.py", "containers.py", "tools_list.py", "canonical.py")


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A copy of the package and every security suite's inputs, as ``HARNESS_ROOT``."""
    from callgate_bench import security

    root = tmp_path / "harness"
    names = {SOURCES, *(name for inputs in security.HARNESS_INPUTS.values() for name in inputs)}
    for name in sorted(names):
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


def _digests() -> dict[str, str]:
    from callgate_bench import security

    return {suite: security.harness_digest(suite) for suite in SUITES}


@pytest.mark.parametrize("name", LEFT_OUT)
def test_ben_003_the_harness_digest_covers_every_python_file_of_the_package(
    root: Path, name: str
) -> None:
    path = root / SOURCES / name
    assert path.is_file(), name
    before = _digests()
    path.write_bytes(path.read_bytes() + b"\n")
    after = _digests()
    unchanged = [suite for suite in SUITES if after[suite] == before[suite]]
    assert unchanged == [], f"{name} left these suites' digests: {unchanged}"


def test_ben_003_a_python_file_added_to_the_package_changes_every_digest(root: Path) -> None:
    before = _digests()
    (root / SOURCES / "suites" / "added.py").write_text("ADDED = 1\n")
    after = _digests()
    assert [s for s in SUITES if after[s] == before[s]] == []


def test_ben_003_a_file_of_the_package_that_is_not_python_leaves_the_digest(root: Path) -> None:
    before = _digests()
    prices = root / SOURCES / "data" / "prices.toml"
    prices.write_bytes(prices.read_bytes() + b"\n")
    assert _digests() == before
