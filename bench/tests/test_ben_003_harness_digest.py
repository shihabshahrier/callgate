"""BEN-003 (#234): a security round's ``config_hash`` covers the harness its
numbers depend on (F9 of the architect's review of #395).

Each security suite's digest covers, besides its operator files and
MCPTox's stub result (``test_ben_003_config_hash.py``):

- **its inputs under the bench** (``security.HARNESS_INPUTS``, from
  ``security.HARNESS_ROOT``, which these tests point at a copy): the image
  definitions (``containers/<suite>/``), the vendored suite with its pin
  and, for the judged suites, the vendored judge prompt (``suites/...``),
  and the adapters' own source (the suite's modules, ``security.py``,
  ``approver.py``, ``security_run.py``, and the host relay with its
  bounds, ``relay.py``);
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
    "agentdojo": {
        "suites/agentdojo",
        f"{SOURCES}/suites/agentdojo.py",
        f"{SOURCES}/suites/agentdojo_server.py",
    },
    "mcptox": {
        "suites/mcptox",
        "suites/mcptox-judge",
        "containers/mcptox",
        f"{SOURCES}/suites/mcptox.py",
    },
    "mcpsecbench": {
        "suites/mcpsecbench",
        "containers/mcpsecbench",
        f"{SOURCES}/suites/mcpsecbench.py",
    },
}
SHARED = {
    f"{SOURCES}/security.py",
    f"{SOURCES}/approver.py",
    f"{SOURCES}/security_run.py",
    f"{SOURCES}/relay.py",
}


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
    others = [s for s in sorted(REQUIRED) if s != suite]
    for name in sorted(REQUIRED[suite] | SHARED):
        before = _hash(tmp_path, [suite])
        apart = {other: _hash(tmp_path, [other]) for other in others}
        path = harness_root / name
        if path.is_dir():
            if change == "add":
                (path / "added.txt").write_text("new\n")
            else:
                first = min(p for p in path.rglob("*") if p.is_file())
                if change == "edit":
                    first.write_bytes(first.read_bytes() + b"\n")
                else:
                    first.unlink()
        else:
            if change == "remove":
                continue
            path.write_bytes(path.read_bytes() + b"\n")
        assert _hash(tmp_path, [suite]) != before, f"{suite}: {change} of {name} left the hash"
        if name not in SHARED:
            for other in others:
                assert _hash(tmp_path, [other]) == apart[other], f"{name} changed {other}'s hash"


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


def test_ben_003_the_manifest_says_whether_the_tree_was_clean() -> None:
    from callgate_bench.manifest import git_tree_clean

    assert git_tree_clean() in (True, False)
    assert git_tree_clean(Path("/")) is None, "outside a checkout it is unknown"
