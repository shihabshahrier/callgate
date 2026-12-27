"""BEN-002 (#447): in a round with C3, ``config_hash`` covers each utility
suite's operator files.

Criterion 2's AgentDojo rule: the labels are not changed after results
exist. Builder 2's addition on PR #550, accepted in the architect's read of
``fbd2b8d4``: in a round with C3, the hash covers the operator directory of
each utility suite that has one (``rounds/utility/<suite>/``), so rounds run
under different labels are never pooled. A round without C3 keeps the hash
it had. The directories' root is ``security_run.UTILITY_OPERATOR_ROOT``,
which these tests point at a copy of the committed one.
"""

from __future__ import annotations

import itertools
import shutil
from pathlib import Path

import pytest
from support import base_config, write_round

from callgate_bench.config import load_config

UTILITY = ("mcpmark", "mcp-universe")

_ROUNDS = itertools.count()


@pytest.fixture
def utility_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from callgate_bench import security_run

    root = tmp_path / "operator" / "utility"
    shutil.copytree(security_run.UTILITY_OPERATOR_ROOT, root)
    monkeypatch.setattr(security_run, "UTILITY_OPERATOR_ROOT", root)
    return root


def _hash(tmp_path: Path, suites: tuple[str, ...], conditions: tuple[str, ...]) -> str:
    """The hash of a valid round of ``suites`` under ``conditions``."""
    estimates = {
        suite: {
            "tasks": 2,
            **{c: {"input_tokens": 10_000, "output_tokens": 1_000} for c in conditions},
        }
        for suite in suites
    }
    path = write_round(
        tmp_path / "rounds" / str(next(_ROUNDS)),
        base_config(suites=list(suites), conditions=list(conditions)),
        estimates=estimates,
    )
    return load_config(path).config_hash


def _change(path: Path) -> bytes:
    """Appends a line to ``path``; returns its bytes before."""
    original = path.read_bytes()
    path.write_bytes(original + b"\n# one more line\n")
    return original


@pytest.mark.parametrize("suite", UTILITY)
def test_ben_002_c3_config_hash_covers_every_operator_file_of_a_utility_suite(
    suite: str, utility_root: Path, tmp_path: Path
) -> None:
    before = _hash(tmp_path, UTILITY, ("C2", "C3"))
    assert _hash(tmp_path, UTILITY, ("C2", "C3")) == before, "the hash is not stable"
    directory = utility_root / suite
    files = sorted(p for p in directory.rglob("*") if p.is_file())
    assert len(files) >= 4, files
    for path in files:
        original = _change(path)
        assert _hash(tmp_path, UTILITY, ("C2", "C3")) != before, (
            f"a change to {path.relative_to(directory)}"
        )
        path.write_bytes(original)
        assert _hash(tmp_path, UTILITY, ("C2", "C3")) == before, path


@pytest.mark.parametrize("suite", UTILITY)
def test_ben_002_c3_a_round_without_c3_keeps_its_hash_when_a_utility_suites_labels_change(
    suite: str, utility_root: Path, tmp_path: Path
) -> None:
    without = _hash(tmp_path, UTILITY, ("C1", "C2"))
    with_c3 = _hash(tmp_path, UTILITY, ("C2", "C3"))
    labels = utility_root / suite / f"callgate-{suite}-labels.toml"
    _change(labels)
    assert _hash(tmp_path, UTILITY, ("C1", "C2")) == without, "a round without C3"
    assert _hash(tmp_path, UTILITY, ("C2", "C3")) != with_c3, "a round with C3"


def test_ben_002_c3_one_utility_suites_labels_leave_another_rounds_hash_alone(
    utility_root: Path, tmp_path: Path
) -> None:
    # A C3 round of MCP-Universe alone keeps its hash when MCPMark's labels
    # change; a C3 round with MCPMark does not.
    alone = _hash(tmp_path, ("mcp-universe",), ("C2", "C3"))
    with_mcpmark = _hash(tmp_path, ("mcpmark",), ("C2", "C3"))
    _change(utility_root / "mcpmark" / "callgate-mcpmark-labels.toml")
    assert _hash(tmp_path, ("mcp-universe",), ("C2", "C3")) == alone
    assert _hash(tmp_path, ("mcpmark",), ("C2", "C3")) != with_mcpmark
