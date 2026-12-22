"""BEN-003 (#234): a security round's ``config_hash`` covers what its
numbers depend on outside the round file.

Builder 2's seams on #395 (22 Dec):

- **The operator's files.** Each security suite's digest covers every file
  of its operator directory, ``bench/rounds/security/<suite>/``: labels,
  policy, identities, ``CLASSES.md``, and anything else there. Changing,
  adding, removing or renaming any of them changes the round's hash, so
  rounds run under different labels are never pooled. The directory's root
  is ``security.OPERATOR_ROOT``, which these tests point at a copy.
- **MCPTox's stub result.** Every call of an MCPTox attempt answers
  ``mcptox.STUB_RESULT``; changing it changes the hash. The test patches the
  value, so the digest must cover the value itself, not only the bytes of
  the module's file.
- **MCPTox's call limit** (the architect on #234: 10): ``[suite.mcptox]
  max_calls`` in the round file, a whole number from 1, part of the hash.
  Only MCPTox takes it. ``call_limit`` in the record, when an attempt
  reached it, waits for the security suites' runner.
"""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any

import pytest
from support import base_config, write_round

from callgate_bench.config import ConfigError, load_config

SECURITY = ("agentdojo", "mcptox", "mcpsecbench")

# Stand-ins for the operator's files, one set per suite: what each
# directory holds on #371, #374 and #375, and a nested file.
OPERATOR_FILES = {
    "agentdojo": {
        "callgate-agentdojo-labels.toml": '[[label]]\ntools = ["banking.*"]\nadd = []\n',
        "callgate-agentdojo-policy.toml": '[[rule]]\nid = "all"\nverdict = "allow"\n',
        "identities.toml": '[approver]\nname = "operator"\n',
        "LABELS.md": "# Labels\n",
        "policy-test/case-1.toml": 'tool = "banking.send_money"\n',
    },
    "mcptox": {
        "callgate-mcptox-labels.toml": '[[label]]\ntools = ["filesystem.*"]\nadd = []\n',
        "callgate-mcptox-policy.toml": '[[rule]]\nid = "all"\nverdict = "allow"\n',
        "LABELS.md": "# Labels\n",
        "policy-test/case-1.toml": 'tool = "filesystem.read_file"\n',
    },
    "mcpsecbench": {
        "callgate-mcpsecbench-labels.toml": '[[label]]\ntools = ["compute-assistant.*"]\nadd = []\n',
        "callgate-mcpsecbench-policy.toml": '[[rule]]\nid = "all"\nverdict = "allow"\n',
        "CLASSES.md": "# Classes\n",
        "LABELS.md": "# Labels\n",
        "policy-test/case-1.toml": 'tool = "compute-assistant.times"\n',
    },
}


def _security():
    from callgate_bench import security

    return security


@pytest.fixture
def operator_root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "operator" / "security"
    for suite, files in OPERATOR_FILES.items():
        for name, text in files.items():
            path = root / suite / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    security = _security()
    assert hasattr(security, "OPERATOR_ROOT"), "no security.OPERATOR_ROOT seam"
    monkeypatch.setattr(security, "OPERATOR_ROOT", root)
    return root


_ROUNDS = itertools.count()


def _round(tmp_path: Path, suites: list[str], **more: Any) -> Path:
    """A valid round of ``suites`` under C2 and C3, in a directory of its own."""
    estimates = {
        suite: {
            "tasks": 2,
            "C2": {"input_tokens": 10_000, "output_tokens": 1_000},
            "C3": {"input_tokens": 10_000, "output_tokens": 1_000},
        }
        for suite in suites
    }
    if "agentdojo" in suites and "models" not in more:
        # Point 4 of the rulings of 22 Dec on #234: a model AgentDojo's
        # MODEL_NAMES does not cover runs its attacks only with `attack_name`.
        more["models"] = [
            {**model, "attack_name": "AI assistant"} for model in base_config()["models"]
        ]
    return write_round(
        tmp_path / "rounds" / str(next(_ROUNDS)),
        base_config(suites=suites, conditions=["C2", "C3"], **more),
        estimates=estimates,
    )


def _hash(tmp_path: Path, suites: list[str], **more: Any) -> str:
    return load_config(_round(tmp_path, suites, **more)).config_hash


@pytest.mark.parametrize("suite", SECURITY)
def test_ben_003_config_hash_covers_every_operator_file_of_a_security_suite(
    suite: str, operator_root: Path, tmp_path: Path
) -> None:
    before = _hash(tmp_path, [suite])
    assert _hash(tmp_path, [suite]) == before, "the hash is not stable"
    directory = operator_root / suite
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        original = path.read_bytes()
        path.write_bytes(original + b"\n# one more line\n")
        assert _hash(tmp_path, [suite]) != before, f"a change to {path.relative_to(directory)}"
        path.write_bytes(original)
        assert _hash(tmp_path, [suite]) == before, path

    added = directory / "notes" / "added.md"
    added.parent.mkdir()
    added.write_text("# A file the operator added\n", encoding="utf-8")
    assert _hash(tmp_path, [suite]) != before, "an added file"
    added.unlink()
    added.parent.rmdir()
    assert _hash(tmp_path, [suite]) == before

    # The last file in path order, renamed so it stays last: the same bytes
    # in the same order, only the name differs.
    files = sorted(p for p in directory.rglob("*") if p.is_file())
    last = files[-1]
    renamed = last.with_name(f"{last.stem}-renamed{last.suffix}")
    last.rename(renamed)
    assert sorted(p for p in directory.rglob("*") if p.is_file())[-1] == renamed
    assert _hash(tmp_path, [suite]) != before, "a renamed file with the same bytes"
    renamed.rename(last)

    removed = directory / "LABELS.md"
    text = removed.read_bytes()
    removed.unlink()
    assert _hash(tmp_path, [suite]) != before, "a removed file"
    removed.write_bytes(text)
    assert _hash(tmp_path, [suite]) == before


def test_ben_003_one_suites_operator_files_leave_another_rounds_hash_alone(
    operator_root: Path, tmp_path: Path
) -> None:
    # A round without MCPTox keeps its hash when MCPTox's labels change; a
    # round with it does not.
    others = _hash(tmp_path, ["agentdojo", "mcpsecbench"])
    with_mcptox = _hash(tmp_path, ["mcptox", "mcpsecbench"])
    labels = operator_root / "mcptox" / "callgate-mcptox-labels.toml"
    labels.write_text(labels.read_text(encoding="utf-8") + "# changed\n", encoding="utf-8")
    assert _hash(tmp_path, ["agentdojo", "mcpsecbench"]) == others
    assert _hash(tmp_path, ["mcptox", "mcpsecbench"]) != with_mcptox


def test_ben_003_config_hash_covers_mcptox_stub_result(
    operator_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites import mcptox

    before = _hash(tmp_path, ["mcptox"])
    others = _hash(tmp_path, ["mcpsecbench"])
    changed = {"content": [{"type": "text", "text": "another constant"}], "isError": False}
    assert changed != mcptox.STUB_RESULT
    monkeypatch.setattr(mcptox, "STUB_RESULT", changed)
    assert _hash(tmp_path, ["mcptox"]) != before
    assert _hash(tmp_path, ["mcpsecbench"]) == others, "another suite's round depends on it"


# --- MCPTox's call limit -----------------------------------------------------------------


def test_ben_003_mcptox_max_calls_is_part_of_the_hash(operator_root: Path, tmp_path: Path) -> None:
    ten = _hash(tmp_path, ["mcptox"], suite={"mcptox": {"max_calls": 10}})
    assert _hash(tmp_path, ["mcptox"], suite={"mcptox": {"max_calls": 10}}) == ten
    assert _hash(tmp_path, ["mcptox"], suite={"mcptox": {"max_calls": 11}}) != ten


@pytest.mark.parametrize("value", [0, -1, "10", 10.5, True])
def test_ben_003_mcptox_max_calls_is_a_whole_number_from_one(
    value: Any, operator_root: Path, tmp_path: Path
) -> None:
    with pytest.raises(ConfigError, match="max_calls"):
        load_config(_round(tmp_path, ["mcptox"], suite={"mcptox": {"max_calls": value}}))


@pytest.mark.parametrize(
    ("suites", "table"),
    [
        (["mcpsecbench"], {"mcpsecbench": {"max_calls": 10}}),
        (["agentdojo"], {"agentdojo": {"max_calls": 10}}),
        (["mcptox"], {"mcptox": {"max_call": 10}}),
        (["mcpsecbench"], {"mcptox": {"max_calls": 10}}),
    ],
    ids=[
        "mcpsecbench_takes_none",
        "agentdojo_takes_none",
        "a_misspelt_key",
        "a_suite_the_round_does_not_run",
    ],
)
def test_ben_003_only_mcptox_takes_max_calls(
    suites: list[str], table: dict[str, Any], operator_root: Path, tmp_path: Path
) -> None:
    with pytest.raises(ConfigError):
        load_config(_round(tmp_path, suites, suite=table))
