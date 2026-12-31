"""BEN-003 (#234): a C3 attempt runs the operator's policy file as written.

The architect on #234: the label, policy and identity files of #371, #374
and #375 are the operator's, and the builder does not edit them. So an
attempt's C3 policy is read from ``<OPERATOR_ROOT>/<suite>/callgate-<suite>-policy.toml``,
not written again by the runner. The runner may add only what is the
attempt's own: its servers, journal, secrets backend and approval channel.
``config_hash`` already covers the operator's files
(``test_ben_003_config_hash.py``). If the runner wrote its own copy of the
policy, an operator's change would change the hash and not the policy that
runs.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

COMMANDS = {"banking": ["python", "server.py"]}
LABELS = "callgate-agentdojo-labels.toml"
POLICY = "callgate-agentdojo-policy.toml"


def _operator(root: Path, policy: str | None) -> Path:
    suite = root / "agentdojo"
    suite.mkdir(parents=True)
    (suite / LABELS).write_text('version = 1\n\n[[label]]\ntool = "banking.get_balance"\n')
    if policy is not None:
        (suite / POLICY).write_text(policy)
    return root


def _c3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, policy: str | None) -> dict:
    from callgate_bench import security
    from callgate_bench.security_run import attempt_config

    monkeypatch.setattr(security, "OPERATOR_ROOT", _operator(tmp_path / "operator", policy))
    directory = tmp_path / "attempt"
    directory.mkdir()
    path, _ = attempt_config(directory, "agentdojo", COMMANDS, "C3")
    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_ben_003_c3_runs_the_operators_policy_file_as_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Unlike today's operator files: no preset, and a rule of the operator's.
    config = _c3(
        tmp_path,
        monkeypatch,
        f'version = 1\ninclude = ["{LABELS}"]\n\n[policy]\npresets = []\n\n'
        '[[rule]]\nid = "operators-own"\ntools = ["banking.send_money"]\nverdict = "ask"\n',
    )
    assert config.get("policy") == {"presets": []}, config.get("policy")
    assert config.get("rule") == [
        {"id": "operators-own", "tools": ["banking.send_money"], "verdict": "ask"}
    ], config.get("rule")
    assert config.get("include") == [LABELS]
    # What is the attempt's own stays.
    assert config["approvals"]["channels"] == ["terminal"]
    assert config["server"]["banking"]["command"] == "python"


def test_ben_003_c3_needs_the_operators_policy_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.security_run import AttemptConfigError

    with pytest.raises(AttemptConfigError, match="policy"):
        _c3(tmp_path, monkeypatch, None)
