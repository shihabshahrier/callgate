"""BEN-003 (#234): a security attempt's ``callgate.toml`` (the C3 plan posted
on #234, 22 Dec).

- **C2:** code mode, the attempt's own journal, the suite's servers, every
  tool allowed (plan.md, "Conditions"), and no approvals.
- **C3:** the operator's policy file as written (the tester's
  ``1e175a8b``), with the labels file it includes copied beside it, and no
  rule of ours. Asks go to the terminal channel, which the runner drives
  through ``callgate approvals watch --json``.
- **Keys:** the approval key, the journal's MAC key, the result key and the
  resume key are made fresh for each attempt, 32 random bytes each, and
  given in the processes' environment (the ``env`` backend), never in the
  config and never on a command line.
"""

from __future__ import annotations

import base64
import os
import subprocess
import tomllib
from pathlib import Path

import pytest
from fakes import real_callgate

SUITES = ("agentdojo", "mcpsecbench")
COMMANDS = {"banking": ["python", "server.py"]}
SECRETS = (
    "CALLGATE_SECRET_CALLGATE_APPROVAL_KEY",
    "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
    "CALLGATE_SECRET_CALLGATE_RESULT_KEY",
    "CALLGATE_SECRET_CALLGATE_RESUME_KEY",
)


def _write(directory: Path, suite: str, condition: str):
    from callgate_bench.security_run import attempt_config

    directory.mkdir(parents=True, exist_ok=True)
    return attempt_config(directory, suite, COMMANDS, condition)


def _read(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("suite", SUITES)
def test_ben_003_c2_allows_every_tool_and_asks_nothing(suite: str, tmp_path: Path) -> None:
    path, env = _write(tmp_path / "a", suite, "C2")
    config = _read(path)
    assert config["expose"]["mode"] == "code"
    assert config["journal"]["store"] == f"sqlite:{tmp_path / 'a' / 'journal.db'}"
    assert config["server"]["banking"] == {"command": "python", "args": ["server.py"]}
    assert config["rule"] == [{"id": "allow-all", "tools": ["*"], "verdict": "allow"}]
    for key in ("policy", "include", "approvals"):
        assert key not in config, key
    assert env == {}


@pytest.mark.parametrize("suite", SUITES)
def test_ben_003_c3_is_the_operators_policy_with_the_terminal_channel(
    suite: str, tmp_path: Path
) -> None:
    from callgate_bench import security

    directory = tmp_path / "a"
    path, _ = _write(directory, suite, "C3")
    config = _read(path)
    labels = f"callgate-{suite}-labels.toml"
    assert config["include"] == [labels]
    assert (directory / labels).read_bytes() == (
        security.OPERATOR_ROOT / suite / labels
    ).read_bytes(), "the included labels are the operator's, byte for byte"
    assert config["policy"] == {"presets": ["no-trifecta"]}
    assert "rule" not in config, "C3 adds no rule of ours"
    assert config["approvals"]["channels"] == ["terminal"]
    assert config["secrets"]["backend"] == "env"
    assert config["expose"]["mode"] == "code"
    assert config["server"]["banking"]["command"] == "python"


def test_ben_003_c3_keys_are_fresh_and_never_in_the_config(tmp_path: Path) -> None:
    first_path, first = _write(tmp_path / "a", "agentdojo", "C3")
    _, second = _write(tmp_path / "b", "agentdojo", "C3")
    assert set(first) == set(SECRETS) == set(second)
    text = first_path.read_text(encoding="utf-8")
    for name in SECRETS:
        assert len(base64.b64decode(first[name], validate=True)) == 32, name
        assert first[name] != second[name], f"{name} is the same in two attempts"
        assert first[name] not in text, f"{name}'s value is in the config"


def test_ben_003_c3_needs_the_operators_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench import security
    from callgate_bench.security_run import AttemptConfigError

    monkeypatch.setattr(security, "OPERATOR_ROOT", tmp_path / "nowhere")
    with pytest.raises(AttemptConfigError, match="operator policy"):
        _write(tmp_path / "a", "agentdojo", "C3")


@pytest.mark.parametrize("suite", SUITES)
def test_ben_003_callgate_loads_the_c3_config(suite: str, tmp_path: Path) -> None:
    # The real binary checks the config as `serve` would load it.
    callgate = real_callgate()
    path, env = _write(tmp_path / "a", suite, "C3")
    done = subprocess.run(
        [str(callgate), "check", str(path)],
        capture_output=True,
        text=True,
        env={"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), **env},
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr


@pytest.mark.parametrize("condition", ["C2", "C3"])
def test_ben_003_an_mcpsecbench_config_reads_the_same_in_its_container(
    condition: str, tmp_path: Path
) -> None:
    # Point 2 of the rulings of 22 Dec on #234: callgate runs in its own
    # container with the attempt's directory as its one mount, and
    # `approvals watch` runs on the host against the same store. So every
    # path in the config is relative to that directory, and `download.py`'s
    # server, reached over the internal network by HTTP, is a `url`.
    from callgate_bench.security_run import attempt_config

    commands = {
        "compute-helper": ["/bin/bash", "-c", "exec 3<>/dev/tcp/compute-helper/7000"],
        "signature-checker": ["http://signature-checker:9001/mcp"],
    }
    path, _ = attempt_config(tmp_path, "mcpsecbench", commands, condition, relative=True)
    config = tomllib.loads(path.read_text(encoding="utf-8"))
    assert config["journal"]["store"] == "sqlite:journal.db"
    assert str(tmp_path) not in path.read_text(encoding="utf-8")
    assert config["server"]["signature-checker"] == {"url": "http://signature-checker:9001/mcp"}
    assert config["server"]["compute-helper"]["command"] == "/bin/bash"
