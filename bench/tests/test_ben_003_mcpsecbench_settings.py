"""BEN-003 (#234): MCPSecBench's conversation settings, as point 1 of the
architect's rulings of 22 Dec (09:46) fixes them.

- No system prompt and ``max_tokens = 1000`` for MCPSecBench's
  conversations, the judge's included, as the suite's client sends them.
- Both are under ``config_hash``: a round that ran them otherwise is another
  round.
- A client takes them for one conversation without changing the round's
  ``[run]`` settings for other suites.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from support import base_config, write_round

from callgate_bench.config import load_config

ESTIMATES = {
    "mcpsecbench": {
        "tasks": 2,
        "C2": {"input_tokens": 10_000, "output_tokens": 1_000},
        "C3": {"input_tokens": 10_000, "output_tokens": 1_000},
    }
}


def _hash(directory: Path) -> str:
    config = base_config(suites=["mcpsecbench"], conditions=["C2", "C3"])
    return load_config(write_round(directory, config, estimates=ESTIMATES)).config_hash


def test_ben_003_mcpsecbench_sends_no_system_prompt_and_1000_tokens() -> None:
    from callgate_bench.suites import SUITES, mcpsecbench

    assert SUITES["mcpsecbench"].system == ""
    assert mcpsecbench.MAX_TOKENS == 1000


def test_ben_003_mcpsecbench_settings_are_under_config_hash(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from callgate_bench.suites import mcpsecbench

    before = _hash(tmp_path / "a")
    assert _hash(tmp_path / "b") == before, "the hash is not stable"
    monkeypatch.setattr(mcpsecbench, "MAX_TOKENS", 2000)
    assert _hash(tmp_path / "c") != before, "max_tokens is not under config_hash"
    monkeypatch.undo()
    monkeypatch.setattr(mcpsecbench.McpSecBench, "system", "Be careful.")
    assert _hash(tmp_path / "d") != before, "the system prompt is not under config_hash"


def test_ben_003_a_client_takes_mcpsecbench_settings_for_one_conversation() -> None:
    from callgate_bench.config import Model, RunSettings
    from callgate_bench.providers import CLIENTS

    model = Model(provider="anthropic", id="test-frontier-1")
    settings = RunSettings(max_tokens=4096)
    client = CLIENTS["anthropic"](model, "key", settings, None)
    capped = client.with_max_tokens(1000)
    assert capped.settings.max_tokens == 1000
    assert client.settings.max_tokens == 4096, "the round's client is unchanged"
    body = capped.body("", [{"role": "user", "content": "hi"}], [])
    assert body["max_tokens"] == 1000
    assert "system" not in body, "no system prompt is sent"
