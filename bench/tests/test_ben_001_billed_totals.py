"""BEN-001: the totals a billed round is held to (the architect's ruling on
#450 of 2026-12-24).

A provider is billed unless its ``base_url`` host is a loopback literal
(``127.0.0.0/8``, ``::1``, ``localhost``). A round with a billed provider is
held to the committed ``bench/rounds/caps.toml`` alone: a ``caps.toml``
beside a copy of the round, however generous, does not raise the owner's
totals. A round whose every provider is loopback needs no totals and no
ledger.
"""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path

import pytest
from support import base_config, dump_toml, write_round

BENCH = Path(__file__).resolve().parent.parent
KEY = "ANTHROPIC_API_KEY"
COMMITTED = tomllib.loads((BENCH / "rounds" / "caps.toml").read_text())


def _ledger(spent: float) -> None:
    path = Path(os.environ["HOME"]) / ".config" / "callgate-bench" / "spent.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.parent.chmod(0o700)
    line = {
        "time": "2026-12-24T00:00:00Z",
        "round": "earlier",
        "key": KEY,
        "model": "anthropic/test-frontier-1",
        "cost_usd": spent,
    }
    path.write_text(json.dumps(line) + "\n")
    path.chmod(0o600)


def _round(tmp_path: Path, base_url: str | None) -> Path:
    """A dogfood round in C2, a cell a real run has a runner for, so what
    refuses it is its spending."""
    from callgate_bench.dogfood import load_tasks

    model = {"provider": "anthropic", "id": "test-frontier-1"}
    if base_url is not None:
        model["base_url"] = base_url
    config = base_config(
        models=[model], budget_usd=1_000_000.0, suites=["dogfood"], conditions=["C2"]
    )
    estimates = {
        "dogfood": {
            "tasks": len(load_tasks()),
            "C2": {"input_tokens": 100_000, "output_tokens": 5_000},
        }
    }
    return write_round(tmp_path, config, estimates=estimates)


def test_ben_001_a_billed_round_is_held_to_the_committed_totals(run_cli, tmp_path: Path) -> None:
    path = _round(tmp_path / "measure", None)
    _ledger(0.0)
    planned = run_cli("run", "--dry-run", "--json", path)
    assert planned.code == 0, planned.err
    estimate = planned.json()["estimated_cost_usd"]
    assert 0 < estimate < COMMITTED[KEY]

    # Spent so far: all but half the estimate of the committed total. A
    # neighbouring caps.toml ten times the committed one changes nothing.
    path = _round(tmp_path / "copy", None)
    (path.parent / "caps.toml").write_text(dump_toml({KEY: 10 * COMMITTED[KEY]}))
    _ledger(COMMITTED[KEY] - estimate / 2)
    refused = run_cli("run", "--dry-run", path)
    assert refused.code == 3, f"exit {refused.code}\n{refused.out}\n{refused.err}"
    assert KEY in refused.out + refused.err
    assert f"{COMMITTED[KEY]:,.2f}" in refused.out, refused.out


@pytest.mark.parametrize(
    "host",
    ["localhost.example.net", "127.0.0.1.example.net", "api.anthropic.com", "10.0.0.1"],
)
def test_ben_001_a_host_that_is_not_a_loopback_literal_is_billed(
    run_cli, tmp_path: Path, host: str
) -> None:
    # Billed, so held to the committed totals, and a real run with no
    # ledger is refused (exit 3) before anything is sent.
    path = _round(tmp_path, f"https://{host}")
    refused = run_cli("run", "--results", tmp_path / "out", path)
    assert refused.code == 3, f"exit {refused.code}\n{refused.err}"
    assert "bench ledger init" in refused.err, refused.err
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "host", ["127.0.0.1", "127.8.9.10", "[::1]", "localhost"], ids=["v4", "v4-net", "v6", "name"]
)
def test_ben_001_a_loopback_round_needs_no_totals_and_no_ledger(
    run_cli, tmp_path: Path, host: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Past the spending checks: what stops this run is the missing
    # CALLGATE_BIN, which is checked after them (unset here, since the
    # suite may run with it set).
    monkeypatch.delenv("CALLGATE_BIN", raising=False)
    path = _round(tmp_path, f"http://{host}:9")
    done = run_cli("run", "--results", tmp_path / "out", path)
    assert done.code != 3, f"exit {done.code}\n{done.err}"
    assert "ledger" not in done.err, done.err
    # The message it stops at: past the spending checks, at CALLGATE_BIN.
    assert "CALLGATE_BIN is not set" in done.err, done.err
