"""#295 (the tester's review of #300): an attempt whose records do not
reconcile (I1) keeps what explains it, ``calls-*.jsonl`` and callgate's log,
under ``<results>/kept/<attempt>/``, with every key removed, as every other
file the run writes (#143)."""

from __future__ import annotations

from pathlib import Path

from fakes import ANTHROPIC, CANARY_KEYS
from support import base_config, write_round

from callgate_bench.config import load_config
from callgate_bench.keys import Key
from callgate_bench.runner import Runner


def test_ben_001_a_mismatched_attempts_files_are_kept_without_keys(tmp_path: Path) -> None:
    config = load_config(write_round(tmp_path / "round", base_config()))
    model = next(m for m in config.models if m.provider == ANTHROPIC)
    key = CANARY_KEYS[ANTHROPIC]
    runner = Runner(config, tmp_path / "results", Path("callgate"), {model: Key(key)})
    attempt = tmp_path / "attempt"
    attempt.mkdir()
    (attempt / "calls-svc.jsonl").write_text(f'{{"tool": "x", "token": "{key}"}}\n')
    (attempt / "calls-other.jsonl").write_text('{"tool": "y"}\n')
    (attempt / "callgate.log").write_text(f"INFO serve started\nDEBUG header x-api-key={key}\n")
    (attempt / "journal.db").write_text("not kept")

    kept = runner.keep(attempt, "dogfood-t1-C2-anthropic-test-frontier-1-r0")

    assert kept == tmp_path / "results" / "kept" / "dogfood-t1-C2-anthropic-test-frontier-1-r0"
    names = sorted(p.name for p in kept.iterdir())
    assert names == ["callgate.log", "calls-other.jsonl", "calls-svc.jsonl"], names
    for path in kept.iterdir():
        assert key not in path.read_text(), path
    assert "[key]" in (kept / "calls-svc.jsonl").read_text()
    assert "[key]" in (kept / "callgate.log").read_text()
    assert (kept / "calls-other.jsonl").read_text() == '{"tool": "y"}\n'
