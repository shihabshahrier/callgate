"""#295 (the tester's review of #300): an attempt whose records do not
reconcile (I1) keeps what explains it, ``calls-*.jsonl`` and callgate's log,
under ``<results>/kept/<attempt>/``, with every key removed, as every other
file the run writes (#143)."""

from __future__ import annotations

from pathlib import Path

from fakes import (
    ANTHROPIC,
    CANARY_KEYS,
    KEY_VARIABLES,
    FakeProvider,
    callgate_wrapper,
    dogfood_round,
    real_callgate,
    reference_model,
    results,
    run_bench,
)
from support import base_config, write_round
from test_ben_001_run_callgate import some_tasks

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


def test_ben_001_a_keep_that_fails_still_records_the_attempt(tmp_path: Path) -> None:
    # #300's review (D4): keeping a mismatched attempt's files can fail (a
    # full disk, no permission; here `<results>/kept` is a file). The
    # attempt is still recorded (#143), and its harness_error says so.
    first, _, _ = some_tasks()
    real = real_callgate()
    wrapper, _log = callgate_wrapper(tmp_path / "bin", real, duplicate_records=True)
    out = tmp_path / "results"
    out.mkdir()
    (out / "kept").write_text("not a directory")
    with FakeProvider(reference_model([first])) as fake:
        round_path = dogfood_round(tmp_path / "round", fake, task_ids=[first.id])
        done = run_bench(
            "run",
            "--results",
            out,
            round_path,
            env={"CALLGATE_BIN": str(wrapper), KEY_VARIABLES[ANTHROPIC]: CANARY_KEYS[ANTHROPIC]},
        )
    assert "Traceback" not in done.err, done.err
    assert done.code == 6, f"exit {done.code}\n{done.err}"
    (record,) = results(out)
    error = record["harness_error"]
    assert error and "I1" in error, error
    assert "could not be kept" in error, error
