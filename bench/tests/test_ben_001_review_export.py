"""BEN-001: the export findings of the architect's review of #450 at
``ab1b49b3`` (X1, X2), each pinned before its fix.

- X1: a record's ``harness_error`` is the harness's own sentence; text from
  outside (a tool result's line, a stderr tail, a provider's message) goes in
  ``harness_detail``, which ``bench export`` writes as size and SHA-256 for
  every suite. The Yahoo rate-limit error quotes nothing.
- X2: ``bench export`` refuses a transcript whose SHA-256 is not the one its
  record names, and validates ``manifest.json`` and ``regrade.jsonl`` before
  copying them.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from fakes import every_file_text, run_bench
from test_ben_001_ledger import home, ledger_path, paid_round, write_ledger

from callgate_bench.suites.mcpuniverse import YAHOO_RATE_LIMITED, McpUniverse

OUTSIDE = "stderr: Traceback ... token=sk-outside-text-1234 in /home/someone/secret.txt"


def _round(tmp_path: Path) -> Path:
    # A paid run refuses without a ledger (#12): one with nothing spent.
    if not ledger_path(home()).exists():
        write_ledger(home(), 0.0)
    done, out, _, _ = paid_round(tmp_path / "run", "export-review", total=100.0)
    assert done.code == 0, done.err
    return out


def _records(out: Path) -> list[dict]:
    return [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]


def _write_records(out: Path, records: list[dict]) -> None:
    (out / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))


def test_ben_001_the_yahoo_error_quotes_no_tool_result() -> None:
    line = f"Error: getting historical stock prices for CRM: {YAHOO_RATE_LIMITED}"
    problem = McpUniverse().tool_result_problem([line])
    assert problem is not None and "rate-limited" in problem
    assert "CRM" not in problem and "historical" not in problem, problem


def test_ben_001_an_export_cuts_every_harness_detail(tmp_path: Path) -> None:
    out = _round(tmp_path)
    records = _records(out)
    records[0]["harness_error"] = "a suite server's connection closed before it answered"
    records[0]["harness_detail"] = OUTSIDE
    _write_records(out, records)
    exported = tmp_path / "export"
    done = run_bench("export", out, exported)
    assert done.code == 0, done.err
    assert OUTSIDE not in every_file_text(exported)
    kept = _records(exported)
    body = json.dumps(OUTSIDE, ensure_ascii=False).encode()
    detail = json.dumps(kept[0]["harness_detail"])
    assert hashlib.sha256(OUTSIDE.encode()).hexdigest() in detail or (
        hashlib.sha256(body).hexdigest() in detail
    ), detail
    assert kept[0]["harness_error"] == records[0]["harness_error"]
    # Every other record goes byte for byte.
    original = (out / "results.jsonl").read_text().splitlines()
    copied = (exported / "results.jsonl").read_text().splitlines()
    assert copied[1:] == original[1:]


def test_ben_001_an_export_refuses_a_transcript_its_record_does_not_name(tmp_path: Path) -> None:
    out = _round(tmp_path)
    (record, *_) = _records(out)
    transcript = out / record["transcript"]["path"]
    transcript.write_text(transcript.read_text() + "\n")
    done = run_bench("export", out, tmp_path / "export")
    assert done.code != 0, "an export copied a transcript its record does not name"
    assert "sha256" in done.err.lower() or "SHA-256" in done.err, done.err


def test_ben_001_an_export_refuses_a_manifest_or_regrade_it_cannot_read(tmp_path: Path) -> None:
    out = _round(tmp_path)
    (out / "manifest.json").write_text("{not json")
    done = run_bench("export", out, tmp_path / "export-1")
    assert done.code != 0 and "manifest.json" in done.err, done.err

    out = _round(tmp_path / "again")
    (out / "regrade.jsonl").write_text('{"cost_usd": "free"}\n')
    done = run_bench("export", out, tmp_path / "export-2")
    assert done.code != 0 and "regrade.jsonl" in done.err, done.err
