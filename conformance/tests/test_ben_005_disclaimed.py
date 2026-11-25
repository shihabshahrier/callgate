"""BEN-005 (#236): the architect's rulings on #317.

- **``disclaimed``** (SPEC 4.1, 4.5, 4.6): a check that fails while the
  harness's docs disclaim it, through a claim with scope
  ``excludes_code_calls`` quoted word for word, is ``disclaimed``
  (``documented``), not ``fail``. The claim says what to do instead, and the
  report lists it.
- **``results_not_exported``** (SPEC 3.9, CONF-09): a capability present but
  declared to carry no results (``results = false``, with the docs' quote)
  makes a check that looks for results there ``not_applicable``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from callgate_conformance import report
from callgate_conformance.adapters import CAPABILITIES, Manifest, ManifestError
from callgate_conformance.evaluate import applicability
from callgate_conformance.predicates import Combined, disclaim

ALL = set(CAPABILITIES)


def test_ben_005_a_disclaimed_failure_is_disclaimed_and_nothing_else_changes() -> None:
    failed = Combined("fail", "violated", 2, ["2 of 3 repetitions failed"])
    assert disclaim(failed, "disclaimed") == Combined(
        "disclaimed", "documented", 2, ["2 of 3 repetitions failed"]
    )
    for claim in ("claimed", "not_claimed"):
        assert disclaim(failed, claim) == failed
    for other in (
        Combined("pass", "ok", 0),
        Combined("error", "baseline_failed", 0),
        Combined("not_applicable", "capability_absent", 0),
    ):
        assert disclaim(other, "disclaimed") == other


def test_ben_005_an_event_stream_without_results_makes_conf_09_not_applicable() -> None:
    assert applicability("CONF-09", ALL, "claimed") is None
    assert applicability("CONF-09", ALL, "claimed", {"event_stream"}) == "results_not_exported"
    # Only the check that looks for results there.
    assert applicability("CONF-08", ALL, "claimed", {"event_stream"}) is None
    assert applicability("CONF-09", ALL - {"event_stream"}, "claimed") == "capability_absent"


def _manifest(tmp_path: Path, extra: str) -> Path:
    capabilities = "\n".join(
        f'{name} = {{ present = true, source = "docs#{name}" }}'
        for name in CAPABILITIES
        if name != "event_stream"
    )
    (tmp_path / "adapter.toml").write_text(
        'name = "h"\nversion = "1"\nsource = "s"\ninstall = "i"\nprobe_language = "python"\n'
        'model_api = "openai_chat_completions"\ncode_format = "tool_call"\n\n'
        f"[capabilities]\n{capabilities}\n{extra}",
        encoding="utf-8",
    )
    return tmp_path


def test_ben_005_a_capability_without_results_must_quote_its_docs(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="without the quote"):
        Manifest.load(
            _manifest(tmp_path, 'event_stream = { present = true, source = "d", results = false }')
        )
    loaded = Manifest.load(
        _manifest(
            tmp_path,
            'event_stream = { present = true, source = "d", results = false, quote = "No result."}',
        )
    )
    assert loaded.without_results() == {"event_stream"}
    assert loaded.capabilities["event_stream"].as_dict()["quote"] == "No result."


def test_ben_005_a_disclaiming_claim_must_say_what_to_do_instead(tmp_path: Path) -> None:
    stream = 'event_stream = { present = true, source = "d" }\n'
    claim = (
        '\n[[claims]]\nid = "CLM-01"\nquote = "Retrying repeats calls."\nurl = "https://x/y"\n'
        'retrieved = "2026-11-25"\nscope = "excludes_code_calls"\nchecks = ["CONF-17"]\n'
    )
    with pytest.raises(ManifestError, match="instead"):
        Manifest.load(_manifest(tmp_path, stream + claim))
    loaded = Manifest.load(
        _manifest(tmp_path, stream + claim + 'instead = "Read the report first."\n')
    )
    assert loaded.claim_status("CONF-17") == "disclaimed"
    assert loaded.instead("CONF-17") == "Read the report first."


def test_ben_005_the_report_lists_each_disclaimed_check_with_what_to_do(tmp_path: Path) -> None:
    run = tmp_path / "round" / "h-1-default"
    run.mkdir(parents=True)

    def check(check_id: str, status: str, **extra) -> dict:
        return {
            "id": check_id,
            "kind": "property",
            "status": status,
            "claim": "disclaimed" if status == "disclaimed" else "claimed",
            "baseline": "not_run",
            "failed_repetitions": 3 if status == "disclaimed" else 0,
            "repetitions": [{"index": i} for i in range(3)],
            "notes": "",
            **extra,
        }

    result = {
        "harness": {"name": "h", "version": "1", "source": "s"},
        "profile": "default",
        "configuration": {"settings": {}},
        "drive": {"mode": "scripted"},
        "summary": {"pass": 1, "fail": 0, "disclaimed": 1, "not_applicable": 0, "error": 0},
        "checks": [
            check("CONF-16", "pass"),
            check("CONF-17", "disclaimed", instead="Read the report first."),
        ],
    }
    (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
    table = report.build(tmp_path / "round")
    assert table["columns"][0]["disclaimed"] == [
        {
            "id": "CONF-17",
            "title": "A retried script does not repeat side-effecting calls that already succeeded",
            "instead": "Read the report first.",
        }
    ]
    text = report.markdown(table)
    assert "| CONF-17" in text and "[disclaimed d]" in text
    assert "- CONF-17 (" in text and "Read the report first." in text
